//! Local Keep head and index checkpoints.
//!
//! A checkpoint is an append-only newline-delimited JSON log of verified
//! device-signed Keep heads or indexes and their record CIDs. It is never a PDS
//! record. The repository verifies the records against the pinned trust root
//! before appending them; this store enforces record-CID integrity, contiguous
//! sequences, direct `prev` linkage, non-decreasing epochs, and signature
//! verification for every line.
//!
//! Reads discard an incomplete trailing line *before* UTF-8 decoding, so a torn
//! write cannot make the whole log unreadable, and append repairs the file
//! before writing.

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use keytog_core::keep::{
    KeepError, KeepHead, KeepHeadCheckpoint, KeepHistoryLimits, KeepIndex, KeepIndexCheckpoint,
    KeepTrustPin, VerifiedKeepHead,
};
use keytog_core::keys::XWingPublicKey;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::append_log;
use crate::lock::{FileLock, lock_path_for};
use crate::storage::StorageError;

/// Default maximum bytes read from or written to a local Keep checkpoint.
///
/// Override with [`FileKeepHeadStore::open_with_cap`] or
/// [`FileKeepIndexStore::open_with_cap`]. The cap bounds the local rollback
/// window: when a verified remote head cannot be appended because the log is
/// full, [`crate::KeepRepository::load_state`] still returns the state with
/// [`keytog_core::keep::KeepCheckpointStatus::Capacity`] and refuses mutations
/// instead of making verified data unreadable.
pub const MAX_KEEP_CHECKPOINT_BYTES: u64 = 16 * 1024 * 1024;

/// A verified Keep head and its ATProto record CID.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StoredKeepHead {
    head: KeepHead,
    cid: String,
}

impl StoredKeepHead {
    /// Verifies a baseline head against the pinned trust root, computes its
    /// record CID, and wraps it for storage.
    ///
    /// This static route requires the pinned principal device to be an active
    /// genesis signer. A valid non-principal tip uses
    /// [`Self::from_successor`].
    ///
    /// # Errors
    ///
    /// Returns a Keep verification or encoding error.
    pub fn new(head: KeepHead, trust_pin: &KeepTrustPin) -> Result<Self, KeepError> {
        head.verify(trust_pin)?;
        let cid = head.record_cid()?.to_string();
        Ok(Self { head, cid })
    }

    /// Verifies a baseline head against an externally supplied CID.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::InvalidCid`] when `cid` does not match the head, or
    /// the verification errors from [`Self::new`].
    pub fn from_parts(
        head: KeepHead,
        cid: impl Into<String>,
        trust_pin: &KeepTrustPin,
    ) -> Result<Self, KeepError> {
        let stored = Self::new(head, trust_pin)?;
        let cid = cid.into();
        if cid != stored.cid {
            return Err(KeepError::InvalidCid);
        }
        Ok(stored)
    }

    /// Verifies a successor head against a verified predecessor.
    ///
    /// This is the route for a non-principal tip: the signer must have been
    /// active in both heads.
    ///
    /// # Errors
    ///
    /// Returns a pin-mismatch, successor, history, or signature error.
    pub fn from_successor(
        head: KeepHead,
        trust_pin: &KeepTrustPin,
        previous: &VerifiedKeepHead<'_>,
    ) -> Result<Self, KeepError> {
        head.verified_successor(trust_pin, previous)?;
        let cid = head.record_cid()?.to_string();
        Ok(Self { head, cid })
    }

    /// Verifies a successor head against a verified predecessor and a CID.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::InvalidCid`] when `cid` does not match the head, or
    /// the errors from [`Self::from_successor`].
    pub fn from_parts_successor(
        head: KeepHead,
        cid: impl Into<String>,
        trust_pin: &KeepTrustPin,
        previous: &VerifiedKeepHead<'_>,
    ) -> Result<Self, KeepError> {
        let stored = Self::from_successor(head, trust_pin, previous)?;
        let cid = cid.into();
        if cid != stored.cid {
            return Err(KeepError::InvalidCid);
        }
        Ok(stored)
    }

    /// Returns the head.
    #[must_use]
    pub fn head(&self) -> &KeepHead {
        &self.head
    }

    /// Returns the record CID.
    #[must_use]
    pub fn cid(&self) -> &str {
        &self.cid
    }

    /// Wraps a head that was verified by a repository chain replay.
    ///
    /// This is a trust transfer, not a fresh verification: the caller must pass
    /// the verified view that replay produced for exactly this head.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::HeadMismatch`] when the view names another head, or
    /// [`KeepError::InvalidCid`] when `cid` does not match.
    pub fn from_verified(
        head: KeepHead,
        cid: impl Into<String>,
        head_verified: &VerifiedKeepHead<'_>,
    ) -> Result<Self, KeepError> {
        if head_verified.head_seq() != head.head_seq() || head_verified.head() != &head {
            return Err(KeepError::HeadMismatch);
        }
        let cid = cid.into();
        if cid != head.record_cid()?.to_string() {
            return Err(KeepError::InvalidCid);
        }
        Ok(Self { head, cid })
    }

    /// Wraps a head from a chain that was already replayed against the pin.
    ///
    /// This is a trust transfer, not a fresh verification: the caller must
    /// have replayed the complete chain before constructing entries. It still
    /// enforces the record CID and vault binding.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::InvalidCid`] when `cid` does not match, or
    /// [`KeepError::VaultMismatch`] for another vault.
    pub(crate) fn from_replayed(
        head: KeepHead,
        cid: impl Into<String>,
        trust_pin: &KeepTrustPin,
    ) -> Result<Self, KeepError> {
        let cid = cid.into();
        if cid != head.record_cid()?.to_string() {
            return Err(KeepError::InvalidCid);
        }
        if head.vault_id() != trust_pin.vault_id_text() {
            return Err(KeepError::VaultMismatch);
        }
        Ok(Self { head, cid })
    }

    /// Returns the head as a checkpoint view.
    #[must_use]
    pub fn checkpoint(&self) -> KeepHeadCheckpoint {
        KeepHeadCheckpoint::new(self.head.head_seq(), self.cid.clone(), self.head.epoch())
    }

    /// Returns a statically verified view of this head.
    ///
    /// This is the baseline route only. Use the repository replay for a valid
    /// non-principal tip.
    ///
    /// # Errors
    ///
    /// Returns a verification error when the head is not a principal-signed
    /// baseline.
    pub fn verified<'a>(
        &'a self,
        trust_pin: &'a KeepTrustPin,
    ) -> Result<VerifiedKeepHead<'a>, KeepError> {
        self.head.verified(trust_pin)
    }

    fn validate(&self, trust_pin: &KeepTrustPin) -> Result<(), StorageError> {
        let expected = self.head.record_cid()?.to_string();
        if self.cid != expected {
            return Err(KeepError::InvalidCid.into());
        }
        if self.head.vault_id() != trust_pin.vault_id_text() {
            return Err(KeepError::VaultMismatch.into());
        }
        Ok(())
    }
}

/// Persistence seam for local Keep head checkpoints.
#[async_trait]
pub trait KeepHeadStore: Send + Sync {
    /// Appends a verified head after checking the actual log tail.
    async fn append(&self, head: &StoredKeepHead) -> Result<(), StorageError>;

    /// Returns the newest stored head for `vault_id`.
    async fn latest(&self, vault_id: &str) -> Result<Option<StoredKeepHead>, StorageError>;

    /// Returns every stored head in append order, each replayed from the
    /// statically verified first entry.
    async fn chain(&self, vault_id: &str) -> Result<Vec<StoredKeepHead>, StorageError>;
}

/// A local newline-delimited JSON Keep head checkpoint.
#[derive(Debug)]
pub struct FileKeepHeadStore {
    path: PathBuf,
    lock: Mutex<()>,
    // Held for the lifetime of the store; dropping it releases the lock.
    #[allow(dead_code)]
    file_lock: Option<FileLock>,
    trust_pin: KeepTrustPin,
    max_bytes: u64,
    read_only: bool,
}

impl FileKeepHeadStore {
    /// Opens or creates a checkpoint at `path` with the default byte cap.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] for a symlink or non-file,
    /// [`StorageError::Conflict`] when another head store holds
    /// `<path>.lock`, and the usual I/O errors otherwise.
    pub async fn open(path: &Path, trust_pin: &KeepTrustPin) -> Result<Self, StorageError> {
        Self::open_with_cap(path, trust_pin, MAX_KEEP_CHECKPOINT_BYTES).await
    }

    /// Opens or creates a checkpoint at `path` with an explicit byte cap.
    ///
    /// A verified remote head that cannot be appended because the log is full
    /// is still returned by [`crate::KeepRepository::load_state`] with
    /// [`keytog_core::keep::KeepCheckpointStatus::Capacity`]; the cap bounds
    /// the local rollback window, not readability. The store holds an exclusive
    /// interprocess [`FileLock`] on `<path>.lock` for its whole lifetime.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] for a symlink or non-file,
    /// [`StorageError::Conflict`] when another head store holds the lock, and
    /// the usual I/O errors otherwise.
    pub async fn open_with_cap(
        path: &Path,
        trust_pin: &KeepTrustPin,
        max_bytes: u64,
    ) -> Result<Self, StorageError> {
        append_log::ensure_parent(path).await?;
        let file_lock = FileLock::acquire(&lock_path_for(path)?)?;
        append_log::open_or_create(path).await?;
        Ok(Self {
            path: path.to_path_buf(),
            lock: Mutex::new(()),
            file_lock: Some(file_lock),
            trust_pin: trust_pin.clone(),
            max_bytes,
            read_only: false,
        })
    }

    /// Opens an existing checkpoint without creating, repairing, or locking it.
    ///
    /// A missing checkpoint reads as empty. Appends validate the head but do
    /// not advance the checkpoint.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] when the path is a symlink or not
    /// a regular file, and the usual I/O errors otherwise.
    pub async fn open_read_only(
        path: &Path,
        trust_pin: &KeepTrustPin,
    ) -> Result<Self, StorageError> {
        Self::open_read_only_with_cap(path, trust_pin, MAX_KEEP_CHECKPOINT_BYTES).await
    }

    /// Opens an existing checkpoint read-only with an explicit byte cap.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] when the path is a symlink or not
    /// a regular file, and the usual I/O errors otherwise.
    pub async fn open_read_only_with_cap(
        path: &Path,
        trust_pin: &KeepTrustPin,
        max_bytes: u64,
    ) -> Result<Self, StorageError> {
        append_log::validate_existing_file(path).await?;
        Ok(Self {
            path: path.to_path_buf(),
            lock: Mutex::new(()),
            file_lock: None,
            trust_pin: trust_pin.clone(),
            max_bytes,
            read_only: true,
        })
    }

    /// Returns the configured byte cap.
    #[must_use]
    pub const fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Returns every stored head in append order.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::MalformedArchive`] for a malformed complete line
    /// or a broken chain, [`StorageError::ResourceLimit`] above the store's
    /// configured byte cap, and Keep verification errors.
    pub async fn heads(&self, vault_id: &str) -> Result<Vec<StoredKeepHead>, StorageError> {
        let _guard = self.lock.lock().await;
        self.read_heads(vault_id).await
    }

    /// Returns the newest stored head.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::heads`].
    pub async fn latest(&self, vault_id: &str) -> Result<Option<StoredKeepHead>, StorageError> {
        let _guard = self.lock.lock().await;
        Ok(self.read_heads(vault_id).await?.pop())
    }

    async fn read_heads(&self, vault_id: &str) -> Result<Vec<StoredKeepHead>, StorageError> {
        let text = append_log::read_complete(&self.path, self.max_bytes).await?;

        let mut parsed = Vec::new();
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let stored: StoredKeepHead =
                serde_json::from_str(line).map_err(|_| StorageError::MalformedArchive)?;
            stored.validate(&self.trust_pin)?;
            if stored.head.vault_id() != vault_id {
                continue;
            }
            parsed.push(stored);
        }
        replay_heads(&parsed, &self.trust_pin)?;
        // Older writers could persist an exact replay; normalize it so the
        // returned chain has one entry per version.
        parsed.dedup_by(|later, earlier| {
            later.head.head_seq() == earlier.head.head_seq() && later.cid == earlier.cid
        });
        Ok(parsed)
    }

    async fn repair_partial_line(&self) -> Result<(), StorageError> {
        append_log::repair_partial_line(&self.path, self.max_bytes).await
    }

    async fn current_len(&self) -> Result<u64, StorageError> {
        match tokio::fs::metadata(&self.path).await {
            Ok(metadata) => Ok(metadata.len()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(error) => Err(error.into()),
        }
    }
}

fn validate_appended_head(
    existing: &[StoredKeepHead],
    candidate: &StoredKeepHead,
    trust_pin: &KeepTrustPin,
) -> Result<(), KeepError> {
    if let Some(tail) = existing.last()
        && tail.head.head_seq() == candidate.head.head_seq()
    {
        return if tail.cid == candidate.cid {
            Ok(())
        } else {
            Err(KeepError::HeadEquivocation)
        };
    }
    let mut heads: Vec<KeepHead> = existing.iter().map(|stored| stored.head.clone()).collect();
    heads.push(candidate.head.clone());
    let pins = chain_pins(trust_pin, &heads)?;
    replay_chain(&heads, &pins, &KeepHistoryLimits::default())?;
    Ok(())
}

/// Derives the recovery pin for one head from the store's fixed trust identity.
///
/// A checkpoint may span a recovery-key re-split, so each line is verified
/// under the pin its own signed `pkRecovery` names. Vault, repository, and
/// principal device remain bound to the store pin.
fn pin_for_head(trust_pin: &KeepTrustPin, head: &KeepHead) -> Result<KeepTrustPin, KeepError> {
    let pk = XWingPublicKey::try_from(head.pk_recovery().as_slice())
        .map_err(|_| KeepError::InvalidPublicKey)?;
    KeepTrustPin::new(
        trust_pin.repository_did(),
        trust_pin.vault_id(),
        &pk,
        trust_pin.principal_device_did_key(),
    )
}

fn chain_pins(
    trust_pin: &KeepTrustPin,
    heads: &[KeepHead],
) -> Result<Vec<KeepTrustPin>, KeepError> {
    heads
        .iter()
        .map(|head| pin_for_head(trust_pin, head))
        .collect()
}

/// Replays a head chain, accepting a recovery-key re-split transition.
fn replay_chain<'a>(
    heads: &'a [KeepHead],
    pins: &'a [KeepTrustPin],
    limits: &KeepHistoryLimits,
) -> Result<Option<VerifiedKeepHead<'a>>, KeepError> {
    if heads.len() != pins.len() {
        return Err(KeepError::InvalidHistory);
    }
    let mut previous: Option<VerifiedKeepHead<'a>> = None;
    for (head, pin) in heads.iter().zip(pins) {
        let Some(verified) = &previous else {
            previous = Some(head.verified_with_limits(pin, limits)?);
            continue;
        };
        if head.head_seq() < verified.head_seq() {
            return Err(KeepError::HeadRollback);
        }
        if head.head_seq() == verified.head_seq() {
            if head.record_cid()? != verified.head().record_cid()? {
                return Err(KeepError::HeadEquivocation);
            }
            continue;
        }
        previous = Some(if head.pk_recovery() == verified.head().pk_recovery() {
            head.verified_successor_with_limits(pin, verified, limits)?
        } else {
            head.verified_resplit_successor_with_limits(pin, verified, limits)?
        });
    }
    Ok(previous)
}

fn replay_heads(parsed: &[StoredKeepHead], trust_pin: &KeepTrustPin) -> Result<(), StorageError> {
    let heads: Vec<KeepHead> = parsed.iter().map(|stored| stored.head.clone()).collect();
    if heads.is_empty() {
        return Ok(());
    }
    let pins = chain_pins(trust_pin, &heads)?;
    replay_chain(&heads, &pins, &KeepHistoryLimits::default())?;
    Ok(())
}

#[async_trait]
impl KeepHeadStore for FileKeepHeadStore {
    async fn append(&self, head: &StoredKeepHead) -> Result<(), StorageError> {
        let _guard = self.lock.lock().await;
        head.validate(&self.trust_pin)?;
        if self.read_only {
            // A read-only load may observe a newer verified head. Do not
            // advance the local checkpoint, but keep the verified state usable.
            return Ok(());
        }
        self.repair_partial_line().await?;
        let existing = self.read_heads(head.head.vault_id()).await?;
        if existing.last().is_some_and(|tail| {
            tail.head.head_seq() == head.head.head_seq() && tail.cid == head.cid
        }) {
            return Ok(());
        }
        validate_appended_head(&existing, head, &self.trust_pin)?;

        let mut line = serde_json::to_vec(head)?;
        line.push(b'\n');
        let projected = self
            .current_len()
            .await?
            .saturating_add(u64::try_from(line.len()).unwrap_or(u64::MAX));
        if projected > self.max_bytes {
            return Err(StorageError::ResourceLimit);
        }
        append_log::append_line(&self.path, &line, self.max_bytes).await
    }

    async fn latest(&self, vault_id: &str) -> Result<Option<StoredKeepHead>, StorageError> {
        FileKeepHeadStore::latest(self, vault_id).await
    }

    async fn chain(&self, vault_id: &str) -> Result<Vec<StoredKeepHead>, StorageError> {
        FileKeepHeadStore::heads(self, vault_id).await
    }
}

/// A verified Keep index and its ATProto record CID.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StoredKeepIndex {
    index: KeepIndex,
    cid: String,
}

impl StoredKeepIndex {
    /// Verifies an index against the pin and the verified head.
    ///
    /// # Errors
    ///
    /// Returns a Keep verification or encoding error.
    pub fn new(
        index: KeepIndex,
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
    ) -> Result<Self, KeepError> {
        index.verify(trust_pin, head)?;
        let cid = index.record_cid()?.to_string();
        Ok(Self { index, cid })
    }

    /// Verifies an index against the pin, the verified head, and an external
    /// CID.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::InvalidCid`] when `cid` does not match, or the
    /// errors from [`Self::new`].
    pub fn from_parts(
        index: KeepIndex,
        cid: impl Into<String>,
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
    ) -> Result<Self, KeepError> {
        let stored = Self::new(index, trust_pin, head)?;
        let cid = cid.into();
        if cid != stored.cid {
            return Err(KeepError::InvalidCid);
        }
        Ok(stored)
    }

    /// Returns the index.
    #[must_use]
    pub fn index(&self) -> &KeepIndex {
        &self.index
    }

    /// Returns the record CID.
    #[must_use]
    pub fn cid(&self) -> &str {
        &self.cid
    }

    /// Returns the index as a checkpoint view.
    #[must_use]
    pub fn checkpoint(&self) -> KeepIndexCheckpoint {
        KeepIndexCheckpoint::new(self.index.index_seq(), self.cid.clone(), self.index.epoch())
    }

    /// Verifies the stored record's CID and signature under `head`.
    ///
    /// Call this on any value returned through the [`KeepIndexStore`] trait:
    /// deserialization alone is not proof.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Keep`] for a CID or signature mismatch.
    pub fn verify(
        &self,
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
    ) -> Result<(), StorageError> {
        self.validate(trust_pin, head)
    }

    fn validate(
        &self,
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
    ) -> Result<(), StorageError> {
        if self.cid != self.index.record_cid()?.to_string() {
            return Err(KeepError::InvalidCid.into());
        }
        self.index.verify(trust_pin, head)?;
        Ok(())
    }
}

/// Persistence seam for local Keep index checkpoints.
///
/// Every read and append carries the verified head so each complete line's
/// signature and Record CID can be checked, not only the tip.
#[async_trait]
pub trait KeepIndexStore: Send + Sync {
    /// Appends a verified index after checking the actual log tail.
    async fn append(
        &self,
        index: &StoredKeepIndex,
        head: &VerifiedKeepHead<'_>,
    ) -> Result<(), StorageError>;

    /// Returns the newest stored index for `vault_id`.
    async fn latest(
        &self,
        vault_id: &str,
        head: &VerifiedKeepHead<'_>,
    ) -> Result<Option<StoredKeepIndex>, StorageError>;
}

/// A local newline-delimited JSON Keep index checkpoint.
#[derive(Debug)]
pub struct FileKeepIndexStore {
    path: PathBuf,
    lock: Mutex<()>,
    // Held for the lifetime of the store; dropping it releases the lock.
    #[allow(dead_code)]
    file_lock: Option<FileLock>,
    trust_pin: KeepTrustPin,
    max_bytes: u64,
    read_only: bool,
}

impl FileKeepIndexStore {
    /// Opens or creates a checkpoint at `path` with the default byte cap.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] for a symlink or non-file,
    /// [`StorageError::Conflict`] when another index store holds
    /// `<path>.lock`, and the usual I/O errors otherwise.
    pub async fn open(path: &Path, trust_pin: &KeepTrustPin) -> Result<Self, StorageError> {
        Self::open_with_cap(path, trust_pin, MAX_KEEP_CHECKPOINT_BYTES).await
    }

    /// Opens or creates a checkpoint at `path` with an explicit byte cap.
    ///
    /// The store holds an exclusive interprocess [`FileLock`] on `<path>.lock`
    /// for its whole lifetime.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] for a symlink or non-file,
    /// [`StorageError::Conflict`] when another index store holds the lock, and
    /// the usual I/O errors otherwise.
    pub async fn open_with_cap(
        path: &Path,
        trust_pin: &KeepTrustPin,
        max_bytes: u64,
    ) -> Result<Self, StorageError> {
        append_log::ensure_parent(path).await?;
        let file_lock = FileLock::acquire(&lock_path_for(path)?)?;
        append_log::open_or_create(path).await?;
        Ok(Self {
            path: path.to_path_buf(),
            lock: Mutex::new(()),
            file_lock: Some(file_lock),
            trust_pin: trust_pin.clone(),
            max_bytes,
            read_only: false,
        })
    }

    /// Opens an existing index checkpoint without creating, repairing, or
    /// locking it.
    ///
    /// A missing checkpoint reads as empty. Appends validate the index but do
    /// not advance the checkpoint.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] when the path is a symlink or not
    /// a regular file, and the usual I/O errors otherwise.
    pub async fn open_read_only(
        path: &Path,
        trust_pin: &KeepTrustPin,
    ) -> Result<Self, StorageError> {
        Self::open_read_only_with_cap(path, trust_pin, MAX_KEEP_CHECKPOINT_BYTES).await
    }

    /// Opens an existing index checkpoint read-only with an explicit byte cap.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] when the path is a symlink or not
    /// a regular file, and the usual I/O errors otherwise.
    pub async fn open_read_only_with_cap(
        path: &Path,
        trust_pin: &KeepTrustPin,
        max_bytes: u64,
    ) -> Result<Self, StorageError> {
        append_log::validate_existing_file(path).await?;
        Ok(Self {
            path: path.to_path_buf(),
            lock: Mutex::new(()),
            file_lock: None,
            trust_pin: trust_pin.clone(),
            max_bytes,
            read_only: true,
        })
    }

    /// Returns the configured byte cap.
    #[must_use]
    pub const fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Returns the newest stored index for `vault_id`.
    ///
    /// # Errors
    ///
    /// Returns the same errors as the trait implementation.
    pub async fn latest(
        &self,
        vault_id: &str,
        head: &VerifiedKeepHead<'_>,
    ) -> Result<Option<StoredKeepIndex>, StorageError> {
        let _guard = self.lock.lock().await;
        Ok(self.read_indexes(vault_id, head).await?.pop())
    }

    async fn read_indexes(
        &self,
        vault_id: &str,
        head: &VerifiedKeepHead<'_>,
    ) -> Result<Vec<StoredKeepIndex>, StorageError> {
        let text = append_log::read_complete(&self.path, self.max_bytes).await?;

        let mut indexes: Vec<StoredKeepIndex> = Vec::new();
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let stored: StoredKeepIndex =
                serde_json::from_str(line).map_err(|_| StorageError::MalformedArchive)?;
            stored.validate(&self.trust_pin, head)?;
            if stored.index.vault_id() != vault_id {
                continue;
            }
            if let Some(previous) = indexes.last() {
                check_index_continuity(previous, &stored)?;
            }
            indexes.push(stored);
        }
        Ok(indexes)
    }

    async fn repair_partial_line(&self) -> Result<(), StorageError> {
        append_log::repair_partial_line(&self.path, self.max_bytes).await
    }
}

fn check_index_continuity(
    previous: &StoredKeepIndex,
    next: &StoredKeepIndex,
) -> Result<(), KeepError> {
    let previous_seq = previous.index.index_seq();
    let next_seq = next.index.index_seq();
    if next_seq < previous_seq {
        return Err(KeepError::IndexRollback);
    }
    if next_seq == previous_seq {
        if next.cid != previous.cid {
            return Err(KeepError::IndexEquivocation);
        }
        return Ok(());
    }
    if previous_seq.checked_add(1) != Some(next_seq) {
        return Err(KeepError::IndexSequence);
    }
    if next.index.epoch() < previous.index.epoch() {
        return Err(KeepError::EpochRegression);
    }
    Ok(())
}

#[async_trait]
impl KeepIndexStore for FileKeepIndexStore {
    async fn append(
        &self,
        index: &StoredKeepIndex,
        head: &VerifiedKeepHead<'_>,
    ) -> Result<(), StorageError> {
        let _guard = self.lock.lock().await;
        index.validate(&self.trust_pin, head)?;
        if self.read_only {
            // A read-only load may observe a newer verified index. Do not
            // advance the local checkpoint, but keep the verified state usable.
            return Ok(());
        }
        self.repair_partial_line().await?;
        let existing = self.read_indexes(index.index.vault_id(), head).await?;
        if let Some(tail) = existing.last() {
            if tail.index.index_seq() == index.index.index_seq() {
                if tail.cid == index.cid {
                    return Ok(());
                }
                return Err(KeepError::IndexEquivocation.into());
            }
            check_index_continuity(tail, index)?;
        }
        let mut line = serde_json::to_vec(index)?;
        line.push(b'\n');
        append_log::append_line(&self.path, &line, self.max_bytes).await
    }

    async fn latest(
        &self,
        vault_id: &str,
        head: &VerifiedKeepHead<'_>,
    ) -> Result<Option<StoredKeepIndex>, StorageError> {
        FileKeepIndexStore::latest(self, vault_id, head).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keytog_core::castle::{DeviceSigningKey, DeviceWrapKey};
    use keytog_core::container::VaultId;
    use keytog_core::keep::{
        KEEP_BLOB_LEN, KEEP_BLOB_MIME, KeepDevice, KeepGenesis, KeepHead, KeepId, KeepIndex,
        KeepTrustPin,
    };
    use keytog_core::keys::{EpochKey, ObjectDek};
    use keytog_core::wire::BlobRef;

    struct TestDir(std::path::PathBuf);

    impl TestDir {
        fn new() -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "keytog-keep-checkpoint-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).expect("test dir");
            Self(path)
        }

        fn path(&self, name: &str) -> std::path::PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn fixture() -> (KeepTrustPin, KeepHead, EpochKey, DeviceSigningKey) {
        let principal = DeviceSigningKey::from_seed(&[3; 32]).expect("signing");
        let device = KeepDevice::new(
            KeepId::from_bytes([3; 16]),
            &principal.public_key(),
            &DeviceWrapKey::from_seed(&[103; 32]).public_key(),
            1,
        );
        let plan = KeepGenesis::generate(
            "did:plc:abcdefghijklmnopqrstuvwx",
            VaultId::new([0x11; 16]),
            &principal,
            vec![device],
        )
        .expect("genesis");
        let epoch_key = EpochKey::from_bytes(1, *plan.epoch_key().expose_secret());
        (
            plan.pin().clone(),
            plan.head().clone(),
            epoch_key,
            principal,
        )
    }

    fn stored_index(
        pin: &KeepTrustPin,
        head: &KeepHead,
        epoch_key: &EpochKey,
        principal: &DeviceSigningKey,
        seq: u64,
    ) -> StoredKeepIndex {
        let verified = head.verified(pin).expect("verified");
        let bytes = vec![1u8; usize::try_from(KEEP_BLOB_LEN).expect("len")];
        let blob = BlobRef {
            cid: atproto_dasl::compute_raw_cid(&bytes).to_string(),
            mime_type: KEEP_BLOB_MIME.to_string(),
            size: KEEP_BLOB_LEN,
        };
        let index = KeepIndex::seal(
            pin,
            &verified,
            principal,
            seq,
            epoch_key,
            &ObjectDek::from_bytes([9; 32]),
            vec![blob],
        )
        .expect("index");
        StoredKeepIndex::new(index, pin, &verified).expect("stored index")
    }

    #[tokio::test]
    async fn read_only_open_reads_empty_without_creating_or_locking() {
        let (pin, head, epoch_key, principal) = fixture();
        let dir = TestDir::new();
        let head_path = dir.path("heads.jsonl");
        let index_path = dir.path("index.jsonl");
        let head_store = FileKeepHeadStore::open_read_only(&head_path, &pin)
            .await
            .expect("read-only head open");
        let index_store = FileKeepIndexStore::open_read_only(&index_path, &pin)
            .await
            .expect("read-only index open");
        assert!(
            head_store
                .latest(pin.vault_id_text())
                .await
                .expect("latest")
                .is_none()
        );
        let stored = StoredKeepHead::new(head.clone(), &pin).expect("stored head");
        head_store
            .append(&stored)
            .await
            .expect("read-only head append is ignored");
        let verified = head.verified(&pin).expect("verified head");
        index_store
            .append(
                &stored_index(&pin, &head, &epoch_key, &principal, 1),
                &verified,
            )
            .await
            .expect("read-only index append is ignored");
        for path in [&head_path, &index_path] {
            assert!(!path.exists(), "read-only open created {path:?}");
            assert!(
                !lock_path_for(path).expect("lock path").exists(),
                "read-only open created the lock for {path:?}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn open_refuses_a_symlink() {
        let (pin, ..) = fixture();
        let dir = TestDir::new();
        let real = dir.path("real.jsonl");
        std::fs::write(&real, b"").expect("real file");
        let link = dir.path("link.jsonl");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        assert!(matches!(
            FileKeepHeadStore::open(&link, &pin).await,
            Err(StorageError::InvalidPath)
        ));
        assert!(matches!(
            FileKeepIndexStore::open(&link, &pin).await,
            Err(StorageError::InvalidPath)
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn created_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let (pin, ..) = fixture();
        let dir = TestDir::new();
        let head_path = dir.path("heads.jsonl");
        let index_path = dir.path("index.jsonl");
        FileKeepHeadStore::open(&head_path, &pin)
            .await
            .expect("head store");
        FileKeepIndexStore::open(&index_path, &pin)
            .await
            .expect("index store");
        for path in [&head_path, &index_path] {
            let mode = std::fs::metadata(path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{path:?} must be owner-only");
        }
    }

    #[tokio::test]
    async fn the_byte_cap_is_configurable_and_fails_closed() {
        let (pin, head, ..) = fixture();
        let dir = TestDir::new();
        let store = FileKeepHeadStore::open_with_cap(&dir.path("heads.jsonl"), &pin, 32)
            .await
            .expect("store");
        assert_eq!(store.max_bytes(), 32);
        let stored = StoredKeepHead::new(head, &pin).expect("stored head");
        assert!(matches!(
            store.append(&stored).await,
            Err(StorageError::ResourceLimit)
        ));
    }

    #[tokio::test]
    async fn a_torn_index_tail_is_ignored_and_repaired() {
        let (pin, head, epoch_key, principal) = fixture();
        let dir = TestDir::new();
        let path = dir.path("index.jsonl");
        let store = FileKeepIndexStore::open(&path, &pin).await.expect("store");
        let first = stored_index(&pin, &head, &epoch_key, &principal, 1);
        store
            .append(&first, &head.verified(&pin).expect("head"))
            .await
            .expect("append");
        // A crash can split a multi-byte code point in the trailing line.
        let mut bytes = std::fs::read(&path).expect("read");
        bytes.extend_from_slice(&[0xF0, 0x9F, 0x92]);
        std::fs::write(&path, &bytes).expect("torn write");
        let latest = store
            .latest(pin.vault_id_text(), &head.verified(&pin).expect("head"))
            .await
            .expect("read")
            .expect("index");
        assert_eq!(latest.index().index_seq(), 1);
        // The next append repairs the torn tail before writing.
        let second = stored_index(&pin, &head, &epoch_key, &principal, 2);
        store
            .append(&second, &head.verified(&pin).expect("head"))
            .await
            .expect("append");
        let text = std::fs::read_to_string(&path).expect("text");
        assert!(text.ends_with('\n'));
        assert_eq!(text.lines().count(), 2);
    }

    #[tokio::test]
    async fn a_mid_file_corrupt_index_line_fails_closed() {
        let (pin, head, epoch_key, principal) = fixture();
        let dir = TestDir::new();
        let path = dir.path("index.jsonl");
        let store = FileKeepIndexStore::open(&path, &pin).await.expect("store");
        let verified = head.verified(&pin).expect("head");
        store
            .append(
                &stored_index(&pin, &head, &epoch_key, &principal, 1),
                &verified,
            )
            .await
            .expect("first");
        store
            .append(
                &stored_index(&pin, &head, &epoch_key, &principal, 2),
                &verified,
            )
            .await
            .expect("second");
        let text = std::fs::read_to_string(&path).expect("text");
        let mut lines: Vec<&str> = text.lines().collect();
        lines[0] = "not json";
        std::fs::write(&path, lines.join("\n") + "\n").expect("corrupt");
        assert!(matches!(
            store.latest(pin.vault_id_text(), &verified).await,
            Err(StorageError::MalformedArchive)
        ));
    }

    #[tokio::test]
    async fn a_forged_head_is_rejected_on_append() {
        let (pin, head, ..) = fixture();
        let dir = TestDir::new();
        let store = FileKeepHeadStore::open(&dir.path("heads.jsonl"), &pin)
            .await
            .expect("store");
        let stored = StoredKeepHead::new(head, &pin).expect("stored head");
        let mut value = serde_json::to_value(&stored).expect("json");
        value["head"]["devices"][0]["deviceId"] =
            serde_json::json!(KeepId::from_bytes([9; 16]).to_text());
        let mut forged: StoredKeepHead = serde_json::from_value(value).expect("forged");
        forged.cid = forged.head.record_cid().expect("cid").to_string();
        assert!(store.append(&forged).await.is_err());
    }

    #[tokio::test]
    async fn a_checkpoint_sync_failure_propagates() {
        let (pin, head, ..) = fixture();
        let dir = TestDir::new();
        let store = FileKeepHeadStore::open(&dir.path("heads.jsonl"), &pin)
            .await
            .expect("store");
        let stored = StoredKeepHead::new(head, &pin).expect("stored head");
        crate::append_log::set_sync_failure(true);
        let result = store.append(&stored).await;
        crate::append_log::set_sync_failure(false);
        assert!(matches!(result, Err(StorageError::Io(_))));
    }
}
