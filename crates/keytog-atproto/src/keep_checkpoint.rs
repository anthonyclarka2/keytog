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
    KeepError, KeepHead, KeepHeadCheckpoint, KeepIndex, KeepIndexCheckpoint, KeepTrustPin,
    VerifiedKeepHead,
};
use serde::{Deserialize, Serialize};
use tokio::fs::OpenOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

use crate::anchor_store::{ensure_directory, set_owner_only, sync_directory};
use crate::storage::StorageError;

fn checkpoint_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Maximum bytes read from or written to a local Keep checkpoint.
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
    trust_pin: KeepTrustPin,
}

impl FileKeepHeadStore {
    /// Opens or creates a checkpoint at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] for a symlink or non-file, and the
    /// usual I/O errors otherwise.
    pub async fn open(path: &Path, trust_pin: &KeepTrustPin) -> Result<Self, StorageError> {
        let parent = checkpoint_parent(path);
        ensure_directory(parent).await?;
        match tokio::fs::symlink_metadata(path).await {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return Err(StorageError::InvalidPath);
                }
                set_owner_only(path).await?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut options = OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
                }
                let file = options.open(path).await?;
                file.sync_all().await?;
                sync_directory(parent).await?;
            }
            Err(error) => return Err(error.into()),
        }
        Ok(Self {
            path: path.to_path_buf(),
            lock: Mutex::new(()),
            trust_pin: trust_pin.clone(),
        })
    }

    /// Returns every stored head in append order.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::MalformedArchive`] for a malformed complete line
    /// or a broken chain, [`StorageError::ResourceLimit`] above
    /// [`MAX_KEEP_CHECKPOINT_BYTES`], and Keep verification errors.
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
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            options.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = match options.open(&self.path).await {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        let mut bytes = Vec::new();
        (&mut file)
            .take(MAX_KEEP_CHECKPOINT_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .await?;
        if bytes.len() as u64 > MAX_KEEP_CHECKPOINT_BYTES {
            return Err(StorageError::ResourceLimit);
        }
        // Drop an incomplete trailing line as raw bytes. A torn write can split
        // a multi-byte code point, so UTF-8 must wait until after truncation.
        let complete_len = bytes
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |index| index + 1);
        let text = std::str::from_utf8(&bytes[..complete_len])
            .map_err(|_| StorageError::MalformedArchive)?;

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
        let mut options = OpenOptions::new();
        options.read(true).write(true);
        #[cfg(unix)]
        {
            options.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = match options.open(&self.path).await {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let mut bytes = Vec::new();
        (&mut file)
            .take(MAX_KEEP_CHECKPOINT_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .await?;
        if bytes.len() as u64 > MAX_KEEP_CHECKPOINT_BYTES {
            return Err(StorageError::ResourceLimit);
        }
        if bytes.is_empty() || bytes.last() == Some(&b'\n') {
            return Ok(());
        }
        let complete_len = bytes
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |index| index + 1);
        file.set_len(complete_len as u64).await?;
        file.sync_all().await?;
        sync_directory(checkpoint_parent(&self.path)).await?;
        Ok(())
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
    let Some((tail, prefix)) = existing.split_last() else {
        candidate.head.verified(trust_pin)?;
        return Ok(());
    };
    if tail.head.head_seq() == candidate.head.head_seq() {
        if tail.cid == candidate.cid {
            return Ok(());
        }
        return Err(KeepError::HeadEquivocation);
    }
    let mut previous: Option<VerifiedKeepHead<'_>> = None;
    for entry in prefix.iter().chain(std::iter::once(tail)) {
        previous = Some(match &previous {
            None => entry.head.verified(trust_pin)?,
            Some(verified) => entry.head.verified_successor(trust_pin, verified)?,
        });
    }
    let previous = previous.ok_or(KeepError::InvalidSequence)?;
    candidate.head.verified_successor(trust_pin, &previous)?;
    Ok(())
}

fn replay_heads(parsed: &[StoredKeepHead], trust_pin: &KeepTrustPin) -> Result<(), StorageError> {
    let mut previous: Option<VerifiedKeepHead<'_>> = None;
    for stored in parsed {
        let Some(prev) = previous else {
            previous = Some(stored.head.verified(trust_pin)?);
            continue;
        };
        if stored.head.head_seq() < prev.head_seq() {
            return Err(KeepError::HeadRollback.into());
        }
        if stored.head.head_seq() == prev.head_seq() {
            if stored.cid != prev.head().record_cid()?.to_string() {
                return Err(KeepError::HeadEquivocation.into());
            }
            continue;
        }
        previous = Some(stored.head.verified_successor(trust_pin, &prev)?);
    }
    Ok(())
}

#[async_trait]
impl KeepHeadStore for FileKeepHeadStore {
    async fn append(&self, head: &StoredKeepHead) -> Result<(), StorageError> {
        let _guard = self.lock.lock().await;
        head.validate(&self.trust_pin)?;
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
        if projected > MAX_KEEP_CHECKPOINT_BYTES {
            return Err(StorageError::ResourceLimit);
        }
        let mut options = OpenOptions::new();
        options.append(true);
        #[cfg(unix)]
        {
            options.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = options.open(&self.path).await?;
        file.write_all(&line).await?;
        file.sync_all().await?;
        Ok(())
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
    trust_pin: KeepTrustPin,
}

impl FileKeepIndexStore {
    /// Opens or creates a checkpoint at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] for a symlink or non-file, and the
    /// usual I/O errors otherwise.
    pub async fn open(path: &Path, trust_pin: &KeepTrustPin) -> Result<Self, StorageError> {
        let parent = checkpoint_parent(path);
        ensure_directory(parent).await?;
        match tokio::fs::symlink_metadata(path).await {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return Err(StorageError::InvalidPath);
                }
                set_owner_only(path).await?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut options = OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
                }
                let file = options.open(path).await?;
                file.sync_all().await?;
                sync_directory(parent).await?;
            }
            Err(error) => return Err(error.into()),
        }
        Ok(Self {
            path: path.to_path_buf(),
            lock: Mutex::new(()),
            trust_pin: trust_pin.clone(),
        })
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
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            options.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = match options.open(&self.path).await {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        let mut bytes = Vec::new();
        (&mut file)
            .take(MAX_KEEP_CHECKPOINT_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .await?;
        if bytes.len() as u64 > MAX_KEEP_CHECKPOINT_BYTES {
            return Err(StorageError::ResourceLimit);
        }
        let complete_len = bytes
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |index| index + 1);
        let text = std::str::from_utf8(&bytes[..complete_len])
            .map_err(|_| StorageError::MalformedArchive)?;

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
        let mut options = OpenOptions::new();
        options.read(true).write(true);
        #[cfg(unix)]
        {
            options.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = match options.open(&self.path).await {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let mut bytes = Vec::new();
        (&mut file)
            .take(MAX_KEEP_CHECKPOINT_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .await?;
        if bytes.len() as u64 > MAX_KEEP_CHECKPOINT_BYTES {
            return Err(StorageError::ResourceLimit);
        }
        if bytes.is_empty() || bytes.last() == Some(&b'\n') {
            return Ok(());
        }
        let complete_len = bytes
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |index| index + 1);
        file.set_len(complete_len as u64).await?;
        file.sync_all().await?;
        sync_directory(checkpoint_parent(&self.path)).await?;
        Ok(())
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
        let projected = tokio::fs::metadata(&self.path)
            .await
            .map(|metadata| metadata.len())
            .unwrap_or(0)
            .saturating_add(u64::try_from(line.len()).unwrap_or(u64::MAX));
        if projected > MAX_KEEP_CHECKPOINT_BYTES {
            return Err(StorageError::ResourceLimit);
        }
        let mut options = OpenOptions::new();
        options.append(true);
        #[cfg(unix)]
        {
            options.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = options.open(&self.path).await?;
        file.write_all(&line).await?;
        file.sync_all().await?;
        Ok(())
    }

    async fn latest(
        &self,
        vault_id: &str,
        head: &VerifiedKeepHead<'_>,
    ) -> Result<Option<StoredKeepIndex>, StorageError> {
        FileKeepIndexStore::latest(self, vault_id, head).await
    }
}
