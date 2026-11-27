//! Local Castle head checkpoint.
//!
//! A checkpoint is an append-only newline-delimited JSON log of verified
//! TAK-signed Castle heads and their record CIDs. It is never a PDS record.
//! The repository verifies a head against the pinned TAK before appending it;
//! this store enforces record-CID integrity, monotonic sequence, direct `prev`
//! linkage, and non-decreasing epochs.

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use keytog_core::castle::{CastleError, CastleHead};
use keytog_core::town::TownTrustPin;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::append_log;
use crate::lock::{FileLock, lock_path_for};
use crate::storage::StorageError;

/// Maximum bytes read from the local Castle checkpoint.
pub const MAX_CASTLE_HEAD_LOG_BYTES: u64 = 16 * 1024 * 1024;

/// A verified Castle head and its ATProto record CID.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StoredCastleHead {
    head: CastleHead,
    cid: String,
}

impl StoredCastleHead {
    /// Verifies the head against the pinned TAK, computes its record CID, and
    /// wraps it for storage.
    ///
    /// # Errors
    ///
    /// Returns a Castle verification or encoding error when the head is not
    /// signed by the pinned TAK or cannot be hashed.
    pub fn new(head: CastleHead, trust_pin: &TownTrustPin) -> Result<Self, CastleError> {
        head.verify(trust_pin)?;
        let cid = head.record_cid()?.to_string();
        Ok(Self { head, cid })
    }

    /// Verifies a head against the pinned TAK and an externally supplied CID.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::InvalidCid`] when `cid` is malformed or does not
    /// match the head, or the verification errors from [`CastleHead::verify`].
    pub fn from_parts(
        head: CastleHead,
        cid: impl Into<String>,
        trust_pin: &TownTrustPin,
    ) -> Result<Self, CastleError> {
        head.verify(trust_pin)?;
        let cid = cid.into();
        if cid != head.record_cid()?.to_string() {
            return Err(CastleError::InvalidCid);
        }
        Ok(Self { head, cid })
    }

    /// Returns the head.
    #[must_use]
    pub fn head(&self) -> &CastleHead {
        &self.head
    }

    /// Returns the record CID.
    #[must_use]
    pub fn cid(&self) -> &str {
        &self.cid
    }

    fn validate(&self) -> Result<(), StorageError> {
        if self.cid != self.head.record_cid()?.to_string() {
            return Err(CastleError::InvalidCid.into());
        }
        Ok(())
    }
}

/// Persistence seam for local Castle head checkpoints.
#[async_trait]
pub trait CastleHeadStore: Send + Sync {
    /// Appends a verified head after checking monotonicity.
    async fn append(&self, head: &StoredCastleHead) -> Result<(), StorageError>;

    /// Returns the newest stored head for `vault_id`.
    async fn latest(&self, vault_id: &str) -> Result<Option<StoredCastleHead>, StorageError>;
}

/// A local newline-delimited JSON Castle head checkpoint.
#[derive(Debug)]
pub struct FileCastleHeadStore {
    path: PathBuf,
    lock: Mutex<()>,
    // Held for the lifetime of the store; dropping it releases the lock.
    #[allow(dead_code)]
    file_lock: Option<FileLock>,
    trust_pin: TownTrustPin,
    read_only: bool,
}

impl FileCastleHeadStore {
    /// Opens or creates a checkpoint at `path`.
    ///
    /// The file is created owner-only on Unix, opened with `O_NOFOLLOW`, and
    /// fsynced on append. Every stored head is verified against `trust_pin`
    /// before use. A malformed line fails closed; a torn final line is ignored
    /// on read and repaired before the next append. The store holds an
    /// exclusive interprocess [`FileLock`] on `<path>.lock` for its whole
    /// lifetime.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] when the parent or file is a
    /// symlink, [`StorageError::Conflict`] when another store holds the lock,
    /// and the usual I/O errors otherwise.
    pub async fn open(path: &Path, trust_pin: &TownTrustPin) -> Result<Self, StorageError> {
        append_log::ensure_parent(path).await?;
        let file_lock = FileLock::acquire(&lock_path_for(path)?)?;
        append_log::open_or_create(path).await?;
        Ok(Self {
            path: path.to_path_buf(),
            lock: Mutex::new(()),
            file_lock: Some(file_lock),
            trust_pin: trust_pin.clone(),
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
        trust_pin: &TownTrustPin,
    ) -> Result<Self, StorageError> {
        append_log::validate_existing_file(path).await?;
        Ok(Self {
            path: path.to_path_buf(),
            lock: Mutex::new(()),
            file_lock: None,
            trust_pin: trust_pin.clone(),
            read_only: true,
        })
    }

    /// Returns every stored head in append order for `vault_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::MalformedArchive`] for a malformed line or a
    /// broken CID/sequence link, [`StorageError::ResourceLimit`] above
    /// [`MAX_CASTLE_HEAD_LOG_BYTES`], and Castle sequence errors for rollback,
    /// equivocation, or an epoch regression.
    pub async fn heads(&self, vault_id: &str) -> Result<Vec<StoredCastleHead>, StorageError> {
        let text = append_log::read_complete(&self.path, MAX_CASTLE_HEAD_LOG_BYTES).await?;
        let mut heads: Vec<StoredCastleHead> = Vec::new();
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let stored: StoredCastleHead =
                serde_json::from_str(line).map_err(|_| StorageError::MalformedArchive)?;
            stored.validate()?;
            stored.head.verify(&self.trust_pin)?;
            if stored.head.vault_id() != vault_id {
                continue;
            }
            if let Some(previous) = heads.last() {
                check_successor(previous, &stored)?;
            }
            heads.push(stored);
        }
        Ok(heads)
    }

    /// Returns the newest stored head for `vault_id`.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::heads`].
    pub async fn latest(&self, vault_id: &str) -> Result<Option<StoredCastleHead>, StorageError> {
        Ok(self.heads(vault_id).await?.pop())
    }

    async fn repair_partial_line(&self) -> Result<(), StorageError> {
        append_log::repair_partial_line(&self.path, MAX_CASTLE_HEAD_LOG_BYTES).await
    }
}

fn check_successor(
    previous: &StoredCastleHead,
    next: &StoredCastleHead,
) -> Result<(), StorageError> {
    let previous_seq = previous.head.head_seq();
    let next_seq = next.head.head_seq();
    if next_seq < previous_seq {
        return Err(CastleError::HeadRollback.into());
    }
    if next_seq == previous_seq {
        if next.cid != previous.cid {
            return Err(CastleError::HeadEquivocation.into());
        }
        return Ok(());
    }
    if previous_seq.checked_add(1) != Some(next_seq) {
        return Err(CastleError::SequenceGap.into());
    }
    if next.head.prev() != Some(previous.cid.as_str()) {
        return Err(CastleError::PrevMismatch.into());
    }
    if next.head.epoch() < previous.head.epoch() {
        return Err(CastleError::EpochRegression.into());
    }
    Ok(())
}

#[async_trait]
impl CastleHeadStore for FileCastleHeadStore {
    async fn append(&self, head: &StoredCastleHead) -> Result<(), StorageError> {
        let _guard = self.lock.lock().await;
        head.validate()?;
        head.head.verify(&self.trust_pin)?;
        if self.read_only {
            // A read-only load may observe a newer verified head. Do not
            // advance the local checkpoint, but keep the verified state usable.
            return Ok(());
        }
        self.repair_partial_line().await?;
        if let Some(previous) = self.latest(head.head.vault_id()).await? {
            check_successor(&previous, head)?;
            if previous.cid == head.cid {
                return Ok(());
            }
        }
        let mut line = serde_json::to_vec(head)?;
        line.push(b'\n');
        append_log::append_line(&self.path, &line, MAX_CASTLE_HEAD_LOG_BYTES).await
    }

    async fn latest(&self, vault_id: &str) -> Result<Option<StoredCastleHead>, StorageError> {
        FileCastleHeadStore::latest(self, vault_id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keytog_core::castle::{
        CastleDevice, CastleId, CastleMember, DeviceSigningKey, DeviceWrapKey, Puk,
    };
    use keytog_core::container::VaultId;
    use keytog_core::town::{TakSigningKey, TownTrustPin};
    use std::sync::atomic::{AtomicU64, Ordering};

    const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!(
                "keytog-checkpoint-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            )))
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct Castle {
        pin: TownTrustPin,
        tak: TakSigningKey,
        head: CastleHead,
        principal: CastleMember,
        next: CastleMember,
        next_device: CastleDevice,
    }

    fn castle() -> Castle {
        let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
        let pin =
            TownTrustPin::new(REPOSITORY, VaultId::new([0x11; 16]), &tak.did_key()).expect("pin");
        let puk = Puk::from_seed(&[2u8; 32]);
        let principal = CastleMember::new(
            CastleId::from_bytes([1u8; 16]),
            CastleId::from_bytes([2u8; 16]),
            &puk.public_key(),
            1,
            1,
        );
        let signing = DeviceSigningKey::from_seed(&[3u8; 32]).expect("signing");
        let device = CastleDevice::new(
            CastleId::from_bytes([3u8; 16]),
            principal.member_id(),
            &signing.public_key(),
            &DeviceWrapKey::from_seed(&[103u8; 32]).public_key(),
            1,
        );
        let head =
            CastleHead::genesis(&pin, &tak, principal.clone(), vec![device]).expect("genesis");

        let next_puk = Puk::from_seed(&[4u8; 32]);
        let next = CastleMember::new(
            CastleId::from_bytes([4u8; 16]),
            CastleId::from_bytes([5u8; 16]),
            &next_puk.public_key(),
            1,
            2,
        );
        let next_signing = DeviceSigningKey::from_seed(&[6u8; 32]).expect("signing");
        let next_device = CastleDevice::new(
            CastleId::from_bytes([6u8; 16]),
            next.member_id(),
            &next_signing.public_key(),
            &DeviceWrapKey::from_seed(&[106u8; 32]).public_key(),
            2,
        );
        Castle {
            pin,
            tak,
            head,
            principal,
            next,
            next_device,
        }
    }

    fn stored(castle: &Castle, head: CastleHead) -> StoredCastleHead {
        StoredCastleHead::new(head, &castle.pin).expect("stored head")
    }

    fn vault_text(castle: &Castle) -> &str {
        castle.pin.vault_id_text()
    }

    fn successor(castle: &Castle) -> CastleHead {
        castle
            .head
            .add_member(
                &castle.pin,
                &castle.tak,
                castle.next.clone(),
                vec![castle.next_device.clone()],
            )
            .expect("successor")
    }

    #[tokio::test]
    async fn read_only_open_reads_empty_without_creating_or_locking() {
        let dir = TestDir::new();
        let path = dir.0.join("castle-heads.jsonl");
        let castle = castle();
        let store = FileCastleHeadStore::open_read_only(&path, &castle.pin)
            .await
            .expect("read-only open");
        assert!(
            store
                .latest(vault_text(&castle))
                .await
                .expect("latest")
                .is_none()
        );
        let head = stored(&castle, castle.head.clone());
        store
            .append(&head)
            .await
            .expect("read-only append is ignored");
        assert!(!path.exists(), "read-only open created the checkpoint");
        assert!(
            !path
                .with_file_name(format!(
                    "{}.lock",
                    path.file_name().expect("file name").to_string_lossy()
                ))
                .exists(),
            "read-only open created the lock"
        );
    }

    #[tokio::test]
    async fn reopen_preserves_the_latest_head() {
        let dir = TestDir::new();
        let path = dir.0.join("castle-heads.jsonl");
        let castle = castle();
        let head = stored(&castle, castle.head.clone());
        let store = FileCastleHeadStore::open(&path, &castle.pin)
            .await
            .expect("open");
        store.append(&head).await.expect("append");
        drop(store);

        let store = FileCastleHeadStore::open(&path, &castle.pin)
            .await
            .expect("reopen");
        let latest = store
            .latest(vault_text(&castle))
            .await
            .expect("latest")
            .expect("head");
        assert_eq!(latest.cid(), head.cid());
        assert_eq!(latest.head().head_seq(), head.head().head_seq());
    }

    #[tokio::test]
    async fn torn_final_line_is_ignored_and_repaired() {
        let dir = TestDir::new();
        let path = dir.0.join("castle-heads.jsonl");
        let castle = castle();
        let head = stored(&castle, castle.head.clone());
        let store = FileCastleHeadStore::open(&path, &castle.pin)
            .await
            .expect("open");
        store.append(&head).await.expect("append");
        drop(store);

        let mut file = tokio::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .await
            .expect("open torn");
        tokio::io::AsyncWriteExt::write_all(&mut file, b"{\"head\":")
            .await
            .expect("write torn");
        tokio::io::AsyncWriteExt::flush(&mut file)
            .await
            .expect("flush torn");
        drop(file);

        let store = FileCastleHeadStore::open(&path, &castle.pin)
            .await
            .expect("reopen");
        let latest = store
            .latest(vault_text(&castle))
            .await
            .expect("latest")
            .expect("head");
        assert_eq!(latest.cid(), head.cid());

        store
            .append(&stored(&castle, successor(&castle)))
            .await
            .expect("append after repair");
        let text = tokio::fs::read_to_string(&path).await.expect("read");
        assert!(text.ends_with('\n'));
        assert_eq!(
            store.heads(vault_text(&castle)).await.expect("heads").len(),
            2
        );
    }

    #[tokio::test]
    async fn a_torn_multi_byte_tail_still_reads() {
        let dir = TestDir::new();
        let path = dir.0.join("castle-heads.jsonl");
        let castle = castle();
        let head = stored(&castle, castle.head.clone());
        let store = FileCastleHeadStore::open(&path, &castle.pin)
            .await
            .expect("open");
        store.append(&head).await.expect("append");
        drop(store);

        let mut file = tokio::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .await
            .expect("open torn");
        tokio::io::AsyncWriteExt::write_all(&mut file, &[0xF0, 0x9F, 0x92])
            .await
            .expect("write torn");
        tokio::io::AsyncWriteExt::flush(&mut file)
            .await
            .expect("flush torn");
        drop(file);

        let store = FileCastleHeadStore::open(&path, &castle.pin)
            .await
            .expect("reopen");
        assert_eq!(
            store
                .heads(vault_text(&castle))
                .await
                .expect("a torn code point must not fail the read")
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn append_rejects_a_deserialized_forged_head() {
        let dir = TestDir::new();
        let path = dir.0.join("castle-heads.jsonl");
        let castle = castle();
        let store = FileCastleHeadStore::open(&path, &castle.pin)
            .await
            .expect("open");
        let mut value = serde_json::to_value(&castle.head).expect("head value");
        value["signatures"] = serde_json::json!([]);
        let forged: CastleHead = serde_json::from_value(value).expect("forged head");
        let cid = forged.record_cid().expect("cid");
        let stored: StoredCastleHead = serde_json::from_value(serde_json::json!({
            "head": forged,
            "cid": cid.to_string(),
        }))
        .expect("stored head");
        assert!(matches!(
            store.append(&stored).await,
            Err(StorageError::Castle(CastleError::MissingSignatures))
        ));
    }

    #[tokio::test]
    async fn equal_sequence_requires_equal_cid() {
        let dir = TestDir::new();
        let path = dir.0.join("castle-heads.jsonl");
        let castle = castle();
        let head = stored(&castle, castle.head.clone());
        let store = FileCastleHeadStore::open(&path, &castle.pin)
            .await
            .expect("open");
        store.append(&head).await.expect("first");
        store.append(&head).await.expect("idempotent");
        assert_eq!(
            store.heads(vault_text(&castle)).await.expect("heads").len(),
            1
        );

        let fork = stored(
            &castle,
            CastleHead::genesis(
                &castle.pin,
                &castle.tak,
                castle.principal.clone(),
                vec![CastleDevice::new(
                    CastleId::from_bytes([9u8; 16]),
                    castle.principal.member_id(),
                    &DeviceSigningKey::from_seed(&[9u8; 32])
                        .expect("signing")
                        .public_key(),
                    &DeviceWrapKey::from_seed(&[109u8; 32]).public_key(),
                    1,
                )],
            )
            .expect("fork"),
        );
        assert!(matches!(
            store.append(&fork).await,
            Err(StorageError::Castle(CastleError::HeadEquivocation))
        ));
    }

    #[tokio::test]
    async fn direct_successors_require_prev_and_contiguous_sequence() {
        let dir = TestDir::new();
        let path = dir.0.join("castle-heads.jsonl");
        let castle = castle();
        let store = FileCastleHeadStore::open(&path, &castle.pin)
            .await
            .expect("open");
        store
            .append(&stored(&castle, castle.head.clone()))
            .await
            .expect("genesis");
        let head2 = successor(&castle);
        let head3 = head2
            .add_member(
                &castle.pin,
                &castle.tak,
                CastleMember::new(
                    CastleId::from_bytes([7u8; 16]),
                    CastleId::from_bytes([8u8; 16]),
                    &Puk::from_seed(&[8u8; 32]).public_key(),
                    1,
                    3,
                ),
                vec![CastleDevice::new(
                    CastleId::from_bytes([10u8; 16]),
                    CastleId::from_bytes([7u8; 16]),
                    &DeviceSigningKey::from_seed(&[10u8; 32])
                        .expect("signing")
                        .public_key(),
                    &DeviceWrapKey::from_seed(&[110u8; 32]).public_key(),
                    3,
                )],
            )
            .expect("head3");
        assert!(matches!(
            store.append(&stored(&castle, head3.clone())).await,
            Err(StorageError::Castle(CastleError::SequenceGap))
        ));
        // A different genesis has the same sequence but the wrong prev for the
        // stored head, so its successor cannot be appended.
        let fork_genesis = CastleHead::genesis(
            &castle.pin,
            &castle.tak,
            castle.principal.clone(),
            vec![CastleDevice::new(
                CastleId::from_bytes([9u8; 16]),
                castle.principal.member_id(),
                &DeviceSigningKey::from_seed(&[9u8; 32])
                    .expect("signing")
                    .public_key(),
                &DeviceWrapKey::from_seed(&[109u8; 32]).public_key(),
                1,
            )],
        )
        .expect("fork genesis");
        let fork_head2 = fork_genesis
            .add_member(
                &castle.pin,
                &castle.tak,
                castle.next.clone(),
                vec![castle.next_device.clone()],
            )
            .expect("fork head2");
        assert!(matches!(
            store.append(&stored(&castle, fork_head2)).await,
            Err(StorageError::Castle(CastleError::PrevMismatch))
        ));

        store.append(&stored(&castle, head2)).await.expect("head2");
        store.append(&stored(&castle, head3)).await.expect("head3");
    }

    #[tokio::test]
    async fn invalid_epoch_and_malformed_lines_fail_closed() {
        let dir = TestDir::new();
        let path = dir.0.join("castle-heads.jsonl");
        let castle = castle();
        let store = FileCastleHeadStore::open(&path, &castle.pin)
            .await
            .expect("open");
        store
            .append(&stored(&castle, castle.head.clone()))
            .await
            .expect("genesis");

        let head2 = successor(&castle);
        let mut value = serde_json::to_value(&head2).expect("json");
        value["epoch"] = serde_json::json!(0);
        let lower: CastleHead = serde_json::from_value(value).expect("head");
        assert!(matches!(
            StoredCastleHead::new(lower, &castle.pin),
            Err(CastleError::InvalidEpoch)
        ));

        let mut file = tokio::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .await
            .expect("open");
        tokio::io::AsyncWriteExt::write_all(&mut file, b"not-json\n")
            .await
            .expect("write");
        tokio::io::AsyncWriteExt::flush(&mut file)
            .await
            .expect("flush");
        drop(file);
        assert!(matches!(
            store.latest(vault_text(&castle)).await,
            Err(StorageError::MalformedArchive)
        ));
    }

    #[tokio::test]
    async fn tampered_cid_and_cap_fail_closed() {
        let dir = TestDir::new();
        let path = dir.0.join("castle-heads.jsonl");
        let castle = castle();
        let head = stored(&castle, castle.head.clone());
        let store = FileCastleHeadStore::open(&path, &castle.pin)
            .await
            .expect("open");
        store.append(&head).await.expect("append");
        let text = tokio::fs::read_to_string(&path).await.expect("read");
        let tampered = text.replace(
            head.cid(),
            "bafyreiezfiv2kquv52fyefq2eqg7fwbybo2dfkkjbrho72mwh5mm44u7zq",
        );
        tokio::fs::write(&path, tampered).await.expect("write");
        assert!(matches!(
            store.latest(vault_text(&castle)).await,
            Err(StorageError::Castle(CastleError::InvalidCid))
        ));

        let big = dir.0.join("big.jsonl");
        tokio::fs::write(&big, vec![b' '; (MAX_CASTLE_HEAD_LOG_BYTES as usize) + 1])
            .await
            .expect("write big");
        let store = FileCastleHeadStore::open(&big, &castle.pin)
            .await
            .expect("open big");
        assert!(matches!(
            store.latest(vault_text(&castle)).await,
            Err(StorageError::ResourceLimit)
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn owner_only_and_symlinks_are_enforced() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TestDir::new();
        let castle = castle();
        let path = dir.0.join("castle-heads.jsonl");
        let store = FileCastleHeadStore::open(&path, &castle.pin)
            .await
            .expect("open");
        let mode = tokio::fs::metadata(&path)
            .await
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        drop(store);

        let link = dir.0.join("link.jsonl");
        std::os::unix::fs::symlink(&path, &link).expect("symlink");
        assert!(matches!(
            FileCastleHeadStore::open(&link, &castle.pin).await,
            Err(StorageError::InvalidPath)
        ));
    }

    #[test]
    fn stored_head_rejects_a_mismatched_cid() {
        let castle = castle();
        assert!(matches!(
            StoredCastleHead::from_parts(
                castle.head,
                "bafyreiezfiv2kquv52fyefq2eqg7fwbybo2dfkkjbrho72mwh5mm44u7zq",
                &castle.pin
            ),
            Err(CastleError::InvalidCid)
        ));
    }
}
