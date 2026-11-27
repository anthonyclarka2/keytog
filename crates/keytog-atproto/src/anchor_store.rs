//! Local append-only anchor log behind the [`AnchorPublisher`] seam.
//!
//! Anchors are never read from the PDS. The log is a newline-delimited JSON
//! file of TAK-signed [`TownAnchor`] records, created with owner-only
//! permissions on Unix. `append` is durable before it returns.

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use keytog_core::town::TownAnchor;
use tokio::fs::OpenOptions;
use tokio::sync::Mutex;

use crate::append_log;
use crate::lock::{FileLock, lock_path_for};
use crate::storage::StorageError;

/// Maximum bytes read from the local anchor log.
const MAX_ANCHOR_LOG_BYTES: u64 = 16 * 1024 * 1024;

/// Persistence seam for local Town anchors.
#[async_trait]
pub trait AnchorPublisher: Send + Sync {
    /// Appends a signed anchor after checking monotonicity.
    async fn append(&self, anchor: &TownAnchor) -> Result<(), StorageError>;

    /// Returns the newest anchor for `vault_id`.
    async fn latest(&self, vault_id: &str) -> Result<Option<TownAnchor>, StorageError>;
}

/// A local newline-delimited JSON anchor log.
#[derive(Debug)]
pub struct FileAnchorPublisher {
    path: PathBuf,
    lock: Mutex<()>,
    // Held for the lifetime of the publisher; dropping it releases the lock.
    #[allow(dead_code)]
    file_lock: Option<FileLock>,
    read_only: bool,
}

impl FileAnchorPublisher {
    /// Opens or creates an anchor log at `path`.
    ///
    /// The publisher holds an exclusive interprocess [`FileLock`] on
    /// `<path>.lock` for its whole lifetime, so a second open of the same log
    /// fails with [`StorageError::Conflict`] before the log is repaired or
    /// appended.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] when the immediate parent or file
    /// is a symlink, [`StorageError::Conflict`] when another publisher holds the
    /// lock, and the usual I/O errors otherwise.
    pub async fn open(path: &Path) -> Result<Self, StorageError> {
        append_log::ensure_parent(path).await?;
        let file_lock = FileLock::acquire(&lock_path_for(path)?)?;
        append_log::open_or_create(path).await?;
        Ok(Self {
            path: path.to_path_buf(),
            lock: Mutex::new(()),
            file_lock: Some(file_lock),
            read_only: false,
        })
    }

    /// Opens an existing anchor log without creating, repairing, or locking it.
    ///
    /// A missing log reads as empty. `append` fails with
    /// [`StorageError::Config`].
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] when the path is a symlink or not
    /// a regular file, and the usual I/O errors otherwise.
    pub async fn open_read_only(path: &Path) -> Result<Self, StorageError> {
        append_log::validate_existing_file(path).await?;
        Ok(Self {
            path: path.to_path_buf(),
            lock: Mutex::new(()),
            file_lock: None,
            read_only: true,
        })
    }

    /// Returns every anchor in append order for `vault_id`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::MalformedArchive`] for a malformed line or a
    /// sequence rollback, [`StorageError::ResourceLimit`] above 16 MiB, so a
    /// tampered or oversized log fails closed.
    pub async fn anchors(&self, vault_id: &str) -> Result<Vec<TownAnchor>, StorageError> {
        let text = append_log::read_complete(&self.path, MAX_ANCHOR_LOG_BYTES).await?;
        let mut anchors = Vec::new();
        let mut previous: Option<TownAnchor> = None;
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let anchor: TownAnchor =
                serde_json::from_str(line).map_err(|_| StorageError::MalformedArchive)?;
            if anchor.vault_id() != vault_id {
                continue;
            }
            if let Some(previous) = &previous {
                anchor
                    .check_monotonic(previous)
                    .map_err(StorageError::Town)?;
            }
            previous = Some(anchor.clone());
            anchors.push(anchor);
        }
        Ok(anchors)
    }

    async fn repair_partial_line(&self) -> Result<(), StorageError> {
        append_log::repair_partial_line(&self.path, MAX_ANCHOR_LOG_BYTES).await
    }
}

#[async_trait]
impl AnchorPublisher for FileAnchorPublisher {
    async fn append(&self, anchor: &TownAnchor) -> Result<(), StorageError> {
        if self.read_only {
            return Err(StorageError::Config("anchor log is open read-only"));
        }
        let _guard = self.lock.lock().await;
        self.repair_partial_line().await?;
        if let Some(previous) = self.anchors(anchor.vault_id()).await?.last() {
            anchor
                .check_monotonic(previous)
                .map_err(StorageError::Town)?;
        }
        let mut line = serde_json::to_vec(anchor)?;
        line.push(b'\n');
        append_log::append_line(&self.path, &line, MAX_ANCHOR_LOG_BYTES).await
    }

    async fn latest(&self, vault_id: &str) -> Result<Option<TownAnchor>, StorageError> {
        Ok(self.anchors(vault_id).await?.pop())
    }
}

/// Flushes one directory entry set to stable storage.
///
/// Directory fsync is part of the durability contract. An unsupported or
/// failing directory flush is an error: callers must not retire a journal or
/// acknowledge a rename/unlink it could not make durable.
pub(crate) async fn sync_directory(path: &Path) -> Result<(), StorageError> {
    let directory = tokio::fs::File::open(path).await?;
    directory.sync_all().await?;
    Ok(())
}

pub(crate) async fn ensure_directory(path: &Path) -> Result<(), StorageError> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(StorageError::InvalidPath);
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            tokio::fs::create_dir_all(path).await?;
            set_directory_permissions(path).await
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(unix)]
pub(crate) async fn set_owner_only(path: &Path) -> Result<(), StorageError> {
    use std::os::unix::fs::PermissionsExt;
    let mut options = OpenOptions::new();
    options.read(true).custom_flags(libc::O_NOFOLLOW);
    let file = options.open(path).await?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .await
        .map_err(StorageError::from)
}

#[cfg(not(unix))]
pub(crate) async fn set_owner_only(_path: &Path) -> Result<(), StorageError> {
    Ok(())
}

#[cfg(unix)]
async fn set_directory_permissions(path: &Path) -> Result<(), StorageError> {
    use std::os::unix::fs::PermissionsExt;
    tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .await
        .map_err(StorageError::from)
}

#[cfg(not(unix))]
async fn set_directory_permissions(_path: &Path) -> Result<(), StorageError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use keytog_core::container::VaultId;
    use keytog_core::town::{
        PublisherDelegation, PublisherSigningKey, TakSigningKey, TownHead, TownManifest,
        TownTrustPin, TownWriter,
    };
    use serde_json::json;
    use std::sync::atomic::{AtomicU64, Ordering};

    const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!(
                "keytog-anchor-{}-{}",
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

    struct Town {
        manifest: TownManifest,
        head: TownHead,
        pin: TownTrustPin,
        tak: TakSigningKey,
    }

    fn town() -> Town {
        let vault = VaultId::new([0x11; 16]);
        let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("tak");
        let publisher = PublisherSigningKey::from_seed(&[2u8; 32]).expect("publisher");
        let pin = TownTrustPin::new(DID, vault, &tak.did_key()).expect("pin");
        let delegation =
            PublisherDelegation::new(vault, DID, &publisher.public_key(), 0, 2_000_000_000, &tak)
                .expect("delegation");
        let manifest =
            TownManifest::new(&pin, 1, 1_700_000_000, &tak, vec![delegation]).expect("manifest");
        let head = TownHead::genesis(&manifest, &pin, 1_700_000_000, &tak).expect("head");
        Town {
            manifest,
            head,
            pin,
            tak,
        }
    }

    fn anchor_for(town: &Town, head: &TownHead, at: u64) -> TownAnchor {
        TownAnchor::new(&town.manifest, head, &town.pin, at, &town.tak).expect("anchor")
    }

    #[tokio::test]
    async fn read_only_open_reads_empty_without_creating_or_locking() {
        let dir = TestDir::new();
        let path = dir.0.join("anchors.jsonl");
        let town = town();
        let publisher = FileAnchorPublisher::open_read_only(&path)
            .await
            .expect("read-only open");
        assert!(
            publisher
                .latest(town.pin.vault_id_text())
                .await
                .expect("latest")
                .is_none()
        );
        let anchor = anchor_for(&town, &town.head, 1_700_000_001);
        assert!(matches!(
            publisher.append(&anchor).await,
            Err(StorageError::Config(_))
        ));
        assert!(!path.exists(), "read-only open created the log");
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
    async fn anchors_survive_reopen_and_are_monotonic() {
        let dir = TestDir::new();
        let path = dir.0.join("anchors.jsonl");
        let town = town();
        let genesis_anchor = anchor_for(&town, &town.head, 1_700_000_001);
        {
            let publisher = FileAnchorPublisher::open(&path).await.expect("open");
            publisher.append(&genesis_anchor).await.expect("append");
        }
        let publisher = FileAnchorPublisher::open(&path).await.expect("reopen");
        assert_eq!(
            publisher
                .latest(town.pin.vault_id_text())
                .await
                .expect("latest"),
            Some(genesis_anchor.clone())
        );
        publisher
            .append(&genesis_anchor)
            .await
            .expect("equal anchor");

        let mut writer = TownWriter::with_tak(town.manifest.clone(), town.pin.clone(), &town.tak)
            .expect("writer");
        let (_, new_head) = writer
            .append(
                &town.head,
                json!({"$type": "dev.keytog.test", "n": 1}),
                1_700_000_002,
            )
            .expect("append");
        let newer = anchor_for(&town, &new_head, 1_700_000_003);
        publisher.append(&newer).await.expect("newer anchor");
        assert!(matches!(
            publisher.append(&genesis_anchor).await,
            Err(StorageError::Town(_))
        ));
    }

    #[tokio::test]
    async fn a_torn_multi_byte_tail_still_reads() {
        let dir = TestDir::new();
        let path = dir.0.join("anchors.jsonl");
        let town = town();
        let anchor = anchor_for(&town, &town.head, 1_700_000_001);
        let publisher = FileAnchorPublisher::open(&path).await.expect("open");
        publisher.append(&anchor).await.expect("append");
        drop(publisher);

        // A crash can split a multi-byte code point in the trailing line. The
        // tail must be dropped as raw bytes before UTF-8 decoding.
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
            .expect("flush");
        drop(file);

        let publisher = FileAnchorPublisher::open(&path).await.expect("reopen");
        assert_eq!(
            publisher
                .anchors(town.pin.vault_id_text())
                .await
                .expect("a torn code point must not fail the read")
                .len(),
            1
        );
        publisher
            .append(&anchor)
            .await
            .expect("append repairs the tail");
    }

    #[tokio::test]
    async fn partial_trailing_line_is_ignored_and_repaired() {
        let dir = TestDir::new();
        let path = dir.0.join("anchors.jsonl");
        let town = town();
        let anchor = anchor_for(&town, &town.head, 1_700_000_001);
        let publisher = FileAnchorPublisher::open(&path).await.expect("open");
        publisher.append(&anchor).await.expect("append");
        drop(publisher);

        let mut file = tokio::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .await
            .expect("open partial");
        tokio::io::AsyncWriteExt::write_all(&mut file, b"{\"truncated\":")
            .await
            .expect("write partial");
        tokio::io::AsyncWriteExt::flush(&mut file)
            .await
            .expect("flush");
        drop(file);

        let publisher = FileAnchorPublisher::open(&path).await.expect("reopen");
        assert_eq!(
            publisher
                .anchors(town.pin.vault_id_text())
                .await
                .expect("anchors")
                .len(),
            1
        );
        publisher.append(&anchor).await.expect("repair and append");
        assert_eq!(
            publisher
                .anchors(town.pin.vault_id_text())
                .await
                .expect("anchors")
                .len(),
            2
        );
    }

    #[tokio::test]
    async fn malformed_logs_fail_closed() {
        let dir = TestDir::new();
        tokio::fs::create_dir_all(&dir.0).await.expect("dir");
        let path = dir.0.join("anchors.jsonl");
        tokio::fs::write(&path, b"not json\n").await.expect("write");
        let publisher = FileAnchorPublisher::open(&path).await.expect("open");
        assert!(matches!(
            publisher.latest("vault").await,
            Err(StorageError::MalformedArchive) | Err(StorageError::Json(_))
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn append_does_not_follow_a_replaced_symlink() {
        let dir = TestDir::new();
        let path = dir.0.join("anchors.jsonl");
        let target = dir.0.join("target.jsonl");
        let publisher = FileAnchorPublisher::open(&path).await.expect("open");
        tokio::fs::write(&target, b"").await.expect("target");
        tokio::fs::remove_file(&path).await.expect("remove");
        tokio::fs::symlink(&target, &path).await.expect("symlink");

        let town = town();
        let anchor = anchor_for(&town, &town.head, 1_700_000_001);
        assert!(publisher.append(&anchor).await.is_err());
        assert_eq!(tokio::fs::read(&target).await.expect("read target"), b"");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn anchor_log_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TestDir::new();
        let path = dir.0.join("anchors.jsonl");
        let publisher = FileAnchorPublisher::open(&path).await.expect("open");
        let mode = tokio::fs::metadata(&path)
            .await
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        drop(publisher);
    }
}
