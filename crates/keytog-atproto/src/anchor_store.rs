//! Local append-only anchor log behind the [`AnchorPublisher`] seam.
//!
//! Anchors are never read from the PDS. The log is a newline-delimited JSON
//! file of TAK-signed [`TownAnchor`] records, created with owner-only
//! permissions on Unix. `append` is durable before it returns.

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use keytog_core::town::TownAnchor;
use tokio::fs::OpenOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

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
}

impl FileAnchorPublisher {
    /// Opens or creates an anchor log at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] when the immediate parent or file
    /// is a symlink, and the usual I/O errors otherwise.
    pub async fn open(path: &Path) -> Result<Self, StorageError> {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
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
            .take(MAX_ANCHOR_LOG_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .await?;
        if bytes.len() as u64 > MAX_ANCHOR_LOG_BYTES {
            return Err(StorageError::ResourceLimit);
        }
        let text = String::from_utf8(bytes).map_err(|_| StorageError::MalformedArchive)?;
        // A crash during append can leave a final line without its newline. It
        // was never acknowledged, so ignore it on read; append repairs it.
        let complete = match text.rfind('\n') {
            Some(index) => &text[..=index],
            None => "",
        };
        let mut anchors = Vec::new();
        let mut previous: Option<TownAnchor> = None;
        for line in complete.lines() {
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
            .take(MAX_ANCHOR_LOG_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .await?;
        if bytes.len() as u64 > MAX_ANCHOR_LOG_BYTES {
            return Err(StorageError::ResourceLimit);
        }
        if bytes.last() == Some(&b'\n') {
            return Ok(());
        }
        let complete_len = bytes
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |index| index + 1);
        file.set_len(complete_len as u64).await?;
        file.sync_all().await?;
        sync_directory(self.path.parent().ok_or(StorageError::InvalidPath)?).await?;
        Ok(())
    }
}

#[async_trait]
impl AnchorPublisher for FileAnchorPublisher {
    async fn append(&self, anchor: &TownAnchor) -> Result<(), StorageError> {
        let _guard = self.lock.lock().await;
        self.repair_partial_line().await?;
        if let Some(previous) = self.anchors(anchor.vault_id()).await?.last() {
            anchor
                .check_monotonic(previous)
                .map_err(StorageError::Town)?;
        }
        let mut line = serde_json::to_vec(anchor)?;
        line.push(b'\n');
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

    async fn latest(&self, vault_id: &str) -> Result<Option<TownAnchor>, StorageError> {
        Ok(self.anchors(vault_id).await?.pop())
    }
}

pub(crate) async fn sync_directory(path: &Path) -> Result<(), StorageError> {
    let directory = tokio::fs::File::open(path).await?;
    match directory.sync_all().await {
        Ok(()) => Ok(()),
        // Some platforms do not support fsync on a directory. A file in that
        // directory was still synced; only the platform limitation is ignored.
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::InvalidInput | std::io::ErrorKind::Unsupported
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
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
