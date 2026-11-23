//! Safe interprocess advisory locks for local resource files.
//!
//! A [`FileLock`] owns an exclusive OS lock on one file for as long as it is
//! alive. It is built on the safe [`std::fs::File::try_lock`] API (stable since
//! Rust 1.89) so the workspace can keep `unsafe_code = "forbid"`.
//!
//! # Stable inode requirement
//!
//! The lock identity is the opened inode, not the path. A lock is only
//! meaningful on a filesystem that gives stable inodes and implements the
//! platform lock primitive (`flock` on Unix, `LockFileEx` on Windows)
//! reliably across processes. Network filesystems that emulate locking
//! loosely are unsupported. While a lock may be held, callers must not unlink
//! the lock file, truncate-and-replace it, or rename another file over it:
//! doing so leaves the old inode locked while a second process locks a
//! different inode at the same path. The lock file is never removed by this
//! module.
//!
//! # Read-only inspection
//!
//! Acquiring a lock creates the lock file when it is missing. A read-only
//! inspection path must not call [`FileLock::acquire`]; verifying a replica or
//! checkpoint without mutating it is expected to use a stable read-only view
//! that creates and repairs nothing.
//!
//! # File validation
//!
//! The file is opened with `O_NOFOLLOW` and created with mode `0600` on Unix.
//! After opening, the *opened file* is checked: symlinks, directories,
//! special files, files owned by another effective user, and files with any
//! group or other permission bit are rejected. Validating the descriptor
//! rather than the path avoids a path-swap race.

use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};

use crate::storage::StorageError;

/// An exclusive OS lock held for the lifetime of the value.
///
/// The lock is released when the value is dropped, because closing the file
/// descriptor releases the underlying `flock`/`LockFileEx` lock. Dropping is
/// the only supported release path; there is no explicit unlock.
pub struct FileLock {
    // Held only to keep the descriptor (and therefore the OS lock) open.
    _file: File,
    path: PathBuf,
}

impl FileLock {
    /// Opens or creates `path` and takes an exclusive non-blocking lock on it.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Conflict`] when another handle already holds the
    /// lock, [`StorageError::InvalidPath`] for a symlink, a non-regular file, a
    /// file owned by another effective user, or a file with group/other
    /// permission bits, and [`StorageError::Io`] for other open or lock errors.
    pub fn acquire(path: &Path) -> Result<Self, StorageError> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file = options.open(path).map_err(map_open_error)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(StorageError::InvalidPath);
        }
        #[cfg(unix)]
        validate_unix_metadata(&metadata)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(StorageError::Conflict),
            Err(TryLockError::Error(error)) => return Err(StorageError::Io(error)),
        }
        Ok(Self {
            _file: file,
            path: path.to_path_buf(),
        })
    }

    /// Returns the lock file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl std::fmt::Debug for FileLock {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FileLock")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// Returns the sibling lock path for a resource file: `<path>.lock`.
pub(crate) fn lock_path_for(path: &Path) -> PathBuf {
    let mut candidate = path.as_os_str().to_os_string();
    candidate.push(".lock");
    PathBuf::from(candidate)
}

fn map_open_error(error: std::io::Error) -> StorageError {
    if error.kind() == std::io::ErrorKind::IsADirectory {
        return StorageError::InvalidPath;
    }
    #[cfg(unix)]
    if error.raw_os_error() == Some(libc::ELOOP) {
        return StorageError::InvalidPath;
    }
    StorageError::Io(error)
}

#[cfg(unix)]
fn validate_unix_metadata(metadata: &std::fs::Metadata) -> Result<(), StorageError> {
    use std::os::unix::fs::MetadataExt;
    if metadata.uid() != rustix::process::geteuid().as_raw() {
        return Err(StorageError::InvalidPath);
    }
    if metadata.mode() & 0o077 != 0 {
        return Err(StorageError::InvalidPath);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!(
                "keytog-lock-unit-{}-{}",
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

    #[test]
    fn lock_path_for_appends_a_suffix_to_the_whole_name() {
        assert_eq!(
            lock_path_for(Path::new("/tmp/anchors.jsonl")),
            PathBuf::from("/tmp/anchors.jsonl.lock")
        );
    }

    #[test]
    fn second_acquire_conflicts_until_the_first_is_dropped() {
        let dir = TestDir::new();
        std::fs::create_dir_all(&dir.0).expect("dir");
        let path = dir.0.join("resource.lock");
        let first = FileLock::acquire(&path).expect("first");
        assert_eq!(first.path(), path.as_path());
        assert!(matches!(
            FileLock::acquire(&path),
            Err(StorageError::Conflict)
        ));
        assert!(path.is_file());
        drop(first);
        FileLock::acquire(&path).expect("reacquire");
    }

    #[test]
    fn debug_prints_only_the_path() {
        let dir = TestDir::new();
        std::fs::create_dir_all(&dir.0).expect("dir");
        let path = dir.0.join("resource.lock");
        let lock = FileLock::acquire(&path).expect("lock");
        assert_eq!(
            format!("{lock:?}"),
            format!("FileLock {{ path: {:?}, .. }}", path)
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_lock_path_is_rejected() {
        let dir = TestDir::new();
        std::fs::create_dir_all(&dir.0).expect("dir");
        let target = dir.0.join("target");
        std::fs::write(&target, b"target").expect("target");
        let link = dir.0.join("resource.lock");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert!(matches!(
            FileLock::acquire(&link),
            Err(StorageError::InvalidPath)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn group_readable_lock_file_is_rejected() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TestDir::new();
        std::fs::create_dir_all(&dir.0).expect("dir");
        let path = dir.0.join("resource.lock");
        std::fs::write(&path, b"").expect("file");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).expect("chmod");
        assert!(matches!(
            FileLock::acquire(&path),
            Err(StorageError::InvalidPath)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn new_lock_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TestDir::new();
        std::fs::create_dir_all(&dir.0).expect("dir");
        let path = dir.0.join("resource.lock");
        let _lock = FileLock::acquire(&path).expect("lock");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn directory_path_is_rejected() {
        let dir = TestDir::new();
        std::fs::create_dir_all(&dir.0).expect("dir");
        // The platform error kind differs; any failure is a rejection.
        assert!(FileLock::acquire(&dir.0).is_err());
    }
}
