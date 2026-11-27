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
//! module. Resource lock paths are derived from a canonicalized resource, so
//! symlinked names and symlinked parent directories share one lock identity.
//! A symlinked or hard-linked resource alias is rejected before any lock is
//! taken; direct lock paths canonicalize through their parent directory.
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
        let canonical = canonical_lock_path(path)?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file = options.open(&canonical).map_err(map_open_error)?;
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
///
/// The resource is resolved to its canonical path first, so symlinked names
/// and symlinked parent directories share one lock identity. A hard-linked
/// regular resource is rejected as an ambiguous alias.
pub(crate) fn lock_path_for(path: &Path) -> Result<PathBuf, StorageError> {
    let resource = canonical_resource(path)?;
    let mut candidate = resource.into_os_string();
    candidate.push(".lock");
    Ok(PathBuf::from(candidate))
}

/// Resolves a resource path for lock identity.
///
/// A missing resource uses the canonical parent plus its file name so a first
/// writer and a later writer derive the same lock. Symlinks to anything,
/// including dangling targets and hard-linked regular files, are aliases and
/// are rejected before a lock is taken.
fn canonical_resource(path: &Path) -> Result<PathBuf, StorageError> {
    match std::fs::canonicalize(path) {
        Ok(canonical) => {
            let metadata = std::fs::metadata(&canonical)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if metadata.is_file() && metadata.nlink() > 1 {
                    return Err(StorageError::InvalidPath);
                }
            }
            Ok(canonical)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if let Ok(metadata) = std::fs::symlink_metadata(path)
                && metadata.file_type().is_symlink()
            {
                return Err(StorageError::InvalidPath);
            }
            let name = path.file_name().ok_or(StorageError::InvalidPath)?;
            let parent = parent_or_current(path);
            let parent = std::fs::canonicalize(parent).map_err(StorageError::Io)?;
            Ok(parent.join(name))
        }
        Err(error) => Err(StorageError::Io(error)),
    }
}

/// Resolves the parent directory for a lock path without requiring the lock
/// file itself to exist.
fn canonical_lock_path(path: &Path) -> Result<PathBuf, StorageError> {
    let name = path.file_name().ok_or(StorageError::InvalidPath)?;
    let parent = parent_or_current(path);
    let parent = std::fs::canonicalize(parent).map_err(StorageError::Io)?;
    Ok(parent.join(name))
}

fn parent_or_current(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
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
        let dir = TestDir::new();
        std::fs::create_dir_all(&dir.0).expect("dir");
        let resource = dir.0.join("anchors.jsonl");
        std::fs::write(&resource, b"{}\n").expect("resource");
        let expected = std::fs::canonicalize(&dir.0)
            .expect("canonical dir")
            .join("anchors.jsonl.lock");
        assert_eq!(lock_path_for(&resource).expect("lock path"), expected);
    }

    #[test]
    fn missing_resource_uses_the_canonical_parent() {
        let dir = TestDir::new();
        std::fs::create_dir_all(&dir.0).expect("dir");
        let resource = dir.0.join("missing.jsonl");
        let expected = std::fs::canonicalize(&dir.0)
            .expect("canonical dir")
            .join("missing.jsonl.lock");
        assert_eq!(lock_path_for(&resource).expect("lock path"), expected);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_resource_and_target_share_one_lock_identity() {
        let dir = TestDir::new();
        std::fs::create_dir_all(&dir.0).expect("dir");
        let target = dir.0.join("target.jsonl");
        std::fs::write(&target, b"{}\n").expect("target");
        let alias = dir.0.join("alias.jsonl");
        std::os::unix::fs::symlink(&target, &alias).expect("symlink");

        let target_lock = lock_path_for(&target).expect("target lock");
        let alias_lock = lock_path_for(&alias).expect("alias lock");
        assert_eq!(target_lock, alias_lock);
        let _first = FileLock::acquire(&target_lock).expect("first lock");
        assert!(matches!(
            FileLock::acquire(&alias_lock),
            Err(StorageError::Conflict)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn dangling_resource_symlink_is_rejected() {
        let dir = TestDir::new();
        std::fs::create_dir_all(&dir.0).expect("dir");
        let alias = dir.0.join("alias.jsonl");
        std::os::unix::fs::symlink(dir.0.join("missing.jsonl"), &alias).expect("symlink");
        assert!(matches!(
            lock_path_for(&alias),
            Err(StorageError::InvalidPath)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn hard_linked_resource_is_rejected_as_an_alias() {
        let dir = TestDir::new();
        std::fs::create_dir_all(&dir.0).expect("dir");
        let first = dir.0.join("first.jsonl");
        std::fs::write(&first, b"{}\n").expect("first");
        std::fs::hard_link(&first, dir.0.join("second.jsonl")).expect("hard link");
        assert!(matches!(
            lock_path_for(&first),
            Err(StorageError::InvalidPath)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_lock_parent_uses_one_identity() {
        let dir = TestDir::new();
        std::fs::create_dir_all(&dir.0).expect("dir");
        let alias = dir.0.join("alias");
        std::os::unix::fs::symlink(&dir.0, &alias).expect("symlink");
        let direct = dir.0.join("resource.lock");
        let through_alias = alias.join("resource.lock");
        let _first = FileLock::acquire(&direct).expect("direct lock");
        assert!(matches!(
            FileLock::acquire(&through_alias),
            Err(StorageError::Conflict)
        ));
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
