//! Shared append-only newline-delimited JSON log I/O.
//!
//! Keep, Castle, and Town anchor checkpoints all persist a sequence of signed
//! JSON records the same way: an owner-only file opened with `O_NOFOLLOW`, read
//! under a byte cap, with an incomplete trailing line dropped *before* UTF-8
//! decoding, repaired before the next append, and written with an `fsync`.
//! Keeping that skeleton in one place is what makes the torn-tail rule true for
//! every store at once.

use std::path::Path;

use tokio::fs::OpenOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::anchor_store::{ensure_directory, set_owner_only, sync_directory};
use crate::storage::StorageError;

/// Returns the directory that owns `path`, using `.` for a bare file name.
pub(crate) fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Creates the directory that owns `path` before a sibling lock is acquired.
pub(crate) async fn ensure_parent(path: &Path) -> Result<(), StorageError> {
    crate::anchor_store::ensure_directory(parent(path)).await
}

/// Validates an existing append-only log without creating, repairing, or
/// changing its permissions.
///
/// A missing file is accepted as an empty log.
pub(crate) async fn validate_existing_file(path: &Path) -> Result<(), StorageError> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                Err(StorageError::InvalidPath)
            } else {
                Ok(())
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Creates or validates an owner-only log file, refusing a symlink.
pub(crate) async fn open_or_create(path: &Path) -> Result<(), StorageError> {
    let parent = parent(path);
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
    Ok(())
}

/// Returns the current log length, failing closed on any error but `NotFound`.
pub(crate) async fn current_len(path: &Path) -> Result<u64, StorageError> {
    match tokio::fs::metadata(path).await {
        Ok(metadata) => Ok(metadata.len()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error.into()),
    }
}

/// Reads every complete line of a log, dropping an incomplete trailing line.
///
/// The torn tail is truncated as raw bytes before UTF-8 decoding, so a crash
/// that split a multi-byte code point cannot make the whole log unreadable.
pub(crate) async fn read_complete(path: &Path, max_bytes: u64) -> Result<String, StorageError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = match options.open(path).await {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::new();
    (&mut file)
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() as u64 > max_bytes {
        return Err(StorageError::ResourceLimit);
    }
    let complete_len = bytes
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |index| index + 1);
    String::from_utf8(bytes[..complete_len].to_vec()).map_err(|_| StorageError::MalformedArchive)
}

/// Truncates an incomplete trailing line and syncs the file and directory.
pub(crate) async fn repair_partial_line(path: &Path, max_bytes: u64) -> Result<(), StorageError> {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    {
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = match options.open(path).await {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::new();
    (&mut file)
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() as u64 > max_bytes {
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
    sync_directory(parent(path)).await?;
    Ok(())
}

/// Appends one complete line after enforcing the byte cap, then syncs it.
pub(crate) async fn append_line(
    path: &Path,
    line: &[u8],
    max_bytes: u64,
) -> Result<(), StorageError> {
    let projected = current_len(path)
        .await?
        .saturating_add(u64::try_from(line.len()).unwrap_or(u64::MAX));
    if projected > max_bytes {
        return Err(StorageError::ResourceLimit);
    }
    let mut options = OpenOptions::new();
    options.append(true);
    #[cfg(unix)]
    {
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(path).await?;
    file.write_all(line).await?;
    sync_file(&file).await?;
    Ok(())
}

/// Syncs a log file, with a unit-test fault seam.
async fn sync_file(file: &tokio::fs::File) -> std::io::Result<()> {
    #[cfg(test)]
    if SYNC_FAILURE.with(std::cell::Cell::get) {
        return Err(std::io::Error::other("injected log sync failure"));
    }
    file.sync_all().await
}

#[cfg(test)]
thread_local! {
    static SYNC_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Forces the next [`append_line`] sync to fail. Unit tests only.
#[cfg(test)]
pub(crate) fn set_sync_failure(fail: bool) {
    SYNC_FAILURE.with(|flag| flag.set(fail));
}
