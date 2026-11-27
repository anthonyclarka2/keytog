//! Owner-only staging and atomic activation for backup/restore generations.
//!
//! A generation is built under a random sibling of its final path, marked with
//! an owner-only ownership journal, fsynced, and renamed into place. A failed
//! run removes only a staging directory whose marker proves it belongs to this
//! operation, vault, and target.

use std::path::{Path, PathBuf};

use keytog_atproto::FileLock;
use serde::{Deserialize, Serialize};

use crate::error::CliError;
use crate::vault::{
    parent_directory, read_owner_only_bounded, sync_directory, write_new_owner_only,
};

const STAGING_PREFIX: &str = ".keytog-staging-";
const MARKER_FILE: &str = ".keytog-staging.json";
const MARKER_VERSION: u32 = 1;
const MARKER_LIMIT: usize = 16 * 1024;
const LOCK_FILE: &str = ".keytog-generation.lock";

#[cfg(test)]
type SyncHook = Box<dyn FnMut(&Path)>;

#[cfg(test)]
thread_local! {
    static SYNC_HOOK: std::cell::RefCell<Option<SyncHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn run_sync_hook(path: &Path) {
    SYNC_HOOK.with(|hook| {
        if let Some(hook) = hook.borrow_mut().as_mut() {
            hook(path);
        }
    });
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StagingMarker {
    version: u32,
    operation: String,
    vault_id: String,
    target: String,
    nonce: String,
}

/// Serializes generation changes in one parent directory.
pub(crate) struct GenerationLock {
    _lock: FileLock,
}

impl GenerationLock {
    /// Acquires the parent-scoped generation lock.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] with exit code `config` for an unsafe parent,
    /// `conflict` when another generation holds the lock, or `internal` for an
    /// I/O failure.
    pub(crate) fn acquire(target: &Path) -> Result<Self, CliError> {
        let (parent, _) = target_parts(target)?;
        let lock = FileLock::acquire(&parent.join(LOCK_FILE))?;
        Ok(Self { _lock: lock })
    }
}

/// A generation under construction in a random sibling directory.
pub(crate) struct StagedGeneration {
    staging: PathBuf,
    target: PathBuf,
    canonical_target: String,
    operation: &'static str,
    vault_id: String,
    nonce: String,
    activated: bool,
}

impl StagedGeneration {
    /// Cleans stale owned staging directories, creates a marked owner-only
    /// staging directory, and returns it.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] with exit code `config` for an unsafe parent,
    /// `conflict` for an unowned or foreign staging path, and `internal` for an
    /// I/O failure.
    pub(crate) fn prepare(
        target: &Path,
        operation: &'static str,
        vault_id: &str,
    ) -> Result<Self, CliError> {
        let (parent, canonical_target) = target_parts(target)?;
        clean_stale_staging(&parent, operation, vault_id, &canonical_target)?;
        if let Ok(metadata) = std::fs::symlink_metadata(target) {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(CliError::conflict("generation destination is not absent"));
            }
            return Err(CliError::conflict("generation destination already exists"));
        }

        for _ in 0..16u32 {
            let mut suffix = [0u8; 16];
            getrandom::fill(&mut suffix)
                .map_err(|_| CliError::internal("cannot generate staging name"))?;
            let nonce = data_encoding::HEXLOWER.encode(&suffix);
            let staging = parent.join(format!("{STAGING_PREFIX}{nonce}"));
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&staging) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    return Err(CliError::internal(format!(
                        "cannot create generation staging: {error}"
                    )));
                }
            }
            set_owner_only_dir(&staging)?;
            let marker = StagingMarker {
                version: MARKER_VERSION,
                operation: operation.to_string(),
                vault_id: vault_id.to_string(),
                target: canonical_target.clone(),
                nonce: nonce.clone(),
            };
            let mut bytes = serde_json::to_vec(&marker)?;
            bytes.push(b'\n');
            if let Err(error) =
                write_new_owner_only(&staging.join(MARKER_FILE), &bytes, "generation marker")
            {
                let _ = std::fs::remove_dir_all(&staging);
                return Err(error);
            }
            return Ok(Self {
                staging,
                target: target.to_path_buf(),
                canonical_target,
                operation,
                vault_id: vault_id.to_string(),
                nonce,
                activated: false,
            });
        }
        Err(CliError::internal(
            "cannot allocate a generation staging directory",
        ))
    }

    /// Returns the staging path to populate.
    pub(crate) fn path(&self) -> &Path {
        &self.staging
    }

    /// Atomically activates the complete generation.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] with exit code `conflict` when the final path
    /// exists and `internal` for an I/O failure. The staging directory is
    /// removed when activation fails.
    pub(crate) fn activate(mut self) -> Result<(), CliError> {
        match std::fs::symlink_metadata(&self.target) {
            Ok(_) => return Err(CliError::conflict("generation destination already exists")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(CliError::internal(format!(
                    "cannot inspect generation destination: {error}"
                )));
            }
        }
        sync_generation_tree(&self.staging)?;
        std::fs::rename(&self.staging, &self.target)
            .map_err(|error| CliError::internal(format!("cannot activate generation: {error}")))?;
        self.activated = true;
        sync_directory(&parent_directory(&self.target))?;
        let marker = self.target.join(MARKER_FILE);
        if std::fs::remove_file(&marker).is_ok() {
            let _ = sync_directory(&self.target);
        }
        Ok(())
    }
}

impl Drop for StagedGeneration {
    fn drop(&mut self) {
        if self.activated {
            return;
        }
        let marker = self.staging.join(MARKER_FILE);
        let Ok(bytes) = read_owner_only_bounded(&marker, "generation marker", MARKER_LIMIT) else {
            return;
        };
        let Ok(marker) = serde_json::from_slice::<StagingMarker>(bytes.as_slice()) else {
            return;
        };
        if marker.version != MARKER_VERSION
            || marker.operation != self.operation
            || marker.vault_id != self.vault_id
            || marker.target != self.canonical_target
            || marker.nonce != self.nonce
        {
            return;
        }
        if let Ok(metadata) = std::fs::symlink_metadata(&self.staging)
            && metadata.is_dir()
            && !metadata.file_type().is_symlink()
        {
            let _ = std::fs::remove_dir_all(&self.staging);
        }
    }
}

/// Fsyncs every directory in the staged tree bottom-up.
///
/// `LocalReplicaAdapter` fsyncs each file's immediate parent, but a newly
/// created collection directory's entry in `records/` needs its own flush
/// before the generation can be activated.
fn sync_generation_tree(path: &Path) -> Result<(), CliError> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| CliError::internal(format!("cannot inspect staging: {error}")))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(CliError::config(
            "generation staging contains an unsafe directory",
        ));
    }
    let entries = std::fs::read_dir(path)
        .map_err(|error| CliError::internal(format!("cannot read staging: {error}")))?;
    for entry in entries {
        let entry = entry.map_err(|error| CliError::internal(format!("staging entry: {error}")))?;
        let file_type = entry.file_type().map_err(|error| {
            CliError::internal(format!("cannot inspect staging entry: {error}"))
        })?;
        if file_type.is_symlink() {
            return Err(CliError::config("generation staging contains a symlink"));
        }
        if file_type.is_dir() {
            sync_generation_tree(&entry.path())?;
        } else if !file_type.is_file() {
            return Err(CliError::config(
                "generation staging contains a non-regular entry",
            ));
        }
    }
    sync_staged_directory(path)
}

fn sync_staged_directory(path: &Path) -> Result<(), CliError> {
    #[cfg(test)]
    run_sync_hook(path);
    sync_directory_no_follow(path)
}

fn sync_directory_no_follow(path: &Path) -> Result<(), CliError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let directory = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|_| CliError::config("generation staging contains an unsafe directory"))?;
        let metadata = directory
            .metadata()
            .map_err(|error| CliError::internal(format!("cannot inspect staging: {error}")))?;
        if !metadata.is_dir() {
            return Err(CliError::config(
                "generation staging contains an unsafe directory",
            ));
        }
        directory
            .sync_all()
            .map_err(|error| CliError::internal(format!("cannot sync directory: {error}")))?;
    }
    #[cfg(not(unix))]
    sync_directory(path)?;
    Ok(())
}

fn target_parts(target: &Path) -> Result<(PathBuf, String), CliError> {
    let parent = parent_directory(target);
    let metadata = std::fs::symlink_metadata(&parent)
        .map_err(|_| CliError::config("generation parent directory is missing"))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(CliError::config(
            "generation parent is not a regular directory",
        ));
    }
    let name = target
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| CliError::config("generation path has no file name"))?;
    let canonical_parent = std::fs::canonicalize(&parent)
        .map_err(|_| CliError::config("invalid generation parent"))?;
    Ok((
        parent,
        canonical_parent.join(name).to_string_lossy().into_owned(),
    ))
}

fn clean_stale_staging(
    parent: &Path,
    operation: &str,
    vault_id: &str,
    canonical_target: &str,
) -> Result<(), CliError> {
    let entries = std::fs::read_dir(parent).map_err(|error| {
        CliError::internal(format!("cannot inspect generation parent: {error}"))
    })?;
    for entry in entries {
        let entry =
            entry.map_err(|error| CliError::internal(format!("generation parent: {error}")))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(STAGING_PREFIX) {
            continue;
        }
        let path = entry.path();
        let metadata = std::fs::symlink_metadata(&path)
            .map_err(|error| CliError::internal(format!("cannot inspect staging: {error}")))?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(CliError::conflict(
                "unrecognized generation staging path blocks activation",
            ));
        }
        let marker_path = path.join(MARKER_FILE);
        let bytes = read_owner_only_bounded(&marker_path, "generation marker", MARKER_LIMIT)
            .map_err(|_| {
                CliError::conflict("unclaimed generation staging directory blocks activation")
            })?;
        let marker: StagingMarker = serde_json::from_slice(bytes.as_slice()).map_err(|_| {
            CliError::conflict("unrecognized generation staging marker blocks activation")
        })?;
        if marker.version != MARKER_VERSION {
            return Err(CliError::conflict(
                "unsupported generation staging marker blocks activation",
            ));
        }
        if marker.operation == operation
            && marker.vault_id == vault_id
            && marker.target == canonical_target
        {
            std::fs::remove_dir_all(&path).map_err(|error| {
                CliError::internal(format!("cannot remove stale generation staging: {error}"))
            })?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn set_owner_only_dir(path: &Path) -> Result<(), CliError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .map_err(|error| CliError::internal(format!("cannot protect staging directory: {error}")))
}

#[cfg(not(unix))]
fn set_owner_only_dir(_path: &Path) -> Result<(), CliError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "keytog-generation-test-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).expect("temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn install_hook(hook: SyncHook) {
        SYNC_HOOK.with(|slot| *slot.borrow_mut() = Some(hook));
    }

    fn clear_hook() {
        SYNC_HOOK.with(|slot| *slot.borrow_mut() = None);
    }

    #[test]
    fn recursive_sync_visits_children_before_parents() {
        let dir = TempDir::new();
        let root = dir.0.join("staging");
        let collection = root.join("records").join("dev.keytog.entry");
        let blobs = root.join("blobs");
        std::fs::create_dir_all(&collection).expect("collection");
        std::fs::create_dir_all(&blobs).expect("blobs");
        std::fs::write(collection.join("record.json"), b"{}").expect("record");
        std::fs::write(blobs.join("blob"), b"blob").expect("blob");

        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&seen);
        install_hook(Box::new(move |path| {
            recorded.lock().expect("sync log").push(path.to_path_buf());
        }));
        sync_generation_tree(&root).expect("sync tree");
        clear_hook();

        let seen = seen.lock().expect("sync log");
        for expected in [
            root.as_path(),
            root.join("records").as_path(),
            collection.as_path(),
            blobs.as_path(),
        ] {
            assert!(
                seen.iter().any(|path| path.as_path() == expected),
                "missing {expected:?} in {seen:?}"
            );
        }
        let position = |path: &Path| {
            seen.iter()
                .position(|seen| seen.as_path() == path)
                .expect("recorded")
        };
        assert!(position(&collection) < position(&root.join("records")));
        assert!(position(&root.join("records")) < position(&root));
        assert!(position(&blobs) < position(&root));
        assert_eq!(seen.last().expect("root").as_path(), root.as_path());
    }

    #[cfg(unix)]
    #[test]
    fn recursive_sync_rejects_symlinks_without_following_them() {
        let dir = TempDir::new();
        let root = dir.0.join("staging");
        std::fs::create_dir_all(root.join("records")).expect("records");
        std::os::unix::fs::symlink(dir.0.as_path(), root.join("records").join("link"))
            .expect("symlink");

        let error = sync_generation_tree(&root).expect_err("symlink");
        assert_eq!(error.code(), crate::error::ExitCode::Config);
    }
}
