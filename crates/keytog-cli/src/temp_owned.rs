//! Owner-only temporary directories for throwaway checkpoint stores.
//!
//! Every operation gets a random directory under the system temporary
//! directory, marked with its operation and vault. Cleanup removes only a
//! directory whose marker proves this operation owns it; foreign or unmarked
//! paths are left untouched.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::CliError;
use crate::vault::{read_owner_only_bounded, write_new_owner_only};

const PREFIX: &str = ".keytog-tmp-";
const MARKER_FILE: &str = ".keytog-tmp.json";
const MARKER_VERSION: u32 = 1;
const MARKER_LIMIT: usize = 16 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TempMarker {
    version: u32,
    operation: String,
    vault_id: String,
    nonce: String,
}

/// A temporary directory owned by one command invocation.
pub(crate) struct OwnedTempDir {
    path: PathBuf,
    operation: &'static str,
    vault_id: String,
    nonce: String,
}

impl OwnedTempDir {
    /// Creates a random owner-only temporary directory.
    ///
    /// Stale marker-matched directories for the same operation and vault are
    /// removed first. Unmarked or foreign directories are left in place.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] with exit code `internal` for I/O or entropy
    /// failures, or `config` for an unsafe marker.
    pub(crate) fn create(operation: &'static str, vault_id: &str) -> Result<Self, CliError> {
        let base = std::env::temp_dir();
        clean_stale(&base, operation, vault_id)?;
        for _ in 0..16u32 {
            let mut suffix = [0u8; 16];
            getrandom::fill(&mut suffix)
                .map_err(|_| CliError::internal("cannot generate temporary name"))?;
            let nonce = data_encoding::HEXLOWER.encode(&suffix);
            let path = base.join(format!("{PREFIX}{operation}-{nonce}"));
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    return Err(CliError::internal(format!(
                        "cannot create temporary directory: {error}"
                    )));
                }
            }
            set_owner_only(&path)?;
            let marker = TempMarker {
                version: MARKER_VERSION,
                operation: operation.to_string(),
                vault_id: vault_id.to_string(),
                nonce: nonce.clone(),
            };
            let mut bytes = serde_json::to_vec(&marker)?;
            bytes.push(b'\n');
            if let Err(error) = write_new_owner_only(
                &path.join(MARKER_FILE),
                &bytes,
                "temporary directory marker",
            ) {
                let _ = remove_owned_dir(&path);
                return Err(error);
            }
            return Ok(Self {
                path,
                operation,
                vault_id: vault_id.to_string(),
                nonce,
            });
        }
        Err(CliError::internal("cannot allocate a temporary directory"))
    }

    /// Returns the temporary directory path.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Returns a checkpoint file path inside the directory.
    pub(crate) fn file(&self, name: &str) -> PathBuf {
        self.path.join(format!("{name}.jsonl"))
    }
}

impl Drop for OwnedTempDir {
    fn drop(&mut self) {
        if !marker_matches(&self.path, self.operation, &self.vault_id, &self.nonce) {
            return;
        }
        let _ = remove_owned_dir(&self.path);
    }
}

fn clean_stale(base: &Path, operation: &str, vault_id: &str) -> Result<(), CliError> {
    let entries = match std::fs::read_dir(base) {
        Ok(entries) => entries,
        Err(error) => {
            return Err(CliError::internal(format!(
                "cannot inspect temporary directory: {error}"
            )));
        }
    };
    for entry in entries {
        let entry =
            entry.map_err(|error| CliError::internal(format!("temporary entry: {error}")))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(PREFIX) {
            continue;
        }
        let path = entry.path();
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            // Never follow or delete an unowned temporary entry.
            continue;
        }
        let marker_path = path.join(MARKER_FILE);
        let Ok(bytes) = read_owner_only_bounded(&marker_path, "temporary marker", MARKER_LIMIT)
        else {
            continue;
        };
        let Ok(marker) = serde_json::from_slice::<TempMarker>(bytes.as_slice()) else {
            continue;
        };
        if marker.version == MARKER_VERSION
            && marker.operation == operation
            && marker.vault_id == vault_id
            && path.file_name().is_some_and(|name| {
                name.to_string_lossy()
                    .ends_with(&format!("-{}", marker.nonce))
            })
        {
            std::fs::remove_dir_all(&path).map_err(|error| {
                CliError::internal(format!("cannot remove stale temporary directory: {error}"))
            })?;
        }
    }
    Ok(())
}

fn marker_matches(path: &Path, operation: &str, vault_id: &str, nonce: &str) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return false;
    }
    let Ok(bytes) =
        read_owner_only_bounded(&path.join(MARKER_FILE), "temporary marker", MARKER_LIMIT)
    else {
        return false;
    };
    let Ok(marker) = serde_json::from_slice::<TempMarker>(bytes.as_slice()) else {
        return false;
    };
    marker.version == MARKER_VERSION
        && marker.operation == operation
        && marker.vault_id == vault_id
        && marker.nonce == nonce
}

fn remove_owned_dir(path: &Path) -> Result<(), CliError> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        CliError::internal(format!("cannot inspect temporary directory: {error}"))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(CliError::config(
            "temporary directory is not a regular directory",
        ));
    }
    std::fs::remove_dir_all(path)
        .map_err(|error| CliError::internal(format!("cannot remove temporary directory: {error}")))
}

#[cfg(unix)]
fn set_owner_only(path: &Path) -> Result<(), CliError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .map_err(|error| CliError::internal(format!("cannot protect temporary directory: {error}")))
}

#[cfg(not(unix))]
fn set_owner_only(_path: &Path) -> Result<(), CliError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cleanup(path: &Path) {
        let _ = std::fs::remove_dir_all(path);
    }

    fn write_marker(dir: &Path, operation: &str, vault_id: &str, nonce: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(dir).expect("marker dir");
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .expect("marker dir mode");
        let marker = TempMarker {
            version: MARKER_VERSION,
            operation: operation.to_string(),
            vault_id: vault_id.to_string(),
            nonce: nonce.to_string(),
        };
        let mut bytes = serde_json::to_vec(&marker).expect("marker json");
        bytes.push(b'\n');
        let path = dir.join(MARKER_FILE);
        std::fs::write(&path, bytes).expect("marker");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("marker mode");
    }

    #[test]
    fn successful_cleanup_removes_only_the_owned_directory() {
        use std::os::unix::fs::PermissionsExt;
        let foreign =
            std::env::temp_dir().join(format!("keytog-castle-{}-0.jsonl", std::process::id()));
        let foreign_lock = PathBuf::from(format!("{}.lock", foreign.display()));
        std::fs::write(&foreign, b"foreign checkpoint").expect("foreign");
        std::fs::write(&foreign_lock, b"").expect("foreign lock");
        std::fs::set_permissions(&foreign, std::fs::Permissions::from_mode(0o600))
            .expect("foreign mode");
        std::fs::set_permissions(&foreign_lock, std::fs::Permissions::from_mode(0o600))
            .expect("foreign lock mode");

        let temp = OwnedTempDir::create("unit-success", "vault-success").expect("temp");
        let path = temp.path.clone();
        std::fs::write(temp.file("keep-head"), b"checkpoint").expect("checkpoint");
        std::fs::write(temp.path.join("keep-head.jsonl.lock"), b"").expect("lock");
        drop(temp);

        assert!(!path.exists(), "owned temporary directory survived");
        assert_eq!(
            std::fs::read(&foreign).expect("foreign"),
            b"foreign checkpoint"
        );
        assert!(foreign_lock.exists());
        let _ = std::fs::remove_file(&foreign);
        let _ = std::fs::remove_file(&foreign_lock);
    }

    #[test]
    fn stale_cleanup_requires_an_exact_operation_and_vault_marker() {
        let base = std::env::temp_dir();
        let matching = base.join(".keytog-tmp-unit-stale-matching");
        let foreign = base.join(".keytog-tmp-unit-stale-foreign");
        let unmarked = base.join(".keytog-tmp-unit-stale-unmarked");
        std::fs::create_dir_all(&matching).expect("matching");
        std::fs::create_dir_all(&unmarked).expect("unmarked");
        write_marker(&matching, "unit-stale", "vault-stale", "matching");
        write_marker(&foreign, "unit-other", "vault-stale", "foreign");

        let temp = OwnedTempDir::create("unit-stale", "vault-stale").expect("temp");
        let own_path = temp.path.clone();
        assert!(!matching.exists(), "matching stale directory survived");
        assert!(foreign.is_dir(), "foreign marker directory was removed");
        assert!(unmarked.is_dir(), "unmarked directory was removed");
        drop(temp);
        assert!(!own_path.exists());
        cleanup(&foreign);
        cleanup(&unmarked);
    }

    #[cfg(unix)]
    #[test]
    fn stale_cleanup_does_not_follow_symlinks() {
        let base = std::env::temp_dir();
        let target = base.join(".keytog-unit-link-target");
        let link = base.join(".keytog-tmp-unit-link-entry");
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_dir_all(&target);
        write_marker(&target, "unit-link", "vault-link", "target");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let temp = OwnedTempDir::create("unit-link", "vault-link").expect("temp");
        let own_path = temp.path.clone();
        assert!(target.is_dir(), "symlink target was removed");
        assert!(
            std::fs::symlink_metadata(&link)
                .expect("link")
                .file_type()
                .is_symlink()
        );
        drop(temp);
        assert!(!own_path.exists());
        cleanup(&target);
        let _ = std::fs::remove_file(&link);
    }

    #[test]
    fn open_failure_cleanup_removes_only_the_owned_directory() {
        let temp = OwnedTempDir::create("unit-open-failure", "vault-open").expect("temp");
        let path = temp.path.clone();
        // Simulate a store-open failure by blocking the checkpoint path with a
        // directory; dropping the owner still removes only its own tree.
        std::fs::create_dir_all(temp.file("castle-head")).expect("blocking dir");
        drop(temp);
        assert!(!path.exists());
    }
}
