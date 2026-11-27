//! Protected, vault-bound generation health record.
//!
//! The sidecar records only successful backup verification and restore-drill
//! results. It contains public paths, CIDs, counts, timestamps, and missing-blob
//! CIDs; no key material or plaintext is stored. Writes are owner-only and
//! atomic, and reads reject unsafe, malformed, wrong-vault, or invalid-CID
//! records.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::CliError;
use crate::vault::{read_owner_only_bounded, write_replace_owner_only};

/// Current health-record version.
pub const HEALTH_VERSION: u32 = 1;

/// Maximum health-record size accepted from disk.
pub const HEALTH_FILE_LIMIT: usize = 16 * 1024;

/// Backup generation health recorded after a successful verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupHealth {
    /// Raw CID of the exact manifest file bytes.
    pub manifest_cid: String,
    /// Protected manifest path.
    pub manifest_path: PathBuf,
    /// Verification time in Unix seconds.
    pub verified_at_unix: u64,
    /// Verified record count.
    pub records: usize,
    /// Verified blob count.
    pub blobs: usize,
    /// Blobs missing at verification time. Empty for a verified generation.
    #[serde(default)]
    pub missing_blobs: Vec<String>,
}

/// Restore-drill health recorded after a successful isolated drill.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RestoreDrillHealth {
    /// Raw CID of the exact manifest file bytes used by the drill.
    pub manifest_cid: String,
    /// Protected manifest path used by the drill.
    pub manifest_path: PathBuf,
    /// Drill completion time in Unix seconds.
    pub drilled_at_unix: u64,
}

/// Vault-bound generation health sidecar.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HealthRecord {
    /// Format version.
    pub version: u32,
    /// Vault identifier this record belongs to.
    pub vault_id: String,
    /// Last successfully verified backup generation.
    #[serde(default)]
    pub backup: Option<BackupHealth>,
    /// Last successful restore drill.
    #[serde(default)]
    pub restore_drill: Option<RestoreDrillHealth>,
}

impl HealthRecord {
    /// Returns the documented sidecar path for a vault file.
    ///
    /// The record is a sibling named `<vault file name>.health.json`.
    #[must_use]
    pub fn path_for_vault(vault_path: &Path) -> PathBuf {
        let name = vault_path.file_name().map_or_else(
            || OsString::from("keytog.vault.health.json"),
            |name| {
                let mut name = name.to_os_string();
                name.push(".health.json");
                name
            },
        );
        vault_path.with_file_name(name)
    }

    /// Reads an optional health record and validates vault binding and CIDs.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] with exit code `config` for an unsafe, malformed,
    /// unsupported, wrong-vault, or invalid-CID record.
    pub fn read(path: &Path, expected_vault_id: &str) -> Result<Option<Self>, CliError> {
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            _ => {}
        }
        let bytes = read_owner_only_bounded(path, "health record", HEALTH_FILE_LIMIT)?;
        let record: Self = serde_json::from_slice(bytes.as_slice())
            .map_err(|_| CliError::config("malformed health record"))?;
        record.validate(expected_vault_id)?;
        Ok(Some(record))
    }

    /// Writes this record owner-only and atomically.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] for an invalid record or an unsafe/I/O failure.
    pub fn write(&self, path: &Path, expected_vault_id: &str) -> Result<(), CliError> {
        self.validate(expected_vault_id)?;
        let mut bytes = Zeroizing::new(serde_json::to_vec_pretty(self)?);
        bytes.push(b'\n');
        write_replace_owner_only(path, bytes.as_slice(), "health record")
    }

    /// Records a successful backup verification, preserving drill health.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] for an existing unsafe/malformed/wrong-vault record
    /// or a write failure.
    pub fn record_backup(
        vault_path: &Path,
        expected_vault_id: &str,
        manifest_path: &Path,
        manifest_cid: &str,
        records: usize,
        blobs: usize,
        missing_blobs: Vec<String>,
    ) -> Result<(), CliError> {
        let path = Self::path_for_vault(vault_path);
        let mut record = Self::read(&path, expected_vault_id)?.unwrap_or_else(|| Self {
            version: HEALTH_VERSION,
            vault_id: expected_vault_id.to_string(),
            backup: None,
            restore_drill: None,
        });
        record.backup = Some(BackupHealth {
            manifest_cid: manifest_cid.to_string(),
            manifest_path: manifest_path.to_path_buf(),
            verified_at_unix: crate::commands::unix_now(),
            records,
            blobs,
            missing_blobs,
        });
        record.write(&path, expected_vault_id)
    }

    /// Records a successful restore drill, preserving backup health.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] for an existing unsafe/malformed/wrong-vault record
    /// or a write failure.
    pub fn record_restore_drill(
        vault_path: &Path,
        expected_vault_id: &str,
        manifest_path: &Path,
        manifest_cid: &str,
    ) -> Result<(), CliError> {
        let path = Self::path_for_vault(vault_path);
        let mut record = Self::read(&path, expected_vault_id)?.unwrap_or_else(|| Self {
            version: HEALTH_VERSION,
            vault_id: expected_vault_id.to_string(),
            backup: None,
            restore_drill: None,
        });
        record.restore_drill = Some(RestoreDrillHealth {
            manifest_cid: manifest_cid.to_string(),
            manifest_path: manifest_path.to_path_buf(),
            drilled_at_unix: crate::commands::unix_now(),
        });
        record.write(&path, expected_vault_id)
    }

    fn validate(&self, expected_vault_id: &str) -> Result<(), CliError> {
        if self.version != HEALTH_VERSION {
            return Err(CliError::config("unsupported health record version"));
        }
        if self.vault_id != expected_vault_id {
            return Err(CliError::config("health record belongs to another vault"));
        }
        if let Some(backup) = &self.backup {
            validate_raw_cid(&backup.manifest_cid, "health backup manifest CID")?;
            if backup.manifest_path.as_os_str().is_empty() {
                return Err(CliError::config("health backup manifest path is empty"));
            }
            for cid in &backup.missing_blobs {
                validate_raw_cid(cid, "health missing-blob CID")?;
            }
        }
        if let Some(drill) = &self.restore_drill {
            validate_raw_cid(&drill.manifest_cid, "health drill manifest CID")?;
            if drill.manifest_path.as_os_str().is_empty() {
                return Err(CliError::config("health drill manifest path is empty"));
            }
        }
        Ok(())
    }
}

fn validate_raw_cid(cid: &str, label: &str) -> Result<(), CliError> {
    keytog_atproto::parse_raw_cid(cid).map_err(|_| CliError::config(format!("invalid {label}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_path_is_a_sibling() {
        assert_eq!(
            HealthRecord::path_for_vault(Path::new("/tmp/vault.json")),
            PathBuf::from("/tmp/vault.json.health.json")
        );
    }

    #[test]
    fn health_rejects_wrong_vault_and_bad_cids() {
        let record = HealthRecord {
            version: HEALTH_VERSION,
            vault_id: "11111111-1111-1111-1111-111111111111".to_string(),
            backup: Some(BackupHealth {
                manifest_cid: "not-a-cid".to_string(),
                manifest_path: PathBuf::from("/tmp/manifest.json"),
                verified_at_unix: 1,
                records: 1,
                blobs: 1,
                missing_blobs: Vec::new(),
            }),
            restore_drill: None,
        };
        assert!(
            record
                .validate("11111111-1111-1111-1111-111111111111")
                .is_err()
        );
        assert!(
            record
                .validate("22222222-2222-2222-2222-222222222222")
                .is_err()
        );
    }
}
