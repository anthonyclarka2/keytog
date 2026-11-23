//! `doctor` and `status` report renderers.
//!
//! Reports use pinned vault fields only; nothing is derived from a PDS
//! response. Freshness is reported as `rollback_checked` and every report that
//! mentions it also prints the local-only warning.

use std::path::Path;

use serde::Serialize;

use crate::error::CliError;
use crate::vault::VaultConfig;

/// Local checkpoint freshness for one zone.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CheckpointStatus {
    path: String,
    exists: bool,
    modified_unix: Option<u64>,
    rollback_checked: Option<bool>,
}

/// The full report.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Report<'a> {
    version: u32,
    binary_version: &'static str,
    format_version: u32,
    vault_id: &'a str,
    repository_did: &'a str,
    pds_url: &'a str,
    space_did: Option<&'a str>,
    namespace: &'a str,
    namespace_placeholder: bool,
    tak_did_key: &'a str,
    principal_device_did_key: &'a str,
    anchor: CheckpointStatus,
    castle_head: CheckpointStatus,
    keep_head: CheckpointStatus,
    keep_index: CheckpointStatus,
    recovery_set_id: Option<&'a str>,
    recovery_threshold: u8,
    recovery_share_count: u8,
    recovery_holders: &'a [String],
    last_restore_drill_at: Option<&'a str>,
    last_backup_verified_at: Option<&'a str>,
    last_backup_manifest_path: Option<String>,
    missing_blobs: Vec<String>,
    local_checkpoint_warning: &'static str,
}

/// Renders `doctor`/`status` JSON on stdout.
pub fn render(config: &VaultConfig, _vault: &Path, _dry_run: bool) -> Result<(), CliError> {
    config.require_writable_namespace(false)?;
    let report = Report {
        version: config.version,
        binary_version: env!("CARGO_PKG_VERSION"),
        format_version: config.version,
        vault_id: &config.vault_id,
        repository_did: &config.repository_did,
        pds_url: &config.pds_url,
        space_did: config.space_did.as_deref(),
        namespace: &config.namespace,
        namespace_placeholder: config.namespace == crate::vault::PLACEHOLDER_NAMESPACE,
        tak_did_key: &config.tak_did_key,
        principal_device_did_key: &config.principal_device_did_key,
        anchor: checkpoint(&config.anchor_path),
        castle_head: checkpoint(&config.castle_checkpoint_path),
        keep_head: checkpoint(&config.keep_checkpoint_path),
        keep_index: checkpoint(&config.keep_index_path),
        recovery_set_id: config.recovery_set_id.as_deref(),
        recovery_threshold: config.recovery_threshold,
        recovery_share_count: config.recovery_share_count,
        recovery_holders: &config.recovery_holders,
        last_restore_drill_at: config.last_restore_drill_at.as_deref(),
        last_backup_verified_at: config.last_backup_verified_at.as_deref(),
        last_backup_manifest_path: config
            .last_backup_manifest_path
            .as_ref()
            .map(|path| path.display().to_string()),
        missing_blobs: Vec::new(),
        local_checkpoint_warning: "Local checkpoint. Not an external witness.",
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn checkpoint(path: &Path) -> CheckpointStatus {
    let metadata = std::fs::metadata(path).ok();
    CheckpointStatus {
        path: path.display().to_string(),
        exists: metadata.is_some(),
        modified_unix: metadata
            .and_then(|metadata| metadata.modified().ok())
            .and_then(|modified| modified.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_secs()),
        rollback_checked: None,
    }
}
