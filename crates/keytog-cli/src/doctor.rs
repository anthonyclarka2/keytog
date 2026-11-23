//! `doctor` and `status` report renderers.
//!
//! Reports use pinned vault fields and local verification only. Nothing is
//! derived from a PDS response, and every report that mentions freshness also
//! prints the local-only warning.

use std::path::Path;

use keytog_atproto::{
    CastleLoadLimits, CastleRepository, FileAnchorPublisher, FileCastleHeadStore,
    FileKeepHeadStore, FileKeepIndexStore, KeepLoadLimits, KeepRepository, LocalReplicaAdapter,
    StorageAdapter, TownLoadLimits, TownRepository,
};
use keytog_core::backup::BackupManifest;
use keytog_core::keep::KeepTrustPin;
use keytog_core::keys::XWingPublicKey;
use keytog_core::town::TownTrustPin;
use serde::Serialize;

use crate::error::CliError;
use crate::vault::{VaultConfig, decode_pk_recovery};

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
pub async fn render(
    config: &VaultConfig,
    _vault: &Path,
    production: bool,
    _dry_run: bool,
) -> Result<(), CliError> {
    config.require_writable_namespace(production)?;
    let vault_id = config.vault_id_parsed()?;
    let town_pin = TownTrustPin::new(&config.repository_did, vault_id, &config.tak_did_key)
        .map_err(|error| CliError::config(error.to_string()))?;
    let recovery = decode_pk_recovery(&config.pk_recovery)?;
    let recovery = XWingPublicKey::try_from(recovery.as_slice())
        .map_err(|_| CliError::config("invalid pkRecovery"))?;
    let keep_pin = KeepTrustPin::new(
        &config.repository_did,
        vault_id,
        &recovery,
        &config.principal_device_did_key,
    )
    .map_err(|error| CliError::config(error.to_string()))?;

    let mut anchor = checkpoint(&config.anchor_path);
    let mut castle_head = checkpoint(&config.castle_checkpoint_path);
    let mut keep_head = checkpoint(&config.keep_checkpoint_path);
    let mut keep_index = checkpoint(&config.keep_index_path);
    let mut missing_blobs = Vec::new();

    if config.replica_path.is_dir() {
        let adapter = LocalReplicaAdapter::open(
            &config.replica_path,
            &config.repository_did,
            &config.vault_id,
        )
        .await?;
        let anchors = FileAnchorPublisher::open(&config.anchor_path).await?;
        let castle_store =
            FileCastleHeadStore::open(&config.castle_checkpoint_path, &town_pin).await?;
        let keep_head_store =
            FileKeepHeadStore::open(&config.keep_checkpoint_path, &keep_pin).await?;
        let keep_index_store = FileKeepIndexStore::open(&config.keep_index_path, &keep_pin).await?;

        let limits = TownLoadLimits::new(100, 1_000_000, 256 * 1024 * 1024, 64, 200_000)?;
        if let Ok(summary) = TownRepository::load(&adapter, &anchors, &town_pin, &limits).await {
            anchor.rollback_checked = Some(summary.rollback_checked);
        }
        if let Ok(state) = CastleRepository::load_state(
            &adapter,
            &town_pin,
            &castle_store,
            &CastleLoadLimits::default(),
        )
        .await
        {
            castle_head.rollback_checked = Some(state.require_checked().is_ok());
        }
        if let Ok(state) = KeepRepository::load_state(
            &adapter,
            &keep_pin,
            &keep_head_store,
            &keep_index_store,
            &KeepLoadLimits::default(),
        )
        .await
        {
            let checked = state.require_checked().is_ok();
            keep_head.rollback_checked = Some(checked);
            keep_index.rollback_checked = Some(checked);
        }
        if let Some(path) = &config.last_backup_manifest_path
            && let Ok(bytes) = crate::vault::read_owner_only(path, "backup manifest")
            && let Ok(manifest) = serde_json::from_slice::<BackupManifest>(bytes.as_slice())
        {
            for blob in &manifest.blobs {
                if adapter.get_blob(&blob.blob_cid).await.is_err() {
                    missing_blobs.push(blob.blob_cid.clone());
                }
            }
        }
    }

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
        anchor,
        castle_head,
        keep_head,
        keep_index,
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
        missing_blobs,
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
