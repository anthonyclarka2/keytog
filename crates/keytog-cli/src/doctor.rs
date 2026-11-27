//! `doctor` and `status` report renderers.
//!
//! Reports use pinned vault fields and local verification only. Nothing is
//! derived from a PDS response, and every report that mentions freshness also
//! prints the local-only warning. `doctor` and `status` are read-only, so a vault
//! whose placeholder-namespace write permission is absent still reports.
//!
//! Each zone carries an explicit `ok`, `failed`, or `absent` health state.
//! Failed verification or a failed/stale recorded generation still prints the
//! report on stdout, then exits `verification` (4) with a stderr diagnostic.

use std::fmt::Display;
use std::path::Path;

use keytog_atproto::space::{
    SpaceCompatStatus, space_compat, space_compat_for, space_unsupported_reason,
};
use keytog_atproto::{
    CastleLoadLimits, CastleRepository, FileAnchorPublisher, FileCastleHeadStore,
    FileKeepHeadStore, FileKeepIndexStore, KeepLoadLimits, KeepRepository, LocalReplicaAdapter,
    StorageAdapter, TownLoadLimits, TownRepository,
};
use keytog_core::keep::KeepTrustPin;
use keytog_core::keys::XWingPublicKey;
use keytog_core::town::TownTrustPin;
use serde::Serialize;

use crate::backup_cmd::read_manifest;
use crate::error::CliError;
use crate::health::{BackupHealth, HealthRecord, RestoreDrillHealth};
use crate::vault::{
    SPACE_CONFIDENTIALITY_CAVEAT, StoragePlacement, VaultConfig, decode_pk_recovery,
};

const OK: &str = "ok";
const FAILED: &str = "failed";
const ABSENT: &str = "absent";

/// Local checkpoint freshness for one zone.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CheckpointStatus {
    path: String,
    exists: bool,
    modified_unix: Option<u64>,
    rollback_checked: Option<bool>,
    status: &'static str,
    error: Option<String>,
}

/// Explicit health for one zone.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ZoneHealth {
    status: &'static str,
    error: Option<String>,
    rollback_checked: Option<bool>,
}

impl ZoneHealth {
    fn ok(rollback_checked: bool) -> Self {
        Self {
            status: OK,
            error: None,
            rollback_checked: Some(rollback_checked),
        }
    }

    fn absent() -> Self {
        Self {
            status: ABSENT,
            error: None,
            rollback_checked: None,
        }
    }

    fn failed(error: impl Display) -> Self {
        Self {
            status: FAILED,
            error: Some(redact(error)),
            rollback_checked: None,
        }
    }
}

/// Explicit health for the recorded backup generation.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct BackupHealthView {
    status: &'static str,
    error: Option<String>,
    manifest_cid: Option<String>,
    manifest_path: Option<String>,
    verified_at_unix: Option<u64>,
    records: Option<usize>,
    blobs: Option<usize>,
    recorded_missing_blobs: Vec<String>,
    missing_blobs: Vec<String>,
}

impl BackupHealthView {
    fn absent() -> Self {
        Self {
            status: ABSENT,
            error: None,
            manifest_cid: None,
            manifest_path: None,
            verified_at_unix: None,
            records: None,
            blobs: None,
            recorded_missing_blobs: Vec::new(),
            missing_blobs: Vec::new(),
        }
    }

    fn from_record(record: &BackupHealth) -> Self {
        Self {
            status: OK,
            error: None,
            manifest_cid: Some(record.manifest_cid.clone()),
            manifest_path: Some(record.manifest_path.display().to_string()),
            verified_at_unix: Some(record.verified_at_unix),
            records: Some(record.records),
            blobs: Some(record.blobs),
            recorded_missing_blobs: record.missing_blobs.clone(),
            missing_blobs: Vec::new(),
        }
    }

    fn fail(&mut self, error: impl Display) {
        self.status = FAILED;
        self.error = Some(redact(error));
    }
}

/// Explicit health for the recorded restore drill.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RestoreDrillHealthView {
    status: &'static str,
    error: Option<String>,
    manifest_cid: Option<String>,
    manifest_path: Option<String>,
    drilled_at_unix: Option<u64>,
}

impl RestoreDrillHealthView {
    fn absent() -> Self {
        Self {
            status: ABSENT,
            error: None,
            manifest_cid: None,
            manifest_path: None,
            drilled_at_unix: None,
        }
    }

    fn from_record(record: &RestoreDrillHealth) -> Self {
        Self {
            status: OK,
            error: None,
            manifest_cid: Some(record.manifest_cid.clone()),
            manifest_path: Some(record.manifest_path.display().to_string()),
            drilled_at_unix: Some(record.drilled_at_unix),
        }
    }

    fn fail(&mut self, error: impl Display) {
        self.status = FAILED;
        self.error = Some(redact(error));
    }
}

/// Explicit health section shared by `doctor` and `status`.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct HealthReport {
    town: ZoneHealth,
    castle: ZoneHealth,
    keep: ZoneHealth,
    backup: BackupHealthView,
    restore_drill: RestoreDrillHealthView,
}

impl HealthReport {
    fn has_failure(&self) -> bool {
        [&self.town, &self.castle, &self.keep]
            .iter()
            .any(|zone| zone.status == FAILED)
            || self.backup.status == FAILED
            || self.restore_drill.status == FAILED
    }
}

/// Verification output plus display fields taken from the health record.
struct HealthComputation {
    health: HealthReport,
    missing_blobs: Vec<String>,
    backup_verified_at: Option<String>,
    backup_manifest_path: Option<String>,
    restore_drill_at: Option<String>,
}

/// The pinned Space matrix verdict plus host facts.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SpaceMatrixStatus {
    status: &'static str,
    branch_commit: Option<&'static str>,
    checked_date: Option<&'static str>,
    checked_unix: Option<i64>,
    max_age_seconds: Option<i64>,
    host_supported: bool,
    unsupported_reason: Option<&'static str>,
}

/// The full `doctor` report.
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
    storage: StoragePlacement,
    storage_fallback_reason: Option<&'a str>,
    space_matrix: SpaceMatrixStatus,
    space_confidentiality_caveat: &'static str,
    namespace: &'a str,
    namespace_placeholder: bool,
    placeholder_writes_allowed: bool,
    tak_did_key: &'a str,
    principal_device_did_key: &'a str,
    anchor: CheckpointStatus,
    castle_head: CheckpointStatus,
    keep_head: CheckpointStatus,
    keep_index: CheckpointStatus,
    health: &'a HealthReport,
    recovery_set_id: Option<&'a str>,
    recovery_threshold: u8,
    recovery_share_count: u8,
    recovery_holders: &'a [String],
    last_restore_drill_at: Option<String>,
    last_backup_verified_at: Option<String>,
    last_backup_manifest_path: Option<String>,
    missing_blobs: Vec<String>,
    local_checkpoint_warning: &'static str,
}

/// The compact `status` report.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CompactReport<'a> {
    version: u32,
    binary_version: &'static str,
    vault_id: &'a str,
    repository_did: &'a str,
    pds_url: &'a str,
    space_did: Option<&'a str>,
    storage: StoragePlacement,
    storage_fallback_reason: Option<&'a str>,
    space_compat_status: &'static str,
    space_host_supported: bool,
    namespace: &'a str,
    namespace_placeholder: bool,
    placeholder_writes_allowed: bool,
    health: &'a HealthReport,
    local_checkpoint_warning: &'static str,
}

/// Renders `doctor` (`compact == false`) or `status` (`compact == true`) JSON
/// on stdout.
pub async fn render(
    config: &VaultConfig,
    vault: &Path,
    production: bool,
    _dry_run: bool,
    compact: bool,
) -> Result<(), CliError> {
    if production {
        return Err(CliError::config(
            "production writes are blocked while the dev.keytog namespace is compiled in",
        ));
    }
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

    let space_status = space_compat_for(
        &config.pds_url,
        i64::try_from(crate::commands::unix_now()).unwrap_or(i64::MAX),
    );
    let space_host_supported = !space_status.is_unsupported_host();
    let placeholder_writes_allowed =
        config.is_placeholder_namespace() && config.allow_placeholder_namespace;
    let computation = compute_health(config, &town_pin, &keep_pin, vault).await;
    let failed = computation.health.has_failure();

    if compact {
        let report = CompactReport {
            version: config.version,
            binary_version: env!("CARGO_PKG_VERSION"),
            vault_id: &config.vault_id,
            repository_did: &config.repository_did,
            pds_url: &config.pds_url,
            space_did: config.space_did.as_deref(),
            storage: config.storage,
            storage_fallback_reason: config.storage_fallback_reason.as_deref(),
            space_compat_status: status_name(space_status),
            space_host_supported,
            namespace: &config.namespace,
            namespace_placeholder: config.is_placeholder_namespace(),
            placeholder_writes_allowed,
            health: &computation.health,
            local_checkpoint_warning: "Local checkpoint. Not an external witness.",
        };
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let mut anchor = checkpoint(&config.anchor_path);
        let mut castle_head = checkpoint(&config.castle_checkpoint_path);
        let mut keep_head = checkpoint(&config.keep_checkpoint_path);
        let mut keep_index = checkpoint(&config.keep_index_path);
        apply_zone(&mut anchor, &computation.health.town);
        apply_zone(&mut castle_head, &computation.health.castle);
        apply_zone(&mut keep_head, &computation.health.keep);
        apply_zone(&mut keep_index, &computation.health.keep);

        let pinned = space_compat();
        let report = Report {
            version: config.version,
            binary_version: env!("CARGO_PKG_VERSION"),
            format_version: config.version,
            vault_id: &config.vault_id,
            repository_did: &config.repository_did,
            pds_url: &config.pds_url,
            space_did: config.space_did.as_deref(),
            storage: config.storage,
            storage_fallback_reason: config.storage_fallback_reason.as_deref(),
            space_matrix: SpaceMatrixStatus {
                status: status_name(space_status),
                branch_commit: Some(pinned.branch_commit),
                checked_date: Some(pinned.checked_date),
                checked_unix: Some(pinned.checked_unix),
                max_age_seconds: Some(pinned.max_age_seconds),
                host_supported: space_host_supported,
                unsupported_reason: if space_host_supported {
                    None
                } else {
                    space_unsupported_reason(&config.pds_url)
                },
            },
            space_confidentiality_caveat: SPACE_CONFIDENTIALITY_CAVEAT,
            namespace: &config.namespace,
            namespace_placeholder: config.is_placeholder_namespace(),
            placeholder_writes_allowed,
            tak_did_key: &config.tak_did_key,
            principal_device_did_key: &config.principal_device_did_key,
            anchor,
            castle_head,
            keep_head,
            keep_index,
            health: &computation.health,
            recovery_set_id: config.recovery_set_id.as_deref(),
            recovery_threshold: config.recovery_threshold,
            recovery_share_count: config.recovery_share_count,
            recovery_holders: &config.recovery_holders,
            last_restore_drill_at: computation
                .restore_drill_at
                .or_else(|| config.last_restore_drill_at.clone()),
            last_backup_verified_at: computation
                .backup_verified_at
                .or_else(|| config.last_backup_verified_at.clone()),
            last_backup_manifest_path: computation.backup_manifest_path.or_else(|| {
                config
                    .last_backup_manifest_path
                    .as_ref()
                    .map(|path| path.display().to_string())
            }),
            missing_blobs: computation.missing_blobs,
            local_checkpoint_warning: "Local checkpoint. Not an external witness.",
        };
        println!("{}", serde_json::to_string_pretty(&report)?);
    }

    if failed {
        return Err(CliError::verification(
            "health verification failed; see the report",
        ));
    }
    Ok(())
}

async fn compute_health(
    config: &VaultConfig,
    town_pin: &TownTrustPin,
    keep_pin: &KeepTrustPin,
    vault_path: &Path,
) -> HealthComputation {
    let record_path = HealthRecord::path_for_vault(vault_path);
    let (record, record_error) = match HealthRecord::read(&record_path, &config.vault_id) {
        Ok(record) => (record, None),
        Err(error) => (None, Some(redact(error))),
    };

    let mut town = ZoneHealth::absent();
    let mut castle = ZoneHealth::absent();
    let mut keep = ZoneHealth::absent();
    let mut adapter = None;
    if config.replica_path.is_dir() {
        match LocalReplicaAdapter::open_read_only(
            &config.replica_path,
            &config.repository_did,
            &config.vault_id,
        )
        .await
        {
            Ok(opened) => adapter = Some(opened),
            Err(error) => {
                let text = redact(error);
                town = ZoneHealth::failed(&text);
                castle = ZoneHealth::failed(&text);
                keep = ZoneHealth::failed(&text);
            }
        }
    }
    if let Some(adapter) = &adapter {
        match FileAnchorPublisher::open_read_only(&config.anchor_path).await {
            Err(error) => town = ZoneHealth::failed(error),
            Ok(anchors) => {
                let limits =
                    match TownLoadLimits::new(100, 1_000_000, 256 * 1024 * 1024, 64, 200_000) {
                        Ok(limits) => Some(limits),
                        Err(error) => {
                            town = ZoneHealth::failed(error);
                            None
                        }
                    };
                if let Some(limits) = limits {
                    town = match TownRepository::load(adapter, &anchors, town_pin, &limits).await {
                        Ok(summary) => ZoneHealth::ok(summary.rollback_checked),
                        Err(error) => ZoneHealth::failed(error),
                    };
                }
            }
        }
        match FileCastleHeadStore::open_read_only(&config.castle_checkpoint_path, town_pin).await {
            Err(error) => castle = ZoneHealth::failed(error),
            Ok(store) => {
                castle = match CastleRepository::load_state(
                    adapter,
                    town_pin,
                    &store,
                    &CastleLoadLimits::default(),
                )
                .await
                {
                    Ok(state) => ZoneHealth::ok(state.require_checked().is_ok()),
                    Err(error) => ZoneHealth::failed(error),
                };
            }
        }
        match FileKeepHeadStore::open_read_only(&config.keep_checkpoint_path, keep_pin).await {
            Err(error) => keep = ZoneHealth::failed(error),
            Ok(head_store) => {
                match FileKeepIndexStore::open_read_only(&config.keep_index_path, keep_pin).await {
                    Err(error) => keep = ZoneHealth::failed(error),
                    Ok(index_store) => {
                        keep = match KeepRepository::load_state(
                            adapter,
                            keep_pin,
                            &head_store,
                            &index_store,
                            &KeepLoadLimits::default(),
                        )
                        .await
                        {
                            Ok(state) => ZoneHealth::ok(state.require_checked().is_ok()),
                            Err(error) => ZoneHealth::failed(error),
                        };
                    }
                }
            }
        }
    }

    let mut backup = BackupHealthView::absent();
    let mut restore_drill = RestoreDrillHealthView::absent();
    let mut missing_blobs = Vec::new();
    if let Some(error) = &record_error {
        backup.fail(error);
        restore_drill.fail(error);
    } else if let Some(record) = &record {
        if let Some(recorded) = &record.backup {
            backup = BackupHealthView::from_record(recorded);
            match read_manifest(&recorded.manifest_path) {
                Err(error) => backup.fail(error),
                Ok(parsed) => {
                    if parsed.cid != recorded.manifest_cid {
                        backup.fail("recorded manifest CID does not match the file contents");
                    } else if !recorded.missing_blobs.is_empty() {
                        missing_blobs = recorded.missing_blobs.clone();
                        backup.fail("recorded generation has missing blobs");
                    } else if let Some(adapter) = &adapter {
                        for blob in &parsed.manifest.blobs {
                            if adapter.get_blob(&blob.blob_cid).await.is_err() {
                                missing_blobs.push(blob.blob_cid.clone());
                            }
                        }
                        if missing_blobs.is_empty() {
                            backup.status = OK;
                        } else {
                            backup.fail("referenced blobs are missing");
                        }
                    } else {
                        backup.fail("replica is unavailable for generation verification");
                    }
                }
            }
            backup.missing_blobs = missing_blobs.clone();
        }
        if let Some(recorded) = &record.restore_drill {
            restore_drill = RestoreDrillHealthView::from_record(recorded);
            match read_manifest(&recorded.manifest_path) {
                Ok(parsed) if parsed.cid == recorded.manifest_cid => {}
                Ok(_) => restore_drill.fail("recorded drill manifest CID does not match"),
                Err(error) => restore_drill.fail(error),
            }
        }
    }

    let backup_verified_at = record
        .as_ref()
        .and_then(|record| record.backup.as_ref())
        .map(|backup| backup.verified_at_unix.to_string());
    let backup_manifest_path = record
        .as_ref()
        .and_then(|record| record.backup.as_ref())
        .map(|backup| backup.manifest_path.display().to_string());
    let restore_drill_at = record
        .as_ref()
        .and_then(|record| record.restore_drill.as_ref())
        .map(|drill| drill.drilled_at_unix.to_string());

    HealthComputation {
        health: HealthReport {
            town,
            castle,
            keep,
            backup,
            restore_drill,
        },
        missing_blobs,
        backup_verified_at,
        backup_manifest_path,
        restore_drill_at,
    }
}

fn apply_zone(checkpoint: &mut CheckpointStatus, zone: &ZoneHealth) {
    checkpoint.status = zone.status;
    checkpoint.error = zone.error.clone();
    checkpoint.rollback_checked = zone.rollback_checked;
}

fn redact(error: impl Display) -> String {
    crate::error::sanitize(&error.to_string())
}

fn status_name(status: SpaceCompatStatus) -> &'static str {
    match status {
        SpaceCompatStatus::Supported(_) => "supported",
        SpaceCompatStatus::StaleMatrix(_) => "staleMatrix",
        SpaceCompatStatus::UnsupportedHost => "unsupportedHost",
    }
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
        status: ABSENT,
        error: None,
    }
}
