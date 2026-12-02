//! Backup and restore command handlers.

use std::path::{Path, PathBuf};

use keytog_atproto::{
    CastleLoadLimits, CastleRepository, CastleRestoreVerify, FileCastleHeadStore,
    FileKeepHeadStore, FileKeepIndexStore, KeepHeadStore, KeepLoadLimits, KeepRepository,
    KeepRestoreVerify, LocalReplicaAdapter, RestoreVerifyContext, StorageAdapter, StoredKeepHead,
    TransferVerifyContext, backup_vault_with_chain, plan_backup_with_chain, restore_vault,
    validate_keep_head_chain, verify_backup, verify_restored_vault,
};
use keytog_core::backup::{BackupLimits, BackupManifest, EvidenceKey};
use keytog_core::container::ZoneId;
use serde::{Deserialize, Serialize};

use crate::cli::{
    BackupCommand, BackupCreateArgs, BackupVerifyArgs, RestoreAction, RestoreDrillArgs,
};
use crate::commands::{consequence, print_json, require_typed_confirmation};
use crate::error::CliError;
use crate::generation::{GenerationLock, StagedGeneration};
use crate::health::HealthRecord;
use crate::session::VaultSession;
use crate::temp_owned::OwnedTempDir;
use crate::vault::StagedFile;

const EVIDENCE_LIMIT: usize = 1024 * 1024;
const KEEP_HEAD_COLLECTION: &str = "dev.keytog.keepHead";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BackupReport {
    records: usize,
    blobs: usize,
    manifest_path: String,
    dry_run: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RestoreReportView {
    records_restored: usize,
    blobs_restored: usize,
    generation_equivalent: bool,
    town_rollback_checked: Option<bool>,
    castle_rollback_checked: Option<bool>,
    keep_rollback_checked: Option<bool>,
    verified_samples: Vec<SampleView>,
    missing_blobs: Vec<String>,
    local_checkpoint_warning: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SampleView {
    zone: &'static str,
    rkey: String,
    object_id: String,
}

/// Evidence format version written by `backup create` and read by `restore`.
const EVIDENCE_VERSION: u32 = 2;

/// Evidence document written by `backup create` and read by `restore`.
///
/// Version 2 stores generation-bound HMAC-SHA-256 sample values instead of
/// plaintext content digests.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EvidenceFile {
    version: u32,
    vault_id: String,
    manifest_cid: String,
    castle: Vec<EvidenceSample>,
    keep: Vec<EvidenceSample>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EvidenceSample {
    rkey: String,
    hmac_sha256: String,
}

#[derive(Deserialize)]
struct EvidenceVersion {
    version: u32,
}

/// A parsed manifest plus the CID of the exact manifest file bytes.
pub(crate) struct ParsedManifest {
    pub(crate) manifest: BackupManifest,
    pub(crate) cid: String,
}

pub async fn backup(
    session: &VaultSession,
    command: BackupCommand,
    vault_path: &Path,
    dry_run: bool,
    _yes: bool,
) -> Result<(), CliError> {
    match command {
        BackupCommand::Create(args) => create(session, &args, vault_path, dry_run).await,
        BackupCommand::Verify(args) => verify(session, &args, vault_path, dry_run).await,
    }
}

async fn create(
    session: &VaultSession,
    args: &BackupCreateArgs,
    vault_path: &Path,
    dry_run: bool,
) -> Result<(), CliError> {
    consequence(
        "Records and content-addressed blobs are copied and CID-verified. Keep the backup manifest, signer file, trust pins, checkpoints, and recovery shares separately.",
    );
    if args.evidence.as_ref() == Some(&args.manifest) {
        return Err(CliError::usage(
            "--manifest and --evidence must be different paths",
        ));
    }
    let transfer = transfer_context(session, true, true);
    let limits = BackupLimits::DEFAULT;
    let keep_chain = session_keep_chain(session).await?;
    let manifest =
        plan_backup_with_chain(&session.adapter, &transfer, &limits, &keep_chain).await?;
    if dry_run {
        // Match the real path without creating the generation lock or any
        // staging/output files: only an absent destination or a completed
        // generation that verifies against this manifest is acceptable.
        match destination_state(&args.dest)? {
            DestinationState::Absent => {}
            DestinationState::Directory => {
                let dest = LocalReplicaAdapter::open_read_only(
                    &args.dest,
                    &session.config.repository_did,
                    &session.config.vault_id,
                )
                .await
                .map_err(|_| {
                    CliError::conflict("destination is not a completed generation for this backup")
                })?;
                verify_backup(&dest, &manifest, &transfer, &limits)
                    .await
                    .map_err(|_| {
                        CliError::conflict(
                            "destination is not a completed generation for this backup",
                        )
                    })?;
            }
        }
        let mut manifest_bytes = manifest.to_json_bytes()?;
        manifest_bytes.push(b'\n');
        let manifest_cid = atproto_dasl::compute_raw_cid(&manifest_bytes).to_string();
        let evidence_bytes = match &args.evidence {
            Some(_) => Some(build_evidence(session, &manifest_cid).await?),
            None => None,
        };
        if let Some(bytes) = &evidence_bytes {
            let _ = parse_evidence(bytes, &session.config.vault_id, &manifest_cid)?;
        }
        preflight_metadata(
            &args.manifest,
            &manifest_bytes,
            "backup manifest",
            crate::vault::BACKUP_MANIFEST_LIMIT,
        )?;
        if let (Some(path), Some(bytes)) = (&args.evidence, &evidence_bytes) {
            preflight_metadata(path, bytes, "sample evidence", EVIDENCE_LIMIT)?;
        }
        return print_json(&BackupReport {
            records: manifest.records.len(),
            blobs: manifest.blobs.len(),
            manifest_path: args.manifest.display().to_string(),
            dry_run,
        });
    }
    let _lock = GenerationLock::acquire(&args.dest)?;
    let (published, manifest_cid) = match destination_state(&args.dest)? {
        DestinationState::Absent => {
            let staged = StagedGeneration::prepare(&args.dest, "backup", &session.config.vault_id)?;
            let dest = LocalReplicaAdapter::open(
                staged.path(),
                &session.config.repository_did,
                &session.config.vault_id,
            )
            .await?;
            let published =
                backup_vault_with_chain(&session.adapter, &dest, &transfer, &limits, &keep_chain)
                    .await?;
            verify_backup(&dest, &published, &transfer, &limits).await?;
            drop(dest);

            let mut manifest_bytes = published.to_json_bytes()?;
            manifest_bytes.push(b'\n');
            let manifest_cid = atproto_dasl::compute_raw_cid(&manifest_bytes).to_string();
            let evidence_bytes = match &args.evidence {
                Some(_) => Some(build_evidence(session, &manifest_cid).await?),
                None => None,
            };
            if let Some(bytes) = &evidence_bytes {
                let _ = parse_evidence(bytes, &session.config.vault_id, &manifest_cid)?;
            }
            let staged_manifest = stage_metadata(
                &args.manifest,
                &manifest_bytes,
                "backup manifest",
                crate::vault::BACKUP_MANIFEST_LIMIT,
            )?;
            let staged_evidence = match (&args.evidence, &evidence_bytes) {
                (Some(path), Some(bytes)) => {
                    stage_metadata(path, bytes, "sample evidence", EVIDENCE_LIMIT)?
                }
                _ => None,
            };
            staged.activate()?;
            publish_metadata(staged_manifest)?;
            publish_metadata(staged_evidence)?;
            (published, manifest_cid)
        }
        DestinationState::Directory => {
            let dest = LocalReplicaAdapter::open_read_only(
                &args.dest,
                &session.config.repository_did,
                &session.config.vault_id,
            )
            .await;
            let completed = match dest {
                Ok(dest) => verify_backup(&dest, &manifest, &transfer, &limits)
                    .await
                    .is_ok(),
                Err(_) => false,
            };
            if !completed {
                return Err(CliError::conflict(
                    "destination is not a completed generation for this backup",
                ));
            }
            let mut manifest_bytes = manifest.to_json_bytes()?;
            manifest_bytes.push(b'\n');
            let manifest_cid = atproto_dasl::compute_raw_cid(&manifest_bytes).to_string();
            let evidence_bytes = match &args.evidence {
                Some(_) => Some(build_evidence(session, &manifest_cid).await?),
                None => None,
            };
            if let Some(bytes) = &evidence_bytes {
                let _ = parse_evidence(bytes, &session.config.vault_id, &manifest_cid)?;
            }
            publish_metadata(stage_metadata(
                &args.manifest,
                &manifest_bytes,
                "backup manifest",
                crate::vault::BACKUP_MANIFEST_LIMIT,
            )?)?;
            if let (Some(path), Some(bytes)) = (&args.evidence, &evidence_bytes) {
                publish_metadata(stage_metadata(
                    path,
                    bytes,
                    "sample evidence",
                    EVIDENCE_LIMIT,
                )?)?;
            }
            (manifest, manifest_cid)
        }
    };
    HealthRecord::record_backup(
        vault_path,
        &session.config.vault_id,
        &args.manifest,
        &manifest_cid,
        published.records.len(),
        published.blobs.len(),
        Vec::new(),
    )?;
    print_json(&BackupReport {
        records: published.records.len(),
        blobs: published.blobs.len(),
        manifest_path: args.manifest.display().to_string(),
        dry_run,
    })
}

async fn verify(
    session: &VaultSession,
    args: &BackupVerifyArgs,
    vault_path: &Path,
    dry_run: bool,
) -> Result<(), CliError> {
    let manifest = read_manifest(&args.manifest)?;
    let transfer = transfer_context(session, true, true);
    let replica = LocalReplicaAdapter::open_read_only(
        &args.replica,
        &session.config.repository_did,
        &session.config.vault_id,
    )
    .await?;
    verify_backup(
        &replica,
        &manifest.manifest,
        &transfer,
        &BackupLimits::DEFAULT,
    )
    .await?;
    if !dry_run {
        HealthRecord::record_backup(
            vault_path,
            &session.config.vault_id,
            &args.manifest,
            &manifest.cid,
            manifest.manifest.records.len(),
            manifest.manifest.blobs.len(),
            Vec::new(),
        )?;
    }
    print_json(&serde_json::json!({
        "verified": true,
        "records": manifest.manifest.records.len(),
        "blobs": manifest.manifest.blobs.len(),
    }))
}

#[allow(clippy::too_many_arguments)]
pub async fn restore(
    session: &VaultSession,
    action: Option<RestoreAction>,
    manifest: Option<PathBuf>,
    source: Option<PathBuf>,
    dest: Option<PathBuf>,
    evidence: Option<PathBuf>,
    confirm: Option<String>,
    vault_path: &Path,
    dry_run: bool,
    _yes: bool,
) -> Result<(), CliError> {
    match action {
        Some(RestoreAction::Drill(args)) => drill(session, &args, vault_path, dry_run).await,
        None => {
            let manifest = manifest.ok_or_else(|| CliError::usage("--manifest is required"))?;
            let dest = dest.ok_or_else(|| CliError::usage("--dest is required"))?;
            let evidence = evidence.ok_or_else(|| CliError::usage("--evidence is required"))?;
            let parsed = read_manifest(&manifest)?;
            let evidence = read_evidence(&evidence, &session.config.vault_id, &parsed.cid)?;
            require_typed_confirmation(
                confirm.as_deref(),
                &format!("restore {}", manifest.display()),
            )?;
            consequence("Restore writes only to a fresh destination and never alters the source.");
            if let Some(source) = source {
                let source = if dry_run {
                    LocalReplicaAdapter::open_read_only(
                        &source,
                        &session.config.repository_did,
                        &session.config.vault_id,
                    )
                    .await?
                } else {
                    LocalReplicaAdapter::open(
                        &source,
                        &session.config.repository_did,
                        &session.config.vault_id,
                    )
                    .await?
                };
                run_restore(
                    session,
                    &source,
                    &dest,
                    &parsed.manifest,
                    &evidence,
                    dry_run,
                )
                .await
            } else {
                run_restore(
                    session,
                    &session.adapter,
                    &dest,
                    &parsed.manifest,
                    &evidence,
                    dry_run,
                )
                .await
            }
        }
    }
}

async fn drill(
    session: &VaultSession,
    args: &RestoreDrillArgs,
    vault_path: &Path,
    dry_run: bool,
) -> Result<(), CliError> {
    consequence("The drill leaves the source intact and restores into a fresh destination.");
    require_typed_confirmation(
        args.confirm.as_deref(),
        &format!("drill {}", args.manifest.display()),
    )?;
    let manifest = read_manifest(&args.manifest)?;
    let evidence = read_evidence(&args.evidence, &session.config.vault_id, &manifest.cid)?;
    let source = if dry_run {
        LocalReplicaAdapter::open_read_only(
            &args.source,
            &session.config.repository_did,
            &session.config.vault_id,
        )
        .await?
    } else {
        LocalReplicaAdapter::open(
            &args.source,
            &session.config.repository_did,
            &session.config.vault_id,
        )
        .await?
    };
    run_restore(
        session,
        &source,
        &args.dest,
        &manifest.manifest,
        &evidence,
        dry_run,
    )
    .await?;
    if !dry_run {
        HealthRecord::record_restore_drill(
            vault_path,
            &session.config.vault_id,
            &args.manifest,
            &manifest.cid,
        )?;
    }
    Ok(())
}

async fn run_restore<A: StorageAdapter>(
    session: &VaultSession,
    source: &A,
    dest_path: &Path,
    manifest: &BackupManifest,
    evidence: &EvidenceFile,
    dry_run: bool,
) -> Result<(), CliError> {
    let transfer = transfer_context(session, true, true);
    let keep_chain = validate_keep_head_chain(manifest, &session.keep_pin, &BackupLimits::DEFAULT)?;
    let existing_heads = if keep_chain.is_empty() {
        0
    } else {
        check_keep_chain_prefix(session, &keep_chain).await?
    };
    let castle_samples = evidence_hmacs(&evidence.castle)?;
    let keep_samples = evidence_hmacs(&evidence.keep)?;
    let castle_state = if castle_samples.is_empty() {
        None
    } else {
        Some(load_castle_state(source, &session.town_pin).await?)
    };
    let keep_state = if keep_samples.is_empty() {
        None
    } else {
        Some(load_keep_state(source, &session.keep_pin).await?)
    };
    let castle_keys = match &castle_state {
        Some(state) => Some(session.castle_keys(state)?),
        None => None,
    };
    let keep_key = match &keep_state {
        Some(state) => Some(session.keep_epoch_key(state)?),
        None => None,
    };
    let evidence_key = session.evidence_key()?;
    let evidence_binding = EvidenceKey::new(
        &evidence_key,
        &session.config.vault_id,
        &evidence.manifest_cid,
    );
    let castle_context = match (&castle_keys, &castle_state) {
        (Some((puk, epoch_key)), Some(_)) => Some(CastleRestoreVerify {
            trust_pin: &session.town_pin,
            epoch_key,
            member_id: session.castle_member_id()?,
            puk,
            samples: &castle_samples,
            evidence: Some(evidence_binding),
        }),
        _ => None,
    };
    let keep_context = match (&keep_key, &keep_state) {
        (Some(epoch_key), Some(_)) => Some(KeepRestoreVerify {
            trust_pin: &session.keep_pin,
            epoch_key,
            samples: &keep_samples,
            evidence: Some(evidence_binding),
        }),
        _ => None,
    };
    let context = RestoreVerifyContext {
        transfer,
        castle: castle_context,
        keep: keep_context,
    };
    if dry_run {
        let view = plan_backup_with_chain(
            source,
            &context.transfer,
            &BackupLimits::DEFAULT,
            &keep_chain,
        )
        .await?;
        if view.records != manifest.records || view.blobs != manifest.blobs {
            return Err(CliError::verification(
                "source does not match the backup manifest",
            ));
        }
        verify_restored_vault(source, manifest, &context, &BackupLimits::DEFAULT).await?;
        ensure_empty_destination(dest_path)?;
        return print_json(&serde_json::json!({
            "dryRun": true,
            "records": manifest.records.len(),
            "blobs": manifest.blobs.len(),
            "samples": castle_samples.len() + keep_samples.len(),
        }));
    }
    let _lock = GenerationLock::acquire(dest_path)?;
    let report = match destination_state(dest_path)? {
        DestinationState::Absent => {
            let staged = StagedGeneration::prepare(dest_path, "restore", &session.config.vault_id)?;
            let dest = LocalReplicaAdapter::open(
                staged.path(),
                &session.config.repository_did,
                &session.config.vault_id,
            )
            .await?;
            let report =
                restore_vault(source, &dest, manifest, &context, &BackupLimits::DEFAULT).await?;
            verify_backup(&dest, manifest, &context.transfer, &BackupLimits::DEFAULT).await?;
            drop(dest);
            staged.activate()?;
            report
        }
        DestinationState::Directory => {
            let dest = LocalReplicaAdapter::open_read_only(
                dest_path,
                &session.config.repository_did,
                &session.config.vault_id,
            )
            .await
            .map_err(|_| {
                CliError::conflict("destination is not a completed generation for this restore")
            })?;
            verify_backup(&dest, manifest, &context.transfer, &BackupLimits::DEFAULT)
                .await
                .map_err(|_| {
                    CliError::conflict("destination is not a completed generation for this restore")
                })?;
            verify_restored_vault(&dest, manifest, &context, &BackupLimits::DEFAULT).await?
        }
    };
    let dest = LocalReplicaAdapter::open(
        dest_path,
        &session.config.repository_did,
        &session.config.vault_id,
    )
    .await?;
    seed_keep_checkpoints(session, &dest, &keep_chain, existing_heads).await?;
    drop(dest);
    print_json(&RestoreReportView {
        records_restored: report.records_restored,
        blobs_restored: report.blobs_restored,
        generation_equivalent: report.generation_equivalent,
        town_rollback_checked: report.town_rollback_checked,
        castle_rollback_checked: report.castle_rollback_checked,
        keep_rollback_checked: report.keep_rollback_checked,
        verified_samples: report
            .verified_samples
            .into_iter()
            .map(|sample| SampleView {
                zone: match sample.zone {
                    ZoneId::Castle => "castle",
                    ZoneId::Keep => "keep",
                    ZoneId::Guild => "guild",
                    ZoneId::RestrictedTown => "restrictedTown",
                },
                rkey: sample.rkey,
                object_id: sample.object_id,
            })
            .collect(),
        missing_blobs: report.missing_blobs,
        local_checkpoint_warning: "Local checkpoint. Not an external witness.",
    })
}

async fn load_castle_state<A: StorageAdapter>(
    adapter: &A,
    pin: &keytog_core::town::TownTrustPin,
) -> Result<keytog_atproto::CastleState, CliError> {
    let temp = OwnedTempDir::create("restore-castle-sample", pin.vault_id_text())?;
    let store = FileCastleHeadStore::open_read_only(&temp.file("castle-head"), pin).await?;
    let state =
        CastleRepository::load_state(adapter, pin, &store, &CastleLoadLimits::default()).await?;
    drop(store);
    drop(temp);
    Ok(state)
}

async fn load_keep_state<A: StorageAdapter>(
    adapter: &A,
    pin: &keytog_core::keep::KeepTrustPin,
) -> Result<keytog_atproto::KeepState, CliError> {
    let temp = OwnedTempDir::create("restore-keep-sample", pin.vault_id_text())?;
    let head_store = FileKeepHeadStore::open_read_only(&temp.file("keep-head"), pin).await?;
    let index_store = FileKeepIndexStore::open_read_only(&temp.file("keep-index"), pin).await?;
    let state = KeepRepository::load_state(
        adapter,
        pin,
        &head_store,
        &index_store,
        &KeepLoadLimits::default(),
    )
    .await?;
    drop(head_store);
    drop(index_store);
    drop(temp);
    Ok(state)
}

/// Captures the session's verified Keep head chain when it reaches the live
/// head. A stale chain is dropped so a statically verifiable principal-signed
/// tip can still back up; a later-enrolled tip then fails closed.
async fn session_keep_chain(session: &VaultSession) -> Result<Vec<StoredKeepHead>, CliError> {
    let Some(remote) = session
        .adapter
        .get_record(KEEP_HEAD_COLLECTION, "self")
        .await?
    else {
        return Ok(Vec::new());
    };
    let chain = session
        .keep_head_store
        .heads(&session.config.vault_id)
        .await?;
    if chain
        .last()
        .is_some_and(|stored| stored.cid() == remote.cid)
    {
        Ok(chain)
    } else {
        Ok(Vec::new())
    }
}

/// Requires an existing Keep head checkpoint to be an exact prefix of the
/// restored chain. Returns the number of entries already present.
async fn check_keep_chain_prefix(
    session: &VaultSession,
    chain: &[StoredKeepHead],
) -> Result<usize, CliError> {
    let existing = session
        .keep_head_store
        .heads(&session.config.vault_id)
        .await?;
    if existing.len() > chain.len() {
        return Err(CliError::conflict(
            "existing Keep head checkpoint conflicts with the restored chain",
        ));
    }
    for (index, stored) in existing.iter().enumerate() {
        let expected = &chain[index];
        if stored.head() != expected.head() || stored.cid() != expected.cid() {
            return Err(CliError::conflict(
                "existing Keep head checkpoint conflicts with the restored chain",
            ));
        }
    }
    Ok(existing.len())
}

fn transfer_context(
    session: &VaultSession,
    with_castle: bool,
    with_keep: bool,
) -> TransferVerifyContext<'_> {
    TransferVerifyContext {
        vault_id: &session.config.vault_id,
        repository_did: &session.config.repository_did,
        placement: keytog_atproto::Placement::Local,
        namespace: &session.config.namespace,
        town_pin: Some(&session.town_pin),
        castle_pin: with_castle.then_some(&session.town_pin),
        keep_pin: with_keep.then_some(&session.keep_pin),
    }
}

pub(crate) fn read_manifest(path: &Path) -> Result<ParsedManifest, CliError> {
    let bytes = crate::vault::read_owner_only_bounded(
        path,
        "backup manifest",
        crate::vault::BACKUP_MANIFEST_LIMIT,
    )?;
    let manifest: BackupManifest = serde_json::from_slice(bytes.as_slice())
        .map_err(|_| CliError::config("malformed backup manifest"))?;
    manifest
        .validate()
        .map_err(|error| CliError::verification(error.to_string()))?;
    let cid = atproto_dasl::compute_raw_cid(bytes.as_slice()).to_string();
    Ok(ParsedManifest { manifest, cid })
}

fn read_evidence(
    path: &Path,
    vault_id: &str,
    manifest_cid: &str,
) -> Result<EvidenceFile, CliError> {
    let bytes = crate::vault::read_owner_only_bounded(path, "sample evidence", EVIDENCE_LIMIT)?;
    parse_evidence(bytes.as_slice(), vault_id, manifest_cid)
}

fn parse_evidence(
    bytes: &[u8],
    vault_id: &str,
    manifest_cid: &str,
) -> Result<EvidenceFile, CliError> {
    let version: EvidenceVersion =
        serde_json::from_slice(bytes).map_err(|_| CliError::config("malformed sample evidence"))?;
    if version.version != EVIDENCE_VERSION {
        return Err(CliError::config(format!(
            "unsupported sample evidence version {}; version {EVIDENCE_VERSION} is required",
            version.version
        )));
    }
    let evidence: EvidenceFile =
        serde_json::from_slice(bytes).map_err(|_| CliError::config("malformed sample evidence"))?;
    if evidence.vault_id != vault_id {
        return Err(CliError::config(
            "sample evidence is bound to a different vault",
        ));
    }
    if evidence.manifest_cid != manifest_cid {
        return Err(CliError::config(
            "sample evidence is bound to a different backup generation",
        ));
    }
    for sample in evidence.castle.iter().chain(&evidence.keep) {
        decode_sample_hmac(sample)?;
    }
    Ok(evidence)
}

async fn build_evidence(session: &VaultSession, manifest_cid: &str) -> Result<Vec<u8>, CliError> {
    let mut castle = Vec::new();
    let mut keep = Vec::new();
    let evidence_key = session.evidence_key()?;
    let binding = EvidenceKey::new(&evidence_key, &session.config.vault_id, manifest_cid);
    let rkeys = castle_rkeys(&session.adapter).await?;
    if !rkeys.is_empty() {
        let state = session.castle_state().await?;
        let (puk, epoch_key) = session.castle_keys(&state)?;
        let key_source = keytog_atproto::CastleKeySource {
            epoch_key: &epoch_key,
            member_id: session.castle_member_id()?,
            puk: &puk,
        };
        let mut sampled = false;
        let mut last_error = None;
        for rkey in rkeys {
            match CastleRepository::load_object(
                &session.adapter,
                &session.town_pin,
                &state,
                &rkey,
                &key_source,
                &CastleLoadLimits::default(),
            )
            .await
            {
                Ok(object) => {
                    let hmac = binding.hmac(ZoneId::Castle, &rkey, object.content())?;
                    castle.push(EvidenceSample {
                        rkey,
                        hmac_sha256: crate::vault::encode_base64(&hmac),
                    });
                    sampled = true;
                    break;
                }
                Err(error) => last_error = Some(error),
            }
        }
        if !sampled {
            return Err(last_error.map(CliError::from).unwrap_or_else(|| {
                CliError::verification("no Castle object sample could be captured")
            }));
        }
    }
    let state = session.keep_state().await?;
    let epoch_key = session.keep_epoch_key(&state)?;
    let key_source = keytog_atproto::KeepKeySource {
        epoch_key: &epoch_key,
    };
    let entries = KeepRepository::list_objects(
        &session.adapter,
        &session.keep_pin,
        &state,
        &key_source,
        &KeepLoadLimits::default(),
    )
    .await?;
    if let Some(entry) = entries.first() {
        let rkey = entry.rkey().to_text();
        let object = KeepRepository::load_object(
            &session.adapter,
            &session.keep_pin,
            &state,
            &rkey,
            &key_source,
            &KeepLoadLimits::default(),
        )
        .await?;
        let hmac = binding.hmac(ZoneId::Keep, &rkey, object.content())?;
        keep.push(EvidenceSample {
            rkey,
            hmac_sha256: crate::vault::encode_base64(&hmac),
        });
    }
    let evidence = EvidenceFile {
        version: EVIDENCE_VERSION,
        vault_id: session.config.vault_id.clone(),
        manifest_cid: manifest_cid.to_string(),
        castle,
        keep,
    };
    let mut bytes = serde_json::to_vec_pretty(&evidence)?;
    bytes.push(b'\n');
    Ok(bytes)
}

async fn castle_rkeys(adapter: &LocalReplicaAdapter) -> Result<Vec<String>, CliError> {
    let mut rkeys = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let page = adapter
            .list_records(keytog_core::castle::CITEM_TYPE, cursor.as_deref(), 100)
            .await?;
        for record in page.records {
            rkeys.push(
                record
                    .uri
                    .rsplit('/')
                    .next()
                    .unwrap_or_default()
                    .to_string(),
            );
        }
        match page.cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    Ok(rkeys)
}

fn evidence_hmacs(samples: &[EvidenceSample]) -> Result<Vec<(String, [u8; 32])>, CliError> {
    samples
        .iter()
        .map(|sample| Ok((sample.rkey.clone(), decode_sample_hmac(sample)?)))
        .collect()
}

fn decode_sample_hmac(sample: &EvidenceSample) -> Result<[u8; 32], CliError> {
    let bytes = data_encoding::BASE64
        .decode(sample.hmac_sha256.as_bytes())
        .map_err(|_| CliError::config("sample HMAC is not base64"))?;
    bytes
        .try_into()
        .map_err(|_| CliError::config("sample HMAC must be 32 bytes"))
}

enum DestinationState {
    Absent,
    Directory,
}

fn destination_state(path: &Path) -> Result<DestinationState, CliError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.file_type().is_symlink() && metadata.is_dir() => {
            Ok(DestinationState::Directory)
        }
        Ok(_) => Err(CliError::conflict(
            "destination path is not a generation directory",
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(DestinationState::Absent),
        Err(error) => Err(CliError::internal(format!(
            "cannot inspect generation destination: {error}"
        ))),
    }
}

/// Stages protected metadata beside its target, accepting an already-published
/// identical copy so a retry can finish a partial metadata publication.
fn preflight_metadata(
    path: &Path,
    bytes: &[u8],
    label: &str,
    limit: usize,
) -> Result<(), CliError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(CliError::conflict(format!("{label} is not a regular file")));
            }
            let existing = crate::vault::read_owner_only_bounded(path, label, limit)?;
            if existing.as_slice() == bytes {
                Ok(())
            } else {
                Err(CliError::conflict(format!(
                    "{label} already exists with different contents"
                )))
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            crate::vault::preflight_new_owner_only(path, label)
        }
        Err(error) => Err(CliError::internal(format!(
            "cannot inspect {label}: {error}"
        ))),
    }
}

fn stage_metadata(
    path: &Path,
    bytes: &[u8],
    label: &str,
    limit: usize,
) -> Result<Option<StagedFile>, CliError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(CliError::conflict(format!("{label} is not a regular file")));
            }
            let existing = crate::vault::read_owner_only_bounded(path, label, limit)?;
            if existing.as_slice() == bytes {
                Ok(None)
            } else {
                Err(CliError::conflict(format!(
                    "{label} already exists with different contents"
                )))
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(Some(crate::vault::stage_owner_only(path, bytes, label)?))
        }
        Err(error) => Err(CliError::internal(format!(
            "cannot inspect {label}: {error}"
        ))),
    }
}

fn publish_metadata(staged: Option<StagedFile>) -> Result<(), CliError> {
    if let Some(staged) = staged {
        staged.publish()?;
    }
    Ok(())
}

async fn seed_keep_checkpoints(
    session: &VaultSession,
    dest: &LocalReplicaAdapter,
    keep_chain: &[StoredKeepHead],
    existing_heads: usize,
) -> Result<(), CliError> {
    for stored in &keep_chain[existing_heads..] {
        session.keep_head_store.append(stored).await?;
    }
    if !keep_chain.is_empty() {
        // Seed the fresh index checkpoint through the same verified chain so a
        // restored machine can pass the normal checked-read gate.
        let temp = OwnedTempDir::create("restore-keep-seed", session.keep_pin.vault_id_text())?;
        let head_store =
            FileKeepHeadStore::open(&temp.file("keep-head"), &session.keep_pin).await?;
        for stored in keep_chain {
            head_store.append(stored).await?;
        }
        let result = keytog_atproto::KeepRepository::load_state(
            dest,
            &session.keep_pin,
            &head_store,
            &session.keep_index_store,
            &KeepLoadLimits::default(),
        )
        .await;
        drop(head_store);
        drop(temp);
        result?;
    }
    Ok(())
}

fn ensure_empty_destination(path: &Path) -> Result<(), CliError> {
    match std::fs::read_dir(path) {
        Ok(mut entries) => {
            if entries.next().is_some() {
                return Err(CliError::conflict("restore destination is not empty"));
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(CliError::internal(format!(
            "cannot inspect restore destination: {error}"
        ))),
    }
}
