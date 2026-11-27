//! Keep command handlers.

use keytog_atproto::{
    KeepExistingObject, KeepKeySource, KeepRealObject, KeepRepository, KeepSessionExecutor,
    KeepUpdate, TokioSessionDelay,
};
use keytog_core::castle::JitterPolicy;
use keytog_core::container::{chunk_count_for_len, padded_chunk_count};
use keytog_core::enrollment::{EnrollmentBinding, EnrollmentZone};
use keytog_core::keep::{
    KEEP_HEAD_TYPE, KeepCadence, KeepDevice, KeepHead, KeepId, KeepIndexEntry, KeepIndexPayloadV1,
    KeepPayloadHeader, SINGLETON_RKEY, plan_resplit, recover_all_epochs,
};
use keytog_core::keys::{EpochKey, ObjectDek, RootSeed};
use keytog_core::shamir::Share;
use serde::Serialize;
use zeroize::{Zeroize, Zeroizing};

use crate::cli::{
    KeepCommand, KeepDeviceArgs, KeepReadArgs, KeepRecoverArgs, KeepResplitArgs, KeepRevokeArgs,
    KeepRotateArgs, KeepShredArgs, KeepWriteArgs,
};
use crate::commands::{
    bounded_payload, consequence, print_json, read_private_payload_bytes, require_list_limit,
    require_typed_confirmation, unix_now, write_protected_output,
};
use crate::enroll::{read_enrollment, verify_enrollment};
use crate::error::CliError;
use crate::session::{RecoverySession, VaultSession};
use crate::vault::{RECOVERY_SHARE_LIMIT, VaultConfig, encode_base64};

const MIME_ATTEMPTS: u8 = 2;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WriteReport {
    object_id: String,
    item_rkey: Option<String>,
    index_seq: u64,
    uploads: usize,
    records: usize,
    dry_run: bool,
}

/// Dispatches one Keep command.
pub async fn run(
    session: &VaultSession,
    command: KeepCommand,
    dry_run: bool,
    vault_path: &std::path::Path,
) -> Result<(), CliError> {
    match command {
        KeepCommand::Write(args) => write(session, &args, dry_run).await,
        KeepCommand::AddDevice(args) => add_device(session, &args, dry_run).await,
        KeepCommand::RevokeDevice(args) => {
            require_typed_confirmation(
                args.confirm.as_deref(),
                &format!("revoke keep device {}", args.device),
            )?;
            consequence(
                "Stops access to future epochs. Earlier content may remain readable with retained keys or copies.",
            );
            revoke_device(session, &args, dry_run).await
        }
        KeepCommand::Rotate(args) => {
            require_typed_confirmation(args.confirm.as_deref(), "rotate keep epoch")?;
            consequence(
                "Stops access to future epochs. Earlier content may remain readable with retained keys or copies.",
            );
            rotate(session, &args, dry_run).await
        }
        KeepCommand::Verify(_) => verify(session).await,
        KeepCommand::List(args) => list(session, args.limit).await,
        KeepCommand::Read(args) => read(session, &args.rkey, &args.output, dry_run).await,
        KeepCommand::Recover(args) => recover(session, &args).await,
        KeepCommand::Resplit(args) => {
            require_typed_confirmation(args.confirm.as_deref(), "resplit keep recovery")?;
            resplit(session, &args, dry_run, vault_path).await
        }
        KeepCommand::RebuildIndex(_) => rebuild_index(session, dry_run).await,
        KeepCommand::Shred(args) => shred(session, &args).await,
    }
}

async fn write(
    session: &VaultSession,
    args: &KeepWriteArgs,
    dry_run: bool,
) -> Result<(), CliError> {
    consequence("Encrypted for your authorized devices and recovery quorum");
    let state = session.keep_state().await?;
    let checked = state.require_checked()?;
    let epoch_key = session.keep_epoch_key(&state)?;
    let payload = read_private_payload_bytes(&args.payload_file, bounded_payload(true))?;
    let mut header = KeepPayloadHeader::from_unix(unix_now(), "file")?;
    header.name = args
        .payload_file
        .file_name()
        .and_then(|name| name.to_str())
        .map(ToString::to_string);
    let plaintext = header.encode_with_content(&payload)?;
    let object_id = KeepId::generate()?;
    let dek = ObjectDek::generate()?;
    let item_padded = padded_chunk_count(chunk_count_for_len(
        u64::try_from(plaintext.len()).map_err(|_| CliError::internal("payload too large"))?,
    )?)?;
    if item_padded > 2 {
        return Err(CliError::new(
            crate::error::ExitCode::ResourceLimit,
            "Keep payload exceeds the CLI session budget",
        ));
    }
    let key_source = KeepKeySource {
        epoch_key: &epoch_key,
    };
    let entries = KeepRepository::list_objects(
        &session.adapter,
        &session.keep_pin,
        &state,
        &key_source,
        &keytog_atproto::KeepLoadLimits::default(),
    )
    .await?;
    let mut projected = entries;
    projected.push(KeepIndexEntry::new(
        object_id,
        KeepId::from_bytes([0u8; 16]),
    ));
    let index_plaintext = KeepIndexPayloadV1::encode(projected)?;
    let index_padded = padded_chunk_count(chunk_count_for_len(
        u64::try_from(index_plaintext.len()).map_err(|_| CliError::internal("index too large"))?,
    )?)?;
    if index_padded > 2 {
        return Err(CliError::new(
            crate::error::ExitCode::ResourceLimit,
            "Keep index exceeds the CLI session budget",
        ));
    }
    let budget = u16::try_from(item_padded.saturating_add(index_padded))
        .map_err(|_| CliError::internal("Keep chunk budget"))?
        .saturating_mul(u16::from(MIME_ATTEMPTS));
    let cadence = KeepCadence::new(budget, 2, MIME_ATTEMPTS, jitter()?)?;
    let plan = cadence.plan_session(&[item_padded], &[], index_padded)?;
    if dry_run {
        return print_json(&WriteReport {
            object_id: object_id.to_text(),
            item_rkey: None,
            index_seq: state.index().index_seq().saturating_add(1),
            uploads: 0,
            records: 0,
            dry_run,
        });
    }
    let real = [KeepRealObject {
        object_id,
        plaintext: &plaintext,
        dek: &dek,
        signer: &session.device,
    }];
    let delay = TokioSessionDelay;
    let executor = KeepSessionExecutor::new(&delay);
    let outcome = executor
        .execute(
            &session.adapter,
            &session.keep_pin,
            &session.keep_index_store,
            &checked,
            &plan,
            &jitter()?,
            &epoch_key,
            &session.device,
            &real,
            &[] as &[KeepExistingObject<'_>],
        )
        .await?;
    print_json(&WriteReport {
        object_id: object_id.to_text(),
        item_rkey: outcome.items().first().map(|item| item.rkey().to_text()),
        index_seq: outcome.index().index_seq(),
        uploads: outcome.uploads(),
        records: outcome.records(),
        dry_run,
    })
}

async fn add_device(
    session: &VaultSession,
    args: &KeepDeviceArgs,
    dry_run: bool,
) -> Result<(), CliError> {
    let state = session.keep_state().await?;
    let checked = state.require_checked()?;
    let epoch_key = session.keep_epoch_key(&state)?;
    let verified = state.verified_head(&session.keep_pin)?;
    let device_id = KeepId::from_text(&args.device)?;
    let head_cid = verified.record_cid()?.to_string();
    let enrollment = read_enrollment(&args.enrollment_file)?;
    verify_enrollment(
        &enrollment,
        &EnrollmentBinding {
            vault_id: &session.config.vault_id,
            zone: EnrollmentZone::Keep,
            member_id: None,
            device_id: &args.device,
            head_cid: &head_cid,
            head_seq: verified.head_seq(),
        },
    )?;
    let signer = enrollment
        .signing_key()
        .map_err(|error| CliError::verification(format!("invalid enrollment request: {error}")))?;
    let wrap = enrollment
        .wrap_key()
        .map_err(|error| CliError::verification(format!("invalid enrollment request: {error}")))?;
    let next_seq = verified
        .head_seq()
        .checked_add(1)
        .ok_or_else(|| CliError::verification("Keep sequence overflow"))?;
    let device = KeepDevice::new(device_id, &signer, &wrap, next_seq);
    let previous_cid = state.head().record_cid()?;
    let plan = verified.add_device(
        &session.keep_pin,
        &session.device,
        &previous_cid,
        &epoch_key,
        device,
    )?;
    if !dry_run {
        KeepRepository::update_head(
            &session.adapter,
            &session.keep_pin,
            &session.keep_head_store,
            &checked,
            KeepUpdate {
                head: plan.head(),
                envelopes: std::slice::from_ref(plan.envelope()),
                epoch_links: &[],
            },
        )
        .await?;
    }
    print_json(&serde_json::json!({
        "deviceId": device_id.to_text(),
        "headSeq": plan.head().head_seq(),
        "dryRun": dry_run,
    }))
}

async fn revoke_device(
    session: &VaultSession,
    args: &KeepRevokeArgs,
    dry_run: bool,
) -> Result<(), CliError> {
    let state = session.keep_state().await?;
    let checked = state.require_checked()?;
    let epoch_key = session.keep_epoch_key(&state)?;
    let verified = state.verified_head(&session.keep_pin)?;
    let device_id = KeepId::from_text(&args.device)?;
    let next_epoch = EpochKey::generate(verified.epoch() + 1)?;
    let previous_cid = state.head().record_cid()?;
    let plan = verified.revoke_device(
        &session.keep_pin,
        &session.device,
        &previous_cid,
        &epoch_key,
        next_epoch,
        device_id,
    )?;
    if !dry_run {
        let mut envelopes = plan.device_envelopes().to_vec();
        envelopes.push(plan.recovery_envelope().clone());
        KeepRepository::update_head(
            &session.adapter,
            &session.keep_pin,
            &session.keep_head_store,
            &checked,
            KeepUpdate {
                head: plan.head(),
                envelopes: &envelopes,
                epoch_links: std::slice::from_ref(plan.epoch_link()),
            },
        )
        .await?;
    }
    print_json(&serde_json::json!({
        "deviceId": device_id.to_text(),
        "epoch": plan.head().epoch(),
        "headSeq": plan.head().head_seq(),
        "dryRun": dry_run,
    }))
}

async fn rotate(
    session: &VaultSession,
    args: &KeepRotateArgs,
    dry_run: bool,
) -> Result<(), CliError> {
    let _ = args;
    let state = session.keep_state().await?;
    let checked = state.require_checked()?;
    let epoch_key = session.keep_epoch_key(&state)?;
    let verified = state.verified_head(&session.keep_pin)?;
    let next_epoch = EpochKey::generate(verified.epoch() + 1)?;
    let previous_cid = state.head().record_cid()?;
    let plan = verified.rotate_epoch(
        &session.keep_pin,
        &session.device,
        &previous_cid,
        &epoch_key,
        next_epoch,
    )?;
    if !dry_run {
        let mut envelopes = plan.device_envelopes().to_vec();
        envelopes.push(plan.recovery_envelope().clone());
        KeepRepository::update_head(
            &session.adapter,
            &session.keep_pin,
            &session.keep_head_store,
            &checked,
            KeepUpdate {
                head: plan.head(),
                envelopes: &envelopes,
                epoch_links: std::slice::from_ref(plan.epoch_link()),
            },
        )
        .await?;
    }
    print_json(&serde_json::json!({
        "epoch": plan.head().epoch(),
        "headSeq": plan.head().head_seq(),
        "dryRun": dry_run,
    }))
}

async fn verify(session: &VaultSession) -> Result<(), CliError> {
    let state = session.keep_state().await?;
    let checked = state.require_checked().is_ok();
    let epoch_key = session.keep_epoch_key(&state)?;
    let key_source = KeepKeySource {
        epoch_key: &epoch_key,
    };
    let limits = keytog_atproto::KeepLoadLimits::default();
    let entries = KeepRepository::list_objects(
        &session.adapter,
        &session.keep_pin,
        &state,
        &key_source,
        &limits,
    )
    .await?;
    let mut objects = 0usize;
    for entry in &entries {
        KeepRepository::load_object(
            &session.adapter,
            &session.keep_pin,
            &state,
            &entry.rkey().to_text(),
            &key_source,
            &limits,
        )
        .await?;
        objects = objects.saturating_add(1);
    }
    print_json(&serde_json::json!({
        "headSeq": state.head().head_seq(),
        "headCid": state.head_cid(),
        "indexSeq": state.index().index_seq(),
        "indexCid": state.index_cid(),
        "epoch": state.head().epoch(),
        "objects": objects,
        "rollbackChecked": checked,
        "localCheckpointWarning": "Local checkpoint. Not an external witness.",
    }))
}

async fn list(session: &VaultSession, limit: usize) -> Result<(), CliError> {
    require_list_limit(limit)?;
    let state = session.keep_state().await?;
    state.require_checked()?;
    let epoch_key = session.keep_epoch_key(&state)?;
    let key_source = KeepKeySource {
        epoch_key: &epoch_key,
    };
    let mut entries = KeepRepository::list_objects(
        &session.adapter,
        &session.keep_pin,
        &state,
        &key_source,
        &keytog_atproto::KeepLoadLimits::default(),
    )
    .await?;
    entries.truncate(limit);
    print_json(&serde_json::json!({
        "items": entries.iter().map(|entry| serde_json::json!({
            "objectId": entry.object_id().to_text(),
            "rkey": entry.rkey().to_text(),
        })).collect::<Vec<_>>(),
    }))
}

async fn read(
    session: &VaultSession,
    rkey: &str,
    output: &std::path::Path,
    dry_run: bool,
) -> Result<(), CliError> {
    let state = session.keep_state().await?;
    state.require_checked()?;
    let epoch_key = session.keep_epoch_key(&state)?;
    let key_source = KeepKeySource {
        epoch_key: &epoch_key,
    };
    let object = KeepRepository::load_object(
        &session.adapter,
        &session.keep_pin,
        &state,
        rkey,
        &key_source,
        &keytog_atproto::KeepLoadLimits::default(),
    )
    .await?;
    if dry_run {
        crate::commands::preflight_protected_output(output)?;
        return print_json(&serde_json::json!({ "rkey": rkey, "dryRun": true }));
    }
    write_protected_output(output, object.content())?;
    print_json(&serde_json::json!({ "rkey": rkey }))
}

async fn recover(session: &VaultSession, args: &KeepRecoverArgs) -> Result<(), CliError> {
    let state = session.keep_state().await?;
    let verified = state.verified_head(&session.keep_pin)?;
    let shares = selected_shares(&session.config, args)?;
    let keyring = recover_keyring(&state, &session.keep_pin, &shares)?;
    print_json(&serde_json::json!({
        "epochsRecovered": keyring.len(),
        "headSeq": verified.head_seq(),
        "headCid": verified.record_cid()?.to_string(),
        "rollbackChecked": state.require_checked().is_ok(),
    }))
}

/// Recovers every Keep epoch without the signer and writes a protected
/// keyring file.
pub async fn recover_to_keyring(
    session: &RecoverySession,
    args: &KeepRecoverArgs,
    dry_run: bool,
) -> Result<(), CliError> {
    let output = args
        .keyring_out
        .as_deref()
        .ok_or_else(|| CliError::usage("--keyring-out is required"))?;
    let state = session.keep_state().await?;
    let verified = state.verified_head(&session.keep_pin)?;
    let shares = selected_shares(&session.config, args)?;
    let keyring = recover_keyring(&state, &session.keep_pin, &shares)?;
    if dry_run {
        crate::commands::preflight_protected_output(output)?;
    } else {
        crate::keyring::write_keyring(output, &keyring, &session.config, &state)?;
    }
    print_json(&serde_json::json!({
        "epochsRecovered": keyring.len(),
        "headSeq": verified.head_seq(),
        "headCid": verified.record_cid()?.to_string(),
        "rollbackChecked": state.require_checked().is_ok(),
        "keyringOut": output.display().to_string(),
        "dryRun": dry_run,
    }))
}

/// Reads one Keep object with a recovered keyring instead of the device
/// signer. This path is read-only by construction.
pub async fn read_with_keyring(
    session: &RecoverySession,
    args: &KeepReadArgs,
    dry_run: bool,
) -> Result<(), CliError> {
    let path = args
        .keyring_file
        .as_deref()
        .ok_or_else(|| CliError::usage("--keyring-file is required"))?;
    let state = session.keep_state().await?;
    // The keyring's exact head binding substitutes for a local rollback
    // checkpoint on a replacement machine: a rolled-back head cannot match the
    // keyring CID. The full head chain, index, envelopes, and links still verify.
    let keyring = crate::keyring::read_keyring(path, &session.config, &state)?;
    let head = state.head().epoch();
    let epoch_key = keyring.epoch(head).ok_or_else(|| {
        CliError::config("Keep recovery keyring does not cover the current epoch")
    })?;
    let key_source = KeepKeySource { epoch_key };
    let object = KeepRepository::load_object(
        &session.adapter,
        &session.keep_pin,
        &state,
        &args.rkey,
        &key_source,
        &keytog_atproto::KeepLoadLimits::default(),
    )
    .await?;
    if dry_run {
        crate::commands::preflight_protected_output(&args.output)?;
        return print_json(&serde_json::json!({ "rkey": args.rkey, "dryRun": true }));
    }
    write_protected_output(&args.output, object.content())?;
    print_json(&serde_json::json!({ "rkey": args.rkey }))
}

fn selected_shares(config: &VaultConfig, args: &KeepRecoverArgs) -> Result<Vec<Share>, CliError> {
    if args.share_ids.is_empty() {
        return Err(CliError::usage(
            "select exactly the threshold number of --share-id values",
        ));
    }
    let mut selected = std::collections::BTreeSet::new();
    for id in &args.share_ids {
        if !selected.insert(*id) {
            return Err(CliError::config(format!("duplicate --share-id value {id}")));
        }
    }
    let mut available = read_share_files(&args.share_dir)?;
    let mut shares = Vec::with_capacity(args.share_ids.len());
    for id in &args.share_ids {
        let share = available
            .remove(id)
            .ok_or_else(|| CliError::config(format!("share {id} is missing")))?;
        shares.push(share);
    }
    if shares.len() != usize::from(config.recovery_threshold) {
        return Err(CliError::verification(
            "wrong number of shares for the recovery threshold",
        ));
    }
    ensure_recovery_set(&shares, config.recovery_set_id.as_deref())?;
    Ok(shares)
}

fn recover_keyring(
    state: &keytog_atproto::KeepState,
    keep_pin: &keytog_core::keep::KeepTrustPin,
    shares: &[Share],
) -> Result<keytog_core::keep::KeepKeyring, CliError> {
    let verified = state.verified_head(keep_pin)?;
    let recovery_envelope = state
        .envelopes()
        .iter()
        .find(|envelope| envelope.is_recovery() && envelope.epoch() == verified.epoch())
        .ok_or_else(|| CliError::verification("no recovery envelope for the current epoch"))?;
    Ok(recover_all_epochs(
        shares,
        keep_pin,
        recovery_envelope,
        state.epoch_links(),
        &verified,
    )?)
}

async fn resplit(
    session: &VaultSession,
    args: &KeepResplitArgs,
    dry_run: bool,
    vault_path: &std::path::Path,
) -> Result<(), CliError> {
    consequence(
        "Replaces the recovery key and rotates the Keep epoch. Old shares are not needed and remain valid only for historical epochs. Retain them until the new set is verified.",
    );
    validate_resplit_args(args)?;
    let state = session.keep_state().await?;
    let checked = state.require_checked()?;
    let verified = state.verified_head(&session.keep_pin)?;
    if session.device.did_key() != session.keep_pin.principal_device_did_key() {
        return Err(CliError::config(
            "keep resplit requires the principal device signer",
        ));
    }
    // The principal device already holds the current epoch key. Old shares are
    // deliberately not read: a lost-share runbook must work when fewer than a
    // threshold of old shares survive.
    let current_epoch_key = session.keep_epoch_key(&state)?;

    let next_epoch = verified
        .epoch()
        .checked_add(1)
        .ok_or_else(|| CliError::verification("Keep epoch overflow"))?;
    let next_epoch_key = EpochKey::generate(next_epoch)?;
    if next_epoch_key.is_zero() {
        return Err(CliError::internal("generated epoch key is all zero"));
    }
    let mut new_root = RootSeed::generate()?;
    if new_root.is_zero() {
        return Err(CliError::internal("generated root seed is all zero"));
    }
    let previous_cid = state.head().record_cid()?;
    let plan = plan_resplit(
        &verified,
        &session.keep_pin,
        &session.device,
        &previous_cid,
        &current_epoch_key,
        next_epoch_key,
        &new_root,
        state.envelopes(),
        args.threshold,
        args.count,
    )?;
    new_root.zeroize();

    let holders = normalize_holders(&args.holders, args.count)?;
    let pk_recovery = plan.new_trust_pin.pk_recovery().to_bytes();
    let mut report = ResplitReport {
        head_seq: plan.updated_head.head_seq(),
        epoch: plan.updated_head.epoch(),
        pk_recovery_text: encode_base64(&pk_recovery),
        pk_recovery_cid: atproto_dasl::compute_raw_cid(&pk_recovery).to_string(),
        threshold: args.threshold,
        count: args.count,
        holders: holder_reports(&holders),
        superseded_keys: plan.updated_head.superseded_pk_recovery().len(),
        share_directory: None,
        dry_run,
    };
    if dry_run {
        return print_json(&report);
    }

    // Write the new secret shares before the head commit. A crash after this
    // point leaves an orphan generation, never a committed recovery key whose
    // shares were never written.
    let generation =
        crate::vault_init::write_resplit_generation(&args.share_dir, &plan.new_shares, &holders)?;
    let mut config = session.config.clone();
    config.pk_recovery = report.pk_recovery_text.clone();
    config.recovery_set_id = plan
        .new_shares
        .first()
        .map(|share| encode_base64(&share.set_id()));
    config.recovery_threshold = args.threshold;
    config.recovery_share_count = args.count;
    config.recovery_holders = holders;
    let staged = match crate::vault::stage_vault_replace(vault_path, &config) {
        Ok(staged) => staged,
        Err(error) => {
            return Err(CliError::new_repair(
                error.code(),
                format!(
                    "{}; the previous recovery key is still active and old shares remain valid; orphaned new share generation: {} (new pkRecovery: {})",
                    error.message(),
                    generation.display(),
                    report.pk_recovery_text
                ),
            ));
        }
    };
    let new_pk = plan.new_trust_pin.pk_recovery().to_bytes();
    let old_pk = plan
        .updated_head
        .superseded_pk_recovery()
        .last()
        .map(|entry| entry.pk_recovery.to_bytes());
    if let Err(error) = KeepRepository::resplit_recovery(
        &session.adapter,
        &session.keep_pin,
        &session.keep_head_store,
        &checked,
        &plan,
    )
    .await
    {
        return Err(annotate_resplit_failure(
            &session.adapter,
            error,
            &new_pk,
            old_pk.as_ref().map(|bytes| bytes.as_slice()),
            &generation,
            staged,
        )
        .await);
    }
    if let Err(error) = staged.publish() {
        return Err(CliError::new_repair(
            error.code(),
            format!(
                "head committed but the vault pin update failed: {} (new pkRecovery: {}); run keytog doctor to repair the vault pin",
                error.message(),
                report.pk_recovery_text
            ),
        ));
    }
    report.share_directory = Some(generation.display().to_string());
    print_json(&report)
}

/// Whether the live `keepHead` names the new, old, or an unrecognized key.
enum CommittedRecovery {
    New,
    Old,
    Unknown,
}

async fn classify_committed_head<A: keytog_atproto::StorageAdapter>(
    adapter: &A,
    new_pk: &[u8],
    old_pk: Option<&[u8]>,
) -> CommittedRecovery {
    let Ok(Some(record)) = adapter.get_record(KEEP_HEAD_TYPE, SINGLETON_RKEY).await else {
        return CommittedRecovery::Unknown;
    };
    let Ok(head) = serde_json::from_value::<KeepHead>(record.value) else {
        return CommittedRecovery::Unknown;
    };
    let pk = head.pk_recovery().as_slice();
    if pk == new_pk {
        CommittedRecovery::New
    } else if old_pk.is_some_and(|old| pk == old) {
        CommittedRecovery::Old
    } else {
        CommittedRecovery::Unknown
    }
}

/// Turns a failed re-split into a repair-aware diagnostic.
///
/// The head commit and the vault update are separate commit points. If the
/// public `keepHead` already names the new recovery key, the staged vault is
/// published so later commands can still open the Keep. Otherwise the staged
/// vault is dropped, leaving the previous pin active, and the error names the
/// orphaned share generation.
async fn annotate_resplit_failure<A: keytog_atproto::StorageAdapter>(
    adapter: &A,
    original: keytog_atproto::StorageError,
    new_pk: &[u8],
    old_pk: Option<&[u8]>,
    generation: &std::path::Path,
    staged: crate::vault::StagedVault,
) -> CliError {
    let original = CliError::from(original);
    let new_text = encode_base64(new_pk);
    match classify_committed_head(adapter, new_pk, old_pk).await {
        CommittedRecovery::New => match staged.publish() {
            Ok(()) => CliError::new_repair(
                original.code(),
                format!(
                    "{} (new pkRecovery: {new_text}); head committed; vault pin repaired",
                    original.message()
                ),
            ),
            Err(error) => CliError::new_repair(
                error.code(),
                format!(
                    "{}; head committed but the vault pin update failed: {} (new pkRecovery: {new_text}); run keytog doctor to repair the vault pin",
                    original.message(),
                    error.message()
                ),
            ),
        },
        CommittedRecovery::Old => CliError::new_repair(
            original.code(),
            format!(
                "{}; the previous recovery key is still active and old shares remain valid; orphaned new share generation: {} (new pkRecovery: {new_text})",
                original.message(),
                generation.display()
            ),
        ),
        CommittedRecovery::Unknown => CliError::new_repair(
            original.code(),
            format!(
                "{}; could not determine the committed keepHead (new pkRecovery: {new_text}); the previous recovery key may still be active; orphaned new share generation: {}; run keytog doctor and repair the vault pin",
                original.message(),
                generation.display()
            ),
        ),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResplitReport {
    head_seq: u64,
    epoch: u64,
    #[serde(skip)]
    pk_recovery_text: String,
    pk_recovery_cid: String,
    threshold: u8,
    count: u8,
    holders: Vec<HolderReport>,
    superseded_keys: usize,
    share_directory: Option<String>,
    dry_run: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HolderReport {
    id: u8,
    holder: String,
}

fn validate_resplit_args(args: &KeepResplitArgs) -> Result<(), CliError> {
    if args.threshold < 2
        || args.threshold > args.count
        || args.count > keytog_core::shamir::MAX_SHARE_COUNT
    {
        return Err(CliError::config(
            "invalid recovery threshold or share count",
        ));
    }
    if !args.holders.is_empty() && args.holders.len() != usize::from(args.count) {
        return Err(CliError::config(
            "holder label count must equal the share count",
        ));
    }
    Ok(())
}

fn normalize_holders(holders: &[String], count: u8) -> Result<Vec<String>, CliError> {
    if !holders.is_empty() && holders.len() != usize::from(count) {
        return Err(CliError::config(
            "holder label count must equal the share count",
        ));
    }
    Ok((1..=count)
        .map(|id| {
            holders
                .get(usize::from(id) - 1)
                .cloned()
                .unwrap_or_else(|| format!("share-{id}"))
        })
        .collect())
}

fn holder_reports(holders: &[String]) -> Vec<HolderReport> {
    holders
        .iter()
        .enumerate()
        .map(|(index, holder)| HolderReport {
            id: u8::try_from(index + 1).unwrap_or(u8::MAX),
            holder: holder.clone(),
        })
        .collect()
}

async fn rebuild_index(session: &VaultSession, dry_run: bool) -> Result<(), CliError> {
    let state = session.keep_state().await?;
    let checked = state.require_checked()?;
    let epoch_key = session.keep_epoch_key(&state)?;
    let index_dek = ObjectDek::generate()?;
    if dry_run {
        return print_json(&serde_json::json!({ "dryRun": true }));
    }
    let rebuild = KeepRepository::rebuild_index(
        &session.adapter,
        &session.keep_pin,
        &session.keep_index_store,
        &checked,
        &session.device,
        &epoch_key,
        &index_dek,
        &keytog_atproto::KeepLoadLimits::default(),
    )
    .await?;
    print_json(&serde_json::json!({
        "rebuilt": rebuild.superseded_rkeys().len(),
        "indexSeq": rebuild.index().index_seq(),
    }))
}

async fn shred(session: &VaultSession, args: &KeepShredArgs) -> Result<(), CliError> {
    let expected = "shred keep";
    require_typed_confirmation(args.confirm.as_deref(), expected)?;
    consequence(
        "Removes selected replica key records. Surviving copies of keys, shares or plaintext may still allow recovery.",
    );
    let _ = session;
    Err(CliError::config(
        "keep shred is disabled until terminal replication fencing is implemented",
    ))
}

fn read_share_files(
    directory: &std::path::Path,
) -> Result<std::collections::BTreeMap<u8, Share>, CliError> {
    let mut shares = std::collections::BTreeMap::new();
    let entries = std::fs::read_dir(directory)
        .map_err(|_| CliError::config("cannot read share directory"))?;
    for entry in entries {
        let entry =
            entry.map_err(|error| CliError::internal(format!("share directory: {error}")))?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let bytes =
            crate::vault::read_owner_only_bounded(&path, "recovery share", RECOVERY_SHARE_LIMIT)?;
        let value: serde_json::Value = serde_json::from_slice(bytes.as_slice())
            .map_err(|_| CliError::config("malformed recovery share"))?;
        let text = value
            .get("share")
            .and_then(|value| value.as_str())
            .ok_or_else(|| CliError::config("recovery share is missing its payload"))?;
        let decoded = Zeroizing::new(
            data_encoding::BASE64
                .decode(text.as_bytes())
                .map_err(|_| CliError::config("recovery share is not base64"))?,
        );
        let share = Share::decode(decoded.as_slice())?;
        let id = share.id();
        if shares.contains_key(&id) {
            return Err(CliError::config(format!(
                "duplicate recovery share ID {id} in the share directory"
            )));
        }
        shares.insert(id, share);
    }
    Ok(shares)
}

/// Rejects a selected share set that is mixed or does not match the vault pin.
///
/// The set ID is ceremony metadata, not an authenticator: this check fails fast
/// on an operator mistake, and `combine` still verifies the reconstructed seed
/// against `pk_recovery`.
fn ensure_recovery_set(shares: &[Share], configured: Option<&str>) -> Result<(), CliError> {
    let set_id = shares
        .first()
        .map(Share::set_id)
        .ok_or_else(|| CliError::config("no recovery shares selected"))?;
    if shares.iter().any(|share| share.set_id() != set_id) {
        return Err(CliError::config(
            "recovery shares do not match the configured share set",
        ));
    }
    if let Some(configured) = configured {
        let expected = data_encoding::BASE64
            .decode(configured.as_bytes())
            .map_err(|_| CliError::config("vault recovery set ID is not base64"))?;
        if expected.as_slice() != set_id {
            return Err(CliError::config(
                "recovery shares do not match the configured share set",
            ));
        }
    }
    Ok(())
}

fn jitter() -> Result<JitterPolicy, CliError> {
    Ok(JitterPolicy::new(1, 5)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use keytog_atproto::{MemoryAdapter, StorageAdapter};
    use keytog_core::castle::{DeviceSigningKey, DeviceWrapKey};
    use keytog_core::container::VaultId;
    use keytog_core::keep::{KeepDevice, KeepGenesis};
    use keytog_core::keys::{RootSeed, XWingPrivateKey, XWingPublicKey};
    use keytog_core::town::Bytes;

    use crate::vault::{
        PLACEHOLDER_NAMESPACE, StoragePlacement, VAULT_VERSION, VaultConfig, open_vault,
        stage_vault_replace, write_new_vault,
    };

    const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";

    struct TestDir(std::path::PathBuf);

    impl TestDir {
        fn new() -> Self {
            use std::sync::atomic::{AtomicU64, Ordering};
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "keytog-resplit-repair-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).expect("test dir");
            Self(path)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn recovery_key() -> XWingPublicKey {
        XWingPrivateKey::from_root_seed(&RootSeed::generate().expect("root")).public_key()
    }

    fn config(dir: &std::path::Path, pk: &XWingPublicKey) -> VaultConfig {
        VaultConfig {
            version: VAULT_VERSION,
            vault_id: "0192f03a-7c8b-7000-8000-112233445566".into(),
            repository_did: REPOSITORY.into(),
            pds_url: "https://example.invalid".into(),
            space_did: None,
            storage: StoragePlacement::Public,
            storage_fallback_reason: None,
            allow_placeholder_namespace: true,
            namespace: PLACEHOLDER_NAMESPACE.into(),
            tak_did_key: "did:key:zDnae".into(),
            principal_device_did_key: "did:key:zDnaf".into(),
            pk_recovery: encode_base64(&pk.to_bytes()),
            replica_path: dir.join("replica"),
            anchor_path: dir.join("anchors.jsonl"),
            castle_checkpoint_path: dir.join("castle.jsonl"),
            keep_checkpoint_path: dir.join("keep.head.jsonl"),
            keep_index_path: dir.join("keep.index.jsonl"),
            recovery_set_id: None,
            recovery_threshold: 3,
            recovery_share_count: 5,
            recovery_holders: Vec::new(),
            last_restore_drill_at: None,
            last_backup_verified_at: None,
            last_backup_manifest_path: None,
        }
    }

    fn head_value(pk: &XWingPublicKey) -> serde_json::Value {
        let principal = DeviceSigningKey::from_seed(&[3u8; 32]).expect("principal");
        let genesis = KeepGenesis::generate_with_shares(
            REPOSITORY,
            VaultId::new([0x11; 16]),
            &principal,
            vec![KeepDevice::new(
                KeepId::from_bytes([3; 16]),
                &principal.public_key(),
                &DeviceWrapKey::from_seed(&[103u8; 32]).public_key(),
                1,
            )],
            3,
            5,
        )
        .expect("genesis");
        let mut value = serde_json::to_value(genesis.head()).expect("head json");
        value["pkRecovery"] =
            serde_json::to_value(Bytes::new(pk.to_bytes().to_vec())).expect("pk json");
        value
    }

    async fn adapter(head: Option<&XWingPublicKey>) -> MemoryAdapter {
        let adapter = MemoryAdapter::new(REPOSITORY).expect("memory");
        if let Some(pk) = head {
            adapter
                .create_record(KEEP_HEAD_TYPE, SINGLETON_RKEY, &head_value(pk))
                .await
                .expect("head record");
        }
        adapter
    }

    fn generation(dir: &std::path::Path) -> std::path::PathBuf {
        dir.join("shares").join("generation-test")
    }

    #[tokio::test]
    async fn post_commit_delete_failure_repairs_the_vault_pin() {
        let dir = TestDir::new();
        let vault_path = dir.path().join("vault.json");
        let old_pk = recovery_key();
        let new_pk = recovery_key();
        write_new_vault(&vault_path, &config(dir.path(), &old_pk)).expect("old vault");
        let staged =
            stage_vault_replace(&vault_path, &config(dir.path(), &new_pk)).expect("staged vault");
        let adapter = adapter(Some(&new_pk)).await;

        let error = annotate_resplit_failure(
            &adapter,
            keytog_atproto::StorageError::Keep(keytog_core::keep::KeepError::DeleteNotApplied),
            &new_pk.to_bytes(),
            Some(&old_pk.to_bytes()),
            &generation(dir.path()),
            staged,
        )
        .await;
        assert_eq!(error.code(), crate::error::ExitCode::Verification);
        assert!(
            error
                .message()
                .contains("head committed; vault pin repaired")
        );
        assert!(error.message().contains("new pkRecovery"));
        let repaired = open_vault(&vault_path).expect("repaired vault");
        assert_eq!(repaired.pk_recovery, encode_base64(&new_pk.to_bytes()));
    }

    #[tokio::test]
    async fn pre_commit_cas_failure_keeps_the_vault_pin_and_names_the_generation() {
        let dir = TestDir::new();
        let vault_path = dir.path().join("vault.json");
        let old_pk = recovery_key();
        let new_pk = recovery_key();
        write_new_vault(&vault_path, &config(dir.path(), &old_pk)).expect("old vault");
        let staged =
            stage_vault_replace(&vault_path, &config(dir.path(), &new_pk)).expect("staged vault");
        let adapter = adapter(Some(&old_pk)).await;

        let error = annotate_resplit_failure(
            &adapter,
            keytog_atproto::StorageError::Conflict,
            &new_pk.to_bytes(),
            Some(&old_pk.to_bytes()),
            &generation(dir.path()),
            staged,
        )
        .await;
        assert_eq!(error.code(), crate::error::ExitCode::Conflict);
        assert!(
            error
                .message()
                .contains(&generation(dir.path()).display().to_string())
        );
        assert!(
            error
                .message()
                .contains("previous recovery key is still active")
        );
        assert!(error.message().contains("old shares remain valid"));
        let unchanged = open_vault(&vault_path).expect("old vault");
        assert_eq!(unchanged.pk_recovery, encode_base64(&old_pk.to_bytes()));
    }

    #[tokio::test]
    async fn an_unreadable_head_names_the_new_key_and_points_at_doctor() {
        let dir = TestDir::new();
        let vault_path = dir.path().join("vault.json");
        let old_pk = recovery_key();
        let new_pk = recovery_key();
        write_new_vault(&vault_path, &config(dir.path(), &old_pk)).expect("old vault");
        let staged =
            stage_vault_replace(&vault_path, &config(dir.path(), &new_pk)).expect("staged vault");
        let adapter = adapter(None).await;

        let error = annotate_resplit_failure(
            &adapter,
            keytog_atproto::StorageError::Conflict,
            &new_pk.to_bytes(),
            Some(&old_pk.to_bytes()),
            &generation(dir.path()),
            staged,
        )
        .await;
        assert_eq!(error.code(), crate::error::ExitCode::Conflict);
        assert!(error.message().contains(&encode_base64(&new_pk.to_bytes())));
        assert!(error.message().contains("doctor"));
        let unchanged = open_vault(&vault_path).expect("old vault");
        assert_eq!(unchanged.pk_recovery, encode_base64(&old_pk.to_bytes()));
    }
}
