//! Keep command handlers.

use keytog_atproto::{
    KeepExistingObject, KeepKeySource, KeepRealObject, KeepRepository, KeepSessionExecutor,
    KeepUpdate, TokioSessionDelay,
};
use keytog_core::castle::{DeviceSigningKey, DeviceWrapKey, JitterPolicy};
use keytog_core::container::{chunk_count_for_len, padded_chunk_count};
use keytog_core::keep::{
    KeepCadence, KeepDevice, KeepId, KeepIndexEntry, KeepIndexPayloadV1, KeepPayloadHeader,
    plan_resplit, recover_all_epochs, recover_latest_epoch,
};
use keytog_core::keys::{EpochKey, ObjectDek, RootSeed};
use keytog_core::shamir::Share;
use serde::Serialize;
use zeroize::Zeroize;

use crate::cli::{
    KeepCommand, KeepDeviceArgs, KeepRecoverArgs, KeepResplitArgs, KeepRevokeArgs, KeepRotateArgs,
    KeepShredArgs, KeepWriteArgs,
};
use crate::commands::{
    bounded_payload, consequence, print_json, read_payload_bytes, require_list_limit,
    require_typed_confirmation, unix_now, write_protected_output,
};
use crate::error::CliError;
use crate::session::VaultSession;
use crate::vault::encode_base64;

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
        KeepCommand::Read(args) => read(session, &args.rkey, &args.output).await,
        KeepCommand::Recover(args) => recover(session, &args).await,
        KeepCommand::Resplit(args) => resplit(session, &args, dry_run, vault_path).await,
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
    let payload = read_payload_bytes(&args.payload_file, bounded_payload(true))?;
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
    let signer = read_signing_key(&args.device_signing_key_file)?;
    let wrap = read_wrap_key(&args.device_wrap_key_file)?;
    let next_seq = verified
        .head_seq()
        .checked_add(1)
        .ok_or_else(|| CliError::verification("Keep sequence overflow"))?;
    let device = KeepDevice::new(
        device_id,
        &signer.public_key(),
        &wrap.public_key(),
        next_seq,
    );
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
    let entries = KeepRepository::list_objects(
        &session.adapter,
        &session.keep_pin,
        &state,
        &key_source,
        &keytog_atproto::KeepLoadLimits::default(),
    )
    .await?;
    print_json(&serde_json::json!({
        "headSeq": state.head().head_seq(),
        "headCid": state.head_cid(),
        "indexSeq": state.index().index_seq(),
        "indexCid": state.index_cid(),
        "epoch": state.head().epoch(),
        "objects": entries.len(),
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
    write_protected_output(output, object.content())?;
    print_json(&serde_json::json!({
        "rkey": rkey,
        "objectId": object.item().object_id().to_text(),
        "kind": object.header().kind,
        "name": object.header().name,
        "mediaType": object.header().media_type,
        "bytes": object.content().len(),
    }))
}

async fn recover(session: &VaultSession, args: &KeepRecoverArgs) -> Result<(), CliError> {
    let state = session.keep_state().await?;
    let verified = state.verified_head(&session.keep_pin)?;
    let mut shares = Vec::new();
    let mut available = read_share_files(&args.share_dir)?;
    if args.share_ids.is_empty() {
        return Err(CliError::usage(
            "select exactly the threshold number of --share-id values",
        ));
    }
    for id in &args.share_ids {
        let share = available
            .remove(id)
            .ok_or_else(|| CliError::config(format!("share {id} is missing")))?;
        shares.push(share);
    }
    if shares.len() != usize::from(session.config.recovery_threshold) {
        return Err(CliError::verification(
            "wrong number of shares for the recovery threshold",
        ));
    }
    let recovery_envelope = state
        .envelopes()
        .iter()
        .find(|envelope| envelope.is_recovery() && envelope.epoch() == verified.epoch())
        .ok_or_else(|| CliError::verification("no recovery envelope for the current epoch"))?;
    let keyring = recover_all_epochs(
        &shares,
        &session.keep_pin,
        recovery_envelope,
        state.epoch_links(),
        &verified,
    )?;
    print_json(&serde_json::json!({
        "epochsRecovered": keyring.len(),
        "headSeq": verified.head_seq(),
        "headCid": verified.record_cid()?.to_string(),
        "rollbackChecked": state.require_checked().is_ok(),
    }))
}

async fn resplit(
    session: &VaultSession,
    args: &KeepResplitArgs,
    dry_run: bool,
    vault_path: &std::path::Path,
) -> Result<(), CliError> {
    consequence(
        "Replaces the recovery key and rotates the Keep epoch. Old shares stop opening future epochs; retain them until the new set is verified.",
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
    let current_epoch_key = session.keep_epoch_key(&state)?;
    let old_shares = select_share_set(&args.share_dir)?;
    let recovery_envelope = state
        .envelopes()
        .iter()
        .find(|envelope| envelope.is_recovery() && envelope.epoch() == verified.epoch())
        .ok_or_else(|| CliError::verification("no recovery envelope for the current epoch"))?;
    let recovered =
        recover_latest_epoch(&old_shares, &session.keep_pin, recovery_envelope, &verified)?;
    if recovered.expose_secret() != current_epoch_key.expose_secret() {
        return Err(CliError::verification(
            "the old share set does not recover the current epoch key",
        ));
    }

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
    let staged = crate::vault::stage_vault_replace(vault_path, &config)?;
    KeepRepository::resplit_recovery(
        &session.adapter,
        &session.keep_pin,
        &session.keep_head_store,
        &checked,
        &plan,
    )
    .await?;
    if let Err(error) = staged.publish() {
        return Err(CliError::new(
            error.code(),
            format!(
                "{} (new pkRecovery: {})",
                error.message(),
                report.pk_recovery_text
            ),
        ));
    }
    report.share_directory = Some(generation.display().to_string());
    print_json(&report)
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

/// Reads the on-disk share directory and selects one complete set.
///
/// Exactly one set must be present. Shares for the set's own threshold are
/// returned in participant order.
fn select_share_set(directory: &std::path::Path) -> Result<Vec<Share>, CliError> {
    let available = read_share_files(directory)?;
    if available.is_empty() {
        return Err(CliError::verification("no recovery shares found"));
    }
    let mut groups: std::collections::BTreeMap<(u8, u8, [u8; 4]), Vec<Share>> =
        std::collections::BTreeMap::new();
    for share in available.into_values() {
        groups
            .entry((share.threshold(), share.count(), share.set_id()))
            .or_default()
            .push(share);
    }
    if groups.len() != 1 {
        return Err(CliError::config(
            "multiple recovery share sets in the directory",
        ));
    }
    let (_, mut shares) = groups
        .into_iter()
        .next()
        .ok_or_else(|| CliError::verification("no recovery shares found"))?;
    shares.sort_by_key(Share::id);
    let threshold = shares.first().map(Share::threshold).unwrap_or_default();
    if shares.len() < usize::from(threshold) {
        return Err(CliError::verification(
            "not enough shares to recover the current epoch key",
        ));
    }
    shares.truncate(usize::from(threshold));
    Ok(shares)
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
        let bytes = crate::vault::read_owner_only(&path, "recovery share")?;
        let value: serde_json::Value = serde_json::from_slice(bytes.as_slice())
            .map_err(|_| CliError::config("malformed recovery share"))?;
        let text = value
            .get("share")
            .and_then(|value| value.as_str())
            .ok_or_else(|| CliError::config("recovery share is missing its payload"))?;
        let decoded = data_encoding::BASE64
            .decode(text.as_bytes())
            .map_err(|_| CliError::config("recovery share is not base64"))?;
        let share = Share::decode(&decoded)?;
        shares.insert(share.id(), share);
    }
    Ok(shares)
}

fn jitter() -> Result<JitterPolicy, CliError> {
    Ok(JitterPolicy::new(1, 5)?)
}

fn read_seed_bytes(path: &std::path::Path, label: &str) -> Result<[u8; 32], CliError> {
    let text = crate::vault::read_secret_text(path, label)?;
    let decoded = data_encoding::BASE64
        .decode(text.as_bytes())
        .map_err(|_| CliError::config(format!("{label} is not base64")))?;
    decoded
        .try_into()
        .map_err(|_| CliError::config(format!("{label} must be 32 bytes")))
}

fn read_signing_key(path: &std::path::Path) -> Result<DeviceSigningKey, CliError> {
    DeviceSigningKey::from_seed(&read_seed_bytes(path, "device signing key")?)
        .map_err(|_| CliError::config("invalid device signing key"))
}

fn read_wrap_key(path: &std::path::Path) -> Result<DeviceWrapKey, CliError> {
    Ok(DeviceWrapKey::from_seed(&read_seed_bytes(
        path,
        "device wrap key",
    )?))
}
