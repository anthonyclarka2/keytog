//! Keep command handlers.

use keytog_atproto::{
    KeepExistingObject, KeepKeySource, KeepRealObject, KeepRepository, KeepSessionExecutor,
    KeepUpdate, TokioSessionDelay,
};
use keytog_core::castle::{DeviceSigningKey, DeviceWrapKey, JitterPolicy};
use keytog_core::container::{chunk_count_for_len, padded_chunk_count};
use keytog_core::keep::{
    KeepCadence, KeepDevice, KeepId, KeepIndexEntry, KeepIndexPayloadV1, KeepPayloadHeader,
    recover_all_epochs,
};
use keytog_core::keys::{EpochKey, ObjectDek};
use keytog_core::shamir::Share;
use serde::Serialize;

use crate::cli::{
    KeepCommand, KeepDeviceArgs, KeepRecoverArgs, KeepRevokeArgs, KeepRotateArgs, KeepShredArgs,
    KeepWriteArgs,
};
use crate::commands::{
    bounded_payload, consequence, print_json, read_payload_bytes, require_list_limit,
    require_typed_confirmation, unix_now, write_protected_output,
};
use crate::error::CliError;
use crate::session::VaultSession;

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
