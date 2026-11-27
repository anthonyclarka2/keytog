//! Castle command handlers.

use std::collections::BTreeMap;

use keytog_atproto::{
    CastleExistingObject, CastleKeySource, CastleLoadLimits, CastleRealObject, CastleRepository,
    CastleSessionExecutor, CastleUpdate, SessionDelay, StorageAdapter, StorageError,
    TokioSessionDelay,
};
use keytog_core::castle::{
    CastleCadence, CastleDevice, CastleError, CastleId, CastleMember, CastlePayloadHeader,
    CastleRotationParams, Citem, DeviceRevocationParams, Grant, JitterPolicy,
};
use keytog_core::container::{
    ObjectContext, ObjectId, ZoneId, chunk_count_for_len, padded_chunk_count, seal_object,
};
use keytog_core::enrollment::{EnrollmentBinding, EnrollmentZone};
use keytog_core::keys::{EpochKey, ObjectDek, XWingPublicKey};
use keytog_core::wire::BlobRef;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::cli::{CastleCommand, CastleWriteArgs};
use crate::commands::{
    bounded_payload, consequence, print_json, read_private_payload_bytes, require_list_limit,
    require_typed_confirmation, unix_now, write_protected_output,
};
use crate::enroll::{read_enrollment, verify_enrollment};
use crate::error::CliError;
use crate::session::VaultSession;

const MIME_ATTEMPTS: usize = 2;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WriteReport {
    object_id: String,
    item_rkey: Option<String>,
    grant_rkey: Option<String>,
    uploads: usize,
    records: usize,
    sharing: &'static str,
    dry_run: bool,
}

/// Dispatches one Castle command.
pub async fn run(
    session: &VaultSession,
    command: CastleCommand,
    dry_run: bool,
) -> Result<(), CliError> {
    match command {
        CastleCommand::Write(args) => write(session, &args, dry_run).await,
        CastleCommand::AddMember(args) => add_member(session, &args, dry_run).await,
        CastleCommand::AddDevice(args) => add_device(session, &args, dry_run).await,
        CastleCommand::RevokeMember(args) => {
            let expected = format!("revoke castle member {}", args.member);
            require_typed_confirmation(args.confirm.as_deref(), &expected)?;
            consequence(
                "Stops access to future epochs. Earlier content may remain readable with retained keys or copies.",
            );
            revoke_member(session, &args.member, dry_run).await
        }
        CastleCommand::RevokeDevice(args) => {
            let device = args
                .device
                .as_deref()
                .ok_or_else(|| CliError::usage("revoke-device requires --device"))?;
            let expected = format!("revoke castle device {device}");
            require_typed_confirmation(args.confirm.as_deref(), &expected)?;
            consequence(
                "Stops access to future epochs. Earlier content may remain readable with retained keys or copies.",
            );
            revoke_device(session, &args.member, device, dry_run).await
        }
        CastleCommand::Rotate(args) => {
            require_typed_confirmation(args.confirm.as_deref(), "rotate castle epoch")?;
            consequence(
                "Stops access to future epochs. Earlier content may remain readable with retained keys or copies.",
            );
            rotate(session, dry_run).await
        }
        CastleCommand::Grant(args) => {
            grant(
                session,
                &args.recipient,
                &args.rkey,
                &args.dek_file,
                dry_run,
            )
            .await
        }
        CastleCommand::Verify(_) => verify(session).await,
        CastleCommand::List(args) => list(session, args.limit).await,
        CastleCommand::Read(args) => read(session, &args.rkey, &args.output, dry_run).await,
    }
}

async fn write(
    session: &VaultSession,
    args: &CastleWriteArgs,
    dry_run: bool,
) -> Result<(), CliError> {
    let state = session.castle_state().await?;
    let checked = state.require_checked()?;
    let (_, epoch_key) = session.castle_keys(&state)?;
    let payload = read_private_payload_bytes(&args.payload_file, bounded_payload(true))?;
    let mut header = CastlePayloadHeader::from_unix(unix_now(), "file")?;
    header.name = args
        .payload_file
        .file_name()
        .and_then(|name| name.to_str())
        .map(ToString::to_string);
    let plaintext = header.encode_with_content(&payload)?;
    let object_id = CastleId::generate()?;
    let dek = ObjectDek::generate()?;

    if args.whole_castle {
        consequence("Encrypted for active Castle members");
        let padded = padded_chunk_count(chunk_count_for_len(
            u64::try_from(plaintext.len()).map_err(|_| CliError::internal("payload too large"))?,
        )?)?;
        if padded > 2 {
            return Err(CliError::new(
                crate::error::ExitCode::ResourceLimit,
                "Castle payload exceeds the CLI session budget",
            ));
        }
        let attempts = u8::try_from(MIME_ATTEMPTS).unwrap_or(2);
        let budget = u16::try_from(padded)
            .map_err(|_| CliError::internal("Castle chunk budget"))?
            .saturating_mul(u16::from(attempts));
        let cadence = CastleCadence::new(budget, 1, attempts, jitter()?)?;
        let plan = cadence.plan_session(&[padded], &[])?;
        let real = [CastleRealObject {
            object_id,
            plaintext: &plaintext,
            dek: &dek,
            signer: &session.device,
        }];
        let delay = TokioSessionDelay;
        let executor = CastleSessionExecutor::new(&delay);
        if dry_run {
            return print_json(&WriteReport {
                object_id: object_id.to_text(),
                item_rkey: None,
                grant_rkey: None,
                uploads: 0,
                records: 0,
                sharing: "whole-castle",
                dry_run,
            });
        }
        let outcome = executor
            .execute(
                &session.adapter,
                &session.town_pin,
                &checked,
                &plan,
                &jitter()?,
                &epoch_key,
                &real,
                &[] as &[CastleExistingObject<'_>],
            )
            .await?;
        print_json(&WriteReport {
            object_id: object_id.to_text(),
            item_rkey: outcome.items().first().map(|item| item.rkey().to_text()),
            grant_rkey: None,
            uploads: outcome.uploads(),
            records: outcome.records(),
            sharing: "whole-castle",
            dry_run,
        })
    } else {
        consequence("Encrypted for the selected Castle recipient only");
        let recipient = args
            .recipient
            .as_deref()
            .ok_or_else(|| CliError::usage("--recipient is required"))?;
        let recipient = CastleId::from_text(recipient)?;
        if let Some(path) = &args.dek_out {
            crate::vault::preflight_new_owner_only(path, "object DEK")?;
        }
        let head = state.head().verified(&session.town_pin)?;
        let context = ObjectContext {
            vault_id: session.town_pin.vault_id(),
            zone_id: ZoneId::Castle,
            epoch: state.head().epoch(),
            object_id: ObjectId::new(*object_id.as_bytes()),
        };
        let padded = usize::try_from(padded_chunk_count(chunk_count_for_len(
            u64::try_from(plaintext.len()).map_err(|_| CliError::internal("payload too large"))?,
        )?)?)
        .map_err(|_| CliError::internal("Castle chunk budget"))?;
        let planned_uploads = padded
            .checked_mul(MIME_ATTEMPTS)
            .ok_or_else(|| CliError::internal("Castle upload budget"))?;
        let delay = TokioSessionDelay;
        let jitter = jitter()?;
        if dry_run {
            return print_json(&WriteReport {
                object_id: object_id.to_text(),
                item_rkey: None,
                grant_rkey: None,
                uploads: 0,
                records: 0,
                sharing: "recipient-only",
                dry_run,
            });
        }
        let pacer = keytog_atproto::mime::JitterPacing {
            delay: &delay,
            jitter: &jitter,
        };
        let (blobs, uploads) = upload_recipient_object(
            &session.adapter,
            &plaintext,
            &dek,
            &context,
            padded,
            MIME_ATTEMPTS,
            &pacer,
        )
        .await?;
        debug_assert_eq!(
            uploads, planned_uploads,
            "recipient-only upload count must match the planned chunks and attempts"
        );
        delay
            .delay(jitter.sample().map_err(|_| CliError::internal("jitter"))?)
            .await;
        let item =
            Citem::seal_mousehole(&session.town_pin, &head, &session.device, object_id, blobs)?;
        let grant = Grant::seal(
            &session.town_pin,
            &head,
            &session.device,
            &item,
            recipient,
            &dek,
        )?;
        if let Some(path) = &args.dek_out {
            let bytes = Zeroizing::new(crate::vault::encode_base64(dek.expose_secret()));
            crate::vault::write_new_owner_only(path, bytes.as_bytes(), "object DEK")?;
        }
        CastleRepository::append_item_with_grant(
            &session.adapter,
            &session.town_pin,
            &checked,
            &item,
            &grant,
        )
        .await
        .map_err(|error| recipient_commit_error(error, args.dek_out.as_deref()))?;
        print_json(&WriteReport {
            object_id: object_id.to_text(),
            item_rkey: Some(item.rkey().to_text()),
            grant_rkey: Some(grant.rkey().to_text()),
            uploads,
            records: 2,
            sharing: "recipient-only",
            dry_run,
        })
    }
}

async fn upload_recipient_object<A: StorageAdapter>(
    adapter: &A,
    plaintext: &[u8],
    dek: &ObjectDek,
    context: &ObjectContext,
    padded: usize,
    attempts: usize,
    pacer: &keytog_atproto::mime::JitterPacing<'_>,
) -> Result<(Vec<BlobRef>, usize), StorageError> {
    keytog_atproto::mime::store_object_with_fixed_mime_attempts_paced(
        adapter,
        || {
            let sealed = seal_object(plaintext, dek, context)?;
            if sealed.chunks().len() != padded {
                return Err(StorageError::CadenceUnsatisfiable);
            }
            Ok(sealed.chunks().to_vec())
        },
        attempts,
        pacer,
    )
    .await
}

fn recipient_commit_error(
    error: keytog_atproto::StorageError,
    dek_out: Option<&std::path::Path>,
) -> CliError {
    let cli = CliError::from(error);
    if let Some(path) = dek_out {
        let code = cli.code();
        return CliError::new(
            code,
            format!(
                "item and grant were not committed; the object DEK was written to {}: {cli}",
                path.display()
            ),
        );
    }
    cli
}

async fn add_member(
    session: &VaultSession,
    args: &crate::cli::CastleMemberArgs,
    dry_run: bool,
) -> Result<(), CliError> {
    let state = session.castle_state().await?;
    let checked = state.require_checked()?;
    let (_, epoch_key) = session.castle_keys(&state)?;
    let member_id = CastleId::from_text(&args.member)?;
    let device_id = CastleId::from_text(&args.device)?;
    let head_cid = state.head().record_cid()?.to_string();
    let head_seq = state.head().head_seq();
    let enrollment = read_enrollment(&args.enrollment_file)?;
    let binding = EnrollmentBinding {
        vault_id: &session.config.vault_id,
        zone: EnrollmentZone::Castle,
        member_id: Some(&args.member),
        device_id: &args.device,
        head_cid: &head_cid,
        head_seq,
    };
    verify_enrollment(&enrollment, &binding)?;
    let new_member = enrollment
        .new_member()
        .ok_or_else(|| CliError::verification("enrollment request is not a new-member request"))?;
    let puk_id = CastleId::from_text(&new_member.puk_id)
        .map_err(|_| CliError::verification("invalid enrollment PUK ID"))?;
    let puk_key = XWingPublicKey::try_from(new_member.puk_key.as_slice())
        .map_err(|_| CliError::verification("invalid enrollment PUK key"))?;
    let new_signer = enrollment
        .signing_key()
        .map_err(|error| CliError::verification(format!("invalid enrollment request: {error}")))?;
    let new_wrap = enrollment
        .wrap_key()
        .map_err(|error| CliError::verification(format!("invalid enrollment request: {error}")))?;
    let next_seq = head_seq
        .checked_add(1)
        .ok_or_else(|| CliError::verification("Castle sequence overflow"))?;
    let member = CastleMember::new(
        member_id,
        puk_id,
        &puk_key,
        new_member.puk_generation,
        next_seq,
    );
    let device = CastleDevice::new(device_id, member_id, &new_signer, &new_wrap, next_seq);
    let successor =
        state
            .head()
            .add_member(&session.town_pin, &session.tak()?, member, vec![device])?;
    let verified = successor.verified(&session.town_pin)?;
    enrollment
        .verify_new_member(&binding, &session.town_pin, &verified)
        .map_err(|error| {
            CliError::verification(format!("invalid new-member self-wrap: {error}"))
        })?;
    let cenvelope = keytog_core::castle::Cenvelope::seal(
        &session.town_pin,
        &verified,
        &session.device,
        member_id,
        &epoch_key,
    )?;
    let device_envelope = new_member.self_wrap.clone();
    if !dry_run {
        CastleRepository::update_head(
            &session.adapter,
            &session.town_pin,
            &session.castle_store,
            &checked,
            CastleUpdate {
                head: &successor,
                cenvelopes: std::slice::from_ref(&cenvelope),
                device_envelopes: std::slice::from_ref(&device_envelope),
                rotations: &[],
                epoch_links: &[],
            },
        )
        .await?;
    }
    print_json(&serde_json::json!({
        "memberId": member_id.to_text(),
        "deviceId": device_id.to_text(),
        "headSeq": successor.head_seq(),
        "dryRun": dry_run,
    }))
}

async fn add_device(
    session: &VaultSession,
    args: &crate::cli::CastleDeviceArgs,
    dry_run: bool,
) -> Result<(), CliError> {
    let state = session.castle_state().await?;
    let checked = state.require_checked()?;
    let (puk, _) = session.castle_keys(&state)?;
    let member_id = CastleId::from_text(&args.member)?;
    if member_id != session.castle_member_id()? {
        return Err(CliError::config(
            "adding a device to another member requires that member's current PUK",
        ));
    }
    let next_seq = state
        .head()
        .head_seq()
        .checked_add(1)
        .ok_or_else(|| CliError::verification("Castle sequence overflow"))?;
    let device_id = CastleId::from_text(&args.device)?;
    let head_cid = state.head().record_cid()?.to_string();
    let head_seq = state.head().head_seq();
    let enrollment = read_enrollment(&args.enrollment_file)?;
    verify_enrollment(
        &enrollment,
        &EnrollmentBinding {
            vault_id: &session.config.vault_id,
            zone: EnrollmentZone::Castle,
            member_id: Some(&args.member),
            device_id: &args.device,
            head_cid: &head_cid,
            head_seq,
        },
    )?;
    if enrollment.new_member().is_some() {
        return Err(CliError::verification(
            "a new-member request cannot enroll an existing member's device",
        ));
    }
    let new_signer = enrollment
        .signing_key()
        .map_err(|error| CliError::verification(format!("invalid enrollment request: {error}")))?;
    let new_wrap = enrollment
        .wrap_key()
        .map_err(|error| CliError::verification(format!("invalid enrollment request: {error}")))?;
    let device = CastleDevice::new(device_id, member_id, &new_signer, &new_wrap, next_seq);
    let successor = state
        .head()
        .add_device(&session.town_pin, &session.tak()?, device)?;
    let verified = successor.verified(&session.town_pin)?;
    let envelope = keytog_core::castle::DeviceEnvelope::seal(
        &session.town_pin,
        &verified,
        &session.device,
        device_id,
        &puk,
    )?;
    if !dry_run {
        CastleRepository::update_head(
            &session.adapter,
            &session.town_pin,
            &session.castle_store,
            &checked,
            CastleUpdate {
                head: &successor,
                cenvelopes: &[],
                device_envelopes: std::slice::from_ref(&envelope),
                rotations: &[],
                epoch_links: &[],
            },
        )
        .await?;
    }
    print_json(&serde_json::json!({
        "memberId": member_id.to_text(),
        "deviceId": device_id.to_text(),
        "headSeq": successor.head_seq(),
        "dryRun": dry_run,
    }))
}

async fn revoke_member(
    session: &VaultSession,
    member_text: &str,
    dry_run: bool,
) -> Result<(), CliError> {
    let state = session.castle_state().await?;
    let checked = state.require_checked()?;
    let (_, epoch_key) = session.castle_keys(&state)?;
    let member_id = CastleId::from_text(member_text)?;
    let next_epoch = EpochKey::generate(state.head().epoch() + 1)?;
    let tak = session.tak()?;
    let plan = state.head().verified(&session.town_pin)?.revoke_member(
        CastleRotationParams {
            trust_pin: &session.town_pin,
            tak: &tak,
            principal_signer: &session.device,
            current_epoch_key: &epoch_key,
            next_epoch_key: &next_epoch,
        },
        member_id,
    )?;
    if !dry_run {
        CastleRepository::update_head(
            &session.adapter,
            &session.town_pin,
            &session.castle_store,
            &checked,
            CastleUpdate {
                head: plan.head(),
                cenvelopes: plan.cenvelopes(),
                device_envelopes: &[],
                rotations: &[],
                epoch_links: std::slice::from_ref(plan.epoch_link()),
            },
        )
        .await?;
    }
    print_json(&serde_json::json!({
        "memberId": member_id.to_text(),
        "epoch": plan.head().epoch(),
        "headSeq": plan.head().head_seq(),
        "dryRun": dry_run,
    }))
}

async fn revoke_device(
    session: &VaultSession,
    member_text: &str,
    device_text: &str,
    dry_run: bool,
) -> Result<(), CliError> {
    let state = session.castle_state().await?;
    let checked = state.require_checked()?;
    let (puk, epoch_key) = session.castle_keys(&state)?;
    let member_id = CastleId::from_text(member_text)?;
    if member_id != session.castle_member_id()? {
        return Err(CliError::config(
            "revoking another member's device requires that member's current PUK",
        ));
    }
    let device_id = CastleId::from_text(device_text)?;
    let next_epoch = EpochKey::generate(state.head().epoch() + 1)?;
    let next_puk = keytog_core::castle::Puk::generate()?;
    let previous = state.head().verified(&session.town_pin)?;
    let current_member = previous
        .member(member_id)
        .ok_or_else(|| CliError::verification("unknown Castle member"))?;
    let tak = session.tak()?;
    let plan = previous.revoke_device(
        DeviceRevocationParams {
            epoch: CastleRotationParams {
                trust_pin: &session.town_pin,
                tak: &tak,
                principal_signer: &session.device,
                current_epoch_key: &epoch_key,
                next_epoch_key: &next_epoch,
            },
            member_signer: &session.device,
            from_puk_id: current_member.puk_id(),
            current_puk: &puk,
            next_puk: &next_puk,
        },
        device_id,
    )?;
    if !dry_run {
        CastleRepository::update_head(
            &session.adapter,
            &session.town_pin,
            &session.castle_store,
            &checked,
            CastleUpdate {
                head: plan.head(),
                cenvelopes: plan.rotation().cenvelopes(),
                device_envelopes: plan.device_envelopes(),
                rotations: std::slice::from_ref(plan.puk_rotation()),
                epoch_links: std::slice::from_ref(plan.rotation().epoch_link()),
            },
        )
        .await?;
    }
    print_json(&serde_json::json!({
        "memberId": member_id.to_text(),
        "deviceId": device_id.to_text(),
        "epoch": plan.head().epoch(),
        "headSeq": plan.head().head_seq(),
        "dryRun": dry_run,
    }))
}

async fn rotate(session: &VaultSession, dry_run: bool) -> Result<(), CliError> {
    let state = session.castle_state().await?;
    let checked = state.require_checked()?;
    let (_, epoch_key) = session.castle_keys(&state)?;
    let next_epoch = EpochKey::generate(state.head().epoch() + 1)?;
    let tak = session.tak()?;
    let plan = state
        .head()
        .verified(&session.town_pin)?
        .rotate_epoch(CastleRotationParams {
            trust_pin: &session.town_pin,
            tak: &tak,
            principal_signer: &session.device,
            current_epoch_key: &epoch_key,
            next_epoch_key: &next_epoch,
        })?;
    if !dry_run {
        CastleRepository::update_head(
            &session.adapter,
            &session.town_pin,
            &session.castle_store,
            &checked,
            CastleUpdate {
                head: plan.head(),
                cenvelopes: plan.cenvelopes(),
                device_envelopes: &[],
                rotations: &[],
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

async fn grant(
    session: &VaultSession,
    recipient_text: &str,
    rkey: &str,
    dek_file: &std::path::Path,
    dry_run: bool,
) -> Result<(), CliError> {
    let state = session.castle_state().await?;
    let checked = state.require_checked()?;
    let (_, _) = session.castle_keys(&state)?;
    let head = state.head().verified(&session.town_pin)?;
    let record = session
        .adapter
        .get_record(keytog_core::castle::CITEM_TYPE, rkey)
        .await?
        .ok_or(CliError::from(keytog_atproto::StorageError::NotFound))?;
    let value: serde_json::Value = record.value;
    let object: Citem =
        serde_json::from_value(value).map_err(|_| CliError::verification("invalid citem"))?;
    object.verify(&session.town_pin, &head)?;
    let dek = read_object_dek(dek_file)?;
    if object.wrapped_dek().is_some() {
        return Err(CastleError::GrantMismatch.into());
    }
    CastleRepository::verify_item_dek(
        &session.adapter,
        &session.town_pin,
        &state,
        &object,
        &dek,
        &CastleLoadLimits::default(),
    )
    .await?;
    let recipient = CastleId::from_text(recipient_text)?;
    let grant = Grant::seal(
        &session.town_pin,
        &head,
        &session.device,
        &object,
        recipient,
        &dek,
    )?;
    if !dry_run {
        CastleRepository::append_grant(
            &session.adapter,
            &session.town_pin,
            &checked,
            &object,
            &grant,
        )
        .await?;
    }
    print_json(&serde_json::json!({
        "grantRkey": grant.rkey().to_text(),
        "dryRun": dry_run,
    }))
}

async fn verify(session: &VaultSession) -> Result<(), CliError> {
    let state = session.castle_state().await?;
    let limits = CastleLoadLimits::default();
    let head = state.head().verified(&session.town_pin)?;
    let items =
        CastleRepository::list_items(&session.adapter, &session.town_pin, &state, &limits).await?;
    let grants = state.grants();
    let mut by_object: BTreeMap<CastleId, Vec<&Citem>> = BTreeMap::new();
    for stored in &items {
        by_object
            .entry(stored.item().object_id())
            .or_default()
            .push(stored.item());
    }
    for grant in grants {
        let candidates = by_object
            .get(&grant.object_id())
            .ok_or_else(|| CliError::verification("Castle grant references a missing item"))?;
        let item = candidates
            .iter()
            .find(|item| item.epoch() == grant.epoch())
            .copied()
            .ok_or_else(|| CliError::verification("Castle grant references a missing item"))?;
        if item.wrapped_dek().is_some() {
            return Err(CliError::verification(
                "Castle grant targets a whole-Castle item",
            ));
        }
        grant.verify(&session.town_pin, &head, item)?;
    }

    let member_id = session.castle_member_id()?;
    let (puk, epoch_key) = session.castle_keys(&state)?;
    let key_source = CastleKeySource {
        epoch_key: &epoch_key,
        member_id,
        puk: &puk,
    };
    let mut objects_opened = 0usize;
    for stored in &items {
        let item = stored.item();
        let item_grants: Vec<&Grant> = grants
            .iter()
            .filter(|grant| grant.object_id() == item.object_id() && grant.epoch() == item.epoch())
            .collect();
        if item.wrapped_dek().is_none() && item_grants.is_empty() {
            return Err(CliError::verification("Castle mousehole item has no grant"));
        }
        let authorized = item.wrapped_dek().is_some()
            || item_grants
                .iter()
                .any(|grant| grant.member_id() == member_id);
        if authorized {
            CastleRepository::load_object(
                &session.adapter,
                &session.town_pin,
                &state,
                &stored.item().rkey().to_text(),
                &key_source,
                &limits,
            )
            .await?;
            objects_opened = objects_opened.saturating_add(1);
        } else {
            for blob in item.blobs() {
                let bytes = session.adapter.get_blob(&blob.cid).await?;
                let size = u64::try_from(bytes.len())
                    .map_err(|_| CliError::verification("Castle blob size is invalid"))?;
                if size != blob.size
                    || atproto_dasl::compute_raw_cid(&bytes).to_string() != blob.cid
                {
                    return Err(CliError::verification(
                        "Castle blob bytes do not match the citem",
                    ));
                }
            }
        }
    }
    print_json(&serde_json::json!({
        "headSeq": state.head().head_seq(),
        "headCid": state.head_cid(),
        "epoch": state.head().epoch(),
        "rollbackChecked": state.require_checked().is_ok(),
        "cenvelopes": state.cenvelopes().len(),
        "deviceEnvelopes": state.device_envelopes().len(),
        "epochLinks": state.epoch_links().len(),
        "items": items.len(),
        "objectsVerified": items.len(),
        "objectsOpened": objects_opened,
        "grants": grants.len(),
        "localCheckpointWarning": "Local checkpoint. Not an external witness.",
    }))
}

async fn list(session: &VaultSession, limit: usize) -> Result<(), CliError> {
    require_list_limit(limit)?;
    let state = session.castle_state().await?;
    let _checked = state.require_checked()?;
    let mut items = Vec::new();
    let mut cursor: Option<String> = None;
    while items.len() < limit {
        let page = session
            .adapter
            .list_records(keytog_core::castle::CITEM_TYPE, cursor.as_deref(), 100)
            .await?;
        if page.records.is_empty() {
            break;
        }
        for record in page.records {
            if items.len() >= limit {
                break;
            }
            items.push(serde_json::json!({
                "rkey": record.uri.rsplit('/').next().unwrap_or_default(),
                "cid": record.cid,
            }));
        }
        match page.cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    print_json(&serde_json::json!({ "items": items }))
}

async fn read(
    session: &VaultSession,
    rkey: &str,
    output: &std::path::Path,
    dry_run: bool,
) -> Result<(), CliError> {
    let state = session.castle_state().await?;
    let (puk, epoch_key) = session.castle_keys(&state)?;
    let key_source = CastleKeySource {
        epoch_key: &epoch_key,
        member_id: session.castle_member_id()?,
        puk: &puk,
    };
    let object = CastleRepository::load_object(
        &session.adapter,
        &session.town_pin,
        &state,
        rkey,
        &key_source,
        &keytog_atproto::CastleLoadLimits::default(),
    )
    .await?;
    if dry_run {
        crate::commands::preflight_protected_output(output)?;
        return print_json(&serde_json::json!({ "rkey": rkey, "dryRun": true }));
    }
    write_protected_output(output, object.content())?;
    print_json(&serde_json::json!({ "rkey": rkey }))
}

fn read_object_dek(path: &std::path::Path) -> Result<ObjectDek, CliError> {
    let seed = read_seed_bytes(path, "object DEK")?;
    Ok(ObjectDek::from_bytes(*seed))
}

fn jitter() -> Result<JitterPolicy, CliError> {
    Ok(JitterPolicy::new(1, 5)?)
}

fn read_seed_bytes(path: &std::path::Path, label: &str) -> Result<Zeroizing<[u8; 32]>, CliError> {
    let text = crate::vault::read_secret_text(path, label)?;
    let decoded = Zeroizing::new(
        data_encoding::BASE64
            .decode(text.as_bytes())
            .map_err(|_| CliError::config(format!("{label} is not base64")))?,
    );
    if decoded.len() != 32 {
        return Err(CliError::config(format!("{label} must be 32 bytes")));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&decoded);
    Ok(seed)
}
#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;
    use keytog_atproto::MemoryAdapter;
    use keytog_core::container::VaultId;

    use super::*;

    #[derive(Default)]
    struct RecordingDelay(Mutex<Vec<u64>>);

    impl RecordingDelay {
        fn delays(&self) -> Vec<u64> {
            self.0
                .lock()
                .map(|delays| delays.clone())
                .unwrap_or_default()
        }
    }

    #[async_trait]
    impl SessionDelay for RecordingDelay {
        async fn delay(&self, milliseconds: u64) {
            if let Ok(mut delays) = self.0.lock() {
                delays.push(milliseconds);
            }
        }
    }

    #[tokio::test]
    async fn recipient_upload_paces_every_chunk_and_reports_observed_count() {
        let adapter =
            MemoryAdapter::new("did:plc:abcdefghijklmnopqrstuvwx").expect("memory adapter");
        let dek = ObjectDek::from_bytes([0x42; 32]);
        let context = ObjectContext {
            vault_id: VaultId::new([0x11; 16]),
            zone_id: ZoneId::Castle,
            epoch: 1,
            object_id: ObjectId::new([0x22; 16]),
        };
        let plaintext = vec![0x42; 1_100_000];
        let padded = usize::try_from(
            padded_chunk_count(
                chunk_count_for_len(u64::try_from(plaintext.len()).expect("length"))
                    .expect("chunks"),
            )
            .expect("padding"),
        )
        .expect("chunk count");
        assert_eq!(padded, 2);
        let delay = RecordingDelay::default();
        let jitter = JitterPolicy::new(7, 7).expect("jitter");
        let pacer = keytog_atproto::mime::JitterPacing {
            delay: &delay,
            jitter: &jitter,
        };
        let (blobs, uploads) = upload_recipient_object(
            &adapter,
            &plaintext,
            &dek,
            &context,
            padded,
            MIME_ATTEMPTS,
            &pacer,
        )
        .await
        .expect("recipient upload");
        assert_eq!(delay.delays(), vec![7, 7, 7, 7]);
        assert_eq!(uploads, 4);
        assert_eq!(blobs.len(), 2);
    }
}
