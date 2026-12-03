//! Keep auditor coverage, checkpoint continuity, and the shred plan.

use crate::keep_support;

use keep_support::{blob, genesis, genesis_two};
use keytog_core::keep::{
    JitterPolicy, KeepAuditor, KeepCheckpointStatus, KeepError, KeepHead, KeepHeadCheckpoint,
    KeepId, KeepIndex, KeepIndexCheckpoint, KeepKeyring, KeepShredPlan, Kenvelope,
    compare_head_checkpoint, compare_index_checkpoint,
};
use keytog_core::keys::EpochKey;

fn all_envelopes(fixture: &keep_support::Genesis) -> Vec<keytog_core::keep::Kenvelope> {
    let mut envelopes = fixture.device_envelopes.clone();
    envelopes.push(fixture.recovery_envelope.clone());
    envelopes
}

fn make_index(
    fixture: &keep_support::Genesis,
    verified: &keytog_core::keep::VerifiedKeepHead<'_>,
    seq: u64,
    epoch_key: &EpochKey,
) -> KeepIndex {
    KeepIndex::seal(
        &fixture.pin,
        verified,
        &fixture.principal,
        seq,
        epoch_key,
        &keytog_core::keys::ObjectDek::from_bytes([9u8; 32]),
        vec![blob(1)],
    )
    .expect("index")
}

/// Re-signs a Keep record with the P-256 device key derived from `seed`,
/// replacing the `signatures` array with the same low-S signature format the
/// crate's signer emits. The content CID excludes `signatures`, so the
/// signature is computed straight over the mutated record.
fn resign<T>(record: &T, seed: u8) -> T
where
    T: serde::Serialize + serde::de::DeserializeOwned,
{
    use p256::ecdsa::signature::Signer;

    let signer = keep_support::signing(seed);
    let key = signer.did_key();
    let mut value = keep_support::value(record);
    let metadata = serde_json::json!({
        "$type": "dev.keytog.keepSignature",
        "key": key,
    });
    let cid = keytog_core::attest::content_cid(&value, &metadata, keep_support::REPOSITORY)
        .expect("content cid");
    let signing_key = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).expect("signing key");
    let signature: p256::ecdsa::Signature = signing_key.sign(cid.to_bytes().as_slice());
    let bytes = signature.normalize_s().to_bytes();
    value["signatures"] = serde_json::json!([{
        "$type": "dev.keytog.keepSignature",
        "key": key,
        "cid": cid.to_string(),
        "signature": {"$bytes": data_encoding::BASE64.encode(bytes.as_slice())},
    }]);
    serde_json::from_value(value).expect("resigned record")
}

#[test]
fn a_complete_genesis_set_audits_clean() {
    let fixture = genesis();
    let verified = fixture.verified();
    let index = make_index(&fixture, &verified, 1, &fixture.epoch_key);
    let report = KeepAuditor::audit(
        &fixture.pin,
        &verified,
        None,
        None,
        &all_envelopes(&fixture),
        &[],
        &index,
    )
    .expect("audit");
    assert!(report.is_clean());
    assert_eq!(report.head_status(), KeepCheckpointStatus::NoCheckpoint);
    assert_eq!(report.index_status(), KeepCheckpointStatus::NoCheckpoint);
    assert!(!report.rollback_checked());
    assert_eq!(report.devices().len(), 1);
    assert!(report.devices()[0].is_active());
    assert_eq!(report.devices()[0].current_envelopes(), 1);
    assert_eq!(report.recovery_envelopes(), 1);
    assert_eq!(report.epoch_links(), 0);
    report.require_clean().expect("clean");
}

#[test]
fn duplicate_current_epoch_envelopes_are_ambiguous() {
    let fixture = genesis();
    let verified = fixture.verified();
    let index = make_index(&fixture, &verified, 1, &fixture.epoch_key);
    let mut envelopes = all_envelopes(&fixture);
    // A second valid current-epoch envelope for the same device leaves key
    // selection to whoever serves the records, so the audit must fail closed.
    envelopes.push(
        Kenvelope::seal_device(
            &fixture.pin,
            &verified,
            &fixture.principal,
            fixture.device_envelopes[0].device_id().expect("device"),
            &fixture.epoch_key,
        )
        .expect("duplicate envelope"),
    );
    let report = KeepAuditor::audit(&fixture.pin, &verified, None, None, &envelopes, &[], &index)
        .expect("audit");
    assert_eq!(report.ambiguous(), 1);
    assert!(!report.is_clean());
    assert!(matches!(report.require_clean(), Err(KeepError::Audit(_))));
}

#[test]
fn missing_device_and_recovery_coverage_is_unclean() {
    let fixture = genesis();
    let verified = fixture.verified();
    let index = make_index(&fixture, &verified, 1, &fixture.epoch_key);
    let report =
        KeepAuditor::audit(&fixture.pin, &verified, None, None, &[], &[], &index).expect("audit");
    assert_eq!(report.missing(), 2, "one device and one recovery envelope");
    assert!(matches!(report.require_clean(), Err(KeepError::Audit(_))));

    let report = KeepAuditor::audit(
        &fixture.pin,
        &verified,
        None,
        None,
        &fixture.device_envelopes,
        &[],
        &index,
    )
    .expect("audit");
    assert_eq!(report.missing(), 1);
    assert_eq!(report.recovery_envelopes(), 0);
}

#[test]
fn an_unknown_recipient_envelope_is_rejected() {
    let fixture = genesis();
    let verified = fixture.verified();
    let unknown = keep_support::mutate(&fixture.device_envelopes[0], |value| {
        value["deviceId"] =
            serde_json::json!(keep_support::device(0x55, 0x55, 0x55, 1).device_id());
    });
    let index = make_index(&fixture, &verified, 1, &fixture.epoch_key);
    assert!(matches!(
        KeepAuditor::audit(&fixture.pin, &verified, None, None, &[unknown], &[], &index),
        Err(KeepError::SignatureCidMismatch | KeepError::UnknownDevice)
    ));
}

#[test]
fn epoch_chain_gaps_and_branches_are_rejected() {
    let fixture = genesis();
    let verified = fixture.verified();
    let epoch2 = EpochKey::generate(2).expect("epoch");
    let rotation = verified
        .rotate_epoch(
            &fixture.pin,
            &fixture.principal,
            &fixture.head_cid(),
            &fixture.epoch_key,
            epoch2,
        )
        .expect("rotation");
    let verified2 = rotation
        .head()
        .verified_successor(&fixture.pin, &verified)
        .expect("successor");
    let index = make_index(&fixture, &verified2, 2, rotation.next_epoch_key());
    let fork = verified
        .rotate_epoch(
            &fixture.pin,
            &fixture.principal,
            &fixture.head_cid(),
            &fixture.epoch_key,
            EpochKey::generate(2).expect("fork epoch 2"),
        )
        .expect("independent rotation");
    assert_ne!(
        rotation.next_epoch_key().expose_secret(),
        fork.next_epoch_key().expose_secret()
    );
    assert_ne!(rotation.epoch_link().rkey(), fork.epoch_link().rkey());
    for candidate in [&rotation, &fork] {
        candidate
            .epoch_link()
            .verify(&fixture.pin, &verified2)
            .expect("valid fork link");
        let previous = candidate
            .epoch_link()
            .open_previous_verified(&fixture.pin, &verified2, candidate.next_epoch_key())
            .expect("fork link opens epoch 1");
        assert_eq!(previous.expose_secret(), fixture.epoch_key.expose_secret());
    }
    let branched_links = [rotation.epoch_link().clone(), fork.epoch_link().clone()];

    assert!(matches!(
        KeepAuditor::audit(
            &fixture.pin,
            &verified2,
            None,
            None,
            &rotation
                .device_envelopes()
                .iter()
                .cloned()
                .chain(std::iter::once(rotation.recovery_envelope().clone()))
                .collect::<Vec<_>>(),
            &[],
            &index
        ),
        Err(KeepError::ChainBroken)
    ));
    assert!(matches!(
        KeepAuditor::audit(
            &fixture.pin,
            &verified2,
            None,
            None,
            &rotation
                .device_envelopes()
                .iter()
                .cloned()
                .chain(std::iter::once(rotation.recovery_envelope().clone()))
                .collect::<Vec<_>>(),
            &branched_links,
            &index
        ),
        Err(KeepError::ChainBranch)
    ));
    let report = KeepAuditor::audit(
        &fixture.pin,
        &verified2,
        None,
        None,
        &rotation
            .device_envelopes()
            .iter()
            .cloned()
            .chain(std::iter::once(rotation.recovery_envelope().clone()))
            .collect::<Vec<_>>(),
        std::slice::from_ref(rotation.epoch_link()),
        &index,
    )
    .expect("audit");
    assert!(report.is_clean());
    assert_eq!(report.epoch_links(), 1);
}

#[test]
fn an_index_newer_than_the_head_is_rejected() {
    let fixture = genesis();
    let verified = fixture.verified();
    let index = make_index(&fixture, &verified, 1, &fixture.epoch_key);
    let future = keep_support::mutate(&index, |value| {
        value["epoch"] = serde_json::json!(2);
    });
    assert!(matches!(
        KeepAuditor::audit(
            &fixture.pin,
            &verified,
            None,
            None,
            &all_envelopes(&fixture),
            &[],
            &future
        ),
        Err(KeepError::EpochMismatch)
    ));
}

#[test]
fn head_and_index_checkpoints_are_independent() {
    // Head advance with a current index.
    let fixture = genesis();
    let verified = fixture.verified();
    let plan = verified
        .add_device(
            &fixture.pin,
            &fixture.principal,
            &fixture.head_cid(),
            &fixture.epoch_key,
            keep_support::device(4, 4, 104, 2),
        )
        .expect("add device");
    let verified2 = plan
        .head()
        .verified_successor(&fixture.pin, &verified)
        .expect("successor");
    let index = make_index(&fixture, &verified2, 1, &fixture.epoch_key);

    let envelopes = [all_envelopes(&fixture), vec![plan.envelope().clone()]].concat();
    let head_checkpoint = KeepHeadCheckpoint::new(1, fixture.head_cid().to_string(), 1);
    let index_checkpoint =
        KeepIndexCheckpoint::new(1, index.record_cid().expect("cid").to_string(), 1);

    let report = KeepAuditor::audit(
        &fixture.pin,
        &verified2,
        Some(&head_checkpoint),
        Some(&index_checkpoint),
        &envelopes,
        &[],
        &index,
    )
    .expect("audit");
    assert_eq!(report.head_status(), KeepCheckpointStatus::Advanced);
    assert_eq!(report.index_status(), KeepCheckpointStatus::Current);
    assert!(report.rollback_checked());
    assert!(report.is_clean());

    // One-sided index checkpoint leaves continuity unproven.
    let report = KeepAuditor::audit(
        &fixture.pin,
        &verified2,
        Some(&head_checkpoint),
        None,
        &envelopes,
        &[],
        &index,
    )
    .expect("audit");
    assert!(report.head_status().is_checked());
    assert!(!report.rollback_checked());

    // A gap is unchecked and does not advance.
    let plan3 = verified2
        .add_device(
            &fixture.pin,
            &fixture.principal,
            &plan.head().record_cid().expect("cid"),
            &fixture.epoch_key,
            keep_support::device(5, 5, 105, 3),
        )
        .expect("add third");
    let verified3 = plan3
        .head()
        .verified_successor(&fixture.pin, &verified2)
        .expect("successor 3");
    let envelopes3 = [envelopes, vec![plan3.envelope().clone()]].concat();
    let report = KeepAuditor::audit(
        &fixture.pin,
        &verified3,
        Some(&head_checkpoint),
        Some(&index_checkpoint),
        &envelopes3,
        &[],
        &index,
    )
    .expect("audit");
    assert_eq!(report.head_status(), KeepCheckpointStatus::Gap);
    assert!(!report.rollback_checked());
}

#[test]
fn checkpoint_comparison_fails_closed() {
    let fixture = genesis();
    let verified = fixture.verified();
    let cid = fixture.head_cid().to_string();
    assert_eq!(
        compare_head_checkpoint(&verified, None).expect("none"),
        KeepCheckpointStatus::NoCheckpoint
    );
    assert_eq!(
        compare_head_checkpoint(&verified, Some(&KeepHeadCheckpoint::new(1, cid.clone(), 1)))
            .expect("current"),
        KeepCheckpointStatus::Current
    );
    assert!(matches!(
        compare_head_checkpoint(&verified, Some(&KeepHeadCheckpoint::new(2, cid.clone(), 1))),
        Err(KeepError::HeadRollback)
    ));
    assert!(matches!(
        compare_head_checkpoint(
            &verified,
            Some(&KeepHeadCheckpoint::new(1, "bafyreiother".to_string(), 1))
        ),
        Err(KeepError::HeadEquivocation)
    ));
    assert!(matches!(
        compare_head_checkpoint(&verified, Some(&KeepHeadCheckpoint::new(1, cid.clone(), 2))),
        Err(KeepError::EpochRegression)
    ));

    // Build a real sequence-3 head for the gap check.
    let second = verified
        .add_device(
            &fixture.pin,
            &fixture.principal,
            &fixture.head_cid(),
            &fixture.epoch_key,
            keep_support::device(5, 5, 105, 2),
        )
        .expect("add second");
    let verified2 = second
        .head()
        .verified_successor(&fixture.pin, &verified)
        .expect("successor 2");
    let third = verified2
        .add_device(
            &fixture.pin,
            &fixture.principal,
            &second.head().record_cid().expect("cid"),
            &fixture.epoch_key,
            keep_support::device(6, 6, 106, 3),
        )
        .expect("add third");
    let verified3 = third
        .head()
        .verified_successor(&fixture.pin, &verified2)
        .expect("successor 3");
    assert_eq!(
        compare_head_checkpoint(
            &verified3,
            Some(&KeepHeadCheckpoint::new(1, cid.clone(), 1))
        )
        .expect("gap"),
        KeepCheckpointStatus::Gap
    );

    // A direct successor that names the checkpoint advances.
    let verified2_cid = second.head().record_cid().expect("cid").to_string();
    assert_eq!(
        compare_head_checkpoint(&verified2, Some(&KeepHeadCheckpoint::new(1, cid, 1)))
            .expect("advanced"),
        KeepCheckpointStatus::Advanced
    );

    // A head at checkpoint + 1 from a different fork is not a checked advance.
    let fork = verified
        .add_device(
            &fixture.pin,
            &fixture.principal,
            &fixture.head_cid(),
            &fixture.epoch_key,
            keep_support::device(8, 8, 108, 2),
        )
        .expect("fork");
    let fork_cid = fork.head().record_cid().expect("cid").to_string();
    assert_ne!(fork_cid, verified2_cid);
    assert!(matches!(
        compare_head_checkpoint(&verified3, Some(&KeepHeadCheckpoint::new(2, fork_cid, 1))),
        Err(KeepError::PrevMismatch)
    ));

    assert!(matches!(
        compare_index_checkpoint(
            1,
            "bafkreia",
            1,
            Some(&KeepIndexCheckpoint::new(2, "bafkreia".to_string(), 1))
        ),
        Err(KeepError::IndexRollback)
    ));
    assert!(matches!(
        compare_index_checkpoint(
            1,
            "bafkreia",
            1,
            Some(&KeepIndexCheckpoint::new(1, "bafkreib".to_string(), 1))
        ),
        Err(KeepError::IndexEquivocation)
    ));
    assert!(matches!(
        compare_index_checkpoint(
            1,
            "bafkreia",
            1,
            Some(&KeepIndexCheckpoint::new(1, "bafkreia".to_string(), 2))
        ),
        Err(KeepError::EpochRegression)
    ));
    assert_eq!(
        compare_index_checkpoint(
            2,
            "bafkreia",
            1,
            Some(&KeepIndexCheckpoint::new(1, "bafkreia".to_string(), 1))
        )
        .expect("advanced"),
        KeepCheckpointStatus::Advanced
    );
}

#[test]
fn a_wrong_pin_cannot_verify_keep_records() {
    let fixture = genesis();
    let verified = fixture.verified();
    let index = make_index(&fixture, &verified, 1, &fixture.epoch_key);
    let wrong = keep_support::genesis_two().base.pin;
    assert!(matches!(
        index.verify(&wrong, &verified),
        Err(KeepError::RecoveryKeyMismatch
            | KeepError::VaultMismatch
            | KeepError::PrincipalSignerMismatch
            | KeepError::HeadMismatch)
    ));
}

#[test]
fn the_shred_plan_requires_confirmation_and_inventories_key_records() {
    let fixture = genesis_two();
    let verified = fixture.base.verified();
    let index = make_index(&fixture.base, &verified, 1, &fixture.base.epoch_key);

    assert!(matches!(
        KeepShredPlan::build(
            &fixture.base.pin,
            &verified,
            &all_envelopes(&fixture.base),
            &[],
            &index,
            false
        ),
        Err(KeepError::ShredNotConfirmed)
    ));

    let mut keyring = KeepKeyring::new();
    keyring
        .insert_epoch(1, &keep_support::epoch_copy(&fixture.base.epoch_key))
        .expect("insert");

    let plan = KeepShredPlan::build(
        &fixture.base.pin,
        &verified,
        &all_envelopes(&fixture.base),
        &[],
        &index,
        true,
    )
    .expect("plan");
    assert_eq!(plan.vault_id(), fixture.base.pin.vault_id_text());
    assert_eq!(plan.head_seq(), 1);
    assert_eq!(plan.head_cid(), fixture.base.head_cid().to_string());
    assert_eq!(plan.envelope_rkeys().len(), 3);
    assert_eq!(plan.envelope_cids().len(), 3);
    assert_eq!(plan.epoch_link_rkeys().len(), 0);
    assert_eq!(plan.epoch_link_cids().len(), 0);
    assert_eq!(plan.index_seq(), 1);
    assert_eq!(
        plan.index_cid(),
        index.record_cid().expect("cid").to_string()
    );
    assert_eq!(plan.epochs_destroyed().collect::<Vec<_>>(), vec![1u64]);
    keyring.shred();
    assert!(keyring.is_empty());
}

#[test]
fn jitter_policy_bounds_are_reusable_and_reject_an_inverted_range() {
    let policy = JitterPolicy::new(0, 100).expect("jitter");
    assert_eq!(policy.min_ms(), 0);
    assert_eq!(policy.max_ms(), 100);
    assert!(matches!(
        JitterPolicy::new(101, 100),
        Err(keytog_core::castle::CastleError::InvalidCadence)
    ));
}

#[test]
fn a_current_epoch_envelope_for_a_removed_device_is_stale() {
    let fixture = genesis_two();
    let verified = fixture.base.verified();
    let epoch2 = EpochKey::generate(2).expect("epoch");
    let rotation = verified
        .revoke_device(
            &fixture.base.pin,
            &fixture.base.principal,
            &fixture.base.head_cid(),
            &fixture.base.epoch_key,
            epoch2,
            KeepId::from_bytes([4u8; 16]),
        )
        .expect("revoke second");
    let verified2 = rotation
        .head()
        .verified_successor(&fixture.base.pin, &verified)
        .expect("successor");
    let index = make_index(&fixture.base, &verified2, 2, rotation.next_epoch_key());

    // A hostile store re-signs the removed device's pre-rotation envelope at
    // the current epoch. The record is structurally valid; the auditor must
    // still count it stale because the recipient is no longer active.
    let stale: Kenvelope = resign(
        &keep_support::mutate(&fixture.base.device_envelopes[1], |value| {
            value["epoch"] = serde_json::json!(2);
        }),
        3,
    );
    stale
        .verify(&fixture.base.pin, &verified2)
        .expect("the re-signed record is structurally valid");

    let report = KeepAuditor::audit(
        &fixture.base.pin,
        &verified2,
        None,
        None,
        &[
            rotation.device_envelopes()[0].clone(),
            rotation.recovery_envelope().clone(),
            stale,
        ],
        std::slice::from_ref(rotation.epoch_link()),
        &index,
    )
    .expect("audit");
    assert_eq!(report.stale(), 1);
    assert_eq!(report.missing(), 0);
    assert!(!report.is_clean());
    assert!(report.require_clean().is_err());
}

#[test]
fn duplicate_device_signing_or_wrap_keys_are_rejected() {
    let fixture = genesis_two();

    // A second device claiming the principal's signing key.
    assert!(matches!(
        KeepHead::genesis(
            &fixture.base.pin,
            &fixture.base.principal,
            vec![
                keep_support::device(3, 3, 103, 1),
                keep_support::device(4, 3, 104, 1),
            ],
        ),
        Err(KeepError::DuplicateDeviceKey)
    ));

    // A second device claiming the principal's wrap key.
    assert!(matches!(
        KeepHead::genesis(
            &fixture.base.pin,
            &fixture.base.principal,
            vec![
                keep_support::device(3, 3, 103, 1),
                keep_support::device(4, 4, 103, 1),
            ],
        ),
        Err(KeepError::DuplicateDeviceKey)
    ));
}

#[test]
fn a_pk_recovery_change_is_rejected_even_when_resigned() {
    let fixture = genesis();
    let verified = fixture.verified();
    let plan = verified
        .add_device(
            &fixture.pin,
            &fixture.principal,
            &fixture.head_cid(),
            &fixture.epoch_key,
            keep_support::device(4, 4, 104, 2),
        )
        .expect("add device");

    // Control: the re-sign helper reproduces the crate signer, so an
    // unmutated successor still verifies.
    let control: KeepHead = resign(plan.head(), 3);
    control
        .verified_successor(&fixture.pin, &verified)
        .expect("control successor verifies");

    // A successor that swaps in another recovery key is rejected on the
    // recovery-key rule even though an authorized device signed it.
    let forged: KeepHead = resign(
        &keep_support::mutate(plan.head(), |value| {
            value["pkRecovery"]["$bytes"] = serde_json::json!(
                data_encoding::BASE64.encode(&[0xABu8; keytog_core::keys::XWING_PUBLIC_KEY_LEN])
            );
        }),
        3,
    );
    assert!(matches!(
        forged.verified_successor(&fixture.pin, &verified),
        Err(KeepError::RecoveryKeyMismatch)
    ));
}

#[test]
fn a_newly_added_device_cannot_sign_its_own_enrollment() {
    let fixture = genesis();
    let verified = fixture.verified();
    let plan = verified
        .add_device(
            &fixture.pin,
            &fixture.principal,
            &fixture.head_cid(),
            &fixture.epoch_key,
            keep_support::device(4, 4, 104, 2),
        )
        .expect("add device");

    // The head that enrolls device 4 is re-signed by device 4 itself; it was
    // not active in the predecessor, so the successor proof must refuse it.
    let self_enrolled: KeepHead = resign(plan.head(), 4);
    assert!(matches!(
        self_enrolled.verified_successor(&fixture.pin, &verified),
        Err(KeepError::UnauthorizedSender)
    ));
}

#[test]
fn keep_secret_types_redact_debug_output_and_zeroize_on_drop() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

    let epoch_key = EpochKey::from_bytes(7, [0xAB; 32]);
    let secret_hex = hex::encode([0xABu8; 32]);
    let rendered = format!("{epoch_key:?}");
    assert_eq!(rendered, "EpochKey([REDACTED])");
    assert!(!rendered.contains(&secret_hex));
    assert!(!format!("{epoch_key}").contains(&secret_hex));
    assert_zeroize_on_drop::<EpochKey>();

    let mut keyring = KeepKeyring::new();
    keyring.insert_epoch(7, &epoch_key).expect("insert");
    let rendered = format!("{keyring:?}");
    assert!(!rendered.contains(&secret_hex));
    assert!(rendered.contains("epochs"));
    assert_zeroize_on_drop::<KeepKeyring>();

    let root = keytog_core::keys::RootSeed::from_bytes([0xCD; 32]);
    let shares = keytog_core::shamir::split(&root, 3, 5).expect("shares");
    let rendered = format!("{:?}", shares[0]);
    assert!(!rendered.contains(&hex::encode([0xCDu8; 32])));
    assert!(rendered.contains("threshold: 3"));
    assert!(rendered.contains("[REDACTED]"));
    assert_zeroize_on_drop::<keytog_core::shamir::Share>();
}

#[test]
fn multi_epoch_shred_plan_names_the_link_and_every_epoch() {
    let fixture = genesis_two();
    let verified = fixture.base.verified();
    let rotation = verified
        .rotate_epoch(
            &fixture.base.pin,
            &fixture.base.principal,
            &fixture.base.head_cid(),
            &fixture.base.epoch_key,
            EpochKey::generate(2).expect("epoch 2"),
        )
        .expect("rotation");
    let verified2 = rotation
        .head()
        .verified_successor(&fixture.base.pin, &verified)
        .expect("successor");
    let index = make_index(&fixture.base, &verified2, 2, rotation.next_epoch_key());
    let mut envelopes = rotation.device_envelopes().to_vec();
    envelopes.push(rotation.recovery_envelope().clone());

    let plan = KeepShredPlan::build(
        &fixture.base.pin,
        &verified2,
        &envelopes,
        std::slice::from_ref(rotation.epoch_link()),
        &index,
        true,
    )
    .expect("multi-epoch shred plan");
    assert_eq!(plan.head_seq(), 2);
    assert_eq!(plan.epoch_link_rkeys().len(), 1);
    assert_eq!(plan.epoch_link_cids().len(), 1);
    assert_eq!(
        plan.epoch_link_rkeys()[0],
        rotation.epoch_link().rkey().to_text()
    );
    assert_eq!(plan.epochs_destroyed().collect::<Vec<_>>(), vec![1, 2]);
}

#[test]
fn cadence_rejects_invalid_constructor_inputs_with_typed_errors() {
    for (uploads, records, attempts) in [(0u16, 1u8, 1u8), (6, 1, 0), (6, 1, 4), (3, 1, 2)] {
        assert!(
            matches!(
                keytog_core::keep::KeepCadence::new(
                    uploads,
                    records,
                    attempts,
                    JitterPolicy::new(0, 1).expect("jitter"),
                ),
                Err(KeepError::InvalidCadence)
            ),
            "accepted invalid cadence {uploads}/{records}/{attempts}"
        );
    }
}

#[test]
fn keep_min_padding_aligns_to_the_requested_bucket() {
    use keytog_core::container::{
        CHUNK_TOTAL_LEN, ObjectContext, ObjectId, ZoneId, open_object, seal_object_with_min_padding,
    };
    use keytog_core::keep::KeepPayloadHeader;
    use keytog_core::keys::ObjectDek;

    let plaintext = KeepPayloadHeader::from_unix(1_800_000_000, "file")
        .expect("header")
        .encode_with_content(b"bucketed Keep object")
        .expect("plaintext");
    let dek = ObjectDek::from_bytes([0x72; 32]);
    let context = ObjectContext {
        vault_id: keep_support::vault(),
        zone_id: ZoneId::Keep,
        epoch: 1,
        object_id: ObjectId::new([0x72; 16]),
    };
    let sealed =
        seal_object_with_min_padding(&plaintext, &dek, &context, 4).expect("four-chunk bucket");
    assert_eq!(sealed.chunks().len(), 4);
    assert!(
        sealed
            .chunks()
            .iter()
            .all(|chunk| chunk.len() == CHUNK_TOTAL_LEN)
    );
    let opened = open_object(sealed.chunks(), &dek, &context).expect("open padded object");
    assert_eq!(opened.as_slice(), plaintext.as_slice());
}
