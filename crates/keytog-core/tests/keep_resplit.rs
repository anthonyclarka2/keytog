//! `pk_recovery` re-split (`SM-35`): plan construction, successor checks,
//! recovery of the rotated epoch chain, and wire serialization.

use keytog_core::castle::{DeviceSigningKey, DeviceWrapKey};
use keytog_core::container::VaultId;
use keytog_core::keep::{
    KeepDevice, KeepError, KeepGenesis, KeepHead, KeepId, KeepTrustPin, ResplitPlan, plan_resplit,
    recover_all_epochs, recover_latest_epoch,
};
use keytog_core::keys::{EpochKey, RootSeed};
use keytog_core::shamir::{self, Share};
use serde_json::Value;

const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";

fn vault() -> VaultId {
    VaultId::new([0x11; 16])
}

fn signing(seed: u8) -> DeviceSigningKey {
    DeviceSigningKey::from_seed(&[seed; 32]).expect("device signing key")
}

fn wrapping(seed: u8) -> DeviceWrapKey {
    DeviceWrapKey::from_seed(&[seed; 32])
}

fn device(id: u8, signing_seed: u8, wrap_seed: u8, added: u64) -> KeepDevice {
    KeepDevice::new(
        KeepId::from_bytes([id; 16]),
        &signing(signing_seed).public_key(),
        &wrapping(wrap_seed).public_key(),
        added,
    )
}

fn genesis() -> KeepGenesis {
    let principal = signing(3);
    KeepGenesis::generate_with_shares(
        REPOSITORY,
        vault(),
        &principal,
        vec![device(3, 3, 103, 1), device(4, 4, 104, 1)],
        3,
        5,
    )
    .expect("genesis")
}

fn envelopes(genesis: &KeepGenesis) -> Vec<keytog_core::keep::Kenvelope> {
    let mut envelopes = genesis.device_envelopes().to_vec();
    envelopes.push(genesis.recovery_envelope().clone());
    envelopes
}

fn old_root(genesis: &KeepGenesis) -> RootSeed {
    shamir::combine(&genesis.shares()[..3], genesis.pin().pk_recovery()).expect("root")
}

fn plan(genesis: &KeepGenesis) -> ResplitPlan {
    let verified = genesis.head().verified(genesis.pin()).expect("verified");
    let head_cid = genesis.head().record_cid().expect("head cid");
    plan_resplit(
        &verified,
        genesis.pin(),
        &signing(3),
        &head_cid,
        genesis.epoch_key(),
        EpochKey::generate(2).expect("epoch 2"),
        &RootSeed::generate().expect("fresh root"),
        &envelopes(genesis),
        3,
        5,
    )
    .expect("plan")
}

fn json(record: &impl serde::Serialize) -> Value {
    serde_json::to_value(record).expect("json")
}

/// Re-signs a JSON-mutated head with the fixture principal.
fn resign(mut value: Value) -> KeepHead {
    use p256::ecdsa::{Signature, SigningKey, signature::Signer};

    let key = signing(3).did_key();
    let metadata = serde_json::json!({
        "$type": keytog_core::keep::KEEP_SIGNATURE_TYPE,
        "key": key,
    });
    let cid = keytog_core::attest::content_cid(&value, &metadata, REPOSITORY)
        .expect("mutated content CID");
    let signing_key = SigningKey::from_slice(&[3u8; 32]).expect("fixture signing key");
    let signature: Signature = signing_key.sign(cid.to_bytes().as_slice());
    value["signatures"] = serde_json::to_value([keytog_core::keep::KeepSignature::new(
        key,
        cid.to_string(),
        keytog_core::town::Bytes::new(signature.normalize_s().to_bytes().to_vec()),
    )])
    .expect("signature json");
    serde_json::from_value(value).expect("re-signed head")
}

fn shares(plan: &ResplitPlan) -> &[Share] {
    &plan.new_shares
}

#[test]
fn a_valid_resplit_rotates_the_epoch_and_recovery_key() {
    let genesis = genesis();
    let old_verified = genesis.head().verified(genesis.pin()).expect("verified");
    let plan = plan(&genesis);
    let new_verified = plan
        .updated_head
        .verified(&plan.new_trust_pin)
        .expect("new head");

    assert_eq!(plan.updated_head.head_seq(), old_verified.head_seq() + 1);
    assert_eq!(plan.updated_head.epoch(), old_verified.epoch() + 1);
    assert_eq!(
        plan.updated_head.prev(),
        Some(&*old_verified.head().record_cid().expect("cid").to_string())
    );
    assert_ne!(
        plan.new_trust_pin.pk_recovery_bytes(),
        genesis.pin().pk_recovery_bytes()
    );
    assert_eq!(
        plan.updated_head.pk_recovery().as_slice(),
        plan.new_trust_pin.pk_recovery_bytes()
    );
    assert_eq!(
        plan.new_trust_pin.repository_did(),
        genesis.pin().repository_did()
    );
    assert_eq!(plan.new_trust_pin.vault_id(), genesis.pin().vault_id());
    assert_eq!(
        plan.new_trust_pin.principal_device_did_key(),
        genesis.pin().principal_device_did_key()
    );

    new_verified
        .check_resplit_successor(&old_verified, &plan.new_trust_pin)
        .expect("resplit successor");

    let superseded = plan.updated_head.superseded_pk_recovery();
    assert_eq!(superseded.len(), 1);
    assert_eq!(
        superseded[0].pk_recovery.to_bytes().as_slice(),
        genesis.head().pk_recovery().as_slice()
    );
    assert_eq!(
        superseded[0].superseded_at_seq,
        plan.updated_head.head_seq()
    );
    assert_eq!(superseded[0].superseded_at_epoch, plan.updated_head.epoch());

    assert_eq!(plan.new_shares.len(), 5);
    assert!(plan.new_shares.iter().all(|share| share.threshold() == 3));
    assert_eq!(plan.epoch_link.from_epoch(), old_verified.epoch());
    assert_eq!(plan.epoch_link.to_epoch(), plan.updated_head.epoch());
    assert_eq!(
        plan.delete_recovery_envelope_rkeys,
        vec![genesis.recovery_envelope().rkey()]
    );

    let device_envelopes: Vec<_> = plan
        .envelopes
        .iter()
        .filter(|envelope| !envelope.is_recovery())
        .collect();
    assert_eq!(device_envelopes.len(), 2);
    assert!(
        device_envelopes
            .iter()
            .all(|envelope| envelope.epoch() == plan.updated_head.epoch())
    );
    let recovery_envelope = plan
        .envelopes
        .iter()
        .find(|envelope| envelope.is_recovery())
        .expect("recovery envelope");
    assert_eq!(recovery_envelope.epoch(), plan.updated_head.epoch());
}

#[test]
fn new_shares_recover_every_epoch_and_old_shares_do_not() {
    let genesis = genesis();
    let plan = plan(&genesis);
    let new_verified = plan
        .updated_head
        .verified(&plan.new_trust_pin)
        .expect("new head");
    let recovery_envelope = plan
        .envelopes
        .iter()
        .find(|envelope| envelope.is_recovery())
        .expect("recovery envelope");

    let latest = recover_latest_epoch(
        &shares(&plan)[..3],
        &plan.new_trust_pin,
        recovery_envelope,
        &new_verified,
    )
    .expect("latest epoch");
    assert_eq!(latest.epoch(), plan.updated_head.epoch());
    assert_eq!(latest.expose_secret(), plan.next_epoch_key.expose_secret());

    let keyring = recover_all_epochs(
        &shares(&plan)[..3],
        &plan.new_trust_pin,
        recovery_envelope,
        std::slice::from_ref(&plan.epoch_link),
        &new_verified,
    )
    .expect("all epochs");
    assert_eq!(keyring.len(), 2);
    assert_eq!(
        keyring.epoch(1).expect("epoch 1").expose_secret(),
        genesis.epoch_key().expose_secret()
    );
    assert_eq!(
        keyring.epoch(2).expect("epoch 2").expose_secret(),
        latest.expose_secret()
    );

    // The old share set still opens the old head and its old recovery
    // envelope before the resplit is committed.
    let old_verified = genesis.head().verified(genesis.pin()).expect("old head");
    let old_latest = recover_latest_epoch(
        &genesis.shares()[..3],
        genesis.pin(),
        genesis.recovery_envelope(),
        &old_verified,
    )
    .expect("old shares open the old head");
    assert_eq!(
        old_latest.expose_secret(),
        genesis.epoch_key().expose_secret()
    );

    // After the rotation the old shares are bound to the superseded pin and
    // cannot open the new epoch.
    assert!(matches!(
        recover_latest_epoch(
            &genesis.shares()[..3],
            &plan.new_trust_pin,
            recovery_envelope,
            &new_verified,
        ),
        Err(KeepError::Shamir(_))
    ));
}

#[test]
fn a_non_principal_signer_is_rejected() {
    let genesis = genesis();
    let verified = genesis.head().verified(genesis.pin()).expect("verified");
    let head_cid = genesis.head().record_cid().expect("head cid");
    assert!(matches!(
        plan_resplit(
            &verified,
            genesis.pin(),
            &signing(4),
            &head_cid,
            genesis.epoch_key(),
            EpochKey::generate(2).expect("epoch"),
            &RootSeed::generate().expect("root"),
            &envelopes(&genesis),
            3,
            5,
        ),
        Err(KeepError::PrincipalSignerMismatch)
    ));
}

#[test]
fn a_wrong_previous_head_cid_is_rejected() {
    let genesis = genesis();
    let other = KeepGenesis::generate_with_shares(
        REPOSITORY,
        vault(),
        &signing(3),
        vec![device(3, 3, 103, 1), device(4, 4, 104, 1)],
        3,
        5,
    )
    .expect("other genesis");
    let verified = genesis.head().verified(genesis.pin()).expect("verified");
    assert!(matches!(
        plan_resplit(
            &verified,
            genesis.pin(),
            &signing(3),
            &other.head().record_cid().expect("other cid"),
            genesis.epoch_key(),
            EpochKey::generate(2).expect("epoch"),
            &RootSeed::generate().expect("root"),
            &envelopes(&genesis),
            3,
            5,
        ),
        Err(KeepError::PrevMismatch)
    ));
}

#[test]
fn a_current_epoch_key_bound_to_another_epoch_is_rejected() {
    let genesis = genesis();
    let verified = genesis.head().verified(genesis.pin()).expect("verified");
    let head_cid = genesis.head().record_cid().expect("head cid");
    assert!(matches!(
        plan_resplit(
            &verified,
            genesis.pin(),
            &signing(3),
            &head_cid,
            &EpochKey::generate(2).expect("epoch"),
            EpochKey::generate(3).expect("epoch"),
            &RootSeed::generate().expect("root"),
            &envelopes(&genesis),
            3,
            5,
        ),
        Err(KeepError::EpochMismatch)
    ));
}

#[test]
fn an_all_zero_root_seed_is_rejected() {
    let genesis = genesis();
    let verified = genesis.head().verified(genesis.pin()).expect("verified");
    let head_cid = genesis.head().record_cid().expect("head cid");
    assert!(matches!(
        plan_resplit(
            &verified,
            genesis.pin(),
            &signing(3),
            &head_cid,
            genesis.epoch_key(),
            EpochKey::generate(2).expect("epoch"),
            &RootSeed::from_bytes([0u8; 32]),
            &envelopes(&genesis),
            3,
            5,
        ),
        Err(KeepError::InsecureKeyMaterial)
    ));
}

#[test]
fn reusing_the_current_recovery_key_is_rejected() {
    let genesis = genesis();
    let verified = genesis.head().verified(genesis.pin()).expect("verified");
    let head_cid = genesis.head().record_cid().expect("head cid");
    let root = old_root(&genesis);
    assert!(matches!(
        plan_resplit(
            &verified,
            genesis.pin(),
            &signing(3),
            &head_cid,
            genesis.epoch_key(),
            EpochKey::generate(2).expect("epoch"),
            &root,
            &envelopes(&genesis),
            3,
            5,
        ),
        Err(KeepError::RecoveryKeyMismatch)
    ));
}

#[test]
fn reusing_a_superseded_recovery_key_is_rejected() {
    let genesis = genesis();
    let first = plan(&genesis);
    let first_verified = first
        .updated_head
        .verified(&first.new_trust_pin)
        .expect("first head");
    let first_cid = first.updated_head.record_cid().expect("cid");
    let root = old_root(&genesis);
    assert!(matches!(
        plan_resplit(
            &first_verified,
            &first.new_trust_pin,
            &signing(3),
            &first_cid,
            &first.next_epoch_key,
            EpochKey::generate(3).expect("epoch"),
            &root,
            &first.envelopes,
            3,
            5,
        ),
        Err(KeepError::RecoveryKeyMismatch)
    ));
}

#[test]
fn a_zero_or_reused_next_epoch_key_is_rejected() {
    let genesis = genesis();
    let verified = genesis.head().verified(genesis.pin()).expect("verified");
    let head_cid = genesis.head().record_cid().expect("head cid");

    let zero = EpochKey::from_bytes(2, [0u8; 32]);
    assert!(matches!(
        plan_resplit(
            &verified,
            genesis.pin(),
            &signing(3),
            &head_cid,
            genesis.epoch_key(),
            zero,
            &RootSeed::generate().expect("root"),
            &envelopes(&genesis),
            3,
            5,
        ),
        Err(KeepError::InsecureKeyMaterial)
    ));

    let reused = EpochKey::from_bytes(2, *genesis.epoch_key().expose_secret());
    assert!(matches!(
        plan_resplit(
            &verified,
            genesis.pin(),
            &signing(3),
            &head_cid,
            genesis.epoch_key(),
            reused,
            &RootSeed::generate().expect("root"),
            &envelopes(&genesis),
            3,
            5,
        ),
        Err(KeepError::InsecureKeyMaterial)
    ));
}

#[test]
fn new_share_bounds_are_enforced() {
    let genesis = genesis();
    let verified = genesis.head().verified(genesis.pin()).expect("verified");
    let head_cid = genesis.head().record_cid().expect("head cid");
    for (threshold, count) in [(1, 5), (6, 5), (3, 2), (3, 11), (0, 5)] {
        let root = RootSeed::generate().expect("root");
        let result = plan_resplit(
            &verified,
            genesis.pin(),
            &signing(3),
            &head_cid,
            genesis.epoch_key(),
            EpochKey::generate(2).expect("epoch"),
            &root,
            &envelopes(&genesis),
            threshold,
            count,
        );
        assert!(
            matches!(result, Err(KeepError::Shamir(_))),
            "threshold {threshold} of {count}: {result:?}"
        );
    }
}

#[test]
fn an_empty_superseded_history_is_omitted_from_the_wire() {
    let genesis = genesis();
    let value = json(genesis.head());
    assert!(value.get("supersededPkRecovery").is_none());
    let parsed: KeepHead = serde_json::from_value(value).expect("old head parse");
    assert!(parsed.superseded_pk_recovery().is_empty());

    let plan = plan(&genesis);
    let value = json(&plan.updated_head);
    assert!(value.get("supersededPkRecovery").is_some());
    let parsed: KeepHead = serde_json::from_value(value).expect("new head parse");
    assert_eq!(parsed.superseded_pk_recovery().len(), 1);
    // An explicit empty array still parses, and re-serializing drops it.
    let mut value = json(genesis.head());
    value["supersededPkRecovery"] = serde_json::json!([]);
    let parsed: KeepHead = serde_json::from_value(value).expect("empty parse");
    assert!(parsed.superseded_pk_recovery().is_empty());
    assert!(json(&parsed).get("supersededPkRecovery").is_none());
}

#[test]
fn a_recovery_change_without_epoch_rotation_is_rejected() {
    let genesis = genesis();
    let old_verified = genesis.head().verified(genesis.pin()).expect("verified");
    let plan = plan(&genesis);

    let mut value = json(&plan.updated_head);
    value["epoch"] = serde_json::json!(old_verified.epoch());
    value
        .as_object_mut()
        .expect("object")
        .remove("supersededPkRecovery");
    let forged = resign(value);
    let forged = forged
        .verified(&plan.new_trust_pin)
        .expect("statically valid forged head");
    assert!(matches!(
        forged.check_resplit_successor(&old_verified, &plan.new_trust_pin),
        Err(KeepError::RecoveryRotationRequired)
    ));
}

#[test]
fn an_epoch_rotation_with_a_reused_recovery_key_is_rejected() {
    let genesis = genesis();
    let old_verified = genesis.head().verified(genesis.pin()).expect("verified");
    let plan = plan(&genesis);

    let mut value = json(&plan.updated_head);
    value["pkRecovery"] = json(genesis.head().pk_recovery());
    value
        .as_object_mut()
        .expect("object")
        .remove("supersededPkRecovery");
    let forged = resign(value);
    let forged = forged
        .verified(genesis.pin())
        .expect("statically valid reused-key head");
    assert!(matches!(
        forged.check_resplit_successor(&old_verified, genesis.pin()),
        Err(KeepError::RecoveryKeyMismatch)
    ));
}

#[test]
fn a_wrong_previous_cid_or_append_shape_is_rejected() {
    let genesis = genesis();
    let old_verified = genesis.head().verified(genesis.pin()).expect("verified");
    let plan = plan(&genesis);

    let mut value = json(&plan.updated_head);
    let wrong_cid = keytog_core::datamodel::record_cid(&json(genesis.recovery_envelope()))
        .expect("wrong cid")
        .to_string();
    value["prev"] = serde_json::json!(wrong_cid);
    let forged = resign(value);
    let forged = forged
        .verified(&plan.new_trust_pin)
        .expect("statically valid head");
    assert!(matches!(
        forged.check_resplit_successor(&old_verified, &plan.new_trust_pin),
        Err(KeepError::PrevMismatch)
    ));

    let other_key = keytog_core::keys::XWingPrivateKey::from_root_seed(
        &RootSeed::generate().expect("other root"),
    )
    .public_key();
    let mut value = json(&plan.updated_head);
    value["supersededPkRecovery"][0]["pkRecovery"] = json(&keytog_core::town::Bytes::new(
        other_key.to_bytes().to_vec(),
    ));
    let forged = resign(value);
    let forged = forged
        .verified(&plan.new_trust_pin)
        .expect("statically valid head");
    assert!(matches!(
        forged.check_resplit_successor(&old_verified, &plan.new_trust_pin),
        Err(KeepError::InvalidHistory)
    ));
}

#[test]
fn a_device_table_change_is_rejected() {
    let genesis = genesis();
    let old_verified = genesis.head().verified(genesis.pin()).expect("verified");
    let plan = plan(&genesis);
    let mut value = json(&plan.updated_head);
    let extra = json(&KeepDevice::new(
        KeepId::from_bytes([9; 16]),
        &signing(9).public_key(),
        &wrapping(109).public_key(),
        2,
    ));
    value["devices"]
        .as_array_mut()
        .expect("devices")
        .push(extra);
    let forged = resign(value);
    let forged = forged
        .verified(&plan.new_trust_pin)
        .expect("statically valid head");
    assert!(matches!(
        forged.check_resplit_successor(&old_verified, &plan.new_trust_pin),
        Err(KeepError::InvalidHistory)
    ));
}

#[test]
fn a_different_identity_pin_is_rejected() {
    let genesis = genesis();
    let old_verified = genesis.head().verified(genesis.pin()).expect("verified");
    let plan = plan(&genesis);
    let new_verified = plan
        .updated_head
        .verified(&plan.new_trust_pin)
        .expect("new head");

    let other_vault = KeepTrustPin::new(
        REPOSITORY,
        VaultId::new([0x22; 16]),
        plan.new_trust_pin.pk_recovery(),
        plan.new_trust_pin.principal_device_did_key(),
    )
    .expect("pin");
    assert!(matches!(
        new_verified.check_resplit_successor(&old_verified, &other_vault),
        Err(KeepError::VaultMismatch)
    ));

    let other_repository = KeepTrustPin::new(
        "did:plc:zyxwvutsrqponmlkjihgfedc",
        vault(),
        plan.new_trust_pin.pk_recovery(),
        plan.new_trust_pin.principal_device_did_key(),
    )
    .expect("pin");
    assert!(matches!(
        new_verified.check_resplit_successor(&old_verified, &other_repository),
        Err(KeepError::HeadMismatch)
    ));

    let other_principal = KeepTrustPin::new(
        REPOSITORY,
        vault(),
        plan.new_trust_pin.pk_recovery(),
        &signing(4).did_key(),
    )
    .expect("pin");
    assert!(matches!(
        new_verified.check_resplit_successor(&old_verified, &other_principal),
        Err(KeepError::PrincipalSignerMismatch)
    ));
}

#[test]
fn superseded_history_bounds_and_key_reuse_are_validated() {
    let genesis = genesis();
    let plan = plan(&genesis);
    let old = genesis.head().pk_recovery();

    let mut value = json(&plan.updated_head);
    value["supersededPkRecovery"][0]["supersededAtEpoch"] =
        serde_json::json!(plan.updated_head.epoch() + 1);
    assert!(matches!(
        resign(value).verified(&plan.new_trust_pin),
        Err(KeepError::InvalidHistory)
    ));

    let mut value = json(&plan.updated_head);
    value["supersededPkRecovery"][0]["supersededAtSeq"] = serde_json::json!(0);
    assert!(matches!(
        resign(value).verified(&plan.new_trust_pin),
        Err(KeepError::InvalidHistory)
    ));

    let mut value = json(&plan.updated_head);
    value["supersededPkRecovery"][0]["pkRecovery"] = json(plan.updated_head.pk_recovery());
    assert!(matches!(
        resign(value).verified(&plan.new_trust_pin),
        Err(KeepError::RecoveryKeyMismatch)
    ));

    let mut value = json(&plan.updated_head);
    let mut entry = value["supersededPkRecovery"][0].clone();
    entry["pkRecovery"] = json(old);
    value["supersededPkRecovery"] = serde_json::json!([entry.clone(), entry]);
    assert!(matches!(
        resign(value).verified(&plan.new_trust_pin),
        Err(KeepError::InvalidHistory)
    ));
}
