//! Keep primitives, head authority, and typestate gates.

use crate::keep_support;

use keep_support::{REPOSITORY, device, epoch_copy, genesis, genesis_two, mutate, signing, vault};
use keytog_core::attest::AttestError;
use keytog_core::castle::DeviceSigningKey;
use keytog_core::keep::{
    KeepDevice, KeepEpochLink, KeepError, KeepHead, KeepHistoryLimits, KeepId, KeepIndex,
    KeepKeyring, KeepSignature, KeepTrustPin, Kenvelope, Kitem, MAX_HISTORY_DEVICES,
};
use keytog_core::keys::{EpochKey, ObjectDek};

#[test]
fn genesis_is_signed_by_the_pinned_principal_and_enrolled_at_one() {
    let fixture = genesis();
    let head = &fixture.head;
    assert_eq!(head.head_seq(), 1);
    assert_eq!(head.epoch(), 1);
    assert!(head.prev().is_none());
    assert_eq!(
        head.pk_recovery().as_slice(),
        fixture.pin.pk_recovery_bytes()
    );
    let verified = head.verified(&fixture.pin).expect("verified");
    assert_eq!(
        verified.trust_pin().principal_device_did_key(),
        fixture.principal.did_key()
    );

    // A different pinned principal cannot verify the same head.
    let other = DeviceSigningKey::from_seed(&[9u8; 32]).expect("other");
    let other_pin = KeepTrustPin::new(
        REPOSITORY,
        vault(),
        fixture.pin.pk_recovery(),
        &other.did_key(),
    )
    .expect("pin");
    assert!(matches!(
        head.verified(&other_pin),
        Err(KeepError::PrincipalNotActive | KeepError::PrincipalSignerMismatch)
    ));

    // A different vault or recovery key is rejected.
    let wrong_vault = KeepTrustPin::new(
        REPOSITORY,
        keytog_core::container::VaultId::new([0x12; 16]),
        fixture.pin.pk_recovery(),
        &fixture.principal.did_key(),
    )
    .expect("pin");
    assert!(matches!(
        head.verified(&wrong_vault),
        Err(KeepError::VaultMismatch)
    ));
}

#[test]
fn trust_pin_requires_a_valid_principal_did_key() {
    let fixture = genesis();
    assert!(matches!(
        KeepTrustPin::new(
            "",
            vault(),
            fixture.pin.pk_recovery(),
            &fixture.principal.did_key()
        ),
        Err(KeepError::InvalidRepositoryDid)
    ));
    assert!(matches!(
        KeepTrustPin::new(
            REPOSITORY,
            vault(),
            fixture.pin.pk_recovery(),
            "did:key:zNope"
        ),
        Err(KeepError::InvalidPublicKey | KeepError::InvalidDidKey)
    ));
}

#[test]
fn a_genesis_head_must_enroll_an_active_device_at_sequence_one() {
    let fixture = genesis();
    let mut devices = fixture.head.devices().to_vec();
    devices.push(KeepDevice::new(
        KeepId::from_bytes([9u8; 16]),
        &signing(9).public_key(),
        &keep_support::wrapping(109).public_key(),
        2,
    ));
    assert!(matches!(
        KeepHead::genesis(&fixture.pin, &fixture.principal, devices),
        Err(KeepError::InvalidHistory)
    ));
    assert!(matches!(
        KeepHead::genesis(&fixture.pin, &fixture.principal, Vec::new()),
        Err(KeepError::InvalidHistory)
    ));
}

#[test]
fn a_new_device_cannot_sign_its_own_addition_but_can_sign_the_next_head() {
    let fixture = genesis();
    let verified = fixture.verified();
    let old_cid = fixture.head_cid();
    let second = signing(4);
    let new_device = device(4, 4, 104, 2);

    // The new device cannot sign the head that enrolls it.
    assert!(matches!(
        verified.add_device(
            &fixture.pin,
            &second,
            &old_cid,
            &fixture.epoch_key,
            new_device.clone()
        ),
        Err(KeepError::UnauthorizedSender)
    ));

    // The pinned principal adds it at sequence 2.
    let plan = verified
        .add_device(
            &fixture.pin,
            &fixture.principal,
            &old_cid,
            &fixture.epoch_key,
            new_device,
        )
        .expect("add device");
    let head2 = plan.head().clone();
    assert_eq!(head2.head_seq(), 2);
    assert_eq!(head2.epoch(), 1);
    let verified2 = head2
        .verified_successor(&fixture.pin, &verified)
        .expect("successor");
    assert_eq!(
        plan.envelope().device_id(),
        Some(KeepId::from_bytes([4u8; 16]))
    );

    // Sequence 3 signed by the newly added device needs the contiguous proof.
    let epoch2 = EpochKey::generate(2).expect("epoch");
    let rotation = verified2
        .rotate_epoch(
            &fixture.pin,
            &second,
            &head2.record_cid().expect("cid"),
            &fixture.epoch_key,
            epoch2,
        )
        .expect("rotation signed by the new device");
    let head3 = rotation.head();
    assert_eq!(head3.head_seq(), 3);
    head3
        .verified_successor(&fixture.pin, &verified2)
        .expect("contiguous successor accepts a non-principal signer");

    // The same head cannot be bootstrapped statically.
    assert!(matches!(
        head3.verified(&fixture.pin),
        Err(KeepError::PrincipalNotActive | KeepError::PrincipalSignerMismatch)
    ));
}

#[test]
fn removed_signers_are_rejected() {
    let fixture = genesis_two();
    let verified = fixture.base.verified();
    let old_cid = fixture.base.head_cid();
    let epoch2 = EpochKey::generate(2).expect("epoch");
    let rotation = verified
        .revoke_device(
            &fixture.base.pin,
            &fixture.base.principal,
            &old_cid,
            &fixture.base.epoch_key,
            epoch2,
            KeepId::from_bytes([4u8; 16]),
        )
        .expect("revoke second");
    assert_eq!(rotation.head().head_seq(), 2);
    assert_eq!(rotation.head().epoch(), 2);
    assert_eq!(rotation.device_envelopes().len(), 1);
    let verified2 = rotation
        .head()
        .verified_successor(&fixture.base.pin, &verified)
        .expect("successor");

    // The removed device cannot sign the next transition.
    let epoch3 = EpochKey::generate(3).expect("epoch");
    assert!(matches!(
        verified2.rotate_epoch(
            &fixture.base.pin,
            &fixture.second,
            &rotation.head().record_cid().expect("cid"),
            rotation.next_epoch_key(),
            epoch3,
        ),
        Err(KeepError::UnauthorizedSender)
    ));
}

#[test]
fn backdated_history_is_rejected() {
    let fixture = genesis();
    let verified = fixture.verified();
    let plan = verified
        .add_device(
            &fixture.pin,
            &fixture.principal,
            &fixture.head_cid(),
            &fixture.epoch_key,
            device(4, 4, 104, 2),
        )
        .expect("add device");
    let mut value = keep_support::value(plan.head());
    value["devices"][1]["addedAtSeq"] = serde_json::json!(1);
    let rewritten: KeepHead = serde_json::from_value(value).expect("head");
    assert!(matches!(
        rewritten.check_successor(&fixture.head),
        Err(KeepError::InvalidHistory)
    ));
    assert!(rewritten.verified(&fixture.pin).is_err());
}

#[test]
fn keep_records_reject_unknown_and_time_fields() {
    let fixture = genesis();
    let mut value = keep_support::value(&fixture.head);
    value["createdAt"] = serde_json::json!("2026-11-19T00:00:00.000Z");
    assert!(serde_json::from_value::<KeepHead>(value).is_err());
    let mut value = keep_support::value(&fixture.head);
    value["issuedAt"] = serde_json::json!("2026-11-19T00:00:00.000Z");
    assert!(serde_json::from_value::<KeepHead>(value).is_err());
}

#[test]
fn high_s_signatures_are_rejected() {
    let fixture = genesis();
    let head = fixture.head.clone();
    let mut value = keep_support::value(&head);
    let signature = value["signatures"][0]["signature"]["$bytes"]
        .as_str()
        .expect("signature");
    let bytes = data_encoding::BASE64
        .decode(signature.as_bytes())
        .expect("base64");
    let high = high_s(&bytes);
    value["signatures"][0]["signature"]["$bytes"] =
        serde_json::json!(data_encoding::BASE64.encode(&high));
    let tampered: KeepHead = serde_json::from_value(value).expect("head");
    assert!(matches!(
        tampered.verified(&fixture.pin),
        Err(KeepError::Attest(AttestError::HighS))
    ));
}

#[test]
fn head_history_ceiling_is_enforced() {
    let fixture = genesis();
    assert!(matches!(
        fixture.head.verify_with_limits(
            &fixture.pin,
            &KeepHistoryLimits::new(MAX_HISTORY_DEVICES + 1)
        ),
        Err(KeepError::HistoryLimit)
    ));
}

#[test]
fn forged_signatures_are_rejected_before_any_unwrap() {
    let fixture = genesis();
    let verified = fixture.verified();
    // Corrupt both the signature and the wrapped bytes. If the opener ran
    // first, this would report an authentication failure; the signature check
    // must win.
    let corrupted = mutate(&fixture.device_envelopes[0], |value| {
        value["wrapped"]["$bytes"] =
            serde_json::json!(data_encoding::BASE64.encode(&[0xAAu8; 1168]));
    });
    assert!(matches!(
        corrupted.verify(&fixture.pin, &verified),
        Err(KeepError::SignatureCidMismatch)
    ));
    let corrupted = mutate(&fixture.recovery_envelope, |value| {
        value["wrapped"]["$bytes"] =
            serde_json::json!(data_encoding::BASE64.encode(&[0xAAu8; 1168]));
    });
    assert!(matches!(
        corrupted.verify(&fixture.pin, &verified),
        Err(KeepError::SignatureCidMismatch)
    ));
}

#[test]
fn zero_epoch_keys_are_rejected_by_keep_operations() {
    let fixture = genesis();
    let verified = fixture.verified();
    let zero = EpochKey::from_bytes(1, [0u8; 32]);
    assert!(matches!(
        keytog_core::keep::Kitem::seal(
            &fixture.pin,
            &verified,
            &fixture.principal,
            KeepId::from_bytes([0x77; 16]),
            &zero,
            &keytog_core::keys::ObjectDek::from_bytes([7u8; 32]),
            vec![keep_support::blob(1)],
        ),
        Err(KeepError::InsecureKeyMaterial)
    ));
    let mut keyring = KeepKeyring::new();
    assert!(matches!(
        keyring.insert(zero),
        Err(KeepError::InsecureKeyMaterial)
    ));
    assert!(matches!(
        verified.add_device(
            &fixture.pin,
            &fixture.principal,
            &fixture.head_cid(),
            &EpochKey::from_bytes(1, [0u8; 32]),
            device(4, 4, 104, 2)
        ),
        Err(KeepError::InsecureKeyMaterial)
    ));
}

#[test]
fn epoch_copy_preserves_the_binding() {
    let key = EpochKey::from_bytes(7, [0x5A; 32]);
    assert_eq!(epoch_copy(&key).epoch(), 7);
    assert_eq!(epoch_copy(&key).expose_secret(), &[0x5A; 32]);
}

/// Returns the high-S counterpart of a 64-byte `r || s` signature.
fn high_s(signature: &[u8]) -> [u8; 64] {
    const ORDER: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63,
        0x25, 0x51,
    ];
    let mut output = [0u8; 64];
    output[..32].copy_from_slice(&signature[..32]);
    let mut borrow = 0i16;
    for index in (0..32).rev() {
        let value = i16::from(ORDER[index]) - i16::from(signature[32 + index]) - borrow;
        if value < 0 {
            output[32 + index] = u8::try_from(value + 256).expect("byte");
            borrow = 1;
        } else {
            output[32 + index] = u8::try_from(value).expect("byte");
            borrow = 0;
        }
    }
    output
}

#[test]
fn trust_pin_bounds_pin_the_recovery_key_length_and_reject_non_p256_did_keys() {
    let fixture = genesis();
    assert_eq!(keytog_core::keys::XWING_PUBLIC_KEY_LEN, 1216);

    // Recovery keys are typed to exactly XWING_PUBLIC_KEY_LEN bytes: the pin
    // cannot even be built from a 1215- or 1217-byte key.
    let short = vec![0xAAu8; 1215];
    assert!(matches!(
        keytog_core::keys::XWingPublicKey::try_from(short.as_slice()),
        Err(keytog_core::keys::KeyError::InvalidPublicKey)
    ));
    let long = vec![0xAAu8; 1217];
    assert!(matches!(
        keytog_core::keys::XWingPublicKey::try_from(long.as_slice()),
        Err(keytog_core::keys::KeyError::InvalidPublicKey)
    ));
    let exact = fixture.pin.pk_recovery().to_bytes();
    keytog_core::keys::XWingPublicKey::try_from(exact.as_slice()).expect("1216-byte key");

    // A well-formed Ed25519 did:key is a valid did:key but not the P-256
    // principal-device key the pin requires.
    let ed25519 = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    assert!(matches!(
        KeepTrustPin::new(REPOSITORY, vault(), fixture.pin.pk_recovery(), ed25519),
        Err(KeepError::InvalidPublicKey)
    ));
}

#[test]
fn every_keep_record_type_rejects_created_at_and_issued_at_fields() {
    let fixture = genesis();
    let verified = fixture.verified();
    let index = KeepIndex::seal(
        &fixture.pin,
        &verified,
        &fixture.principal,
        1,
        &fixture.epoch_key,
        &ObjectDek::from_bytes([9u8; 32]),
        vec![keep_support::blob(1)],
    )
    .expect("index");
    let item = Kitem::seal(
        &fixture.pin,
        &verified,
        &fixture.principal,
        KeepId::from_bytes([0x77; 16]),
        &fixture.epoch_key,
        &ObjectDek::from_bytes([7u8; 32]),
        vec![keep_support::blob(1)],
    )
    .expect("item");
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

    let records: [(&str, serde_json::Value); 6] = [
        ("keepHead", keep_support::value(&fixture.head)),
        (
            "kenvelope",
            keep_support::value(&fixture.device_envelopes[0]),
        ),
        ("keepEpochLink", keep_support::value(rotation.epoch_link())),
        ("kitem", keep_support::value(&item)),
        ("keepIndex", keep_support::value(&index)),
        (
            "keepSignature",
            keep_support::value(&fixture.head.signatures()[0]),
        ),
    ];
    for (name, record) in records {
        for field in ["createdAt", "issuedAt"] {
            let mut value = record.clone();
            value[field] = serde_json::json!("2026-11-19T00:00:00.000Z");
            assert!(
                keep_record_parse(name, &value).is_err(),
                "{name} accepted {field}"
            );
        }
    }
}

/// Parses one of the six Keep record types through its deny-unknown-fields
/// serde path.
fn keep_record_parse(name: &str, value: &serde_json::Value) -> Result<(), serde_json::Error> {
    match name {
        "keepHead" => serde_json::from_value::<KeepHead>(value.clone()).map(|_| ()),
        "kenvelope" => serde_json::from_value::<Kenvelope>(value.clone()).map(|_| ()),
        "keepEpochLink" => serde_json::from_value::<KeepEpochLink>(value.clone()).map(|_| ()),
        "kitem" => serde_json::from_value::<Kitem>(value.clone()).map(|_| ()),
        "keepIndex" => serde_json::from_value::<KeepIndex>(value.clone()).map(|_| ()),
        "keepSignature" => serde_json::from_value::<KeepSignature>(value.clone()).map(|_| ()),
        other => panic!("unknown record type {other}"),
    }
}
