//! Integration tests for Castle identifiers, shared primitives, and the
//! TAK-signed Castle head.

use keytog_core::castle::{
    CASTLE_HEAD_TYPE, CASTLE_SIGNATURE_TYPE, CASTLE_ZONE, CastleDevice, CastleError, CastleHead,
    CastleHistoryLimits, CastleId, CastleKeyring, CastleMember, CastleSignature, DeviceSigningKey,
    Puk,
};
use keytog_core::container::VaultId;
use keytog_core::keys::EpochKey;
use keytog_core::keys::ObjectDek;
use keytog_core::town::{Bytes, TakSigningKey, TownTrustPin};
use keytog_core::wire::BlobRef;
use keytog_core::wrap::{KEY_ENVELOPE_LEN, KeyEnvelope, open_key, seal_key};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";

fn vault() -> VaultId {
    VaultId::new([0x11; 16])
}

fn tak() -> TakSigningKey {
    TakSigningKey::from_seed(&[1u8; 32]).expect("TAK")
}

fn other_tak() -> TakSigningKey {
    TakSigningKey::from_seed(&[9u8; 32]).expect("other TAK")
}

fn pin_for(tak: &TakSigningKey) -> TownTrustPin {
    TownTrustPin::new(REPOSITORY, vault(), &tak.did_key()).expect("pin")
}

fn member(member_seed: u8, puk_seed: u8, added_at_seq: u64) -> CastleMember {
    CastleMember::new(
        CastleId::from_bytes([member_seed; 16]),
        CastleId::from_bytes([puk_seed; 16]),
        &Puk::from_seed(&[puk_seed; 32]).public_key(),
        1,
        added_at_seq,
    )
}

fn device(device_seed: u8, member: &CastleMember, added_at_seq: u64) -> CastleDevice {
    let signing = DeviceSigningKey::from_seed(&[device_seed; 32]).expect("device key");
    CastleDevice::new(
        CastleId::from_bytes([device_seed; 16]),
        member.member_id(),
        &signing.public_key(),
        &Puk::from_seed(&[device_seed.wrapping_add(100); 32]).public_key(),
        added_at_seq,
    )
}

fn genesis(tak: &TakSigningKey, pin: &TownTrustPin) -> (CastleHead, CastleMember, CastleDevice) {
    let principal = member(1, 2, 1);
    let principal_device = device(3, &principal, 1);
    let head = CastleHead::genesis(pin, tak, principal.clone(), vec![principal_device.clone()])
        .expect("genesis");
    (head, principal, principal_device)
}

/// Serializes a record, applies a mutation, and deserializes it again.
fn mutate<T: Serialize + DeserializeOwned>(record: &T, apply: impl FnOnce(&mut Value)) -> T {
    let mut value = serde_json::to_value(record).expect("serialize");
    apply(&mut value);
    serde_json::from_value(value).expect("deserialize")
}

#[test]
fn castle_ids_pin_zero_and_nonzero_vectors() {
    assert_eq!(
        CastleId::from_bytes([0u8; 16]).to_text(),
        "aaaaaaaaaaaaaaaaaaaaaaaaaa"
    );
    assert_eq!(
        CastleId::from_bytes([1u8; 16]).to_text(),
        "aeaqcaibaeaqcaibaeaqcaibae"
    );
    assert_eq!(
        CastleId::from_bytes([
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ])
        .to_text(),
        "aaaqeayeaudaocajbifqydiob4"
    );

    let generated = CastleId::generate().expect("entropy").to_text();
    assert_eq!(generated.len(), 26);
    assert!(
        generated
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
    );
}

#[test]
fn castle_ids_round_trip_and_reject_noncanonical_text() {
    let id = CastleId::from_bytes([0xab; 16]);
    assert_eq!(id.to_text(), "vov2xk5lvov2xk5lvov2xk5lvm");
    assert_eq!(
        CastleId::from_text("vov2xk5lvov2xk5lvov2xk5lvm").expect("parse"),
        id
    );

    for bad in [
        "",
        "vov2xk5lvov2xk5lvov2xk5lv",
        "vov2xk5lvov2xk5lvov2xk5lvmm",
        "VOV2XK5LVOV2XK5LVOV2XK5LVM",
        "vov2xk5lvov2xk5lvov2xk5l0",
        "vov2xk5lvov2xk5lvov2xk5l1",
        "vov2xk5lvov2xk5lvov2xk5lv-",
        // 26 characters, but the final character's trailing bits are nonzero.
        "aaaaaaaaaaaaaaaaaaaaaaaaab",
    ] {
        assert!(
            CastleId::from_text(bad).is_err(),
            "accepted Castle ID {bad:?}"
        );
    }
}

#[test]
fn blob_ref_matches_the_phase_two_atproto_shape() {
    let reference = BlobRef {
        cid: atproto_dasl::compute_raw_cid(b"blob").to_string(),
        mime_type: "application/octet-stream".to_string(),
        size: 4,
    };
    let value = reference.to_value();
    assert_eq!(value["$type"], "blob");
    assert_eq!(value["ref"]["$link"], reference.cid);
    assert_eq!(BlobRef::from_value(&value).expect("parse"), reference);
    assert_eq!(
        serde_json::from_value::<BlobRef>(value.clone()).expect("serde"),
        reference
    );

    let mut wrong_codec = value.clone();
    wrong_codec["ref"]["$link"] = json!(
        keytog_core::datamodel::record_cid(&json!({}))
            .expect("cid")
            .to_string()
    );
    assert!(BlobRef::from_value(&wrong_codec).is_err());

    let mut bad_mime = value;
    bad_mime["mimeType"] = json!("application/octet stream");
    assert!(BlobRef::from_value(&bad_mime).is_err());
}

#[test]
fn key_envelope_has_a_fixed_wire_length_and_round_trips() {
    let puk = Puk::from_seed(&[7u8; 32]);
    let dek = ObjectDek::from_bytes([0x42; 32]);
    let envelope = seal_key(&puk.public_key(), &dek, b"context").expect("seal");
    let bytes = envelope.to_bytes();

    assert_eq!(bytes.len(), KEY_ENVELOPE_LEN);
    let rebuilt = KeyEnvelope::from_bytes(&bytes).expect("from bytes");
    assert_eq!(rebuilt, envelope);
    assert_eq!(
        open_key(&puk.private_key(), &rebuilt, b"context")
            .expect("open")
            .expose_secret(),
        dek.expose_secret()
    );

    assert!(KeyEnvelope::from_bytes(&bytes[..KEY_ENVELOPE_LEN - 1]).is_err());
    let mut longer = bytes.to_vec();
    longer.push(0);
    assert!(KeyEnvelope::from_bytes(&longer).is_err());
}

#[test]
fn castle_secrets_redact_and_zeroize() {
    let puk = Puk::from_seed(&[0xAB; 32]);
    let signing = DeviceSigningKey::from_seed(&[0xCD; 32]).expect("device key");

    assert_eq!(format!("{puk:?}"), "Puk([REDACTED])");
    assert_eq!(format!("{puk}"), "[REDACTED]");
    assert_eq!(format!("{signing:?}"), "DeviceSigningKey { .. }");
    assert_eq!(format!("{signing}"), "[REDACTED]");
    assert!(!format!("{puk:?}").contains(&hex::encode([0xAB; 32])));
    assert!(!format!("{signing:?}").contains(&hex::encode([0xCD; 32])));
}

#[test]
fn castle_keyring_holds_keys_and_redacts_secrets() {
    let mut keyring = CastleKeyring::new();
    keyring.insert_epoch(1, EpochKey::from_bytes(1, [0x11; 32]));
    keyring.insert_puk(
        CastleId::from_bytes([0x22; 16]),
        Puk::from_seed(&[0x33; 32]),
    );

    assert_eq!(
        keyring.epoch(1).expect("epoch").expose_secret(),
        &[0x11; 32]
    );
    assert!(keyring.puk(CastleId::from_bytes([0x22; 16])).is_some());
    assert!(keyring.epoch(2).is_none());
    assert!(!format!("{keyring:?}").contains(&hex::encode([0x11; 32])));
}

#[test]
fn genesis_head_is_tak_signed_and_binds_sequence_and_epoch() {
    let tak = tak();
    let pin = pin_for(&tak);
    let (head, principal, principal_device) = genesis(&tak, &pin);

    assert_eq!(head.record_type(), CASTLE_HEAD_TYPE);
    assert_eq!(head.zone(), CASTLE_ZONE);
    assert_eq!(head.head_seq(), 1);
    assert_eq!(head.epoch(), 1);
    assert_eq!(head.prev(), None);
    assert_eq!(head.principal_member_id(), principal.member_id());
    assert_eq!(head.members(), std::slice::from_ref(&principal));
    assert_eq!(head.devices(), std::slice::from_ref(&principal_device));
    assert_eq!(head.signatures().len(), 1);
    head.verify(&pin).expect("verify");

    let signature = &head.signatures()[0];
    assert_eq!(signature.record_type(), CASTLE_SIGNATURE_TYPE);
    assert_eq!(signature.key(), tak.did_key());
    assert_eq!(
        signature.cid(),
        head.content_cid_for(signature, REPOSITORY)
            .expect("content cid")
            .to_string()
    );

    let value = serde_json::to_value(&head).expect("serialize");
    assert!(value.get("createdAt").is_none());
    assert!(value.get("issuedAt").is_none());
    assert!(value["signatures"][0].get("issuedAt").is_none());
}

#[test]
fn head_signed_by_a_non_pinned_tak_is_rejected() {
    let tak = tak();
    let pin = pin_for(&tak);
    let (head, _, _) = genesis(&tak, &pin);
    let other_pin = pin_for(&other_tak());

    assert!(matches!(
        head.verify(&other_pin),
        Err(CastleError::TakSignerMismatch)
    ));
    assert!(matches!(
        CastleHead::genesis(
            &other_pin,
            &tak,
            member(1, 2, 1),
            vec![device(3, &member(1, 2, 1), 1)]
        ),
        Err(CastleError::TakSignerMismatch)
    ));
}

#[test]
fn head_rejects_wrong_type_zone_and_vault() {
    let tak = tak();
    let pin = pin_for(&tak);
    let (head, _, _) = genesis(&tak, &pin);

    let wrong_type = mutate(&head, |value| {
        value["$type"] = json!("dev.keytog.entry");
    });
    assert!(matches!(
        wrong_type.verify(&pin),
        Err(CastleError::InvalidRecordType { .. })
    ));

    let wrong_zone = mutate(&head, |value| {
        value["zone"] = json!("town");
    });
    assert!(matches!(
        wrong_zone.verify(&pin),
        Err(CastleError::InvalidZone)
    ));

    let wrong_vault = mutate(&head, |value| {
        value["vaultId"] = json!("22222222-2222-2222-2222-222222222222");
    });
    assert!(matches!(
        wrong_vault.verify(&pin),
        Err(CastleError::VaultMismatch)
    ));
}

#[test]
fn head_rejects_invalid_sequences_epochs_and_history() {
    let tak = tak();
    let pin = pin_for(&tak);
    let (head, _, _) = genesis(&tak, &pin);

    for (mutate_head, expected) in [
        (
            Box::new(|value: &mut Value| value["headSeq"] = json!(0)) as Box<dyn Fn(&mut Value)>,
            "sequence",
        ),
        (
            Box::new(|value: &mut Value| value["epoch"] = json!(0)),
            "epoch",
        ),
        (
            Box::new(|value: &mut Value| value["members"][0]["addedAtSeq"] = json!(2)),
            "history",
        ),
        (
            Box::new(|value: &mut Value| value["members"][0]["removedAtSeq"] = json!(1)),
            "history",
        ),
        (
            Box::new(|value: &mut Value| value["members"][0]["pukGeneration"] = json!(0)),
            "history",
        ),
    ] {
        let mutated = mutate(&head, mutate_head);
        assert!(
            mutated.verify(&pin).is_err(),
            "accepted invalid head ({expected})"
        );
    }

    let duplicate_device = mutate(&head, |value| {
        let devices = value["devices"].as_array_mut().expect("devices");
        let copy = devices[0].clone();
        devices.push(copy);
    });
    assert!(matches!(
        duplicate_device.verify(&pin),
        Err(CastleError::DuplicateDeviceId)
    ));

    let limited = mutate(&head, |value| {
        let devices = value["devices"].as_array_mut().expect("devices");
        let copy = devices[0].clone();
        devices.push(copy);
    });
    assert!(matches!(
        limited.verify_with_limits(
            &pin,
            &CastleHistoryLimits {
                max_members: 8,
                max_devices: 2,
            }
        ),
        Err(CastleError::DuplicateDeviceId) | Err(CastleError::HistoryLimit)
    ));
}

#[test]
fn head_rejects_tampered_membership_and_prev() {
    let tak = tak();
    let pin = pin_for(&tak);
    let (head, _, _) = genesis(&tak, &pin);

    let tampered = mutate(&head, |value| {
        value["members"][0]["pukGeneration"] = json!(2);
    });
    assert!(tampered.verify(&pin).is_err());
    assert!(tampered.verified(&pin).is_err());

    let bad_prev = mutate(&head, |value| {
        value["prev"] = json!(head.record_cid().expect("cid").to_string());
    });
    assert!(matches!(
        bad_prev.verify(&pin),
        Err(CastleError::InvalidPrev)
    ));

    let no_signatures = mutate(&head, |value| {
        value["signatures"] = json!([]);
    });
    assert!(matches!(
        no_signatures.verify(&pin),
        Err(CastleError::MissingSignatures)
    ));
}

#[test]
fn add_member_and_device_advance_the_signed_head() {
    let tak = tak();
    let pin = pin_for(&tak);
    let (head, _, _) = genesis(&tak, &pin);
    let second = member(4, 5, 2);
    let second_device = device(6, &second, 2);

    let with_member = head
        .add_member(&pin, &tak, second.clone(), vec![second_device])
        .expect("add member");
    assert_eq!(with_member.head_seq(), 2);
    assert_eq!(with_member.epoch(), 1);
    assert_eq!(
        with_member.prev(),
        Some(head.record_cid().expect("cid").to_string().as_str())
    );
    assert_eq!(with_member.members().len(), 2);
    with_member.verify(&pin).expect("verify member head");

    let third_device = device(7, &second, 3);
    let with_device = with_member
        .add_device(&pin, &tak, third_device.clone())
        .expect("add device");
    assert_eq!(with_device.head_seq(), 3);
    assert_eq!(with_device.devices().len(), 3);
    assert_eq!(
        with_device.prev(),
        Some(with_member.record_cid().expect("cid").to_string().as_str())
    );
    with_device.verify(&pin).expect("verify device head");
    assert!(with_device.is_device_active_at(third_device.device_id(), 3));
}

#[test]
fn successor_checks_sequence_link_and_epoch() {
    let tak = tak();
    let pin = pin_for(&tak);
    let (head, _, _) = genesis(&tak, &pin);
    let second = member(4, 5, 2);
    let next = head
        .add_member(&pin, &tak, second.clone(), vec![device(6, &second, 2)])
        .expect("add member");

    next.check_successor(&head).expect("direct successor");

    let wrong_prev = mutate(&next, |value| {
        value["prev"] = Value::Null;
    });
    assert!(matches!(
        wrong_prev.check_successor(&head),
        Err(CastleError::PrevMismatch)
    ));

    let gap = mutate(&next, |value| {
        value["headSeq"] = json!(3);
    });
    assert!(matches!(
        gap.check_successor(&head),
        Err(CastleError::SequenceGap)
    ));

    let higher_epoch_previous = mutate(&head, |value| {
        value["epoch"] = json!(5);
    });
    let linked = mutate(&next, |value| {
        value["prev"] = json!(higher_epoch_previous.record_cid().expect("cid").to_string());
    });
    assert!(matches!(
        linked.check_successor(&higher_epoch_previous),
        Err(CastleError::EpochRegression)
    ));

    let switched_principal = mutate(&next, |value| {
        value["principalMemberId"] = json!(second.member_id().to_text());
    });
    assert!(matches!(
        switched_principal.check_successor(&head),
        Err(CastleError::InvalidHistory)
    ));

    let replaced_puk_key = mutate(&next, |value| {
        value["members"][0]["pukKey"] = serde_json::to_value(Bytes::new(
            Puk::from_seed(&[0x77; 32]).public_key().to_bytes().to_vec(),
        ))
        .expect("puk key");
    });
    assert!(matches!(
        replaced_puk_key.check_successor(&head),
        Err(CastleError::InvalidHistory)
    ));
}

#[test]
fn castle_records_reject_plaintext_timestamps() {
    let tak = tak();
    let pin = pin_for(&tak);
    let (head, _, _) = genesis(&tak, &pin);

    for field in ["createdAt", "issuedAt"] {
        let mut value = serde_json::to_value(&head).expect("serialize");
        value[field] = json!("2026-11-06T12:00:00.000Z");
        assert!(
            serde_json::from_value::<CastleHead>(value).is_err(),
            "accepted plaintext {field}"
        );
    }
}

#[test]
fn castle_signature_metadata_contains_no_time() {
    let tak = tak();
    let pin = pin_for(&tak);
    let (head, _, _) = genesis(&tak, &pin);
    let signature = CastleSignature::new(
        head.signatures()[0].key(),
        head.signatures()[0].cid(),
        head.signatures()[0].signature().clone(),
    );
    let value = serde_json::to_value(&signature).expect("serialize");
    assert_eq!(value["$type"], CASTLE_SIGNATURE_TYPE);
    assert!(value.get("issuedAt").is_none());
    assert!(value.get("createdAt").is_none());
}
