//! Keep envelopes, backward epoch links, and epoch resolution.

use crate::keep_support;

use keep_support::{blob, epoch_copy, genesis, genesis_two, mutate, wrapping};
use keytog_core::keep::{KeepEpochLink, KeepError, Kenvelope, Kitem, resolve_epoch};
use keytog_core::keys::{EpochKey, XWingPrivateKey};

#[test]
fn device_and_recovery_envelopes_open_with_the_right_recipient() {
    let fixture = genesis();
    let verified = fixture.verified();
    let device_envelope = &fixture.device_envelopes[0];
    let opened = device_envelope
        .open_device_verified(&fixture.pin, &verified, &fixture.principal_wrap)
        .expect("open device envelope");
    assert_eq!(opened.epoch(), fixture.epoch_key.epoch());
    assert_eq!(opened.expose_secret(), fixture.epoch_key.expose_secret());

    // A different wrap key fails authentication after verification.
    assert!(matches!(
        device_envelope.open_device_verified(&fixture.pin, &verified, &wrapping(0x55),),
        Err(KeepError::Authentication)
    ));

    // Recipient-kind mismatches are rejected before any unwrap.
    let wrong_recovery =
        XWingPrivateKey::from_root_seed(&keytog_core::keys::RootSeed::from_bytes([0x77; 32]));
    assert!(matches!(
        device_envelope.open_recovery_verified(&fixture.pin, &verified, &wrong_recovery),
        Err(KeepError::RecipientKindMismatch)
    ));
    assert!(matches!(
        fixture.recovery_envelope.open_device_verified(
            &fixture.pin,
            &verified,
            &fixture.principal_wrap
        ),
        Err(KeepError::RecipientKindMismatch)
    ));
    assert!(fixture.recovery_envelope.is_recovery());
    assert_eq!(fixture.recovery_envelope.device_id(), None);
}

#[test]
fn envelope_shape_and_binding_are_enforced() {
    let fixture = genesis();
    let verified = fixture.verified();
    let envelope = &fixture.device_envelopes[0];

    for epoch in [0u64, 2] {
        let forged = mutate(envelope, |value| {
            value["epoch"] = serde_json::json!(epoch);
        });
        assert!(
            forged.verify(&fixture.pin, &verified).is_err(),
            "epoch {epoch}"
        );
    }
    let forged = mutate(envelope, |value| {
        value["wrapped"]["$bytes"] =
            serde_json::json!(data_encoding::BASE64.encode(&[0xAAu8; 1168]));
    });
    assert!(matches!(
        forged.verify(&fixture.pin, &verified),
        Err(KeepError::SignatureCidMismatch)
    ));
    let forged = mutate(envelope, |value| {
        value["senderHeadSeq"] = serde_json::json!(2);
    });
    assert!(matches!(
        forged.verify(&fixture.pin, &verified),
        Err(KeepError::SenderHeadOutOfRange)
    ));
    let forged = mutate(envelope, |value| {
        value["zone"] = serde_json::json!("castle");
    });
    assert!(matches!(
        forged.verify(&fixture.pin, &verified),
        Err(KeepError::InvalidZone)
    ));
    let forged = mutate(envelope, |value| {
        value["signatures"] = serde_json::json!([]);
    });
    assert!(matches!(
        forged.verify(&fixture.pin, &verified),
        Err(KeepError::MissingSignatures)
    ));
}

#[test]
fn a_removed_device_cannot_seal_the_current_epoch() {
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
            keytog_core::keep::KeepId::from_bytes([4u8; 16]),
        )
        .expect("revoke");
    let verified2 = rotation
        .head()
        .verified_successor(&fixture.base.pin, &verified)
        .expect("successor");
    assert!(matches!(
        Kenvelope::seal_device(
            &fixture.base.pin,
            &verified2,
            &fixture.second,
            keytog_core::keep::KeepId::from_bytes([3u8; 16]),
            rotation.next_epoch_key(),
        ),
        Err(KeepError::UnauthorizedSender)
    ));
    // Historical envelopes from before the removal remain structurally valid.
    for envelope in &fixture.base.device_envelopes {
        envelope
            .verify(&fixture.base.pin, &verified2)
            .expect("historical envelope");
    }
}

#[test]
fn epoch_links_walk_down_one_epoch_at_a_time() {
    let fixture = genesis();
    let verified = fixture.verified();
    let epoch2 = EpochKey::generate(2).expect("epoch");
    let rotation2 = verified
        .rotate_epoch(
            &fixture.pin,
            &fixture.principal,
            &fixture.head_cid(),
            &fixture.epoch_key,
            epoch2,
        )
        .expect("rotation 2");
    let verified2 = rotation2
        .head()
        .verified_successor(&fixture.pin, &verified)
        .expect("successor 2");
    let epoch3 = EpochKey::generate(3).expect("epoch");
    let rotation3 = verified2
        .rotate_epoch(
            &fixture.pin,
            &fixture.principal,
            &rotation2.head().record_cid().expect("cid"),
            rotation2.next_epoch_key(),
            epoch3,
        )
        .expect("rotation 3");
    let verified3 = rotation3
        .head()
        .verified_successor(&fixture.pin, &verified2)
        .expect("successor 3");
    let links = [
        rotation2.epoch_link().clone(),
        rotation3.epoch_link().clone(),
    ];

    let epoch1 = resolve_epoch(
        &fixture.pin,
        &verified3,
        &links,
        rotation3.next_epoch_key(),
        1,
    )
    .expect("resolve epoch 1");
    assert_eq!(epoch1.expose_secret(), fixture.epoch_key.expose_secret());
    let epoch2 = resolve_epoch(
        &fixture.pin,
        &verified3,
        &links,
        rotation3.next_epoch_key(),
        2,
    )
    .expect("resolve epoch 2");
    assert_eq!(
        epoch2.expose_secret(),
        rotation2.next_epoch_key().expose_secret()
    );

    // A same-epoch lookup returns a bound copy.
    let same = resolve_epoch(
        &fixture.pin,
        &verified3,
        &links,
        rotation3.next_epoch_key(),
        3,
    )
    .expect("same epoch");
    assert_eq!(same.epoch(), 3);

    // Bounds, zero keys, and broken or branching chains are rejected.
    assert!(matches!(
        resolve_epoch(
            &fixture.pin,
            &verified3,
            &links,
            rotation3.next_epoch_key(),
            0
        ),
        Err(KeepError::EpochMismatch)
    ));
    assert!(matches!(
        resolve_epoch(
            &fixture.pin,
            &verified3,
            &links,
            rotation3.next_epoch_key(),
            4
        ),
        Err(KeepError::EpochMismatch)
    ));
    assert!(matches!(
        resolve_epoch(
            &fixture.pin,
            &verified3,
            &links,
            &EpochKey::from_bytes(3, [0u8; 32]),
            1
        ),
        Err(KeepError::InsecureKeyMaterial)
    ));
    assert!(matches!(
        resolve_epoch(&fixture.pin, &verified3, &links, &epoch_copy(&epoch1), 2),
        Err(KeepError::EpochMismatch)
    ));
    assert!(matches!(
        resolve_epoch(
            &fixture.pin,
            &verified3,
            &[rotation3.epoch_link().clone()],
            rotation3.next_epoch_key(),
            1
        ),
        Err(KeepError::ChainBroken)
    ));
    let fork = verified
        .rotate_epoch(
            &fixture.pin,
            &fixture.principal,
            &fixture.head_cid(),
            &fixture.epoch_key,
            EpochKey::generate(2).expect("fork epoch 2"),
        )
        .expect("independent rotation 2");
    assert_ne!(
        rotation2.next_epoch_key().expose_secret(),
        fork.next_epoch_key().expose_secret()
    );
    assert_ne!(rotation2.epoch_link().rkey(), fork.epoch_link().rkey());
    for candidate in [&rotation2, &fork] {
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
    let mut branched = links.to_vec();
    branched.push(fork.epoch_link().clone());
    assert!(matches!(
        resolve_epoch(
            &fixture.pin,
            &verified3,
            &branched,
            rotation3.next_epoch_key(),
            1
        ),
        Err(KeepError::ChainBranch)
    ));
}

#[test]
fn epoch_links_reject_wrong_epochs_and_gaps() {
    let fixture = genesis();
    let verified = fixture.verified();
    let epoch3 = EpochKey::generate(3).expect("epoch");
    assert!(matches!(
        KeepEpochLink::seal(
            &fixture.pin,
            &verified,
            &fixture.principal,
            &fixture.epoch_key,
            &epoch3,
        ),
        Err(KeepError::EpochGap)
    ));
    assert!(matches!(
        KeepEpochLink::seal(
            &fixture.pin,
            &verified,
            &fixture.principal,
            &fixture.epoch_key,
            &EpochKey::from_bytes(2, *fixture.epoch_key.expose_secret()),
        ),
        Err(KeepError::EpochMismatch)
    ));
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
    let link = rotation.epoch_link();
    let forged = mutate(link, |value| {
        value["toEpoch"] = serde_json::json!(4);
    });
    assert!(forged.verify(&fixture.pin, &verified2).is_err());
    let forged = mutate(link, |value| {
        value["fromEpoch"] = serde_json::json!(0);
    });
    assert!(forged.verify(&fixture.pin, &verified2).is_err());
    assert!(matches!(
        link.open_previous_verified(&fixture.pin, &verified2, &fixture.epoch_key),
        Err(KeepError::EpochMismatch)
    ));
}

#[test]
fn recovery_envelope_requires_an_explicit_device_id_field() {
    let fixture = genesis();
    let mut value = serde_json::to_value(&fixture.recovery_envelope).expect("json");
    value.as_object_mut().expect("object").remove("deviceId");
    assert!(serde_json::from_value::<Kenvelope>(value).is_err());

    let value = serde_json::to_value(&fixture.recovery_envelope).expect("json");
    assert!(value.get("deviceId").expect("present").is_null());
    assert!(serde_json::from_value::<Kenvelope>(value).is_ok());
}

#[test]
fn epoch_link_seal_rejects_a_zero_from_epoch() {
    let fixture = genesis();
    let verified = fixture.verified();
    let from = EpochKey::from_bytes(0, [9u8; 32]);
    let to = EpochKey::from_bytes(1, [10u8; 32]);
    assert!(matches!(
        KeepEpochLink::seal(&fixture.pin, &verified, &fixture.principal, &from, &to),
        Err(KeepError::EpochMismatch)
    ));
}

#[test]
fn keep_item_seal_rejects_an_unrelated_epoch_key() {
    let fixture = genesis();
    let verified = fixture.verified();
    assert!(matches!(
        Kitem::seal(
            &fixture.pin,
            &verified,
            &fixture.principal,
            keytog_core::keep::KeepId::from_bytes([0x77; 16]),
            &EpochKey::generate(2).expect("epoch"),
            &keytog_core::keys::ObjectDek::from_bytes([7u8; 32]),
            vec![blob(1)],
        ),
        Err(KeepError::EpochMismatch)
    ));
}
