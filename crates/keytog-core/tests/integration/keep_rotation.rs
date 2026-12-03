//! Keep device addition, revocation, and epoch rotation.

use crate::keep_support;

use keep_support::{blob, genesis, genesis_two};
use keytog_core::container::{ObjectContext, ObjectId, ZoneId, open_object};
use keytog_core::keep::{KeepError, KeepId, Kitem, resolve_epoch};
use keytog_core::keys::{EpochKey, ObjectDek};

const SECOND: u8 = 4;

#[test]
fn revocation_stages_n_minus_one_device_envelopes_a_recovery_and_a_link() {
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
            KeepId::from_bytes([SECOND; 16]),
        )
        .expect("revoke");

    assert_eq!(rotation.head().head_seq(), 2);
    assert_eq!(rotation.head().epoch(), 2);
    assert_eq!(rotation.device_envelopes().len(), 1);
    assert_eq!(rotation.envelopes().len(), 2);
    assert_eq!(rotation.staged_record_count(), 1 + 1 + 1);
    assert_eq!(rotation.epoch_link().from_epoch(), 1);
    assert_eq!(rotation.epoch_link().to_epoch(), 2);
    assert!(
        rotation
            .device_envelopes()
            .iter()
            .all(|envelope| envelope.device_id() != Some(KeepId::from_bytes([SECOND; 16])))
    );
    assert_eq!(
        rotation
            .head()
            .device(KeepId::from_bytes([SECOND; 16]))
            .expect("retained device")
            .removed_at_seq(),
        Some(2)
    );
    rotation
        .head()
        .verified_successor(&fixture.base.pin, &verified)
        .expect("successor verified");
}

#[test]
fn the_last_device_cannot_be_removed_and_self_revocation_is_rejected() {
    let fixture = genesis();
    let verified = fixture.verified();
    let epoch2 = EpochKey::generate(2).expect("epoch");
    assert!(matches!(
        verified.revoke_device(
            &fixture.pin,
            &fixture.principal,
            &fixture.head_cid(),
            &fixture.epoch_key,
            epoch2,
            KeepId::from_bytes([3u8; 16]),
        ),
        Err(KeepError::LastDevice)
    ));

    let two = genesis_two();
    let verified = two.base.verified();
    let epoch2 = EpochKey::generate(2).expect("epoch");
    assert!(matches!(
        verified.revoke_device(
            &two.base.pin,
            &two.second,
            &two.base.head_cid(),
            &two.base.epoch_key,
            epoch2,
            KeepId::from_bytes([SECOND; 16]),
        ),
        Err(KeepError::UnauthorizedSender)
    ));
}

#[test]
fn revocation_rejects_reused_or_zero_epoch_material() {
    let fixture = genesis_two();
    let verified = fixture.base.verified();
    let reused = EpochKey::from_bytes(2, *fixture.base.epoch_key.expose_secret());
    assert!(matches!(
        verified.revoke_device(
            &fixture.base.pin,
            &fixture.base.principal,
            &fixture.base.head_cid(),
            &fixture.base.epoch_key,
            reused,
            KeepId::from_bytes([SECOND; 16]),
        ),
        Err(KeepError::InsecureKeyMaterial)
    ));
    assert!(matches!(
        verified.revoke_device(
            &fixture.base.pin,
            &fixture.base.principal,
            &fixture.base.head_cid(),
            &fixture.base.epoch_key,
            EpochKey::from_bytes(2, [0u8; 32]),
            KeepId::from_bytes([SECOND; 16]),
        ),
        Err(KeepError::InsecureKeyMaterial)
    ));
    assert!(matches!(
        verified.revoke_device(
            &fixture.base.pin,
            &fixture.base.principal,
            &fixture.base.head_cid(),
            &fixture.base.epoch_key,
            EpochKey::generate(3).expect("epoch"),
            KeepId::from_bytes([SECOND; 16]),
        ),
        Err(KeepError::EpochGap)
    ));
}

#[test]
fn the_previous_head_cid_is_bound_into_every_transition() {
    let fixture = genesis();
    let verified = fixture.verified();
    let wrong = keep_support::genesis_two().base.head_cid();
    assert!(matches!(
        verified.add_device(
            &fixture.pin,
            &fixture.principal,
            &wrong,
            &fixture.epoch_key,
            keep_support::device(SECOND, SECOND, 104, 2),
        ),
        Err(KeepError::PrevMismatch)
    ));
    assert!(matches!(
        verified.rotate_epoch(
            &fixture.pin,
            &fixture.principal,
            &wrong,
            &fixture.epoch_key,
            EpochKey::generate(2).expect("epoch"),
        ),
        Err(KeepError::PrevMismatch)
    ));
}

#[test]
fn rotation_keeps_membership_and_refreshes_all_envelopes() {
    let fixture = genesis_two();
    let verified = fixture.base.verified();
    let epoch2 = EpochKey::generate(2).expect("epoch");
    let rotation = verified
        .rotate_epoch(
            &fixture.base.pin,
            &fixture.base.principal,
            &fixture.base.head_cid(),
            &fixture.base.epoch_key,
            epoch2,
        )
        .expect("rotate");
    assert_eq!(rotation.head().devices().len(), 2);
    assert_eq!(rotation.device_envelopes().len(), 2);
    assert_eq!(rotation.envelopes().len(), 3);
    assert!(
        rotation
            .head()
            .devices()
            .iter()
            .all(|device| device.removed_at_seq().is_none())
    );
    let verified2 = rotation
        .head()
        .verified_successor(&fixture.base.pin, &verified)
        .expect("successor");

    let item = Kitem::seal(
        &fixture.base.pin,
        &verified2,
        &fixture.base.principal,
        KeepId::from_bytes([0x77; 16]),
        rotation.next_epoch_key(),
        &ObjectDek::from_bytes([7u8; 32]),
        vec![blob(1)],
    )
    .expect("item");
    for envelope in rotation.device_envelopes() {
        let (signer, wrap) = if envelope.device_id() == Some(KeepId::from_bytes([3u8; 16])) {
            (&fixture.base.principal, &fixture.base.principal_wrap)
        } else {
            (&fixture.second, &fixture.second_wrap)
        };
        let _ = signer;
        let opened = envelope
            .open_device_verified(&fixture.base.pin, &verified2, wrap)
            .expect("open new epoch");
        assert_eq!(
            opened.expose_secret(),
            rotation.next_epoch_key().expose_secret()
        );
    }
    assert_eq!(item.epoch(), 2);
}

#[test]
fn a_removed_device_keeps_old_access_but_cannot_open_the_future() {
    let fixture = genesis_two();
    let verified = fixture.base.verified();
    let object_id = KeepId::from_bytes([0x77; 16]);
    let dek = ObjectDek::from_bytes([7u8; 32]);
    let old_item = Kitem::seal(
        &fixture.base.pin,
        &verified,
        &fixture.base.principal,
        object_id,
        &fixture.base.epoch_key,
        &dek,
        vec![blob(1)],
    )
    .expect("old item");

    let epoch2 = EpochKey::generate(2).expect("epoch");
    let rotation = verified
        .revoke_device(
            &fixture.base.pin,
            &fixture.base.principal,
            &fixture.base.head_cid(),
            &fixture.base.epoch_key,
            epoch2,
            KeepId::from_bytes([SECOND; 16]),
        )
        .expect("revoke");
    let verified2 = rotation
        .head()
        .verified_successor(&fixture.base.pin, &verified)
        .expect("successor");

    // Possession of the removed device's wrap key does not open any epoch-2
    // device envelope, and it cannot be confused for the recovery recipient.
    for envelope in rotation.device_envelopes() {
        assert!(matches!(
            envelope.open_device_verified(&fixture.base.pin, &verified2, &fixture.second_wrap,),
            Err(KeepError::Authentication)
        ));
    }
    assert!(matches!(
        rotation.recovery_envelope().open_device_verified(
            &fixture.base.pin,
            &verified2,
            &fixture.second_wrap,
        ),
        Err(KeepError::RecipientKindMismatch)
    ));

    // The removed device still holds the old epoch key and can open old data.
    let old_opened = old_item
        .open_verified(&fixture.base.pin, &verified2, &fixture.base.epoch_key)
        .expect("removed device keeps old access");
    assert_eq!(old_opened.expose_secret(), dek.expose_secret());

    // The survivor follows the link to the old epoch.
    let historical = resolve_epoch(
        &fixture.base.pin,
        &verified2,
        std::slice::from_ref(rotation.epoch_link()),
        rotation.next_epoch_key(),
        1,
    )
    .expect("resolve epoch 1");
    assert_eq!(
        historical.expose_secret(),
        fixture.base.epoch_key.expose_secret()
    );

    // A future item sealed under epoch 2 cannot be opened with the removed
    // device's epoch-1 key, and the epoch-2 index rejects it.
    let new_item = Kitem::seal(
        &fixture.base.pin,
        &verified2,
        &fixture.base.principal,
        KeepId::from_bytes([0x78; 16]),
        rotation.next_epoch_key(),
        &dek,
        vec![blob(2)],
    )
    .expect("new item");
    assert!(matches!(
        new_item.open_verified(&fixture.base.pin, &verified2, &fixture.base.epoch_key),
        Err(KeepError::EpochMismatch)
    ));

    let index = keytog_core::keep::KeepIndex::seal(
        &fixture.base.pin,
        &verified2,
        &fixture.base.principal,
        2,
        rotation.next_epoch_key(),
        &ObjectDek::from_bytes([9u8; 32]),
        vec![blob(3)],
    )
    .expect("index");
    assert!(matches!(
        index.open_verified(&fixture.base.pin, &verified2, &fixture.base.epoch_key),
        Err(KeepError::EpochMismatch)
    ));

    // The old index DEK is rejected at the container layer under the new epoch
    // because the chunk AAD binds the epoch.
    let context = ObjectContext {
        vault_id: keep_support::vault(),
        zone_id: ZoneId::Keep,
        epoch: 1,
        object_id: ObjectId::new(*object_id.as_bytes()),
    };
    let sealed =
        keytog_core::container::seal_object(b"old keep content", &dek, &context).expect("seal");
    let future = ObjectContext {
        epoch: 2,
        ..context
    };
    assert!(open_object(sealed.chunks(), &dek, &future).is_err());
}

#[test]
fn a_new_device_reads_history_through_the_link() {
    let fixture = genesis();
    let verified = fixture.verified();
    let object_id = KeepId::from_bytes([0x77; 16]);
    let dek = ObjectDek::from_bytes([7u8; 32]);
    let old_item = Kitem::seal(
        &fixture.pin,
        &verified,
        &fixture.principal,
        object_id,
        &fixture.epoch_key,
        &dek,
        vec![blob(1)],
    )
    .expect("old item");

    // Move to epoch 2 before enrollment, leaving the object behind at epoch 1.
    let rotation = verified
        .rotate_epoch(
            &fixture.pin,
            &fixture.principal,
            &fixture.head_cid(),
            &fixture.epoch_key,
            EpochKey::generate(2).expect("epoch 2"),
        )
        .expect("rotation");
    let verified2 = rotation
        .head()
        .verified_successor(&fixture.pin, &verified)
        .expect("rotation successor");
    let plan = verified2
        .add_device(
            &fixture.pin,
            &fixture.principal,
            &rotation.head().record_cid().expect("head CID"),
            rotation.next_epoch_key(),
            keep_support::device(SECOND, SECOND, 104, 3),
        )
        .expect("add device");
    let verified3 = plan
        .head()
        .verified_successor(&fixture.pin, &verified2)
        .expect("enrollment successor");

    // The new device receives only epoch 2. It must unwrap the signed backward
    // link to recover the epoch-1 key used by the pre-join object.
    let wrap = keep_support::wrapping(104);
    let current = plan
        .envelope()
        .open_device_verified(&fixture.pin, &verified3, &wrap)
        .expect("new device opens current epoch");
    assert_eq!(current.epoch(), 2);
    assert_eq!(
        current.expose_secret(),
        rotation.next_epoch_key().expose_secret()
    );
    let historical = resolve_epoch(
        &fixture.pin,
        &verified3,
        std::slice::from_ref(rotation.epoch_link()),
        &current,
        1,
    )
    .expect("new device resolves epoch 1 through signed link");
    assert_eq!(
        historical.expose_secret(),
        fixture.epoch_key.expose_secret()
    );
    let opened = old_item
        .open_verified(&fixture.pin, &verified3, &historical)
        .expect("new device reads pre-join history through link");
    assert_eq!(opened.expose_secret(), dek.expose_secret());
}

#[test]
fn resigned_successor_shape_violations_are_rejected() {
    let fixture = genesis();
    let verified = fixture.verified();
    let rotation = verified
        .rotate_epoch(
            &fixture.pin,
            &fixture.principal,
            &fixture.head_cid(),
            &fixture.epoch_key,
            EpochKey::generate(2).expect("epoch 2"),
        )
        .expect("rotation");
    rotation
        .head()
        .verified_successor(&fixture.pin, &verified)
        .expect("valid successor");

    let replacement = keep_support::value(rotation.head())["devices"][0]["wrapKey"].clone();
    let changed_recovery = keep_support::mutate(rotation.head(), |value| {
        value["pkRecovery"] = replacement;
    });
    let changed_recovery = keep_support::resign_head(&changed_recovery, 3);
    assert!(matches!(
        changed_recovery.verified_successor(&fixture.pin, &verified),
        Err(KeepError::RecoveryKeyMismatch)
    ));

    let duplicate = keep_support::mutate(rotation.head(), |value| {
        let device = value["devices"][0].clone();
        value["devices"]
            .as_array_mut()
            .expect("device array")
            .push(device);
    });
    let duplicate = keep_support::resign_head(&duplicate, 3);
    assert!(matches!(
        duplicate.verified_successor(&fixture.pin, &verified),
        Err(KeepError::DuplicateDeviceId)
    ));

    let wrong_zone = keep_support::mutate(rotation.head(), |value| {
        value["zone"] = serde_json::json!("castle");
    });
    let wrong_zone = keep_support::resign_head(&wrong_zone, 3);
    assert!(matches!(
        wrong_zone.verified_successor(&fixture.pin, &verified),
        Err(KeepError::InvalidZone)
    ));

    let wrong_type = keep_support::mutate(rotation.head(), |value| {
        value["$type"] = serde_json::json!("dev.keytog.other");
    });
    let wrong_type = keep_support::resign_head(&wrong_type, 3);
    assert!(matches!(
        wrong_type.verified_successor(&fixture.pin, &verified),
        Err(KeepError::InvalidRecordType {
            expected: keytog_core::keep::KEEP_HEAD_TYPE
        })
    ));
}
