//! Integration tests for Castle envelopes and sender authorization.

use keytog_core::castle::{
    CastleDevice, CastleError, CastleHead, CastleId, CastleMember, Cenvelope, DeviceEnvelope,
    DeviceSigningKey, DeviceWrapKey, Puk, PukRotation,
};
use keytog_core::container::VaultId;
use keytog_core::keys::EpochKey;
use keytog_core::town::{TakSigningKey, TownTrustPin};

const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";

fn vault() -> VaultId {
    VaultId::new([0x11; 16])
}

fn pin_for(tak: &TakSigningKey) -> TownTrustPin {
    TownTrustPin::new(REPOSITORY, vault(), &tak.did_key()).expect("pin")
}

fn member(member_seed: u8, puk_seed: u8, added_at_seq: u64) -> (CastleMember, Puk) {
    let puk = Puk::from_seed(&[puk_seed; 32]);
    let member = CastleMember::new(
        CastleId::from_bytes([member_seed; 16]),
        CastleId::from_bytes([puk_seed; 16]),
        &puk.public_key(),
        1,
        added_at_seq,
    );
    (member, puk)
}

fn device(
    device_seed: u8,
    member: &CastleMember,
    added_at_seq: u64,
) -> (CastleDevice, DeviceSigningKey, DeviceWrapKey) {
    let signing = DeviceSigningKey::from_seed(&[device_seed; 32]).expect("device signing key");
    let wrapping = DeviceWrapKey::from_seed(&[device_seed.wrapping_add(100); 32]);
    let device = CastleDevice::new(
        CastleId::from_bytes([device_seed; 16]),
        member.member_id(),
        &signing.public_key(),
        &wrapping.public_key(),
        added_at_seq,
    );
    (device, signing, wrapping)
}

fn genesis(
    tak: &TakSigningKey,
    pin: &TownTrustPin,
) -> (
    CastleHead,
    CastleMember,
    CastleDevice,
    Puk,
    DeviceSigningKey,
    DeviceWrapKey,
) {
    let (principal, puk) = member(1, 2, 1);
    let (principal_device, signing, wrapping) = device(3, &principal, 1);
    let head = CastleHead::genesis(pin, tak, principal.clone(), vec![principal_device.clone()])
        .expect("genesis");
    (head, principal, principal_device, puk, signing, wrapping)
}

#[test]
fn cenvelope_wraps_the_epoch_key_to_an_active_member() {
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
    let pin = pin_for(&tak);
    let (head, principal, _, puk, signing, _) = genesis(&tak, &pin);
    let epoch_key = EpochKey::from_bytes([9u8; 32]);

    let envelope = Cenvelope::seal(&pin, &head, &signing, principal.member_id(), &epoch_key)
        .expect("seal cenvelope");
    envelope.verify(&pin, &head).expect("verify");
    assert_eq!(envelope.epoch(), 1);
    assert_eq!(envelope.member_id(), principal.member_id());
    assert_eq!(envelope.puk_generation(), 1);

    let opened = envelope
        .open_verified(&pin, &head, &puk)
        .expect("open epoch key");
    assert_eq!(opened.expose_secret(), epoch_key.expose_secret());

    let tampered = {
        let mut value = serde_json::to_value(&envelope).expect("serialize");
        value["pukId"] = serde_json::json!("aeaqcaibaeaqcaibaeaqcaibae");
        serde_json::from_value::<Cenvelope>(value).expect("deserialize")
    };
    assert!(matches!(
        tampered.verify(&pin, &head),
        Err(CastleError::SignatureCidMismatch)
    ));
}

#[test]
fn device_envelope_self_wraps_and_opens() {
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
    let pin = pin_for(&tak);
    let (head, _, principal_device, puk, signing, wrapping) = genesis(&tak, &pin);

    let envelope = DeviceEnvelope::seal(&pin, &head, &signing, principal_device.device_id(), &puk)
        .expect("seal device envelope");
    envelope.verify(&pin, &head).expect("verify");

    let opened = envelope
        .open_verified(&pin, &head, &wrapping)
        .expect("open PUK");
    assert_eq!(opened.public_key().to_bytes(), puk.public_key().to_bytes());

    let other = DeviceWrapKey::from_seed(&[0x77; 32]);
    assert!(matches!(
        envelope.open_verified(&pin, &head, &other),
        Err(CastleError::HeadMismatch)
    ));
}

#[test]
fn only_principal_devices_may_create_cenvelopes() {
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
    let pin = pin_for(&tak);
    let (head, _, _, _, principal_signing, _) = genesis(&tak, &pin);

    let (second, second_puk) = member(4, 5, 2);
    let (second_device, second_signing, _) = device(6, &second, 2);
    let head = head
        .add_member(&pin, &tak, second.clone(), vec![second_device])
        .expect("add member");
    let epoch_key = EpochKey::from_bytes([9u8; 32]);

    assert!(matches!(
        Cenvelope::seal(&pin, &head, &second_signing, second.member_id(), &epoch_key),
        Err(CastleError::UnauthorizedSender)
    ));

    let envelope = Cenvelope::seal(
        &pin,
        &head,
        &principal_signing,
        second.member_id(),
        &epoch_key,
    )
    .expect("principal seals to new member");
    let opened = envelope
        .open_verified(&pin, &head, &second_puk)
        .expect("new member opens");
    assert_eq!(opened.expose_secret(), epoch_key.expose_secret());
}

#[test]
fn puk_rotation_round_trips_on_a_generation_two_member() {
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
    let pin = pin_for(&tak);
    let old_puk = Puk::from_seed(&[0x21; 32]);
    let new_puk = Puk::from_seed(&[0x22; 32]);
    let principal = CastleMember::new(
        CastleId::from_bytes([1; 16]),
        CastleId::from_bytes([2; 16]),
        &new_puk.public_key(),
        2,
        1,
    );
    let (principal_device, _, _) = device(3, &principal, 1);
    let head = CastleHead::genesis(&pin, &tak, principal.clone(), vec![principal_device])
        .expect("genesis");

    let rotation = PukRotation::seal(
        &pin,
        &head,
        &tak,
        principal.member_id(),
        CastleId::from_bytes([9; 16]),
        &old_puk,
        &new_puk,
    )
    .expect("rotation");
    rotation.verify(&pin, &head).expect("verify");
    assert_eq!(rotation.generation(), 2);
    assert_eq!(rotation.to_puk_id(), principal.puk_id());

    let opened = rotation
        .open_previous_verified(&pin, &head, &new_puk)
        .expect("open previous PUK");
    assert_eq!(
        opened.public_key().to_bytes(),
        old_puk.public_key().to_bytes()
    );
    assert!(matches!(
        rotation.open_previous_verified(&pin, &head, &old_puk),
        Err(CastleError::PukMismatch)
    ));
}
