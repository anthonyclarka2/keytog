//! Integration tests for Castle epoch rotation, member revocation, PUK
//! rotation, and device revocation plans.

use keytog_core::castle::{
    CASTLE_BLOB_MIME, CastleDevice, CastleError, CastleHead, CastleId, CastleMember,
    CastleRotationParams, Citem, DeviceRevocationParams, DeviceSigningKey, DeviceWrapKey, Grant,
    Puk, PukRotationParams, resolve_epoch,
};
use keytog_core::container::VaultId;
use keytog_core::keys::{EpochKey, ObjectDek};
use keytog_core::town::{TakSigningKey, TownTrustPin};
use keytog_core::wire::BlobRef;

const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";

fn vault() -> VaultId {
    VaultId::new([0x11; 16])
}

fn pin_for(tak: &TakSigningKey) -> TownTrustPin {
    TownTrustPin::new(REPOSITORY, vault(), &tak.did_key()).expect("pin")
}

struct Device {
    device: CastleDevice,
    signing: DeviceSigningKey,
    wrapping: DeviceWrapKey,
}

struct Member {
    member: CastleMember,
    puk: Puk,
    devices: Vec<Device>,
}

fn make_member(member_seed: u8, puk_seed: u8, seq: u64, device_seeds: &[u8]) -> Member {
    let puk = Puk::from_seed(&[puk_seed; 32]);
    let member = CastleMember::new(
        CastleId::from_bytes([member_seed; 16]),
        CastleId::from_bytes([puk_seed; 16]),
        &puk.public_key(),
        1,
        seq,
    );
    let devices = device_seeds
        .iter()
        .map(|seed| {
            let signing = DeviceSigningKey::from_seed(&[*seed; 32]).expect("signing");
            let wrapping = DeviceWrapKey::from_seed(&[seed.wrapping_add(100); 32]);
            let device = CastleDevice::new(
                CastleId::from_bytes([*seed; 16]),
                member.member_id(),
                &signing.public_key(),
                &wrapping.public_key(),
                seq,
            );
            Device {
                device,
                signing,
                wrapping,
            }
        })
        .collect();
    Member {
        member,
        puk,
        devices,
    }
}

fn blob(byte: u8) -> BlobRef {
    let bytes = vec![byte; 1_048_576];
    BlobRef {
        cid: atproto_dasl::compute_raw_cid(&bytes).to_string(),
        mime_type: CASTLE_BLOB_MIME.to_string(),
        size: 1_048_576,
    }
}

fn rotation_params<'a>(
    pin: &'a TownTrustPin,
    tak: &'a TakSigningKey,
    signer: &'a DeviceSigningKey,
    current: &'a EpochKey,
    next: &'a EpochKey,
) -> CastleRotationParams<'a> {
    CastleRotationParams {
        trust_pin: pin,
        tak,
        principal_signer: signer,
        current_epoch_key: current,
        next_epoch_key: next,
    }
}

#[test]
fn rotation_rejects_all_zero_epoch_keys() {
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
    let pin = pin_for(&tak);
    let principal = make_member(1, 2, 1, &[3]);
    let head = CastleHead::genesis(
        &pin,
        &tak,
        principal.member.clone(),
        vec![principal.devices[0].device.clone()],
    )
    .expect("genesis");
    let verified = head.verified(&pin).expect("head");

    let zero_current = EpochKey::from_bytes(1, [0u8; 32]);
    let next = EpochKey::from_bytes(2, [1u8; 32]);
    assert!(matches!(
        verified.rotate_epoch(rotation_params(
            &pin,
            &tak,
            &principal.devices[0].signing,
            &zero_current,
            &next,
        )),
        Err(CastleError::InsecureKeyMaterial)
    ));

    let current = EpochKey::from_bytes(1, [1u8; 32]);
    let zero_next = EpochKey::from_bytes(2, [0u8; 32]);
    assert!(matches!(
        verified.rotate_epoch(rotation_params(
            &pin,
            &tak,
            &principal.devices[0].signing,
            &current,
            &zero_next,
        )),
        Err(CastleError::InsecureKeyMaterial)
    ));
}

#[test]
fn revoking_one_of_five_members_rotates_the_epoch() {
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
    let pin = pin_for(&tak);
    let principal = make_member(1, 2, 1, &[3]);
    let mut members = vec![principal];
    let mut head = CastleHead::genesis(
        &pin,
        &tak,
        members[0].member.clone(),
        vec![members[0].devices[0].device.clone()],
    )
    .expect("genesis");
    for (index, seed) in [4u8, 6, 8, 10].into_iter().enumerate() {
        let member = make_member(
            seed,
            seed + 1,
            u64::try_from(index).unwrap() + 2,
            &[seed + 2],
        );
        head = head
            .add_member(
                &pin,
                &tak,
                member.member.clone(),
                vec![member.devices[0].device.clone()],
            )
            .expect("add member");
        members.push(member);
    }
    assert_eq!(head.head_seq(), 5);
    let verified = head.verified(&pin).expect("head");
    let current = EpochKey::from_bytes(1, [0x30; 32]);
    let next = EpochKey::from_bytes(2, [0x31; 32]);
    let removed = members[4].member.member_id();

    let plan = verified
        .revoke_member(
            rotation_params(&pin, &tak, &members[0].devices[0].signing, &current, &next),
            removed,
        )
        .expect("revoke");
    let new_head = plan.head().verified(&pin).expect("new head");
    assert_eq!(new_head.head_seq(), 6);
    assert_eq!(new_head.epoch(), 2);
    assert_eq!(
        new_head.member(removed).expect("member").removed_at_seq(),
        Some(6)
    );
    assert_eq!(plan.cenvelopes().len(), 4);
    assert_eq!(plan.epoch_link().from_epoch(), 1);
    assert_eq!(plan.epoch_link().to_epoch(), 2);
    assert_eq!(plan.staged_record_count(), 5);
    assert!(plan.has_expected_types());

    let bytes = plan
        .cenvelopes()
        .iter()
        .map(|envelope| serde_json::to_vec(envelope).expect("json").len())
        .sum::<usize>()
        + serde_json::to_vec(plan.epoch_link()).expect("json").len();
    assert!(bytes < 10 * 1024, "staged records were {bytes} bytes");

    for member in members.iter().take(4) {
        let envelope = plan
            .cenvelopes()
            .iter()
            .find(|envelope| envelope.member_id() == member.member.member_id())
            .expect("survivor envelope");
        let opened = envelope
            .open_verified(&pin, &new_head, &member.puk)
            .expect("open new epoch");
        assert_eq!(opened.expose_secret(), next.expose_secret());
    }
    assert!(
        plan.cenvelopes()
            .iter()
            .all(|envelope| envelope.member_id() != removed)
    );
    let reopened = resolve_epoch(
        &pin,
        &new_head,
        std::slice::from_ref(plan.epoch_link()),
        &next,
        1,
    )
    .expect("resolve epoch 1");
    assert_eq!(reopened.expose_secret(), current.expose_secret());

    // An object sealed under epoch 1 remains readable with the old key and not
    // with the new one.
    let object_id = CastleId::from_bytes([0x77; 16]);
    let item = Citem::seal(
        &pin,
        &verified,
        &members[1].devices[0].signing,
        object_id,
        &current,
        &ObjectDek::from_bytes([9u8; 32]),
        vec![blob(1)],
    )
    .expect("old item");
    item.open_verified(&pin, &verified, &current)
        .expect("old key opens");
    assert!(matches!(
        item.open_verified(&pin, &verified, &next),
        Err(CastleError::EpochMismatch)
    ));
}

#[test]
fn revoking_a_device_rotates_the_member_puk_and_the_epoch() {
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
    let pin = pin_for(&tak);
    let principal = make_member(1, 2, 1, &[3, 4]);
    let mut head = CastleHead::genesis(
        &pin,
        &tak,
        principal.member.clone(),
        principal
            .devices
            .iter()
            .map(|device| device.device.clone())
            .collect(),
    )
    .expect("genesis");
    let second = make_member(5, 6, 2, &[7]);
    head = head
        .add_member(
            &pin,
            &tak,
            second.member.clone(),
            vec![second.devices[0].device.clone()],
        )
        .expect("add member");
    let verified = head.verified(&pin).expect("head");
    let current = EpochKey::from_bytes(1, [0x30; 32]);
    let next = EpochKey::from_bytes(2, [0x31; 32]);
    let new_puk = Puk::from_seed(&[0x40; 32]);

    let plan = verified
        .revoke_device(
            DeviceRevocationParams {
                epoch: rotation_params(&pin, &tak, &principal.devices[1].signing, &current, &next),
                member_signer: &principal.devices[1].signing,
                from_puk_id: principal.member.puk_id(),
                current_puk: &principal.puk,
                next_puk: &new_puk,
            },
            principal.devices[0].device.device_id(),
        )
        .expect("revoke device");
    let new_head = plan.head().verified(&pin).expect("new head");
    assert_eq!(new_head.head_seq(), 3);
    assert_eq!(new_head.epoch(), 2);
    let rotated = new_head
        .member(principal.member.member_id())
        .expect("member");
    assert_eq!(rotated.puk_generation(), 2);
    assert_eq!(rotated.puk_id(), plan.puk_rotation().to_puk_id());
    assert_eq!(
        new_head
            .device(principal.devices[0].device.device_id())
            .expect("device")
            .removed_at_seq(),
        Some(3)
    );
    plan.puk_rotation()
        .verify(&pin, &new_head)
        .expect("rotation");

    assert_eq!(plan.device_envelopes().len(), 1);
    assert_eq!(
        plan.device_envelopes()[0].device_id(),
        principal.devices[1].device.device_id()
    );
    let recovered = plan
        .device_envelopes()
        .iter()
        .find(|envelope| envelope.device_id() == principal.devices[1].device.device_id())
        .expect("survivor")
        .open_verified(&pin, &new_head, &principal.devices[1].wrapping)
        .expect("open new puk");
    assert_eq!(
        recovered.public_key().to_bytes(),
        new_puk.public_key().to_bytes()
    );

    let reopened = plan
        .puk_rotation()
        .open_previous_verified(&pin, &new_head, &recovered)
        .expect("open old puk");
    assert_eq!(
        reopened.public_key().to_bytes(),
        principal.puk.public_key().to_bytes()
    );

    let principal_envelope = plan
        .rotation()
        .cenvelopes()
        .iter()
        .find(|envelope| envelope.member_id() == principal.member.member_id())
        .expect("principal cenvelope");
    let epoch_key = principal_envelope
        .open_verified(&pin, &new_head, &recovered)
        .expect("open new epoch");
    assert_eq!(epoch_key.expose_secret(), next.expose_secret());
    assert!(
        plan.rotation()
            .cenvelopes()
            .iter()
            .all(
                |envelope| envelope.member_id() != principal.member.member_id()
                    || envelope.puk_generation() == 2
            )
    );

    // The removed device has no envelope and cannot open the surviving one.
    assert!(
        plan.device_envelopes()
            .iter()
            .all(|envelope| envelope.device_id() != principal.devices[0].device.device_id())
    );
    assert!(matches!(
        plan.device_envelopes()[0].open_verified(&pin, &new_head, &principal.devices[0].wrapping),
        Err(CastleError::HeadMismatch)
    ));

    // A future mousehole grant to the new PUK opens for the surviving device
    // and fails for the removed device, which never receives the new PUK.
    let dek = ObjectDek::from_bytes([0x41; 32]);
    let item = Citem::seal_mousehole(
        &pin,
        &new_head,
        &principal.devices[1].signing,
        CastleId::from_bytes([0x88; 16]),
        vec![blob(2)],
    )
    .expect("mousehole");
    let grant = Grant::seal(
        &pin,
        &new_head,
        &principal.devices[1].signing,
        &item,
        principal.member.member_id(),
        &dek,
    )
    .expect("grant");
    let opened = item
        .open_mousehole_verified(&pin, &new_head, &grant, &recovered)
        .expect("survivor opens grant");
    assert_eq!(opened.expose_secret(), dek.expose_secret());
    assert!(matches!(
        item.open_mousehole_verified(&pin, &new_head, &grant, &principal.puk),
        Err(CastleError::PukMismatch)
    ));
}

#[test]
fn removing_a_members_last_device_requires_member_removal() {
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
    let pin = pin_for(&tak);
    let principal = make_member(1, 2, 1, &[3]);
    let head = CastleHead::genesis(
        &pin,
        &tak,
        principal.member.clone(),
        vec![principal.devices[0].device.clone()],
    )
    .expect("genesis");
    let verified = head.verified(&pin).expect("head");
    let current = EpochKey::from_bytes(1, [0x30; 32]);
    let next = EpochKey::from_bytes(2, [0x31; 32]);
    let new_puk = Puk::from_seed(&[0x40; 32]);

    assert!(matches!(
        verified.revoke_device(
            DeviceRevocationParams {
                epoch: rotation_params(&pin, &tak, &principal.devices[0].signing, &current, &next),
                member_signer: &principal.devices[0].signing,
                from_puk_id: principal.member.puk_id(),
                current_puk: &principal.puk,
                next_puk: &new_puk,
            },
            principal.devices[0].device.device_id(),
        ),
        Err(CastleError::LastDevice)
    ));

    let principal_id = principal.member.member_id();
    assert!(matches!(
        verified.revoke_member(
            rotation_params(&pin, &tak, &principal.devices[0].signing, &current, &next),
            principal_id,
        ),
        Err(CastleError::PrincipalRemoval)
    ));
}

#[test]
fn rotating_a_puk_rewraps_every_active_device_without_changing_the_epoch() {
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
    let pin = pin_for(&tak);
    let principal = make_member(1, 2, 1, &[3, 4]);
    let head = CastleHead::genesis(
        &pin,
        &tak,
        principal.member.clone(),
        principal
            .devices
            .iter()
            .map(|device| device.device.clone())
            .collect(),
    )
    .expect("genesis");
    let verified = head.verified(&pin).expect("head");
    let new_puk = Puk::from_seed(&[0x40; 32]);

    let plan = verified
        .rotate_puk(
            PukRotationParams {
                trust_pin: &pin,
                tak: &tak,
                member_signer: &principal.devices[0].signing,
                from_puk_id: principal.member.puk_id(),
                current_puk: &principal.puk,
                next_puk: &new_puk,
            },
            principal.member.member_id(),
        )
        .expect("rotate puk");
    let new_head = plan.head().verified(&pin).expect("new head");
    assert_eq!(new_head.head_seq(), 2);
    assert_eq!(new_head.epoch(), 1);
    assert_eq!(
        new_head
            .member(principal.member.member_id())
            .expect("member")
            .puk_generation(),
        2
    );
    assert_eq!(plan.device_envelopes().len(), 2);
    for device in &principal.devices {
        let envelope = plan
            .device_envelopes()
            .iter()
            .find(|envelope| envelope.device_id() == device.device.device_id())
            .expect("device envelope");
        let opened = envelope
            .open_verified(&pin, &new_head, &device.wrapping)
            .expect("open");
        assert_eq!(
            opened.public_key().to_bytes(),
            new_puk.public_key().to_bytes()
        );
    }
}
