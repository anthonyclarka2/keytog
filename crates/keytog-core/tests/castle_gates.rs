//! Castle gate-chain roles: scraper, hostile PDS, compliant member, compromised
//! device, principal, removed member, and the Castle/Keep frame-AAD regression.
//!
//! The full SPEC §17.2 Keep truth table and R2 independence live in
//! `tests/keep_gates.rs`.

use keytog_core::castle::{
    CASTLE_BLOB_MIME, CastleDevice, CastleError, CastleHead, CastleId, CastleMember,
    CastleRotationParams, Citem, DeviceRevocationParams, DeviceSigningKey, DeviceWrapKey, Grant,
    Puk, resolve_epoch,
};
use keytog_core::container::{ObjectContext, ObjectId, VaultId, ZoneId, open_object, seal_object};
use keytog_core::keys::{EpochKey, ObjectDek};
use keytog_core::town::{TakSigningKey, TownTrustPin};
use keytog_core::wire::BlobRef;
use serde_json::json;

const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";

fn pin_for(tak: &TakSigningKey) -> TownTrustPin {
    TownTrustPin::new(REPOSITORY, VaultId::new([0x11; 16]), &tak.did_key()).expect("pin")
}

struct Bundle {
    member: CastleMember,
    puk: Puk,
    device: CastleDevice,
    signing: DeviceSigningKey,
    wrapping: DeviceWrapKey,
}

fn bundle(member_seed: u8, puk_seed: u8, device_seed: u8, seq: u64) -> Bundle {
    let puk = Puk::from_seed(&[puk_seed; 32]);
    let member = CastleMember::new(
        CastleId::from_bytes([member_seed; 16]),
        CastleId::from_bytes([puk_seed; 16]),
        &puk.public_key(),
        1,
        seq,
    );
    let signing = DeviceSigningKey::from_seed(&[device_seed; 32]).expect("signing");
    let wrapping = DeviceWrapKey::from_seed(&[device_seed.wrapping_add(100); 32]);
    let device = CastleDevice::new(
        CastleId::from_bytes([device_seed; 16]),
        member.member_id(),
        &signing.public_key(),
        &wrapping.public_key(),
        seq,
    );
    Bundle {
        member,
        puk,
        device,
        signing,
        wrapping,
    }
}

fn mutate(item: &Citem, apply: impl FnOnce(&mut serde_json::Value)) -> Citem {
    let mut value = serde_json::to_value(item).expect("json");
    apply(&mut value);
    serde_json::from_value(value).expect("mutated item")
}

fn blob(byte: u8) -> BlobRef {
    let bytes = vec![byte; 1_048_576];
    BlobRef {
        cid: atproto_dasl::compute_raw_cid(&bytes).to_string(),
        mime_type: CASTLE_BLOB_MIME.to_string(),
        size: 1_048_576,
    }
}

fn item(
    pin: &TownTrustPin,
    head: &keytog_core::castle::VerifiedCastleHead<'_>,
    signer: &DeviceSigningKey,
    epoch_key: &EpochKey,
) -> (Citem, ObjectDek, CastleId) {
    let object_id = CastleId::from_bytes([0x77; 16]);
    let dek = ObjectDek::from_bytes([7u8; 32]);
    let item =
        Citem::seal(pin, head, signer, object_id, epoch_key, &dek, vec![blob(1)]).expect("item");
    (item, dek, object_id)
}

#[test]
fn anonymous_scraper_cannot_open_whole_castle_or_mousehole_items() {
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
    let pin = pin_for(&tak);
    let principal = bundle(1, 2, 3, 1);
    let head = CastleHead::genesis(
        &pin,
        &tak,
        principal.member.clone(),
        vec![principal.device.clone()],
    )
    .expect("genesis");
    let head = head.verified(&pin).expect("head");
    let epoch_key = EpochKey::from_bytes(1, [9u8; 32]);
    let (whole, _, _) = item(&pin, &head, &principal.signing, &epoch_key);

    assert!(matches!(
        whole.open_verified(&pin, &head, &EpochKey::from_bytes(1, [8u8; 32])),
        Err(CastleError::Authentication)
    ));

    let mousehole = Citem::seal_mousehole(
        &pin,
        &head,
        &principal.signing,
        CastleId::from_bytes([0x77; 16]),
        vec![blob(2)],
    )
    .expect("mousehole");
    let grant = Grant::seal(
        &pin,
        &head,
        &principal.signing,
        &mousehole,
        principal.member.member_id(),
        &ObjectDek::from_bytes([7u8; 32]),
    )
    .expect("grant");
    assert!(matches!(
        mousehole.open_mousehole_verified(&pin, &head, &grant, &Puk::from_seed(&[0x55; 32])),
        Err(CastleError::PukMismatch)
    ));
}

#[test]
fn hostile_pds_tampering_and_relocation_are_rejected() {
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
    let pin = pin_for(&tak);
    let principal = bundle(1, 2, 3, 1);
    let head = CastleHead::genesis(
        &pin,
        &tak,
        principal.member.clone(),
        vec![principal.device.clone()],
    )
    .expect("genesis");
    let head = head.verified(&pin).expect("head");
    let (item, _, _) = item(
        &pin,
        &head,
        &principal.signing,
        &EpochKey::from_bytes(1, [9u8; 32]),
    );
    item.verify(&pin, &head).expect("honest record verifies");

    let relocated = mutate(&item, |value| {
        value["rkey"] = json!(CastleId::from_bytes([0xEE; 16]));
    });
    assert!(matches!(
        relocated.verify(&pin, &head),
        Err(CastleError::SignatureCidMismatch)
    ));

    let swapped_blob = mutate(&item, |value| {
        value["blobs"][0] = serde_json::to_value(blob(2)).expect("blob");
    });
    assert!(matches!(
        swapped_blob.verify(&pin, &head),
        Err(CastleError::SignatureCidMismatch)
    ));
}

#[test]
fn compliant_and_removed_members_follow_the_epoch_link() {
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
    let pin = pin_for(&tak);
    let principal = bundle(1, 2, 3, 1);
    let compliant = bundle(4, 5, 6, 2);
    let removed = bundle(7, 8, 9, 3);
    let mut head = CastleHead::genesis(
        &pin,
        &tak,
        principal.member.clone(),
        vec![principal.device.clone()],
    )
    .expect("genesis");
    head = head
        .add_member(
            &pin,
            &tak,
            compliant.member.clone(),
            vec![compliant.device.clone()],
        )
        .expect("add compliant");
    head = head
        .add_member(
            &pin,
            &tak,
            removed.member.clone(),
            vec![removed.device.clone()],
        )
        .expect("add removed");
    let old_head = head.verified(&pin).expect("head");
    let current = EpochKey::from_bytes(1, [0x30; 32]);
    let next = EpochKey::from_bytes(2, [0x31; 32]);
    let (old_item, _, _) = item(&pin, &old_head, &compliant.signing, &current);

    let plan = old_head
        .revoke_member(
            CastleRotationParams {
                trust_pin: &pin,
                tak: &tak,
                principal_signer: &principal.signing,
                current_epoch_key: &current,
                next_epoch_key: &next,
            },
            removed.member.member_id(),
        )
        .expect("revoke");
    let new_head = plan.head().verified(&pin).expect("new head");
    let compliant_envelope = plan
        .cenvelopes()
        .iter()
        .find(|envelope| envelope.member_id() == compliant.member.member_id())
        .expect("compliant envelope");
    let reopened = compliant_envelope
        .open_verified(&pin, &new_head, &compliant.puk)
        .expect("open new epoch");
    assert_eq!(reopened.expose_secret(), next.expose_secret());
    let historical = resolve_epoch(
        &pin,
        &new_head,
        std::slice::from_ref(plan.epoch_link()),
        &reopened,
        1,
    )
    .expect("resolve old epoch");
    old_item
        .open_verified(&pin, &old_head, &historical)
        .expect("compliant member opens old object");

    assert!(
        plan.cenvelopes()
            .iter()
            .all(|envelope| envelope.member_id() != removed.member.member_id())
    );
    let new_item = item(&pin, &new_head, &compliant.signing, &next);
    assert!(matches!(
        new_item.0.open_verified(&pin, &new_head, &current),
        Err(CastleError::EpochMismatch)
    ));
    let _ = removed.puk;
    let _ = removed.signing;
    let _ = compliant.wrapping;
    let _ = principal.wrapping;
}

#[test]
fn compromised_device_loses_the_next_epoch_and_new_grants() {
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
    let pin = pin_for(&tak);
    let principal = bundle(1, 2, 3, 1);
    let survivor_signing = DeviceSigningKey::from_seed(&[6u8; 32]).expect("signing");
    let survivor_wrapping = DeviceWrapKey::from_seed(&[106u8; 32]);
    let survivor_device = CastleDevice::new(
        CastleId::from_bytes([6u8; 16]),
        principal.member.member_id(),
        &survivor_signing.public_key(),
        &survivor_wrapping.public_key(),
        1,
    );
    let extra = bundle(7, 8, 9, 2);
    let mut head = CastleHead::genesis(
        &pin,
        &tak,
        principal.member.clone(),
        vec![principal.device.clone(), survivor_device.clone()],
    )
    .expect("genesis");
    head = head
        .add_member(&pin, &tak, extra.member, vec![extra.device])
        .expect("add member");
    let old_head = head.verified(&pin).expect("head");
    let current = EpochKey::from_bytes(1, [0x30; 32]);
    let next = EpochKey::from_bytes(2, [0x31; 32]);
    let new_puk = Puk::from_seed(&[0x40; 32]);
    let plan = old_head
        .revoke_device(
            DeviceRevocationParams {
                epoch: CastleRotationParams {
                    trust_pin: &pin,
                    tak: &tak,
                    principal_signer: &survivor_signing,
                    current_epoch_key: &current,
                    next_epoch_key: &next,
                },
                member_signer: &survivor_signing,
                from_puk_id: principal.member.puk_id(),
                current_puk: &principal.puk,
                next_puk: &new_puk,
            },
            principal.device.device_id(),
        )
        .expect("revoke device");
    let new_head = plan.head().verified(&pin).expect("new head");
    assert!(
        plan.device_envelopes()
            .iter()
            .all(|envelope| envelope.device_id() != principal.device.device_id())
    );
    let survivor_puk = plan
        .device_envelopes()
        .iter()
        .find(|envelope| envelope.device_id() == survivor_device.device_id())
        .expect("survivor envelope")
        .open_verified(&pin, &new_head, &survivor_wrapping)
        .expect("survivor opens new PUK");
    let mousehole = Citem::seal_mousehole(
        &pin,
        &new_head,
        &survivor_signing,
        CastleId::from_bytes([0x88; 16]),
        vec![blob(4)],
    )
    .expect("mousehole");
    let grant_for_item = Grant::seal(
        &pin,
        &new_head,
        &survivor_signing,
        &mousehole,
        principal.member.member_id(),
        &ObjectDek::from_bytes([0x41; 32]),
    )
    .expect("grant");
    assert!(
        mousehole
            .open_mousehole_verified(&pin, &new_head, &grant_for_item, &survivor_puk)
            .is_ok()
    );
    assert!(matches!(
        mousehole.open_mousehole_verified(&pin, &new_head, &grant_for_item, &principal.puk),
        Err(CastleError::PukMismatch)
    ));
}

#[test]
fn castle_and_keep_zone_aad_are_separated() {
    // Frame-AAD regression: a Castle-zone object key must not open a Keep-zone
    // frame. Phase 4's real R2 gate-chain coverage is in `keep_gates.rs`.
    let dek = ObjectDek::from_bytes([7u8; 32]);
    let castle = ObjectContext {
        vault_id: VaultId::new([0x11; 16]),
        zone_id: ZoneId::Castle,
        epoch: 1,
        object_id: ObjectId::new([0x77; 16]),
    };
    let keep = ObjectContext {
        zone_id: ZoneId::Keep,
        ..castle
    };
    let sealed = seal_object(b"castle only", &dek, &castle).expect("seal");
    assert!(matches!(
        open_object(sealed.chunks(), &dek, &keep),
        Err(keytog_core::container::ContainerError::Authentication)
    ));
    let sealed = seal_object(b"keep only", &dek, &keep).expect("seal");
    assert!(matches!(
        open_object(sealed.chunks(), &dek, &castle),
        Err(keytog_core::container::ContainerError::Authentication)
    ));
}
