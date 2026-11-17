//! Integration tests for Castle items, encrypted headers, and grants.

use keytog_core::castle::{
    CASTLE_BLOB_MIME, CastleDevice, CastleError, CastleHead, CastleId, CastleMember,
    CastlePayloadHeader, Citem, DeviceSigningKey, DeviceWrapKey, Grant, Puk, VerifiedCastleHead,
};
use keytog_core::container::{ObjectContext, ObjectId, VaultId, ZoneId, open_object, seal_object};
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
    let signing = DeviceSigningKey::from_seed(&[device_seed; 32]).expect("signing");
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

struct Castle {
    head: CastleHead,
    principal: CastleMember,
    principal_puk: Puk,
    principal_signing: DeviceSigningKey,
    second: CastleMember,
    second_signing: DeviceSigningKey,
}

fn castle() -> (TownTrustPin, Castle) {
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
    let pin = pin_for(&tak);
    let (principal, principal_puk) = member(1, 2, 1);
    let (principal_device, principal_signing, _) = device(3, &principal, 1);
    let head = CastleHead::genesis(&pin, &tak, principal.clone(), vec![principal_device])
        .expect("genesis");

    let (second, _second_puk) = member(4, 5, 2);
    let (second_device, second_signing, _) = device(6, &second, 2);
    let head = head
        .add_member(&pin, &tak, second.clone(), vec![second_device])
        .expect("add member");
    (
        pin,
        Castle {
            head,
            principal,
            principal_puk,
            principal_signing,
            second,
            second_signing,
        },
    )
}

fn blobs(chunks: &[Vec<u8>]) -> Vec<BlobRef> {
    chunks
        .iter()
        .map(|chunk| BlobRef {
            cid: atproto_dasl::compute_raw_cid(chunk).to_string(),
            mime_type: CASTLE_BLOB_MIME.to_string(),
            size: chunk.len() as u64,
        })
        .collect()
}

fn context(object_id: CastleId) -> ObjectContext {
    ObjectContext {
        vault_id: vault(),
        zone_id: ZoneId::Castle,
        epoch: 1,
        object_id: ObjectId::new(*object_id.as_bytes()),
    }
}

#[test]
fn whole_castle_item_carries_an_encrypted_header() {
    let (pin, castle) = castle();
    let head: VerifiedCastleHead<'_> = castle.head.verified(&pin).expect("head");
    let epoch_key = EpochKey::from_bytes(1, [9u8; 32]);
    let dek = ObjectDek::from_bytes([7u8; 32]);
    let object_id = CastleId::from_bytes([0x77; 16]);

    let mut header = CastlePayloadHeader::from_unix(1_700_000_000, "file").expect("header");
    header.name = Some("secret-plan.txt".to_string());
    header.media_type = Some("text/plain".to_string());
    let plaintext = header
        .encode_with_content(b"the plan is in the ciphertext")
        .expect("plaintext");
    let sealed = seal_object(&plaintext, &dek, &context(object_id)).expect("seal object");
    let blobs = blobs(sealed.chunks());

    let item = Citem::seal(
        &pin,
        &head,
        &castle.second_signing,
        object_id,
        &epoch_key,
        &dek,
        blobs,
    )
    .expect("seal citem");
    item.verify(&pin, &head).expect("verify");
    let opened = item
        .open_verified(&pin, &head, &epoch_key)
        .expect("open dek");
    let plaintext =
        open_object(sealed.chunks(), &opened, &context(object_id)).expect("open object");
    let (decoded, content) = CastlePayloadHeader::decode(&plaintext).expect("decode header");
    assert_eq!(decoded, header);
    assert_eq!(content, b"the plan is in the ciphertext");

    let public = serde_json::to_string(&item).expect("json");
    assert!(!public.contains("secret-plan.txt"));
    assert!(!public.contains("logicalCreatedAt"));
    assert!(!public.contains("text/plain"));

    let other_pin = TownTrustPin::new(
        REPOSITORY,
        VaultId::new([0x12; 16]),
        &TakSigningKey::from_seed(&[1u8; 32]).expect("TAK").did_key(),
    )
    .expect("pin");
    assert!(matches!(
        item.verify(&other_pin, &head),
        Err(CastleError::VaultMismatch)
    ));
}

#[test]
fn mousehole_item_opens_only_with_its_grant() {
    let (pin, castle) = castle();
    let head = castle.head.verified(&pin).expect("head");
    let dek = ObjectDek::from_bytes([7u8; 32]);
    let object_id = CastleId::from_bytes([0x77; 16]);
    let sealed = seal_object(b"mousehole content", &dek, &context(object_id)).expect("seal");
    let item = Citem::seal_mousehole(
        &pin,
        &head,
        &castle.second_signing,
        object_id,
        blobs(sealed.chunks()),
    )
    .expect("seal");
    assert!(matches!(
        item.open_verified(&pin, &head, &EpochKey::from_bytes(1, [9u8; 32])),
        Err(CastleError::NotGranted)
    ));

    let grant = Grant::seal(
        &pin,
        &head,
        &castle.second_signing,
        &item,
        castle.principal.member_id(),
        &dek,
    )
    .expect("grant");
    let opened = item
        .open_mousehole_verified(&pin, &head, &grant, &castle.principal_puk)
        .expect("open");
    let plaintext =
        open_object(sealed.chunks(), &opened, &context(object_id)).expect("open object");
    assert_eq!(&*plaintext, b"mousehole content");
}

#[test]
fn only_the_citem_sender_member_or_principal_may_grant() {
    let (pin, castle) = castle();
    let head = castle.head.verified(&pin).expect("head");
    let dek = ObjectDek::from_bytes([7u8; 32]);
    let object_id = CastleId::from_bytes([0x77; 16]);
    let sealed = seal_object(b"content", &dek, &context(object_id)).expect("seal");
    let item = Citem::seal_mousehole(
        &pin,
        &head,
        &castle.principal_signing,
        object_id,
        blobs(sealed.chunks()),
    )
    .expect("seal");

    assert!(matches!(
        Grant::seal(
            &pin,
            &head,
            &castle.second_signing,
            &item,
            castle.second.member_id(),
            &dek,
        ),
        Err(CastleError::UnauthorizedSender)
    ));
    Grant::seal(
        &pin,
        &head,
        &castle.principal_signing,
        &item,
        castle.second.member_id(),
        &dek,
    )
    .expect("principal may grant to another member");
}
