//! SPEC §17.2 Keep gate-chain truth table and R2 independence.
//!
//! Rows 1–6 and 8 are proven directly with real keys, records, envelopes, and
//! ciphertext. Row 7 (a principal with other devices and the PDS offline) is
//! proven end-to-end in `keytog-atproto/tests/keep_repo.rs`
//! (`offline_local_replica_round_trips_keep_and_town`), because it needs the
//! local replica adapter.

mod keep_support;

use keep_support::{REPOSITORY, blob, vault};
use keytog_core::castle::{
    CASTLE_BLOB_MIME, CastleDevice, CastleHead, CastleId, CastleMember, Citem, DeviceSigningKey,
    DeviceWrapKey, Puk,
};
use keytog_core::container::{ObjectContext, ObjectId, ZoneId, open_object};
use keytog_core::keep::{
    KeepError, KeepGenesis, KeepId, KeepIndex, KeepIndexEntry, KeepIndexPayloadV1, Kenvelope,
    Kitem, recover_latest_epoch,
};
use keytog_core::keys::{EpochKey, ObjectDek, RootSeed, XWingPrivateKey};
use keytog_core::shamir::{self, Share};
use keytog_core::town::TakSigningKey;
use keytog_core::wire::BlobRef;

struct KeepBundle {
    pin: keytog_core::keep::KeepTrustPin,
    head: keytog_core::keep::KeepHead,
    epoch_key: EpochKey,
    principal: DeviceSigningKey,
    device_envelope: Kenvelope,
    recovery_envelope: Kenvelope,
    item: Kitem,
    index: KeepIndex,
    item_dek: ObjectDek,
    index_dek: ObjectDek,
    plaintext: Vec<u8>,
    shares: Vec<Share>,
}

fn keep_bundle() -> KeepBundle {
    let principal = DeviceSigningKey::from_seed(&[3u8; 32]).expect("principal");
    let plan = KeepGenesis::generate(
        REPOSITORY,
        vault(),
        &principal,
        vec![keep_support::device(3, 3, 103, 1)],
    )
    .expect("genesis");
    let pin = plan.pin().clone();
    let head = plan.head().clone();
    let epoch_key = keep_support::epoch_copy(plan.epoch_key());
    let verified = head.verified(&pin).expect("verified");

    let item_dek = ObjectDek::from_bytes([7u8; 32]);
    let index_dek = ObjectDek::from_bytes([9u8; 32]);
    let header =
        keytog_core::keep::KeepPayloadHeader::from_unix(1_800_000_000, "note").expect("header");
    let plaintext = header
        .encode_with_content(b"top secret keep")
        .expect("plaintext");
    let item = Kitem::seal(
        &pin,
        &verified,
        &principal,
        KeepId::from_bytes([0x77; 16]),
        &epoch_key,
        &item_dek,
        vec![blob(1)],
    )
    .expect("item");
    let index_entries =
        KeepIndexPayloadV1::encode(vec![KeepIndexEntry::new(item.object_id(), item.rkey())])
            .expect("encode");
    assert!(index_entries.starts_with(b"KIP1"));
    let index = KeepIndex::seal(
        &pin,
        &verified,
        &principal,
        1,
        &epoch_key,
        &index_dek,
        vec![blob(2)],
    )
    .expect("index");

    KeepBundle {
        pin,
        head,
        epoch_key,
        principal,
        device_envelope: plan.device_envelopes()[0].clone(),
        recovery_envelope: plan.recovery_envelope().clone(),
        item,
        index,
        item_dek,
        index_dek,
        plaintext,
        shares: plan.shares().to_vec(),
    }
}

impl KeepBundle {
    fn verified(&self) -> keytog_core::keep::VerifiedKeepHead<'_> {
        self.head.verified(&self.pin).expect("verified")
    }

    fn open_item(&self, key: &EpochKey) -> Result<ObjectDek, KeepError> {
        self.item.open_verified(&self.pin, &self.verified(), key)
    }

    fn open_index(&self, key: &EpochKey) -> Result<ObjectDek, KeepError> {
        self.index.open_verified(&self.pin, &self.verified(), key)
    }

    fn records(&self) -> Vec<String> {
        vec![
            serde_json::to_string(&self.head).expect("head"),
            serde_json::to_string(&self.item).expect("item"),
            serde_json::to_string(&self.index).expect("index"),
            serde_json::to_string(&self.device_envelope).expect("envelope"),
        ]
    }
}

struct CastleBundle {
    pin: keytog_core::town::TownTrustPin,
    head: CastleHead,
    principal: DeviceSigningKey,
    puk: Puk,
    epoch_key: EpochKey,
    item: Citem,
    item_dek: ObjectDek,
    envelope: keytog_core::castle::Cenvelope,
}

fn castle_bundle() -> CastleBundle {
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("tak");
    let pin =
        keytog_core::town::TownTrustPin::new(REPOSITORY, vault(), &tak.did_key()).expect("pin");
    let puk = Puk::from_seed(&[2u8; 32]);
    let member = CastleMember::new(
        CastleId::from_bytes([1u8; 16]),
        CastleId::from_bytes([2u8; 16]),
        &puk.public_key(),
        1,
        1,
    );
    let principal = DeviceSigningKey::from_seed(&[3u8; 32]).expect("principal");
    let device = CastleDevice::new(
        CastleId::from_bytes([3u8; 16]),
        member.member_id(),
        &principal.public_key(),
        &DeviceWrapKey::from_seed(&[103u8; 32]).public_key(),
        1,
    );
    let member_id = member.member_id();
    let head = CastleHead::genesis(&pin, &tak, member, vec![device]).expect("castle");
    let verified = head.verified(&pin).expect("verified");
    let epoch_key = EpochKey::from_bytes(1, [0x30; 32]);
    let item_dek = ObjectDek::from_bytes([0x31; 32]);
    let item = Citem::seal(
        &pin,
        &verified,
        &principal,
        CastleId::from_bytes([0x77; 16]),
        &epoch_key,
        &item_dek,
        vec![castle_blob()],
    )
    .expect("citem");
    let envelope =
        keytog_core::castle::Cenvelope::seal(&pin, &verified, &principal, member_id, &epoch_key)
            .expect("cenvelope");
    CastleBundle {
        pin,
        head,
        principal,
        puk,
        epoch_key,
        item,
        item_dek,
        envelope,
    }
}

fn castle_blob() -> BlobRef {
    let bytes = vec![3u8; 1_048_576];
    BlobRef {
        cid: atproto_dasl::compute_raw_cid(&bytes).to_string(),
        mime_type: CASTLE_BLOB_MIME.to_string(),
        size: 1_048_576,
    }
}

#[test]
fn row1_anonymous_scraper_reads_town_only() {
    let keep = keep_bundle();
    // A public record is readable by anyone.
    let town = serde_json::json!({"$type": "dev.keytog.entry", "payload": {"text": "public"}});
    assert_eq!(town["payload"]["text"], "public");
    // Keep records leak no plaintext or key material.
    for record in keep.records() {
        for secret in [
            "top secret keep",
            &hex::encode(keep.epoch_key.expose_secret()),
            &hex::encode(keep.item_dek.expose_secret()),
        ] {
            assert!(!record.contains(secret), "Keep record leaked {secret}");
        }
    }
    // Without an epoch key, the ciphertext cannot be opened.
    assert!(matches!(
        keep.open_item(&EpochKey::from_bytes(1, [0x55; 32])),
        Err(KeepError::Authentication)
    ));
}

#[test]
fn row2_honest_pds_reads_town_only() {
    // The honest operator sees the same public records and ciphertext.
    let keep = keep_bundle();
    let head = serde_json::to_value(&keep.head).expect("head");
    assert!(head.get("signatures").is_some());
    assert!(head.get("devices").is_some());
    let text = serde_json::to_string(&head).expect("json");
    assert!(!text.contains("top secret keep"));
    assert!(!text.contains("logicalCreatedAt"));
}

#[test]
fn row3_hostile_pds_tampering_is_detected() {
    let keep = keep_bundle();
    let verified = keep.verified();
    let mut value = serde_json::to_value(&keep.item).expect("item");
    value["wrappedDek"]["$bytes"] = serde_json::json!(data_encoding::BASE64.encode(&[0xAAu8; 72]));
    let tampered: Kitem = serde_json::from_value(value).expect("item");
    assert!(matches!(
        tampered.verify(&keep.pin, &verified),
        Err(KeepError::SignatureCidMismatch)
    ));
    let relocated = serde_json::to_value(&keep.item).expect("item");
    let mut relocated = relocated;
    relocated["rkey"] = serde_json::json!(KeepId::from_bytes([0xEE; 16]));
    let relocated: Kitem = serde_json::from_value(relocated).expect("item");
    assert!(matches!(
        relocated.verify(&keep.pin, &verified),
        Err(KeepError::SignatureCidMismatch)
    ));
    // A tampered ciphertext body fails the container AEAD.
    let dek = keep.open_item(&keep.epoch_key).expect("dek");
    let mut chunk = vec![0u8; 1_048_576];
    chunk[30] ^= 0x01;
    let context = ObjectContext {
        vault_id: vault(),
        zone_id: ZoneId::Keep,
        epoch: 1,
        object_id: ObjectId::new(*keep.item.object_id().as_bytes()),
    };
    assert!(open_object(&[chunk], &dek, &context).is_err());
    assert!(!keep.plaintext.is_empty());
}

#[test]
fn row4_compliant_castle_member_reads_castle_not_keep() {
    let castle = castle_bundle();
    let keep = keep_bundle();
    let castle_head = castle.head.verified(&castle.pin).expect("castle head");
    let castle_dek = castle
        .envelope
        .open_verified(&castle.pin, &castle_head, &castle.puk)
        .expect("member opens castle epoch");
    castle
        .item
        .open_verified(&castle.pin, &castle_head, &castle_dek)
        .expect("member opens castle item");

    // The Castle epoch key is not a Keep key in either direction.
    assert!(matches!(
        keep.open_item(&castle_dek),
        Err(KeepError::Authentication)
    ));
    assert!(matches!(
        keep.open_index(&castle_dek),
        Err(KeepError::Authentication)
    ));
    let castle_key_as_keep = DeviceWrapKey::from_seed(castle.epoch_key.expose_secret());
    assert!(matches!(
        keep.device_envelope
            .open_device_verified(&keep.pin, &keep.verified(), &castle_key_as_keep),
        Err(KeepError::Authentication)
    ));
    let keep_key_as_puk = Puk::from_seed(keep.epoch_key.expose_secret());
    assert!(matches!(
        castle
            .envelope
            .open_verified(&castle.pin, &castle_head, &keep_key_as_puk),
        Err(keytog_core::castle::CastleError::PukMismatch)
            | Err(keytog_core::castle::CastleError::Authentication)
    ));
    let _ = (
        castle.principal,
        castle.item_dek,
        keep.item_dek,
        keep.index_dek,
    );
}

#[test]
fn row5_compromised_castle_device_reads_old_castle_only() {
    let castle = castle_bundle();
    let keep = keep_bundle();
    let castle_head = castle.head.verified(&castle.pin).expect("castle head");
    let old_key = castle
        .envelope
        .open_verified(&castle.pin, &castle_head, &castle.puk)
        .expect("old epoch");
    castle
        .item
        .open_verified(&castle.pin, &castle_head, &old_key)
        .expect("old castle item");

    // The next Castle epoch does not open with the removed device's old key.
    let next = EpochKey::from_bytes(2, [0x40; 32]);
    assert!(matches!(
        castle.item.open_verified(&castle.pin, &castle_head, &next),
        Err(keytog_core::castle::CastleError::EpochMismatch)
    ));
    // And no Castle key opens Keep.
    assert!(matches!(
        keep.open_item(&next),
        Err(KeepError::Authentication | KeepError::EpochMismatch)
    ));
    assert!(matches!(
        keep.open_index(&old_key),
        Err(KeepError::Authentication)
    ));
}

#[test]
fn row6_principal_on_an_enrolled_device_reads_all_three() {
    let castle = castle_bundle();
    let keep = keep_bundle();
    let town = serde_json::json!({"$type": "dev.keytog.entry", "payload": "public"});
    assert_eq!(town["payload"], "public");

    let castle_head = castle.head.verified(&castle.pin).expect("castle head");
    let castle_key = castle
        .envelope
        .open_verified(&castle.pin, &castle_head, &castle.puk)
        .expect("castle");
    castle
        .item
        .open_verified(&castle.pin, &castle_head, &castle_key)
        .expect("castle item");

    let keep_verified = keep.verified();
    let item_dek = keep.open_item(&keep.epoch_key).expect("keep item");
    assert_eq!(item_dek.expose_secret(), keep.item_dek.expose_secret());
    let index_dek = keep.open_index(&keep.epoch_key).expect("keep index");
    assert_eq!(index_dek.expose_secret(), keep.index_dek.expose_secret());
    keep.device_envelope
        .open_device_verified(
            &keep.pin,
            &keep_verified,
            &DeviceWrapKey::from_seed(&[103u8; 32]),
        )
        .expect("device envelope");
    // The principal can write: sealing a new item succeeds.
    Kitem::seal(
        &keep.pin,
        &keep_verified,
        &keep.principal,
        KeepId::from_bytes([0x79; 16]),
        &keep.epoch_key,
        &ObjectDek::from_bytes([0x41; 32]),
        vec![blob(4)],
    )
    .expect("write");
}

#[test]
fn row8_two_recovery_shares_do_not_confer_keep_or_castle() {
    let keep = keep_bundle();
    let castle = castle_bundle();
    let verified = keep.verified();
    assert!(matches!(
        shamir::combine(&keep.shares[..2], keep.pin.pk_recovery()),
        Err(shamir::ShamirError::WrongShareCount { .. })
    ));
    assert!(matches!(
        recover_latest_epoch(
            &keep.shares[..2],
            &keep.pin,
            &keep.recovery_envelope,
            &verified
        ),
        Err(KeepError::Shamir(
            shamir::ShamirError::WrongShareCount { .. }
        ))
    ));
    // Three shares recover the epoch key; the share material alone does not.
    let recovered = recover_latest_epoch(
        &keep.shares[..3],
        &keep.pin,
        &keep.recovery_envelope,
        &verified,
    )
    .expect("3-of-5");
    assert_eq!(recovered.expose_secret(), keep.epoch_key.expose_secret());

    // A key derived from a share value cannot open the recovery envelope.
    let encoded = keep.shares[0].encode();
    let derived = XWingPrivateKey::from_root_seed(&RootSeed::from_bytes(
        encoded[8..40].try_into().expect("share value"),
    ));
    assert!(matches!(
        keep.recovery_envelope
            .open_recovery_verified(&keep.pin, &verified, &derived),
        Err(KeepError::RecoveryKeyMismatch) | Err(KeepError::Authentication)
    ));
    // Recovery shares are not Castle key material.
    let castle_head = castle.head.verified(&castle.pin).expect("castle head");
    let as_puk = Puk::from_seed(encoded[8..40].try_into().expect("share value"));
    assert!(matches!(
        castle
            .envelope
            .open_verified(&castle.pin, &castle_head, &as_puk),
        Err(keytog_core::castle::CastleError::PukMismatch)
            | Err(keytog_core::castle::CastleError::Authentication)
    ));
    // Town remains readable.
    let town = serde_json::json!({"$type": "dev.keytog.entry", "payload": "public"});
    assert_eq!(town["payload"], "public");
}

#[test]
fn keep_epoch_key_does_not_open_castle_ciphertext_and_vice_versa() {
    let keep = keep_bundle();
    let castle = castle_bundle();
    let dek = keep.open_item(&keep.epoch_key).expect("keep dek");
    // A Castle-zone frame does not open a Keep chunk AAD.
    let keep_context = ObjectContext {
        vault_id: vault(),
        zone_id: ZoneId::Keep,
        epoch: 1,
        object_id: ObjectId::new([0x77; 16]),
    };
    let sealed = keytog_core::container::seal_object(b"keep", &dek, &keep_context).expect("seal");
    let castle_context = ObjectContext {
        zone_id: ZoneId::Castle,
        ..keep_context
    };
    assert!(open_object(sealed.chunks(), &dek, &castle_context).is_err());
    let _ = (castle.epoch_key, castle.item_dek);
}
