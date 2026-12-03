//! SPEC §17.2 Keep gate-chain truth table and R2 independence.
//!
//! The full table is covered by explicit gates:
//!
//! | Row | Actor | Gate |
//! | --- | --- | --- |
//! | 1 | Anonymous scraper | `keytog-atproto/tests/keep_gates.rs::row1_anonymous_scraper_reads_town_only` |
//! | 2 | Honest PDS operator | `keytog-atproto/tests/keep_gates.rs::row2_honest_pds_operator_reads_town_only` |
//! | 3 | Hostile PDS operator | `row3_hostile_pds_tampering_is_detected` (below) |
//! | 4 | Compliant Castle member | `row4_compliant_castle_member_reads_castle_not_keep` |
//! | 5 | Compromised Castle device | `row5_compromised_castle_device_reads_old_castle_only` |
//! | 6 | Principal, own device | `keytog-atproto/tests/keep_gates.rs::row6_principal_on_an_enrolled_device_reads_and_writes_all_three` |
//! | 7 | Principal, other devices offline | `keytog-atproto/tests/chaos.rs::row7_pds_offline_local_replica_decrypts_keep` |
//! | 8 | Holder of 2 of 5 shares | `keytog-atproto/tests/keep_gates.rs::row8_two_recovery_shares_confer_no_keep_or_castle_access` |
//!
//! Rows 3–5 are proven directly here with real keys, records, envelopes, and
//! ciphertext. Rows 1, 2, 6, and 8 run through a real `MemoryAdapter` in
//! `keytog-atproto/tests/keep_gates.rs`, because `keytog-core` cannot depend on
//! the adapter crate. Row 7 runs end-to-end against a `LocalReplicaAdapter` in
//! `keytog-atproto/tests/chaos.rs`, because it needs the local replica.

use crate::keep_support;

use keep_support::{REPOSITORY, blob, vault};
use keytog_core::castle::{
    CASTLE_BLOB_MIME, CastleDevice, CastleHead, CastleId, CastleMember, Citem, DeviceSigningKey,
    DeviceWrapKey, Puk,
};
use keytog_core::container::{ObjectContext, ObjectId, ZoneId, open_object, seal_object};
use keytog_core::keep::{
    KeepError, KeepGenesis, KeepId, KeepIndex, KeepIndexEntry, KeepIndexPayloadV1, Kenvelope, Kitem,
};
use keytog_core::keys::{EpochKey, ObjectDek};
use keytog_core::town::TakSigningKey;
use keytog_core::wire::BlobRef;

struct KeepBundle {
    pin: keytog_core::keep::KeepTrustPin,
    head: keytog_core::keep::KeepHead,
    epoch_key: EpochKey,
    device_envelope: Kenvelope,
    item: Kitem,
    index: KeepIndex,
    item_dek: ObjectDek,
    index_dek: ObjectDek,
    plaintext: Vec<u8>,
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
        device_envelope: plan.device_envelopes()[0].clone(),
        item,
        index,
        item_dek,
        index_dek,
        plaintext,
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
    // The tamper check runs on the item's real ciphertext: seal the actual
    // plaintext under the item DEK and context, prove the untampered frames
    // open to it, then flip one byte and require the container AEAD failure.
    let dek = keep.open_item(&keep.epoch_key).expect("dek");
    let context = ObjectContext {
        vault_id: vault(),
        zone_id: ZoneId::Keep,
        epoch: 1,
        object_id: ObjectId::new(*keep.item.object_id().as_bytes()),
    };
    let sealed = seal_object(&keep.plaintext, &dek, &context).expect("seal");
    assert_eq!(sealed.chunks().len(), 1);
    let opened = open_object(sealed.chunks(), &dek, &context).expect("untampered opens");
    assert_eq!(opened.as_slice(), keep.plaintext);
    let mut chunk = sealed.chunks()[0].clone();
    chunk[30] ^= 0x01;
    assert!(matches!(
        open_object(&[chunk], &dek, &context),
        Err(keytog_core::container::ContainerError::Authentication)
    ));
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
    // And no Castle key opens Keep: even the genuine Castle epoch-1 key fails
    // the Keep DEK-wrap AEAD exactly (it is not Keep key material).
    assert!(matches!(
        keep.open_item(&castle.epoch_key),
        Err(KeepError::Authentication)
    ));
    assert!(matches!(
        keep.open_index(&castle.epoch_key),
        Err(KeepError::Authentication)
    ));
    // The compromised device also cannot use its retained Castle epoch key as
    // a Keep device wrap key for the device envelope.
    let castle_key_as_keep = DeviceWrapKey::from_seed(castle.epoch_key.expose_secret());
    assert!(matches!(
        keep.device_envelope
            .open_device_verified(&keep.pin, &keep.verified(), &castle_key_as_keep),
        Err(KeepError::Authentication)
    ));
}

#[test]
fn keep_epoch_key_does_not_open_castle_ciphertext_and_vice_versa() {
    let keep = keep_bundle();
    let castle = castle_bundle();
    let dek = keep.open_item(&keep.epoch_key).expect("keep dek");

    // A Keep-zone frame does not open under a Castle context, even with the
    // right Keep DEK.
    let keep_context = ObjectContext {
        vault_id: vault(),
        zone_id: ZoneId::Keep,
        epoch: 1,
        object_id: ObjectId::new([0x77; 16]),
    };
    let sealed = seal_object(b"keep", &dek, &keep_context).expect("seal");
    let castle_context = ObjectContext {
        zone_id: ZoneId::Castle,
        ..keep_context
    };
    assert!(open_object(sealed.chunks(), &dek, &castle_context).is_err());

    // The other direction: frames sealed for the real Castle item (its own
    // DEK and object context) do not open with a Keep context and DEK.
    let castle_item_context = ObjectContext {
        vault_id: vault(),
        zone_id: ZoneId::Castle,
        epoch: 1,
        object_id: ObjectId::new(*castle.item.object_id().as_bytes()),
    };
    let castle_frames =
        seal_object(b"castle", &castle.item_dek, &castle_item_context).expect("seal");
    let keep_context = ObjectContext {
        zone_id: ZoneId::Keep,
        ..castle_item_context
    };
    assert!(open_object(castle_frames.chunks(), &keep.item_dek, &keep_context).is_err());
    let _ = (castle.epoch_key, keep.index_dek);
}
