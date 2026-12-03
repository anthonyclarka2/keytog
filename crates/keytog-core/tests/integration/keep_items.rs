//! Keep items, the `KBP1` header, the singleton index, and `KIP1`.

use crate::keep_support;

use keep_support::{blob, genesis, mutate, vault};
use keytog_core::container::{ObjectContext, ObjectId, ZoneId, open_object, seal_object};
use keytog_core::keep::{
    KEEP_BLOB_MIME, KeepError, KeepIndex, KeepIndexEntry, KeepIndexPayloadV1, KeepPayloadHeader,
    Kitem, MAX_KEEP_HEADER_LEN,
};
use keytog_core::keys::{EpochKey, ObjectDek};
use keytog_core::wire::BlobRef;

fn object_id(byte: u8) -> keytog_core::keep::KeepId {
    keytog_core::keep::KeepId::from_bytes([byte; 16])
}

#[test]
fn kitem_round_trips_and_binds_its_epoch_key() {
    let fixture = genesis();
    let verified = fixture.verified();
    let dek = ObjectDek::from_bytes([7u8; 32]);
    let id = object_id(0x77);
    let item = Kitem::seal(
        &fixture.pin,
        &verified,
        &fixture.principal,
        id,
        &fixture.epoch_key,
        &dek,
        vec![blob(1)],
    )
    .expect("seal");
    item.verify(&fixture.pin, &verified).expect("verify");
    let opened = item
        .open_verified(&fixture.pin, &verified, &fixture.epoch_key)
        .expect("open");
    assert_eq!(opened.expose_secret(), dek.expose_secret());
    assert_eq!(item.object_id(), id);
    assert_eq!(item.epoch(), 1);
    assert_eq!(item.wrapped_dek().as_slice().len(), 72);

    assert!(matches!(
        item.open_verified(
            &fixture.pin,
            &verified,
            &EpochKey::generate(2).expect("epoch")
        ),
        Err(KeepError::EpochMismatch)
    ));

    let tampered = mutate(&item, |value| {
        value["wrappedDek"]["$bytes"] =
            serde_json::json!(data_encoding::BASE64.encode(&[0xAAu8; 72]));
    });
    assert!(matches!(
        tampered.verify(&fixture.pin, &verified),
        Err(KeepError::SignatureCidMismatch)
    ));
}

#[test]
fn kitem_rejects_bad_blob_profiles() {
    let fixture = genesis();
    let verified = fixture.verified();
    let dek = ObjectDek::from_bytes([7u8; 32]);
    let seal = |blobs: Vec<BlobRef>| {
        Kitem::seal(
            &fixture.pin,
            &verified,
            &fixture.principal,
            object_id(0x77),
            &fixture.epoch_key,
            &dek,
            blobs,
        )
    };
    assert!(matches!(seal(Vec::new()), Err(KeepError::InvalidBlob)));
    assert!(matches!(
        seal(vec![BlobRef {
            cid: blob(1).cid,
            mime_type: "image/png".to_string(),
            size: 1_048_576,
        }]),
        Err(KeepError::InvalidBlob)
    ));
    assert!(matches!(
        seal(vec![BlobRef {
            cid: blob(1).cid,
            mime_type: KEEP_BLOB_MIME.to_string(),
            size: 1,
        }]),
        Err(KeepError::InvalidBlob)
    ));
    assert!(matches!(
        seal(vec![BlobRef {
            cid: "not-a-cid".to_string(),
            mime_type: KEEP_BLOB_MIME.to_string(),
            size: 1_048_576,
        }]),
        Err(KeepError::InvalidCid)
    ));
    let too_many: Vec<BlobRef> = (0..65).map(blob).collect();
    assert!(matches!(seal(too_many), Err(KeepError::InvalidBlob)));
}

#[test]
fn reseal_preserves_identity_and_the_creation_epoch() {
    let fixture = genesis();
    let verified = fixture.verified();
    let dek = ObjectDek::from_bytes([7u8; 32]);
    let item = Kitem::seal(
        &fixture.pin,
        &verified,
        &fixture.principal,
        object_id(0x77),
        &fixture.epoch_key,
        &dek,
        vec![blob(1)],
    )
    .expect("seal");
    let old_cid = item.record_cid().expect("cid");

    // Rotate the head to epoch 2.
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

    let resealed = item
        .reseal(
            &fixture.pin,
            &verified2,
            &fixture.principal,
            &fixture.epoch_key,
            &dek,
            vec![blob(2)],
        )
        .expect("reseal");
    assert_eq!(resealed.rkey(), item.rkey());
    assert_eq!(resealed.object_id(), item.object_id());
    assert_eq!(resealed.epoch(), 1);
    assert_eq!(resealed.sender_head_seq(), rotation.head().head_seq());
    assert_ne!(resealed.record_cid().expect("cid"), old_cid);
    assert_ne!(resealed.blobs()[0].cid, item.blobs()[0].cid);
    resealed.verify(&fixture.pin, &verified2).expect("verify");
    let opened = resealed
        .open_verified(&fixture.pin, &verified2, &fixture.epoch_key)
        .expect("open at creation epoch");
    assert_eq!(opened.expose_secret(), dek.expose_secret());

    // Sealing a new item under the current epoch rejects the old key.
    assert!(matches!(
        Kitem::seal(
            &fixture.pin,
            &verified2,
            &fixture.principal,
            object_id(0x78),
            &fixture.epoch_key,
            &dek,
            vec![blob(3)],
        ),
        Err(KeepError::EpochMismatch)
    ));
}

#[test]
fn kbp1_header_round_trips_and_stays_private() {
    let mut header = KeepPayloadHeader::from_unix(1_800_000_000, "file").expect("header");
    header.name = Some("notes.txt".to_string());
    header.media_type = Some("text/plain".to_string());
    let encoded = header.encode_with_content(b"content").expect("encode");
    assert_eq!(&encoded[..4], b"KBP1");
    let (decoded, content) = KeepPayloadHeader::decode(&encoded).expect("decode");
    assert_eq!(decoded, header);
    assert_eq!(content, b"content");

    let fixture = genesis();
    let verified = fixture.verified();
    let item = Kitem::seal(
        &fixture.pin,
        &verified,
        &fixture.principal,
        object_id(0x77),
        &fixture.epoch_key,
        &ObjectDek::from_bytes([7u8; 32]),
        vec![blob(1)],
    )
    .expect("seal");
    let public = serde_json::to_string(&item).expect("json");
    for field in ["logicalCreatedAt", "logicalUpdatedAt", "mediaType", "kind"] {
        assert!(!public.contains(field), "{field} leaked into the record");
    }
}

#[test]
fn kip1_round_trips_through_the_container() {
    let entries = vec![
        KeepIndexEntry::new(object_id(1), object_id(2)),
        KeepIndexEntry::new(object_id(3), object_id(4)),
    ];
    let plaintext = KeepIndexPayloadV1::encode(entries.clone()).expect("encode");
    let dek = ObjectDek::from_bytes([9u8; 32]);
    let context = ObjectContext {
        vault_id: vault(),
        zone_id: ZoneId::Keep,
        epoch: 1,
        object_id: KeepIndex::object_id(1),
    };
    let sealed = seal_object(&plaintext, &dek, &context).expect("seal");
    let opened = open_object(sealed.chunks(), &dek, &context).expect("open");
    assert_eq!(
        KeepIndexPayloadV1::decode(&opened).expect("decode"),
        entries
    );

    // The deterministic index object ID is bound into the chunk AAD.
    let wrong = ObjectContext {
        object_id: KeepIndex::object_id(2),
        ..context
    };
    assert!(open_object(sealed.chunks(), &dek, &wrong).is_err());
}

#[test]
fn index_seals_verifies_and_opens_at_its_own_epoch() {
    let fixture = genesis();
    let verified = fixture.verified();
    let dek = ObjectDek::from_bytes([9u8; 32]);
    let index = KeepIndex::seal(
        &fixture.pin,
        &verified,
        &fixture.principal,
        1,
        &fixture.epoch_key,
        &dek,
        vec![blob(1)],
    )
    .expect("seal");
    index.verify(&fixture.pin, &verified).expect("verify");
    assert_eq!(index.index_seq(), 1);
    assert_eq!(index.epoch(), 1);
    assert_eq!(
        index
            .open_verified(&fixture.pin, &verified, &fixture.epoch_key)
            .expect("open")
            .expose_secret(),
        dek.expose_secret()
    );
    assert_eq!(
        KeepIndex::object_id(1),
        ObjectId::new(*b"keepidx1\0\0\0\0\0\0\0\x01")
    );

    assert!(matches!(
        KeepIndex::seal(
            &fixture.pin,
            &verified,
            &fixture.principal,
            0,
            &fixture.epoch_key,
            &dek,
            vec![blob(1)],
        ),
        Err(KeepError::IndexSequence)
    ));

    // After a rotation, an old-epoch index still verifies and opens with its
    // historical key, but a new seal must use the current epoch.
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
    index
        .verify(&fixture.pin, &verified2)
        .expect("historical index");
    assert!(matches!(
        KeepIndex::seal(
            &fixture.pin,
            &verified2,
            &fixture.principal,
            2,
            &fixture.epoch_key,
            &dek,
            vec![blob(1)],
        ),
        Err(KeepError::EpochMismatch)
    ));
}

#[test]
fn keep_and_castle_chunk_aads_are_separated() {
    let dek = ObjectDek::from_bytes([7u8; 32]);
    let castle = ObjectContext {
        vault_id: vault(),
        zone_id: ZoneId::Castle,
        epoch: 1,
        object_id: ObjectId::new([0x77; 16]),
    };
    let keep = ObjectContext {
        zone_id: ZoneId::Keep,
        ..castle
    };
    let sealed = seal_object(b"castle only", &dek, &castle).expect("seal");
    assert!(open_object(sealed.chunks(), &dek, &keep).is_err());
    let sealed = seal_object(b"keep only", &dek, &keep).expect("seal");
    assert!(open_object(sealed.chunks(), &dek, &castle).is_err());
}

#[test]
fn reseal_rejects_a_wrong_epoch_key() {
    let fixture = genesis();
    let verified = fixture.verified();
    let item = Kitem::seal(
        &fixture.pin,
        &verified,
        &fixture.principal,
        object_id(0x77),
        &fixture.epoch_key,
        &ObjectDek::from_bytes([7u8; 32]),
        vec![blob(1)],
    )
    .expect("seal");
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

    // The caller supplies the current epoch key instead of the key for the
    // item's creation epoch.
    assert!(matches!(
        item.reseal(
            &fixture.pin,
            &verified2,
            &fixture.principal,
            rotation.next_epoch_key(),
            &ObjectDek::from_bytes([7u8; 32]),
            vec![blob(2)],
        ),
        Err(KeepError::EpochMismatch)
    ));
}

#[test]
fn kip1_rejects_duplicate_entries_and_an_out_of_range_index_seq() {
    // Duplicate object IDs and duplicate record keys are both refused.
    let duplicate_object = vec![
        KeepIndexEntry::new(object_id(1), object_id(2)),
        KeepIndexEntry::new(object_id(1), object_id(3)),
    ];
    assert!(matches!(
        KeepIndexPayloadV1::encode(duplicate_object),
        Err(KeepError::IndexSequence)
    ));
    let duplicate_rkey = vec![
        KeepIndexEntry::new(object_id(1), object_id(2)),
        KeepIndexEntry::new(object_id(3), object_id(2)),
    ];
    assert!(matches!(
        KeepIndexPayloadV1::encode(duplicate_rkey),
        Err(KeepError::IndexSequence)
    ));

    // indexSeq above the safe-integer bound is rejected at seal time.
    const MAX_SAFE_INTEGER: u64 = (1u64 << 53) - 1;
    let fixture = genesis();
    let verified = fixture.verified();
    assert!(matches!(
        KeepIndex::seal(
            &fixture.pin,
            &verified,
            &fixture.principal,
            MAX_SAFE_INTEGER + 1,
            &fixture.epoch_key,
            &ObjectDek::from_bytes([9u8; 32]),
            vec![blob(1)],
        ),
        Err(KeepError::IndexSequence)
    ));
}

#[test]
fn kbp1_decode_rejects_malformed_headers() {
    let header = KeepPayloadHeader::from_unix(1_800_000_000, "file").expect("header");
    let encoded = header.encode_with_content(b"content").expect("encode");

    let mut bad_magic = encoded.clone();
    bad_magic[0] = b'X';
    assert!(matches!(
        KeepPayloadHeader::decode(&bad_magic),
        Err(KeepError::InvalidHeader)
    ));
    assert!(matches!(
        KeepPayloadHeader::decode(&encoded[..7]),
        Err(KeepError::InvalidHeader)
    ));

    // A declared header length above the cap is rejected before any buffer
    // access.
    let mut oversized = vec![0u8; 8];
    oversized[..4].copy_from_slice(b"KBP1");
    let declared = u32::try_from(MAX_KEEP_HEADER_LEN + 1).expect("u32");
    oversized[4..8].copy_from_slice(&declared.to_be_bytes());
    assert!(matches!(
        KeepPayloadHeader::decode(&oversized),
        Err(KeepError::InvalidHeader)
    ));

    // A declared length past the end of the supplied bytes is truncated input.
    let mut truncated = vec![0u8; 8];
    truncated[..4].copy_from_slice(b"KBP1");
    truncated[4..8].copy_from_slice(&64u32.to_be_bytes());
    assert!(matches!(
        KeepPayloadHeader::decode(&truncated),
        Err(KeepError::InvalidHeader)
    ));
}
