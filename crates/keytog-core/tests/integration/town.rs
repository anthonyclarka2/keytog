//! Integration tests for the Town gate.

use keytog_core::attest::{self, AttestError};
use keytog_core::container::VaultId;
use keytog_core::datamodel::{DataModelError, record_cid};
use keytog_core::town::{
    ANCHOR_TYPE, Bytes, DELEGATION_TYPE, ENTRY_TYPE, MANIFEST_TYPE, MAX_ENTRY_SEQ,
    PublisherDelegation, PublisherSigningKey, SIGNATURE_TYPE, TOWN_HEAD_TYPE, TakPublicKey,
    TakSigningKey, TownAnchor, TownEntry, TownError, TownHead, TownManifest, TownSummary,
    TownTrustPin, TownVerifier, TownWriter, TownWriterSigner, ZONE, format_timestamp,
    parse_timestamp, vault_id_to_string,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const OTHER_REPOSITORY: &str = "did:plc:zyxwvutsrqponmlkjihgfedc";
const NOW: u64 = 1_793_707_200; // 2026-11-03T12:00:00Z
const NOT_BEFORE: u64 = 1_793_000_000;
const NOT_AFTER: u64 = 1_795_000_000;

fn vault() -> VaultId {
    VaultId::new([0x11; 16])
}

fn other_vault() -> VaultId {
    VaultId::new([0x22; 16])
}

fn tak() -> TakSigningKey {
    TakSigningKey::from_seed(&[1u8; 32]).expect("TAK")
}

fn publisher() -> PublisherSigningKey {
    PublisherSigningKey::from_seed(&[2u8; 32]).expect("publisher")
}

fn other_publisher() -> PublisherSigningKey {
    PublisherSigningKey::from_seed(&[3u8; 32]).expect("other publisher")
}

fn pin_for(tak: &TakSigningKey) -> TownTrustPin {
    TownTrustPin::new(REPOSITORY, vault(), &tak.did_key()).expect("pin")
}

fn other_repository_pin(tak: &TakSigningKey) -> TownTrustPin {
    TownTrustPin::new(OTHER_REPOSITORY, vault(), &tak.did_key()).expect("pin")
}

fn delegation(
    tak: &TakSigningKey,
    publisher: &PublisherSigningKey,
    not_before: u64,
    not_after: u64,
) -> PublisherDelegation {
    PublisherDelegation::new(
        vault(),
        REPOSITORY,
        &publisher.public_key(),
        not_before,
        not_after,
        tak,
    )
    .expect("delegation")
}

fn manifest(tak: &TakSigningKey, delegations: Vec<PublisherDelegation>) -> TownManifest {
    TownManifest::new(&pin_for(tak), 1, NOW, tak, delegations).expect("manifest")
}

fn genesis(manifest: &TownManifest, tak: &TakSigningKey) -> TownHead {
    TownHead::genesis(manifest, &pin_for(tak), NOW, tak).expect("genesis")
}

fn payload(text: &str) -> Value {
    json!({"$type": "dev.keytog.note", "text": text})
}

fn verify(
    manifest: &TownManifest,
    head: &TownHead,
    entries: &[&TownEntry],
    pin: &TownTrustPin,
    anchor: Option<&TownAnchor>,
) -> Result<TownSummary, TownError> {
    let mut verifier = TownVerifier::new(manifest, head, anchor, pin)?;
    for entry in entries {
        verifier.push_entry(entry)?;
    }
    verifier.finish()
}

/// Serializes a record, applies a mutation, and deserializes it again.
fn mutate<T: Serialize + DeserializeOwned>(record: &T, apply: impl FnOnce(&mut Value)) -> T {
    let mut value = serde_json::to_value(record).expect("serialize");
    apply(&mut value);
    serde_json::from_value(value).expect("deserialize")
}

fn build_chain(
    tak: &TakSigningKey,
    publisher: &PublisherSigningKey,
) -> (TownManifest, TownTrustPin, TownEntry, TownEntry, TownHead) {
    let delegation = delegation(tak, publisher, NOT_BEFORE, NOT_AFTER);
    let manifest = manifest(tak, vec![delegation]);
    let pin = pin_for(tak);
    let genesis_head = genesis(&manifest, tak);
    let mut writer =
        TownWriter::with_publisher(manifest.clone(), pin.clone(), publisher).expect("writer");
    let (entry1, head1) = writer
        .append(&genesis_head, payload("one"), NOW)
        .expect("entry 1");
    let (entry2, head2) = writer.append(&head1, payload("two"), NOW).expect("entry 2");
    (manifest, pin, entry1, entry2, head2)
}

fn high_s(signature: &[u8]) -> Vec<u8> {
    let low = p256::ecdsa::Signature::from_slice(signature).expect("signature");
    let high = p256::ecdsa::Signature::from_scalars(low.r(), -low.s()).expect("high-S");
    high.to_bytes().to_vec()
}

#[test]
fn entry_rkey_is_the_twelve_digit_sequence() {
    let tak = tak();
    let publisher = publisher();
    let (manifest, pin, entry1, entry2, head) = build_chain(&tak, &publisher);

    assert_eq!(entry1.seq(), 1);
    assert_eq!(entry1.rkey(), "000000000001");
    assert_eq!(entry1.prev(), None);
    assert_eq!(entry2.seq(), 2);
    assert_eq!(entry2.rkey(), "000000000002");
    assert_eq!(
        entry2.prev(),
        Some(entry1.record_cid().expect("cid").to_string().as_str())
    );
    assert_eq!(MAX_ENTRY_SEQ, 999_999_999_999);
    assert_eq!(format!("{MAX_ENTRY_SEQ:012}").len(), 12);

    let relocated = mutate(&entry1, |value| {
        value["rkey"] = json!("00000000001");
    });
    let mut verifier = TownVerifier::new(&manifest, &head, None, &pin).expect("verifier");
    assert!(matches!(
        verifier.push_entry(&relocated),
        Err(TownError::RkeyMismatch)
    ));
}

#[test]
fn record_cid_changes_with_signatures_and_content_cid_is_independent() {
    let tak = tak();
    let publisher = publisher();
    let (_, _, entry, _, _) = build_chain(&tak, &publisher);

    let original_cid = entry.record_cid().expect("record cid");
    let original_signature = &entry.signatures()[0];
    let original_content = entry
        .content_cid_for(original_signature, REPOSITORY)
        .expect("content cid");
    assert_eq!(original_signature.cid(), original_content.to_string());

    let extra = tak
        .sign_cid(&original_content, NOW + 1)
        .expect("extra signature");
    let with_extra = mutate(&entry, |value| {
        value["signatures"]
            .as_array_mut()
            .expect("signatures")
            .push(serde_json::to_value(&extra).expect("signature"));
    });
    assert_ne!(with_extra.record_cid().expect("cid"), original_cid);
    assert_eq!(
        with_extra
            .content_cid_for(original_signature, REPOSITORY)
            .expect("content cid"),
        original_content,
        "another signature must not change the original content CID"
    );
    assert_ne!(
        with_extra
            .content_cid_for(&extra, REPOSITORY)
            .expect("content cid"),
        original_content,
        "the new signature has its own content CID"
    );
}

#[test]
fn content_cids_bind_the_repository() {
    let tak = tak();
    let publisher = publisher();
    let (manifest, pin, entry, _, head) = build_chain(&tak, &publisher);

    let signature = &entry.signatures()[0];
    let content = entry
        .content_cid_for(signature, REPOSITORY)
        .expect("content cid");
    let other = entry
        .content_cid_for(signature, OTHER_REPOSITORY)
        .expect("content cid");
    assert_ne!(content, other);

    let other_pin = other_repository_pin(&tak);
    assert!(matches!(
        TownVerifier::new(&manifest, &head, None, &other_pin),
        Err(TownError::SignatureCidMismatch)
    ));
    let _ = pin;
}

#[test]
fn data_model_rejects_invalid_payloads() {
    let tak = tak();
    let publisher = publisher();
    let delegation = delegation(&tak, &publisher, NOT_BEFORE, NOT_AFTER);
    let manifest = manifest(&tak, vec![delegation]);
    let pin = pin_for(&tak);
    let genesis_head = genesis(&manifest, &tak);
    let mut writer = TownWriter::with_publisher(manifest, pin, &publisher).expect("writer");

    assert!(matches!(
        writer.append(
            &genesis_head,
            json!({"$type": "dev.keytog.note", "score": 1.5}),
            NOW
        ),
        Err(TownError::DataModel(DataModelError::FloatNotAllowed))
    ));
    assert!(matches!(
        writer.append(
            &genesis_head,
            json!({"$type": "dev.keytog.note", "score": 9_007_199_254_740_992u64}),
            NOW
        ),
        Err(TownError::DataModel(DataModelError::IntegerOutOfRange))
    ));
    assert!(matches!(
        writer.append(
            &genesis_head,
            json!({"$type": "dev.keytog.note", "bytes": {"$bytes": "AAEC!w=="}}),
            NOW
        ),
        Err(TownError::DataModel(DataModelError::InvalidBytes))
    ));
    assert!(matches!(
        writer.append(
            &genesis_head,
            json!({"$type": "dev.keytog.note", "link": {"$link": "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"}}),
            NOW
        ),
        Err(TownError::DataModel(DataModelError::InvalidLink))
    ));
    assert!(matches!(
        writer.append(&genesis_head, json!(["not", "an", "object"]), NOW),
        Err(TownError::PayloadNotObject)
    ));
    assert!(matches!(
        writer.append(&genesis_head, json!({"text": "no type"}), NOW),
        Err(TownError::PayloadMissingType)
    ));
    assert!(matches!(
        writer.append(
            &genesis_head,
            json!({"$type": "dev.keytog.note", "blob": {"$type": "blob"}}),
            NOW
        ),
        Err(TownError::BlobNotAllowed)
    ));
    assert!(matches!(
        writer.append(
            &genesis_head,
            json!({"$type": "dev.keytog.note", "nested": [{"$type": "blob"}]}),
            NOW
        ),
        Err(TownError::BlobNotAllowed)
    ));
}

#[test]
fn manifest_signer_must_match_the_pin() {
    let tak = tak();
    let other = TakSigningKey::from_seed(&[9u8; 32]).expect("other TAK");
    assert!(matches!(
        TownManifest::new(&pin_for(&tak), 1, NOW, &other, vec![]),
        Err(TownError::TakSignerMismatch)
    ));
    assert!(matches!(
        TownManifest::new(&pin_for(&tak), 0, NOW, &tak, vec![]),
        Err(TownError::InvalidManifestSequence)
    ));
    assert!(matches!(
        TownManifest::new(&pin_for(&tak), 2, NOW, &tak, vec![]),
        Err(TownError::InvalidManifestSequence)
    ));
}

#[test]
fn delegation_wrong_vault_scope_key_and_time_are_rejected() {
    let tak = tak();
    let publisher = publisher();

    let wrong_vault = PublisherDelegation::new(
        other_vault(),
        REPOSITORY,
        &publisher.public_key(),
        NOT_BEFORE,
        NOT_AFTER,
        &tak,
    )
    .expect("delegation");
    assert!(matches!(
        TownManifest::new(&pin_for(&tak), 1, NOW, &tak, vec![wrong_vault]),
        Err(TownError::DelegationVaultMismatch)
    ));

    let wrong_scope = mutate(
        &delegation(&tak, &publisher, NOT_BEFORE, NOT_AFTER),
        |value| {
            value["scope"] = json!("town.read");
        },
    );
    assert!(matches!(
        TownManifest::new(&pin_for(&tak), 1, NOW, &tak, vec![wrong_scope]),
        Err(TownError::DelegationScope)
    ));

    let wrong_key = mutate(
        &delegation(&tak, &publisher, NOT_BEFORE, NOT_AFTER),
        |value| {
            value["key"] = json!(other_publisher().did_key());
        },
    );
    assert!(matches!(
        TownManifest::new(&pin_for(&tak), 1, NOW, &tak, vec![wrong_key]),
        Err(TownError::SignatureCidMismatch)
    ));

    let inverted = PublisherDelegation::new(
        vault(),
        REPOSITORY,
        &publisher.public_key(),
        NOT_AFTER,
        NOT_BEFORE,
        &tak,
    );
    assert!(matches!(inverted, Err(TownError::DelegationInterval)));

    let manifest = manifest(
        &tak,
        vec![delegation(&tak, &publisher, NOT_BEFORE, NOT_AFTER)],
    );
    let pin = pin_for(&tak);
    let genesis_head = genesis(&manifest, &tak);
    let mut writer = TownWriter::with_publisher(manifest, pin, &publisher).expect("writer");
    assert!(matches!(
        writer.append(&genesis_head, payload("early"), NOT_BEFORE - 1),
        Err(TownError::DelegationNotYetValid)
    ));
    assert!(matches!(
        writer.append(&genesis_head, payload("late"), NOT_AFTER + 1),
        Err(TownError::DelegationExpired)
    ));
    assert!(
        writer
            .append(&genesis_head, payload("edge"), NOT_AFTER)
            .is_ok()
    );
}

#[test]
fn overlapping_delegations_for_different_keys_are_rejected() {
    let tak = tak();
    let first = delegation(&tak, &publisher(), NOT_BEFORE, NOT_AFTER);
    let second = delegation(&tak, &other_publisher(), NOT_BEFORE + 1, NOT_AFTER + 1);
    assert!(matches!(
        TownManifest::new(&pin_for(&tak), 1, NOW, &tak, vec![first, second]),
        Err(TownError::DelegationOverlap)
    ));

    let first = delegation(&tak, &publisher(), NOT_BEFORE, NOT_AFTER);
    let second = delegation(&tak, &publisher(), NOT_BEFORE + 1, NOT_AFTER + 1);
    assert!(
        TownManifest::new(&pin_for(&tak), 1, NOW, &tak, vec![first, second]).is_ok(),
        "same-key historical overlaps are allowed"
    );
}

#[test]
fn genesis_append_builds_the_chain_and_head() {
    let tak = tak();
    let publisher = publisher();
    let (manifest, pin, entry1, entry2, head) = build_chain(&tak, &publisher);

    let manifest_cid = manifest.record_cid().expect("manifest cid");
    assert_eq!(head.manifest_cid(), manifest_cid.to_string());
    assert_eq!(head.manifest_seq(), manifest.manifest_seq());
    assert_eq!(head.entry_seq(), 2);
    assert_eq!(
        head.entry_head(),
        Some(entry2.record_cid().expect("cid").to_string().as_str())
    );
    assert_eq!(head.signatures().len(), 1);
    assert_eq!(head.signatures()[0].key(), publisher.did_key());

    let summary = verify(&manifest, &head, &[&entry1, &entry2], &pin, None).expect("verify");
    assert_eq!(summary.vault_id, vault());
    assert_eq!(summary.manifest_seq, 1);
    assert_eq!(summary.entry_seq, 2);
    assert_eq!(summary.entry_count, 2);
    assert_eq!(
        summary.entry_head.as_deref(),
        Some(entry2.record_cid().expect("cid").to_string().as_str())
    );
    assert!(!summary.rollback_checked);
}

#[test]
fn tak_can_write_and_entries_are_immutable() {
    let tak = tak();
    let delegation = delegation(&tak, &publisher(), NOT_BEFORE, NOT_AFTER);
    let manifest = manifest(&tak, vec![delegation]);
    let pin = pin_for(&tak);
    let genesis_head = genesis(&manifest, &tak);
    let mut writer = TownWriter::with_tak(manifest.clone(), pin.clone(), &tak).expect("writer");
    let (entry1, head1) = writer
        .append(&genesis_head, payload("one"), NOW)
        .expect("entry");
    let (entry2, head2) = writer.append(&head1, payload("two"), NOW).expect("entry");

    assert_eq!(entry1.signatures()[0].key(), tak.did_key());
    assert_eq!(head2.signatures()[0].key(), tak.did_key());
    verify(&manifest, &head2, &[&entry1, &entry2], &pin, None).expect("verify");

    let mutated = mutate(&entry1, |value| {
        value["payload"]["text"] = json!("flipped");
    });
    let mut verifier = TownVerifier::new(&manifest, &head2, None, &pin).expect("verifier");
    assert!(matches!(
        verifier.push_entry(&mutated),
        Err(TownError::SignatureCidMismatch)
    ));

    let re_signed = mutate(&entry1, |value| {
        value["signatures"] = json!([]);
    });
    let mut verifier = TownVerifier::new(&manifest, &head2, None, &pin).expect("verifier");
    assert!(matches!(
        verifier.push_entry(&re_signed),
        Err(TownError::MissingSignatures)
    ));

    let pds_key = PublisherSigningKey::from_seed(&[4u8; 32]).expect("pds key");
    let issued_at = format_timestamp(NOW).expect("timestamp");
    let forged_metadata = json!({
        "$type": SIGNATURE_TYPE,
        "key": pds_key.did_key(),
        "issuedAt": issued_at,
    });
    let forged_cid = attest::content_cid(
        &serde_json::to_value(&entry1).expect("value"),
        &forged_metadata,
        REPOSITORY,
    )
    .expect("forged content cid");
    let forged = mutate(&entry1, |value| {
        value["signatures"] = json!([{
            "$type": SIGNATURE_TYPE,
            "key": pds_key.did_key(),
            "issuedAt": issued_at,
            "cid": forged_cid.to_string(),
            "signature": entry1.signatures()[0].signature(),
        }]);
    });
    let mut verifier = TownVerifier::new(&manifest, &head2, None, &pin).expect("verifier");
    assert!(matches!(
        verifier.push_entry(&forged),
        Err(TownError::UnknownSigner)
    ));
}

#[test]
fn six_attacks_are_rejected() {
    let tak = tak();
    let publisher = publisher();
    let (manifest, pin, entry1, entry2, head) = build_chain(&tak, &publisher);

    // 1. Flipped payload byte.
    let flipped = mutate(&entry1, |value| {
        value["payload"]["text"] = json!("flipped");
    });
    let mut verifier = TownVerifier::new(&manifest, &head, None, &pin).expect("verifier");
    assert!(matches!(
        verifier.push_entry(&flipped),
        Err(TownError::SignatureCidMismatch)
    ));

    // 2. Forged entry without a TAK/publisher signature.
    let unsigned = mutate(&entry1, |value| {
        value["signatures"] = json!([]);
    });
    let mut verifier = TownVerifier::new(&manifest, &head, None, &pin).expect("verifier");
    assert!(matches!(
        verifier.push_entry(&unsigned),
        Err(TownError::MissingSignatures)
    ));

    // 3. Swapped manifest/head for another vault, even with the same TAK.
    let other_delegation = PublisherDelegation::new(
        other_vault(),
        REPOSITORY,
        &publisher.public_key(),
        NOT_BEFORE,
        NOT_AFTER,
        &tak,
    )
    .expect("delegation");
    let other_pin = TownTrustPin::new(REPOSITORY, other_vault(), &tak.did_key()).expect("pin");
    let other_manifest =
        TownManifest::new(&other_pin, 1, NOW, &tak, vec![other_delegation]).expect("manifest");
    let other_head = TownHead::genesis(&other_manifest, &other_pin, NOW, &tak).expect("head");
    assert!(matches!(
        TownVerifier::new(&other_manifest, &other_head, None, &pin),
        Err(TownError::VaultMismatch)
    ));

    // 4. Deleted middle entry.
    let mut writer =
        TownWriter::with_publisher(manifest.clone(), pin.clone(), &publisher).expect("writer");
    let (entry3, head3) = writer
        .append(&head, payload("three"), NOW)
        .expect("entry 3");
    assert_eq!(entry2.seq(), 2);
    let mut verifier = TownVerifier::new(&manifest, &head3, None, &pin).expect("verifier");
    verifier.push_entry(&entry1).expect("entry 1");
    assert!(matches!(
        verifier.push_entry(&entry3),
        Err(TownError::EntrySequence {
            expected: 2,
            found: 3
        })
    ));

    // 5. Truncated head against a newer local anchor.
    let anchor = TownAnchor::new(&manifest, &head, &pin, NOW + 10, &tak).expect("anchor");
    let truncated = TownHead::genesis(&manifest, &pin, NOW, &tak).expect("head");
    assert!(matches!(
        TownVerifier::new(&manifest, &truncated, Some(&anchor), &pin),
        Err(TownError::TruncatedHead)
    ));

    // 6. Relocated rkey: the in-record binding is checked here; URI-vs-rkey is
    // the storage layer's job.
    let relocated = mutate(&entry1, |value| {
        value["rkey"] = json!("000000000009");
    });
    let mut verifier = TownVerifier::new(&manifest, &head, None, &pin).expect("verifier");
    assert!(matches!(
        verifier.push_entry(&relocated),
        Err(TownError::RkeyMismatch)
    ));
}

#[test]
fn unsorted_duplicate_and_gapped_entries_are_rejected() {
    let tak = tak();
    let publisher = publisher();
    let (manifest, pin, entry1, entry2, head) = build_chain(&tak, &publisher);

    let mut verifier = TownVerifier::new(&manifest, &head, None, &pin).expect("verifier");
    assert!(matches!(
        verifier.push_entry(&entry2),
        Err(TownError::EntrySequence {
            expected: 1,
            found: 2
        })
    ));

    let mut verifier = TownVerifier::new(&manifest, &head, None, &pin).expect("verifier");
    verifier.push_entry(&entry1).expect("entry 1");
    assert!(matches!(
        verifier.push_entry(&entry1),
        Err(TownError::EntrySequence {
            expected: 2,
            found: 1
        })
    ));
}

#[test]
fn wrong_type_zone_and_vault_are_rejected() {
    let tak = tak();
    let publisher = publisher();
    let (manifest, pin, entry1, entry2, head) = build_chain(&tak, &publisher);

    for (field, value, expected) in [
        ("$type", json!("dev.keytog.other"), "type"),
        ("zone", json!("castle"), "zone"),
        (
            "vaultId",
            json!("22222222-2222-2222-2222-222222222222"),
            "vault",
        ),
    ] {
        let mutated = mutate(&entry1, |record| {
            record[field] = value.clone();
        });
        let mut verifier = TownVerifier::new(&manifest, &head, None, &pin).expect("verifier");
        let error = verifier.push_entry(&mutated).expect_err("rejected");
        match expected {
            "type" => assert!(matches!(error, TownError::InvalidRecordType { .. })),
            "zone" => assert!(matches!(error, TownError::InvalidZone)),
            "vault" => assert!(matches!(error, TownError::VaultMismatch)),
            _ => unreachable!(),
        }
    }

    let mutated_head = mutate(&head, |record| {
        record["$type"] = json!("dev.keytog.other");
    });
    assert!(matches!(
        TownVerifier::new(&manifest, &mutated_head, None, &pin),
        Err(TownError::InvalidRecordType { .. })
    ));

    let mutated_manifest = mutate(&manifest, |record| {
        record["zone"] = json!("castle");
    });
    assert!(matches!(
        TownVerifier::new(&mutated_manifest, &head, None, &pin),
        Err(TownError::InvalidZone)
    ));

    let _ = entry2;
}

#[test]
fn head_binding_and_sequence_mismatches_are_rejected() {
    let tak = tak();
    let publisher = publisher();
    let (manifest, pin, entry1, entry2, head) = build_chain(&tak, &publisher);

    let wrong_manifest_cid = mutate(&head, |record| {
        record["manifestCid"] =
            json!("bafyreiezfiv2kquv52fyefq2eqg7fwbybo2dfkkjbrho72mwh5mm44u7zq");
    });
    assert!(matches!(
        TownVerifier::new(&manifest, &wrong_manifest_cid, None, &pin),
        Err(TownError::HeadManifestMismatch)
    ));

    let wrong_manifest_seq = mutate(&head, |record| {
        record["manifestSeq"] = json!(2);
    });
    assert!(matches!(
        TownVerifier::new(&manifest, &wrong_manifest_seq, None, &pin),
        Err(TownError::HeadManifestMismatch)
    ));

    let inconsistent = mutate(&head, |record| {
        record["entryHead"] = Value::Null;
    });
    assert!(matches!(
        TownVerifier::new(&manifest, &inconsistent, None, &pin),
        Err(TownError::EntryHeadMismatch)
    ));

    let entry1_cid = entry1.record_cid().expect("cid").to_string();
    let early_head =
        TownHead::for_manifest(&manifest, &pin, Some(&entry1_cid), entry1.seq(), NOW, &tak)
            .expect("early head");
    let mut verifier = TownVerifier::new(&manifest, &early_head, None, &pin).expect("verifier");
    verifier.push_entry(&entry1).expect("entry 1");
    verifier.finish().expect("one-entry head is consistent");

    let mut verifier = TownVerifier::new(&manifest, &early_head, None, &pin).expect("verifier");
    verifier.push_entry(&entry1).expect("entry 1");
    assert!(matches!(
        verifier.push_entry(&entry2),
        Err(TownError::HeadEntryMismatch)
    ));

    let verifier = TownVerifier::new(&manifest, &head, None, &pin).expect("verifier");
    assert!(matches!(
        verifier.finish(),
        Err(TownError::HeadEntryMismatch)
    ));
}

#[test]
fn anchors_are_signed_and_ancestors_are_accepted() {
    let tak = tak();
    let publisher = publisher();
    let delegation = delegation(&tak, &publisher, NOT_BEFORE, NOT_AFTER);
    let manifest = manifest(&tak, vec![delegation]);
    let pin = pin_for(&tak);
    let genesis_head = genesis(&manifest, &tak);
    let mut writer =
        TownWriter::with_publisher(manifest.clone(), pin.clone(), &publisher).expect("writer");
    let (entry1, head1) = writer
        .append(&genesis_head, payload("one"), NOW)
        .expect("entry 1");
    let (entry2, head2) = writer.append(&head1, payload("two"), NOW).expect("entry 2");

    let anchor = TownAnchor::new(&manifest, &head1, &pin, NOW + 10, &tak).expect("anchor");
    assert_eq!(anchor.entry_seq(), 1);
    assert_eq!(anchor.manifest_seq(), 1);
    assert_eq!(anchor.anchored_at(), NOW + 10);
    assert_eq!(anchor.signatures()[0].key(), tak.did_key());

    let summary = verify(&manifest, &head2, &[&entry1, &entry2], &pin, Some(&anchor))
        .expect("ancestor anchor verifies");
    assert!(summary.rollback_checked);

    let tampered = mutate(&anchor, |record| {
        record["signatures"][0]["signature"] = json!({"$bytes": "AAAA"});
    });
    assert!(matches!(
        TownVerifier::new(&manifest, &head2, Some(&tampered), &pin),
        Err(TownError::Attest(_))
    ));

    let wrong_vault = mutate(&anchor, |record| {
        record["vaultId"] = json!("22222222-2222-2222-2222-222222222222");
    });
    assert!(matches!(
        TownVerifier::new(&manifest, &head2, Some(&wrong_vault), &pin),
        Err(TownError::AnchorVaultMismatch)
    ));

    let wrong_entry = mutate(&anchor, |record| {
        record["entrySeq"] = json!(2);
        record["entryHead"] = json!(entry1.record_cid().expect("cid").to_string());
    });
    assert!(matches!(
        TownVerifier::new(&manifest, &head2, Some(&wrong_entry), &pin),
        Err(TownError::AnchorEquivocation)
    ));

    // A valid anchor for a different entry at the same sequence is rejected
    // when that entry is pushed.
    let mut alt_writer =
        TownWriter::with_publisher(manifest.clone(), pin.clone(), &publisher).expect("writer");
    let (alt_entry1, alt_head1) = alt_writer
        .append(&genesis_head, payload("alternate"), NOW)
        .expect("alternate entry 1");
    let (_, alt_head2) = alt_writer
        .append(&alt_head1, payload("alternate two"), NOW)
        .expect("alternate entry 2");
    let mut verifier =
        TownVerifier::new(&manifest, &alt_head2, Some(&anchor), &pin).expect("verifier");
    assert!(matches!(
        verifier.push_entry(&alt_entry1),
        Err(TownError::AnchorEntryMismatch)
    ));

    let ahead = mutate(&anchor, |record| {
        record["entrySeq"] = json!(3);
        record["entryHead"] = json!(entry2.record_cid().expect("cid").to_string());
    });
    assert!(matches!(
        TownVerifier::new(&manifest, &head2, Some(&ahead), &pin),
        Err(TownError::TruncatedHead)
    ));
}

#[test]
fn anchor_monotonicity_rejects_rollback_and_equivocation() {
    let tak = tak();
    let publisher = publisher();
    let delegation = delegation(&tak, &publisher, NOT_BEFORE, NOT_AFTER);
    let manifest = manifest(&tak, vec![delegation]);
    let pin = pin_for(&tak);
    let genesis_head = genesis(&manifest, &tak);
    let mut writer =
        TownWriter::with_publisher(manifest.clone(), pin.clone(), &publisher).expect("writer");
    let (entry1, head1) = writer
        .append(&genesis_head, payload("one"), NOW)
        .expect("entry 1");
    let (_, head2) = writer.append(&head1, payload("two"), NOW).expect("entry 2");

    let anchor1 = TownAnchor::new(&manifest, &head1, &pin, NOW + 1, &tak).expect("anchor 1");
    let anchor2 = TownAnchor::new(&manifest, &head2, &pin, NOW + 2, &tak).expect("anchor 2");

    anchor2.check_monotonic(&anchor1).expect("newer anchor");
    assert!(matches!(
        anchor1.check_monotonic(&anchor2),
        Err(TownError::AnchorRollback)
    ));

    let equal_seq_other_cid = mutate(&anchor1, |record| {
        record["entryHead"] = json!(entry1.record_cid().expect("cid").to_string());
        record["entrySeq"] = json!(1);
        record["manifestCid"] =
            json!("bafyreiezfiv2kquv52fyefq2eqg7fwbybo2dfkkjbrho72mwh5mm44u7zq");
    });
    assert!(matches!(
        equal_seq_other_cid.check_monotonic(&anchor1),
        Err(TownError::AnchorEquivocation)
    ));
}

#[test]
fn high_s_signatures_are_rejected() {
    let tak = tak();
    let publisher = publisher();
    let (manifest, pin, entry1, _, head) = build_chain(&tak, &publisher);

    let signature = entry1.signatures()[0].signature_bytes();
    let high = high_s(signature);
    let tampered = mutate(&entry1, |record| {
        record["signatures"][0]["signature"] =
            serde_json::to_value(Bytes::new(high)).expect("bytes");
    });
    let mut verifier = TownVerifier::new(&manifest, &head, None, &pin).expect("verifier");
    assert!(matches!(
        verifier.push_entry(&tampered),
        Err(TownError::Attest(AttestError::HighS))
    ));
}

#[test]
fn wrong_cid_repository_and_key_are_rejected() {
    let tak = tak();
    let publisher = publisher();
    let (manifest, pin, entry1, _, head) = build_chain(&tak, &publisher);

    let wrong_cid = mutate(&entry1, |record| {
        record["signatures"][0]["cid"] =
            json!("bafyreiezfiv2kquv52fyefq2eqg7fwbybo2dfkkjbrho72mwh5mm44u7zq");
    });
    let mut verifier = TownVerifier::new(&manifest, &head, None, &pin).expect("verifier");
    assert!(matches!(
        verifier.push_entry(&wrong_cid),
        Err(TownError::SignatureCidMismatch)
    ));

    let issued_at = format_timestamp(NOW).expect("timestamp");
    let wrong_key_metadata = json!({
        "$type": SIGNATURE_TYPE,
        "key": other_publisher().did_key(),
        "issuedAt": issued_at,
    });
    let wrong_key_cid = attest::content_cid(
        &serde_json::to_value(&entry1).expect("value"),
        &wrong_key_metadata,
        REPOSITORY,
    )
    .expect("content cid");
    let wrong_key = mutate(&entry1, |record| {
        record["signatures"][0]["key"] = json!(other_publisher().did_key());
        record["signatures"][0]["issuedAt"] = json!(issued_at);
        record["signatures"][0]["cid"] = json!(wrong_key_cid.to_string());
    });
    let mut verifier = TownVerifier::new(&manifest, &head, None, &pin).expect("verifier");
    assert!(matches!(
        verifier.push_entry(&wrong_key),
        Err(TownError::UnknownSigner)
    ));

    let other_pin =
        TownTrustPin::new(REPOSITORY, vault(), &other_publisher().did_key()).expect("pin");
    assert!(matches!(
        TownVerifier::new(&manifest, &head, None, &other_pin),
        Err(TownError::TakSignerMismatch)
    ));
}

#[test]
fn rfc6979_a25_vector_is_enforced_at_the_town_boundary() {
    let public_key = hex::decode(concat!(
        "04",
        "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6",
        "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299"
    ))
    .expect("public key");
    let high_s = hex::decode(concat!(
        "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
        "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"
    ))
    .expect("high-S");
    let low_s = hex::decode(concat!(
        "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
        "0834E36AD29A83BF2BC9385E491D6099C8FDF9D1ED67AA7EA5F51F93782857A9"
    ))
    .expect("low-S");

    let compressed = [0x03u8]
        .iter()
        .chain(&public_key[1..33])
        .copied()
        .collect::<Vec<_>>();
    let compressed: [u8; 33] = compressed.try_into().expect("compressed");
    let key = TakPublicKey::from_sec1_compressed(&compressed).expect("key");
    key.verify_low_s(b"sample", &low_s).expect("low-S verifies");
    assert!(matches!(
        key.verify_low_s(b"sample", &high_s),
        Err(TownError::Attest(AttestError::HighS))
    ));
}

#[test]
fn canonical_timestamps_are_exact() {
    assert_eq!(
        format_timestamp(1_700_000_000).expect("format"),
        "2023-11-14T22:13:20.000Z"
    );
    assert_eq!(
        parse_timestamp("2023-11-14T22:13:20.000Z").expect("parse"),
        1_700_000_000
    );
    for text in [
        "2023-11-14T22:13:20Z",
        "2023-11-14T22:13:20.00Z",
        "2023-11-14T22:13:20.0000Z",
        "2023-11-14T22:13:20.000+00:00",
    ] {
        assert!(matches!(
            parse_timestamp(text),
            Err(TownError::InvalidTimestamp)
        ));
    }

    let tak = tak();
    let publisher = publisher();
    let (manifest, pin, entry1, entry2, head) = build_chain(&tak, &publisher);
    assert_eq!(entry1.created_at(), "2026-11-03T12:00:00.000Z");
    assert_eq!(
        entry1.signatures()[0].issued_at(),
        "2026-11-03T12:00:00.000Z"
    );

    let bad_timestamp = mutate(&entry1, |record| {
        record["createdAt"] = json!("2026-11-03T12:00:00Z");
    });
    let mut verifier = TownVerifier::new(&manifest, &head, None, &pin).expect("verifier");
    assert!(matches!(
        verifier.push_entry(&bad_timestamp),
        Err(TownError::InvalidTimestamp)
    ));
    let _ = entry2;
}

#[test]
fn trust_pin_rejects_bad_did_keys_and_redacts_secrets() {
    let tak = tak();
    let pin = pin_for(&tak);
    assert_eq!(pin.repository_did(), REPOSITORY);
    assert_eq!(pin.vault_id(), vault());
    assert_eq!(pin.vault_id_text(), "11111111-1111-1111-1111-111111111111");
    assert_eq!(pin.tak_did_key(), tak.did_key());
    assert_eq!(
        pin.tak_public_key().to_sec1_compressed(),
        tak.public_key().to_sec1_compressed()
    );

    assert!(matches!(
        TownTrustPin::new(REPOSITORY, vault(), "did:key:not-a-key"),
        Err(TownError::InvalidDidKey)
    ));
    assert!(matches!(
        TownTrustPin::new("", vault(), &tak.did_key()),
        Err(TownError::InvalidRepositoryDid)
    ));

    let publisher = publisher();
    assert!(!format!("{tak:?}").contains(&hex::encode([1u8; 32])));
    assert!(!format!("{publisher:?}").contains(&hex::encode([2u8; 32])));
    assert_eq!(format!("{tak}"), "[REDACTED]");
    assert_eq!(format!("{publisher}"), "[REDACTED]");
}

#[test]
fn publisher_revocation_and_expiry_block_new_writes_but_not_history() {
    let tak = tak();
    let publisher = publisher();
    let first_delegation = delegation(&tak, &publisher, NOT_BEFORE, NOT_AFTER);
    let base_manifest = manifest(&tak, vec![first_delegation.clone()]);
    let pin = pin_for(&tak);
    let genesis_head = genesis(&base_manifest, &tak);
    let mut writer =
        TownWriter::with_publisher(base_manifest.clone(), pin.clone(), &publisher).expect("writer");
    let (entry1, head1) = writer
        .append(&genesis_head, payload("one"), NOW)
        .expect("entry 1");

    assert!(first_delegation.covers(NOW));
    assert!(first_delegation.is_active_at(NOW));

    let revocation = PublisherDelegation::revocation(
        vault(),
        REPOSITORY,
        &publisher.public_key(),
        NOT_BEFORE,
        NOT_AFTER,
        NOW + 10,
        &tak,
    )
    .expect("revocation");
    let revised = base_manifest
        .revise(&pin, NOW + 10, &tak, vec![revocation])
        .expect("revise");
    assert_eq!(revised.manifest_seq(), 2);
    assert_eq!(revised.publisher_delegations().len(), 2);
    assert_eq!(
        revised.publisher_delegations()[0]
            .record_cid()
            .expect("cid"),
        first_delegation.record_cid().expect("cid"),
        "history is retained"
    );

    let revoked_pin = pin_for(&tak);
    let revised_head = TownHead::for_manifest(
        &revised,
        &revoked_pin,
        head1.entry_head(),
        head1.entry_seq(),
        NOW + 10,
        &tak,
    )
    .expect("reissued head");
    let mut revoked_writer =
        TownWriter::with_publisher(revised.clone(), revoked_pin.clone(), &publisher)
            .expect("writer");
    assert!(matches!(
        revoked_writer.append(&revised_head, payload("blocked"), NOW + 10),
        Err(TownError::DelegationRevoked)
    ));

    // Historical signature at NOW remains valid under the revised manifest.
    let mut tak_writer =
        TownWriter::with_tak(revised.clone(), revoked_pin.clone(), &tak).expect("writer");
    let (entry2, head2) = tak_writer
        .append(&revised_head, payload("two"), NOW + 10)
        .expect("TAK entry");
    let mut verifier = TownVerifier::new(&revised, &head2, None, &revoked_pin).expect("verifier");
    verifier
        .push_entry(&entry1)
        .expect("historical publisher entry");
    verifier.push_entry(&entry2).expect("TAK entry");
    verifier.finish().expect("verify");

    // Expiry blocks new writes but not a signature inside the old window.
    let expired_manifest = manifest(
        &tak,
        vec![delegation(&tak, &publisher, NOT_BEFORE, NOW + 5)],
    );
    let expired_pin = pin_for(&tak);
    let expired_genesis = genesis(&expired_manifest, &tak);
    let mut expired_writer =
        TownWriter::with_publisher(expired_manifest, expired_pin, &publisher).expect("writer");
    assert!(matches!(
        expired_writer.append(&expired_genesis, payload("expired"), NOW + 6),
        Err(TownError::DelegationExpired)
    ));
}

#[test]
fn manifest_revision_appends_history_and_increments() {
    let tak = tak();
    let first = delegation(&tak, &publisher(), NOT_BEFORE, NOT_AFTER);
    let second = delegation(&tak, &other_publisher(), NOT_AFTER + 1, NOT_AFTER + 100);
    let pin = pin_for(&tak);
    let manifest = TownManifest::new(&pin, 1, NOW, &tak, vec![first]).expect("manifest");
    let revised = manifest
        .revise(&pin, NOW + 1, &tak, vec![second])
        .expect("revise");
    assert_eq!(revised.manifest_seq(), 2);
    assert_eq!(revised.publisher_delegations().len(), 2);
    let revised_again = revised.revise(&pin, NOW + 2, &tak, vec![]).expect("revise");
    assert_eq!(revised_again.manifest_seq(), 3);

    let other_tak = TakSigningKey::from_seed(&[9u8; 32]).expect("other");
    assert!(matches!(
        manifest.revise(&pin, NOW + 1, &other_tak, vec![]),
        Err(TownError::TakSignerMismatch)
    ));
}

#[test]
fn head_reissue_binds_a_revised_manifest_and_preserves_the_entry_head() {
    let tak = tak();
    let publisher = publisher();
    let delegation = delegation(&tak, &publisher, NOT_BEFORE, NOT_AFTER);
    let manifest = manifest(&tak, vec![delegation]);
    let pin = pin_for(&tak);
    let genesis_head = genesis(&manifest, &tak);
    let mut writer =
        TownWriter::with_publisher(manifest.clone(), pin.clone(), &publisher).expect("writer");
    let (entry1, head1) = writer
        .append(&genesis_head, payload("one"), NOW)
        .expect("entry");

    let revised = manifest
        .revise(&pin, NOW + 1, &tak, vec![])
        .expect("revise");
    let reissued = TownHead::for_manifest(
        &revised,
        &pin,
        head1.entry_head(),
        head1.entry_seq(),
        NOW + 1,
        &tak,
    )
    .expect("reissue");

    assert_eq!(reissued.entry_seq(), head1.entry_seq());
    assert_eq!(reissued.entry_head(), head1.entry_head());
    assert_eq!(
        reissued.manifest_cid(),
        revised.record_cid().expect("cid").to_string()
    );
    assert_eq!(reissued.manifest_seq(), revised.manifest_seq());
    assert_eq!(reissued.signatures()[0].key(), tak.did_key());

    let mut verifier = TownVerifier::new(&revised, &reissued, None, &pin).expect("verifier");
    verifier.push_entry(&entry1).expect("entry");
    verifier.finish().expect("finish");

    let genesis_reissue =
        TownHead::for_manifest(&revised, &pin, None, 0, NOW + 1, &tak).expect("genesis");
    assert_eq!(genesis_reissue.entry_head(), None);
    assert!(matches!(
        TownHead::for_manifest(&revised, &pin, None, 1, NOW + 1, &tak),
        Err(TownError::EntryHeadMismatch)
    ));
    assert!(matches!(
        TownHead::for_manifest(&revised, &pin, head1.entry_head(), 0, NOW + 1, &tak),
        Err(TownError::EntryHeadMismatch)
    ));

    let other_tak = TakSigningKey::from_seed(&[9u8; 32]).expect("other");
    assert!(matches!(
        TownHead::for_manifest(
            &revised,
            &pin,
            head1.entry_head(),
            head1.entry_seq(),
            NOW + 1,
            &other_tak
        ),
        Err(TownError::TakSignerMismatch)
    ));
}

#[test]
fn sequence_overflow_is_rejected() {
    let tak = tak();
    let publisher = publisher();
    let delegation = delegation(&tak, &publisher, NOT_BEFORE, NOT_AFTER);
    let manifest = manifest(&tak, vec![delegation]);
    let pin = pin_for(&tak);
    let genesis_head = genesis(&manifest, &tak);
    let full_head = TownHead::for_manifest(
        &manifest,
        &pin,
        Some(&genesis_head.record_cid().expect("cid").to_string()),
        MAX_ENTRY_SEQ,
        NOW,
        &tak,
    )
    .expect("full head");
    let mut writer = TownWriter::with_publisher(manifest, pin, &publisher).expect("writer");
    assert!(matches!(
        writer.append(&full_head, payload("overflow"), NOW),
        Err(TownError::EntrySequenceOverflow { seq }) if seq == MAX_ENTRY_SEQ + 1
    ));
}

#[test]
fn town_vectors_match_the_reference_implementation() {
    let file: Value =
        serde_json::from_str(include_str!("../vectors/town_vectors.json")).expect("vectors");
    let repository = file["repository"].as_str().expect("repository");

    for record in file["records"].as_array().expect("records") {
        let name = record["name"].as_str().expect("name");
        let value = &record["record"];
        let cid = record_cid(value).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(
            cid.to_string(),
            record["recordCid"].as_str().expect("cid"),
            "{name}"
        );

        for content in record["contentCids"].as_array().expect("content cids") {
            let metadata = json!({
                "$type": SIGNATURE_TYPE,
                "key": content["key"],
                "issuedAt": content["issuedAt"],
            });
            let computed = attest::content_cid(value, &metadata, repository)
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(
                computed.to_string(),
                content["cid"].as_str().expect("cid"),
                "{name} content CID"
            );
        }
        for content in record["otherRepositoryContentCids"]
            .as_array()
            .expect("other repository content cids")
        {
            let metadata = json!({
                "$type": SIGNATURE_TYPE,
                "key": content["key"],
                "issuedAt": content["issuedAt"],
            });
            let computed = attest::content_cid(
                value,
                &metadata,
                file["otherRepository"].as_str().expect("repository"),
            )
            .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(
                computed.to_string(),
                content["cid"].as_str().expect("cid"),
                "{name} other-repository content CID"
            );
        }
    }

    let vector = &file["signatureVector"];
    let record = &vector["record"];
    let metadata = &vector["metadata"];
    let content = attest::content_cid(
        record,
        metadata,
        vector["repository"].as_str().expect("repository"),
    )
    .expect("content cid");
    assert_eq!(
        content.to_string(),
        vector["contentCid"].as_str().expect("cid")
    );

    let public_key = hex::decode(
        vector["publicKeyCompressedHex"]
            .as_str()
            .expect("public key"),
    )
    .expect("hex");
    let signature = hex::decode(vector["signatureHex"].as_str().expect("signature")).expect("hex");
    attest::verify_low_s(&public_key, content.to_bytes().as_slice(), &signature)
        .expect("vector signature verifies");
    assert!(matches!(
        attest::verify_low_s(
            &public_key,
            content.to_bytes().as_slice(),
            &high_s(&signature)
        ),
        Err(AttestError::HighS)
    ));

    let did_key = vector["didKey"].as_str().expect("did:key");
    let key = TakPublicKey::from_did_key(did_key).expect("did:key");
    assert_eq!(key.to_sec1_compressed().as_slice(), public_key.as_slice());
}

#[test]
fn did_key_known_answers_and_round_trips() {
    let w3c = "did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169";
    let key = TakPublicKey::from_did_key(w3c).expect("W3C did:key");
    assert_eq!(
        hex::encode(key.to_sec1_compressed()),
        "037f235830dd3defa722ef1aa249d6a0ddbba4f990b0817538933f573640653542"
    );
    assert_eq!(key.did_key(), w3c);

    let generated = tak().public_key();
    let decoded = TakPublicKey::from_did_key(generated.did_key()).expect("round trip");
    assert_eq!(decoded.to_sec1_compressed(), generated.to_sec1_compressed());

    let wrong_codec = {
        let mut bytes = Vec::from(unsigned_varint::encode::u16(
            0x1201,
            &mut unsigned_varint::encode::u16_buffer(),
        ));
        bytes.extend_from_slice(&generated.to_sec1_compressed());
        format!(
            "did:key:{}",
            multibase::encode(multibase::Base::Base58Btc, bytes)
        )
    };
    assert!(matches!(
        TakPublicKey::from_did_key(&wrong_codec),
        Err(TownError::InvalidDidKey)
    ));

    let wrong_length = {
        let mut bytes = Vec::from(unsigned_varint::encode::u16(
            0x1200,
            &mut unsigned_varint::encode::u16_buffer(),
        ));
        bytes.extend_from_slice(&generated.to_sec1_compressed()[..32]);
        format!(
            "did:key:{}",
            multibase::encode(multibase::Base::Base58Btc, bytes)
        )
    };
    assert!(matches!(
        TakPublicKey::from_did_key(&wrong_length),
        Err(TownError::InvalidDidKey)
    ));

    let invalid_point = {
        let mut invalid = None;
        for byte in 0u8..=255 {
            let mut sec1 = [0u8; 33];
            sec1[0] = 0x02;
            sec1[1..].fill(byte);
            if TakPublicKey::from_sec1_compressed(&sec1).is_err() {
                invalid = Some(sec1);
                break;
            }
        }
        let sec1 = invalid.expect("an invalid compressed point");
        let mut bytes = Vec::from(unsigned_varint::encode::u16(
            0x1200,
            &mut unsigned_varint::encode::u16_buffer(),
        ));
        bytes.extend_from_slice(&sec1);
        format!(
            "did:key:{}",
            multibase::encode(multibase::Base::Base58Btc, bytes)
        )
    };
    assert!(matches!(
        TakPublicKey::from_did_key(&invalid_point),
        Err(TownError::InvalidPublicKey)
    ));
}

#[test]
fn content_cid_helper_matches_the_entry_method() {
    let tak = tak();
    let publisher = publisher();
    let (_, _, entry, _, _) = build_chain(&tak, &publisher);
    let signature = &entry.signatures()[0];
    let from_entry = entry
        .content_cid_for(signature, REPOSITORY)
        .expect("entry content cid");
    let from_attest = attest::content_cid(
        &serde_json::to_value(&entry).expect("value"),
        &json!({
            "$type": SIGNATURE_TYPE,
            "key": signature.key(),
            "issuedAt": signature.issued_at(),
        }),
        REPOSITORY,
    )
    .expect("attest content cid");
    assert_eq!(from_entry, from_attest);
}

#[test]
fn record_types_and_constants_are_frozen() {
    assert_eq!(ENTRY_TYPE, "dev.keytog.entry");
    assert_eq!(MANIFEST_TYPE, "dev.keytog.manifest");
    assert_eq!(TOWN_HEAD_TYPE, "dev.keytog.townHead");
    assert_eq!(DELEGATION_TYPE, "dev.keytog.publisherDelegation");
    assert_eq!(ANCHOR_TYPE, "dev.keytog.anchor");
    assert_eq!(SIGNATURE_TYPE, "dev.keytog.signature");
    assert_eq!(ZONE, "town");

    let tak = tak();
    let publisher = publisher();
    let (manifest, pin, entry1, _, head) = build_chain(&tak, &publisher);
    assert_eq!(manifest.record_type(), MANIFEST_TYPE);
    assert_eq!(head.record_type(), TOWN_HEAD_TYPE);
    assert_eq!(entry1.record_type(), ENTRY_TYPE);
    assert_eq!(entry1.signatures()[0].record_type(), SIGNATURE_TYPE);
    assert_eq!(
        manifest.publisher_delegations()[0].record_type(),
        DELEGATION_TYPE
    );
    assert_eq!(vault_id_to_string(pin.vault_id()), pin.vault_id_text());
}

#[test]
fn writer_signer_role_is_checked() {
    let tak = tak();
    let publisher = publisher();
    let delegation = delegation(&tak, &publisher, NOT_BEFORE, NOT_AFTER);
    let manifest = manifest(&tak, vec![delegation]);
    let pin = pin_for(&tak);
    assert!(matches!(
        TownWriter::with_publisher(manifest.clone(), pin.clone(), &other_publisher()),
        Err(TownError::PublisherNotDelegated)
    ));

    let other_tak = TakSigningKey::from_seed(&[9u8; 32]).expect("other");
    assert!(matches!(
        TownWriter::with_tak(manifest, pin, &other_tak),
        Err(TownError::TakSignerMismatch)
    ));

    let signer = TownWriterSigner::Tak(&tak);
    assert_eq!(signer.did_key(), tak.did_key());
}

#[test]
fn writer_rejects_forged_previous_heads_and_reused_heads() {
    let tak = tak();
    let publisher = publisher();
    let delegation = delegation(&tak, &publisher, NOT_BEFORE, NOT_AFTER);
    let manifest = manifest(&tak, vec![delegation]);
    let pin = pin_for(&tak);
    let genesis_head = genesis(&manifest, &tak);
    let mut writer = TownWriter::with_publisher(manifest, pin, &publisher).expect("writer");

    let forged = mutate(&genesis_head, |record| {
        record["entryHead"] = json!("bafyreiezfiv2kquv52fyefq2eqg7fwbybo2dfkkjbrho72mwh5mm44u7zq");
        record["entrySeq"] = json!(1);
    });
    assert!(writer.append(&forged, payload("forged"), NOW).is_err());

    let (_, head1) = writer
        .append(&genesis_head, payload("one"), NOW)
        .expect("entry one");
    assert!(matches!(
        writer.append(&genesis_head, payload("fork"), NOW),
        Err(TownError::WriterFork)
    ));
    writer
        .append(&head1, payload("two"), NOW)
        .expect("entry two");
}
