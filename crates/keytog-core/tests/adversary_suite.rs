//! SPEC §17.1 Seam 1 adversary-suite tests and §17.3 negative checks.
//!
//! These tests exercise the pure [`keytog_core::adversary::analyze_view`]
//! analyzer over synthetic attacker views. They never perform I/O, never
//! decrypt, and never use OS entropy for an assertion: every byte is a fixed
//! literal or a deterministic fixture.

use keytog_core::adversary::{
    AdversaryError, AdversaryInspector, AttackerView, BlobInput, Countermeasures, analyze_view,
};
use keytog_core::castle::DeviceSigningKey;
use keytog_core::container::{
    ContainerError, ObjectContext, ObjectId, VaultId, ZoneId, open_object, seal_object,
};
use keytog_core::keys::{ObjectDek, RootSeed};
use keytog_core::shamir::{self, ShamirError};
use serde_json::json;

fn blob<'a>(bytes: &'a [u8], cid: &'a str) -> BlobInput<'a> {
    BlobInput::new(bytes, cid)
}

fn base_view<'a>(blobs: Vec<BlobInput<'a>>) -> AttackerView<'a> {
    AttackerView {
        blobs,
        records: Vec::new(),
        firehose_commit_times_ms: vec![1_000, 1_137, 1_558, 1_791, 2_602],
        repo_car_bytes: None,
        did_document: Some(json!({"id": "did:plc:abcdefghijklmnopqrstuvwx"})),
        local_anchors_present: true,
    }
}

fn signature(record_type: &str) -> serde_json::Value {
    json!({
        "$type": record_type,
        "key": "did:key:zExample",
        "cid": "bafkreiexample",
        "signature": {"$bytes": "AAEC"},
    })
}

fn keep_head() -> serde_json::Value {
    json!({
        "$type": "dev.keytog.keepHead",
        "vaultId": "vault",
        "zone": "keep",
        "headSeq": 1,
        "epoch": 1,
        "devices": [{
            "deviceId": "aeaqcaibaeaqcaibaeaqcaibae",
            "signingKey": "did:key:zExample",
            "wrapKey": {"$bytes": "AAEC"},
            "addedAtSeq": 1,
        }],
        "signatures": [signature("dev.keytog.keepSignature")],
    })
}

fn keep_index(epoch: u64) -> serde_json::Value {
    json!({
        "$type": "dev.keytog.keepIndex",
        "vaultId": "vault",
        "zone": "keep",
        "indexSeq": 1,
        "epoch": epoch,
        "blobs": [{"$type": "blob", "ref": {"$link": "bafkreiblob"}, "mimeType": "application/octet-stream", "size": 1048576}],
        "signatures": [signature("dev.keytog.keepSignature")],
    })
}

fn keep_device_envelope(epoch: u64) -> serde_json::Value {
    json!({
        "$type": "dev.keytog.kenvelope",
        "vaultId": "vault",
        "zone": "keep",
        "deviceId": "aeaqcaibaeaqcaibaeaqcaibae",
        "epoch": epoch,
        "signatures": [signature("dev.keytog.keepSignature")],
    })
}

fn kitem(epoch: u64, blob_count: usize) -> serde_json::Value {
    let blobs: Vec<serde_json::Value> = (0..blob_count)
        .map(|index| {
            json!({
                "$type": "blob",
                "ref": {"$link": format!("bafkreiblob{index}")},
                "mimeType": "application/octet-stream",
                "size": 1048576,
            })
        })
        .collect();
    json!({
        "$type": "dev.keytog.kitem",
        "vaultId": "vault",
        "zone": "keep",
        "epoch": epoch,
        "blobs": blobs,
        "signatures": [signature("dev.keytog.keepSignature")],
    })
}

fn citem(epoch: u64, blob_count: usize) -> serde_json::Value {
    let blobs: Vec<serde_json::Value> = (0..blob_count)
        .map(|index| {
            json!({
                "$type": "blob",
                "ref": {"$link": format!("bafkreicblob{index}")},
                "mimeType": "application/octet-stream",
                "size": 1048576,
            })
        })
        .collect();
    json!({
        "$type": "dev.keytog.citem",
        "vaultId": "vault",
        "zone": "castle",
        "epoch": epoch,
        "blobs": blobs,
        "signatures": [signature("dev.keytog.castleSignature")],
    })
}

#[test]
fn clean_view_reports_the_spec_baseline() {
    let opaque = b"\x91\x92\x93\x94 opaque sealed bytes \x00\x01";
    let view = base_view(vec![blob(opaque, "bafkreiclean")]);
    let report = analyze_view(&view, &[b"top secret"]).expect("analysis");

    assert_eq!(report.plaintext_bytes_recovered, 0);
    assert_eq!(report.exact_sizes_recovered, 0);
    assert_eq!(report.equality_classes_found, 0);
    assert_eq!(report.mime_label_leaks, 0);
    assert_eq!(report.distinct_count_buckets, 0);
    assert_eq!(report.non_power_of_two_object_counts, 0);
    assert_eq!(report.plaintext_private_timestamps, 0);
    assert!(report.timestamps_jittered);
    assert_eq!(report.signature_failures_detected, 0);
    assert_eq!(report.audit_failures_detected, 0);
}

#[test]
fn known_plaintext_in_a_blob_and_the_repo_car_is_counted() {
    let leaked = b"prefix top secret suffix";
    let car = b"{\"payload\":\"top secret in a car\"}";
    let mut view = base_view(vec![blob(leaked, "bafkreileak")]);
    view.repo_car_bytes = Some(car);
    let report = analyze_view(&view, &[b"top secret"]).expect("analysis");

    // Two 10-byte occurrences: one in the blob and one in the CAR bytes.
    assert_eq!(report.plaintext_bytes_recovered, 20);
}

#[test]
fn orphaned_private_blob_timestamp_is_counted_even_without_a_record() {
    let orphan = b"2026-11-27T12:34:56Z orphaned private ciphertext";
    let view = base_view(vec![BlobInput::new(orphan, "bafkreiorphan").with_private()]);
    let report = analyze_view(&view, &[]).expect("analysis");

    assert_eq!(report.plaintext_private_timestamps, 1);
}

#[test]
fn duplicate_blobs_report_one_equality_class() {
    let same = b"identical ciphertext fixture";
    let different = b"different ciphertext fixture";
    let view = base_view(vec![
        blob(same, "bafkrei-1"),
        blob(same, "bafkrei-2"),
        blob(different, "bafkrei-3"),
    ]);
    let report = analyze_view(&view, &[]).expect("analysis");

    assert_eq!(report.equality_classes_found, 1);
}

#[test]
fn count_buckets_and_non_power_of_two_objects_come_from_record_metadata() {
    let view = AttackerView {
        blobs: vec![blob(b"opaque", "bafkreicounts")],
        records: vec![citem(1, 1), citem(1, 3), kitem(1, 2), kitem(1, 4)],
        firehose_commit_times_ms: vec![1_000, 1_137, 1_558],
        repo_car_bytes: None,
        did_document: None,
        local_anchors_present: false,
    };
    let report = analyze_view(&view, &[]).expect("analysis");

    assert_eq!(report.distinct_count_buckets, 4);
    assert_eq!(report.non_power_of_two_object_counts, 1);
}

#[test]
fn plaintext_private_timestamps_ignore_town_and_count_castle_keep_fields() {
    let view = AttackerView {
        blobs: vec![blob(
            b"payload {\"logicalCreatedAt\":\"2027-01-01T00:00:00.000Z\"}",
            "bafkreitimestamps",
        )],
        records: vec![
            json!({
                "$type": "dev.keytog.entry",
                "createdAt": "2027-01-01T00:00:00.000Z",
                "payload": {"issuedAt": "2027-01-01T00:00:00.000Z"},
            }),
            json!({
                "$type": "dev.keytog.kitem",
                "createdAt": "2027-01-01T00:00:00.000Z",
                "note": "2027-01-02T03:04:05.000Z",
                "blobs": [{
                    "$type": "blob",
                    "ref": {"$link": "bafkreitimestamps"},
                    "mimeType": "application/octet-stream",
                    "size": 1048576,
                }],
            }),
            json!({
                "$type": "dev.keytog.citem",
                "nested": {"issuedAt": "2027-01-03T03:04:05.000Z"},
            }),
            keep_head(),
            keep_index(1),
            keep_device_envelope(1),
        ],
        firehose_commit_times_ms: vec![1_000, 1_137, 1_558],
        repo_car_bytes: None,
        did_document: None,
        local_anchors_present: false,
    };
    let report = analyze_view(&view, &[]).expect("analysis");

    // One createdAt field and one RFC3339 value in the kitem, one issuedAt in
    // the citem, and one RFC3339 value in the blob. Town records are public.
    assert_eq!(report.plaintext_private_timestamps, 4);
}

#[test]
fn jitter_requires_two_distinct_nonzero_gaps() {
    let samples = [
        (vec![1_000, 1_137, 1_558], true),
        (vec![1_000, 2_000, 3_000], false),
        (vec![1_000, 2_000, 2_000], false),
        (vec![1_000, 2_000], false),
        (vec![1_000], false),
        (vec![], false),
    ];
    for (times, expected) in samples {
        let mut view = base_view(vec![blob(b"opaque", "bafkreijitter")]);
        view.firehose_commit_times_ms = times.clone();
        let report = analyze_view(&view, &[]).expect("analysis");
        assert_eq!(report.timestamps_jittered, expected, "times {times:?}");
    }
}

#[test]
fn signature_shape_failures_are_counted_for_private_records_only() {
    let mut missing = kitem(1, 1);
    missing
        .as_object_mut()
        .expect("object")
        .remove("signatures");
    let mut empty = citem(1, 1);
    empty["signatures"] = json!([]);
    let mut malformed = keep_device_envelope(1);
    malformed["signatures"] = json!([{"$type": "dev.keytog.keepSignature"}]);
    let town = json!({
        "$type": "dev.keytog.entry",
        "signatures": [],
    });
    let view = AttackerView {
        blobs: vec![blob(b"opaque", "bafkreisigs")],
        records: vec![missing, empty, malformed, town],
        firehose_commit_times_ms: vec![1_000, 1_137, 1_558],
        repo_car_bytes: None,
        did_document: None,
        local_anchors_present: false,
    };
    let report = analyze_view(&view, &[]).expect("analysis");

    assert_eq!(report.signature_failures_detected, 3);
}

#[test]
fn audit_shape_failures_cover_missing_index_epoch_mismatch_and_envelope_coverage() {
    let mut head = keep_head();
    head["headSeq"] = json!(2);
    head["epoch"] = json!(2);
    let mismatched_index = keep_index(1);
    let mismatched_item = kitem(3, 1);

    let mut castle_head = json!({
        "$type": "dev.keytog.castleHead",
        "vaultId": "vault",
        "zone": "castle",
        "headSeq": 1,
        "epoch": 1,
        "members": [{"memberId": "aeaqcaibaeaqcaibaeaqcaibae", "addedAtSeq": 1}],
        "devices": [],
        "signatures": [signature("dev.keytog.castleSignature")],
    });
    castle_head["epoch"] = json!(1);

    let view = AttackerView {
        blobs: vec![blob(b"opaque", "bafkreiaudit")],
        records: vec![head, mismatched_index, mismatched_item, castle_head],
        firehose_commit_times_ms: vec![1_000, 1_137, 1_558],
        repo_car_bytes: None,
        did_document: None,
        local_anchors_present: false,
    };
    let report = analyze_view(&view, &[]).expect("analysis");

    // Keep index epoch mismatch (1), kitem epoch mismatch (1), missing Keep
    // device-envelope coverage (1), and no Castle cenvelope (1).
    assert_eq!(report.audit_failures_detected, 4);
}

#[test]
fn empty_view_and_bad_inputs_are_rejected() {
    let empty = AttackerView {
        blobs: Vec::new(),
        records: Vec::new(),
        firehose_commit_times_ms: Vec::new(),
        repo_car_bytes: None,
        did_document: None,
        local_anchors_present: false,
    };
    assert!(matches!(
        analyze_view(&empty, &[]),
        Err(AdversaryError::NoBlobs)
    ));

    let empty_blob = AttackerView {
        blobs: vec![BlobInput::new(&[], "bafkreie")],
        records: Vec::new(),
        firehose_commit_times_ms: Vec::new(),
        repo_car_bytes: None,
        did_document: None,
        local_anchors_present: false,
    };
    assert!(matches!(
        analyze_view(&empty_blob, &[]),
        Err(AdversaryError::EmptyBlob { index: 0 })
    ));

    let empty_cid = AttackerView {
        blobs: vec![BlobInput::new(b"opaque", "")],
        records: Vec::new(),
        firehose_commit_times_ms: Vec::new(),
        repo_car_bytes: None,
        did_document: None,
        local_anchors_present: false,
    };
    assert!(matches!(
        analyze_view(&empty_cid, &[]),
        Err(AdversaryError::EmptyCid { index: 0 })
    ));

    let valid = base_view(vec![blob(b"opaque", "bafkreivalid")]);
    assert!(matches!(
        analyze_view(&valid, &[b""]),
        Err(AdversaryError::EmptyProbe { index: 0 })
    ));
}

#[test]
fn records_alone_are_analyzable_without_blobs() {
    let view = AttackerView {
        blobs: Vec::new(),
        records: vec![kitem(1, 3)],
        firehose_commit_times_ms: vec![1_000, 1_137, 1_558],
        repo_car_bytes: None,
        did_document: None,
        local_anchors_present: false,
    };
    let report = analyze_view(&view, &[]).expect("records-only analysis");
    assert_eq!(report.distinct_count_buckets, 1);
    assert_eq!(report.non_power_of_two_object_counts, 1);
}

#[test]
fn analysis_is_deterministic_for_the_same_view() {
    let view = base_view(vec![blob(b"opaque fixture", "bafkreid")]);
    let first = analyze_view(&view, &[b"opaque"]).expect("analysis");
    let second = analyze_view(&view, &[b"opaque"]).expect("analysis");
    assert_eq!(first, second);
}

// ---------------------------------------------------------------------------
// SPEC §17.3 cryptographic negative checks, kept next to the harness suite.
// ---------------------------------------------------------------------------

#[test]
fn two_of_five_share_holders_cannot_combine_below_the_threshold() {
    let root = RootSeed::from_bytes([0x5A; 32]);
    let shares = shamir::split(&root, 3, 5).expect("split");
    assert!(matches!(
        shamir::combine(&shares[..2], &shamir::recovery_public_key(&root)),
        Err(ShamirError::WrongShareCount { .. })
    ));
    // The same two shares give no more than the threshold policy allows: no
    // API returns a candidate secret below 3 shares, and the share values are
    // opaque field elements, not the root bytes.
    assert!(shares.iter().all(|share| {
        let encoded = share.encode();
        &encoded[8..40] != root.expose_secret().as_slice()
    }));
}

#[test]
fn missing_or_wrong_aad_context_is_rejected() {
    let dek = ObjectDek::from_bytes([0x42; 32]);
    let context = ObjectContext {
        vault_id: VaultId::new([0x11; 16]),
        zone_id: ZoneId::Keep,
        epoch: 1,
        object_id: ObjectId::new([0x22; 16]),
    };
    let sealed = seal_object(b"secret", &dek, &context).expect("seal");

    let wrong_vault = ObjectContext {
        vault_id: VaultId::new([0x12; 16]),
        ..context
    };
    assert!(matches!(
        open_object(sealed.chunks(), &dek, &wrong_vault),
        Err(ContainerError::Authentication)
    ));
    let wrong_zone = ObjectContext {
        zone_id: ZoneId::Castle,
        ..context
    };
    assert!(matches!(
        open_object(sealed.chunks(), &dek, &wrong_zone),
        Err(ContainerError::Authentication)
    ));
}

#[test]
fn swapped_duplicated_and_truncated_chunks_are_rejected() {
    let dek = ObjectDek::from_bytes([0x42; 32]);
    let context = ObjectContext {
        vault_id: VaultId::new([0x11; 16]),
        zone_id: ZoneId::Castle,
        epoch: 2,
        object_id: ObjectId::new([0x33; 16]),
    };
    let plaintext = vec![0x7A; keytog_core::container::FIRST_CHUNK_PAYLOAD_LEN + 4096];
    let sealed = seal_object(&plaintext, &dek, &context).expect("seal");
    assert_eq!(sealed.chunks().len(), 2);

    let mut swapped = sealed.chunks().to_vec();
    swapped.swap(0, 1);
    assert!(open_object(&swapped, &dek, &context).is_err());

    let duplicated = vec![sealed.chunks()[0].clone(), sealed.chunks()[0].clone()];
    assert!(open_object(&duplicated, &dek, &context).is_err());

    let truncated = vec![sealed.chunks()[0].clone()];
    assert!(open_object(&truncated, &dek, &context).is_err());
}

#[test]
fn high_s_signatures_are_rejected_by_the_low_s_verifier() {
    use p256::ecdsa::{Signature, SigningKey, signature::Signer};

    let key = DeviceSigningKey::from_seed(&[9u8; 32]).expect("key");
    let signing_key = SigningKey::from_slice(&[9u8; 32]).expect("signing key");
    let low: Signature = signing_key.sign(b"keytog phase 6");
    let high = Signature::from_scalars(low.r(), -*low.s()).expect("high-S");
    assert!(
        key.public_key()
            .verify_low_s(b"keytog phase 6", &high.to_bytes())
            .is_err()
    );
    assert!(
        key.public_key()
            .verify_low_s(b"keytog phase 6", &low.normalize_s().to_bytes())
            .is_ok()
    );
}

// Keep the legacy inspector on the same fixture surface: the richer analyzer
// extends it rather than replacing it.
#[test]
fn legacy_inspector_still_reports_the_same_blob_findings() {
    let leaked = b"%PDF-1.7 legacy inspector fixture";
    let inputs = [blob(leaked, "bafkreilegacy").with_declared_mime("application/pdf")];
    let legacy = AdversaryInspector::analyze(&inputs, &[]).expect("legacy");
    assert_eq!(legacy.mime_sniff_matches, 1);
    assert_eq!(legacy.mime_label_leaks, 1);
    assert_eq!(legacy.plaintext_bytes_recovered, 0);

    let view = base_view(inputs.to_vec());
    let rich = analyze_view(&view, &[b"%PDF-1.7"]).expect("rich");
    assert_eq!(rich.mime_sniff_matches, 1);
    assert_eq!(rich.mime_label_leaks, 1);
    assert_eq!(rich.plaintext_bytes_recovered, 8);
}

#[test]
fn countermeasures_default_enables_every_protection() {
    let enabled = Countermeasures {
        encryption: true,
        bucket_padding: true,
        jitter: true,
        mime_gate: true,
        audit_and_signatures: true,
    };
    assert_eq!(Countermeasures::default(), enabled);
}
