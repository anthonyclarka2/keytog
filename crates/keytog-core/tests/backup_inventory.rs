//! Backup inventory: manifest bounds, blob extraction, and redacted evidence.

use std::collections::BTreeSet;

use keytog_core::backup::{
    BackupBlobEntry, BackupError, BackupLimits, BackupManifest, BackupRecordEntry, EvidenceKey,
    MAX_BACKUP_BLOBS, MAX_BACKUP_MANIFEST_BYTES, MAX_BACKUP_PAGES, MAX_BACKUP_RECORD_BYTES,
    MAX_BACKUP_RECORD_BYTES_TOTAL, MAX_BACKUP_RECORDS, MAX_BACKUP_TOTAL_BYTES, SampleEvidence,
    VAULT_COLLECTIONS, VerifiedSample, canonical_path, missing_blobs, referenced_blob_refs,
    referenced_blobs, require_blob_inventory, verify_record_entry, verify_record_entry_with,
};
use keytog_core::container::ZoneId;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const VAULT_ID: &str = "11111111-1111-1111-1111-111111111111";
const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const NAMESPACE: &str = "dev.keytog";
const RKEY: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER_RKEY: &str = "zzzzzzzzzzzzzzzzzzzzzzzzzz";
const OBJECT_ID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbb";
const DEVICE_ID: &str = "cccccccccccccccccccccccccc";
const BLOB_SIZE: u64 = 1_048_576;

fn raw_cid(byte: u8) -> String {
    atproto_dasl::compute_raw_cid(&vec![byte; 1024]).to_string()
}

fn record_cid(value: &Value) -> String {
    keytog_core::datamodel::record_cid(value)
        .expect("record CID")
        .to_string()
}

fn encoded_bytes() -> Value {
    json!({ "$bytes": data_encoding::BASE64.encode(&[0u8; 72]) })
}

fn blob_value(cid: &str) -> Value {
    json!({
        "$type": "blob",
        "ref": { "$link": cid },
        "mimeType": "application/octet-stream",
        "size": BLOB_SIZE,
    })
}

fn citem_json(blobs: &Value) -> Value {
    json!({
        "$type": "dev.keytog.citem",
        "vaultId": VAULT_ID,
        "zone": "castle",
        "rkey": RKEY,
        "objectId": OBJECT_ID,
        "epoch": 1,
        "blobs": blobs,
        "wrappedDek": encoded_bytes(),
        "senderDeviceId": DEVICE_ID,
        "senderHeadSeq": 1,
        "signatures": [],
    })
}

fn kitem_json(blobs: &Value) -> Value {
    json!({
        "$type": "dev.keytog.kitem",
        "vaultId": VAULT_ID,
        "zone": "keep",
        "rkey": RKEY,
        "objectId": OBJECT_ID,
        "epoch": 1,
        "blobs": blobs,
        "wrappedDek": encoded_bytes(),
        "senderDeviceId": DEVICE_ID,
        "senderHeadSeq": 1,
        "signatures": [],
    })
}

fn keep_index_json(blobs: &Value) -> Value {
    json!({
        "$type": "dev.keytog.keepIndex",
        "vaultId": VAULT_ID,
        "zone": "keep",
        "indexSeq": 1,
        "epoch": 1,
        "blobs": blobs,
        "wrappedDek": encoded_bytes(),
        "senderDeviceId": DEVICE_ID,
        "senderHeadSeq": 1,
        "signatures": [],
    })
}

fn record_entry(collection: &str, rkey: &str, value: &Value) -> BackupRecordEntry {
    BackupRecordEntry::new(collection, rkey, record_cid(value)).expect("record entry")
}

fn sample_manifest() -> BackupManifest {
    let item = citem_json(&json!([blob_value(&raw_cid(1))]));
    let index = keep_index_json(&json!([blob_value(&raw_cid(2))]));
    let records = vec![
        record_entry("dev.keytog.citem", RKEY, &item),
        record_entry("dev.keytog.keepIndex", "self", &index),
    ];
    let blobs = vec![
        BackupBlobEntry::new(raw_cid(2), BLOB_SIZE).expect("blob 2"),
        BackupBlobEntry::new(raw_cid(1), BLOB_SIZE).expect("blob 1"),
    ];
    BackupManifest::new(VAULT_ID, REPOSITORY, NAMESPACE, records, blobs).expect("manifest")
}

#[test]
fn vault_collections_match_the_documented_list() {
    let expected = [
        "dev.keytog.manifest",
        "dev.keytog.townHead",
        "dev.keytog.entry",
        "dev.keytog.castleHead",
        "dev.keytog.cenvelope",
        "dev.keytog.deviceEnvelope",
        "dev.keytog.pukRotation",
        "dev.keytog.castleEpochLink",
        "dev.keytog.citem",
        "dev.keytog.grant",
        "dev.keytog.keepHead",
        "dev.keytog.kenvelope",
        "dev.keytog.keepEpochLink",
        "dev.keytog.kitem",
        "dev.keytog.keepIndex",
    ];
    assert_eq!(VAULT_COLLECTIONS, expected);
    assert_eq!(VAULT_COLLECTIONS.len(), 15);
    let unique: BTreeSet<&str> = VAULT_COLLECTIONS.into_iter().collect();
    assert_eq!(unique.len(), VAULT_COLLECTIONS.len());
}

#[test]
fn manifest_v1_round_trips_with_camel_case_keys() {
    let manifest = sample_manifest();
    assert_eq!(manifest.version, BackupManifest::VERSION);

    let bytes = manifest.to_json_bytes().expect("encode");
    let parsed: BackupManifest = serde_json::from_slice(&bytes).expect("decode");
    assert_eq!(parsed, manifest);
    parsed.validate().expect("validate");

    let value: Value = serde_json::from_slice(&bytes).expect("json");
    let keys: BTreeSet<&str> = value
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        BTreeSet::from([
            "version",
            "vaultId",
            "repositoryDid",
            "namespace",
            "records",
            "blobs",
        ])
    );

    let record = serde_json::to_value(&manifest.records[0]).expect("record json");
    let record_keys: BTreeSet<&str> = record
        .as_object()
        .expect("record object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        record_keys,
        BTreeSet::from(["collection", "rkey", "recordCid"])
    );

    let blob = serde_json::to_value(&manifest.blobs[0]).expect("blob json");
    let blob_keys: BTreeSet<&str> = blob
        .as_object()
        .expect("blob object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(blob_keys, BTreeSet::from(["blobCid", "size"]));
}

#[test]
fn manifest_rejects_an_unknown_version() {
    let manifest = sample_manifest();
    let mut value = serde_json::to_value(&manifest).expect("json");
    value["version"] = json!(2);
    let parsed: BackupManifest = serde_json::from_value(value).expect("decode");
    assert!(matches!(
        parsed.validate(),
        Err(BackupError::UnsupportedVersion { version: 2 })
    ));
}

#[test]
fn manifest_rejects_bad_identity_fields() {
    let mut bad_vault = sample_manifest();
    bad_vault.vault_id = "not-a-vault".to_string();
    assert!(matches!(
        bad_vault.validate(),
        Err(BackupError::InvalidIdentity { field: "vaultId" })
    ));

    let mut bad_did = sample_manifest();
    bad_did.repository_did = "plc:no-prefix".to_string();
    assert!(matches!(
        bad_did.validate(),
        Err(BackupError::InvalidIdentity {
            field: "repositoryDid"
        })
    ));

    let mut bad_namespace = sample_manifest();
    bad_namespace.namespace = "keytog".to_string();
    assert!(matches!(
        bad_namespace.validate(),
        Err(BackupError::InvalidIdentity { field: "namespace" })
    ));
}

#[test]
fn manifest_normalizes_order_and_deduplicates() {
    let citem_a = citem_json(&json!([blob_value(&raw_cid(3))]));
    let citem_b = citem_json(&json!([blob_value(&raw_cid(3))]));
    let town = json!({ "$type": "dev.keytog.entry", "seq": 1 });
    let records = vec![
        BackupRecordEntry::new("dev.keytog.citem", OTHER_RKEY, record_cid(&citem_b)).expect("b"),
        BackupRecordEntry::new("dev.keytog.entry", "1", record_cid(&town)).expect("town"),
        BackupRecordEntry::new("dev.keytog.citem", RKEY, record_cid(&citem_a)).expect("a"),
        BackupRecordEntry::new("dev.keytog.citem", RKEY, record_cid(&citem_a)).expect("a again"),
    ];
    let blobs = vec![
        BackupBlobEntry::new(raw_cid(2), BLOB_SIZE).expect("2"),
        BackupBlobEntry::new(raw_cid(1), BLOB_SIZE).expect("1"),
        BackupBlobEntry::new(raw_cid(1), BLOB_SIZE).expect("1 again"),
    ];
    let manifest = BackupManifest::new(VAULT_ID, REPOSITORY, NAMESPACE, records, blobs)
        .expect("normalized manifest");

    let paths: Vec<String> = manifest
        .records
        .iter()
        .map(|record| record.canonical_path().expect("path"))
        .collect();
    assert_eq!(
        paths,
        vec![
            "dev.keytog.entry/1".to_string(),
            format!("dev.keytog.citem/{RKEY}"),
            format!("dev.keytog.citem/{OTHER_RKEY}"),
        ]
    );
    assert_eq!(manifest.blobs.len(), 2);
    assert!(manifest.blobs[0].blob_cid < manifest.blobs[1].blob_cid);
}

#[test]
fn manifest_rejects_duplicate_paths_and_blobs() {
    let citem_a = citem_json(&json!([blob_value(&raw_cid(1))]));
    let citem_b = citem_json(&json!([blob_value(&raw_cid(2))]));
    let records = vec![
        BackupRecordEntry::new("dev.keytog.citem", RKEY, record_cid(&citem_a)).expect("a"),
        BackupRecordEntry::new("dev.keytog.citem", RKEY, record_cid(&citem_b)).expect("b"),
    ];
    assert!(matches!(
        BackupManifest::new(VAULT_ID, REPOSITORY, NAMESPACE, records, Vec::new()),
        Err(BackupError::DuplicateRecordPath { .. })
    ));

    let blobs = vec![
        BackupBlobEntry::new(raw_cid(1), 1).expect("one"),
        BackupBlobEntry::new(raw_cid(1), 2).expect("two"),
    ];
    assert!(matches!(
        BackupManifest::new(VAULT_ID, REPOSITORY, NAMESPACE, Vec::new(), blobs),
        Err(BackupError::DuplicateBlob { .. })
    ));
}

#[test]
fn inventory_cids_and_paths_are_syntax_checked() {
    let value = json!({ "$type": "dev.keytog.entry", "seq": 1 });

    assert!(matches!(
        BackupRecordEntry::new("dev.keytog.entry", "1", "not-a-cid"),
        Err(BackupError::InvalidRecordCid)
    ));
    assert!(matches!(
        BackupRecordEntry::new("dev.keytog.entry", "1", raw_cid(1)),
        Err(BackupError::InvalidRecordCid)
    ));
    assert!(matches!(
        BackupRecordEntry::new("not.a.vault.collection", "1", record_cid(&value)),
        Err(BackupError::UnknownCollection { .. })
    ));
    assert!(matches!(
        BackupRecordEntry::new("dev.keytog.entry", "bad/key", record_cid(&value)),
        Err(BackupError::InvalidRecordKey)
    ));
    assert!(matches!(
        BackupRecordEntry::new("dev.keytog.entry", "..", record_cid(&value)),
        Err(BackupError::InvalidRecordKey)
    ));

    assert!(matches!(
        BackupBlobEntry::new(record_cid(&value), 1),
        Err(BackupError::InvalidBlobCid)
    ));
    assert!(matches!(
        BackupBlobEntry::new(raw_cid(1), 0),
        Err(BackupError::InvalidBlobSize { .. })
    ));

    assert_eq!(
        canonical_path("dev.keytog.entry", "1").expect("path"),
        "dev.keytog.entry/1"
    );
    assert!(canonical_path("dev.keytog.nope", "1").is_err());
    assert!(canonical_path("dev.keytog.entry", "bad/key").is_err());
}

#[test]
fn every_collection_requires_its_record_type() {
    for collection in VAULT_COLLECTIONS {
        let matching = json!({ "$type": collection });
        match collection {
            "dev.keytog.citem" | "dev.keytog.kitem" => {
                assert!(matches!(
                    referenced_blobs(collection, &matching),
                    Err(BackupError::MissingObjectId { .. })
                ));
            }
            "dev.keytog.keepIndex" => {
                assert!(matches!(
                    referenced_blobs(collection, &matching),
                    Err(BackupError::MissingBlobs { .. })
                ));
            }
            _ => assert_eq!(
                referenced_blobs(collection, &matching).expect("no blobs"),
                Vec::<String>::new()
            ),
        }

        let wrong = json!({ "$type": "dev.keytog.notTheCollection" });
        assert!(matches!(
            referenced_blobs(collection, &wrong),
            Err(BackupError::RecordTypeMismatch { .. })
        ));
    }

    assert!(matches!(
        referenced_blobs("dev.keytog.unknown", &json!({})),
        Err(BackupError::UnknownCollection { .. })
    ));
    assert!(matches!(
        referenced_blobs("dev.keytog.entry", &json!([1, 2, 3])),
        Err(BackupError::MalformedRecord { .. })
    ));
}

#[test]
fn extracts_blobs_from_citem_kitem_and_keep_index() {
    let blob_a = raw_cid(1);
    let blob_b = raw_cid(2);
    let citem = citem_json(&json!([blob_value(&blob_b), blob_value(&blob_a)]));
    let kitem = kitem_json(&json!([blob_value(&blob_a)]));
    let index = keep_index_json(&json!([blob_value(&blob_b)]));

    let citem_refs = referenced_blob_refs("dev.keytog.citem", &citem).expect("citem blobs");
    assert_eq!(citem_refs.len(), 2);
    let mut cids: Vec<&str> = citem_refs
        .iter()
        .map(|reference| reference.blob_cid.as_str())
        .collect();
    cids.sort_unstable();
    let mut expected = vec![blob_a.as_str(), blob_b.as_str()];
    expected.sort_unstable();
    assert_eq!(cids, expected);
    assert!(
        citem_refs
            .iter()
            .all(|reference| reference.object_id.as_deref() == Some(OBJECT_ID))
    );

    let kitem_refs = referenced_blob_refs("dev.keytog.kitem", &kitem).expect("kitem blobs");
    assert_eq!(kitem_refs.len(), 1);
    assert_eq!(kitem_refs[0].object_id.as_deref(), Some(OBJECT_ID));

    let index_refs = referenced_blob_refs("dev.keytog.keepIndex", &index).expect("index blobs");
    assert_eq!(index_refs.len(), 1);
    assert_eq!(index_refs[0].object_id, None);

    let town = json!({ "$type": "dev.keytog.entry", "seq": 1, "payload": {} });
    assert_eq!(
        referenced_blobs("dev.keytog.entry", &town).expect("town"),
        Vec::<String>::new()
    );
}

#[test]
fn blob_extraction_deduplicates_and_rejects_bad_shapes() {
    let blob = raw_cid(1);
    let citem = citem_json(&json!([blob_value(&blob), blob_value(&blob)]));
    assert_eq!(
        referenced_blobs("dev.keytog.citem", &citem).expect("dedup"),
        vec![blob.clone()]
    );

    let mut different_size = blob_value(&blob);
    different_size["size"] = json!(1);
    let duplicate = citem_json(&json!([blob_value(&blob), different_size]));
    assert!(matches!(
        referenced_blobs("dev.keytog.citem", &duplicate),
        Err(BackupError::DuplicateBlob { .. })
    ));

    let mut zero_size = blob_value(&blob);
    zero_size["size"] = json!(0);
    assert!(matches!(
        referenced_blobs("dev.keytog.citem", &citem_json(&json!([zero_size]))),
        Err(BackupError::InvalidBlobSize { .. })
    ));

    let malformed = json!({
        "$type": "blob",
        "ref": {},
        "mimeType": "application/octet-stream",
        "size": BLOB_SIZE,
    });
    assert!(matches!(
        referenced_blobs("dev.keytog.citem", &citem_json(&json!([malformed]))),
        Err(BackupError::InvalidBlobRef(_))
    ));

    assert!(matches!(
        referenced_blobs("dev.keytog.citem", &citem_json(&json!([]))),
        Err(BackupError::MissingBlobs { .. })
    ));
    let mut missing = citem_json(&json!([blob_value(&blob)]));
    missing.as_object_mut().expect("object").remove("blobs");
    assert!(matches!(
        referenced_blobs("dev.keytog.citem", &missing),
        Err(BackupError::MissingBlobs { .. })
    ));

    let mut no_object = citem_json(&json!([blob_value(&blob)]));
    no_object
        .as_object_mut()
        .expect("object")
        .remove("objectId");
    assert!(matches!(
        referenced_blobs("dev.keytog.citem", &no_object),
        Err(BackupError::MissingObjectId { .. })
    ));
}

#[test]
fn missing_blob_detection_names_the_object_id() {
    let blob = raw_cid(1);
    let citem = citem_json(&json!([blob_value(&blob)]));
    let references = referenced_blob_refs("dev.keytog.citem", &citem).expect("references");

    let error = require_blob_inventory(&references, &[]).expect_err("missing blob");
    assert!(matches!(error, BackupError::MissingBlob { .. }));
    let text = error.to_string();
    assert!(text.contains(OBJECT_ID), "error names objectId: {text}");
    assert!(text.contains(&blob), "error names the blob: {text}");
    assert_eq!(missing_blobs(&references, &[]), vec![blob.clone()]);

    let inventory = vec![BackupBlobEntry::new(blob.clone(), BLOB_SIZE).expect("blob")];
    require_blob_inventory(&references, &inventory).expect("inventory matches");
    assert!(missing_blobs(&references, &inventory).is_empty());

    let wrong_size = vec![BackupBlobEntry::new(blob, BLOB_SIZE - 1).expect("blob")];
    assert!(matches!(
        require_blob_inventory(&references, &wrong_size),
        Err(BackupError::BlobSizeMismatch { .. })
    ));
}

#[test]
fn keep_index_missing_blob_error_has_no_object_id() {
    let index = keep_index_json(&json!([blob_value(&raw_cid(4))]));
    let references = referenced_blob_refs("dev.keytog.keepIndex", &index).expect("references");
    let error = require_blob_inventory(&references, &[]).expect_err("missing blob");
    assert!(matches!(error, BackupError::MissingBlobForRecord { .. }));
    assert!(error.to_string().contains("dev.keytog.keepIndex"));
}

#[test]
fn record_entry_verification_binds_path_type_key_and_cid() {
    let citem = citem_json(&json!([blob_value(&raw_cid(1))]));
    let entry = record_entry("dev.keytog.citem", RKEY, &citem);
    let references = verify_record_entry(&entry, &citem).expect("verified record");
    assert_eq!(references.len(), 1);

    let mut moved = citem.clone();
    moved["objectId"] = json!("dddddddddddddddddddddddddd");
    assert!(matches!(
        verify_record_entry(&entry, &moved),
        Err(BackupError::RecordCidMismatch { .. })
    ));

    let mut moved_key = citem.clone();
    moved_key["rkey"] = json!(OTHER_RKEY);
    let key_entry =
        BackupRecordEntry::new("dev.keytog.citem", RKEY, record_cid(&moved_key)).expect("entry");
    assert!(matches!(
        verify_record_entry(&key_entry, &moved_key),
        Err(BackupError::RecordKeyMismatch { .. })
    ));

    let kitem = kitem_json(&json!([blob_value(&raw_cid(1))]));
    assert!(matches!(
        verify_record_entry(&entry, &kitem),
        Err(BackupError::RecordTypeMismatch { .. })
    ));

    let too_small = BackupLimits {
        max_record_bytes: 16,
        ..BackupLimits::DEFAULT
    };
    assert!(matches!(
        verify_record_entry_with(&entry, &citem, &too_small),
        Err(BackupError::RecordTooLarge { .. })
    ));
}

#[test]
fn manifest_size_count_and_total_limits_are_enforced() {
    let citem_a = citem_json(&json!([blob_value(&raw_cid(1))]));
    let citem_b = citem_json(&json!([blob_value(&raw_cid(2))]));
    let records = vec![
        record_entry("dev.keytog.citem", RKEY, &citem_a),
        record_entry("dev.keytog.citem", OTHER_RKEY, &citem_b),
    ];
    let blobs = vec![
        BackupBlobEntry::new(raw_cid(1), BLOB_SIZE).expect("one"),
        BackupBlobEntry::new(raw_cid(2), BLOB_SIZE).expect("two"),
    ];

    let one_record = BackupLimits {
        max_records: 1,
        ..BackupLimits::DEFAULT
    };
    assert!(matches!(
        BackupManifest::new_with_limits(
            VAULT_ID,
            REPOSITORY,
            NAMESPACE,
            records.clone(),
            Vec::new(),
            &one_record,
        ),
        Err(BackupError::TooManyRecords { .. })
    ));

    let one_blob = BackupLimits {
        max_blobs: 1,
        ..BackupLimits::DEFAULT
    };
    assert!(matches!(
        BackupManifest::new_with_limits(
            VAULT_ID,
            REPOSITORY,
            NAMESPACE,
            Vec::new(),
            blobs.clone(),
            &one_blob,
        ),
        Err(BackupError::TooManyBlobs { .. })
    ));

    let small_manifest = BackupLimits {
        max_records: 10,
        max_blobs: 10,
        max_record_bytes: 10,
        max_manifest_bytes: 32,
        max_record_bytes_total: 1_000,
        max_total_bytes: 1_000,
        max_pages: 1,
    };
    assert!(matches!(
        BackupManifest::new_with_limits(
            VAULT_ID,
            REPOSITORY,
            NAMESPACE,
            records,
            Vec::new(),
            &small_manifest,
        ),
        Err(BackupError::ManifestTooLarge { .. })
    ));

    let small_total = BackupLimits {
        max_records: 10,
        max_blobs: 10,
        max_record_bytes: 10,
        max_manifest_bytes: 1024,
        max_record_bytes_total: 1024,
        max_total_bytes: 1024,
        max_pages: 1,
    };
    assert!(matches!(
        BackupManifest::new_with_limits(
            VAULT_ID,
            REPOSITORY,
            NAMESPACE,
            Vec::new(),
            blobs,
            &small_total,
        ),
        Err(BackupError::TotalTooLarge { .. })
    ));
}

#[test]
fn limits_defaults_and_boundaries_are_enforced() {
    assert_eq!(BackupLimits::default(), BackupLimits::DEFAULT);
    BackupLimits::DEFAULT.validate().expect("defaults");

    let defaults: BackupLimits = serde_json::from_str("{}").expect("defaults");
    assert_eq!(defaults, BackupLimits::DEFAULT);
    let partial: BackupLimits =
        serde_json::from_str(r#"{"maxRecords":5}"#).expect("partial limits");
    assert_eq!(partial.max_records, 5);
    assert_eq!(partial.max_pages, BackupLimits::DEFAULT.max_pages);
    assert!(serde_json::from_str::<BackupLimits>(r#"{"unknown":1}"#).is_err());

    for field in [
        BackupLimits {
            max_records: 0,
            ..BackupLimits::DEFAULT
        },
        BackupLimits {
            max_blobs: 0,
            ..BackupLimits::DEFAULT
        },
        BackupLimits {
            max_record_bytes: 0,
            ..BackupLimits::DEFAULT
        },
        BackupLimits {
            max_manifest_bytes: 0,
            ..BackupLimits::DEFAULT
        },
        BackupLimits {
            max_record_bytes_total: 0,
            ..BackupLimits::DEFAULT
        },
        BackupLimits {
            max_total_bytes: 0,
            ..BackupLimits::DEFAULT
        },
        BackupLimits {
            max_pages: 0,
            ..BackupLimits::DEFAULT
        },
    ] {
        assert!(matches!(
            field.validate(),
            Err(BackupError::InvalidLimit { .. })
        ));
    }

    let at_caps = BackupLimits {
        max_records: MAX_BACKUP_RECORDS,
        max_blobs: MAX_BACKUP_BLOBS,
        max_record_bytes: MAX_BACKUP_RECORD_BYTES,
        max_manifest_bytes: MAX_BACKUP_MANIFEST_BYTES,
        max_record_bytes_total: MAX_BACKUP_RECORD_BYTES_TOTAL,
        max_total_bytes: MAX_BACKUP_TOTAL_BYTES,
        max_pages: MAX_BACKUP_PAGES,
    };
    at_caps.validate().expect("hard caps accepted");

    for field in [
        BackupLimits {
            max_records: MAX_BACKUP_RECORDS + 1,
            ..BackupLimits::DEFAULT
        },
        BackupLimits {
            max_blobs: MAX_BACKUP_BLOBS + 1,
            ..BackupLimits::DEFAULT
        },
        BackupLimits {
            max_record_bytes: MAX_BACKUP_RECORD_BYTES + 1,
            ..BackupLimits::DEFAULT
        },
        BackupLimits {
            max_manifest_bytes: MAX_BACKUP_MANIFEST_BYTES + 1,
            ..BackupLimits::DEFAULT
        },
        BackupLimits {
            max_record_bytes_total: MAX_BACKUP_RECORD_BYTES_TOTAL + 1,
            ..BackupLimits::DEFAULT
        },
        BackupLimits {
            max_total_bytes: MAX_BACKUP_TOTAL_BYTES + 1,
            ..BackupLimits::DEFAULT
        },
        BackupLimits {
            max_pages: MAX_BACKUP_PAGES + 1,
            ..BackupLimits::DEFAULT
        },
    ] {
        assert!(matches!(
            field.validate(),
            Err(BackupError::InvalidLimit { .. })
        ));
    }

    let record_total_below_record = BackupLimits {
        max_record_bytes: 1024,
        max_record_bytes_total: 512,
        ..BackupLimits::DEFAULT
    };
    assert!(matches!(
        record_total_below_record.validate(),
        Err(BackupError::InvalidLimit {
            field: "maxRecordBytesTotal"
        })
    ));

    let inconsistent = BackupLimits {
        max_total_bytes: 1024,
        ..BackupLimits::DEFAULT
    };
    assert!(matches!(
        inconsistent.validate(),
        Err(BackupError::InvalidLimit {
            field: "maxTotalBytes"
        })
    ));

    let limits = BackupLimits {
        max_records: 2,
        max_blobs: 2,
        max_pages: 2,
        ..BackupLimits::DEFAULT
    };
    limits.check_counts(2, 2).expect("at cap");
    limits.check_pages(2).expect("at cap");
    limits
        .check_record_bytes_total(BackupLimits::DEFAULT.max_record_bytes_total)
        .expect("record byte cap");
    assert!(matches!(
        limits.check_record_bytes_total(BackupLimits::DEFAULT.max_record_bytes_total + 1),
        Err(BackupError::RecordBytesTotalTooLarge { .. })
    ));
    assert!(matches!(
        limits.check_counts(3, 0),
        Err(BackupError::TooManyRecords { .. })
    ));
    assert!(matches!(
        limits.check_counts(0, 3),
        Err(BackupError::TooManyBlobs { .. })
    ));
    assert!(matches!(
        limits.check_pages(3),
        Err(BackupError::TooManyPages { .. })
    ));
}

#[test]
fn sample_evidence_matches_sha256_and_hides_the_digest() {
    let plaintext = b"keep plaintext sample";
    let digest = Sha256::digest(plaintext);
    let mut expected = [0u8; 32];
    expected.copy_from_slice(&digest);

    let evidence = SampleEvidence::verify(ZoneId::Keep, RKEY, OBJECT_ID, plaintext, &expected)
        .expect("sample");
    assert!(evidence.matched());
    assert_eq!(evidence.zone(), ZoneId::Keep);
    assert_eq!(evidence.rkey(), RKEY);
    assert_eq!(evidence.object_id(), OBJECT_ID);

    let hex_digest = hex::encode(expected);
    let debug = format!("{evidence:?}");
    assert!(!debug.contains(&hex_digest));
    let sample = evidence.into_verified_sample().expect("verified sample");
    let sample_debug = format!("{sample:?}");
    assert!(!sample_debug.contains(&hex_digest));
    assert!(!sample.to_string().contains(&hex_digest));
    assert_eq!(sample.zone, ZoneId::Keep);
    assert_eq!(sample.object_id, OBJECT_ID);

    let other = Sha256::digest(b"another object");
    let mut wrong = [0u8; 32];
    wrong.copy_from_slice(&other);
    let mismatch =
        SampleEvidence::verify(ZoneId::Castle, RKEY, OBJECT_ID, plaintext, &wrong).expect("sample");
    assert!(!mismatch.matched());
    assert!(mismatch.into_verified_sample().is_none());

    assert!(matches!(
        SampleEvidence::verify(ZoneId::Keep, "bad/key", OBJECT_ID, plaintext, &expected),
        Err(BackupError::InvalidRecordKey)
    ));
    assert!(matches!(
        SampleEvidence::verify(ZoneId::Keep, RKEY, "", plaintext, &expected),
        Err(BackupError::InvalidObjectId)
    ));
    assert!(matches!(
        VerifiedSample::new(ZoneId::Keep, RKEY, ""),
        Err(BackupError::InvalidObjectId)
    ));
}

#[test]
fn hmac_sample_evidence_binds_key_vault_manifest_zone_and_rkey() {
    let key = [0x42u8; 32];
    let other_key = [0x43u8; 32];
    let manifest = raw_cid(1);
    let other_manifest = raw_cid(2);
    let content: &[u8] = b"generation-bound sample";
    let binding = EvidenceKey::new(&key, VAULT_ID, &manifest);
    let expected = binding.hmac(ZoneId::Keep, RKEY, content).expect("hmac");

    let evidence =
        SampleEvidence::verify_hmac(ZoneId::Keep, RKEY, OBJECT_ID, content, &expected, &binding)
            .expect("sample");
    assert!(evidence.matched());
    assert!(!format!("{binding:?}").contains(&hex::encode(key)));

    let mut altered = expected;
    altered[0] ^= 0x01;
    let other_vault = EvidenceKey::new(&key, "22222222-2222-2222-2222-222222222222", &manifest);
    let other_generation = EvidenceKey::new(&key, VAULT_ID, &other_manifest);
    let wrong_key = EvidenceKey::new(&other_key, VAULT_ID, &manifest);
    let cases = [
        (
            "zone",
            EvidenceKey::new(&key, VAULT_ID, &manifest),
            ZoneId::Castle,
            RKEY,
            content,
            expected,
        ),
        (
            "rkey",
            EvidenceKey::new(&key, VAULT_ID, &manifest),
            ZoneId::Keep,
            OTHER_RKEY,
            content,
            expected,
        ),
        (
            "content",
            EvidenceKey::new(&key, VAULT_ID, &manifest),
            ZoneId::Keep,
            RKEY,
            b"other content",
            expected,
        ),
        ("vault", other_vault, ZoneId::Keep, RKEY, content, expected),
        (
            "manifest",
            other_generation,
            ZoneId::Keep,
            RKEY,
            content,
            expected,
        ),
        ("key", wrong_key, ZoneId::Keep, RKEY, content, expected),
        (
            "hmac",
            EvidenceKey::new(&key, VAULT_ID, &manifest),
            ZoneId::Keep,
            RKEY,
            content,
            altered,
        ),
    ];
    for (label, binding, zone, rkey, content, expected) in cases {
        let sample =
            SampleEvidence::verify_hmac(zone, rkey, OBJECT_ID, content, &expected, &binding)
                .expect("sample");
        assert!(!sample.matched(), "{label} did not change the sample");
        assert!(sample.into_verified_sample().is_none(), "{label}");
    }
}

#[test]
fn sha256_sample_matches_a_known_answer() {
    let expected_hex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let digest = Sha256::digest(b"abc");
    assert_eq!(hex::encode(digest), expected_hex);

    let mut expected = [0u8; 32];
    expected.copy_from_slice(&Sha256::digest(b"abc"));
    let evidence =
        SampleEvidence::verify(ZoneId::Keep, RKEY, OBJECT_ID, b"abc", &expected).expect("sample");
    assert!(evidence.matched());
}

#[test]
fn manifest_serialization_has_no_filename_or_plaintext_hash_fields() {
    let manifest = sample_manifest();
    let text = String::from_utf8(manifest.to_json_bytes().expect("encode")).expect("utf8");
    for forbidden in ["filename", "plaintext", "sha256", "timestamp", "mtime"] {
        assert!(
            !text.to_ascii_lowercase().contains(forbidden),
            "serialized manifest contains {forbidden}"
        );
    }

    let plaintext = b"keep plaintext sample";
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&Sha256::digest(plaintext));
    let evidence =
        SampleEvidence::verify(ZoneId::Keep, RKEY, OBJECT_ID, plaintext, &digest).expect("sample");
    assert!(evidence.matched());
    assert!(!text.contains(&hex::encode(digest)));
}

#[test]
fn restore_and_sync_reports_carry_redacted_evidence() {
    let sample = VerifiedSample::new(ZoneId::Castle, RKEY, OBJECT_ID).expect("sample");
    let report = keytog_core::backup::RestoreReport {
        records_restored: 3,
        blobs_restored: 2,
        generation_equivalent: true,
        town_rollback_checked: Some(true),
        castle_rollback_checked: Some(false),
        keep_rollback_checked: None,
        verified_samples: vec![sample],
        missing_blobs: vec![raw_cid(9)],
    };
    assert_eq!(report.records_restored, 3);
    assert!(report.generation_equivalent);
    assert_eq!(report.town_rollback_checked, Some(true));
    assert_eq!(report.castle_rollback_checked, Some(false));
    assert_eq!(report.keep_rollback_checked, None);
    assert_eq!(report.verified_samples.len(), 1);
    assert_eq!(report.missing_blobs.len(), 1);

    let sync = keytog_core::backup::SyncReport {
        records_synced: 4,
        blobs_synced: 5,
    };
    assert_eq!(sync.records_synced, 4);
    assert_eq!(sync.blobs_synced, 5);
}
