//! Integration tests for the adversary byte inspector.
//!
//! Most fixtures are synthetic AEAD blobs built with `XChaCha20Poly1305` and
//! fixed keys, which shows the inspector reports nothing about ciphertext
//! alone. The last test seals real objects with `seal_object` and inspects
//! them. MIME sniffing is not asserted on random blobs: a uniform blob matches
//! some `file-type` signature about 4 times in 10,000, so that check would be
//! flaky. `scripts/file_type_oracle.mjs` is the authoritative sniff for release
//! runs.

use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use keytog_core::adversary::{AdversaryError, AdversaryInspector, BlobInput};
use keytog_core::container::{
    CHUNK_TOTAL_LEN, ObjectContext, ObjectId, VaultId, ZoneId, seal_object,
};
use keytog_core::keys::ObjectDek;

const KEY: [u8; 32] = [0x42; 32];

/// Seals `plaintext` under a fixed test key and a nonce derived from
/// `nonce_byte`. Returns raw ciphertext bytes (nonce excluded).
fn synthetic_sealed(plaintext: &[u8], nonce_byte: u8) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(&KEY.into());
    let nonce = [nonce_byte; 24];
    cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plaintext,
                aad: b"synthetic-test-aad",
            },
        )
        .expect("synthetic encryption must succeed")
}

/// Builds a `BlobInput` with stable, non-empty metadata.
fn blob<'a>(bytes: &'a [u8], cid: &'a str) -> BlobInput<'a> {
    BlobInput::new(bytes, cid)
}

/// A plaintext with obvious magic bytes, used as the sealed payload.
const SAMPLE_PLAINTEXT: &[u8] =
    b"%PDF-1.7 keytog adversary fixture\ntop secret payload bytes\x00\x01\x02";

#[test]
fn identical_plaintexts_sealed_with_different_nonces_yield_no_equality_classes() {
    let first = synthetic_sealed(SAMPLE_PLAINTEXT, 0xA0);
    let second = synthetic_sealed(SAMPLE_PLAINTEXT, 0xB0);
    assert_ne!(first, second, "nonces must diversify the ciphertext");

    let cids = ["cid-identical-a", "cid-identical-b"];
    let blobs = [blob(&first, cids[0]), blob(&second, cids[1])];
    let report =
        AdversaryInspector::analyze(&blobs, &[SAMPLE_PLAINTEXT]).expect("analysis must succeed");

    assert_eq!(report.equality_classes_found, 0);
    assert_eq!(report.plaintext_bytes_recovered, 0);
    assert_eq!(report.exact_sizes_recovered, 0);
    assert_eq!(report.mime_sniff_matches, 0);
    assert!(report.is_clean());
}

#[test]
fn all_blobs_share_one_declared_size_and_report_zero_findings() {
    // Every `tck-frame/v1` blob is exactly 1 MiB. The analyzer must not
    // turn uniform sizes into an exact-size oracle.
    let blobs_raw: Vec<Vec<u8>> = (0..8u8)
        .map(|i| synthetic_sealed(&vec![i; 4096], 0x10 + i))
        .collect();
    let cids: Vec<String> = (0..blobs_raw.len())
        .map(|i| format!("cid-uniform-{i}"))
        .collect();

    assert!(blobs_raw.iter().all(|b| b.len() == blobs_raw[0].len()));
    let inputs: Vec<BlobInput<'_>> = blobs_raw
        .iter()
        .zip(&cids)
        .map(|(bytes, cid)| blob(bytes, cid))
        .collect();

    let report = AdversaryInspector::analyze(&inputs, &[]).expect("analysis must succeed");
    assert_eq!(report.exact_sizes_recovered, 0);
    assert_eq!(report.mime_sniff_matches, 0);
    assert_eq!(report.equality_classes_found, 0);
    assert_eq!(report.plaintext_bytes_recovered, 0);
}

#[test]
fn encrypted_blobs_match_no_mime_magic() {
    // 64 deterministic synthetic blobs; none may trip the magic table.
    let raw: Vec<Vec<u8>> = (0..64u8)
        .map(|i| synthetic_sealed(&vec![0x5A; 2048], i.wrapping_add(1)))
        .collect();
    let cids: Vec<String> = (0..raw.len()).map(|i| format!("cid-mime-{i}")).collect();
    let inputs: Vec<BlobInput<'_>> = raw
        .iter()
        .zip(&cids)
        .map(|(bytes, cid)| blob(bytes, cid))
        .collect();

    let report = AdversaryInspector::analyze(&inputs, &[]).expect("analysis must succeed");
    assert_eq!(report.mime_sniff_matches, 0);
}

#[test]
fn known_plaintext_substrings_are_not_recovered() {
    let raw: Vec<Vec<u8>> = (0..16u8)
        .map(|i| synthetic_sealed(SAMPLE_PLAINTEXT, 0x30 + i))
        .collect();
    let cids: Vec<String> = (0..raw.len()).map(|i| format!("cid-probe-{i}")).collect();
    let inputs: Vec<BlobInput<'_>> = raw
        .iter()
        .zip(&cids)
        .map(|(bytes, cid)| blob(bytes, cid))
        .collect();

    let probes: &[&[u8]] = &[
        b"%PDF-1.7",
        b"top secret payload bytes",
        b"keytog adversary fixture",
    ];
    let report = AdversaryInspector::analyze(&inputs, probes).expect("analysis must succeed");
    assert_eq!(report.plaintext_bytes_recovered, 0);
}

#[test]
fn known_plaintext_probe_is_found_when_actually_present() {
    // Positive control: a blob that is not encrypted leaks its contents.
    let leaky = b"prefix-%PDF-1.7-payload-suffix".to_vec();
    let cids = ["cid-leaky"];
    let inputs = [blob(&leaky, cids[0])];

    let report = AdversaryInspector::analyze(&inputs, &[b"%PDF-1.7"]).expect("analysis");
    assert_eq!(report.plaintext_bytes_recovered, 8);
    assert_eq!(report.mime_sniff_matches, 0, "magic is not at offset 0");
}

#[test]
fn duplicate_blobs_form_one_equality_class() {
    let sealed = synthetic_sealed(SAMPLE_PLAINTEXT, 0x77);
    let different = synthetic_sealed(SAMPLE_PLAINTEXT, 0x78);
    let cids = ["cid-dup-1", "cid-dup-2", "cid-dup-3", "cid-distinct"];
    let inputs = [
        blob(&sealed, cids[0]),
        blob(&sealed, cids[1]),
        blob(&sealed, cids[2]),
        blob(&different, cids[3]),
    ];

    let report = AdversaryInspector::analyze(&inputs, &[]).expect("analysis");
    assert_eq!(report.equality_classes_found, 1);
}

#[test]
fn multiple_equality_classes_are_counted_once_per_group() {
    let first = synthetic_sealed(SAMPLE_PLAINTEXT, 0x81);
    let second = synthetic_sealed(SAMPLE_PLAINTEXT, 0x82);
    let unique = synthetic_sealed(b"unique payload", 0x83);
    let cids = ["cid-a1", "cid-a2", "cid-a3", "cid-b1", "cid-b2", "cid-c1"];
    let inputs = [
        blob(&first, cids[0]),
        blob(&first, cids[1]),
        blob(&first, cids[2]),
        blob(&second, cids[3]),
        blob(&second, cids[4]),
        blob(&unique, cids[5]),
    ];

    let report = AdversaryInspector::analyze(&inputs, &[]).expect("analysis");
    assert_eq!(report.equality_classes_found, 2);
}

#[test]
fn distinct_blobs_form_no_equality_classes() {
    let first = synthetic_sealed(b"same bucket, one", 0x51);
    let second = synthetic_sealed(b"same bucket, two", 0x52);
    let cids = ["cid-distinct-1", "cid-distinct-2"];
    let inputs = [blob(&first, cids[0]), blob(&second, cids[1])];

    let report = AdversaryInspector::analyze(&inputs, &[]).expect("analysis");
    assert_eq!(report.equality_classes_found, 0);
}

#[test]
fn declared_generic_mime_is_not_a_leak() {
    let sealed = synthetic_sealed(SAMPLE_PLAINTEXT, 0x63);
    let inputs =
        [blob(&sealed, "cid-generic-mime").with_declared_mime(" Application/Octet-Stream ")];

    let report = AdversaryInspector::analyze(&inputs, &[]).expect("analysis");
    assert_eq!(report.mime_label_leaks, 0);
    assert!(report.is_clean());
}

#[test]
fn declared_specific_mime_is_reported() {
    let sealed = synthetic_sealed(SAMPLE_PLAINTEXT, 0x64);
    let inputs = [blob(&sealed, "cid-specific-mime").with_declared_mime("image/png")];

    let report = AdversaryInspector::analyze(&inputs, &[]).expect("analysis");
    assert_eq!(report.mime_label_leaks, 1);
    assert!(!report.is_clean());
}

#[test]
fn exact_size_is_recovered_only_from_leaky_metadata() {
    let sealed = synthetic_sealed(SAMPLE_PLAINTEXT, 0x61);
    let leaky_cid = "cid-leaky-len";
    let clean_cid = "cid-clean-len";
    let leaky = blob(&sealed, leaky_cid).with_declared_plaintext_len(SAMPLE_PLAINTEXT.len() as u64);
    let clean = blob(&sealed, clean_cid);

    let report = AdversaryInspector::analyze(&[leaky, clean], &[]).expect("analysis");
    assert_eq!(report.exact_sizes_recovered, 1);
}

#[test]
fn mime_magic_at_offset_zero_is_detected() {
    let pdf = b"%PDF-1.7 not really a pdf but magic matches".to_vec();
    let cids = ["cid-pdf-magic"];
    let inputs = [blob(&pdf, cids[0])];

    let report = AdversaryInspector::analyze(&inputs, &[]).expect("analysis");
    assert_eq!(report.mime_sniff_matches, 1);
}

#[test]
fn tar_magic_at_offset_257_is_detected() {
    let mut tar = vec![0u8; 512];
    tar[257..262].copy_from_slice(b"ustar");
    let cids = ["cid-tar-magic"];
    let inputs = [blob(&tar, cids[0])];

    let report = AdversaryInspector::analyze(&inputs, &[]).expect("analysis");
    assert_eq!(report.mime_sniff_matches, 1);
}

#[test]
fn rejects_invalid_requests() {
    let sealed = synthetic_sealed(b"payload", 0x01);
    let cids = ["cid-valid"];
    let valid = blob(&sealed, cids[0]);

    assert!(matches!(
        AdversaryInspector::analyze(&[], &[]),
        Err(AdversaryError::NoBlobs)
    ));

    let empty_bytes = [BlobInput::new(&[], valid.cid)];
    assert!(matches!(
        AdversaryInspector::analyze(&empty_bytes, &[]),
        Err(AdversaryError::EmptyBlob { index: 0 })
    ));

    let empty_cid = [BlobInput::new(valid.bytes, "")];
    assert!(matches!(
        AdversaryInspector::analyze(&empty_cid, &[]),
        Err(AdversaryError::EmptyCid { index: 0 })
    ));

    assert!(matches!(
        AdversaryInspector::analyze(&[valid], &[b""]),
        Err(AdversaryError::EmptyProbe { index: 0 })
    ));
}

/// One full `tck-frame/v1` blob of uniform filler with `0x47` at `sync_offsets`.
fn full_blob_with_sync_bytes(sync_offsets: &[usize]) -> Vec<u8> {
    let mut blob = vec![0x11u8; 1_048_576];
    for &offset in sync_offsets {
        blob[offset] = 0x47;
    }
    blob
}

#[test]
fn bdav_transport_stream_sync_is_flagged_in_a_full_blob() {
    let bdav = full_blob_with_sync_bytes(&[4, 196]);

    let report = AdversaryInspector::analyze(&[blob(&bdav, "cid-bdav")], &[]).expect("analysis");
    assert_eq!(report.mime_sniff_matches, 1);
}

#[test]
fn raw_mpeg_ts_sync_is_flagged_in_a_full_blob() {
    let raw_ts = full_blob_with_sync_bytes(&[0, 188]);

    let report = AdversaryInspector::analyze(&[blob(&raw_ts, "cid-ts")], &[]).expect("analysis");
    assert_eq!(report.mime_sniff_matches, 1);
}

#[test]
fn a_single_sync_byte_is_not_flagged() {
    let partial = full_blob_with_sync_bytes(&[4]);

    let report =
        AdversaryInspector::analyze(&[blob(&partial, "cid-partial")], &[]).expect("analysis");
    assert_eq!(report.mime_sniff_matches, 0);
}

#[test]
fn real_sealed_objects_leak_no_plaintext_size_or_equality() {
    let plaintext = SAMPLE_PLAINTEXT.repeat(40_000);
    let dek = ObjectDek::from_bytes([0x42; 32]);
    let context = ObjectContext {
        vault_id: VaultId::new([0x11; 16]),
        zone_id: ZoneId::Castle,
        epoch: 7,
        object_id: ObjectId::new([0x22; 16]),
    };
    let first = seal_object(&plaintext, &dek, &context).expect("seal");
    let second = seal_object(&plaintext, &dek, &context).expect("seal");
    let raw: Vec<Vec<u8>> = first
        .into_chunks()
        .into_iter()
        .chain(second.into_chunks())
        .collect();

    assert!(raw.iter().all(|bytes| bytes.len() == CHUNK_TOTAL_LEN));

    let cids: Vec<String> = (0..raw.len()).map(|i| format!("cid-real-{i}")).collect();
    let inputs: Vec<BlobInput<'_>> = raw
        .iter()
        .zip(&cids)
        .map(|(bytes, cid)| blob(bytes, cid))
        .collect();

    let report = AdversaryInspector::analyze(&inputs, &[SAMPLE_PLAINTEXT]).expect("analysis");
    assert_eq!(report.plaintext_bytes_recovered, 0);
    assert_eq!(report.exact_sizes_recovered, 0);
    assert_eq!(report.equality_classes_found, 0);
    assert_eq!(report.mime_label_leaks, 0);
    // `mime_sniff_matches` is deliberately not asserted here: `seal_object`
    // draws OS entropy, and a uniform 1 MiB blob matches some `file-type`
    // signature about 4.2 times in 10,000. The Phase 2 upload/reseal gate is
    // the authoritative MIME check; see PHASE-1.md.
}
