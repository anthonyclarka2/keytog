//! Deterministic replay of every checked-in fuzz seed and regression for the
//! Seam 1 parser families.
//!
//! These tests call the real bounded parsers with normal limits. They run under
//! `cargo test --workspace --locked`, so a checked-in crash is replayed on every
//! pull request even when the nightly `cargo-fuzz` toolchain is unavailable.

use std::path::{Path, PathBuf};

use keytog_core::backup::{BackupLimits, BackupManifest};
use keytog_core::car::{CarLimits, RepoVerifyingKey, verify_repo_car};
use keytog_core::castle::{
    CastleEpochLink, CastleHead, CastlePayloadHeader, Cenvelope, Citem, DeviceEnvelope, Grant,
    PukRotation,
};
use keytog_core::datamodel;
use keytog_core::keep::{
    KeepEpochLink, KeepHead, KeepIndex, KeepIndexPayloadV1, KeepPayloadHeader, Kenvelope, Kitem,
};
use keytog_core::star::{
    MacProfile, SpaceCommitMacHeaders, StarLimits, verify_hmac_sha256, verify_space_commit_mac,
    verify_space_record_mac, verify_space_repo_star,
};
use keytog_core::town::{PublisherDelegation, TownAnchor, TownEntry, TownHead, TownManifest};
use zeroize::Zeroizing;

const REPOSITORY_DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const REPO_DID_KEY: &str = "did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169";
const STAR_REPO: &str = "did:plc:alice00000000000000000";
const STAR_SPACE: &str = "at://did:web:forum.example/space/com.example.forum/general";
const STAR_SECRET: [u8; 32] = [0x11; 32];
const EXPECTED_RECORD_URI: &str =
    "at://did:plc:alice00000000000000000/dev.keytog.citem/aaaaaaaaaaaaaaaaaaaaaaaaaa";
const EXPECTED_RECORD_CID: &str = "bafyreia6qa2teau3eqtzgzkxd3t6ngel5ndtdl7o2nqv22a4mrmer6qq3i";

fn corpus_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz")
}

fn files_for(target: &str) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for section in ["corpus", "regressions"] {
        let directory = corpus_root().join(section).join(target);
        assert!(
            directory.is_dir(),
            "missing fuzz directory {}",
            directory.display()
        );
        let mut entries: Vec<PathBuf> = std::fs::read_dir(&directory)
            .expect("read fuzz directory")
            .map(|entry| entry.expect("directory entry").path())
            .filter(|path| path.is_file())
            .collect();
        entries.sort();
        assert!(
            !entries.is_empty(),
            "empty fuzz directory {}",
            directory.display()
        );
        files.extend(entries);
    }
    files
}

fn replay(target: &str, mut check: impl FnMut(&[u8])) {
    for path in files_for(target) {
        let bytes =
            std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
        check(&bytes);
    }
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap_or_default()
}

/// Splits one corpus input into archive bytes and RFC 9421 header values.
///
/// Layout: a big-endian `u32` archive length, the archive bytes, then
/// NUL-separated `Signature-Input`, `Signature`, and `Atproto-Space-Commit`
/// values. A declared length past the input clamps to the remaining bytes.
/// Mirrors `fuzz/fuzz_targets/star_headers.rs`.
fn split_star_input(data: &[u8]) -> (&[u8], SpaceCommitMacHeaders) {
    let Some(prefix) = data.get(..4) else {
        return (
            data,
            SpaceCommitMacHeaders {
                signature_input: String::new(),
                signature: String::new(),
                atproto_space_commit: Some(String::new()),
                atproto_space_record: None,
            },
        );
    };
    let declared = u32::from_be_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]) as usize;
    let rest = data.get(4..).unwrap_or_default();
    let archive_len = declared.min(rest.len());
    let (archive, header_bytes) = rest.split_at(archive_len);

    let mut fields = header_bytes.splitn(3, |byte| *byte == 0);
    let signature_input = text(fields.next().unwrap_or_default());
    let signature = text(fields.next().unwrap_or_default());
    let commit = text(fields.next().unwrap_or_default());
    (
        archive,
        SpaceCommitMacHeaders {
            signature_input: signature_input.to_string(),
            signature: signature.to_string(),
            atproto_space_commit: Some(commit.to_string()),
            atproto_space_record: None,
        },
    )
}

#[test]
fn repo_car_corpus_replays() {
    let key = RepoVerifyingKey::from_did_key(REPO_DID_KEY).expect("fixed repo key");
    let limits = CarLimits::default();
    replay("repo_car", |bytes| {
        let _ = verify_repo_car(bytes, REPOSITORY_DID, &key, &limits);
    });
}

#[test]
fn star_and_header_corpus_replays() {
    let secret = Zeroizing::new(STAR_SECRET);
    let limits = StarLimits::default();
    replay("star_headers", |bytes| {
        let (archive, headers) = split_star_input(bytes);
        let commit_header = headers.atproto_space_commit.as_deref().unwrap_or_default();

        let _ = verify_space_repo_star(archive, STAR_REPO, STAR_SPACE, &headers, &secret, &limits);

        let _ = verify_hmac_sha256(
            MacProfile::Commit,
            &headers.signature_input,
            &headers.signature,
            commit_header,
            &STAR_SECRET,
        );
        let _ = verify_hmac_sha256(
            MacProfile::Record,
            &headers.signature_input,
            &headers.signature,
            commit_header,
            &STAR_SECRET,
        );

        let _ = verify_space_commit_mac(&headers, &STAR_SECRET);
        let _ = headers.key_id("mac");

        let record_headers = SpaceCommitMacHeaders {
            signature_input: headers.signature_input.clone(),
            signature: headers.signature.clone(),
            atproto_space_commit: None,
            atproto_space_record: Some(commit_header.to_string()),
        };
        let _ = verify_space_record_mac(
            &record_headers,
            EXPECTED_RECORD_URI,
            EXPECTED_RECORD_CID,
            &STAR_SECRET,
        );
        let _ = record_headers.key_id(MacProfile::Record.tag());
    });
}

#[test]
fn star_valid_mac_seed_reaches_records_and_lt_hash() {
    let path = corpus_root()
        .join("corpus")
        .join("star_headers")
        .join("valid_mac_with_record.star");
    let bytes =
        std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    let (archive, headers) = split_star_input(&bytes);
    let secret = Zeroizing::new(STAR_SECRET);
    let verified = verify_space_repo_star(
        archive,
        STAR_REPO,
        STAR_SPACE,
        &headers,
        &secret,
        &StarLimits::default(),
    )
    .expect("the seed must pass the commit MAC and LtHash gates");
    assert_eq!(verified.rev, "3mwcj3b6uak2f");
    assert_eq!(verified.records.len(), 1);
    assert_eq!(verified.records[0].key, "dev.keytog.citem/3mwcj3b6uak2g");
}

#[test]
fn record_json_corpus_replays() {
    replay("record_json", |bytes| {
        if let Ok(record) = serde_json::from_slice::<TownManifest>(bytes) {
            let _ = record.record_cid();
        }
        if let Ok(record) = serde_json::from_slice::<TownEntry>(bytes) {
            let _ = record.record_cid();
        }
        if let Ok(record) = serde_json::from_slice::<TownHead>(bytes) {
            let _ = record.record_cid();
        }
        if let Ok(record) = serde_json::from_slice::<TownAnchor>(bytes) {
            let _ = record.record_cid();
        }
        if let Ok(record) = serde_json::from_slice::<PublisherDelegation>(bytes) {
            let _ = record.record_cid();
        }

        if let Ok(record) = serde_json::from_slice::<Citem>(bytes) {
            let _ = record.record_type();
        }
        if let Ok(record) = serde_json::from_slice::<Grant>(bytes) {
            let _ = record.record_type();
        }
        if let Ok(record) = serde_json::from_slice::<Cenvelope>(bytes) {
            let _ = record.record_type();
        }
        if let Ok(record) = serde_json::from_slice::<DeviceEnvelope>(bytes) {
            let _ = record.record_type();
        }
        if let Ok(record) = serde_json::from_slice::<PukRotation>(bytes) {
            let _ = record.record_type();
        }
        if let Ok(record) = serde_json::from_slice::<CastleEpochLink>(bytes) {
            let _ = record.record_type();
        }
        if let Ok(record) = serde_json::from_slice::<CastleHead>(bytes) {
            let _ = record.record_cid();
        }

        if let Ok(record) = serde_json::from_slice::<Kitem>(bytes) {
            let _ = record.record_cid();
        }
        if let Ok(record) = serde_json::from_slice::<Kenvelope>(bytes) {
            let _ = record.record_type();
        }
        if let Ok(record) = serde_json::from_slice::<KeepEpochLink>(bytes) {
            let _ = record.record_type();
        }
        if let Ok(record) = serde_json::from_slice::<KeepHead>(bytes) {
            let _ = record.record_cid();
        }
        if let Ok(record) = serde_json::from_slice::<KeepIndex>(bytes) {
            let _ = record.record_cid();
        }

        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes) {
            let _ = datamodel::record_cid(&value);
        }
    });
}

#[test]
fn encrypted_header_corpus_replays() {
    replay("encrypted_headers", |bytes| {
        let _ = CastlePayloadHeader::decode(bytes);
        let _ = KeepPayloadHeader::decode(bytes);
        let _ = KeepIndexPayloadV1::decode(bytes);
    });
}

#[test]
fn backup_manifest_corpus_replays() {
    replay("backup_manifest", |bytes| {
        if let Ok(manifest) = serde_json::from_slice::<BackupManifest>(bytes) {
            let _ = manifest.validate_with(&BackupLimits::DEFAULT);
        }
    });
}
