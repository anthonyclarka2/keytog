//! Deterministic replay of every checked-in fuzz seed and regression for the
//! Seam 2 parser families.
//!
//! These tests call the real bounded parsers with normal limits. They run under
//! `cargo test --workspace --locked`, so a checked-in crash is replayed on every
//! pull request even when the nightly `cargo-fuzz` toolchain is unavailable.

use std::path::{Path, PathBuf};

use keytog_atproto::local::{
    LocalRecordArchive, LocalRecordArchiveFormat, LocalRecordArchiveLimits, LocalReplicaAdapter,
};
use keytog_atproto::oauth::parse_token_response;
use keytog_atproto::space::{CASTLE_SPACE_TYPE, KEEP_SPACE_TYPE, SpaceMember, SpacePolicy};
use keytog_atproto::{StorageError, space_scope};

const REPOSITORY_DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const VAULT_ID: &str = "0192f03a-7c8b-7000-8000-112233445566";
const MAX_ARCHIVE_BYTES: usize = 4 * 1024 * 1024;
const MAX_RECORDS: usize = 64;
const MAX_RECORD_DEPTH: usize = 32;
const MAX_RECORD_NODES: usize = 4096;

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

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap_or_default()
}

struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        Self(std::env::temp_dir().join(format!("keytog-fuzz-corpus-{name}-{}", std::process::id())))
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn local_archive_corpus_replays() {
    let limits = LocalRecordArchiveLimits::new(
        MAX_ARCHIVE_BYTES,
        MAX_RECORDS,
        MAX_RECORD_DEPTH,
        MAX_RECORD_NODES,
    )
    .expect("fixed archive limits");

    for path in files_for("local_archive") {
        let directory = TestDir::new("local-archive");
        let adapter = LocalReplicaAdapter::open(&directory.0, REPOSITORY_DID, VAULT_ID)
            .await
            .expect("open local replica");
        let bytes =
            std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
        let archive = LocalRecordArchive {
            format: LocalRecordArchiveFormat::LocalRecordArchiveV1,
            bytes,
        };
        let _ = adapter.import_records(&archive, &limits).await;
    }
}

#[test]
fn space_oauth_json_corpus_replays() {
    for path in files_for("space_oauth_json") {
        let bytes =
            std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));

        if let Ok(policy) = serde_json::from_slice::<SpacePolicy>(&bytes) {
            let _ = policy.validate_for_type(KEEP_SPACE_TYPE);
            let _ = policy.validate_for_type(CASTLE_SPACE_TYPE);
        }

        if let Ok(member) = serde_json::from_slice::<SpaceMember>(&bytes) {
            let _ = SpaceMember::new(member.did.as_str(), member.read, member.write);
        }

        let parsed_token = parse_token_response(&bytes);
        if path.file_name().and_then(|name| name.to_str()) == Some("token_response.json") {
            assert!(
                parsed_token.is_ok(),
                "valid token response seed was rejected"
            );
        }
        if path.file_name().and_then(|name| name.to_str()) == Some("malformed_token_response.json")
        {
            assert!(matches!(parsed_token, Err(StorageError::Auth)));
        }

        let fields: Vec<&str> = bytes.split(|byte| *byte == 0).map(text).collect();
        if let Some(head) = fields.get(..3) {
            let tail = fields.get(3..).unwrap_or_default();
            let _ = space_scope(head[0], head[1], head[2], tail, tail, tail);
        }
    }
}

#[test]
fn token_response_parser_rejects_oversized_input() {
    let bytes = vec![b' '; 64 * 1024 + 1];
    assert!(matches!(
        parse_token_response(&bytes),
        Err(StorageError::ResourceLimit)
    ));
}
