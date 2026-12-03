//! Interprocess lock and `StorageAdapter` metadata integration tests (`SM-25`).
//!
//! Every store takes an exclusive OS lock for its lifetime. These tests prove
//! contention fails immediately, that distinct resources inside one directory
//! do not alias each other, that lock files are owner-only, and that dropping a
//! store releases the lock.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use keytog_atproto::{
    FileAnchorPublisher, FileCastleHeadStore, FileKeepHeadStore, FileKeepIndexStore, FileLock,
    HostileMutation, HostilePdsAdapter, LocalReplicaAdapter, MemoryAdapter, PdsConfig,
    PublicPdsAdapter, ResponseLimits, StorageAdapter, StorageError,
};
use keytog_core::castle::DeviceSigningKey;
use keytog_core::container::VaultId;
use keytog_core::keep::KeepTrustPin;
use keytog_core::keys::{RootSeed, XWingPrivateKey};
use keytog_core::town::{TakSigningKey, TownTrustPin};
use serde_json::json;
use wiremock::matchers::{method, path as wire_path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const VAULT: &str = "0192f03a-7c8b-7000-8000-112233445566";
static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!(
            "keytog-locks-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        )))
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn town_pin() -> TownTrustPin {
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
    TownTrustPin::new(REPOSITORY, VaultId::new([0x11; 16]), &tak.did_key()).expect("town pin")
}

fn keep_pin() -> KeepTrustPin {
    let principal = DeviceSigningKey::from_seed(&[3u8; 32]).expect("principal");
    let recovery = XWingPrivateKey::from_root_seed(&RootSeed::from_bytes([0x22; 32])).public_key();
    KeepTrustPin::new(
        REPOSITORY,
        VaultId::new([0x11; 16]),
        &recovery,
        &principal.did_key(),
    )
    .expect("keep pin")
}

fn limits() -> ResponseLimits {
    ResponseLimits::new(64 * 1024, 64 * 1024, 64 * 1024).expect("limits")
}

#[tokio::test]
async fn second_local_open_conflicts_before_journal_recovery() {
    let dir = TestDir::new();
    let first = LocalReplicaAdapter::open(&dir.0, REPOSITORY, VAULT)
        .await
        .expect("first open");

    let records = dir.0.join("records").join("dev.keytog.entry");
    std::fs::create_dir_all(&records).expect("records directory");
    let record = records.join("abc.json");
    std::fs::write(&record, br#"{"cid":"unused","value":{}}"#).expect("record file");

    // A real recovery journal whose `old: None` operation would delete the
    // record. A second open must fail on the lock before it parses or applies
    // this journal.
    let journal_bytes =
        br#"{"version":1,"operations":[{"collection":"dev.keytog.entry","rkey":"abc","old":null}]}"#;
    let journal = dir.0.join("journal.json");
    std::fs::write(&journal, journal_bytes).expect("journal");

    let second = LocalReplicaAdapter::open(&dir.0, REPOSITORY, VAULT).await;
    assert!(matches!(second, Err(StorageError::Conflict)));
    assert_eq!(
        std::fs::read(&journal).expect("journal still readable"),
        journal_bytes.as_slice()
    );
    assert!(record.is_file(), "journal recovery must not have run");

    drop(first);
    let reopened = LocalReplicaAdapter::open(&dir.0, REPOSITORY, VAULT)
        .await
        .expect("reopen after drop");
    assert!(!journal.exists(), "journal recovered after the lock opened");
    assert!(!record.exists(), "recovery applied the staged operation");
    drop(reopened);
}

#[tokio::test]
async fn second_anchor_publisher_conflicts() {
    let dir = TestDir::new();
    let path = dir.0.join("anchors.jsonl");
    let first = FileAnchorPublisher::open(&path)
        .await
        .expect("first publisher");
    assert!(matches!(
        FileAnchorPublisher::open(&path).await,
        Err(StorageError::Conflict)
    ));
    drop(first);
    FileAnchorPublisher::open(&path)
        .await
        .expect("reopen after drop");
}

#[tokio::test]
async fn second_castle_head_store_conflicts() {
    let dir = TestDir::new();
    let path = dir.0.join("castle.jsonl");
    let pin = town_pin();
    let first = FileCastleHeadStore::open(&path, &pin)
        .await
        .expect("first store");
    assert!(matches!(
        FileCastleHeadStore::open(&path, &pin).await,
        Err(StorageError::Conflict)
    ));
    drop(first);
    FileCastleHeadStore::open(&path, &pin)
        .await
        .expect("reopen after drop");
}

#[tokio::test]
async fn second_keep_head_store_conflicts() {
    let dir = TestDir::new();
    let path = dir.0.join("keep-head.jsonl");
    let pin = keep_pin();
    let first = FileKeepHeadStore::open(&path, &pin)
        .await
        .expect("first store");
    assert!(matches!(
        FileKeepHeadStore::open(&path, &pin).await,
        Err(StorageError::Conflict)
    ));
    drop(first);
    FileKeepHeadStore::open(&path, &pin)
        .await
        .expect("reopen after drop");
}

#[tokio::test]
async fn second_keep_index_store_conflicts() {
    let dir = TestDir::new();
    let path = dir.0.join("keep-index.jsonl");
    let pin = keep_pin();
    let first = FileKeepIndexStore::open(&path, &pin)
        .await
        .expect("first store");
    assert!(matches!(
        FileKeepIndexStore::open(&path, &pin).await,
        Err(StorageError::Conflict)
    ));
    drop(first);
    FileKeepIndexStore::open(&path, &pin)
        .await
        .expect("reopen after drop");
}

#[tokio::test]
async fn distinct_resources_in_one_directory_open_together() {
    let dir = TestDir::new();
    let replica = LocalReplicaAdapter::open(&dir.0, REPOSITORY, VAULT)
        .await
        .expect("replica");
    let anchor = FileAnchorPublisher::open(&dir.0.join("anchors.jsonl"))
        .await
        .expect("anchor");
    let castle = FileCastleHeadStore::open(&dir.0.join("castle.jsonl"), &town_pin())
        .await
        .expect("castle");
    let keep_head = FileKeepHeadStore::open(&dir.0.join("keep-head.jsonl"), &keep_pin())
        .await
        .expect("keep head");
    let keep_index = FileKeepIndexStore::open(&dir.0.join("keep-index.jsonl"), &keep_pin())
        .await
        .expect("keep index");

    for name in [
        ".keytog-lock",
        "anchors.jsonl.lock",
        "castle.jsonl.lock",
        "keep-head.jsonl.lock",
        "keep-index.jsonl.lock",
    ] {
        assert!(dir.0.join(name).is_file(), "missing lock file {name}");
    }

    drop((replica, anchor, castle, keep_head, keep_index));
}

#[cfg(unix)]
#[tokio::test]
async fn lock_files_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TestDir::new();
    let replica = LocalReplicaAdapter::open(&dir.0, REPOSITORY, VAULT)
        .await
        .expect("replica");
    let anchor = FileAnchorPublisher::open(&dir.0.join("anchors.jsonl"))
        .await
        .expect("anchor");

    for path in [dir.0.join(".keytog-lock"), dir.0.join("anchors.jsonl.lock")] {
        let metadata = std::fs::metadata(&path).expect("lock metadata");
        let mode = metadata.permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "unexpected mode on {}", path.display());
        assert_eq!(mode & 0o077, 0, "group/other bits on {}", path.display());
    }

    drop((replica, anchor));
}

#[cfg(unix)]
#[tokio::test]
async fn symlinked_lock_paths_are_rejected() {
    let dir = TestDir::new();
    std::fs::create_dir_all(&dir.0).expect("directory");
    let target = dir.0.join("target");
    std::fs::write(&target, b"target").expect("target file");

    let anchor_lock = dir.0.join("anchors.jsonl.lock");
    std::os::unix::fs::symlink(&target, &anchor_lock).expect("anchor symlink");
    assert!(matches!(
        FileAnchorPublisher::open(&dir.0.join("anchors.jsonl")).await,
        Err(StorageError::InvalidPath)
    ));
    assert!(matches!(
        FileLock::acquire(&anchor_lock),
        Err(StorageError::InvalidPath)
    ));

    let replica_lock = dir.0.join(".keytog-lock");
    std::os::unix::fs::symlink(&target, &replica_lock).expect("replica symlink");
    assert!(matches!(
        LocalReplicaAdapter::open(&dir.0, REPOSITORY, VAULT).await,
        Err(StorageError::InvalidPath)
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn group_readable_lock_file_is_rejected() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TestDir::new();
    std::fs::create_dir_all(&dir.0).expect("directory");
    let lock = dir.0.join("anchors.jsonl.lock");
    std::fs::write(&lock, b"").expect("lock file");
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o640)).expect("chmod");

    assert!(matches!(
        FileAnchorPublisher::open(&dir.0.join("anchors.jsonl")).await,
        Err(StorageError::InvalidPath)
    ));
}

#[tokio::test]
async fn storage_metadata_reports_bound_identifiers() {
    let memory = MemoryAdapter::new(REPOSITORY).expect("memory");
    assert_eq!(StorageAdapter::repository_did(&memory), Some(REPOSITORY));
    assert_eq!(StorageAdapter::vault_id(&memory), None);

    let dir = TestDir::new();
    let replica = LocalReplicaAdapter::open(&dir.0, REPOSITORY, VAULT)
        .await
        .expect("replica");
    assert_eq!(StorageAdapter::repository_did(&replica), Some(REPOSITORY));
    assert_eq!(StorageAdapter::vault_id(&replica), Some(VAULT));

    let hostile = HostilePdsAdapter::new(replica, HostileMutation::TruncateHead { seq: 1 });
    assert_eq!(StorageAdapter::repository_did(&hostile), Some(REPOSITORY));
    assert_eq!(StorageAdapter::vault_id(&hostile), Some(VAULT));
}

#[tokio::test]
async fn unconfigured_public_adapter_has_no_vault_id() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(wire_path("/xrpc/com.atproto.server.createSession"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accessJwt": "access-token",
            "refreshJwt": "refresh-token",
            "did": REPOSITORY,
        })))
        .mount(&server)
        .await;

    let adapter = PublicPdsAdapter::login(
        PdsConfig::new(
            &server.uri(),
            "alice.example",
            "app-password",
            REPOSITORY,
            limits(),
            false,
        )
        .expect("config"),
    )
    .await
    .expect("login");

    assert_eq!(StorageAdapter::repository_did(&adapter), Some(REPOSITORY));
    assert_eq!(StorageAdapter::vault_id(&adapter), None);
}
