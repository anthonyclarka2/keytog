//! End-to-end tests for the S3-compatible replica adapter.
//!
//! The mock S3 is a stateful in-process wiremock responder. It implements only
//! the operations the adapter uses: GET/PUT/DELETE objects, conditional
//! `If-Match`/`If-None-Match` evaluation, and ListObjectsV2 with continuation
//! tokens. Tests inspect its request log to assert conditional headers and the
//! blob-before-record transfer order.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use keytog_atproto::local::LocalReplicaAdapter;
use keytog_atproto::s3::{
    S3Clock, S3LeasePolicy, S3Limits, S3ReplicaAdapter, S3ReplicaConfig, S3Timeouts,
};
use keytog_atproto::{
    BlobRef, MemoryAdapter, StorageAdapter, StorageError, TransferVerifyContext, sync_replica,
};
use keytog_core::backup::BackupLimits;
use serde_json::{Value, json};
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const VAULT_ID: &str = "11111111-1111-1111-1111-111111111111";
const BUCKET: &str = "test-bucket";
const PREFIX: &str = "vaults/test";
const COLLECTION: &str = "dev.keytog.entry";
const CITEM: &str = "dev.keytog.citem";
const ACCESS_KEY: &str = "AKIDEXAMPLE";
const SECRET_KEY: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!(
            "keytog-s3-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        )))
    }

    fn write_credentials(&self) -> PathBuf {
        std::fs::create_dir_all(&self.0).expect("credentials directory");
        let path = self.0.join("credentials");
        std::fs::write(
            &path,
            format!(
                "[default]\naws_access_key_id = {ACCESS_KEY}\naws_secret_access_key = {SECRET_KEY}\n"
            ),
        )
        .expect("credentials file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("owner-only credentials");
        }
        path
    }

    fn local_root(&self) -> PathBuf {
        self.0.join("local")
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug)]
struct ManualClock {
    now: AtomicI64,
}

impl ManualClock {
    fn new(now: i64) -> Self {
        Self {
            now: AtomicI64::new(now),
        }
    }

    fn advance(&self, seconds: i64) {
        self.now.fetch_add(seconds, Ordering::SeqCst);
    }
}

impl S3Clock for ManualClock {
    fn unix_seconds(&self) -> i64 {
        self.now.load(Ordering::SeqCst)
    }
}

#[derive(Clone, Debug)]
struct MockObject {
    body: Vec<u8>,
    etag: String,
}

#[derive(Clone, Debug)]
struct LogEntry {
    method: String,
    path: String,
    if_match: Option<String>,
    if_none_match: Option<String>,
}

#[derive(Debug, Default)]
struct MockState {
    objects: BTreeMap<String, MockObject>,
    etag_counter: u64,
    log: Vec<LogEntry>,
    record_put_count: usize,
    lease_put_count: usize,
    fail_record_put_at: Option<usize>,
    fail_next_lease_put: bool,
    race_record_put_at: Option<usize>,
    race_next_record_put: bool,
    race_next_replica_put: bool,
    advance_clock_at_record_put: Option<(usize, Arc<ManualClock>, i64, bool)>,
    takeover_at_record_put: Option<(usize, Arc<ManualClock>, bool)>,
}

impl MockState {
    fn put(&mut self, key: String, body: Vec<u8>) -> String {
        self.etag_counter = self.etag_counter.saturating_add(1);
        let etag = format!("\"{:016x}\"", self.etag_counter);
        self.objects.insert(
            key,
            MockObject {
                body,
                etag: etag.clone(),
            },
        );
        etag
    }

    fn log(&mut self, request: &Request) {
        if self.log.len() >= 10_000 {
            return;
        }
        self.log.push(LogEntry {
            method: request.method.as_str().to_string(),
            path: request.url.path().to_string(),
            if_match: header(request, "if-match"),
            if_none_match: header(request, "if-none-match"),
        });
    }
}

#[derive(Clone, Debug, Default)]
struct MockS3 {
    state: Arc<Mutex<MockState>>,
}

impl MockS3 {
    fn seed(&self, key: &str, body: Vec<u8>) {
        self.lock().put(key.to_string(), body);
    }

    fn remove(&self, key: &str) {
        self.lock().objects.remove(key);
    }

    fn body(&self, key: &str) -> Option<Vec<u8>> {
        self.lock()
            .objects
            .get(key)
            .map(|object| object.body.clone())
    }

    fn exists(&self, key: &str) -> bool {
        self.lock().objects.contains_key(key)
    }

    fn clear_log(&self) {
        self.lock().log.clear();
    }

    fn log(&self) -> Vec<LogEntry> {
        self.lock().log.clone()
    }

    fn fail_record_put_at(&self, index: usize) {
        let mut state = self.lock();
        state.fail_record_put_at = Some(state.record_put_count + index);
    }

    fn race_record_put_at(&self, index: usize) {
        let mut state = self.lock();
        state.race_record_put_at = Some(state.record_put_count + index);
    }

    fn race_next_record_put(&self) {
        self.lock().race_next_record_put = true;
    }

    fn race_next_replica_put(&self) {
        self.lock().race_next_replica_put = true;
    }

    fn advance_clock_at_record_put(
        &self,
        index: usize,
        clock: Arc<ManualClock>,
        seconds: i64,
        fail_refresh: bool,
    ) {
        let mut state = self.lock();
        state.advance_clock_at_record_put =
            Some((state.record_put_count + index, clock, seconds, fail_refresh));
    }

    fn takeover_at_record_put(&self, index: usize, clock: Arc<ManualClock>, fail_put: bool) {
        let mut state = self.lock();
        state.takeover_at_record_put = Some((state.record_put_count + index, clock, fail_put));
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MockState> {
        self.state.lock().expect("mock state")
    }
}

impl Respond for MockS3 {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let mut state = self.lock();
        state.log(request);
        let path = percent_decode(request.url.path());
        let trimmed = path.trim_start_matches('/');
        let (bucket, key) = trimmed.split_once('/').unwrap_or((trimmed, ""));
        if bucket != BUCKET {
            return s3_error(404, "NoSuchBucket");
        }
        let if_match = header(request, "if-match");
        let if_none_match = header(request, "if-none-match");
        if request.method.as_str() == "GET"
            && request.url.query_pairs().any(|(key, _)| key == "list-type")
        {
            return list_page(&state, request, key);
        }
        match request.method.as_str() {
            "HEAD" => match state.objects.get(key) {
                Some(object) => {
                    ResponseTemplate::new(200).insert_header("ETag", object.etag.as_str())
                }
                None => ResponseTemplate::new(404),
            },
            "GET" => match state.objects.get(key) {
                Some(object) => ResponseTemplate::new(200)
                    .insert_header("ETag", object.etag.as_str())
                    .set_body_bytes(object.body.clone()),
                None => s3_error(404, "NoSuchKey"),
            },
            "PUT" => {
                if if_none_match.as_deref() == Some("*") && state.objects.contains_key(key) {
                    return s3_error(412, "PreconditionFailed");
                }
                if let Some(expected) = if_match.as_deref()
                    && !state
                        .objects
                        .get(key)
                        .is_some_and(|object| object.etag == expected)
                {
                    return s3_error(412, "PreconditionFailed");
                }
                if key.contains("/records/") && state.race_next_record_put {
                    state.race_next_record_put = false;
                    return s3_error(412, "PreconditionFailed");
                }
                if key.ends_with("/replica.json") && state.race_next_replica_put {
                    state.race_next_replica_put = false;
                    state.put(key.to_string(), replica_body(99));
                    return s3_error(412, "PreconditionFailed");
                }
                if key.ends_with("/lease.json") {
                    state.lease_put_count += 1;
                    if state.fail_next_lease_put {
                        state.fail_next_lease_put = false;
                        return s3_error(500, "InternalError");
                    }
                }
                if key.contains("/records/") {
                    state.record_put_count += 1;
                    if let Some((index, clock, seconds, fail_refresh)) =
                        state.advance_clock_at_record_put.take()
                    {
                        if index == state.record_put_count {
                            clock.advance(seconds);
                            if fail_refresh {
                                state.fail_next_lease_put = true;
                            }
                        } else {
                            state.advance_clock_at_record_put =
                                Some((index, clock, seconds, fail_refresh));
                        }
                    }
                    if let Some((index, clock, fail_put)) = state.takeover_at_record_put.take() {
                        if index == state.record_put_count {
                            simulate_takeover(&mut state, &clock);
                            if fail_put {
                                return s3_error(500, "InternalError");
                            }
                        } else {
                            state.takeover_at_record_put = Some((index, clock, fail_put));
                        }
                    }
                    if state.race_record_put_at == Some(state.record_put_count) {
                        state.race_record_put_at = None;
                        state.put(
                            key.to_string(),
                            record_body(
                                &json!({"$type": COLLECTION, "value": "committed-by-other"}),
                            ),
                        );
                        return s3_error(500, "InternalError");
                    }
                    if state.fail_record_put_at == Some(state.record_put_count) {
                        return s3_error(500, "InternalError");
                    }
                }
                let etag = state.put(key.to_string(), request.body.clone());
                ResponseTemplate::new(200).insert_header("ETag", etag)
            }
            "DELETE" => {
                let Some(object) = state.objects.get(key) else {
                    return s3_error(404, "NoSuchKey");
                };
                if let Some(expected) = if_match.as_deref()
                    && object.etag != expected
                {
                    return s3_error(412, "PreconditionFailed");
                }
                state.objects.remove(key);
                ResponseTemplate::new(204)
            }
            _ => s3_error(405, "MethodNotAllowed"),
        }
    }
}

fn simulate_takeover(state: &mut MockState, clock: &ManualClock) {
    let now = clock.unix_seconds();
    state.put(lease_key(), lease_body("other-owner", now + 60, 999));
    if let Some(object) = state.objects.get(&replica_key()) {
        let mut metadata: Value = serde_json::from_slice(&object.body).expect("replica json");
        metadata["fencingToken"] = json!(999);
        state.put(
            replica_key(),
            serde_json::to_vec(&metadata).expect("replica json"),
        );
    }
    if let Some(object) = state.objects.get(&journal_key()) {
        let mut journal: Value = serde_json::from_slice(&object.body).expect("journal json");
        journal["leaseOwner"] = json!("other-owner");
        journal["fencingToken"] = json!(999);
        state.put(
            journal_key(),
            serde_json::to_vec(&journal).expect("journal json"),
        );
    }
}

fn list_page(state: &MockState, request: &Request, key: &str) -> ResponseTemplate {
    if !key.is_empty() {
        return s3_error(404, "NoSuchKey");
    }
    let mut params = BTreeMap::new();
    for (name, value) in request.url.query_pairs() {
        params.insert(name.into_owned(), value.into_owned());
    }
    let prefix = params.get("prefix").cloned().unwrap_or_default();
    let max_keys = params
        .get("max-keys")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(1000);
    let offset = params
        .get("continuation-token")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    let keys: Vec<&String> = state
        .objects
        .keys()
        .filter(|key| key.starts_with(&prefix))
        .collect();
    let start = offset.min(keys.len());
    let end = start.saturating_add(max_keys).min(keys.len());
    let truncated = end < keys.len();
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><Name>test-bucket</Name>",
    );
    for key in &keys[start..end] {
        xml.push_str("<Contents><Key>");
        xml.push_str(&xml_escape(key));
        xml.push_str("</Key><Size>1</Size></Contents>");
    }
    xml.push_str(&format!("<IsTruncated>{truncated}</IsTruncated>"));
    if truncated {
        xml.push_str(&format!(
            "<NextContinuationToken>{end}</NextContinuationToken>"
        ));
    }
    xml.push_str("</ListBucketResult>");
    ResponseTemplate::new(200)
        .insert_header("Content-Type", "application/xml")
        .set_body_string(xml)
}

fn s3_error(status: u16, code: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_string(format!("<Error><Code>{code}</Code></Error>"))
}

fn header(request: &Request, name: &str) -> Option<String> {
    request
        .headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
        {
            decoded.push((high << 4) | low);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

async fn setup() -> (MockServer, MockS3, TestDir) {
    let server = MockServer::start().await;
    let mock = MockS3::default();
    Mock::given(any())
        .respond_with(mock.clone())
        .mount(&server)
        .await;
    (server, mock, TestDir::new())
}

fn config(server: &MockServer, dir: &TestDir) -> S3ReplicaConfig {
    S3ReplicaConfig::new(
        &server.uri(),
        BUCKET,
        PREFIX,
        dir.write_credentials(),
        "us-east-1",
        REPOSITORY,
        VAULT_ID,
    )
    .expect("config")
}

fn lease_config(server: &MockServer, dir: &TestDir, clock: Arc<ManualClock>) -> S3ReplicaConfig {
    config(server, dir).with_lease_policy(
        S3LeasePolicy::new(Duration::from_secs(30), Duration::from_secs(5))
            .expect("lease policy")
            .with_clock(clock),
    )
}

async fn open_with_clock(
    server: &MockServer,
    dir: &TestDir,
    clock: Arc<ManualClock>,
) -> S3ReplicaAdapter {
    S3ReplicaAdapter::open(lease_config(server, dir, clock))
        .await
        .expect("open")
}

async fn open(server: &MockServer, dir: &TestDir) -> S3ReplicaAdapter {
    S3ReplicaAdapter::open(config(server, dir))
        .await
        .expect("open")
}

fn replica_key() -> String {
    format!("{PREFIX}/replica.json")
}

fn journal_key() -> String {
    format!("{PREFIX}/journal.json")
}

fn lease_key() -> String {
    format!("{PREFIX}/lease.json")
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs()
        .try_into()
        .expect("unix seconds fit i64")
}

fn lease_body(owner: &str, expires_at: i64, fencing_token: u64) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "version": 1,
        "owner": owner,
        "expiresAt": expires_at,
        "fencingToken": fencing_token,
    }))
    .expect("lease json")
}

fn record_key(collection: &str, rkey: &str) -> String {
    format!("{PREFIX}/records/{collection}/{rkey}.json")
}

fn blob_key(cid: &str) -> String {
    format!("{PREFIX}/blobs/{cid}")
}

fn replica_body(revision: u64) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "formatVersion": 1,
        "vaultId": VAULT_ID,
        "repositoryDid": REPOSITORY,
        "revision": revision,
    }))
    .expect("replica json")
}

fn record_object(value: &Value) -> Value {
    let cid = keytog_core::datamodel::record_cid(value)
        .expect("record cid")
        .to_string();
    json!({"cid": cid, "value": value})
}

fn record_body(value: &Value) -> Vec<u8> {
    serde_json::to_vec(&record_object(value)).expect("record json")
}

fn journal_body(base_revision: u64, operations: &[Value]) -> Vec<u8> {
    journal_body_with_lease(base_revision, operations, None, None)
}

fn journal_body_with_lease(
    base_revision: u64,
    operations: &[Value],
    lease_owner: Option<&str>,
    fencing_token: Option<u64>,
) -> Vec<u8> {
    let mut journal = json!({
        "version": 1,
        "baseRevision": base_revision,
        "operations": operations,
    });
    if let Some(owner) = lease_owner {
        journal["leaseOwner"] = json!(owner);
    }
    if let Some(token) = fencing_token {
        journal["fencingToken"] = json!(token);
    }
    serde_json::to_vec(&journal).expect("journal json")
}

fn journal_operation(
    collection: &str,
    rkey: &str,
    old: Option<&Value>,
    new: Option<&Value>,
) -> Value {
    json!({
        "collection": collection,
        "rkey": rkey,
        "old": old.map(record_object),
        "newCid": new.map(|value| {
            keytog_core::datamodel::record_cid(value)
                .expect("new record cid")
                .to_string()
        }),
    })
}

fn revision_number(revision: &keytog_atproto::StoreRevision) -> u64 {
    revision
        .as_str()
        .split_once(':')
        .expect("revision includes etag")
        .0
        .parse()
        .expect("numeric revision")
}

#[tokio::test]
async fn open_creates_and_validates_replica_metadata() {
    let (server, mock, dir) = setup().await;
    let adapter = open(&server, &dir).await;
    assert_eq!(adapter.repository_did(), REPOSITORY);
    assert_eq!(adapter.vault_id(), VAULT_ID);
    let metadata: Value =
        serde_json::from_slice(&mock.body(&replica_key()).expect("metadata")).expect("json");
    assert_eq!(metadata["formatVersion"], 1);
    assert_eq!(metadata["vaultId"], VAULT_ID);
    assert_eq!(metadata["repositoryDid"], REPOSITORY);
    assert_eq!(metadata["revision"], 0);
    let create = mock
        .log()
        .into_iter()
        .find(|entry| entry.method == "PUT" && entry.path.ends_with("/replica.json"))
        .expect("conditional create");
    assert_eq!(create.if_none_match.as_deref(), Some("*"));

    open(&server, &dir).await;

    let other_did = S3ReplicaConfig::new(
        &server.uri(),
        BUCKET,
        PREFIX,
        dir.write_credentials(),
        "us-east-1",
        "did:plc:zzzzzzzzzzzzzzzzzzzzzzzz",
        VAULT_ID,
    )
    .expect("config");
    assert!(matches!(
        S3ReplicaAdapter::open(other_did).await,
        Err(StorageError::Config(_))
    ));
    let other_vault = S3ReplicaConfig::new(
        &server.uri(),
        BUCKET,
        PREFIX,
        dir.write_credentials(),
        "us-east-1",
        REPOSITORY,
        "22222222-2222-2222-2222-222222222222",
    )
    .expect("config");
    assert!(matches!(
        S3ReplicaAdapter::open(other_vault).await,
        Err(StorageError::Config(_))
    ));

    mock.seed(
        &replica_key(),
        br#"{"formatVersion":2,"vaultId":"11111111-1111-1111-1111-111111111111","repositoryDid":"did:plc:abcdefghijklmnopqrstuvwx","revision":0}"#.to_vec(),
    );
    assert!(matches!(
        S3ReplicaAdapter::open(config(&server, &dir)).await,
        Err(StorageError::MalformedArchive)
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn credentials_must_be_owner_only_and_not_a_symlink() {
    use std::os::unix::fs::PermissionsExt;

    let (server, _mock, dir) = setup().await;
    let path = dir.write_credentials();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    let insecure = S3ReplicaConfig::new(
        &server.uri(),
        BUCKET,
        PREFIX,
        &path,
        "us-east-1",
        REPOSITORY,
        VAULT_ID,
    )
    .expect("config");
    assert!(matches!(
        S3ReplicaAdapter::open(insecure).await,
        Err(StorageError::InvalidPath)
    ));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let link = dir.0.join("credentials-link");
    std::os::unix::fs::symlink(&path, &link).expect("symlink");
    let linked = S3ReplicaConfig::new(
        &server.uri(),
        BUCKET,
        PREFIX,
        &link,
        "us-east-1",
        REPOSITORY,
        VAULT_ID,
    )
    .expect("config");
    assert!(matches!(
        S3ReplicaAdapter::open(linked).await,
        Err(StorageError::InvalidPath)
    ));
}

#[test]
fn config_validates_identity_transport_and_limits() {
    let dir = TestDir::new();
    let credentials = dir.write_credentials();
    assert!(
        S3ReplicaConfig::new(
            "https://s3.example.com",
            BUCKET,
            PREFIX,
            &credentials,
            "us-east-1",
            REPOSITORY,
            VAULT_ID,
        )
        .is_ok()
    );
    for (endpoint, bucket, prefix, region, did, vault) in [
        (
            "http://example.com",
            BUCKET,
            PREFIX,
            "us-east-1",
            REPOSITORY,
            VAULT_ID,
        ),
        (
            "https://s3.example.com/path",
            BUCKET,
            PREFIX,
            "us-east-1",
            REPOSITORY,
            VAULT_ID,
        ),
        (
            "https://s3.example.com",
            "",
            PREFIX,
            "us-east-1",
            REPOSITORY,
            VAULT_ID,
        ),
        (
            "https://s3.example.com",
            BUCKET,
            "",
            "us-east-1",
            REPOSITORY,
            VAULT_ID,
        ),
        (
            "https://s3.example.com",
            BUCKET,
            PREFIX,
            "",
            REPOSITORY,
            VAULT_ID,
        ),
        (
            "https://s3.example.com",
            BUCKET,
            PREFIX,
            "us-east-1",
            "not-a-did",
            VAULT_ID,
        ),
        (
            "https://s3.example.com",
            BUCKET,
            PREFIX,
            "us-east-1",
            REPOSITORY,
            "",
        ),
    ] {
        assert!(
            S3ReplicaConfig::new(endpoint, bucket, prefix, &credentials, region, did, vault)
                .is_err(),
            "accepted {endpoint} {bucket} {prefix:?} {region:?} {did:?} {vault:?}"
        );
    }
    assert!(
        S3ReplicaConfig::new(
            "http://127.0.0.1:9000",
            BUCKET,
            PREFIX,
            &credentials,
            "us-east-1",
            REPOSITORY,
            VAULT_ID,
        )
        .is_ok()
    );
    assert!(S3Limits::new(0, 1, 1, 1).is_err());
    assert!(S3Limits::new(1, 0, 1, 1).is_err());
    assert!(S3Limits::new(1, 1, 0, 1).is_err());
    assert!(S3Limits::new(1, 1, 1, 0).is_err());
    assert!(S3Timeouts::new(std::time::Duration::ZERO, std::time::Duration::from_secs(1)).is_err());
    assert!(S3Timeouts::new(std::time::Duration::from_secs(1), std::time::Duration::ZERO).is_err());
}

#[tokio::test]
async fn adapter_debug_redacts_credentials() {
    let (server, _mock, dir) = setup().await;
    let adapter = open(&server, &dir).await;
    let debug = format!("{adapter:?}");
    assert!(!debug.contains(SECRET_KEY));
    assert!(!debug.contains(ACCESS_KEY));
    assert!(debug.contains("[redacted]"));
}

#[tokio::test]
async fn open_rolls_back_batch_record_writes_before_the_replica_commit() {
    let (server, mock, dir) = setup().await;
    let first_old = json!({"$type": COLLECTION, "value": "first-old"});
    let first_new = json!({"$type": COLLECTION, "value": "first-new"});
    let second_old = json!({"$type": COLLECTION, "value": "second-old"});
    let third_created = json!({"$type": COLLECTION, "value": "third-created"});
    mock.seed(&replica_key(), replica_body(3));
    mock.seed(&record_key(COLLECTION, "first"), record_body(&first_new));
    mock.remove(&record_key(COLLECTION, "second"));
    mock.seed(
        &record_key(COLLECTION, "third"),
        record_body(&third_created),
    );
    mock.seed(
        &journal_key(),
        journal_body(
            3,
            &[
                journal_operation(COLLECTION, "first", Some(&first_old), Some(&first_new)),
                journal_operation(COLLECTION, "second", Some(&second_old), None),
                journal_operation(COLLECTION, "third", None, Some(&third_created)),
            ],
        ),
    );
    mock.clear_log();

    let adapter = open(&server, &dir).await;
    assert_eq!(
        adapter
            .get_record(COLLECTION, "first")
            .await
            .expect("first")
            .expect("restored")
            .value,
        first_old
    );
    assert_eq!(
        adapter
            .get_record(COLLECTION, "second")
            .await
            .expect("second")
            .expect("restored")
            .value,
        second_old
    );
    assert!(
        adapter
            .get_record(COLLECTION, "third")
            .await
            .expect("third")
            .is_none()
    );
    assert!(!mock.exists(&journal_key()));
    let record_writes: Vec<String> = mock
        .log()
        .into_iter()
        .filter(|entry| entry.method == "PUT" && entry.path.contains("/records/"))
        .map(|entry| entry.path)
        .collect();
    assert_eq!(record_writes.len(), 2);
    assert!(record_writes[0].ends_with("/second.json"));
    assert!(record_writes[1].ends_with("/first.json"));
}

#[tokio::test]
async fn active_lease_blocks_open_recovery_and_leaves_the_journal_untouched() {
    let (server, mock, dir) = setup().await;
    let old = json!({"$type": COLLECTION, "value": "old"});
    let new = json!({"$type": COLLECTION, "value": "new"});
    mock.seed(&replica_key(), replica_body(0));
    mock.seed(&record_key(COLLECTION, "item"), record_body(&new));
    mock.seed(
        &journal_key(),
        journal_body(
            0,
            &[journal_operation(
                COLLECTION,
                "item",
                Some(&old),
                Some(&new),
            )],
        ),
    );
    mock.seed(&lease_key(), lease_body("active-owner", unix_now() + 60, 1));

    let error = S3ReplicaAdapter::open(config(&server, &dir))
        .await
        .expect_err("active lease blocks recovery");
    assert!(matches!(error, StorageError::Conflict));
    assert!(mock.exists(&journal_key()), "journal must survive");
    let stored: Value = serde_json::from_slice(
        &mock
            .body(&record_key(COLLECTION, "item"))
            .expect("record survives"),
    )
    .expect("json");
    assert_eq!(stored["value"], new);
    let metadata: Value =
        serde_json::from_slice(&mock.body(&replica_key()).expect("metadata")).expect("json");
    assert_eq!(metadata["revision"], 0);
    assert!(
        mock.log()
            .iter()
            .all(|entry| entry.method == "GET" || entry.method == "HEAD"),
        "an active lease must not trigger a write"
    );
}

#[tokio::test]
async fn active_lease_blocks_mutations_before_journal_or_record_writes() {
    let (server, mock, dir) = setup().await;
    let adapter = open(&server, &dir).await;
    mock.seed(&lease_key(), lease_body("active-owner", unix_now() + 60, 9));
    mock.clear_log();

    let error = adapter
        .create_record(COLLECTION, "blocked", &json!({"$type": COLLECTION}))
        .await
        .expect_err("active lease blocks mutation");
    assert!(matches!(error, StorageError::Conflict));
    assert!(!mock.exists(&journal_key()));
    assert!(!mock.exists(&record_key(COLLECTION, "blocked")));
    assert!(
        mock.log()
            .iter()
            .all(|entry| entry.method == "GET" || entry.method == "HEAD"),
        "the losing writer must not mutate before the lease check"
    );
}

#[tokio::test]
async fn expired_lease_allows_takeover_and_journal_recovery() {
    let (server, mock, dir) = setup().await;
    let clock = Arc::new(ManualClock::new(1_000_000));
    let old = json!({"$type": COLLECTION, "value": "old"});
    let new = json!({"$type": COLLECTION, "value": "new"});
    mock.seed(&replica_key(), replica_body(0));
    mock.seed(&record_key(COLLECTION, "item"), record_body(&new));
    mock.seed(
        &journal_key(),
        journal_body(
            0,
            &[journal_operation(
                COLLECTION,
                "item",
                Some(&old),
                Some(&new),
            )],
        ),
    );
    mock.seed(&lease_key(), lease_body("expired-owner", 1_000_000 - 10, 7));

    let adapter = open_with_clock(&server, &dir, Arc::clone(&clock)).await;
    assert_eq!(
        adapter
            .get_record(COLLECTION, "item")
            .await
            .expect("get")
            .expect("restored")
            .value,
        old
    );
    assert!(!mock.exists(&journal_key()));
    assert!(!mock.exists(&lease_key()));
    let metadata: Value =
        serde_json::from_slice(&mock.body(&replica_key()).expect("metadata")).expect("json");
    assert_eq!(metadata["revision"], 0);
    assert_eq!(metadata["fencingToken"], 8);
}

#[tokio::test]
async fn lease_clock_skew_boundary_is_deterministic() {
    let clock = Arc::new(ManualClock::new(1_000_000));

    // Active until expiresAt + 5s; one second inside the boundary still blocks.
    let (server, mock, dir) = setup().await;
    let old = json!({"$type": COLLECTION, "value": "old"});
    let new = json!({"$type": COLLECTION, "value": "new"});
    mock.seed(&replica_key(), replica_body(0));
    mock.seed(&record_key(COLLECTION, "item"), record_body(&new));
    mock.seed(
        &journal_key(),
        journal_body(
            0,
            &[journal_operation(
                COLLECTION,
                "item",
                Some(&old),
                Some(&new),
            )],
        ),
    );
    mock.seed(&lease_key(), lease_body("inside-skew", 999_996, 1));
    assert!(matches!(
        S3ReplicaAdapter::open(lease_config(&server, &dir, Arc::clone(&clock))).await,
        Err(StorageError::Conflict)
    ));
    assert!(mock.exists(&journal_key()));

    // At exactly expiresAt + skew the lease is expired and recovery is allowed.
    let (server, mock, dir) = setup().await;
    mock.seed(&replica_key(), replica_body(0));
    mock.seed(&record_key(COLLECTION, "item"), record_body(&new));
    mock.seed(
        &journal_key(),
        journal_body(
            0,
            &[journal_operation(
                COLLECTION,
                "item",
                Some(&old),
                Some(&new),
            )],
        ),
    );
    mock.seed(&lease_key(), lease_body("at-skew", 999_995, 1));
    open_with_clock(&server, &dir, Arc::clone(&clock)).await;
    assert!(!mock.exists(&journal_key()));
    assert!(!mock.exists(&lease_key()));
}

#[tokio::test]
async fn malformed_lease_objects_fail_closed_without_recovery() {
    let (server, mock, dir) = setup().await;
    let old = json!({"$type": COLLECTION, "value": "old"});
    let new = json!({"$type": COLLECTION, "value": "new"});
    mock.seed(&replica_key(), replica_body(0));
    mock.seed(&record_key(COLLECTION, "item"), record_body(&new));
    mock.seed(
        &journal_key(),
        journal_body(
            0,
            &[journal_operation(
                COLLECTION,
                "item",
                Some(&old),
                Some(&new),
            )],
        ),
    );
    let now = unix_now();
    for body in [
        b"{not-json".to_vec(),
        lease_body("", now + 60, 1),
        lease_body("owner", now + 60, 0),
        lease_body("owner", 0, 1),
    ] {
        mock.seed(&lease_key(), body);
        assert!(matches!(
            S3ReplicaAdapter::open(config(&server, &dir)).await,
            Err(StorageError::MalformedArchive)
        ));
        assert!(mock.exists(&journal_key()));
        let stored: Value = serde_json::from_slice(
            &mock
                .body(&record_key(COLLECTION, "item"))
                .expect("record survives"),
        )
        .expect("json");
        assert_eq!(stored["value"], new);
    }
}

#[tokio::test]
async fn journal_fencing_token_newer_than_the_lease_fails_closed() {
    let (server, mock, dir) = setup().await;
    let clock = Arc::new(ManualClock::new(1_000_000));
    let old = json!({"$type": COLLECTION, "value": "old"});
    let new = json!({"$type": COLLECTION, "value": "new"});
    mock.seed(&replica_key(), replica_body(0));
    mock.seed(&record_key(COLLECTION, "item"), record_body(&new));
    mock.seed(
        &journal_key(),
        journal_body_with_lease(
            0,
            &[journal_operation(
                COLLECTION,
                "item",
                Some(&old),
                Some(&new),
            )],
            Some("newer-writer"),
            Some(100),
        ),
    );
    mock.seed(&lease_key(), lease_body("expired-owner", 999_000, 5));

    assert!(matches!(
        S3ReplicaAdapter::open(lease_config(&server, &dir, clock)).await,
        Err(StorageError::MalformedArchive)
    ));
    assert!(mock.exists(&journal_key()));
    let stored: Value = serde_json::from_slice(
        &mock
            .body(&record_key(COLLECTION, "item"))
            .expect("record survives"),
    )
    .expect("json");
    assert_eq!(stored["value"], new);
}

#[tokio::test]
async fn lease_is_released_after_success_and_a_rolled_back_failure() {
    let (server, mock, dir) = setup().await;
    let adapter = open(&server, &dir).await;
    adapter
        .create_record(COLLECTION, "seed", &json!({"$type": COLLECTION}))
        .await
        .expect("create");
    assert!(!mock.exists(&lease_key()), "success releases the lease");
    let revision = revision_number(
        &adapter
            .repo_revision()
            .await
            .expect("revision")
            .expect("supported"),
    );

    mock.fail_record_put_at(1);
    let error = adapter
        .apply_writes(&[keytog_atproto::RecordWrite::Create {
            collection: COLLECTION.to_string(),
            rkey: "failed".to_string(),
            value: json!({"$type": COLLECTION}),
        }])
        .await
        .expect_err("injected failure");
    assert!(matches!(error, StorageError::Xrpc { status: 500, .. }));
    assert!(!mock.exists(&lease_key()), "rollback releases the lease");
    assert!(!mock.exists(&journal_key()));
    assert_eq!(
        revision_number(
            &adapter
                .repo_revision()
                .await
                .expect("revision")
                .expect("supported")
        ),
        revision
    );

    let next = open(&server, &dir).await;
    next.create_record(COLLECTION, "after", &json!({"$type": COLLECTION}))
        .await
        .expect("released lease does not block the next writer");
}

#[tokio::test]
async fn refreshed_lease_allows_a_long_batch_to_complete() {
    let (server, mock, dir) = setup().await;
    let clock = Arc::new(ManualClock::new(1_000_000));
    let adapter = open_with_clock(&server, &dir, Arc::clone(&clock)).await;
    mock.advance_clock_at_record_put(1, Arc::clone(&clock), 25, false);

    adapter
        .apply_writes(&[
            keytog_atproto::RecordWrite::Create {
                collection: COLLECTION.to_string(),
                rkey: "first".to_string(),
                value: json!({"$type": COLLECTION, "value": "first"}),
            },
            keytog_atproto::RecordWrite::Create {
                collection: COLLECTION.to_string(),
                rkey: "second".to_string(),
                value: json!({"$type": COLLECTION, "value": "second"}),
            },
        ])
        .await
        .expect("refreshed batch");

    assert!(!mock.exists(&journal_key()));
    assert!(!mock.exists(&lease_key()));
    let refreshed = mock
        .log()
        .into_iter()
        .find(|entry| {
            entry.method == "PUT" && entry.path.ends_with("/lease.json") && entry.if_match.is_some()
        })
        .expect("lease refresh used a conditional write");
    assert!(refreshed.if_match.is_some());
    assert_eq!(clock.unix_seconds(), 1_000_025);
}

#[tokio::test]
async fn failed_lease_refresh_aborts_before_commit_and_leaves_the_journal() {
    let (server, mock, dir) = setup().await;
    let clock = Arc::new(ManualClock::new(1_000_000));
    let adapter = open_with_clock(&server, &dir, Arc::clone(&clock)).await;
    mock.advance_clock_at_record_put(1, Arc::clone(&clock), 25, true);

    let error = adapter
        .apply_writes(&[
            keytog_atproto::RecordWrite::Create {
                collection: COLLECTION.to_string(),
                rkey: "first".to_string(),
                value: json!({"$type": COLLECTION, "value": "first"}),
            },
            keytog_atproto::RecordWrite::Create {
                collection: COLLECTION.to_string(),
                rkey: "second".to_string(),
                value: json!({"$type": COLLECTION, "value": "second"}),
            },
        ])
        .await
        .expect_err("refresh failure");
    assert!(matches!(error, StorageError::Xrpc { status: 500, .. }));
    assert!(mock.exists(&journal_key()), "journal remains for recovery");
    assert!(
        !mock.exists(&lease_key()),
        "failed refresh releases the lease"
    );
    let metadata: Value =
        serde_json::from_slice(&mock.body(&replica_key()).expect("metadata")).expect("json");
    assert_eq!(metadata["revision"], 0);
    assert!(
        mock.exists(&record_key(COLLECTION, "first")),
        "first record write landed before the failed refresh"
    );
    assert!(!mock.exists(&record_key(COLLECTION, "second")));

    let recovered = open_with_clock(&server, &dir, Arc::clone(&clock)).await;
    assert!(
        recovered
            .get_record(COLLECTION, "first")
            .await
            .expect("get")
            .is_none()
    );
    assert!(!mock.exists(&journal_key()));
}

#[tokio::test]
async fn takeover_fences_a_stale_commit() {
    let (server, mock, dir) = setup().await;
    let clock = Arc::new(ManualClock::new(1_000_000));
    let adapter = open_with_clock(&server, &dir, Arc::clone(&clock)).await;
    mock.takeover_at_record_put(1, Arc::clone(&clock), false);

    let error = adapter
        .apply_writes(&[keytog_atproto::RecordWrite::Create {
            collection: COLLECTION.to_string(),
            rkey: "stale".to_string(),
            value: json!({"$type": COLLECTION, "value": "stale"}),
        }])
        .await
        .expect_err("takeover fences the commit");
    assert!(matches!(error, StorageError::Conflict));
    assert!(mock.exists(&journal_key()), "new journal survives");
    let journal: Value =
        serde_json::from_slice(&mock.body(&journal_key()).expect("journal")).expect("json");
    assert_eq!(journal["leaseOwner"], "other-owner");
    assert_eq!(journal["fencingToken"], 999);
    let metadata: Value =
        serde_json::from_slice(&mock.body(&replica_key()).expect("metadata")).expect("json");
    assert_eq!(metadata["revision"], 0, "stale commit must not advance");
    assert_eq!(metadata["fencingToken"], 999);
}

#[tokio::test]
async fn takeover_fences_a_stale_rollback() {
    let (server, mock, dir) = setup().await;
    let clock = Arc::new(ManualClock::new(1_000_000));
    let adapter = open_with_clock(&server, &dir, Arc::clone(&clock)).await;
    mock.takeover_at_record_put(1, Arc::clone(&clock), true);

    let error = adapter
        .apply_writes(&[keytog_atproto::RecordWrite::Create {
            collection: COLLECTION.to_string(),
            rkey: "stale".to_string(),
            value: json!({"$type": COLLECTION, "value": "stale"}),
        }])
        .await
        .expect_err("takeover fences the rollback");
    assert!(matches!(error, StorageError::Conflict));
    assert!(
        mock.exists(&journal_key()),
        "stale rollback keeps the journal"
    );
    let journal: Value =
        serde_json::from_slice(&mock.body(&journal_key()).expect("journal")).expect("json");
    assert_eq!(journal["leaseOwner"], "other-owner");
    assert_eq!(journal["fencingToken"], 999);
    let metadata: Value =
        serde_json::from_slice(&mock.body(&replica_key()).expect("metadata")).expect("json");
    assert_eq!(metadata["revision"], 0);
}

#[tokio::test]
async fn open_keeps_a_committed_batch_with_a_surviving_journal() {
    let (server, mock, dir) = setup().await;
    let old = json!({"$type": COLLECTION, "value": "old"});
    let new = json!({"$type": COLLECTION, "value": "new"});
    mock.seed(&replica_key(), replica_body(6));
    mock.seed(&record_key(COLLECTION, "item"), record_body(&new));
    mock.seed(
        &journal_key(),
        journal_body(
            5,
            &[journal_operation(
                COLLECTION,
                "item",
                Some(&old),
                Some(&new),
            )],
        ),
    );

    let adapter = open(&server, &dir).await;
    assert_eq!(
        adapter
            .get_record(COLLECTION, "item")
            .await
            .expect("get")
            .expect("present")
            .value,
        new
    );
    assert!(!mock.exists(&journal_key()));
}

#[tokio::test]
async fn surviving_journal_blocks_single_writes_until_open_recovers() {
    let (server, mock, dir) = setup().await;
    let adapter = open(&server, &dir).await;
    let old = json!({"$type": COLLECTION, "value": "old"});
    let new = json!({"$type": COLLECTION, "value": "new"});
    adapter
        .create_record(COLLECTION, "item", &old)
        .await
        .expect("seed");
    mock.seed(
        &journal_key(),
        journal_body(
            1,
            &[journal_operation(
                COLLECTION,
                "item",
                Some(&old),
                Some(&new),
            )],
        ),
    );
    mock.seed(&record_key(COLLECTION, "item"), record_body(&new));

    let error = adapter
        .put_record(
            COLLECTION,
            "item",
            &json!({"$type": COLLECTION, "value": "attempted"}),
            None,
        )
        .await
        .expect_err("journal blocks the write");
    assert!(matches!(error, StorageError::Conflict));
    let metadata: Value =
        serde_json::from_slice(&mock.body(&replica_key()).expect("metadata")).expect("json");
    assert_eq!(metadata["revision"], 1);
    assert!(matches!(
        adapter.get_record(COLLECTION, "item").await,
        Err(StorageError::Conflict)
    ));
    assert!(matches!(
        adapter.list_records(COLLECTION, None, 10).await,
        Err(StorageError::Conflict)
    ));
    assert!(matches!(
        adapter.repo_revision().await,
        Err(StorageError::Conflict)
    ));

    let recovered = open(&server, &dir).await;
    assert_eq!(
        recovered
            .get_record(COLLECTION, "item")
            .await
            .expect("get")
            .expect("restored")
            .value,
        old
    );
    assert!(!mock.exists(&journal_key()));
}

/// A writer that loses the journal claim gets `Conflict`; a create attempted
/// after the winner commits and releases the journal gets `AlreadyExists`.
#[tokio::test]
async fn concurrent_single_record_creates_have_one_winner() {
    let (server, mock, dir) = setup().await;
    let first = open(&server, &dir).await;
    let second = open(&server, &dir).await;
    let value = json!({"$type": COLLECTION, "value": "race"});
    let (left, right) = tokio::join!(
        first.create_record(COLLECTION, "race", &value),
        second.create_record(COLLECTION, "race", &value),
    );
    let successes = usize::from(left.is_ok()) + usize::from(right.is_ok());
    assert_eq!(successes, 1, "left={left:?} right={right:?}");
    let loser = if left.is_err() { &left } else { &right };
    assert!(
        matches!(
            loser,
            Err(StorageError::Conflict) | Err(StorageError::AlreadyExists)
        ),
        "unexpected loser result: {loser:?}"
    );
    let page = first
        .list_records(COLLECTION, None, 10)
        .await
        .expect("list");
    assert_eq!(page.records.len(), 1);
    assert_eq!(page.records[0].value, value);
    assert!(!mock.exists(&journal_key()));
    let metadata: Value =
        serde_json::from_slice(&mock.body(&replica_key()).expect("metadata")).expect("json");
    assert_eq!(metadata["revision"], 1);
}

#[tokio::test]
async fn rollback_stops_when_another_writer_commits_the_record() {
    let (server, mock, dir) = setup().await;
    let adapter = open(&server, &dir).await;
    let keep_old = json!({"$type": COLLECTION, "value": "keep-old"});
    adapter
        .create_record(COLLECTION, "keep", &keep_old)
        .await
        .expect("seed keep");
    // The second record PUT in the batch is replaced by another writer's
    // committed value and fails.
    mock.race_record_put_at(2);
    let error = adapter
        .apply_writes(&[
            keytog_atproto::RecordWrite::Create {
                collection: COLLECTION.to_string(),
                rkey: "created".to_string(),
                value: json!({"$type": COLLECTION, "value": "created"}),
            },
            keytog_atproto::RecordWrite::Put {
                collection: COLLECTION.to_string(),
                rkey: "keep".to_string(),
                value: json!({"$type": COLLECTION, "value": "keep-new"}),
            },
        ])
        .await
        .expect_err("rollback conflicts");
    assert!(matches!(error, StorageError::Conflict));
    let committed = json!({"$type": COLLECTION, "value": "committed-by-other"});
    let stored: Value = serde_json::from_slice(
        &mock
            .body(&record_key(COLLECTION, "keep"))
            .expect("keep record"),
    )
    .expect("json");
    assert_eq!(stored["value"], committed);
    assert!(mock.exists(&journal_key()));
    assert!(matches!(
        adapter.get_record(COLLECTION, "keep").await,
        Err(StorageError::Conflict)
    ));
    assert!(matches!(
        S3ReplicaAdapter::open(config(&server, &dir)).await,
        Err(StorageError::Conflict)
    ));
    assert!(
        !mock.exists(&lease_key()),
        "failed recovery releases its lease"
    );
    let still_committed: Value = serde_json::from_slice(
        &mock
            .body(&record_key(COLLECTION, "keep"))
            .expect("keep record"),
    )
    .expect("json");
    assert_eq!(still_committed["value"], committed);
    assert!(mock.exists(&journal_key()));
}

#[tokio::test]
async fn reports_configured_batch_capabilities() {
    let (server, _mock, dir) = setup().await;
    let limits = S3Limits::new(1024 * 1024, 1024 * 1024, 1024 * 1024, 2).expect("limits");
    let adapter = S3ReplicaAdapter::open(config(&server, &dir).with_limits(limits))
        .await
        .expect("open");
    assert_eq!(adapter.max_batch_writes(), Some(2));
    assert_eq!(adapter.max_batch_bytes(), Some(1024 * 1024));
}

#[tokio::test]
async fn batch_above_cap_fails_before_any_mutation() {
    let (server, mock, dir) = setup().await;
    let limits = S3Limits::new(1024 * 1024, 1024 * 1024, 1024 * 1024, 1).expect("limits");
    let adapter = S3ReplicaAdapter::open(config(&server, &dir).with_limits(limits))
        .await
        .expect("open");
    mock.clear_log();
    let error = adapter
        .apply_writes(&[
            keytog_atproto::RecordWrite::Create {
                collection: COLLECTION.to_string(),
                rkey: "one".to_string(),
                value: json!({"$type": COLLECTION}),
            },
            keytog_atproto::RecordWrite::Create {
                collection: COLLECTION.to_string(),
                rkey: "two".to_string(),
                value: json!({"$type": COLLECTION}),
            },
        ])
        .await
        .expect_err("cap");
    assert!(matches!(error, StorageError::ResourceLimit));
    assert!(mock.log().is_empty(), "preflight must not touch S3");
    let metadata: Value =
        serde_json::from_slice(&mock.body(&replica_key()).expect("metadata")).expect("json");
    assert_eq!(metadata["revision"], 0);
}

#[tokio::test]
async fn create_put_delete_round_trip_and_cas_preconditions() {
    let (server, mock, dir) = setup().await;
    let adapter = open(&server, &dir).await;
    assert_eq!(
        revision_number(
            &adapter
                .repo_revision()
                .await
                .expect("revision")
                .expect("supported")
        ),
        0
    );
    let first = json!({"$type": COLLECTION, "n": 1});
    let created = adapter
        .create_record(COLLECTION, "r1", &first)
        .await
        .expect("create");
    assert_eq!(created.uri, format!("at://{REPOSITORY}/{COLLECTION}/r1"));
    assert_eq!(
        created.cid,
        keytog_core::datamodel::record_cid(&first)
            .expect("cid")
            .to_string()
    );
    assert!(matches!(
        adapter.create_record(COLLECTION, "r1", &first).await,
        Err(StorageError::AlreadyExists)
    ));
    assert_eq!(
        revision_number(
            &adapter
                .repo_revision()
                .await
                .expect("revision")
                .expect("supported")
        ),
        1
    );

    let second = json!({"$type": COLLECTION, "n": 2});
    assert!(matches!(
        adapter
            .put_record(
                COLLECTION,
                "r1",
                &second,
                Some("bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            )
            .await,
        Err(StorageError::Conflict)
    ));
    let replaced = adapter
        .put_record(COLLECTION, "r1", &second, Some(&created.cid))
        .await
        .expect("put");
    assert_eq!(
        adapter
            .get_record(COLLECTION, "r1")
            .await
            .expect("get")
            .expect("present")
            .cid,
        replaced.cid
    );
    let conditional_put = mock
        .log()
        .into_iter()
        .find(|entry| {
            entry.method == "PUT"
                && entry
                    .path
                    .ends_with(&format!("/{}", record_key(COLLECTION, "r1")))
                && entry.if_match.is_some()
        })
        .expect("conditional record put");
    assert!(
        conditional_put
            .if_match
            .as_deref()
            .is_some_and(|etag| etag.starts_with('"'))
    );
    assert!(matches!(
        adapter
            .put_record(COLLECTION, "missing", &second, None)
            .await,
        Err(StorageError::NotFound)
    ));
    assert!(matches!(
        adapter.delete_record(COLLECTION, "missing").await,
        Err(StorageError::NotFound)
    ));

    adapter
        .delete_record(COLLECTION, "r1")
        .await
        .expect("delete");
    assert!(
        adapter
            .get_record(COLLECTION, "r1")
            .await
            .expect("get")
            .is_none()
    );
    assert_eq!(
        revision_number(
            &adapter
                .repo_revision()
                .await
                .expect("revision")
                .expect("supported")
        ),
        3
    );
    assert!(!mock.exists(&journal_key()));
}

#[tokio::test]
async fn put_record_rejects_a_record_etag_race() {
    let (server, mock, dir) = setup().await;
    let adapter = open(&server, &dir).await;
    let value = json!({"$type": COLLECTION, "n": 1});
    let created = adapter
        .create_record(COLLECTION, "race", &value)
        .await
        .expect("create");
    mock.race_next_record_put();
    let error = adapter
        .put_record(
            COLLECTION,
            "race",
            &json!({"$type": COLLECTION, "n": 2}),
            Some(&created.cid),
        )
        .await
        .expect_err("record CAS");
    assert!(matches!(error, StorageError::Conflict));
    assert_eq!(
        revision_number(
            &adapter
                .repo_revision()
                .await
                .expect("revision")
                .expect("supported")
        ),
        1
    );
}

#[tokio::test]
async fn apply_writes_commits_one_revision_and_clears_the_journal() {
    let (server, mock, dir) = setup().await;
    let adapter = open(&server, &dir).await;
    let existing = json!({"$type": COLLECTION, "value": "existing"});
    let removed = json!({"$type": COLLECTION, "value": "removed"});
    adapter
        .create_record(COLLECTION, "existing", &existing)
        .await
        .expect("seed existing");
    adapter
        .create_record(COLLECTION, "removed", &removed)
        .await
        .expect("seed removed");
    let revision = adapter
        .repo_revision()
        .await
        .expect("revision")
        .expect("supported");
    adapter
        .apply_writes_at(
            Some(&revision),
            &[
                keytog_atproto::RecordWrite::Create {
                    collection: COLLECTION.to_string(),
                    rkey: "created".to_string(),
                    value: json!({"$type": COLLECTION, "value": "created"}),
                },
                keytog_atproto::RecordWrite::Put {
                    collection: COLLECTION.to_string(),
                    rkey: "existing".to_string(),
                    value: json!({"$type": COLLECTION, "value": "updated"}),
                },
                keytog_atproto::RecordWrite::Delete {
                    collection: COLLECTION.to_string(),
                    rkey: "removed".to_string(),
                },
            ],
        )
        .await
        .expect("batch");
    assert!(
        adapter
            .get_record(COLLECTION, "created")
            .await
            .expect("get")
            .is_some()
    );
    assert_eq!(
        adapter
            .get_record(COLLECTION, "existing")
            .await
            .expect("get")
            .expect("present")
            .value,
        json!({"$type": COLLECTION, "value": "updated"})
    );
    assert!(
        adapter
            .get_record(COLLECTION, "removed")
            .await
            .expect("get")
            .is_none()
    );
    assert_eq!(
        revision_number(
            &adapter
                .repo_revision()
                .await
                .expect("revision")
                .expect("supported")
        ),
        3
    );
    assert!(!mock.exists(&journal_key()));
}

#[tokio::test]
async fn apply_writes_at_rejects_a_stale_revision_and_an_existing_journal() {
    let (server, mock, dir) = setup().await;
    let adapter = open(&server, &dir).await;
    let stale = adapter
        .repo_revision()
        .await
        .expect("revision")
        .expect("supported");
    let other = open(&server, &dir).await;
    other
        .create_record(COLLECTION, "other", &json!({"$type": COLLECTION}))
        .await
        .expect("other writer");
    let error = adapter
        .apply_writes_at(
            Some(&stale),
            &[keytog_atproto::RecordWrite::Create {
                collection: COLLECTION.to_string(),
                rkey: "stale".to_string(),
                value: json!({"$type": COLLECTION}),
            }],
        )
        .await
        .expect_err("stale revision");
    assert!(matches!(error, StorageError::Conflict));
    assert!(
        adapter
            .get_record(COLLECTION, "stale")
            .await
            .expect("get")
            .is_none()
    );

    mock.seed(&journal_key(), journal_body(1, &[]));
    let error = adapter
        .apply_writes(&[keytog_atproto::RecordWrite::Create {
            collection: COLLECTION.to_string(),
            rkey: "blocked".to_string(),
            value: json!({"$type": COLLECTION}),
        }])
        .await
        .expect_err("journal exists");
    assert!(matches!(error, StorageError::Conflict));
    assert!(matches!(
        adapter.get_record(COLLECTION, "blocked").await,
        Err(StorageError::Conflict)
    ));
    mock.remove(&journal_key());
    assert!(
        adapter
            .get_record(COLLECTION, "blocked")
            .await
            .expect("get")
            .is_none()
    );
}

#[tokio::test]
async fn apply_writes_rolls_back_a_failed_record_write() {
    let (server, mock, dir) = setup().await;
    let adapter = open(&server, &dir).await;
    let keep_old = json!({"$type": COLLECTION, "value": "keep-old"});
    let remove_old = json!({"$type": COLLECTION, "value": "remove-old"});
    adapter
        .create_record(COLLECTION, "keep", &keep_old)
        .await
        .expect("seed keep");
    adapter
        .create_record(COLLECTION, "remove", &remove_old)
        .await
        .expect("seed remove");
    let revision = revision_number(
        &adapter
            .repo_revision()
            .await
            .expect("revision")
            .expect("supported"),
    );
    mock.fail_record_put_at(2);
    let error = adapter
        .apply_writes(&[
            keytog_atproto::RecordWrite::Create {
                collection: COLLECTION.to_string(),
                rkey: "created".to_string(),
                value: json!({"$type": COLLECTION, "value": "created"}),
            },
            keytog_atproto::RecordWrite::Put {
                collection: COLLECTION.to_string(),
                rkey: "keep".to_string(),
                value: json!({"$type": COLLECTION, "value": "keep-new"}),
            },
            keytog_atproto::RecordWrite::Delete {
                collection: COLLECTION.to_string(),
                rkey: "remove".to_string(),
            },
        ])
        .await
        .expect_err("injected failure");
    assert!(matches!(error, StorageError::Xrpc { status: 500, .. }));
    assert!(
        adapter
            .get_record(COLLECTION, "created")
            .await
            .expect("get")
            .is_none()
    );
    assert_eq!(
        adapter
            .get_record(COLLECTION, "keep")
            .await
            .expect("get")
            .expect("present")
            .value,
        keep_old
    );
    assert_eq!(
        adapter
            .get_record(COLLECTION, "remove")
            .await
            .expect("get")
            .expect("present")
            .value,
        remove_old
    );
    assert!(!mock.exists(&journal_key()));
    assert_eq!(
        revision_number(
            &adapter
                .repo_revision()
                .await
                .expect("revision")
                .expect("supported")
        ),
        revision
    );
}

#[tokio::test]
async fn apply_writes_rolls_back_when_the_replica_commit_etag_races() {
    let (server, mock, dir) = setup().await;
    let adapter = open(&server, &dir).await;
    adapter
        .create_record(COLLECTION, "seed", &json!({"$type": COLLECTION}))
        .await
        .expect("seed");
    mock.race_next_replica_put();
    let error = adapter
        .apply_writes(&[keytog_atproto::RecordWrite::Create {
            collection: COLLECTION.to_string(),
            rkey: "racing".to_string(),
            value: json!({"$type": COLLECTION, "value": "racing"}),
        }])
        .await
        .expect_err("replica CAS");
    assert!(matches!(error, StorageError::Conflict));
    assert!(
        adapter
            .get_record(COLLECTION, "racing")
            .await
            .expect("get")
            .is_none()
    );
    assert!(!mock.exists(&journal_key()));
    assert_eq!(
        revision_number(
            &adapter
                .repo_revision()
                .await
                .expect("revision")
                .expect("supported")
        ),
        99
    );
}

#[tokio::test]
async fn apply_writes_rejects_invalid_batch_preconditions() {
    let (server, _mock, dir) = setup().await;
    let adapter = open(&server, &dir).await;
    adapter
        .create_record(COLLECTION, "existing", &json!({"$type": COLLECTION}))
        .await
        .expect("seed");
    let cases: Vec<(Vec<keytog_atproto::RecordWrite>, StorageError)> = vec![
        (
            vec![keytog_atproto::RecordWrite::Create {
                collection: COLLECTION.to_string(),
                rkey: "existing".to_string(),
                value: json!({"$type": COLLECTION}),
            }],
            StorageError::AlreadyExists,
        ),
        (
            vec![keytog_atproto::RecordWrite::Put {
                collection: COLLECTION.to_string(),
                rkey: "missing".to_string(),
                value: json!({"$type": COLLECTION}),
            }],
            StorageError::NotFound,
        ),
        (
            vec![keytog_atproto::RecordWrite::Delete {
                collection: COLLECTION.to_string(),
                rkey: "missing".to_string(),
            }],
            StorageError::NotFound,
        ),
        (
            vec![
                keytog_atproto::RecordWrite::Create {
                    collection: COLLECTION.to_string(),
                    rkey: "duplicate".to_string(),
                    value: json!({"$type": COLLECTION}),
                },
                keytog_atproto::RecordWrite::Delete {
                    collection: COLLECTION.to_string(),
                    rkey: "duplicate".to_string(),
                },
            ],
            StorageError::InvalidRecord,
        ),
    ];
    for (writes, expected) in cases {
        let error = adapter.apply_writes(&writes).await.expect_err("rejected");
        assert_eq!(
            std::mem::discriminant(&error),
            std::mem::discriminant(&expected)
        );
    }
    assert!(
        adapter
            .get_record(COLLECTION, "duplicate")
            .await
            .expect("get")
            .is_none()
    );
}

#[tokio::test]
async fn list_records_paginates_with_continuation_tokens() {
    let (server, _mock, dir) = setup().await;
    let adapter = open(&server, &dir).await;
    for index in 0..5 {
        adapter
            .create_record(
                COLLECTION,
                &format!("{index:012}"),
                &json!({"$type": COLLECTION, "index": index}),
            )
            .await
            .expect("create");
    }
    let mut cursor = None;
    let mut seen = Vec::new();
    let mut pages = 0;
    loop {
        let page = adapter
            .list_records(COLLECTION, cursor.as_deref(), 2)
            .await
            .expect("list");
        pages += 1;
        seen.extend(
            page.records
                .iter()
                .map(|record| record.uri.rsplit('/').next().expect("rkey").to_string()),
        );
        cursor = page.cursor;
        if cursor.is_none() {
            break;
        }
        assert!(pages < 10, "cursor did not terminate");
    }
    assert_eq!(pages, 3);
    assert_eq!(
        seen,
        vec![
            "000000000000",
            "000000000001",
            "000000000002",
            "000000000003",
            "000000000004"
        ]
    );
    assert!(
        adapter
            .list_records("dev.keytog.missing", None, 10)
            .await
            .expect("empty")
            .records
            .is_empty()
    );
}

#[tokio::test]
async fn blob_round_trip_is_content_addressed() {
    let (server, mock, dir) = setup().await;
    let adapter = open(&server, &dir).await;
    let bytes = vec![0x5a; 4096];
    let reference = adapter
        .upload_blob(&bytes, "application/octet-stream")
        .await
        .expect("upload");
    assert_eq!(
        reference.cid,
        atproto_dasl::compute_raw_cid(&bytes).to_string()
    );
    assert_eq!(reference.size, 4096);
    assert_eq!(adapter.get_blob(&reference.cid).await.expect("get"), bytes);
    adapter
        .upload_blob(&bytes, "application/octet-stream")
        .await
        .expect("idempotent upload");
    assert!(matches!(
        adapter
            .get_blob(&atproto_dasl::compute_raw_cid(b"missing").to_string())
            .await,
        Err(StorageError::NotFound)
    ));
    assert!(matches!(
        adapter.get_blob("not-a-cid").await,
        Err(StorageError::InvalidRecord)
    ));
    mock.seed(&blob_key(&reference.cid), vec![0x00; 4096]);
    assert!(matches!(
        adapter.get_blob(&reference.cid).await,
        Err(StorageError::CidMismatch)
    ));
}

fn sync_context() -> TransferVerifyContext<'static> {
    TransferVerifyContext {
        vault_id: VAULT_ID,
        repository_did: REPOSITORY,
        placement: keytog_atproto::Placement::Public,
        namespace: "dev.keytog",
        town_pin: None,
        castle_pin: None,
        keep_pin: None,
    }
}

async fn seeded_local(dir: &TestDir) -> (LocalReplicaAdapter, BlobRef) {
    let local = LocalReplicaAdapter::open(&dir.local_root(), REPOSITORY, VAULT_ID)
        .await
        .expect("local");
    let blob = local
        .upload_blob(&vec![0x42; 1024], "application/octet-stream")
        .await
        .expect("blob");
    let citem = json!({
        "$type": CITEM,
        "objectId": "object-1",
        "blobs": [blob.to_value()],
    });
    local
        .create_record(CITEM, "item1", &citem)
        .await
        .expect("citem");
    local
        .create_record(
            COLLECTION,
            "000000000001",
            &json!({"$type": COLLECTION, "seq": 1}),
        )
        .await
        .expect("entry");
    (local, blob)
}

#[tokio::test]
async fn sync_converges_local_s3_memory_and_reverse() {
    let (server, mock, dir) = setup().await;
    let (local, blob) = seeded_local(&dir).await;
    let s3 = open(&server, &dir).await;
    let context = sync_context();
    let forward = sync_replica(&local, &s3, &context, &BackupLimits::DEFAULT)
        .await
        .expect("local to s3");
    assert_eq!(forward.records_synced, 2);
    assert_eq!(forward.blobs_synced, 1);

    let blob_put = mock
        .log()
        .iter()
        .position(|entry| entry.method == "PUT" && entry.path.contains("/blobs/"))
        .expect("blob upload");
    let record_put = mock
        .log()
        .iter()
        .position(|entry| entry.method == "PUT" && entry.path.contains("/records/"))
        .expect("record commit");
    assert!(
        blob_put < record_put,
        "blobs must be staged before records: {blob_put} < {record_put}"
    );

    let memory = MemoryAdapter::new(REPOSITORY)
        .expect("memory")
        .with_vault_id(VAULT_ID)
        .expect("vault");
    let second = sync_replica(&s3, &memory, &context, &BackupLimits::DEFAULT)
        .await
        .expect("s3 to memory");
    assert_eq!(second.records_synced, 2);
    assert_eq!(second.blobs_synced, 1);
    assert_eq!(
        memory
            .get_record(CITEM, "item1")
            .await
            .expect("get")
            .expect("present")
            .value,
        local
            .get_record(CITEM, "item1")
            .await
            .expect("get")
            .expect("present")
            .value
    );
    assert_eq!(
        memory.get_blob(&blob.cid).await.expect("blob"),
        vec![0x42; 1024]
    );

    let reverse_dir = TestDir::new();
    let reverse = LocalReplicaAdapter::open(&reverse_dir.local_root(), REPOSITORY, VAULT_ID)
        .await
        .expect("reverse local");
    let back = sync_replica(&s3, &reverse, &context, &BackupLimits::DEFAULT)
        .await
        .expect("s3 to local");
    assert_eq!(back.records_synced, 2);
    assert_eq!(back.blobs_synced, 1);
    assert_eq!(
        reverse
            .get_record(CITEM, "item1")
            .await
            .expect("get")
            .expect("present")
            .cid,
        local
            .get_record(CITEM, "item1")
            .await
            .expect("get")
            .expect("present")
            .cid
    );
}

#[tokio::test]
async fn sync_refuses_a_conflicting_destination_rewrite() {
    let (server, _mock, dir) = setup().await;
    let (local, blob) = seeded_local(&dir).await;
    let s3 = open(&server, &dir).await;
    let context = sync_context();
    sync_replica(&local, &s3, &context, &BackupLimits::DEFAULT)
        .await
        .expect("initial sync");
    let current = s3
        .get_record(CITEM, "item1")
        .await
        .expect("get")
        .expect("present");
    let tampered = json!({
        "$type": CITEM,
        "objectId": "object-1",
        "blobs": [blob.to_value()],
        "tampered": true,
    });
    s3.put_record(CITEM, "item1", &tampered, Some(&current.cid))
        .await
        .expect("tamper");
    let error = sync_replica(&local, &s3, &context, &BackupLimits::DEFAULT)
        .await
        .expect_err("conflicting rewrite");
    assert!(matches!(error, StorageError::Conflict));
    assert_eq!(
        s3.get_record(CITEM, "item1")
            .await
            .expect("get")
            .expect("present")
            .value,
        tampered
    );
}
