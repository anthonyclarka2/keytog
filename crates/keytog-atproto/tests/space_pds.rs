//! Offline Space lifecycle, record, blob, and credential tests (SM-28).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use data_encoding::{BASE64, BASE64URL_NOPAD};
use keytog_atproto::{
    DpopKey, KEEP_SPACE_TYPE, MemoryAdapter, PdsAuth, ResponseLimits, SpaceConfig, SpaceMember,
    SpacePdsAdapter, SpacePolicy, StorageAdapter, StorageError, StoreRevision,
    TransferVerifyContext, sync_replica,
};
use keytog_core::backup::BackupLimits;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde_json::{Value, json};
use wiremock::matchers::{body_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};
use zeroize::Zeroizing;

const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const SPACE_REF: &str = "at://did:plc:abcdefghijklmnopqrstuvwx/space/dev.keytog.castleSpace/self";
const KEEP_REF: &str = "at://did:plc:abcdefghijklmnopqrstuvwx/space/dev.keytog.keepSpace/self";
const ACCESS: &str = "opaque-access-token";
const REFRESH: &str = "opaque-refresh-token";
const CLIENT_ID: &str = "https://keytog.example/client.json";
const COLLECTION: &str = "dev.keytog.citem";
const RKEY: &str = "000000000001";
const CID_A: &str = "bafyreiezfiv2kquv52fyefq2eqg7fwbybo2dfkkjbrho72mwh5mm44u7zq";
const CID_B: &str = "bafyreia6qa2teau3eqtzgzkxd3t6ngel5ndtdl7o2nqv22a4mrmer6qq3i";

fn limits() -> ResponseLimits {
    ResponseLimits::new(64 * 1024, 64 * 1024, 64 * 1024).expect("limits")
}

fn key() -> DpopKey {
    DpopKey::from_seed(&[13u8; 32]).expect("key")
}

fn auth(server: &MockServer) -> PdsAuth {
    PdsAuth::OAuthDpop {
        client_id: CLIENT_ID.to_string(),
        token_endpoint: format!("{}/oauth/token", server.uri()),
        dpop_key: key(),
        initial_access_token: Zeroizing::new(ACCESS.to_string()),
        initial_refresh_token: Zeroizing::new(REFRESH.to_string()),
        as_nonce: None,
        pds_nonce: None,
    }
}

fn ok(value: Value) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("DPoP-Nonce", "pds-1")
        .set_body_json(value)
}

fn error(status: u16, code: &str) -> ResponseTemplate {
    ResponseTemplate::new(status)
        .insert_header("DPoP-Nonce", "pds-1")
        .set_body_json(json!({"error": code, "message": format!("server said {code}")}))
}

fn record_uri(collection: &str, rkey: &str) -> String {
    format!("at://{DID}/space/dev.keytog.castleSpace/self/{DID}/{collection}/{rkey}")
}

fn keep_record_uri(collection: &str, rkey: &str) -> String {
    format!("at://{DID}/space/dev.keytog.keepSpace/self/{DID}/{collection}/{rkey}")
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "keytog-space-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("temp dir");
        Self(path)
    }

    fn lock_path(&self) -> PathBuf {
        self.0.join("space.lock")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(server: &MockServer, space_ref: &str, auth: PdsAuth, lock: &Path) -> SpaceConfig {
    SpaceConfig::new(&server.uri(), DID, space_ref, auth, lock, limits()).expect("config")
}

async fn adapter(server: &MockServer, space_ref: &str, lock: &Path) -> SpacePdsAdapter {
    SpacePdsAdapter::connect(config(server, space_ref, auth(server), lock))
        .await
        .expect("connect")
}

async fn mount_members_policy(server: &MockServer, space_ref: &str) {
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.space.getSpace"))
        .and(query_param("space", space_ref))
        .respond_with(ok(json!({
            "space": space_ref,
            "policy": {
                "$type": "com.atproto.memberspace.policy",
                "publicRead": false,
                "publicWrite": false,
                "publishPolicy": false,
                "publishMembers": false,
            },
        })))
        .mount(server)
        .await;
}

#[tokio::test]
async fn connect_rejects_app_password_auth_and_creates_no_lock() {
    let server = MockServer::start().await;
    let temp = TempDir::new();
    let lock = temp.lock_path();
    let result = SpacePdsAdapter::connect(config(
        &server,
        SPACE_REF,
        PdsAuth::AppPassword {
            identifier: "alice.example".to_string(),
            app_password: Zeroizing::new("app-password".to_string()),
        },
        &lock,
    ))
    .await;
    assert!(matches!(result, Err(StorageError::Config(_))));
    assert!(!lock.exists());
}

#[tokio::test]
async fn connect_rejects_plain_http_outside_loopback() {
    let temp = TempDir::new();
    let result = SpaceConfig::new(
        "http://example.com",
        DID,
        SPACE_REF,
        PdsAuth::OAuthDpop {
            client_id: CLIENT_ID.to_string(),
            token_endpoint: "https://example.com/oauth/token".to_string(),
            dpop_key: key(),
            initial_access_token: Zeroizing::new(ACCESS.to_string()),
            initial_refresh_token: Zeroizing::new(REFRESH.to_string()),
            as_nonce: None,
            pds_nonce: None,
        },
        temp.lock_path(),
        limits(),
    );
    assert!(matches!(result, Err(StorageError::Config(_))));
}

#[tokio::test]
async fn a_second_connect_conflicts_on_the_local_lock() {
    let server = MockServer::start().await;
    let temp = TempDir::new();
    let lock = temp.lock_path();
    let first = adapter(&server, SPACE_REF, &lock).await;
    assert_eq!(first.repository_did(), DID);
    assert_eq!(first.space_ref(), SPACE_REF);
    assert!(matches!(
        SpacePdsAdapter::connect(config(&server, SPACE_REF, auth(&server), &lock)).await,
        Err(StorageError::Conflict)
    ));
}

#[tokio::test]
async fn create_space_sends_the_personalspace_policy() {
    let server = MockServer::start().await;
    let temp = TempDir::new();
    let adapter = adapter(&server, KEEP_REF, &temp.lock_path()).await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.space.createSpace"))
        .and(body_json(json!({
            "spaceType": KEEP_SPACE_TYPE,
            "skey": "self",
            "policy": {"$type": "com.atproto.personalspace.policy"},
        })))
        .respond_with(ok(json!({"space": KEEP_REF})))
        .expect(1)
        .mount(&server)
        .await;
    let info = adapter
        .create_space(KEEP_SPACE_TYPE, Some("self"), &SpacePolicy::personal())
        .await
        .expect("create");
    assert_eq!(info.space, KEEP_REF);
    assert_eq!(info.policy, Some(SpacePolicy::Personal));
}

#[tokio::test]
async fn get_space_decodes_the_effective_policy() {
    let server = MockServer::start().await;
    let temp = TempDir::new();
    let adapter = adapter(&server, SPACE_REF, &temp.lock_path()).await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.space.getSpace"))
        .and(query_param("space", SPACE_REF))
        .respond_with(ok(json!({
            "space": SPACE_REF,
            "policy": {
                "$type": "com.atproto.memberspace.policy",
                "publicRead": false,
                "publicWrite": false,
                "publishPolicy": false,
                "publishMembers": false,
            },
        })))
        .expect(1)
        .mount(&server)
        .await;
    let info = adapter.get_space().await.expect("get");
    assert_eq!(info.space, SPACE_REF);
    assert_eq!(info.policy, Some(SpacePolicy::castle()));
}

#[tokio::test]
async fn a_public_memberspace_policy_blocks_the_first_write() {
    let server = MockServer::start().await;
    let temp = TempDir::new();
    let adapter = adapter(&server, SPACE_REF, &temp.lock_path()).await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.space.getSpace"))
        .respond_with(ok(json!({
            "space": SPACE_REF,
            "policy": {
                "$type": "com.atproto.memberspace.policy",
                "publicRead": true,
            },
        })))
        .expect(1)
        .mount(&server)
        .await;
    assert!(matches!(
        adapter
            .create_record(COLLECTION, RKEY, &json!({"$type": COLLECTION}))
            .await,
        Err(StorageError::UnsupportedPolicy)
    ));
    let requests = server.received_requests().await.expect("requests");
    assert!(
        requests
            .iter()
            .all(|request| !request.url.path().contains("createRecord"))
    );
}

#[tokio::test]
async fn record_crud_and_list_records_map_the_space_shapes() {
    let server = MockServer::start().await;
    let temp = TempDir::new();
    let adapter = adapter(&server, SPACE_REF, &temp.lock_path()).await;
    mount_members_policy(&server, SPACE_REF).await;
    let uri = record_uri(COLLECTION, RKEY);
    let value = json!({"$type": COLLECTION, "seq": 1});
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.space.createRecord"))
        .and(body_json(json!({
            "space": SPACE_REF,
            "repo": DID,
            "collection": COLLECTION,
            "rkey": RKEY,
            "record": value,
            "validate": false,
        })))
        .respond_with(ok(json!({"uri": uri, "cid": CID_A})))
        .expect(1)
        .mount(&server)
        .await;
    let created = adapter
        .create_record(COLLECTION, RKEY, &value)
        .await
        .expect("create");
    assert_eq!(created.uri, uri);
    assert_eq!(created.cid, CID_A);

    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.space.getRecord"))
        .and(query_param("space", SPACE_REF))
        .and(query_param("repo", DID))
        .and(query_param("collection", COLLECTION))
        .and(query_param("rkey", RKEY))
        .respond_with(ok(json!({"uri": uri, "cid": CID_A, "value": value})))
        .expect(1)
        .mount(&server)
        .await;
    let fetched = adapter
        .get_record(COLLECTION, RKEY)
        .await
        .expect("get")
        .expect("present");
    assert_eq!(fetched.uri, uri);
    assert_eq!(fetched.value, value);

    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.space.listRecords"))
        .and(query_param("space", SPACE_REF))
        .and(query_param("repo", DID))
        .and(query_param("collection", COLLECTION))
        .and(query_param("limit", "2"))
        .respond_with(ok(json!({
            "records": [
                {"collection": COLLECTION, "rkey": "000000000001", "cid": CID_A, "value": value},
                {"collection": COLLECTION, "rkey": "000000000002", "cid": CID_B,
                 "value": {"$type": COLLECTION, "seq": 2}},
            ],
            "cursor": "next-page",
        })))
        .expect(1)
        .mount(&server)
        .await;
    let page = adapter
        .list_records(COLLECTION, None, 2)
        .await
        .expect("list");
    assert_eq!(page.records.len(), 2);
    assert_eq!(page.records[0].uri, record_uri(COLLECTION, "000000000001"));
    assert_eq!(page.records[1].uri, record_uri(COLLECTION, "000000000002"));
    assert_eq!(page.cursor.as_deref(), Some("next-page"));
}

#[tokio::test]
async fn record_already_exists_maps_to_already_exists() {
    let server = MockServer::start().await;
    let temp = TempDir::new();
    let adapter = adapter(&server, SPACE_REF, &temp.lock_path()).await;
    mount_members_policy(&server, SPACE_REF).await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.space.createRecord"))
        .respond_with(error(400, "RecordAlreadyExists"))
        .expect(1)
        .mount(&server)
        .await;
    assert!(matches!(
        adapter
            .create_record(COLLECTION, RKEY, &json!({"$type": COLLECTION}))
            .await,
        Err(StorageError::AlreadyExists)
    ));
}

#[tokio::test]
async fn space_deleted_and_invalid_mac_map_to_typed_errors() {
    let server = MockServer::start().await;
    let temp = TempDir::new();
    let adapter = adapter(&server, SPACE_REF, &temp.lock_path()).await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.space.getRecord"))
        .respond_with(error(400, "SpaceDeleted"))
        .expect(1)
        .mount(&server)
        .await;
    assert!(matches!(
        adapter.get_record(COLLECTION, RKEY).await,
        Err(StorageError::SpaceDeleted)
    ));
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.space.getRecord"))
        .respond_with(error(400, "InvalidSpaceMac"))
        .expect(1)
        .mount(&server)
        .await;
    assert!(matches!(
        adapter.get_record(COLLECTION, RKEY).await,
        Err(StorageError::InvalidSpaceMac)
    ));
}

#[tokio::test]
async fn put_record_with_swap_reads_before_and_after_and_checks_the_singleton_commit() {
    let server = MockServer::start().await;
    let temp = TempDir::new();
    let adapter = adapter(&server, SPACE_REF, &temp.lock_path()).await;
    mount_members_policy(&server, SPACE_REF).await;
    let uri = record_uri(COLLECTION, "self");
    let uri_for_get = uri.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_for_response = Arc::clone(&calls);
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.space.getRecord"))
        .respond_with(move |_: &Request| {
            let index = calls_for_response.fetch_add(1, Ordering::SeqCst);
            if index == 0 {
                ok(json!({"uri": uri_for_get, "cid": CID_A, "value": {"seq": 1}}))
            } else {
                ok(json!({"uri": uri_for_get, "cid": CID_B, "value": {"seq": 2}}))
            }
        })
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.space.getLatestCommit"))
        .and(query_param("space", SPACE_REF))
        .and(query_param("repo", DID))
        .respond_with(ok(json!({
            "commit": {"ver": 1, "repo": DID, "space": SPACE_REF, "rev": "rev-1",
                       "data": {"$bytes": "AA=="}},
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.space.putRecord"))
        .and(body_json(json!({
            "space": SPACE_REF,
            "repo": DID,
            "collection": COLLECTION,
            "rkey": "self",
            "record": {"$type": COLLECTION, "seq": 2},
            "validate": false,
        })))
        .respond_with(ok(json!({"uri": uri, "cid": CID_B})))
        .expect(1)
        .mount(&server)
        .await;

    let written = adapter
        .put_record(
            COLLECTION,
            "self",
            &json!({"$type": COLLECTION, "seq": 2}),
            Some(CID_A),
        )
        .await
        .expect("put");
    assert_eq!(written.cid, CID_B);

    let requests = server.received_requests().await.expect("requests");
    let commit_index = requests
        .iter()
        .position(|request| request.url.path().ends_with("getLatestCommit"))
        .expect("commit check");
    let put_index = requests
        .iter()
        .position(|request| request.url.path().ends_with("putRecord"))
        .expect("put");
    let readback_index = requests
        .iter()
        .enumerate()
        .filter(|(_, request)| request.url.path().ends_with("getRecord"))
        .nth(1)
        .map(|(index, _)| index)
        .expect("readback");
    assert!(commit_index < put_index);
    assert!(put_index < readback_index);
}

#[tokio::test]
async fn sync_rejects_a_space_destination_without_requests() {
    let server = MockServer::start().await;
    let temp = TempDir::new();
    let dest = adapter(&server, SPACE_REF, &temp.lock_path()).await;
    let source = MemoryAdapter::new(DID).expect("source");
    let context = TransferVerifyContext {
        vault_id: "11111111-1111-1111-1111-111111111111",
        repository_did: DID,
        namespace: "dev.keytog",
        town_pin: None,
        castle_pin: None,
        keep_pin: None,
    };

    let result = sync_replica(&source, &dest, &context, &BackupLimits::DEFAULT).await;

    assert!(matches!(result, Err(StorageError::Config(_))), "{result:?}");
    assert!(
        server
            .received_requests()
            .await
            .expect("requests")
            .is_empty()
    );
}

#[tokio::test]
async fn stale_batch_revisions_are_rejected_before_apply_writes() {
    let server = MockServer::start().await;
    let temp = TempDir::new();
    let adapter = adapter(&server, SPACE_REF, &temp.lock_path()).await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.space.getLatestCommit"))
        .respond_with(ok(json!({
            "commit": {"ver": 1, "repo": DID, "space": SPACE_REF, "rev": "rev-2",
                       "data": {"$bytes": "AA=="}},
        })))
        .expect(1)
        .mount(&server)
        .await;
    let error = adapter
        .apply_writes_at(
            Some(&StoreRevision::new("rev-1")),
            &[wiremock_record_write()],
        )
        .await
        .expect_err("stale revision");
    assert!(matches!(error, StorageError::Conflict));
    let requests = server.received_requests().await.expect("requests");
    assert!(
        requests
            .iter()
            .all(|request| !request.url.path().ends_with("applyWrites"))
    );
}

fn wiremock_record_write() -> keytog_atproto::RecordWrite {
    keytog_atproto::RecordWrite::Create {
        collection: COLLECTION.to_string(),
        rkey: RKEY.to_string(),
        value: json!({"$type": COLLECTION}),
    }
}

#[tokio::test]
async fn upload_blob_verifies_raw_cid_size_and_generic_mime() {
    let server = MockServer::start().await;
    let temp = TempDir::new();
    let adapter = adapter(&server, SPACE_REF, &temp.lock_path()).await;
    mount_members_policy(&server, SPACE_REF).await;
    let bytes = b"sealed-ciphertext";
    let cid = atproto_dasl::compute_raw_cid(bytes).to_string();
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.repo.uploadBlob"))
        .and(header("content-type", "application/octet-stream"))
        .respond_with(ok(json!({
            "blob": {
                "$type": "blob",
                "ref": {"$link": cid},
                "mimeType": "application/octet-stream",
                "size": bytes.len(),
            },
        })))
        .expect(1)
        .mount(&server)
        .await;
    let reference = adapter
        .upload_blob(bytes, "application/octet-stream")
        .await
        .expect("upload");
    assert_eq!(reference.cid, cid);
    assert_eq!(reference.size, bytes.len() as u64);

    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.space.getBlob"))
        .and(query_param("space", SPACE_REF))
        .and(query_param("repo", DID))
        .and(query_param("cid", cid.as_str()))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("DPoP-Nonce", "pds-1")
                .set_body_bytes(bytes.to_vec()),
        )
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(adapter.get_blob(&cid).await.expect("get blob"), bytes);
    let requests = server.received_requests().await.expect("requests");
    assert!(
        requests
            .iter()
            .all(|request| !request.url.path().contains("com.atproto.sync."))
    );
}

#[tokio::test]
async fn members_use_the_memberspace_endpoints() {
    let server = MockServer::start().await;
    let temp = TempDir::new();
    let adapter = adapter(&server, SPACE_REF, &temp.lock_path()).await;
    mount_members_policy(&server, SPACE_REF).await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.memberspace.putMembers"))
        .and(body_json(json!({
            "space": SPACE_REF,
            "members": [{"did": DID, "read": true, "write": true}],
        })))
        .respond_with(ok(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    adapter
        .put_members(&[SpaceMember {
            did: DID.to_string(),
            read: true,
            write: true,
        }])
        .await
        .expect("put members");

    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.memberspace.removeMembers"))
        .and(body_json(json!({"space": SPACE_REF, "dids": [DID]})))
        .respond_with(ok(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    adapter
        .remove_members(&[DID.to_string()])
        .await
        .expect("remove members");

    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.memberspace.listMembers"))
        .and(query_param("space", SPACE_REF))
        .and(query_param("limit", "1000"))
        .respond_with(ok(json!({
            "members": [{"did": DID, "read": true, "write": false}],
        })))
        .expect(1)
        .mount(&server)
        .await;
    let members = adapter.list_members().await.expect("list members");
    assert_eq!(
        members,
        vec![SpaceMember {
            did: DID.to_string(),
            read: true,
            write: false,
        }]
    );
}

#[tokio::test]
async fn authorize_space_sync_presents_rfc9421_credential_headers() {
    let server = MockServer::start().await;
    let temp = TempDir::new();
    let adapter = adapter(&server, SPACE_REF, &temp.lock_path()).await;
    let credential_key = Arc::new(Mutex::new(None::<String>));
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.space.getDelegationToken"))
        .and(query_param("space", SPACE_REF))
        .respond_with(ok(json!({"token": "delegation-token"})))
        .expect(1)
        .mount(&server)
        .await;
    let captured = Arc::clone(&credential_key);
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
        .respond_with(move |request: &Request| {
            let body: Value = serde_json::from_slice(&request.body).expect("body");
            assert_eq!(body["space"], SPACE_REF);
            assert_eq!(body["delegationToken"], "delegation-token");
            let key = body["credentialKey"]
                .as_str()
                .expect("credential key")
                .to_string();
            *captured.lock().expect("lock") = Some(key.clone());
            let header =
                BASE64URL_NOPAD.encode(br#"{"typ":"atproto-space-credential+jwt","alg":"ES256"}"#);
            let payload = BASE64URL_NOPAD.encode(
                json!({
                    "iss": DID,
                    "sub": SPACE_REF,
                    "cnf": {"kid": key},
                    "exp": 4_000_000_000u64,
                    "iat": 1_700_000_000u64,
                })
                .to_string()
                .as_bytes(),
            );
            ok(json!({
                "credential": format!("{header}.{payload}.{}", BASE64URL_NOPAD.encode(b"sig")),
                "spaceRev": "rev-1",
            }))
        })
        .expect(1)
        .mount(&server)
        .await;

    let credential = adapter.authorize_space_sync().await.expect("authorize");
    assert_eq!(credential.expires_at(), 4_000_000_000);
    assert_eq!(credential.space_rev(), Some("rev-1"));
    let credential_key = credential_key
        .lock()
        .expect("lock")
        .clone()
        .expect("captured key");
    assert!(credential_key.starts_with("did:key:z"));

    let verifying = decode_did_key(&credential_key);
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.space.getRepo"))
        .and(query_param("space", SPACE_REF))
        .and(query_param("repo", DID))
        .and(move |request: &Request| verify_space_credential(request, &verifying))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Atproto-Space-Commit", "commit=:abc:")
                .insert_header("Signature-Input", "sig=(\"atproto-space-commit\")")
                .insert_header("Signature", "sig=:def:")
                .set_body_bytes(b"STAR".to_vec()),
        )
        .expect(1)
        .mount(&server)
        .await;
    let (bytes, headers) = adapter.export_repo().await.expect("export");
    assert_eq!(bytes, b"STAR");
    assert_eq!(
        headers.atproto_space_commit.as_deref(),
        Some("commit=:abc:")
    );
    assert_eq!(
        headers.signature_input.as_deref(),
        Some("sig=(\"atproto-space-commit\")")
    );

    let requests = server.received_requests().await.expect("requests");
    let export = requests
        .iter()
        .find(|request| request.url.path().ends_with("getRepo"))
        .expect("export request");
    assert!(
        export
            .headers
            .get("authorization")
            .expect("authorization")
            .to_str()
            .expect("ascii")
            .starts_with("Atproto-Space-Credential ")
    );
    assert_eq!(
        export
            .headers
            .get("atproto-space-audience")
            .expect("audience")
            .to_str()
            .expect("ascii"),
        DID
    );
}

fn decode_did_key(did_key: &str) -> VerifyingKey {
    let encoded = did_key.strip_prefix("did:key:").expect("did:key prefix");
    let (_, bytes) = multibase::decode(encoded).expect("did key");
    assert_eq!(&bytes[..2], &[0x80, 0x24]);
    VerifyingKey::from_sec1_bytes(&bytes[2..]).expect("p256 key")
}

fn verify_space_credential(request: &Request, verifying: &VerifyingKey) -> bool {
    let authorization = request
        .headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .expect("authorization");
    let audience = request
        .headers
        .get("atproto-space-audience")
        .and_then(|value| value.to_str().ok())
        .expect("audience");
    let signature_input = request
        .headers
        .get("signature-input")
        .and_then(|value| value.to_str().ok())
        .expect("signature input");
    if signature_input
        != "sig=(\"authorization\" \"atproto-space-audience\");tag=\"atproto-space-credential\""
    {
        return false;
    }
    if audience != DID {
        return false;
    }
    let signature = request
        .headers
        .get("signature")
        .and_then(|value| value.to_str().ok())
        .expect("signature");
    let Some(encoded) = signature
        .strip_prefix("sig=:")
        .and_then(|value| value.strip_suffix(':'))
    else {
        return false;
    };
    let Ok(signature_bytes) = BASE64.decode(encoded.as_bytes()) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(&signature_bytes) else {
        return false;
    };
    if signature != signature.normalize_s() {
        return false;
    }
    let base = format!(
        "\"authorization\": {authorization}\n\"atproto-space-audience\": {audience}\n\"@signature-params\": (\"authorization\" \"atproto-space-audience\");tag=\"atproto-space-credential\""
    );
    verifying.verify(base.as_bytes(), &signature).is_ok()
}

#[tokio::test]
async fn update_and_delete_space_send_exact_bodies() {
    let server = MockServer::start().await;
    let temp = TempDir::new();
    let adapter = adapter(&server, SPACE_REF, &temp.lock_path()).await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.space.updateSpace"))
        .and(body_json(json!({
            "space": SPACE_REF,
            "policy": {
                "$type": "com.atproto.memberspace.policy",
                "publicRead": false,
                "publicWrite": false,
                "publishPolicy": false,
                "publishMembers": false,
            },
        })))
        .respond_with(ok(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    adapter
        .update_space(&SpacePolicy::castle())
        .await
        .expect("update");
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.space.deleteSpace"))
        .and(body_json(json!({"space": SPACE_REF})))
        .respond_with(ok(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    adapter.delete_space().await.expect("delete");
    assert!(matches!(
        adapter.get_space().await,
        Err(StorageError::SpaceDeleted)
    ));
}

#[tokio::test]
async fn clear_records_uses_the_space_endpoint() {
    let server = MockServer::start().await;
    let temp = TempDir::new();
    let adapter = adapter(&server, SPACE_REF, &temp.lock_path()).await;
    mount_members_policy(&server, SPACE_REF).await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.space.clearRecords"))
        .and(body_json(json!({"space": SPACE_REF, "repo": DID})))
        .respond_with(ok(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    adapter.clear_records().await.expect("clear");
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let server = MockServer::start().await;
    let destination = MockServer::start().await;
    let temp = TempDir::new();
    let adapter = adapter(&server, SPACE_REF, &temp.lock_path()).await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.space.getSpace"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("DPoP-Nonce", "pds-1")
                .insert_header(
                    "Location",
                    format!("{}/xrpc/com.atproto.space.getSpace", destination.uri()),
                ),
        )
        .expect(1)
        .mount(&server)
        .await;
    assert!(matches!(
        adapter.get_space().await,
        Err(StorageError::Xrpc { status: 302, .. })
    ));
    assert!(
        destination
            .received_requests()
            .await
            .expect("requests")
            .is_empty()
    );
}

#[tokio::test]
async fn valueless_list_records_are_rejected() {
    let server = MockServer::start().await;
    let temp = TempDir::new();
    let adapter = adapter(&server, SPACE_REF, &temp.lock_path()).await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.space.listRecords"))
        .respond_with(ok(json!({
            "records": [{"collection": COLLECTION, "rkey": RKEY, "cid": CID_A}],
        })))
        .expect(1)
        .mount(&server)
        .await;
    assert!(matches!(
        adapter.list_records(COLLECTION, None, 10).await,
        Err(StorageError::InvalidRecord)
    ));
}

#[tokio::test]
async fn keep_records_use_the_keep_space_uri() {
    let server = MockServer::start().await;
    let temp = TempDir::new();
    let adapter = adapter(&server, KEEP_REF, &temp.lock_path()).await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.space.getSpace"))
        .respond_with(ok(json!({
            "space": KEEP_REF,
            "policy": {"$type": "com.atproto.personalspace.policy"},
        })))
        .expect(1)
        .mount(&server)
        .await;
    let uri = keep_record_uri("dev.keytog.kitem", RKEY);
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.space.createRecord"))
        .respond_with(ok(json!({"uri": uri, "cid": CID_A})))
        .expect(1)
        .mount(&server)
        .await;
    let created = adapter
        .create_record(
            "dev.keytog.kitem",
            RKEY,
            &json!({"$type": "dev.keytog.kitem"}),
        )
        .await
        .expect("create");
    assert_eq!(created.uri, uri);
}

/// Live probe for a configured Spaces Public Beta test account.
///
/// Never runs in CI. The environment supplies protected-file paths only:
/// `KEYTOG_TEST_SPACE_ACCESS_TOKEN_FILE`, `KEYTOG_TEST_SPACE_REFRESH_TOKEN_FILE`,
/// `KEYTOG_TEST_SPACE_DPOP_KEY_FILE`, `KEYTOG_TEST_SPACE_TOKEN_ENDPOINT`,
/// `KEYTOG_TEST_SPACE_CLIENT_ID`, `KEYTOG_TEST_SPACE_REF`.
#[tokio::test]
#[ignore = "requires a configured Spaces Public Beta test account"]
async fn live_space_probe() {
    let Ok(access_path) = std::env::var("KEYTOG_TEST_SPACE_ACCESS_TOKEN_FILE") else {
        eprintln!("skipped: no Space test account configured");
        return;
    };
    let Ok(refresh_path) = std::env::var("KEYTOG_TEST_SPACE_REFRESH_TOKEN_FILE") else {
        return;
    };
    let Ok(dpop_path) = std::env::var("KEYTOG_TEST_SPACE_DPOP_KEY_FILE") else {
        return;
    };
    let Ok(endpoint) = std::env::var("KEYTOG_TEST_SPACE_TOKEN_ENDPOINT") else {
        return;
    };
    let Ok(client_id) = std::env::var("KEYTOG_TEST_SPACE_CLIENT_ID") else {
        return;
    };
    let Ok(space_ref) = std::env::var("KEYTOG_TEST_SPACE_REF") else {
        return;
    };
    let access = Zeroizing::new(std::fs::read_to_string(access_path).expect("access token file"));
    let refresh =
        Zeroizing::new(std::fs::read_to_string(refresh_path).expect("refresh token file"));
    let seed: [u8; 32] = BASE64
        .decode(
            std::fs::read_to_string(dpop_path)
                .expect("dpop file")
                .trim()
                .as_bytes(),
        )
        .expect("dpop base64")
        .try_into()
        .expect("dpop seed");
    let dpop = DpopKey::from_seed(&seed).expect("dpop key");
    let lock = std::env::temp_dir().join(format!("keytog-space-probe-{}.lock", std::process::id()));
    let config = SpaceConfig::new(
        "https://bsky.social",
        DID,
        &space_ref,
        PdsAuth::OAuthDpop {
            client_id,
            token_endpoint: endpoint,
            dpop_key: dpop,
            initial_access_token: Zeroizing::new(access.trim().to_string()),
            initial_refresh_token: Zeroizing::new(refresh.trim().to_string()),
            as_nonce: None,
            pds_nonce: None,
        },
        &lock,
        limits(),
    )
    .expect("space config");
    let adapter = SpacePdsAdapter::connect(config).await.expect("connect");
    let info = adapter.get_space().await.expect("get space");
    assert_eq!(info.space, space_ref);
    let _ = std::fs::remove_file(&lock);
}
