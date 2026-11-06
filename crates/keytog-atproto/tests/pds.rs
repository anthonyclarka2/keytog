//! Offline XRPC tests for `PublicPdsAdapter` using `wiremock`.

use keytog_atproto::{
    PdsConfig, PublicPdsAdapter, RecordWrite, ResponseLimits, StorageAdapter, StorageError,
};
use serde_json::json;
use wiremock::matchers::{body_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const COLLECTION: &str = "dev.keytog.entry";
const RKEY: &str = "000000000001";
const ACCESS: &str = "access-token";
const REFRESH: &str = "refresh-token";

fn limits() -> ResponseLimits {
    ResponseLimits::new(64 * 1024, 64 * 1024, 64 * 1024).expect("limits")
}

async fn mount_login(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.server.createSession"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accessJwt": ACCESS,
            "refreshJwt": REFRESH,
            "did": DID,
            "handle": "alice.example",
        })))
        .mount(server)
        .await;
}

async fn login(server: &MockServer) -> PublicPdsAdapter {
    mount_login(server).await;
    PublicPdsAdapter::login(
        PdsConfig::new(
            &server.uri(),
            "alice.example",
            "app-password",
            DID,
            limits(),
            false,
        )
        .expect("config"),
    )
    .await
    .expect("login")
}

#[tokio::test]
async fn login_requires_the_configured_did() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.server.createSession"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accessJwt": ACCESS,
            "refreshJwt": REFRESH,
            "did": "did:plc:otherrepository00000000",
        })))
        .mount(&server)
        .await;

    let result = PublicPdsAdapter::login(
        PdsConfig::new(
            &server.uri(),
            "alice.example",
            "app-password",
            DID,
            limits(),
            false,
        )
        .expect("config"),
    )
    .await;
    assert!(matches!(result, Err(StorageError::Auth)));
}

#[tokio::test]
async fn get_record_returns_none_for_record_not_found() {
    let server = MockServer::start().await;
    let adapter = login(&server).await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.repo.getRecord"))
        .and(query_param("repo", DID))
        .and(query_param("collection", COLLECTION))
        .and(query_param("rkey", RKEY))
        .and(header("authorization", format!("Bearer {ACCESS}")))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "RecordNotFound",
            "message": "Could not locate record",
        })))
        .mount(&server)
        .await;

    assert_eq!(
        adapter.get_record(COLLECTION, RKEY).await.expect("get"),
        None
    );
}

#[tokio::test]
async fn list_records_returns_the_cursor_page() {
    let server = MockServer::start().await;
    let adapter = login(&server).await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.repo.listRecords"))
        .and(query_param("limit", "2"))
        .and(query_param("reverse", "false"))
        .and(query_param("cursor", "cursor-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "records": [{
                "uri": format!("at://{DID}/{COLLECTION}/{RKEY}"),
                "cid": "bafyreiezfiv2kquv52fyefq2eqg7fwbybo2dfkkjbrho72mwh5mm44u7zq",
                "value": {"$type": "dev.keytog.entry", "seq": 1},
            }],
            "cursor": "cursor-2",
        })))
        .mount(&server)
        .await;

    let page = adapter
        .list_records(COLLECTION, Some("cursor-1"), 2)
        .await
        .expect("list");
    assert_eq!(page.records.len(), 1);
    assert_eq!(page.cursor.as_deref(), Some("cursor-2"));
}

#[tokio::test]
async fn apply_writes_maps_actions_and_validate_flag() {
    let server = MockServer::start().await;
    let adapter = login(&server).await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.repo.applyWrites"))
        .and(body_json(json!({
            "repo": DID,
            "validate": false,
            "writes": [
                {
                    "action": "create",
                    "collection": COLLECTION,
                    "rkey": "000000000001",
                    "value": {"$type": "dev.keytog.entry", "seq": 1},
                },
                {
                    "action": "update",
                    "collection": COLLECTION,
                    "rkey": "000000000002",
                    "value": {"$type": "dev.keytog.entry", "seq": 2},
                },
                {
                    "action": "delete",
                    "collection": COLLECTION,
                    "rkey": "000000000003",
                },
            ],
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;

    adapter
        .apply_writes(&[
            RecordWrite::Create {
                collection: COLLECTION.to_string(),
                rkey: "000000000001".to_string(),
                value: json!({"$type": "dev.keytog.entry", "seq": 1}),
            },
            RecordWrite::Put {
                collection: COLLECTION.to_string(),
                rkey: "000000000002".to_string(),
                value: json!({"$type": "dev.keytog.entry", "seq": 2}),
            },
            RecordWrite::Delete {
                collection: COLLECTION.to_string(),
                rkey: "000000000003".to_string(),
            },
        ])
        .await
        .expect("apply");
}

#[tokio::test]
async fn refresh_session_retries_once_with_the_new_access_token() {
    let server = MockServer::start().await;
    let adapter = login(&server).await;

    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.repo.getRecord"))
        .and(header("authorization", format!("Bearer {ACCESS}")))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": "ExpiredToken",
            "message": "Token has expired",
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.server.refreshSession"))
        .and(header("authorization", format!("Bearer {REFRESH}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accessJwt": "new-access",
            "refreshJwt": "new-refresh",
            "did": DID,
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.repo.getRecord"))
        .and(header("authorization", "Bearer new-access"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "uri": format!("at://{DID}/{COLLECTION}/{RKEY}"),
            "cid": "bafyreiezfiv2kquv52fyefq2eqg7fwbybo2dfkkjbrho72mwh5mm44u7zq",
            "value": {"$type": "dev.keytog.entry", "seq": 1},
        })))
        .mount(&server)
        .await;

    let record = adapter
        .get_record(COLLECTION, RKEY)
        .await
        .expect("get")
        .expect("present");
    assert_eq!(record.value["seq"], 1);
}

#[tokio::test]
async fn upload_blob_uses_octet_stream_and_checks_size() {
    let server = MockServer::start().await;
    let adapter = login(&server).await;
    let bytes = b"sealed ciphertext";
    let cid = atproto_dasl::compute_raw_cid(bytes).to_string();
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.repo.uploadBlob"))
        .and(header("content-type", "application/octet-stream"))
        .and(wiremock::matchers::body_bytes(bytes.to_vec()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "blob": {
                "$type": "blob",
                "ref": {"$link": cid},
                "mimeType": "application/octet-stream",
                "size": bytes.len(),
            }
        })))
        .mount(&server)
        .await;

    let reference = adapter
        .upload_blob(bytes, "application/octet-stream")
        .await
        .expect("upload");
    assert_eq!(reference.cid, cid);
    assert_eq!(reference.size, bytes.len() as u64);
}

#[tokio::test]
async fn oversized_json_fails_before_parsing() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.server.createSession"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accessJwt": "x".repeat(1024),
            "refreshJwt": REFRESH,
            "did": DID,
        })))
        .mount(&server)
        .await;
    let adapter = PublicPdsAdapter::login(
        PdsConfig::new(
            &server.uri(),
            "alice.example",
            "app-password",
            DID,
            ResponseLimits::new(64, 1024, 1024).expect("limits"),
            false,
        )
        .expect("config"),
    )
    .await
    .expect_err("oversized login response");
    assert!(matches!(adapter, StorageError::ResourceLimit));
}

#[tokio::test]
async fn oversized_repo_car_is_rejected() {
    let server = MockServer::start().await;
    mount_login(&server).await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.sync.getRepo"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(vec![0u8; 4096], "application/vnd.ipld.car"),
        )
        .mount(&server)
        .await;
    let adapter = PublicPdsAdapter::login(
        PdsConfig::new(
            &server.uri(),
            "alice.example",
            "app-password",
            DID,
            ResponseLimits::new(1024, 1024, 128).expect("limits"),
            false,
        )
        .expect("config"),
    )
    .await
    .expect("login");
    assert!(matches!(
        adapter.export_repo().await,
        Err(StorageError::ResourceLimit)
    ));
}

#[tokio::test]
async fn redirects_are_not_followed_for_credential_requests() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.server.createSession"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("location", "https://example.com/steal"),
        )
        .mount(&server)
        .await;
    let result = PublicPdsAdapter::login(
        PdsConfig::new(
            &server.uri(),
            "alice.example",
            "app-password",
            DID,
            limits(),
            false,
        )
        .expect("config"),
    )
    .await;
    assert!(matches!(
        result,
        Err(StorageError::Xrpc { status: 302, .. })
    ));
}

#[tokio::test]
async fn public_http_urls_are_rejected() {
    assert!(
        PdsConfig::new(
            "http://example.com",
            "alice.example",
            "app-password",
            DID,
            limits(),
            false,
        )
        .is_err()
    );
}

#[tokio::test]
async fn get_blob_verifies_the_raw_cid() {
    let server = MockServer::start().await;
    let adapter = login(&server).await;
    let bytes = b"blob bytes";
    let cid = atproto_dasl::compute_raw_cid(bytes).to_string();
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.sync.getBlob"))
        .and(query_param("cid", cid.as_str()))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(b"tampered".to_vec(), "application/octet-stream"),
        )
        .mount(&server)
        .await;
    assert!(matches!(
        adapter.get_blob(&cid).await,
        Err(StorageError::CidMismatch)
    ));
}
