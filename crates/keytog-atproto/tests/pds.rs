//! Offline XRPC tests for `PublicPdsAdapter` using `wiremock`.

use std::time::Duration;

use keytog_atproto::{
    PdsConfig, PdsTimeouts, PublicPdsAdapter, RecordWrite, ResponseLimits, StorageAdapter,
    StorageError,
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
async fn login_honours_the_request_timeout() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.server.createSession"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(2))
                .set_body_json(json!({
                    "accessJwt": ACCESS,
                    "refreshJwt": REFRESH,
                    "did": DID,
                })),
        )
        .mount(&server)
        .await;

    let config = PdsConfig::new(
        &server.uri(),
        "alice.example",
        "app-password",
        DID,
        limits(),
        false,
    )
    .expect("config")
    .with_timeouts(
        PdsTimeouts::new(Duration::from_millis(50), Duration::from_millis(100)).expect("timeouts"),
    );
    assert!(matches!(
        PublicPdsAdapter::login(config).await,
        Err(StorageError::Http)
    ));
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
async fn upload_blob_rejects_a_different_cid() {
    let server = MockServer::start().await;
    let adapter = login(&server).await;
    let bytes = b"sealed ciphertext";
    let wrong_cid = atproto_dasl::compute_raw_cid(b"other bytes").to_string();
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.repo.uploadBlob"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "blob": {
                "$type": "blob",
                "ref": {"$link": wrong_cid},
                "mimeType": "application/octet-stream",
                "size": bytes.len(),
            }
        })))
        .mount(&server)
        .await;

    assert!(matches!(
        adapter.upload_blob(bytes, "application/octet-stream").await,
        Err(StorageError::CidMismatch)
    ));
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
async fn get_blob_maps_documented_not_found_codes() {
    let server = MockServer::start().await;
    let adapter = login(&server).await;
    let missing = atproto_dasl::compute_raw_cid(b"missing blob").to_string();
    let other_error = atproto_dasl::compute_raw_cid(b"other failure").to_string();
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.sync.getBlob"))
        .and(query_param("cid", missing.as_str()))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({
            "error": "BlobNotFound",
            "message": "blob is missing",
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.sync.getBlob"))
        .and(query_param("cid", other_error.as_str()))
        .respond_with(ResponseTemplate::new(500).set_body_json(json!({
            "error": "InternalServerError",
            "message": "not a missing blob",
        })))
        .expect(1)
        .mount(&server)
        .await;

    assert!(matches!(
        adapter.get_blob(&missing).await,
        Err(StorageError::NotFound)
    ));
    assert!(matches!(
        adapter.get_blob(&other_error).await,
        Err(StorageError::Xrpc { code, .. }) if code == "InternalServerError"
    ));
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

#[tokio::test]
async fn create_put_and_delete_send_expected_bodies() {
    let server = MockServer::start().await;
    let adapter = login(&server).await;
    let value = json!({"$type": "dev.keytog.entry", "seq": 1});
    let uri = format!("at://{DID}/{COLLECTION}/{RKEY}");
    let cid = "bafyreiezfiv2kquv52fyefq2eqg7fwbybo2dfkkjbrho72mwh5mm44u7zq";

    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.repo.createRecord"))
        .and(body_json(json!({
            "repo": DID,
            "collection": COLLECTION,
            "rkey": RKEY,
            "record": value,
            "validate": false,
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "uri": uri,
            "cid": cid,
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.repo.putRecord"))
        .and(body_json(json!({
            "repo": DID,
            "collection": COLLECTION,
            "rkey": RKEY,
            "record": value,
            "swapRecord": cid,
            "validate": false,
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "uri": uri,
            "cid": cid,
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.repo.deleteRecord"))
        .and(body_json(json!({
            "repo": DID,
            "collection": COLLECTION,
            "rkey": RKEY,
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;

    let created = adapter
        .create_record(COLLECTION, RKEY, &value)
        .await
        .expect("create");
    assert_eq!(created.cid, cid);
    adapter
        .put_record(COLLECTION, RKEY, &value, Some(cid))
        .await
        .expect("put");
    adapter
        .delete_record(COLLECTION, RKEY)
        .await
        .expect("delete");
}

#[tokio::test]
async fn list_records_follows_two_cursor_pages() {
    let server = MockServer::start().await;
    let adapter = login(&server).await;
    let cid = "bafyreiezfiv2kquv52fyefq2eqg7fwbybo2dfkkjbrho72mwh5mm44u7zq";
    for (cursor, next, seq) in [(None, Some("cursor-2"), 1), (Some("cursor-2"), None, 2)] {
        let mut mock = Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.repo.listRecords"))
            .and(query_param("limit", "1"));
        mock = match cursor {
            Some(cursor) => mock.and(query_param("cursor", cursor)),
            None => mock.and(wiremock::matchers::query_param_is_missing("cursor")),
        };
        let mut body = json!({
            "records": [{
                "uri": format!("at://{DID}/{COLLECTION}/{seq:012}"),
                "cid": cid,
                "value": {"$type": "dev.keytog.entry", "seq": seq},
            }],
        });
        if let Some(next) = next {
            body["cursor"] = json!(next);
        }
        mock.respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
    }

    let first = adapter
        .list_records(COLLECTION, None, 1)
        .await
        .expect("page 1");
    assert_eq!(first.cursor.as_deref(), Some("cursor-2"));
    let second = adapter
        .list_records(COLLECTION, first.cursor.as_deref(), 1)
        .await
        .expect("page 2");
    assert_eq!(second.cursor, None);
    assert_eq!(second.records[0].value["seq"], 2);
}

#[tokio::test]
async fn login_errors_redact_the_app_password() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.server.createSession"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": "AuthenticationRequired",
            "message": "bad password app-password",
        })))
        .mount(&server)
        .await;
    let error = PublicPdsAdapter::login(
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
    .expect_err("login must fail");
    let StorageError::Xrpc { message, .. } = error else {
        panic!("expected xrpc error");
    };
    assert!(!message.contains("app-password"));
    assert!(message.contains("[redacted]"));
}

#[tokio::test]
async fn xrpc_errors_redact_the_bearer_token() {
    let server = MockServer::start().await;
    let adapter = login(&server).await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.repo.getRecord"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "InvalidRequest",
            "message": format!("echoed {ACCESS}\u{1b}[31mred"),
        })))
        .mount(&server)
        .await;
    let error = adapter
        .get_record(COLLECTION, RKEY)
        .await
        .expect_err("must fail");
    let StorageError::Xrpc { message, .. } = error else {
        panic!("expected xrpc error");
    };
    assert!(!message.contains(ACCESS));
    assert!(!message.chars().any(char::is_control));
    assert!(message.contains("[redacted]"));
}

#[tokio::test]
async fn login_rejects_empty_session_tokens() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.server.createSession"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accessJwt": "",
            "refreshJwt": REFRESH,
            "did": DID,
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
async fn failed_refresh_marks_the_session_dead() {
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
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": "InvalidToken",
            "message": "Refresh token is invalid",
        })))
        .expect(1)
        .mount(&server)
        .await;

    assert!(matches!(
        adapter.get_record(COLLECTION, RKEY).await,
        Err(StorageError::Auth)
    ));
    assert!(matches!(
        adapter.get_record(COLLECTION, RKEY).await,
        Err(StorageError::Auth)
    ));
}

#[tokio::test]
async fn transient_refresh_failure_keeps_the_session_retryable() {
    let server = MockServer::start().await;
    let adapter = login(&server).await;

    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.repo.getRecord"))
        .and(header("authorization", format!("Bearer {ACCESS}")))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": "ExpiredToken",
            "message": "Token has expired",
        })))
        .up_to_n_times(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.server.refreshSession"))
        .and(header("authorization", format!("Bearer {REFRESH}")))
        .respond_with(ResponseTemplate::new(503).set_body_json(json!({
            "error": "UpstreamUnavailable",
            "message": "Try again",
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

    assert!(matches!(
        adapter.get_record(COLLECTION, RKEY).await,
        Err(StorageError::Xrpc { status: 503, .. })
    ));
    let record = adapter
        .get_record(COLLECTION, RKEY)
        .await
        .expect("retry")
        .expect("present");
    assert_eq!(record.value["seq"], 1);
}

#[tokio::test]
async fn write_401_is_not_refreshed_or_retried() {
    let server = MockServer::start().await;
    let adapter = login(&server).await;

    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.repo.createRecord"))
        .and(header("authorization", format!("Bearer {ACCESS}")))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": "ExpiredToken",
            "message": "Token has expired",
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.server.refreshSession"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let result = adapter
        .create_record(COLLECTION, RKEY, &json!({"$type": COLLECTION}))
        .await;
    assert!(matches!(
        result,
        Err(StorageError::Xrpc { status: 401, .. })
    ));
}

#[tokio::test]
async fn apply_writes_at_sends_the_repo_swap_commit() {
    const COMMIT: &str = "bafyreiezfiv2kquv52fyefq2eqg7fwbybo2dfkkjbrho72mwh5mm44u7zq";
    let server = MockServer::start().await;
    let adapter = login(&server).await;

    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.sync.getLatestCommit"))
        .and(query_param("did", DID))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "cid": COMMIT,
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.repo.applyWrites"))
        .and(body_json(json!({
            "repo": DID,
            "validate": false,
            "writes": [{
                "action": "update",
                "collection": COLLECTION,
                "rkey": RKEY,
                "value": {"$type": "dev.keytog.entry", "seq": 1},
            }],
            "swapCommit": COMMIT,
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;

    let revision = adapter
        .repo_revision()
        .await
        .expect("revision")
        .expect("supported");
    adapter
        .apply_writes_at(
            Some(&revision),
            &[RecordWrite::Put {
                collection: COLLECTION.to_string(),
                rkey: RKEY.to_string(),
                value: json!({"$type": "dev.keytog.entry", "seq": 1}),
            }],
        )
        .await
        .expect("apply");
}

#[tokio::test]
async fn apply_writes_at_maps_swap_failures_to_conflict() {
    let server = MockServer::start().await;
    let adapter = login(&server).await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.sync.getLatestCommit"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "cid": "bafyreiezfiv2kquv52fyefq2eqg7fwbybo2dfkkjbrho72mwh5mm44u7zq",
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.repo.applyWrites"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "InvalidSwap",
            "message": "Commit CID does not match",
        })))
        .mount(&server)
        .await;

    let revision = adapter
        .repo_revision()
        .await
        .expect("revision")
        .expect("supported");
    let result = adapter
        .apply_writes_at(
            Some(&revision),
            &[RecordWrite::Delete {
                collection: COLLECTION.to_string(),
                rkey: RKEY.to_string(),
            }],
        )
        .await;
    assert!(matches!(result, Err(StorageError::Conflict)));
}

const REPO_KEY_DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const REPO_KEY_MULTIBASE: &str = "zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169";

fn repo_key_method(id: &str) -> serde_json::Value {
    json!({
        "id": id,
        "controller": REPO_KEY_DID,
        "type": "Multikey",
        "publicKeyMultibase": REPO_KEY_MULTIBASE
    })
}

#[test]
fn extract_atproto_repo_key_accepts_relative_and_qualified_ids() {
    for id in ["#atproto", "did:plc:abcdefghijklmnopqrstuvwx#atproto"] {
        let document = json!({"id": REPO_KEY_DID, "verificationMethod": [repo_key_method(id)]});
        let key = keytog_atproto::extract_atproto_repo_key(&document, REPO_KEY_DID).expect("key");
        assert!(matches!(key, keytog_core::car::RepoVerifyingKey::P256(_)));
    }
}

#[test]
fn extract_atproto_repo_key_rejects_missing_duplicate_or_non_multikey_entries() {
    let mut legacy = repo_key_method("#atproto");
    legacy["type"] = json!("EcdsaSecp256r1VerificationKey2019");
    for methods in [
        json!([]),
        json!([
            repo_key_method("#atproto"),
            repo_key_method("did:plc:abcdefghijklmnopqrstuvwx#atproto")
        ]),
        json!([legacy]),
    ] {
        let document = json!({"id": REPO_KEY_DID, "verificationMethod": methods});
        assert!(keytog_atproto::extract_atproto_repo_key(&document, REPO_KEY_DID).is_err());
    }
}

#[test]
fn extract_atproto_repo_key_rejects_unbound_verification_methods() {
    let mut missing_controller = repo_key_method("#atproto");
    missing_controller
        .as_object_mut()
        .unwrap()
        .remove("controller");
    let mut invalid_controller = repo_key_method("#atproto");
    invalid_controller["controller"] = json!(123);
    let mut different_controller = repo_key_method("#atproto");
    different_controller["controller"] = json!("did:web:other.example.com");

    for method in [
        missing_controller,
        invalid_controller,
        different_controller,
        repo_key_method("did:web:other.example.com#atproto"),
        repo_key_method("https://other.example.com/#atproto"),
    ] {
        let document = json!({"id": REPO_KEY_DID, "verificationMethod": [method]});
        assert!(
            keytog_atproto::extract_atproto_repo_key(&document, REPO_KEY_DID).is_err(),
            "{document}"
        );
    }
}

#[test]
fn extract_atproto_repo_key_rejects_unbound_documents() {
    let mut document = json!({"verificationMethod": [repo_key_method("#atproto")]});
    assert!(keytog_atproto::extract_atproto_repo_key(&document, REPO_KEY_DID).is_err());
    document["id"] = json!(123);
    assert!(keytog_atproto::extract_atproto_repo_key(&document, REPO_KEY_DID).is_err());
    document["id"] = json!("did:web:other.example.com");
    assert!(keytog_atproto::extract_atproto_repo_key(&document, REPO_KEY_DID).is_err());
}
