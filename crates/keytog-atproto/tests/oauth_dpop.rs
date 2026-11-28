//! Phase 6 adversarial OAuth 2.1 / DPoP cases not covered by `tests/oauth.rs`.
//!
//! Every case is offline: wiremock stands in for the authorization server and
//! the PDS. No token, key, or proof is logged.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use data_encoding::BASE64URL_NOPAD;
use keytog_atproto::{
    DpopKey, DpopSession, OAuthLoginConfig, OAuthLoginPending, OAuthSessionRecord,
    OAuthSessionStore, PdsAuth, PdsTimeouts, ResponseLimits, SpaceConfig, SpacePdsAdapter,
    StorageError, oauth_login_begin, oauth_login_complete, space_scope,
};
use serde_json::{Value, json};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};
use zeroize::Zeroizing;

const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const OTHER_DID: &str = "did:plc:otherrepository00000000";
const ACCESS: &str = "opaque-access-token";
const REFRESH: &str = "opaque-refresh-token";
const CLIENT_ID: &str = "https://keytog.example/client.json";
const REDIRECT: &str = "http://127.0.0.1:9999/callback";
const CODE: &str = "authorization-code";
const GET_SPACE: &str = "com.atproto.space.getSpace";
const CREATE_RECORD: &str = "com.atproto.space.createRecord";
const SPACE_REF: &str = "at://did:plc:abcdefghijklmnopqrstuvwx/space/dev.keytog.castleSpace/self";

fn limits() -> ResponseLimits {
    ResponseLimits::new(64 * 1024, 64 * 1024, 64 * 1024).expect("limits")
}

fn timeouts() -> PdsTimeouts {
    PdsTimeouts::new(Duration::from_secs(2), Duration::from_secs(5)).expect("timeouts")
}

fn key() -> DpopKey {
    DpopKey::from_seed(&[21u8; 32]).expect("key")
}

fn auth(as_server: &MockServer, pds_nonce: Option<&str>) -> PdsAuth {
    PdsAuth::OAuthDpop {
        issuer: as_server.uri(),
        client_id: CLIENT_ID.to_string(),
        token_endpoint: format!("{}/oauth/token", as_server.uri()),
        dpop_key: key(),
        initial_access_token: Zeroizing::new(ACCESS.to_string()),
        initial_refresh_token: Zeroizing::new(REFRESH.to_string()),
        as_nonce: Some("as-0".to_string()),
        pds_nonce: pds_nonce.map(str::to_string),
    }
}

async fn mount_metadata(as_server: &MockServer, token_endpoint: &str) {
    mount_metadata_json(
        as_server,
        json!({
            "issuer": as_server.uri(),
            "token_endpoint": token_endpoint,
            "authorization_endpoint": format!("{}/oauth/authorize", as_server.uri()),
            "pushed_authorization_request_endpoint": format!("{}/oauth/par", as_server.uri()),
        }),
    )
    .await;
}

async fn mount_metadata_json(as_server: &MockServer, body: Value) {
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-authorization-server"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(as_server)
        .await;
}

async fn assert_no_authorization_requests(as_server: &MockServer) {
    let requests = as_server.received_requests().await.expect("requests");
    assert!(
        requests
            .iter()
            .all(|request| !matches!(request.url.path(), "/oauth/par" | "/oauth/token")),
        "unexpected authorization request before metadata validation"
    );
}

async fn make_session(server: &MockServer, as_server: &MockServer, auth: PdsAuth) -> DpopSession {
    let token_endpoint = match &auth {
        PdsAuth::OAuthDpop { token_endpoint, .. } => token_endpoint.clone(),
        PdsAuth::AppPassword { .. } => panic!("app-password auth has no DPoP session"),
    };
    mount_metadata(as_server, &token_endpoint).await;
    DpopSession::open(&server.uri(), DID, auth, limits(), timeouts())
        .await
        .expect("session")
}

fn login_config(as_server: &MockServer) -> OAuthLoginConfig {
    OAuthLoginConfig::new(
        &as_server.uri(),
        CLIENT_ID,
        REDIRECT,
        DID,
        space_scope("dev.keytog.castleSpace", "self", "*", &[], &["read"], &[]).expect("scope"),
    )
    .expect("config")
    .with_timeouts(timeouts())
}

async fn par_state(as_server: &MockServer) -> String {
    let par = as_server
        .received_requests()
        .await
        .expect("requests")
        .into_iter()
        .find(|request| request.url.path() == "/oauth/par")
        .expect("par request");
    form_value(&form_pairs(&par.body), "state")
        .expect("state")
        .to_string()
}

fn callback_url(as_server: &MockServer, state: &str) -> String {
    format!(
        "{REDIRECT}?code={CODE}&state={state}&iss={}",
        as_server.uri()
    )
}

async fn complete_login(
    config: OAuthLoginConfig,
    as_server: &MockServer,
) -> Result<PdsAuth, StorageError> {
    let begin = oauth_login_begin(config, &key()).await?;
    let state = par_state(as_server).await;
    let (_, pending) = begin.into_parts();
    oauth_login_complete(pending, &callback_url(as_server, &state), key()).await
}

async fn begin_for_callback(as_server: &MockServer) -> (OAuthLoginPending, String) {
    let begin = oauth_login_begin(login_config(as_server), &key())
        .await
        .expect("begin");
    let state = par_state(as_server).await;
    let (_, pending) = begin.into_parts();
    (pending, state)
}

fn ok_with_nonce(value: Value, nonce: &'static str) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("DPoP-Nonce", nonce)
        .set_body_json(value)
}

fn percent_decode(input: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        if input[index] == b'%' && index + 2 < input.len() {
            let high = (input[index + 1] as char).to_digit(16);
            let low = (input[index + 2] as char).to_digit(16);
            if let (Some(high), Some(low)) = (high, low) {
                output.push((high * 16 + low) as u8);
                index += 3;
                continue;
            }
        }
        output.push(input[index]);
        index += 1;
    }
    output
}

fn form_pairs(body: &[u8]) -> Vec<(String, String)> {
    String::from_utf8_lossy(body)
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            (
                String::from_utf8(percent_decode(key.as_bytes())).expect("utf8 key"),
                String::from_utf8(percent_decode(value.as_bytes())).expect("utf8 value"),
            )
        })
        .collect()
}

fn form_value<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

fn error_with_nonce(status: u16, value: Value, nonce: &'static str) -> ResponseTemplate {
    ResponseTemplate::new(status)
        .insert_header("DPoP-Nonce", nonce)
        .set_body_json(value)
}

fn proof_claims(request: &Request) -> Value {
    let proof = request
        .headers
        .get("dpop")
        .expect("dpop header")
        .to_str()
        .expect("ascii");
    let mut parts = proof.split('.');
    let _header = parts.next().expect("header");
    let claims = parts.next().expect("claims");
    let bytes = BASE64URL_NOPAD
        .decode(claims.as_bytes())
        .expect("base64url");
    serde_json::from_slice(&bytes).expect("json")
}

fn dpop_nonce(request: &Request) -> Option<String> {
    proof_claims(request)
        .get("nonce")
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn nonce_challenge(status: u16, nonce: &str) -> ResponseTemplate {
    ResponseTemplate::new(status)
        .insert_header("DPoP-Nonce", nonce)
        .insert_header("WWW-Authenticate", r#"DPoP error="use_dpop_nonce""#)
}

fn nonce_is(expected: Option<&'static str>) -> impl Fn(&Request) -> bool + Send + Sync {
    move |request| dpop_nonce(request).as_deref() == expected
}

#[tokio::test]
async fn a_success_nonce_is_reused_and_jti_is_fresh_per_request() {
    let as_server = MockServer::start().await;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .and(nonce_is(None))
        .respond_with(ok_with_nonce(json!({"space": SPACE_REF}), "pds-1"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .and(nonce_is(Some("pds-1")))
        .respond_with(ok_with_nonce(json!({"space": SPACE_REF}), "pds-2"))
        .expect(1)
        .mount(&server)
        .await;

    let session = make_session(&server, &as_server, auth(&as_server, None)).await;
    session
        .get(GET_SPACE, &[], limits().max_json_bytes)
        .await
        .expect("first read");
    session
        .get(GET_SPACE, &[], limits().max_json_bytes)
        .await
        .expect("second read");
    let requests = server.received_requests().await.expect("requests");
    assert_eq!(requests.len(), 2);
    assert_eq!(dpop_nonce(&requests[0]), None);
    assert_eq!(dpop_nonce(&requests[1]).as_deref(), Some("pds-1"));
    let first_jti = proof_claims(&requests[0])["jti"]
        .as_str()
        .expect("jti")
        .to_string();
    let second_jti = proof_claims(&requests[1])["jti"]
        .as_str()
        .expect("jti")
        .to_string();
    assert_ne!(first_jti, second_jti, "jti must not be replayed");
}

#[tokio::test]
async fn resource_nonce_challenge_can_be_header_only() {
    let as_server = MockServer::start().await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/xrpc/{CREATE_RECORD}")))
        .and(nonce_is(None))
        .respond_with(
            ResponseTemplate::new(401)
                .insert_header("DPoP-Nonce", "next")
                .insert_header(
                    "WWW-Authenticate",
                    r#"Basic realm="first, realm", dPoP realm="example", Error="use_dpop_nonce""#,
                ),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/xrpc/{CREATE_RECORD}")))
        .and(nonce_is(Some("next")))
        .respond_with(ok_with_nonce(json!({}), "next"))
        .expect(1)
        .mount(&server)
        .await;

    let session = make_session(&server, &as_server, auth(&as_server, None)).await;
    session
        .post_json(CREATE_RECORD, &json!({}))
        .await
        .expect("header challenge retries with the new nonce");
    assert_eq!(server.received_requests().await.expect("requests").len(), 2);
    assert!(
        as_server
            .received_requests()
            .await
            .expect("requests")
            .iter()
            .all(|request| !matches!(request.url.path(), "/oauth/token" | "/oauth/par"))
    );
}

#[tokio::test]
async fn resource_nonce_text_in_an_unrelated_error_does_not_retry() {
    let as_server = MockServer::start().await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/xrpc/{CREATE_RECORD}")))
        .respond_with(
            error_with_nonce(
                401,
                json!({"error": "OtherError", "message": "use_dpop_nonce"}),
                "next",
            )
            .insert_header(
                "WWW-Authenticate",
                r#"Bearer error="use_dpop_nonce", DPoP error="invalid_token""#,
            ),
        )
        .expect(1)
        .mount(&server)
        .await;

    let session = make_session(&server, &as_server, auth(&as_server, None)).await;
    assert!(matches!(
        session.post_json(CREATE_RECORD, &json!({})).await,
        Err(StorageError::Xrpc { code, .. }) if code == "OtherError"
    ));
    assert_eq!(server.received_requests().await.expect("requests").len(), 1);
}

#[tokio::test]
async fn token_nonce_text_in_an_error_description_does_not_retry() {
    let as_server = MockServer::start().await;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .respond_with(error_with_nonce(
            401,
            json!({"error": "AuthMissing"}),
            "pds-1",
        ))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(error_with_nonce(
            400,
            json!({"error": "invalid_grant", "error_description": "use_dpop_nonce"}),
            "as-1",
        ))
        .expect(1)
        .mount(&as_server)
        .await;

    let session = make_session(&server, &as_server, auth(&as_server, None)).await;
    assert!(matches!(
        session.get(GET_SPACE, &[], limits().max_json_bytes).await,
        Err(StorageError::Auth)
    ));
    assert_eq!(
        as_server
            .received_requests()
            .await
            .expect("requests")
            .iter()
            .filter(|request| request.url.path() == "/oauth/token")
            .count(),
        1
    );
    assert!(session.is_dead().await);
}

#[tokio::test]
async fn a_stale_nonce_challenge_retries_once_with_the_latest_nonce() {
    let as_server = MockServer::start().await;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .and(nonce_is(Some("old")))
        .respond_with(nonce_challenge(400, "new"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .and(nonce_is(Some("new")))
        .respond_with(ok_with_nonce(json!({"space": SPACE_REF}), "newer"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .and(nonce_is(Some("newer")))
        .respond_with(ok_with_nonce(json!({"space": SPACE_REF}), "newest"))
        .expect(1)
        .mount(&server)
        .await;

    let session = make_session(&server, &as_server, auth(&as_server, Some("old"))).await;
    session
        .get(GET_SPACE, &[], limits().max_json_bytes)
        .await
        .expect("challenge retry");
    session
        .get(GET_SPACE, &[], limits().max_json_bytes)
        .await
        .expect("next request uses the newest nonce");
    assert_eq!(session.server_generation().await, 0);
    let requests = server.received_requests().await.expect("requests");
    assert_eq!(requests.len(), 3);
    assert_eq!(dpop_nonce(&requests[0]).as_deref(), Some("old"));
    assert_eq!(dpop_nonce(&requests[1]).as_deref(), Some("new"));
    assert_eq!(dpop_nonce(&requests[2]).as_deref(), Some("newer"));
    assert!(!session.is_dead().await);
}

#[tokio::test]
async fn a_non_400_client_nonce_challenge_is_still_retried_once() {
    for status in [401u16, 403] {
        let as_server = MockServer::start().await;
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("/xrpc/{GET_SPACE}")))
            .and(nonce_is(None))
            .respond_with(nonce_challenge(status, "pds-2"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/xrpc/{GET_SPACE}")))
            .and(nonce_is(Some("pds-2")))
            .respond_with(ok_with_nonce(json!({"space": SPACE_REF}), "pds-2"))
            .expect(1)
            .mount(&server)
            .await;
        let session = make_session(&server, &as_server, auth(&as_server, None)).await;
        session
            .get(GET_SPACE, &[], limits().max_json_bytes)
            .await
            .expect("non-400 challenge retries");
        let requests = server.received_requests().await.expect("requests");
        assert_eq!(requests.len(), 2, "status {status}");
        assert!(!session.is_dead().await);
        assert_eq!(session.server_generation().await, 0);
    }
}

#[tokio::test]
async fn a_403_nonce_challenge_during_refresh_is_retried_once() {
    let as_server = MockServer::start().await;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .and(nonce_is(Some("pds-0")))
        .respond_with(error_with_nonce(
            401,
            json!({"error": "AuthMissing"}),
            "pds-1",
        ))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .and(nonce_is(Some("pds-1")))
        .respond_with(ok_with_nonce(json!({"space": SPACE_REF}), "pds-1"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(nonce_is(Some("as-0")))
        .respond_with(error_with_nonce(
            403,
            json!({"error": "use_dpop_nonce"}),
            "as-1",
        ))
        .expect(1)
        .mount(&as_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(nonce_is(Some("as-1")))
        .respond_with(ok_with_nonce(
            json!({
                "access_token": "new-opaque-access-token",
                "refresh_token": "new-opaque-refresh-token",
                "token_type": "DPoP",
                "sub": DID,
            }),
            "as-2",
        ))
        .expect(1)
        .mount(&as_server)
        .await;

    let session = make_session(&server, &as_server, auth(&as_server, Some("pds-0"))).await;
    session
        .get(GET_SPACE, &[], limits().max_json_bytes)
        .await
        .expect("refresh nonce retry");
    assert_eq!(session.server_generation().await, 1);
    assert!(!session.is_dead().await);
    assert_eq!(
        as_server
            .received_requests()
            .await
            .expect("requests")
            .iter()
            .filter(|request| request.url.path() == "/oauth/token")
            .count(),
        2
    );
}

#[tokio::test]
async fn a_nonce_challenge_without_the_header_is_an_auth_failure_without_retry() {
    let as_server = MockServer::start().await;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .respond_with(
            ResponseTemplate::new(401)
                .insert_header("WWW-Authenticate", r#"DPoP error="use_dpop_nonce""#),
        )
        .expect(1)
        .mount(&server)
        .await;
    let session = make_session(&server, &as_server, auth(&as_server, None)).await;
    assert!(matches!(
        session.get(GET_SPACE, &[], limits().max_json_bytes).await,
        Err(StorageError::Auth)
    ));
    let requests = server.received_requests().await.expect("requests");
    assert_eq!(requests.len(), 1);
    assert!(!session.is_dead().await);
}

#[tokio::test]
async fn a_refresh_nonce_challenge_missing_the_header_marks_the_session_dead() {
    let as_server = MockServer::start().await;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .respond_with(error_with_nonce(
            401,
            json!({"error": "AuthMissing"}),
            "pds-1",
        ))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({"error": "use_dpop_nonce"})))
        .expect(1)
        .mount(&as_server)
        .await;
    let session = make_session(&server, &as_server, auth(&as_server, None)).await;
    assert!(matches!(
        session.get(GET_SPACE, &[], limits().max_json_bytes).await,
        Err(StorageError::Auth)
    ));
    assert!(session.is_dead().await);
    assert_eq!(session.server_generation().await, 0);
}

#[tokio::test]
async fn a_bearer_challenge_never_downgrades_a_post_write() {
    let as_server = MockServer::start().await;
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/xrpc/{CREATE_RECORD}")))
        .respond_with(
            ResponseTemplate::new(401)
                .insert_header("DPoP-Nonce", "pds-1")
                .insert_header("WWW-Authenticate", "Bearer realm=\"pds\"")
                .set_body_json(json!({"error": "AuthRequired"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let session = make_session(&server, &as_server, auth(&as_server, None)).await;
    let error = session
        .post_json(
            CREATE_RECORD,
            &json!({"record": {"$type": "dev.keytog.citem"}}),
        )
        .await
        .expect_err("no downgrade");
    assert!(matches!(
        error,
        StorageError::Xrpc {
            status: 401,
            ref code,
            ..
        } if code == "AuthRequired"
    ));
    let requests = server.received_requests().await.expect("requests");
    assert_eq!(requests.len(), 1);
    let authorization = requests[0]
        .headers
        .get("authorization")
        .expect("authorization")
        .to_str()
        .expect("ascii");
    assert!(authorization.starts_with("DPoP "));
    assert!(!authorization.contains("Bearer"));
    assert!(!session.is_dead().await);
}

#[tokio::test]
async fn initial_login_with_a_wrong_subject_is_rejected() {
    let as_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth/par"))
        .respond_with(ok_with_nonce(
            json!({"request_uri": "urn:ietf:params:oauth:request_uri:test"}),
            "as-1",
        ))
        .expect(1)
        .mount(&as_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ok_with_nonce(
            json!({
                "access_token": ACCESS,
                "refresh_token": REFRESH,
                "token_type": "DPoP",
                "sub": OTHER_DID,
            }),
            "as-2",
        ))
        .expect(1)
        .mount(&as_server)
        .await;
    mount_metadata(&as_server, &format!("{}/oauth/token", as_server.uri())).await;
    assert!(matches!(
        complete_login(login_config(&as_server), &as_server).await,
        Err(StorageError::Auth)
    ));
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "keytog-oauth-dpop-test-{}-{}",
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

fn space_adapter_config(server: &MockServer, lock: &Path) -> SpaceConfig {
    SpaceConfig::new(
        &server.uri(),
        &server.uri(),
        DID,
        SPACE_REF,
        PdsAuth::OAuthDpop {
            issuer: server.uri(),
            client_id: CLIENT_ID.to_string(),
            token_endpoint: format!("{}/oauth/token", server.uri()),
            dpop_key: key(),
            initial_access_token: Zeroizing::new(ACCESS.to_string()),
            initial_refresh_token: Zeroizing::new(REFRESH.to_string()),
            as_nonce: None,
            pds_nonce: None,
        },
        lock,
        limits(),
    )
    .expect("config")
}

fn credential_jwt(iss: &str, sub: &str, kid: &str) -> String {
    let header = BASE64URL_NOPAD.encode(br#"{"typ":"atproto-space-credential+jwt","alg":"ES256"}"#);
    let payload = BASE64URL_NOPAD.encode(
        json!({
            "iss": iss,
            "sub": sub,
            "cnf": {"kid": kid},
            "exp": 4_000_000_000u64,
        })
        .to_string()
        .as_bytes(),
    );
    format!("{header}.{payload}.{}", BASE64URL_NOPAD.encode(b"sig"))
}

async fn mount_credential_exchange(server: &MockServer, iss: &'static str, sub: &'static str) {
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.space.getDelegationToken"))
        .respond_with(ok_with_nonce(json!({"token": "delegation-token"}), "pds-1"))
        .expect(1)
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.space.authorizeSpaceSync"))
        .respond_with(move |request: &Request| {
            let body: Value = serde_json::from_slice(&request.body).expect("body");
            let key = body["credentialKey"].as_str().expect("credential key");
            ok_with_nonce(
                json!({
                    "credential": credential_jwt(iss, sub, key),
                    "spaceRev": "rev-1",
                }),
                "pds-1",
            )
        })
        .expect(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn space_credentials_with_the_wrong_issuer_or_subject_are_rejected() {
    let server = MockServer::start().await;
    let temp = TempDir::new();
    mount_metadata(&server, &format!("{}/oauth/token", server.uri())).await;
    let adapter = SpacePdsAdapter::connect(space_adapter_config(&server, &temp.lock_path()))
        .await
        .expect("connect");
    mount_credential_exchange(&server, OTHER_DID, SPACE_REF).await;
    assert!(matches!(
        adapter.authorize_space_sync().await,
        Err(StorageError::Auth)
    ));

    server.reset().await;
    mount_credential_exchange(
        &server,
        DID,
        "at://did:plc:other/space/dev.keytog.castleSpace/self",
    )
    .await;
    assert!(matches!(
        adapter.authorize_space_sync().await,
        Err(StorageError::Auth)
    ));
}

#[tokio::test]
async fn login_rejects_a_metadata_issuer_mismatch_before_par() {
    let as_server = MockServer::start().await;
    let uri = as_server.uri();
    mount_metadata_json(
        &as_server,
        json!({
            "issuer": "https://other.example",
            "token_endpoint": format!("{uri}/oauth/token"),
            "authorization_endpoint": format!("{uri}/oauth/authorize"),
            "pushed_authorization_request_endpoint": format!("{uri}/oauth/par"),
        }),
    )
    .await;

    let error = oauth_login_begin(login_config(&as_server), &key())
        .await
        .expect_err("metadata issuer mismatch");
    assert!(matches!(error, StorageError::Config(_)), "{error:?}");
    assert_no_authorization_requests(&as_server).await;
}

#[tokio::test]
async fn login_rejects_a_cross_origin_token_endpoint_before_par() {
    let as_server = MockServer::start().await;
    let uri = as_server.uri();
    mount_metadata_json(
        &as_server,
        json!({
            "issuer": uri,
            "token_endpoint": "https://other.example/oauth/token",
            "authorization_endpoint": format!("{uri}/oauth/authorize"),
            "pushed_authorization_request_endpoint": format!("{uri}/oauth/par"),
        }),
    )
    .await;

    let error = oauth_login_begin(login_config(&as_server), &key())
        .await
        .expect_err("cross-origin token endpoint");
    assert!(matches!(error, StorageError::Config(_)), "{error:?}");
    assert_no_authorization_requests(&as_server).await;
}

#[tokio::test]
async fn login_rejects_cross_origin_authorization_and_par_endpoints() {
    let as_server = MockServer::start().await;
    let uri = as_server.uri();
    mount_metadata_json(
        &as_server,
        json!({
            "issuer": uri,
            "token_endpoint": format!("{uri}/oauth/token"),
            "authorization_endpoint": "https://other.example/oauth/authorize",
            "pushed_authorization_request_endpoint": format!("{uri}/oauth/par"),
        }),
    )
    .await;
    let error = oauth_login_begin(login_config(&as_server), &key())
        .await
        .expect_err("cross-origin authorization endpoint");
    assert!(matches!(error, StorageError::Config(_)), "{error:?}");
    assert_no_authorization_requests(&as_server).await;

    let as_server = MockServer::start().await;
    let uri = as_server.uri();
    mount_metadata_json(
        &as_server,
        json!({
            "issuer": uri,
            "token_endpoint": format!("{uri}/oauth/token"),
            "authorization_endpoint": format!("{uri}/oauth/authorize"),
            "pushed_authorization_request_endpoint": "https://other.example/oauth/par",
        }),
    )
    .await;
    let error = oauth_login_begin(login_config(&as_server), &key())
        .await
        .expect_err("cross-origin PAR endpoint");
    assert!(matches!(error, StorageError::Config(_)), "{error:?}");
    assert_no_authorization_requests(&as_server).await;
}

#[tokio::test]
async fn login_rejects_metadata_without_an_issuer() {
    let as_server = MockServer::start().await;
    let uri = as_server.uri();
    mount_metadata_json(
        &as_server,
        json!({
            "token_endpoint": format!("{uri}/oauth/token"),
            "pushed_authorization_request_endpoint": format!("{uri}/oauth/par"),
        }),
    )
    .await;

    let error = oauth_login_begin(login_config(&as_server), &key())
        .await
        .expect_err("missing metadata issuer");
    assert!(matches!(error, StorageError::Config(_)), "{error:?}");
    assert_no_authorization_requests(&as_server).await;
}

#[tokio::test]
async fn login_rejects_a_token_response_issuer_mismatch() {
    let as_server = MockServer::start().await;
    mount_metadata(&as_server, &format!("{}/oauth/token", as_server.uri())).await;
    Mock::given(method("POST"))
        .and(path("/oauth/par"))
        .respond_with(ok_with_nonce(
            json!({"request_uri": "urn:ietf:params:oauth:request_uri:test"}),
            "as-1",
        ))
        .expect(1)
        .mount(&as_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ok_with_nonce(
            json!({
                "access_token": ACCESS,
                "refresh_token": REFRESH,
                "token_type": "DPoP",
                "sub": DID,
                "iss": "https://other.example",
            }),
            "as-2",
        ))
        .expect(1)
        .mount(&as_server)
        .await;

    let error = complete_login(login_config(&as_server), &as_server)
        .await
        .expect_err("token issuer mismatch");
    assert!(matches!(error, StorageError::Auth), "{error:?}");
}

#[tokio::test]
async fn session_rejects_a_metadata_token_endpoint_mismatch_before_credentials() {
    let pds = MockServer::start().await;
    let as_server = MockServer::start().await;
    mount_metadata(&as_server, &format!("{}/oauth/token", as_server.uri())).await;
    let oauth = PdsAuth::OAuthDpop {
        issuer: as_server.uri(),
        client_id: CLIENT_ID.to_string(),
        token_endpoint: format!("{}/oauth/other", as_server.uri()),
        dpop_key: key(),
        initial_access_token: Zeroizing::new(ACCESS.to_string()),
        initial_refresh_token: Zeroizing::new(REFRESH.to_string()),
        as_nonce: None,
        pds_nonce: None,
    };

    let error = DpopSession::open(&pds.uri(), DID, oauth, limits(), timeouts())
        .await
        .expect_err("token endpoint mismatch");
    assert!(matches!(error, StorageError::Config(_)), "{error:?}");
    assert_no_authorization_requests(&as_server).await;
}

#[tokio::test]
async fn session_rejects_cross_origin_and_missing_metadata_endpoints() {
    let pds = MockServer::start().await;
    let as_server = MockServer::start().await;
    let uri = as_server.uri();
    mount_metadata_json(
        &as_server,
        json!({
            "issuer": uri,
            "token_endpoint": "https://other.example/oauth/token",
        }),
    )
    .await;
    let oauth = |token_endpoint: String| PdsAuth::OAuthDpop {
        issuer: as_server.uri(),
        client_id: CLIENT_ID.to_string(),
        token_endpoint,
        dpop_key: key(),
        initial_access_token: Zeroizing::new(ACCESS.to_string()),
        initial_refresh_token: Zeroizing::new(REFRESH.to_string()),
        as_nonce: None,
        pds_nonce: None,
    };
    let error = DpopSession::open(
        &pds.uri(),
        DID,
        oauth(format!("{uri}/oauth/token")),
        limits(),
        timeouts(),
    )
    .await
    .expect_err("cross-origin metadata token endpoint");
    assert!(matches!(error, StorageError::Config(_)), "{error:?}");
    assert_no_authorization_requests(&as_server).await;

    let as_server = MockServer::start().await;
    let uri = as_server.uri();
    mount_metadata_json(
        &as_server,
        json!({"issuer": uri, "pushed_authorization_request_endpoint": format!("{uri}/oauth/par")}),
    )
    .await;
    let oauth = |token_endpoint: String| PdsAuth::OAuthDpop {
        issuer: as_server.uri(),
        client_id: CLIENT_ID.to_string(),
        token_endpoint,
        dpop_key: key(),
        initial_access_token: Zeroizing::new(ACCESS.to_string()),
        initial_refresh_token: Zeroizing::new(REFRESH.to_string()),
        as_nonce: None,
        pds_nonce: None,
    };
    let error = DpopSession::open(
        &pds.uri(),
        DID,
        oauth(format!("{uri}/oauth/token")),
        limits(),
        timeouts(),
    )
    .await
    .expect_err("missing metadata token endpoint");
    assert!(matches!(error, StorageError::Config(_)), "{error:?}");
    assert_no_authorization_requests(&as_server).await;

    let as_server = MockServer::start().await;
    let uri = as_server.uri();
    mount_metadata_json(
        &as_server,
        json!({
            "issuer": "https://other.example",
            "token_endpoint": format!("{uri}/oauth/token"),
            "pushed_authorization_request_endpoint": format!("{uri}/oauth/par"),
        }),
    )
    .await;
    let oauth = PdsAuth::OAuthDpop {
        issuer: as_server.uri(),
        client_id: CLIENT_ID.to_string(),
        token_endpoint: format!("{uri}/oauth/token"),
        dpop_key: key(),
        initial_access_token: Zeroizing::new(ACCESS.to_string()),
        initial_refresh_token: Zeroizing::new(REFRESH.to_string()),
        as_nonce: None,
        pds_nonce: None,
    };
    let error = DpopSession::open(&pds.uri(), DID, oauth, limits(), timeouts())
        .await
        .expect_err("metadata issuer mismatch");
    assert!(matches!(error, StorageError::Config(_)), "{error:?}");
    assert_no_authorization_requests(&as_server).await;
}

#[tokio::test]
async fn refresh_rejects_a_token_response_issuer_mismatch() {
    let as_server = MockServer::start().await;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .respond_with(error_with_nonce(
            401,
            json!({"error": "AuthMissing"}),
            "pds-1",
        ))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ok_with_nonce(
            json!({
                "access_token": "new-opaque-access-token",
                "refresh_token": "new-opaque-refresh-token",
                "token_type": "DPoP",
                "sub": DID,
                "iss": "https://other.example",
            }),
            "as-2",
        ))
        .expect(1)
        .mount(&as_server)
        .await;

    let session = make_session(&server, &as_server, auth(&as_server, None)).await;
    assert!(matches!(
        session.get(GET_SPACE, &[], limits().max_json_bytes).await,
        Err(StorageError::Auth)
    ));
    assert!(session.is_dead().await);
}

fn session_record(as_server: &MockServer, as_nonce: Option<&str>) -> OAuthSessionRecord {
    OAuthSessionRecord::new(
        as_server.uri(),
        CLIENT_ID,
        format!("{}/oauth/token", as_server.uri()),
        DID,
        ACCESS,
        REFRESH,
        as_nonce.map(str::to_string),
        None,
    )
    .expect("session record")
}

fn new_tokens(access: &str, refresh: &str, issuer: &str) -> Value {
    json!({
        "access_token": access,
        "refresh_token": refresh,
        "token_type": "DPoP",
        "sub": DID,
        "iss": issuer,
    })
}

#[tokio::test]
async fn refresh_includes_client_id_and_persists_rotated_tokens() {
    let as_server = MockServer::start().await;
    let server = MockServer::start().await;
    let temp = TempDir::new();
    let store = OAuthSessionStore::new(temp.0.join("oauth-session.json"));
    store
        .save(&session_record(&as_server, Some("as-0")))
        .await
        .expect("seed store");
    mount_metadata(&as_server, &format!("{}/oauth/token", as_server.uri())).await;

    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .and(header("authorization", format!("DPoP {ACCESS}")))
        .respond_with(error_with_nonce(
            401,
            json!({"error": "AuthMissing"}),
            "pds-1",
        ))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .and(header("authorization", "DPoP new-access-token"))
        .respond_with(ok_with_nonce(json!({"space": SPACE_REF}), "pds-1"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(nonce_is(Some("as-0")))
        .respond_with(ok_with_nonce(
            new_tokens("new-access-token", "new-refresh-token", &as_server.uri()),
            "as-2",
        ))
        .expect(1)
        .mount(&as_server)
        .await;

    let record = store.load().await.expect("stored session");
    let session = DpopSession::open_with_session_store(
        &server.uri(),
        DID,
        record.into_auth(key()),
        limits(),
        timeouts(),
        Some(store.clone()),
    )
    .await
    .expect("session");
    session
        .get(GET_SPACE, &[("space", SPACE_REF)], limits().max_json_bytes)
        .await
        .expect("refresh succeeds");

    let saved = store.load().await.expect("rotated store");
    assert_eq!(saved.access_token(), "new-access-token");
    assert_eq!(saved.refresh_token(), "new-refresh-token");
    assert_eq!(saved.as_nonce(), Some("as-2"));
    assert_eq!(saved.pds_nonce(), Some("pds-1"));
    let mode = fs::metadata(store.path())
        .expect("store metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    let token_requests: Vec<_> = as_server
        .received_requests()
        .await
        .expect("requests")
        .into_iter()
        .filter(|request| request.url.path() == "/oauth/token")
        .collect();
    assert_eq!(token_requests.len(), 1);
    let form = form_pairs(&token_requests[0].body);
    assert_eq!(form_value(&form, "client_id"), Some(CLIENT_ID));
    assert_eq!(form_value(&form, "refresh_token"), Some(REFRESH));
}

#[tokio::test]
async fn reopened_session_refreshes_with_the_persisted_refresh_token() {
    let as_server = MockServer::start().await;
    let first_pds = MockServer::start().await;
    let second_pds = MockServer::start().await;
    let temp = TempDir::new();
    let store = OAuthSessionStore::new(temp.0.join("oauth-session.json"));
    store
        .save(&session_record(&as_server, Some("as-0")))
        .await
        .expect("seed store");
    mount_metadata(&as_server, &format!("{}/oauth/token", as_server.uri())).await;

    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .and(header("authorization", format!("DPoP {ACCESS}")))
        .respond_with(error_with_nonce(
            401,
            json!({"error": "AuthMissing"}),
            "pds-1",
        ))
        .expect(1)
        .mount(&first_pds)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .and(header("authorization", "DPoP new-access-token"))
        .respond_with(ok_with_nonce(json!({"space": SPACE_REF}), "pds-1"))
        .expect(1)
        .mount(&first_pds)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(nonce_is(Some("as-0")))
        .respond_with(ok_with_nonce(
            new_tokens("new-access-token", "new-refresh-token", &as_server.uri()),
            "as-2",
        ))
        .expect(1)
        .mount(&as_server)
        .await;

    let first = store.load().await.expect("first stored session");
    let first_session = DpopSession::open_with_session_store(
        &first_pds.uri(),
        DID,
        first.into_auth(key()),
        limits(),
        timeouts(),
        Some(store.clone()),
    )
    .await
    .expect("first session");
    first_session
        .get(GET_SPACE, &[("space", SPACE_REF)], limits().max_json_bytes)
        .await
        .expect("first refresh");

    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .and(header("authorization", "DPoP new-access-token"))
        .respond_with(error_with_nonce(
            401,
            json!({"error": "AuthMissing"}),
            "pds-2",
        ))
        .expect(1)
        .mount(&second_pds)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .and(header("authorization", "DPoP third-access-token"))
        .respond_with(ok_with_nonce(json!({"space": SPACE_REF}), "pds-2"))
        .expect(1)
        .mount(&second_pds)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(nonce_is(Some("as-2")))
        .respond_with(ok_with_nonce(
            new_tokens(
                "third-access-token",
                "third-refresh-token",
                &as_server.uri(),
            ),
            "as-3",
        ))
        .expect(1)
        .mount(&as_server)
        .await;

    let second = store.load().await.expect("reopened store");
    assert_eq!(second.refresh_token(), "new-refresh-token");
    let second_session = DpopSession::open_with_session_store(
        &second_pds.uri(),
        DID,
        second.into_auth(key()),
        limits(),
        timeouts(),
        Some(store.clone()),
    )
    .await
    .expect("second session");
    second_session
        .get(GET_SPACE, &[("space", SPACE_REF)], limits().max_json_bytes)
        .await
        .expect("second refresh");

    let token_requests: Vec<_> = as_server
        .received_requests()
        .await
        .expect("requests")
        .into_iter()
        .filter(|request| request.url.path() == "/oauth/token")
        .collect();
    assert_eq!(token_requests.len(), 2);
    let second_form = form_pairs(&token_requests[1].body);
    assert_eq!(
        form_value(&second_form, "refresh_token"),
        Some("new-refresh-token")
    );
    assert_eq!(form_value(&second_form, "client_id"), Some(CLIENT_ID));
    assert_eq!(
        store.load().await.expect("third store").refresh_token(),
        "third-refresh-token"
    );
}

#[tokio::test]
async fn concurrent_sessions_serialize_refresh_and_adopt_the_store_update() {
    let as_server = MockServer::start().await;
    let pds = MockServer::start().await;
    let temp = TempDir::new();
    let store = OAuthSessionStore::new(temp.0.join("oauth-session.json"));
    store
        .save(&session_record(&as_server, Some("as-0")))
        .await
        .expect("seed store");
    mount_metadata(&as_server, &format!("{}/oauth/token", as_server.uri())).await;

    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .and(header("authorization", format!("DPoP {ACCESS}")))
        .respond_with(error_with_nonce(
            401,
            json!({"error": "AuthMissing"}),
            "pds-1",
        ))
        .expect(2)
        .mount(&pds)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .and(header("authorization", "DPoP new-access-token"))
        .respond_with(ok_with_nonce(json!({"space": SPACE_REF}), "pds-1"))
        .expect(2)
        .mount(&pds)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(nonce_is(Some("as-0")))
        .respond_with(ok_with_nonce(
            new_tokens("new-access-token", "new-refresh-token", &as_server.uri()),
            "as-2",
        ))
        .expect(1)
        .mount(&as_server)
        .await;

    let first = store.load().await.expect("first stored session");
    let second = store.load().await.expect("second stored session");
    let first_session = DpopSession::open_with_session_store(
        &pds.uri(),
        DID,
        first.into_auth(key()),
        limits(),
        timeouts(),
        Some(store.clone()),
    )
    .await
    .expect("first session");
    let second_session = DpopSession::open_with_session_store(
        &pds.uri(),
        DID,
        second.into_auth(key()),
        limits(),
        timeouts(),
        Some(store.clone()),
    )
    .await
    .expect("second session");

    let (first_result, second_result) = tokio::join!(
        first_session.get(GET_SPACE, &[("space", SPACE_REF)], limits().max_json_bytes),
        second_session.get(GET_SPACE, &[("space", SPACE_REF)], limits().max_json_bytes),
    );
    first_result.expect("first read");
    second_result.expect("second read");
    assert_eq!(
        store.load().await.expect("store").refresh_token(),
        "new-refresh-token"
    );
    let token_requests = as_server
        .received_requests()
        .await
        .expect("requests")
        .into_iter()
        .filter(|request| request.url.path() == "/oauth/token")
        .count();
    assert_eq!(token_requests, 1);
}

#[tokio::test]
async fn corrupt_or_mismatched_session_store_fails_closed() {
    let as_server = MockServer::start().await;
    let temp = TempDir::new();
    let store = OAuthSessionStore::new(temp.0.join("oauth-session.json"));
    assert!(matches!(store.load().await, Err(StorageError::NotFound)));

    fs::write(store.path(), b"{not json").expect("corrupt store");
    fs::set_permissions(store.path(), fs::Permissions::from_mode(0o600)).expect("store mode");
    assert!(matches!(store.load().await, Err(StorageError::Config(_))));

    let record = session_record(&as_server, None);
    store.save(&record).await.expect("valid store");
    fs::set_permissions(store.path(), fs::Permissions::from_mode(0o644)).expect("store mode");
    assert!(matches!(store.load().await, Err(StorageError::Config(_))));

    fs::set_permissions(store.path(), fs::Permissions::from_mode(0o600)).expect("store mode");
    let record = store.load().await.expect("owner-only store");
    assert!(matches!(
        record.validate_for(
            OTHER_DID,
            Some(&as_server.uri()),
            Some(CLIENT_ID),
            Some(&format!("{}/oauth/token", as_server.uri())),
        ),
        Err(StorageError::Config(_))
    ));
    assert!(matches!(
        record.validate_for(DID, Some("https://other.example"), Some(CLIENT_ID), None,),
        Err(StorageError::Config(_))
    ));
    assert!(matches!(
        record.validate_for(DID, None, Some("other-client"), None),
        Err(StorageError::Config(_))
    ));
    assert!(matches!(
        record.validate_for(DID, None, None, Some("https://other.example/token")),
        Err(StorageError::Config(_))
    ));
}

#[tokio::test]
async fn begin_requires_authorization_and_par_metadata() {
    let as_server = MockServer::start().await;
    let uri = as_server.uri();
    mount_metadata_json(
        &as_server,
        json!({
            "issuer": uri,
            "token_endpoint": format!("{uri}/oauth/token"),
            "pushed_authorization_request_endpoint": format!("{uri}/oauth/par"),
        }),
    )
    .await;
    let error = oauth_login_begin(login_config(&as_server), &key())
        .await
        .expect_err("missing authorization endpoint");
    assert!(matches!(error, StorageError::Config(_)), "{error:?}");
    assert_no_authorization_requests(&as_server).await;

    let as_server = MockServer::start().await;
    let uri = as_server.uri();
    mount_metadata_json(
        &as_server,
        json!({
            "issuer": uri,
            "token_endpoint": format!("{uri}/oauth/token"),
            "authorization_endpoint": format!("{uri}/oauth/authorize"),
        }),
    )
    .await;
    let error = oauth_login_begin(login_config(&as_server), &key())
        .await
        .expect_err("missing PAR endpoint");
    assert!(matches!(error, StorageError::Config(_)), "{error:?}");
    assert_no_authorization_requests(&as_server).await;
}

#[tokio::test]
async fn callback_validation_rejects_bad_state_errors_missing_code_and_iss() {
    let as_server = MockServer::start().await;
    mount_metadata(&as_server, &format!("{}/oauth/token", as_server.uri())).await;
    Mock::given(method("POST"))
        .and(path("/oauth/par"))
        .respond_with(ok_with_nonce(
            json!({"request_uri": "urn:ietf:params:oauth:request_uri:test"}),
            "as-1",
        ))
        .mount(&as_server)
        .await;

    let (pending, _state) = begin_for_callback(&as_server).await;
    let error = oauth_login_complete(
        pending,
        &format!("{REDIRECT}?code={CODE}&state=wrong&iss={}", as_server.uri()),
        key(),
    )
    .await
    .expect_err("state mismatch");
    assert!(matches!(error, StorageError::Auth), "{error:?}");

    let (pending, state) = begin_for_callback(&as_server).await;
    let error = oauth_login_complete(
        pending,
        &format!(
            "{REDIRECT}?error=access_denied&state={state}&iss={}",
            as_server.uri()
        ),
        key(),
    )
    .await
    .expect_err("callback error");
    assert!(matches!(error, StorageError::Auth), "{error:?}");

    let (pending, _) = begin_for_callback(&as_server).await;
    let error = oauth_login_complete(
        pending,
        &format!("{REDIRECT}?state={state}&iss={}", as_server.uri()),
        key(),
    )
    .await
    .expect_err("missing code");
    assert!(matches!(error, StorageError::Auth), "{error:?}");

    let (pending, state) = begin_for_callback(&as_server).await;
    let error = oauth_login_complete(
        pending,
        &format!("{REDIRECT}?code={CODE}&state={state}"),
        key(),
    )
    .await
    .expect_err("missing issuer");
    assert!(matches!(error, StorageError::Auth), "{error:?}");

    let (pending, state) = begin_for_callback(&as_server).await;
    let error = oauth_login_complete(
        pending,
        &format!(
            "{REDIRECT}?code={CODE}&state={state}&state={state}&iss={}",
            as_server.uri()
        ),
        key(),
    )
    .await
    .expect_err("duplicate state");
    assert!(matches!(error, StorageError::Auth), "{error:?}");

    let (pending, state) = begin_for_callback(&as_server).await;
    let error = oauth_login_complete(
        pending,
        &format!(
            "{REDIRECT}?code={CODE}&code={CODE}&state={state}&iss={}",
            as_server.uri()
        ),
        key(),
    )
    .await
    .expect_err("duplicate code");
    assert!(matches!(error, StorageError::Auth), "{error:?}");

    let (pending, state) = begin_for_callback(&as_server).await;
    let error = oauth_login_complete(
        pending,
        &format!("{REDIRECT}?code={CODE}&state={state}&iss=https://other.example"),
        key(),
    )
    .await
    .expect_err("issuer mismatch");
    assert!(matches!(error, StorageError::Auth), "{error:?}");

    assert!(
        as_server
            .received_requests()
            .await
            .expect("requests")
            .iter()
            .all(|request| request.url.path() != "/oauth/token")
    );
}

async fn login_with_token_scope(scope: Option<&str>) -> Result<PdsAuth, StorageError> {
    let as_server = MockServer::start().await;
    mount_metadata(&as_server, &format!("{}/oauth/token", as_server.uri())).await;
    Mock::given(method("POST"))
        .and(path("/oauth/par"))
        .respond_with(ok_with_nonce(
            json!({"request_uri": "urn:ietf:params:oauth:request_uri:test"}),
            "as-1",
        ))
        .mount(&as_server)
        .await;
    let mut body = json!({
        "access_token": ACCESS,
        "refresh_token": REFRESH,
        "token_type": "DPoP",
        "sub": DID,
        "iss": as_server.uri(),
    });
    if let Some(scope) = scope {
        body["scope"] = json!(scope);
    }
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ok_with_nonce(body, "as-2"))
        .mount(&as_server)
        .await;
    complete_login(login_config(&as_server), &as_server).await
}

#[tokio::test]
async fn token_scope_must_be_a_requested_superset_of_the_required_scopes() {
    let space =
        space_scope("dev.keytog.castleSpace", "self", "*", &[], &["read"], &[]).expect("scope");
    let blob = "blob:application/octet-stream";

    login_with_token_scope(None)
        .await
        .expect("omitted scope uses the requested set");
    login_with_token_scope(Some(&format!("atproto {space} {blob}")))
        .await
        .expect("exact requested scope");
    for scope in [
        format!("{space} {blob}"),
        format!("atproto {blob}"),
        format!("atproto {space}"),
        format!("atproto {space} {blob} transition:generic"),
    ] {
        let error = login_with_token_scope(Some(&scope))
            .await
            .expect_err("invalid granted scope");
        assert!(matches!(error, StorageError::Auth), "{error:?}");
    }
}

#[tokio::test]
async fn callback_state_is_compared_before_the_token_request() {
    let as_server = MockServer::start().await;
    mount_metadata(&as_server, &format!("{}/oauth/token", as_server.uri())).await;
    Mock::given(method("POST"))
        .and(path("/oauth/par"))
        .respond_with(ok_with_nonce(
            json!({"request_uri": "urn:ietf:params:oauth:request_uri:test"}),
            "as-1",
        ))
        .mount(&as_server)
        .await;
    let (pending, _) = begin_for_callback(&as_server).await;
    let error = oauth_login_complete(
        pending,
        &format!("{REDIRECT}?code={CODE}&state=wrong&iss={}", as_server.uri()),
        key(),
    )
    .await
    .expect_err("state mismatch");
    assert!(matches!(error, StorageError::Auth), "{error:?}");
    assert!(
        as_server
            .received_requests()
            .await
            .expect("requests")
            .iter()
            .all(|request| request.url.path() != "/oauth/token")
    );
}

#[tokio::test]
async fn identity_login_requests_only_atproto_and_returns_the_verified_did() {
    let pds = MockServer::start().await;
    let issuer = MockServer::start().await;
    let config = identity_login_fixture(&pds, &issuer).await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("DPoP-Nonce", "token-nonce")
                .set_body_json(json!({
                    "access_token": ACCESS,
                    "token_type": "DPoP",
                    "sub": DID,
                    "scope": "atproto"
                })),
        )
        .expect(1)
        .mount(&issuer)
        .await;
    let begin = oauth_login_begin(config, &key()).await.unwrap();
    let requests = issuer.received_requests().await.unwrap();
    let par = requests
        .iter()
        .find(|request| request.url.path() == "/oauth/par")
        .unwrap();
    let pairs = form_pairs(&par.body);
    assert_eq!(form_value(&pairs, "scope"), Some("atproto"));
    let state = form_value(&pairs, "state").unwrap();

    let account = keytog_atproto::oauth::oauth_identity_complete(
        begin.into_parts().1,
        &callback_url(&issuer, state),
        key(),
    )
    .await
    .unwrap();
    assert_eq!(account.did(), DID);
}

#[tokio::test]
async fn identity_login_rejects_missing_scope_and_substituted_subject() {
    for (scope, did) in [(None, DID), (Some("atproto"), OTHER_DID)] {
        let pds = MockServer::start().await;
        let issuer = MockServer::start().await;
        let config = identity_login_fixture(&pds, &issuer).await;
        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("DPoP-Nonce", "token-nonce")
                    .set_body_json(json!({
                        "access_token": ACCESS,
                        "token_type": "DPoP",
                        "sub": did,
                        "scope": scope
                    })),
            )
            .expect(1)
            .mount(&issuer)
            .await;
        let begin = oauth_login_begin(config, &key()).await.unwrap();
        let state = par_state(&issuer).await;
        let result = keytog_atproto::oauth::oauth_identity_complete(
            begin.into_parts().1,
            &callback_url(&issuer, &state),
            key(),
        )
        .await;
        assert!(matches!(result, Err(StorageError::Auth)));
    }
}

async fn identity_login_fixture(pds: &MockServer, issuer: &MockServer) -> OAuthLoginConfig {
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-protected-resource"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resource": pds.uri(),
            "authorization_servers": [issuer.uri()]
        })))
        .expect(1)
        .mount(pds)
        .await;
    mount_metadata(issuer, &format!("{}/oauth/token", issuer.uri())).await;
    Mock::given(method("POST"))
        .and(path("/oauth/par"))
        .respond_with(
            ResponseTemplate::new(201)
                .insert_header("DPoP-Nonce", "par-nonce")
                .set_body_json(json!({
                    "request_uri": "urn:ietf:params:oauth:request_uri:identity",
                    "expires_in": 60
                })),
        )
        .expect(1)
        .mount(issuer)
        .await;
    identity_login_config(pds, issuer)
}

fn identity_login_config(pds: &MockServer, issuer: &MockServer) -> OAuthLoginConfig {
    OAuthLoginConfig::for_identity(
        &pds.uri(),
        &issuer.uri(),
        CLIENT_ID,
        REDIRECT,
        DID,
        &json!({
            "id": DID,
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": pds.uri()
            }]
        }),
    )
    .unwrap()
    .with_timeouts(timeouts())
}

#[tokio::test]
async fn identity_login_rejects_an_issuer_outside_the_approved_route() {
    let pds = MockServer::start().await;
    let expected = MockServer::start().await;
    let other = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-protected-resource"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resource": pds.uri(),
            "authorization_servers": [other.uri()]
        })))
        .mount(&pds)
        .await;
    let config = OAuthLoginConfig::for_identity(
        &pds.uri(),
        &expected.uri(),
        CLIENT_ID,
        REDIRECT,
        DID,
        &json!({
            "id": DID,
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": pds.uri()
            }]
        }),
    )
    .unwrap()
    .with_timeouts(timeouts());

    assert!(matches!(
        oauth_login_begin(config, &key()).await,
        Err(StorageError::Auth)
    ));
    assert!(other.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn identity_callback_rejects_a_different_device_key_or_redirect() {
    for (different_key, different_redirect) in [(true, false), (false, true)] {
        let pds = MockServer::start().await;
        let issuer = MockServer::start().await;
        let config = identity_login_fixture(&pds, &issuer).await;
        let begin = oauth_login_begin(config, &key()).await.unwrap();
        let state = par_state(&issuer).await;
        let callback = callback_url(&issuer, &state);
        let callback = if different_redirect {
            callback.replace("/callback?", "/other?")
        } else {
            callback
        };
        let callback_key = if different_key {
            DpopKey::from_seed(&[22; 32]).unwrap()
        } else {
            key()
        };
        let result = keytog_atproto::oauth::oauth_identity_complete(
            begin.into_parts().1,
            &callback,
            callback_key,
        )
        .await;
        assert!(matches!(result, Err(StorageError::Auth)));
        assert!(
            issuer
                .received_requests()
                .await
                .unwrap()
                .iter()
                .all(|request| request.url.path() != "/oauth/token")
        );
    }
}

#[test]
fn identity_config_rejects_a_document_for_another_did_or_pds() {
    let pds = "https://pds.example";
    let issuer = "https://issuer.example";
    for (did, endpoint) in [(OTHER_DID, pds), (DID, "https://other.example")] {
        let config = OAuthLoginConfig::for_identity(
            pds,
            issuer,
            CLIENT_ID,
            REDIRECT,
            DID,
            &json!({
                "id": did,
                "service": [{
                    "id": format!("{did}#atproto_pds"),
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": endpoint
                }]
            }),
        );
        assert!(matches!(config, Err(StorageError::Auth)));
    }
}

#[test]
fn https_identity_pds_cannot_delegate_to_plain_http() {
    let pds = "HTTPS://pds.example";
    let config = OAuthLoginConfig::for_identity(
        pds,
        "http://127.0.0.1:12345",
        CLIENT_ID,
        REDIRECT,
        DID,
        &json!({
            "id": DID,
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": pds
            }]
        }),
    );
    assert!(matches!(config, Err(StorageError::Auth)));
}

#[tokio::test]
async fn verified_enrollment_is_bound_to_account_vault_and_revision() {
    use keytog_atproto::beta_access_store::{AccessStore, AccessStoreError, PolicyChange};
    use keytog_atproto::beta_enrollment_sessions::EnrollmentSessions;
    use keytog_atproto::beta_identity::{EnrollmentOAuthRoute, EnrollmentResolver};
    use keytog_atproto::oauth::oauth_enrollment_begin;
    use keytog_core::beta_access::{AccessError, Admission, Permission, Revocation, Zone};
    use keytog_core::beta_enrollment::BetaDeviceEnrollment;
    use keytog_core::castle::DeviceSigningKey;
    use keytog_core::keys::{RootSeed, XWingPrivateKey};

    let pds = MockServer::start().await;
    let issuer = MockServer::start().await;
    identity_login_fixture(&pds, &issuer).await;
    let plc = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/{DID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": DID,
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": pds.uri()
            }]
        })))
        .expect(1)
        .mount(&plc)
        .await;
    let resolver = EnrollmentResolver::new(&plc.uri(), &[])
        .unwrap()
        .with_timeouts(timeouts());
    let route = EnrollmentOAuthRoute {
        pds: &pds.uri(),
        issuer: &issuer.uri(),
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT,
    };
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ok_with_nonce(
            json!({
                "access_token": ACCESS,
                "token_type": "DPoP",
                "sub": DID,
                "scope": "atproto"
            }),
            "token-nonce",
        ))
        .expect(1)
        .mount(&issuer)
        .await;
    let parent = tempfile::tempdir().unwrap();
    let vault = parent.path().join("vault");
    let store = AccessStore::initialize(&vault, OTHER_DID, "vault", "owner-device")
        .await
        .unwrap();
    let other = AccessStore::initialize(
        &parent.path().join("other"),
        OTHER_DID,
        "other",
        "owner-device",
    )
    .await
    .unwrap();
    let signer = DeviceSigningKey::from_seed(&[3; 32]).unwrap();
    let wrap_key = XWingPrivateKey::from_root_seed(&RootSeed::from_bytes([4; 32])).public_key();
    let wrong_account =
        BetaDeviceEnrollment::sign("vault", OTHER_DID, 1, &signer, &wrap_key).unwrap();
    assert!(matches!(
        oauth_enrollment_begin(identity_login_config(&pds, &issuer), wrong_account, &key()).await,
        Err(StorageError::Auth)
    ));
    let request = BetaDeviceEnrollment::sign("vault", DID, 1, &signer, &wrap_key).unwrap();
    let sessions = EnrollmentSessions::new();
    let login = sessions.begin(&resolver, &route, request).await.unwrap();
    assert!(login.authorization_url().contains("request_uri="));
    let state = par_state(&issuer).await;
    let callback = callback_url(&issuer, &state);
    let (first, second) = tokio::join!(
        sessions.complete(login.handle(), &callback),
        sessions.complete(login.handle(), &callback),
    );
    let candidate = match (first, second) {
        (Ok(candidate), Err(StorageError::Auth)) | (Err(StorageError::Auth), Ok(candidate)) => {
            candidate
        }
        _ => panic!("one callback must consume the enrollment"),
    };

    assert!(matches!(
        other
            .edit(
                1,
                OTHER_DID,
                "owner-device",
                PolicyChange::ApproveVerifiedDevice(&candidate)
            )
            .await,
        Err(AccessStoreError::EnrollmentBinding)
    ));
    assert!(
        store
            .current()
            .await
            .unwrap()
            .device_key(&signer.did_key())
            .is_none()
    );
    store
        .edit(
            1,
            OTHER_DID,
            "owner-device",
            PolicyChange::ApproveVerifiedDevice(&candidate),
        )
        .await
        .unwrap();
    assert!(matches!(
        store
            .edit(
                2,
                OTHER_DID,
                "owner-device",
                PolicyChange::ApproveVerifiedDevice(&candidate)
            )
            .await,
        Err(AccessStoreError::EnrollmentBinding)
    ));
    drop(store);
    let store = AccessStore::open(&vault, OTHER_DID, "vault").await.unwrap();
    let snapshot = store.current().await.unwrap();
    assert_eq!(
        snapshot.device_key(&signer.did_key()).unwrap().account(),
        DID
    );
    assert_eq!(
        snapshot
            .device_key(&signer.did_key())
            .unwrap()
            .wrap_key()
            .unwrap(),
        wrap_key
    );

    let admit = PolicyChange::IssueAdmission {
        account: DID,
        admission: Admission::Castle,
    };
    let admitted = store
        .edit(snapshot.revision(), OTHER_DID, "owner-device", admit)
        .await
        .unwrap();
    let revoke = PolicyChange::BeginRevocation {
        account: DID,
        kind: Revocation::Account,
    };
    let fenced = store
        .edit(admitted.revision(), OTHER_DID, "owner-device", revoke)
        .await
        .unwrap();
    drop(store);
    let store = AccessStore::open(&vault, OTHER_DID, "vault").await.unwrap();
    let restarted = store.current().await.unwrap();
    assert_eq!(restarted.revision(), fenced.revision());
    assert!(restarted.policy().pending_revocation().is_some());
    assert!(restarted.device_key(&signer.did_key()).is_none());
    assert!(
        !restarted
            .policy()
            .allows(OTHER_DID, "owner-device", Permission::Read(Zone::Castle))
    );

    let issue = || PolicyChange::IssueAdmission {
        account: DID,
        admission: Admission::Castle,
    };
    let stale = store
        .edit(admitted.revision(), OTHER_DID, "owner-device", issue())
        .await;
    assert!(matches!(stale, Err(AccessStoreError::Conflict)));
    let current = store
        .edit(restarted.revision(), OTHER_DID, "owner-device", issue())
        .await;
    assert!(matches!(
        current,
        Err(AccessStoreError::Policy(AccessError::RevocationPending))
    ));
    assert_eq!(store.current().await.unwrap().revision(), fenced.revision());
}
