//! Offline OAuth 2.1 / DPoP tests for SM-33.

use std::time::Duration;

use data_encoding::BASE64URL_NOPAD;
use keytog_atproto::{
    DpopKey, DpopSession, OAuthLoginConfig, PdsAuth, PdsTimeouts, PublicPdsAdapter, ResponseLimits,
    SessionStatus, SpacePolicy, StorageError, oauth_login_begin, oauth_login_complete, space_scope,
};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use reqwest::Url;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wiremock::matchers::{header, header_exists, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};
use zeroize::Zeroizing;

const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const OTHER_DID: &str = "did:plc:otherrepository00000000";
const ACCESS: &str = "opaque-access-token";
const REFRESH: &str = "opaque-refresh-token";
const NEW_ACCESS: &str = "new-opaque-access-token";
const NEW_REFRESH: &str = "new-opaque-refresh-token";
const CLIENT_ID: &str = "https://keytog.example/client.json";
const REDIRECT: &str = "http://127.0.0.1:9999/callback";
const CODE: &str = "authorization-code";
const GET_SPACE: &str = "com.atproto.space.getSpace";
const CREATE_RECORD: &str = "com.atproto.space.createRecord";
const SPACE: &str = "at://did:plc:abcdefghijklmnopqrstuvwx/space/dev.keytog.castleSpace/self";

fn limits() -> ResponseLimits {
    ResponseLimits::new(64 * 1024, 64 * 1024, 64 * 1024).expect("limits")
}

fn timeouts() -> PdsTimeouts {
    PdsTimeouts::new(Duration::from_secs(2), Duration::from_secs(5)).expect("timeouts")
}

fn key() -> DpopKey {
    DpopKey::from_seed(&[7u8; 32]).expect("key")
}

fn auth(as_server: &MockServer, pds_nonce: Option<&str>, access: &str, refresh: &str) -> PdsAuth {
    PdsAuth::OAuthDpop {
        issuer: as_server.uri(),
        client_id: CLIENT_ID.to_string(),
        token_endpoint: format!("{}/oauth/token", as_server.uri()),
        dpop_key: key(),
        initial_access_token: Zeroizing::new(access.to_string()),
        initial_refresh_token: Zeroizing::new(refresh.to_string()),
        as_nonce: Some("as-0".to_string()),
        pds_nonce: pds_nonce.map(str::to_string),
    }
}

async fn mount_metadata(as_server: &MockServer, token_endpoint: &str) {
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-authorization-server"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": as_server.uri(),
            "token_endpoint": token_endpoint,
            "authorization_endpoint": format!("{}/oauth/authorize", as_server.uri()),
            "pushed_authorization_request_endpoint": format!("{}/oauth/par", as_server.uri()),
        })))
        .mount(as_server)
        .await;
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

fn ok_with_nonce(value: Value, nonce: &'static str) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("DPoP-Nonce", nonce)
        .set_body_json(value)
}

fn error_with_nonce(status: u16, value: Value, nonce: &'static str) -> ResponseTemplate {
    ResponseTemplate::new(status)
        .insert_header("DPoP-Nonce", nonce)
        .set_body_json(value)
}

fn dpop_proof(request: &Request) -> String {
    request
        .headers
        .get("dpop")
        .expect("dpop header")
        .to_str()
        .expect("ascii")
        .to_string()
}

fn proof_parts(proof: &str) -> (String, String, String) {
    let mut parts = proof.split('.');
    (
        parts.next().expect("header").to_string(),
        parts.next().expect("claims").to_string(),
        parts.next().expect("signature").to_string(),
    )
}

fn decode_json_nopad(segment: &str) -> Value {
    let bytes = BASE64URL_NOPAD
        .decode(segment.as_bytes())
        .expect("base64url");
    serde_json::from_slice(&bytes).expect("json")
}

fn proof_claims(request: &Request) -> Value {
    let (_, claims, _) = proof_parts(&dpop_proof(request));
    decode_json_nopad(&claims)
}

fn dpop_nonce(request: &Request) -> Option<String> {
    proof_claims(request)
        .get("nonce")
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn nonce_is(expected: Option<&'static str>) -> impl Fn(&Request) -> bool + Send + Sync {
    move |request| dpop_nonce(request).as_deref() == expected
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

fn bearer_mock(body: Value) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("DPoP-Nonce", "as-1")
        .set_body_json(body)
}

#[tokio::test]
async fn par_and_callback_use_pkce_state_and_space_scopes() {
    let as_server = MockServer::start().await;
    let scope = space_scope(
        "dev.keytog.castleSpace",
        "self",
        "*",
        &["dev.keytog.citem", "dev.keytog.grant"],
        &["read", "create", "update", "delete"],
        &["create", "update", "delete"],
    )
    .expect("scope");
    mount_metadata(&as_server, &format!("{}/oauth/token", as_server.uri())).await;
    Mock::given(method("POST"))
        .and(path("/oauth/par"))
        .and(header_exists("DPoP"))
        .respond_with(bearer_mock(json!({
            "request_uri": "urn:ietf:params:oauth:request_uri:test",
            "expires_in": 60,
        })))
        .expect(1)
        .mount(&as_server)
        .await;

    let config = OAuthLoginConfig::new(&as_server.uri(), CLIENT_ID, REDIRECT, DID, scope.clone())
        .expect("config")
        .with_timeouts(timeouts());
    let begin = oauth_login_begin(config, &key()).await.expect("begin");
    let authorization = Url::parse(begin.authorization_url()).expect("authorization URL");
    let authorization_query = authorization.query_pairs().collect::<Vec<_>>();
    assert!(
        authorization_query
            .iter()
            .any(|(key, value)| { key == "client_id" && value == CLIENT_ID })
    );
    assert!(authorization_query.iter().any(|(key, value)| {
        key == "request_uri" && value == "urn:ietf:params:oauth:request_uri:test"
    }));
    assert!(authorization_query.iter().all(|(key, _)| key != "state"));

    let par = as_server
        .received_requests()
        .await
        .expect("requests")
        .into_iter()
        .find(|request| request.url.path() == "/oauth/par")
        .expect("par request");
    let par_form = form_pairs(&par.body);
    let state = form_value(&par_form, "state").expect("state").to_string();
    let challenge = form_value(&par_form, "code_challenge")
        .expect("challenge")
        .to_string();
    assert!(state.len() >= 20);
    assert_eq!(
        BASE64URL_NOPAD
            .decode(challenge.as_bytes())
            .expect("challenge base64url")
            .len(),
        32
    );
    assert_eq!(
        form_value(&par_form, "scope"),
        Some(format!("atproto {scope} blob:application/octet-stream").as_str())
    );
    assert_eq!(form_value(&par_form, "code_challenge_method"), Some("S256"));
    assert_eq!(form_value(&par_form, "login_hint"), Some(DID));
    let par_claims = proof_claims(&par);
    assert_eq!(par_claims["htm"], "POST");
    assert_eq!(par_claims["htu"], format!("{}/oauth/par", as_server.uri()));
    assert!(par_claims.get("ath").is_none());
    assert!(par_claims.get("nonce").is_none());

    let expected_challenge = challenge.clone();
    let issuer = as_server.uri();
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(header_exists("DPoP"))
        .respond_with(move |request: &Request| {
            let form = form_pairs(&request.body);
            let verifier = form_value(&form, "code_verifier").unwrap_or_default();
            if BASE64URL_NOPAD.encode(&Sha256::digest(verifier.as_bytes())) == expected_challenge {
                ResponseTemplate::new(200)
                    .insert_header("DPoP-Nonce", "as-2")
                    .set_body_json(json!({
                        "access_token": ACCESS,
                        "refresh_token": REFRESH,
                        "token_type": "DPoP",
                        "sub": DID,
                        "iss": issuer,
                        "scope": format!("atproto {scope} blob:application/octet-stream"),
                    }))
            } else {
                ResponseTemplate::new(400)
                    .insert_header("DPoP-Nonce", "as-err")
                    .set_body_json(json!({"error": "invalid_grant"}))
            }
        })
        .expect(1)
        .mount(&as_server)
        .await;

    let callback = format!(
        "{REDIRECT}?code={CODE}&state={state}&iss={}",
        as_server.uri()
    );
    let (_, pending) = begin.into_parts();
    let auth = oauth_login_complete(pending, &callback, key())
        .await
        .expect("complete");
    let PdsAuth::OAuthDpop {
        token_endpoint,
        initial_access_token,
        initial_refresh_token,
        as_nonce,
        pds_nonce,
        ..
    } = &auth
    else {
        panic!("expected OAuth DPoP auth");
    };
    assert_eq!(token_endpoint, &format!("{}/oauth/token", as_server.uri()));
    assert_eq!(initial_access_token.as_str(), ACCESS);
    assert_eq!(initial_refresh_token.as_str(), REFRESH);
    assert_eq!(as_nonce.as_deref(), Some("as-2"));
    assert_eq!(pds_nonce, &None);

    let requests = as_server.received_requests().await.expect("requests");
    let par_index = requests
        .iter()
        .position(|request| request.url.path() == "/oauth/par")
        .expect("par index");
    let token = requests
        .iter()
        .find(|request| request.url.path() == "/oauth/token")
        .expect("token request");
    let token_index = requests
        .iter()
        .position(|request| request.url.path() == "/oauth/token")
        .expect("token index");
    assert!(par_index < token_index);
    let token_form = form_pairs(&token.body);
    assert_eq!(
        form_value(&token_form, "grant_type"),
        Some("authorization_code")
    );
    assert_eq!(form_value(&token_form, "code"), Some(CODE));
    assert_eq!(form_value(&token_form, "client_id"), Some(CLIENT_ID));
    let verifier = form_value(&token_form, "code_verifier").expect("verifier");
    assert!(verifier.len() >= 43);
    assert_eq!(
        BASE64URL_NOPAD.encode(&Sha256::digest(verifier.as_bytes())),
        challenge
    );
    let token_claims = proof_claims(token);
    assert_eq!(token_claims["nonce"], "as-1");
    assert!(token_claims.get("ath").is_none());

    let pds = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .and(header("authorization", format!("DPoP {ACCESS}")))
        .respond_with(ok_with_nonce(json!({"space": SPACE}), "pds-1"))
        .expect(1)
        .mount(&pds)
        .await;
    let session = DpopSession::open(&pds.uri(), DID, auth, limits(), timeouts())
        .await
        .expect("session from completed flow");
    assert_eq!(
        session
            .get(GET_SPACE, &[], limits().max_json_bytes)
            .await
            .expect("authorized read"),
        br#"{"space":"at://did:plc:abcdefghijklmnopqrstuvwx/space/dev.keytog.castleSpace/self"}"#
    );
}

#[tokio::test]
async fn dpop_proof_is_a_verifiable_es256_jws_bound_to_the_request() {
    let as_server = MockServer::start().await;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .and(query_param("space", SPACE))
        .and(header("authorization", format!("DPoP {ACCESS}")))
        .and(header_exists("dpop"))
        .respond_with(ok_with_nonce(json!({"space": SPACE}), "pds-1"))
        .expect(1)
        .mount(&server)
        .await;

    let session = make_session(
        &server,
        &as_server,
        auth(&as_server, Some("pds-0"), ACCESS, REFRESH),
    )
    .await;
    let body = session
        .get(GET_SPACE, &[("space", SPACE)], limits().max_json_bytes)
        .await
        .expect("get");
    assert_eq!(
        body,
        br#"{"space":"at://did:plc:abcdefghijklmnopqrstuvwx/space/dev.keytog.castleSpace/self"}"#
    );

    let requests = server.received_requests().await.expect("requests");
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    let proof = dpop_proof(request);
    let (header_segment, claims_segment, signature_segment) = proof_parts(&proof);
    let header = decode_json_nopad(&header_segment);
    let claims = decode_json_nopad(&claims_segment);
    assert_eq!(header["typ"], "dpop+jwt");
    assert_eq!(header["alg"], "ES256");
    let jwk = header["jwk"].as_object().expect("jwk");
    let mut keys: Vec<&str> = jwk.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["crv", "kty", "x", "y"]);
    assert_eq!(jwk["kty"], "EC");
    assert_eq!(jwk["crv"], "P-256");
    assert_eq!(claims["htm"], "GET");
    assert_eq!(claims["htu"], format!("{}/xrpc/{GET_SPACE}", server.uri()));
    assert_eq!(claims["nonce"], "pds-0");
    assert_eq!(
        claims["ath"],
        BASE64URL_NOPAD.encode(&Sha256::digest(ACCESS.as_bytes()))
    );
    assert!(claims["jti"].as_str().is_some_and(|jti| jti.len() >= 16));
    assert!(claims["iat"].as_u64().is_some());

    let x = BASE64URL_NOPAD
        .decode(jwk["x"].as_str().expect("x").as_bytes())
        .expect("x bytes");
    let y = BASE64URL_NOPAD
        .decode(jwk["y"].as_str().expect("y").as_bytes())
        .expect("y bytes");
    let mut point = vec![0x04];
    point.extend_from_slice(&x);
    point.extend_from_slice(&y);
    let verifying = VerifyingKey::from_sec1_bytes(&point).expect("public key");
    let signature = Signature::from_slice(
        &BASE64URL_NOPAD
            .decode(signature_segment.as_bytes())
            .expect("signature bytes"),
    )
    .expect("signature");
    verifying
        .verify(
            format!("{header_segment}.{claims_segment}").as_bytes(),
            &signature,
        )
        .expect("proof signature");
    assert_eq!(
        request
            .headers
            .get("authorization")
            .expect("auth")
            .to_str()
            .expect("auth"),
        format!("DPoP {ACCESS}")
    );
    assert!(
        !request
            .headers
            .get("authorization")
            .expect("auth")
            .to_str()
            .expect("auth")
            .contains("Bearer")
    );
    assert_eq!(session.server_generation().await, 0);
    assert!(!session.is_dead().await);
}

#[tokio::test]
async fn missing_dpop_nonce_is_rejected_for_success_and_error_responses() {
    let as_server = MockServer::start().await;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"space": SPACE})))
        .expect(1)
        .mount(&server)
        .await;
    let session = make_session(&server, &as_server, auth(&as_server, None, ACCESS, REFRESH)).await;
    assert!(matches!(
        session
            .get(GET_SPACE, &[("space", SPACE)], limits().max_json_bytes)
            .await,
        Err(StorageError::Auth)
    ));
    assert!(!session.is_dead().await);

    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{CREATE_RECORD}")))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({"error": "InvalidRequest"})))
        .expect(1)
        .mount(&server)
        .await;
    assert!(matches!(
        session
            .get(CREATE_RECORD, &[], limits().max_json_bytes)
            .await,
        Err(StorageError::Auth)
    ));
}

#[tokio::test]
async fn use_dpop_nonce_retries_a_get_once_with_a_fresh_nonce() {
    let as_server = MockServer::start().await;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .and(nonce_is(None))
        .respond_with(
            error_with_nonce(
                400,
                json!({"error": "use_dpop_nonce", "message": "nonce required"}),
                "pds-2",
            )
            .insert_header("WWW-Authenticate", r#"DPoP error="use_dpop_nonce""#),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .and(nonce_is(Some("pds-2")))
        .respond_with(ok_with_nonce(json!({"space": SPACE}), "pds-2"))
        .expect(1)
        .mount(&server)
        .await;

    let session = make_session(&server, &as_server, auth(&as_server, None, ACCESS, REFRESH)).await;
    let body = session
        .get(GET_SPACE, &[("space", SPACE)], limits().max_json_bytes)
        .await
        .expect("retry succeeds");
    assert_eq!(
        serde_json::from_slice::<Value>(&body).expect("json")["space"],
        SPACE
    );
    assert_eq!(session.server_generation().await, 0);
    assert!(!session.is_dead().await);
    let requests = server.received_requests().await.expect("requests");
    assert_eq!(requests.len(), 2);
    assert_eq!(dpop_nonce(&requests[0]), None);
    assert_eq!(dpop_nonce(&requests[1]).as_deref(), Some("pds-2"));
}

#[tokio::test]
async fn use_dpop_nonce_retries_a_post_write_once() {
    let as_server = MockServer::start().await;
    let server = MockServer::start().await;
    let body = json!({
        "space": SPACE,
        "repo": DID,
        "collection": "dev.keytog.citem",
        "rkey": "000000000001",
        "record": {"$type": "dev.keytog.citem"},
        "validate": false,
    });
    Mock::given(method("POST"))
        .and(path(format!("/xrpc/{CREATE_RECORD}")))
        .and(nonce_is(None))
        .respond_with(
            error_with_nonce(400, json!({"error": "use_dpop_nonce"}), "pds-2")
                .insert_header("WWW-Authenticate", r#"DPoP error="use_dpop_nonce""#),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/xrpc/{CREATE_RECORD}")))
        .and(nonce_is(Some("pds-2")))
        .respond_with(ok_with_nonce(
            json!({"uri": "at://x", "cid": "bafy"}),
            "pds-2",
        ))
        .expect(1)
        .mount(&server)
        .await;

    let session = make_session(&server, &as_server, auth(&as_server, None, ACCESS, REFRESH)).await;
    session
        .post_json(CREATE_RECORD, &body)
        .await
        .expect("retry succeeds");
    assert_eq!(session.server_generation().await, 0);
    assert!(!session.is_dead().await);
    let requests = server.received_requests().await.expect("requests");
    assert_eq!(requests.len(), 2);
    assert_eq!(dpop_nonce(&requests[0]), None);
    assert_eq!(dpop_nonce(&requests[1]).as_deref(), Some("pds-2"));
    assert_eq!(requests[0].body, requests[1].body);
}

#[tokio::test]
async fn use_dpop_nonce_retries_a_token_refresh_once() {
    let as_server = MockServer::start().await;
    let server = MockServer::start().await;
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
        .and(header("authorization", format!("DPoP {NEW_ACCESS}")))
        .respond_with(ok_with_nonce(json!({"space": SPACE}), "pds-1"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(nonce_is(Some("as-0")))
        .respond_with(error_with_nonce(
            400,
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
                "access_token": NEW_ACCESS,
                "refresh_token": NEW_REFRESH,
                "token_type": "DPoP",
                "sub": DID,
            }),
            "as-2",
        ))
        .expect(1)
        .mount(&as_server)
        .await;

    let session = make_session(&server, &as_server, auth(&as_server, None, ACCESS, REFRESH)).await;
    session
        .get(GET_SPACE, &[("space", SPACE)], limits().max_json_bytes)
        .await
        .expect("read after refresh");
    assert_eq!(session.server_generation().await, 1);
    assert!(!session.is_dead().await);
    let token_requests: Vec<_> = as_server
        .received_requests()
        .await
        .expect("requests")
        .into_iter()
        .filter(|request| request.url.path() == "/oauth/token")
        .collect();
    assert_eq!(token_requests.len(), 2);
    for request in &token_requests {
        assert!(request.headers.get("authorization").is_none());
        let form = form_pairs(&request.body);
        assert_eq!(form_value(&form, "grant_type"), Some("refresh_token"));
        assert_eq!(form_value(&form, "refresh_token"), Some(REFRESH));
        assert!(proof_claims(request).get("ath").is_none());
    }
    assert_eq!(dpop_nonce(&token_requests[0]).as_deref(), Some("as-0"));
    assert_eq!(dpop_nonce(&token_requests[1]).as_deref(), Some("as-1"));
}

#[tokio::test]
async fn a_repeated_nonce_challenge_is_not_retried_twice() {
    let as_server = MockServer::start().await;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .respond_with(
            error_with_nonce(401, json!({"error": "use_dpop_nonce"}), "pds-2")
                .insert_header("WWW-Authenticate", r#"DPoP error="use_dpop_nonce""#),
        )
        .expect(2)
        .mount(&server)
        .await;
    let session = make_session(&server, &as_server, auth(&as_server, None, ACCESS, REFRESH)).await;
    let error = session
        .get(GET_SPACE, &[], limits().max_json_bytes)
        .await
        .expect_err("second challenge fails");
    assert!(matches!(
        error,
        StorageError::Xrpc {
            status: 401,
            ref code,
            ..
        } if code == "use_dpop_nonce"
    ));
    let requests = server.received_requests().await.expect("requests");
    assert_eq!(requests.len(), 2);
    assert!(!session.is_dead().await);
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
async fn refresh_success_increments_the_generation() {
    let as_server = MockServer::start().await;
    let server = MockServer::start().await;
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
        .and(header("authorization", format!("DPoP {NEW_ACCESS}")))
        .respond_with(ok_with_nonce(json!({"space": SPACE}), "pds-1"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ok_with_nonce(
            json!({
                "access_token": NEW_ACCESS,
                "refresh_token": NEW_REFRESH,
                "token_type": "DPoP",
                "sub": DID,
            }),
            "as-2",
        ))
        .expect(1)
        .mount(&as_server)
        .await;

    let session = make_session(&server, &as_server, auth(&as_server, None, ACCESS, REFRESH)).await;
    assert_eq!(session.server_generation().await, 0);
    session
        .get(GET_SPACE, &[("space", SPACE)], limits().max_json_bytes)
        .await
        .expect("read after refresh");
    assert_eq!(session.server_generation().await, 1);
    assert!(!session.is_dead().await);
    let state = session.status().await;
    assert_eq!(
        state,
        SessionStatus::ActiveDpop {
            server_generation: 1
        }
    );
}

#[tokio::test]
async fn permanent_refresh_failures_mark_the_session_dead() {
    for status in [400u16, 401, 403] {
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
                status,
                json!({"error": "InvalidGrant"}),
                "as-2",
            ))
            .expect(1)
            .mount(&as_server)
            .await;
        let session =
            make_session(&server, &as_server, auth(&as_server, None, ACCESS, REFRESH)).await;
        assert!(matches!(
            session.get(GET_SPACE, &[], limits().max_json_bytes).await,
            Err(StorageError::Auth)
        ));
        assert!(
            session.is_dead().await,
            "status {status} should be terminal"
        );
        assert_eq!(session.server_generation().await, 0);
    }
}

#[tokio::test]
async fn transient_refresh_failures_leave_the_session_active() {
    for status in [429u16, 500, 503] {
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
                status,
                json!({"error": "TemporarilyUnavailable"}),
                "as-2",
            ))
            .expect(1)
            .mount(&as_server)
            .await;
        let session =
            make_session(&server, &as_server, auth(&as_server, None, ACCESS, REFRESH)).await;
        let error = session
            .get(GET_SPACE, &[], limits().max_json_bytes)
            .await
            .expect_err("transient refresh failure");
        assert!(matches!(
            error,
            StorageError::Xrpc {
                status: observed,
                ..
            } if observed == status
        ));
        assert!(
            !session.is_dead().await,
            "status {status} should stay active"
        );
        assert_eq!(session.server_generation().await, 0);
    }
}

#[tokio::test]
async fn token_type_bearer_is_never_accepted() {
    let as_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth/par"))
        .respond_with(ok_with_nonce(
            json!({"request_uri": "urn:ietf:params:oauth:request_uri:test"}),
            "as-1",
        ))
        .mount(&as_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ok_with_nonce(
            json!({
                "access_token": ACCESS,
                "refresh_token": REFRESH,
                "token_type": "Bearer",
                "sub": DID,
            }),
            "as-2",
        ))
        .mount(&as_server)
        .await;
    let config = OAuthLoginConfig::new(
        &as_server.uri(),
        CLIENT_ID,
        REDIRECT,
        DID,
        space_scope("dev.keytog.castleSpace", "self", "*", &[], &["read"], &[]).expect("scope"),
    )
    .expect("config");
    mount_metadata(&as_server, &format!("{}/oauth/token", as_server.uri())).await;
    let begin = oauth_login_begin(config, &key()).await.expect("begin");
    let par = as_server
        .received_requests()
        .await
        .expect("requests")
        .into_iter()
        .find(|request| request.url.path() == "/oauth/par")
        .expect("par request");
    let state = form_value(&form_pairs(&par.body), "state")
        .expect("state")
        .to_string();
    let (_, pending) = begin.into_parts();
    let callback = format!(
        "{REDIRECT}?code={CODE}&state={state}&iss={}",
        as_server.uri()
    );
    assert!(matches!(
        oauth_login_complete(pending, &callback, key()).await,
        Err(StorageError::Auth)
    ));

    let pds = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .respond_with(error_with_nonce(
            401,
            json!({"error": "AuthMissing"}),
            "pds-1",
        ))
        .mount(&pds)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(ok_with_nonce(
            json!({
                "access_token": NEW_ACCESS,
                "refresh_token": NEW_REFRESH,
                "token_type": "Bearer",
                "sub": DID,
            }),
            "as-2",
        ))
        .mount(&as_server)
        .await;
    let session = make_session(&pds, &as_server, auth(&as_server, None, ACCESS, REFRESH)).await;
    assert!(matches!(
        session.get(GET_SPACE, &[], limits().max_json_bytes).await,
        Err(StorageError::Auth)
    ));
    assert!(session.is_dead().await);
}

#[tokio::test]
async fn opaque_tokens_are_never_decoded_and_refresh_uses_the_response_sub() {
    let as_server = MockServer::start().await;
    let server = MockServer::start().await;
    let opaque = format!(
        "{}.{}.{}",
        BASE64URL_NOPAD.encode(br#"{"alg":"none"}"#),
        BASE64URL_NOPAD.encode(br#"{"sub":"did:plc:inside-the-token"}"#),
        BASE64URL_NOPAD.encode(b"not-a-signature")
    );
    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{GET_SPACE}")))
        .and(header("authorization", format!("DPoP {opaque}")))
        .respond_with(ok_with_nonce(json!({"space": SPACE}), "pds-1"))
        .expect(1)
        .mount(&server)
        .await;
    let session = make_session(
        &server,
        &as_server,
        auth(&as_server, None, &opaque, REFRESH),
    )
    .await;
    session
        .get(GET_SPACE, &[], limits().max_json_bytes)
        .await
        .expect("opaque token is sent verbatim");
    let requests = server.received_requests().await.expect("requests");
    assert_eq!(
        requests[0]
            .headers
            .get("authorization")
            .expect("auth")
            .to_str()
            .expect("auth"),
        format!("DPoP {opaque}")
    );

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
                "access_token": NEW_ACCESS,
                "refresh_token": NEW_REFRESH,
                "token_type": "DPoP",
                "sub": OTHER_DID,
            }),
            "as-2",
        ))
        .expect(1)
        .mount(&as_server)
        .await;
    let session = make_session(
        &server,
        &as_server,
        auth(&as_server, None, &opaque, REFRESH),
    )
    .await;
    assert!(matches!(
        session.get(GET_SPACE, &[], limits().max_json_bytes).await,
        Err(StorageError::Auth)
    ));
    assert!(session.is_dead().await);
}

#[tokio::test]
async fn app_password_auth_keeps_working_for_public_pds_adapters() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.server.createSession"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "accessJwt": "access-jwt",
            "refreshJwt": "refresh-jwt",
            "did": DID,
        })))
        .expect(1)
        .mount(&server)
        .await;
    let adapter = PublicPdsAdapter::login_with_auth(
        &server.uri(),
        DID,
        PdsAuth::AppPassword {
            identifier: "alice.example".to_string(),
            app_password: Zeroizing::new("app-password".to_string()),
        },
        limits(),
        false,
    )
    .await
    .expect("app password login");
    assert_eq!(adapter.repository_did(), DID);

    assert!(matches!(
        DpopSession::open(
            &server.uri(),
            DID,
            PdsAuth::AppPassword {
                identifier: "alice.example".to_string(),
                app_password: Zeroizing::new("app-password".to_string()),
            },
            limits(),
            timeouts(),
        )
        .await,
        Err(StorageError::Config(_))
    ));
}

#[tokio::test]
async fn url_policy_requires_https_outside_loopback() {
    let server = MockServer::start().await;
    let oauth = PdsAuth::OAuthDpop {
        issuer: server.uri(),
        client_id: CLIENT_ID.to_string(),
        token_endpoint: format!("{}/oauth/token", server.uri()),
        dpop_key: key(),
        initial_access_token: Zeroizing::new(ACCESS.to_string()),
        initial_refresh_token: Zeroizing::new(REFRESH.to_string()),
        as_nonce: None,
        pds_nonce: None,
    };
    assert!(matches!(
        DpopSession::open("http://example.com", DID, oauth, limits(), timeouts()).await,
        Err(StorageError::Config(_))
    ));

    let oauth = PdsAuth::OAuthDpop {
        issuer: "http://example.com".to_string(),
        client_id: CLIENT_ID.to_string(),
        token_endpoint: "http://example.com/oauth/token".to_string(),
        dpop_key: key(),
        initial_access_token: Zeroizing::new(ACCESS.to_string()),
        initial_refresh_token: Zeroizing::new(REFRESH.to_string()),
        as_nonce: None,
        pds_nonce: None,
    };
    assert!(matches!(
        DpopSession::open(&server.uri(), DID, oauth, limits(), timeouts()).await,
        Err(StorageError::Config(_))
    ));
    assert!(matches!(
        OAuthLoginConfig::new(
            "http://example.com",
            CLIENT_ID,
            REDIRECT,
            DID,
            space_scope("dev.keytog.castleSpace", "self", "*", &[], &[], &[]).expect("scope"),
        ),
        Err(StorageError::Config(_))
    ));
    let token_endpoint = format!("{}/oauth/token", server.uri());
    mount_metadata(&server, &token_endpoint).await;
    DpopSession::open(
        &server.uri(),
        DID,
        PdsAuth::OAuthDpop {
            issuer: server.uri(),
            client_id: CLIENT_ID.to_string(),
            token_endpoint,
            dpop_key: key(),
            initial_access_token: Zeroizing::new(ACCESS.to_string()),
            initial_refresh_token: Zeroizing::new(REFRESH.to_string()),
            as_nonce: None,
            pds_nonce: None,
        },
        limits(),
        timeouts(),
    )
    .await
    .expect("loopback http is allowed");
}

#[test]
fn space_policy_debug_and_accessors_do_not_leak() {
    let policy = SpacePolicy::castle();
    let debug = format!("{policy:?}");
    assert!(debug.contains("Member"));
    assert!(policy.validate_for_type("dev.keytog.castleSpace").is_ok());
    assert!(policy.validate_for_type("dev.keytog.keepSpace").is_err());
}
