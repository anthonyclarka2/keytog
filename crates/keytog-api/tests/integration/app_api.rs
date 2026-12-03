//! Integration tests for `keytog-api` loopback TCP security, anti-oracle parity,
//! and metadata-only SSE revocation events.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use data_encoding::BASE64;
use keytog_api::{ApiError, ApiItemResponse, AppApiConfig, AppApiServer};
use keytog_app::commands::{
    IssuedRecoveryView, PublishPreviewView, PublishResultView, RecoveryCeremonyView,
    RecoveryUnlockView, RevocationPreviewView, RevokeResultView,
};
use keytog_app::{
    AccountMatrixView, AppError, AppSession, DenialReason, DeviceKeyProvider, StorageLocationView,
    ZoneView,
};
use keytog_atproto::beta_access_store::content::ProtectedContent;
use keytog_atproto::beta_access_store::{AccessStore, PolicyChange};
use keytog_atproto::beta_enrollment_sessions::EnrollmentSessions;
use keytog_atproto::beta_identity::{EnrollmentOAuthRoute, EnrollmentResolver};
use keytog_atproto::oauth::VerifiedDeviceEnrollment;
use keytog_atproto::{MemoryAdapter, StorageAdapter};
use keytog_core::beta_access::{Admission, Revocation};
use keytog_core::beta_enrollment::BetaDeviceEnrollment;
use keytog_core::beta_item::{ItemAudience, ItemContext, ProtectedItem};
use keytog_core::castle::{DeviceSigningKey, DeviceWrapKey};
use keytog_core::container::ObjectId;
use keytog_core::town::vault_id_from_string;
use serde_json::json;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const OWNER_DID: &str = "did:plc:owneraaaaaaaaaaaaaaaaaaa";
const MEMBER_DID: &str = "did:plc:memberaaaaaaaaaaaaaaaaaa";
const VAULT_ID: &str = "11111111-1111-1111-1111-111111111111";

async fn verify_enrollment(request: BetaDeviceEnrollment) -> VerifiedDeviceEnrollment {
    let did = request.account().to_owned();
    let plc = MockServer::start().await;
    let pds = MockServer::start().await;
    let issuer = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/{did}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": did,
            "service": [{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": pds.uri()}]
        })))
        .mount(&plc)
        .await;
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-protected-resource"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resource": pds.uri(), "authorization_servers": [issuer.uri()]
        })))
        .mount(&pds)
        .await;
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-authorization-server"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": issuer.uri(),
            "token_endpoint": format!("{}/token", issuer.uri()),
            "authorization_endpoint": format!("{}/authorize", issuer.uri()),
            "pushed_authorization_request_endpoint": format!("{}/oauth/par", issuer.uri())
        })))
        .mount(&issuer)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/par"))
        .respond_with(
            ResponseTemplate::new(201)
                .insert_header("DPoP-Nonce", "par-nonce")
                .set_body_json(json!({"request_uri": "urn:ietf:params:oauth:request_uri:f"})),
        )
        .mount(&issuer)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("DPoP-Nonce", "tok-nonce")
                .set_body_json(json!({"access_token": "tok", "token_type": "DPoP", "sub": did, "scope": "atproto"})),
        )
        .mount(&issuer)
        .await;
    let resolver = EnrollmentResolver::new(&plc.uri(), &[]).expect("resolver");
    let route = EnrollmentOAuthRoute {
        pds: &pds.uri(),
        issuer: &issuer.uri(),
        client_id: "https://client.example/client.json",
        redirect_uri: "https://authority.example/enrollment/callback",
    };
    let sessions = EnrollmentSessions::new();
    let login = sessions
        .begin(&resolver, &route, request)
        .await
        .expect("begin");
    let requests = issuer.received_requests().await.expect("requests");
    let par = requests
        .iter()
        .find(|r| r.url.path() == "/oauth/par")
        .expect("par");
    let mut url = reqwest::Url::parse("https://fixture.example").expect("url");
    url.set_query(Some(std::str::from_utf8(&par.body).expect("utf8")));
    let state = url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .expect("state")
        .1
        .into_owned();
    let mut form = reqwest::Url::parse("https://fixture.example").expect("url");
    form.query_pairs_mut().append_pair("v", &issuer.uri());
    let iss_enc = form.query().expect("q").strip_prefix("v=").expect("v");
    let callback =
        format!("https://authority.example/enrollment/callback?code=c&state={state}&iss={iss_enc}");
    sessions
        .complete(login.handle(), &callback)
        .await
        .expect("complete")
}

#[tokio::test]
async fn api_refuses_non_loopback_enforces_token_origin_and_streams_sse() {
    let temp = TempDir::new().expect("temp");
    let auth_dir = temp.path().join("authority");
    let owner_signer = DeviceSigningKey::from_seed(&[0x11; 32]).expect("owner");
    let owner_wrap = DeviceWrapKey::from_seed(&[0x12; 32]);
    let owner_req = BetaDeviceEnrollment::sign(
        VAULT_ID,
        OWNER_DID,
        1,
        &owner_signer,
        &owner_wrap.public_key(),
    )
    .expect("owner req");
    let authority = Arc::new(
        AccessStore::initialize_with_owner_keys(&auth_dir, &owner_req)
            .await
            .expect("init"),
    );
    let member_signer = DeviceSigningKey::from_seed(&[0x21; 32]).expect("member");
    let member_wrap = DeviceWrapKey::from_seed(&[0x22; 32]);
    let member_req = BetaDeviceEnrollment::sign(
        VAULT_ID,
        MEMBER_DID,
        1,
        &member_signer,
        &member_wrap.public_key(),
    )
    .expect("member req");
    let snap = authority
        .edit(
            1,
            OWNER_DID,
            &owner_signer.did_key(),
            PolicyChange::ApproveVerifiedDevice(verify_enrollment(member_req).await),
        )
        .await
        .expect("approve member");
    let snap = authority
        .edit(
            snap.revision(),
            OWNER_DID,
            &owner_signer.did_key(),
            PolicyChange::IssueAdmission {
                account: MEMBER_DID,
                admission: Admission::Castle,
            },
        )
        .await
        .expect("admit member");
    let replica = Arc::new(
        MemoryAdapter::new(OWNER_DID)
            .expect("mem")
            .with_vault_id(VAULT_ID)
            .expect("vault"),
    );
    let content = ProtectedContent::new(&authority, replica.as_ref()).expect("content");
    let owner_local = keytog_atproto::beta_access_store::content::LocalDevice {
        account: OWNER_DID,
        signer: &owner_signer,
        wrapping: &owner_wrap,
    };
    let obj_id = ObjectId::new([0x77; 16]);
    let ctx = ItemContext::new(
        vault_id_from_string(VAULT_ID).expect("vid"),
        obj_id,
        1,
        ItemAudience::Castle,
    )
    .expect("ctx");
    let recipients = authority
        .current()
        .await
        .expect("cur")
        .protected_device_recipients(ctx.audience())
        .expect("recips");
    let (manifest, sealed) = ProtectedItem::seal(
        &ctx,
        b"super secret plaintext never in sse",
        &owner_signer,
        &recipients,
    )
    .expect("seal");
    let rev = content
        .publish(snap.revision(), &owner_local, &manifest, sealed.chunks())
        .await
        .expect("publish");

    let mut session = AppSession::new(
        VAULT_ID,
        OWNER_DID,
        Some(Arc::clone(&authority)),
        replica,
        None,
        StorageLocationView::LocalReplica {
            path: "/tmp/replica".to_owned(),
        },
    );
    session
        .select_account(MEMBER_DID, member_signer, member_wrap)
        .await
        .expect("select member");
    let session = Arc::new(Mutex::new(session));

    // Non-loopback bind must be refused.
    let non_loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 0);
    let err = AppApiServer::new(
        AppApiConfig {
            bind_addr: non_loopback,
            allowed_origins: vec![],
        },
        0,
        Arc::clone(&session),
    )
    .expect_err("non-loopback refused");
    assert!(matches!(err, ApiError::NonLoopbackBindRefused(_)));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let api = Arc::new(
        AppApiServer::new(
            AppApiConfig {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                allowed_origins: vec!["http://localhost:5173".to_owned()],
            },
            port,
            Arc::clone(&session),
        )
        .expect("api"),
    );
    let token = api.bearer_token().to_owned();
    let api_debug = format!("{api:?}");
    assert!(!api_debug.contains(&token));
    assert!(api_debug.contains("[redacted]"));
    let base = format!("http://127.0.0.1:{port}");
    let task = tokio::spawn(Arc::clone(&api).serve(listener));

    let http = reqwest::Client::new();

    // Missing/wrong bearer token -> 401.
    let no_auth = http
        .get(format!("{base}/v1/matrix"))
        .send()
        .await
        .expect("no auth");
    assert_eq!(no_auth.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert_security_headers(no_auth.headers(), "no-store");

    assert_eq!(
        http.get(format!("{base}/v1/matrix"))
            .bearer_auth("wrong")
            .send()
            .await
            .expect("wrong auth")
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );

    // Disallowed Origin -> 403.
    let bad_origin = http
        .get(format!("{base}/v1/matrix"))
        .bearer_auth(&token)
        .header("Origin", "https://evil.example")
        .send()
        .await
        .expect("bad origin");
    assert_eq!(bad_origin.status(), reqwest::StatusCode::FORBIDDEN);
    assert_security_headers(bad_origin.headers(), "no-store");

    // Allowed Origin + valid token -> 200 AccountMatrixView + ZoneView + Item.
    let matrix_resp = http
        .get(format!("{base}/v1/matrix"))
        .bearer_auth(&token)
        .header("Origin", "http://localhost:5173")
        .send()
        .await
        .expect("matrix");
    assert_eq!(matrix_resp.status(), reqwest::StatusCode::OK);
    assert_security_headers(matrix_resp.headers(), "no-store");
    let matrix: AccountMatrixView = matrix_resp.json().await.expect("matrix json");
    assert_eq!(matrix.selected_account.as_deref(), Some(MEMBER_DID));

    let zone_resp = http
        .get(format!("{base}/v1/zones/castle"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("zone");
    assert_eq!(zone_resp.status(), reqwest::StatusCode::OK);
    assert_security_headers(zone_resp.headers(), "no-store");
    let zone: ZoneView = zone_resp.json().await.expect("zone json");
    assert_eq!(zone.items.len(), 1);

    // Missing item returns uniform itemUnavailableOrDenied.
    let missing_resp = http
        .get(format!("{base}/v1/items/99999999999999999999999999999999"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("missing item");
    assert_eq!(missing_resp.status(), reqwest::StatusCode::FORBIDDEN);
    assert_security_headers(missing_resp.headers(), "no-store");
    let body: serde_json::Value = missing_resp.json().await.expect("json");
    assert_eq!(body["denial"], "itemUnavailableOrDenied");

    // Unknown route -> 404 with security headers.
    let not_found_resp = http
        .get(format!("{base}/v1/does-not-exist"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("404");
    assert_eq!(not_found_resp.status(), reqwest::StatusCode::NOT_FOUND);
    assert_security_headers(not_found_resp.headers(), "no-store");

    // Open item, subscribe to SSE, then trigger revocation fence -> SSE emits metadata-only sessionRevoked.
    let open_resp = http
        .get(format!("{base}/v1/items/{}", hex_id(obj_id)))
        .bearer_auth(&token)
        .send()
        .await
        .expect("open");
    assert_eq!(open_resp.status(), reqwest::StatusCode::OK);
    assert_security_headers(open_resp.headers(), "no-store");
    let item_payload: ApiItemResponse = open_resp.json().await.expect("item json");
    let item_debug = format!("{item_payload:?}");
    assert!(!item_debug.contains(item_payload.content_base64.as_str()));
    assert!(item_debug.contains("[redacted]"));

    let mut sse_resp = http
        .get(format!("{base}/v1/events"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("sse");
    assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);
    assert_security_headers(sse_resp.headers(), "no-cache, no-store");
    let _greeting = sse_resp.chunk().await.expect("chunk").expect("greeting");

    authority
        .edit(
            rev,
            OWNER_DID,
            &owner_signer.did_key(),
            PolicyChange::BeginRevocation {
                account: MEMBER_DID,
                kind: Revocation::Account,
            },
        )
        .await
        .expect("begin revocation");
    let check_resp = http
        .post(format!("{base}/v1/session/check"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("check");
    assert_eq!(check_resp.status(), reqwest::StatusCode::FORBIDDEN);
    assert_security_headers(check_resp.headers(), "no-store");

    let clear_resp = http
        .post(format!("{base}/v1/session/clear"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("clear");
    assert_eq!(clear_resp.status(), reqwest::StatusCode::NO_CONTENT);
    assert_security_headers(clear_resp.headers(), "no-store");

    let event_chunk = sse_resp.chunk().await.expect("ev chunk").expect("ev bytes");
    let event_text = std::str::from_utf8(&event_chunk).expect("utf8");
    assert!(event_text.contains("sessionRevoked"));
    assert!(!event_text.contains("super secret plaintext"));

    let _ = DenialReason::RevocationFenceActive;
    task.abort();
}

struct MapDeviceProvider {
    entries: Vec<(String, [u8; 32], [u8; 32])>,
}

impl DeviceKeyProvider for MapDeviceProvider {
    fn load_device_keys(
        &self,
        account: &str,
    ) -> Result<Option<(DeviceSigningKey, DeviceWrapKey)>, AppError> {
        for (acct, s_seed, w_seed) in &self.entries {
            if acct == account {
                let signer = DeviceSigningKey::from_seed(s_seed)
                    .map_err(|_| AppError::Denied(DenialReason::UnverifiedAccount))?;
                return Ok(Some((signer, DeviceWrapKey::from_seed(w_seed))));
            }
        }
        Ok(None)
    }
}

#[tokio::test]
async fn api_supports_cors_preflight_account_switch_and_public_town_items() {
    let temp = TempDir::new().expect("temp");
    let auth_dir = temp.path().join("authority");
    let owner_signer = DeviceSigningKey::from_seed(&[0x11; 32]).expect("owner");
    let owner_wrap = DeviceWrapKey::from_seed(&[0x12; 32]);
    let owner_req = BetaDeviceEnrollment::sign(
        VAULT_ID,
        OWNER_DID,
        1,
        &owner_signer,
        &owner_wrap.public_key(),
    )
    .expect("owner req");
    let authority = Arc::new(
        AccessStore::initialize_with_owner_keys(&auth_dir, &owner_req)
            .await
            .expect("init"),
    );

    let public_town = Arc::new(
        MemoryAdapter::new(OWNER_DID)
            .expect("mem")
            .with_vault_id(VAULT_ID)
            .expect("vault"),
    );
    let created = public_town
        .create_record(
            "dev.keytog.townEntry",
            "000000000001",
            &json!({"$type": "dev.keytog.townEntry", "seq": 1, "title": "hello"}),
        )
        .await
        .expect("create town entry");

    let replica = Arc::new(
        MemoryAdapter::new(OWNER_DID)
            .expect("mem")
            .with_vault_id(VAULT_ID)
            .expect("vault"),
    );

    let provider = Arc::new(MapDeviceProvider {
        entries: vec![(OWNER_DID.to_owned(), [0x11; 32], [0x12; 32])],
    });
    let session = AppSession::new(
        VAULT_ID,
        OWNER_DID,
        Some(authority),
        replica,
        Some(public_town),
        StorageLocationView::LocalReplica {
            path: "/tmp/replica".to_owned(),
        },
    )
    .with_device_provider(provider);
    let session = Arc::new(Mutex::new(session));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let api = Arc::new(
        AppApiServer::new(
            AppApiConfig {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                allowed_origins: vec!["http://127.0.0.1:5173".to_owned()],
            },
            port,
            session,
        )
        .expect("api"),
    );
    let token = api.bearer_token().to_owned();
    let base = format!("http://127.0.0.1:{port}");
    let task = tokio::spawn(Arc::clone(&api).serve(listener));
    let http = reqwest::Client::new();

    // OPTIONS preflight with allowed Origin (no Authorization header) -> 204.
    let preflight_ok = http
        .request(reqwest::Method::OPTIONS, format!("{base}/v1/matrix"))
        .header("Origin", "http://127.0.0.1:5173")
        .send()
        .await
        .expect("options ok");
    assert_eq!(preflight_ok.status(), reqwest::StatusCode::NO_CONTENT);
    assert_security_headers(preflight_ok.headers(), "no-store");
    assert_eq!(
        preflight_ok
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("http://127.0.0.1:5173")
    );
    assert_eq!(
        preflight_ok
            .headers()
            .get("vary")
            .and_then(|v| v.to_str().ok()),
        Some("Origin")
    );

    // OPTIONS with disallowed or missing Origin -> 403.
    let preflight_bad = http
        .request(reqwest::Method::OPTIONS, format!("{base}/v1/matrix"))
        .header("Origin", "https://evil.example")
        .send()
        .await
        .expect("options bad");
    assert_eq!(preflight_bad.status(), reqwest::StatusCode::FORBIDDEN);
    let preflight_missing = http
        .request(reqwest::Method::OPTIONS, format!("{base}/v1/matrix"))
        .send()
        .await
        .expect("options missing");
    assert_eq!(preflight_missing.status(), reqwest::StatusCode::FORBIDDEN);

    // POST /v1/session/select switches active account.
    let select_ok = http
        .post(format!("{base}/v1/session/select"))
        .bearer_auth(&token)
        .json(&json!({ "account": OWNER_DID }))
        .send()
        .await
        .expect("select ok");
    assert_eq!(select_ok.status(), reqwest::StatusCode::OK);
    let select_body: serde_json::Value = select_ok.json().await.expect("select json");
    assert_eq!(select_body["selectedAccount"], OWNER_DID);

    // Unknown account returns 403 unverifiedAccount.
    let select_unknown = http
        .post(format!("{base}/v1/session/select"))
        .bearer_auth(&token)
        .json(&json!({ "account": "did:plc:unknownaaaaaaaaaaaaaaaaa" }))
        .send()
        .await
        .expect("select unknown");
    assert_eq!(select_unknown.status(), reqwest::StatusCode::FORBIDDEN);
    let unknown_body: serde_json::Value = select_unknown.json().await.expect("unknown json");
    assert_eq!(unknown_body["denial"], "unverifiedAccount");

    // Unknown field or oversized body returns 400.
    let select_bad_field = http
        .post(format!("{base}/v1/session/select"))
        .bearer_auth(&token)
        .json(&json!({ "account": OWNER_DID, "extra": true }))
        .send()
        .await
        .expect("bad field");
    assert_eq!(select_bad_field.status(), reqwest::StatusCode::BAD_REQUEST);

    let big_body = format!("{{\"account\":\"{}\"}}", "a".repeat(5000));
    let select_big = http
        .post(format!("{base}/v1/session/select"))
        .bearer_auth(&token)
        .body(big_body)
        .send()
        .await
        .expect("big body");
    assert_eq!(select_big.status(), reqwest::StatusCode::BAD_REQUEST);

    // GET /v1/zones/public-town/items/{cid} returns 200 ApiItemResponse.
    let town_item = http
        .get(format!("{base}/v1/zones/public-town/items/{}", created.cid))
        .bearer_auth(&token)
        .send()
        .await
        .expect("town item");
    assert_eq!(town_item.status(), reqwest::StatusCode::OK);
    let payload: ApiItemResponse = town_item.json().await.expect("town item json");
    assert_eq!(payload.detail.object_id, created.cid);
    assert_eq!(payload.detail.zone, "publicTown");

    let town_missing = http
        .get(format!("{base}/v1/zones/public-town/items/bafyreimissing"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("town missing");
    assert_eq!(town_missing.status(), reqwest::StatusCode::FORBIDDEN);
    let missing_body: serde_json::Value = town_missing.json().await.expect("missing json");
    assert_eq!(missing_body["denial"], "itemUnavailableOrDenied");

    task.abort();
}

#[tokio::test]
async fn api_executes_slice2_publish_revoke_and_recovery_ceremonies() {
    let temp = TempDir::new().expect("temp");
    let auth_dir = temp.path().join("authority");
    let owner_signer = DeviceSigningKey::from_seed(&[0x11; 32]).expect("owner");
    let owner_wrap = DeviceWrapKey::from_seed(&[0x12; 32]);
    let owner_req = BetaDeviceEnrollment::sign(
        VAULT_ID,
        OWNER_DID,
        1,
        &owner_signer,
        &owner_wrap.public_key(),
    )
    .expect("owner req");
    let authority = Arc::new(
        AccessStore::initialize_with_owner_keys(&auth_dir, &owner_req)
            .await
            .expect("init"),
    );

    let member_signer = DeviceSigningKey::from_seed(&[0x21; 32]).expect("member");
    let member_wrap = DeviceWrapKey::from_seed(&[0x22; 32]);
    let member_req = BetaDeviceEnrollment::sign(
        VAULT_ID,
        MEMBER_DID,
        1,
        &member_signer,
        &member_wrap.public_key(),
    )
    .expect("member req");
    let snap = authority
        .edit(
            1,
            OWNER_DID,
            &owner_signer.did_key(),
            PolicyChange::ApproveVerifiedDevice(verify_enrollment(member_req).await),
        )
        .await
        .expect("approve member");
    let _snap = authority
        .edit(
            snap.revision(),
            OWNER_DID,
            &owner_signer.did_key(),
            PolicyChange::IssueAdmission {
                account: MEMBER_DID,
                admission: Admission::Castle,
            },
        )
        .await
        .expect("admit member");

    let replica = Arc::new(
        MemoryAdapter::new(OWNER_DID)
            .expect("mem")
            .with_vault_id(VAULT_ID)
            .expect("vault"),
    );
    let mut session = AppSession::new(
        VAULT_ID,
        OWNER_DID,
        Some(authority),
        replica,
        None,
        StorageLocationView::LocalReplica {
            path: "/tmp/replica".to_owned(),
        },
    );
    session
        .select_account(OWNER_DID, owner_signer, owner_wrap)
        .await
        .expect("select owner");
    let session = Arc::new(Mutex::new(session));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let api = Arc::new(
        AppApiServer::new(
            AppApiConfig {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                allowed_origins: vec![],
            },
            port,
            session,
        )
        .expect("api"),
    );
    let token = api.bearer_token().to_owned();
    let base = format!("http://127.0.0.1:{port}");
    let task = tokio::spawn(Arc::clone(&api).serve(listener));
    let http = reqwest::Client::new();

    // Publish preview + unacknowledged 400 + acknowledged 200.
    let preview_resp = http
        .post(format!("{base}/v1/publish/preview"))
        .bearer_auth(&token)
        .json(&json!({
            "audience": { "kind": "castleAccounts", "accounts": [MEMBER_DID, OWNER_DID] }
        }))
        .send()
        .await
        .expect("preview");
    assert_eq!(preview_resp.status(), reqwest::StatusCode::OK);
    assert_security_headers(preview_resp.headers(), "no-store");
    let preview: PublishPreviewView = preview_resp.json().await.expect("preview json");
    assert_eq!(preview.audience_label, "Castle (narrow grant: 2 accounts)");

    let unacked_pub = http
        .post(format!("{base}/v1/publish"))
        .bearer_auth(&token)
        .json(&json!({
            "audience": { "kind": "castleAccounts", "accounts": [MEMBER_DID, OWNER_DID] },
            "plaintextBase64": BASE64.encode(b"api-slice2-secret"),
            "acknowledgedPreview": false,
            "expectedBinding": preview.binding
        }))
        .send()
        .await
        .expect("unacked pub");
    assert_eq!(unacked_pub.status(), reqwest::StatusCode::BAD_REQUEST);

    let pub_resp = http
        .post(format!("{base}/v1/publish"))
        .bearer_auth(&token)
        .json(&json!({
            "audience": { "kind": "castleAccounts", "accounts": [MEMBER_DID, OWNER_DID] },
            "plaintextBase64": BASE64.encode(b"api-slice2-secret"),
            "acknowledgedPreview": true,
            "expectedBinding": preview.binding
        }))
        .send()
        .await
        .expect("pub");
    assert_eq!(pub_resp.status(), reqwest::StatusCode::OK);
    let published: PublishResultView = pub_resp.json().await.expect("pub json");
    assert_eq!(published.zone, "castle");

    // Replaying the same preview binding after revision advanced must fail 409 stale_preview.
    let stale_pub = http
        .post(format!("{base}/v1/publish"))
        .bearer_auth(&token)
        .json(&json!({
            "audience": { "kind": "castleAccounts", "accounts": [MEMBER_DID, OWNER_DID] },
            "plaintextBase64": BASE64.encode(b"stale-replay"),
            "acknowledgedPreview": true,
            "expectedBinding": preview.binding
        }))
        .send()
        .await
        .expect("stale pub");
    assert_eq!(stale_pub.status(), reqwest::StatusCode::CONFLICT);

    // Revoke preview + unacknowledged 400 + acknowledged 200.
    let rev_preview_resp = http
        .post(format!("{base}/v1/revoke/preview"))
        .bearer_auth(&token)
        .json(&json!({ "targetAccount": MEMBER_DID, "scope": "account" }))
        .send()
        .await
        .expect("rev preview");
    assert_eq!(rev_preview_resp.status(), reqwest::StatusCode::OK);
    let rev_preview: RevocationPreviewView = rev_preview_resp.json().await.expect("rev prev json");
    assert_eq!(
        rev_preview.headline,
        "Stops future access — does not erase historical copies"
    );

    let rev_resp = http
        .post(format!("{base}/v1/revoke"))
        .bearer_auth(&token)
        .json(&json!({
            "targetAccount": MEMBER_DID,
            "scope": "account",
            "acknowledgedConsequences": true,
            "expectedBinding": rev_preview.binding
        }))
        .send()
        .await
        .expect("rev");
    assert_eq!(rev_resp.status(), reqwest::StatusCode::OK);
    let revoked: RevokeResultView = rev_resp.json().await.expect("rev json");
    assert_eq!(revoked.target_account, MEMBER_DID);

    // Recovery status + 5-confirmation + 3-of-5 drill + activate + recover.
    let status_resp: RecoveryCeremonyView = http
        .get(format!("{base}/v1/recovery/status"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("status")
        .json()
        .await
        .expect("status json");
    assert_eq!(status_resp.active_generation, None);

    let issued: IssuedRecoveryView = http
        .post(format!("{base}/v1/recovery/issue"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("issue")
        .json()
        .await
        .expect("issue json");
    assert_eq!(issued.shares.len(), 5);

    for share in &issued.shares {
        let confirmed: RecoveryCeremonyView = http
            .post(format!("{base}/v1/recovery/confirm"))
            .bearer_auth(&token)
            .json(&json!({ "share": share }))
            .send()
            .await
            .expect("confirm")
            .json()
            .await
            .expect("confirm json");
        assert!(!confirmed.can_activate);
    }

    let drilled: RecoveryCeremonyView = http
        .post(format!("{base}/v1/recovery/drill"))
        .bearer_auth(&token)
        .json(&json!({ "shares": &issued.shares[..3] }))
        .send()
        .await
        .expect("drill")
        .json()
        .await
        .expect("drill json");
    assert!(drilled.can_activate);

    let activated: RecoveryCeremonyView = http
        .post(format!("{base}/v1/recovery/activate"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("activate")
        .json()
        .await
        .expect("activate json");
    assert_eq!(activated.active_generation, Some(1));

    let bad_recover = http
        .post(format!("{base}/v1/recovery/recover"))
        .bearer_auth(&token)
        .json(&json!({ "shares": &issued.shares[..2] }))
        .send()
        .await
        .expect("bad recover");
    assert_eq!(bad_recover.status(), reqwest::StatusCode::FORBIDDEN);
    let bad_body: serde_json::Value = bad_recover.json().await.expect("bad json");
    assert_eq!(bad_body["denial"], "insufficientRecoveryShares");

    let unlocked: RecoveryUnlockView = http
        .post(format!("{base}/v1/recovery/recover"))
        .bearer_auth(&token)
        .json(&json!({ "shares": &issued.shares[..3] }))
        .send()
        .await
        .expect("recover")
        .json()
        .await
        .expect("recover json");
    assert!(!unlocked.recovered_identity.is_empty());

    task.abort();
}

#[tokio::test]
async fn large_binary_chunk_publish_and_stream_read_round_trips() {
    let temp = TempDir::new().expect("temp");
    let auth_dir = temp.path().join("authority");
    let owner_signer = DeviceSigningKey::from_seed(&[0x51; 32]).expect("owner");
    let owner_wrap = DeviceWrapKey::from_seed(&[0x52; 32]);
    let owner_req = BetaDeviceEnrollment::sign(
        VAULT_ID,
        OWNER_DID,
        1,
        &owner_signer,
        &owner_wrap.public_key(),
    )
    .expect("owner req");
    let authority = Arc::new(
        AccessStore::initialize_with_owner_keys(&auth_dir, &owner_req)
            .await
            .expect("init"),
    );
    let replica = Arc::new(
        MemoryAdapter::new(OWNER_DID)
            .expect("mem")
            .with_vault_id(VAULT_ID)
            .expect("vault"),
    );
    let mut session = AppSession::new(
        VAULT_ID,
        OWNER_DID,
        Some(authority),
        replica,
        None,
        StorageLocationView::LocalReplica {
            path: "/tmp/replica".to_owned(),
        },
    );
    session
        .select_account(OWNER_DID, owner_signer, owner_wrap)
        .await
        .expect("select owner");
    let session = Arc::new(Mutex::new(session));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let api = Arc::new(
        AppApiServer::new(
            AppApiConfig {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                allowed_origins: vec![],
            },
            port,
            session,
        )
        .expect("api"),
    );
    let token = api.bearer_token().to_owned();
    let base = format!("http://127.0.0.1:{port}");
    let task = tokio::spawn(Arc::clone(&api).serve(listener));
    let http = reqwest::Client::new();

    // >4 MiB payload (4.5 MiB) across 5 chunks.
    let total_len = 4 * 1024 * 1024 + 512 * 1024;
    let payload: Vec<u8> = (0..total_len).map(|i| (i % 251) as u8).collect();

    let preview_resp = http
        .post(format!("{base}/v1/publish/preview"))
        .bearer_auth(&token)
        .json(&json!({ "audience": { "kind": "castle" } }))
        .send()
        .await
        .expect("preview");
    assert_eq!(preview_resp.status(), reqwest::StatusCode::OK);
    let preview: PublishPreviewView = preview_resp.json().await.expect("preview json");

    let create_resp = http
        .post(format!("{base}/v1/publish/sessions"))
        .bearer_auth(&token)
        .json(&json!({
            "audience": { "kind": "castle" },
            "totalBytes": total_len,
            "acknowledgedPreview": true,
            "expectedBinding": preview.binding
        }))
        .send()
        .await
        .expect("create session");
    assert_eq!(create_resp.status(), reqwest::StatusCode::CREATED);
    let created: serde_json::Value = create_resp.json().await.expect("create json");
    let session_id = created["sessionId"].as_str().expect("sessionId");
    let chunk_size = created["chunkSize"].as_u64().expect("chunkSize") as usize;
    assert_eq!(chunk_size, 1024 * 1024);

    for (idx, chunk) in payload.chunks(chunk_size).enumerate() {
        let put_resp = http
            .put(format!(
                "{base}/v1/publish/sessions/{session_id}/chunks/{idx}"
            ))
            .bearer_auth(&token)
            .body(chunk.to_vec())
            .send()
            .await
            .expect("put chunk");
        assert_eq!(put_resp.status(), reqwest::StatusCode::NO_CONTENT);
    }

    let commit_resp = http
        .post(format!("{base}/v1/publish/sessions/{session_id}/commit"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("commit");
    assert_eq!(commit_resp.status(), reqwest::StatusCode::OK);
    let published: PublishResultView = commit_resp.json().await.expect("commit json");

    // JSON route must reject >1 MiB items cleanly with 413.
    let json_item_resp = http
        .get(format!("{base}/v1/items/{}", published.object_id))
        .bearer_auth(&token)
        .send()
        .await
        .expect("json get");
    assert_eq!(
        json_item_resp.status(),
        reqwest::StatusCode::PAYLOAD_TOO_LARGE
    );

    // Binary content route streams exact verified bytes.
    let bin_resp = http
        .get(format!("{base}/v1/items/{}/content", published.object_id))
        .bearer_auth(&token)
        .send()
        .await
        .expect("binary get");
    assert_eq!(bin_resp.status(), reqwest::StatusCode::OK);
    assert_security_headers(bin_resp.headers(), "no-store");
    assert_eq!(
        bin_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/octet-stream")
    );
    let read_bytes = bin_resp.bytes().await.expect("bytes");
    assert_eq!(read_bytes.len(), payload.len());
    assert_eq!(&read_bytes[..], &payload[..]);

    task.abort();
}

#[tokio::test]
async fn sse_emits_resync_required_when_lagged() {
    let temp = TempDir::new().expect("temp");
    let auth_dir = temp.path().join("authority");
    let owner_signer = DeviceSigningKey::from_seed(&[0x61; 32]).expect("owner");
    let owner_wrap = DeviceWrapKey::from_seed(&[0x62; 32]);
    let owner_req = BetaDeviceEnrollment::sign(
        VAULT_ID,
        OWNER_DID,
        1,
        &owner_signer,
        &owner_wrap.public_key(),
    )
    .expect("owner req");
    let authority = Arc::new(
        AccessStore::initialize_with_owner_keys(&auth_dir, &owner_req)
            .await
            .expect("init"),
    );
    let replica = Arc::new(
        MemoryAdapter::new(OWNER_DID)
            .expect("mem")
            .with_vault_id(VAULT_ID)
            .expect("vault"),
    );
    let session = Arc::new(Mutex::new(AppSession::new(
        VAULT_ID,
        OWNER_DID,
        Some(authority),
        replica,
        None,
        StorageLocationView::LocalReplica {
            path: "/tmp/replica".to_owned(),
        },
    )));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let api = Arc::new(
        AppApiServer::new(
            AppApiConfig {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                allowed_origins: vec![],
            },
            port,
            Arc::clone(&session),
        )
        .expect("api"),
    );
    let token = api.bearer_token().to_owned();
    let base = format!("http://127.0.0.1:{port}");
    let task = tokio::spawn(Arc::clone(&api).serve(listener));
    let http = reqwest::Client::new();

    let mut sse_resp = http
        .get(format!("{base}/v1/events"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("sse");
    let greeting = sse_resp.chunk().await.expect("greeting").expect("bytes");
    assert!(
        std::str::from_utf8(&greeting)
            .unwrap()
            .contains("connected")
    );

    // Overflow the broadcast receiver capacity (32 in AppSession) with clear_session calls.
    for _ in 0..80 {
        let mut guard = session.lock().await;
        guard.clear_session();
    }

    let mut saw_resync = false;
    while let Ok(Some(chunk)) =
        tokio::time::timeout(std::time::Duration::from_secs(2), sse_resp.chunk())
            .await
            .unwrap_or(Ok(None))
    {
        let text = std::str::from_utf8(&chunk).unwrap_or("");
        if text.contains("resyncRequired") {
            saw_resync = true;
            break;
        }
    }
    assert!(
        saw_resync,
        "expected SSE resyncRequired event on broadcast lag"
    );

    task.abort();
}

fn assert_security_headers(headers: &reqwest::header::HeaderMap, expected_cache_control: &str) {
    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some(expected_cache_control)
    );
}

fn hex_id(id: ObjectId) -> String {
    let mut out = String::with_capacity(32);
    for b in id.as_bytes() {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
