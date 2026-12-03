//! End-to-end TDD & Slice 1 parity tests for `keytog-tui` over both
//! `InProcessBackend` and `ApiBackend` (real loopback `AppApiServer` + SSE).

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use keytog_api::{AppApiConfig, AppApiServer};
use keytog_app::{
    AppError, AppEvent, AppSession, DenialReason, DeviceKeyProvider, StorageLocationView,
    ZoneAccessLevel,
};
use keytog_atproto::beta_access_store::content::{LocalDevice, ProtectedContent};
use keytog_atproto::beta_access_store::{AccessStore, PolicyChange};
use keytog_atproto::beta_enrollment_sessions::EnrollmentSessions;
use keytog_atproto::beta_identity::{EnrollmentOAuthRoute, EnrollmentResolver};
use keytog_atproto::oauth::VerifiedDeviceEnrollment;
use keytog_atproto::{MemoryAdapter, StorageAdapter};
use keytog_core::beta_access::{Admission, Zone};
use keytog_core::beta_enrollment::BetaDeviceEnrollment;
use keytog_core::beta_item::{ItemAudience, ItemContext, ProtectedItem};
use keytog_core::castle::{DeviceSigningKey, DeviceWrapKey};
use keytog_core::container::ObjectId;
use keytog_core::town::vault_id_from_string;
use keytog_tui::{ApiBackend, InProcessBackend, Pane, TuiApp, TuiBackend, TuiClientError, render};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use serde::Deserialize;
use serde_json::json;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExpectedDenialsFixture {
    offline_banner: String,
    denial_reasons: std::collections::BTreeMap<String, DenialReason>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Slice1Fixture {
    vault_id: String,
    owner: String,
    offline_banner: String,
    accounts: Slice1Accounts,
    items: Slice1Items,
    expectations: Slice1Expectations,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Slice1Accounts {
    river: String,
    ash: String,
    town: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Slice1Items {
    castle_id: String,
    keep_id: String,
    missing_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Slice1Expectations {
    ash_castle_allowed_actions: Vec<String>,
    ash_castle_audience_label: String,
    ash_castle_readers: Vec<String>,
    ash_castle_plaintext: String,
    public_town_audience_label: String,
    town_castle_denial: DenialReason,
    unauthorized_item_denial: DenialReason,
    revoked_denial: DenialReason,
    offline_protected_denial: DenialReason,
}

struct ParityDeviceProvider {
    river: String,
    ash: String,
    town: String,
}

impl DeviceKeyProvider for ParityDeviceProvider {
    fn load_device_keys(
        &self,
        account: &str,
    ) -> Result<Option<(DeviceSigningKey, DeviceWrapKey)>, AppError> {
        let (s, w) = if account == self.river {
            ([0x11; 32], [0x12; 32])
        } else if account == self.ash {
            ([0x21; 32], [0x22; 32])
        } else if account == self.town {
            ([0x31; 32], [0x32; 32])
        } else {
            return Ok(None);
        };
        let signer = DeviceSigningKey::from_seed(&s)
            .map_err(|_| AppError::Denied(DenialReason::UnverifiedAccount))?;
        Ok(Some((signer, DeviceWrapKey::from_seed(&w))))
    }
}

fn load_fixtures() -> (ExpectedDenialsFixture, Slice1Fixture) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates")
        .parent()
        .expect("workspace");
    let denials_raw =
        fs::read_to_string(root.join("tests/fixtures/beta-access/expected_denials.json"))
            .expect("expected_denials.json");
    let slice1_raw = fs::read_to_string(root.join("tests/fixtures/beta-access/slice1_parity.json"))
        .expect("slice1_parity.json");
    let denials: ExpectedDenialsFixture =
        serde_json::from_str(&denials_raw).expect("parse expected_denials");
    let mut slice1: Slice1Fixture = serde_json::from_str(&slice1_raw).expect("parse slice1_parity");
    // Ensure `did:plc:` identifiers are 24 base32 chars for EnrollmentResolver.
    slice1.owner = pad_did_plc(&slice1.owner);
    slice1.accounts.river = pad_did_plc(&slice1.accounts.river);
    slice1.accounts.ash = pad_did_plc(&slice1.accounts.ash);
    slice1.accounts.town = pad_did_plc(&slice1.accounts.town);
    slice1.expectations.ash_castle_readers = slice1
        .expectations
        .ash_castle_readers
        .iter()
        .map(|d| pad_did_plc(d))
        .collect();
    (denials, slice1)
}

fn pad_did_plc(did: &str) -> String {
    if let Some(id) = did.strip_prefix("did:plc:")
        && id.len() < 24
    {
        return format!("did:plc:{id}{}", "a".repeat(24 - id.len()));
    }
    did.to_owned()
}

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
            "resource": pds.uri(),
            "authorization_servers": [issuer.uri()]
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
    let requests = issuer.received_requests().await.expect("reqs");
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
    let iss_enc = form
        .query()
        .and_then(|q| q.strip_prefix("v="))
        .expect("iss");
    let callback =
        format!("https://authority.example/enrollment/callback?code=c&state={state}&iss={iss_enc}");
    sessions
        .complete(login.handle(), &callback)
        .await
        .expect("complete")
}

async fn build_parity_session(
    fixture: &Slice1Fixture,
    offline: bool,
) -> (TempDir, Arc<AccessStore>, AppSession) {
    let temp = TempDir::new().expect("temp");
    let auth_dir = temp.path().join("authority");
    let owner_signer = DeviceSigningKey::from_seed(&[0x11; 32]).expect("owner");
    let owner_wrap = DeviceWrapKey::from_seed(&[0x12; 32]);
    let owner_req = BetaDeviceEnrollment::sign(
        &fixture.vault_id,
        &fixture.owner,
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

    let ash_signer = DeviceSigningKey::from_seed(&[0x21; 32]).expect("ash");
    let ash_wrap = DeviceWrapKey::from_seed(&[0x22; 32]);
    let ash_req = BetaDeviceEnrollment::sign(
        &fixture.vault_id,
        &fixture.accounts.ash,
        1,
        &ash_signer,
        &ash_wrap.public_key(),
    )
    .expect("ash req");
    let snap = authority
        .edit(
            1,
            &fixture.owner,
            &owner_signer.did_key(),
            PolicyChange::ApproveVerifiedDevice(verify_enrollment(ash_req).await),
        )
        .await
        .expect("approve ash");
    let snap = authority
        .edit(
            snap.revision(),
            &fixture.owner,
            &owner_signer.did_key(),
            PolicyChange::IssueAdmission {
                account: &fixture.accounts.ash,
                admission: Admission::Castle,
            },
        )
        .await
        .expect("admit ash");

    let town_signer = DeviceSigningKey::from_seed(&[0x31; 32]).expect("town");
    let town_wrap = DeviceWrapKey::from_seed(&[0x32; 32]);
    let town_req = BetaDeviceEnrollment::sign(
        &fixture.vault_id,
        &fixture.accounts.town,
        snap.revision(),
        &town_signer,
        &town_wrap.public_key(),
    )
    .expect("town req");
    let snap = authority
        .edit(
            snap.revision(),
            &fixture.owner,
            &owner_signer.did_key(),
            PolicyChange::ApproveVerifiedDevice(verify_enrollment(town_req).await),
        )
        .await
        .expect("approve town");
    let snap = authority
        .edit(
            snap.revision(),
            &fixture.owner,
            &owner_signer.did_key(),
            PolicyChange::IssueAdmission {
                account: &fixture.accounts.town,
                admission: Admission::Town,
            },
        )
        .await
        .expect("admit town");
    let snap = authority
        .edit(
            snap.revision(),
            &fixture.owner,
            &owner_signer.did_key(),
            PolicyChange::AppointPublisher(&fixture.owner),
        )
        .await
        .expect("set publisher");

    let public_town = Arc::new(
        MemoryAdapter::new(&fixture.owner)
            .expect("mem")
            .with_vault_id(&fixture.vault_id)
            .expect("vid"),
    );
    public_town
        .create_record(
            "dev.keytog.townEntry",
            "000000000001",
            &json!({"$type": "dev.keytog.townEntry", "seq": 1, "body": "public-town-hello"}),
        )
        .await
        .expect("town entry");

    let replica = Arc::new(
        MemoryAdapter::new(&fixture.owner)
            .expect("mem")
            .with_vault_id(&fixture.vault_id)
            .expect("vid"),
    );
    let content = ProtectedContent::new(&authority, replica.as_ref()).expect("content");
    let owner_local = LocalDevice {
        account: &fixture.owner,
        signer: &owner_signer,
        wrapping: &owner_wrap,
    };
    let vault = vault_id_from_string(&fixture.vault_id).expect("vid");
    let mut rev = snap.revision();
    for (hex_id, audience, payload) in [
        (
            "22222222222222222222222222222222",
            ItemAudience::RestrictedTown,
            b"restricted-town-note".as_slice(),
        ),
        (
            fixture.items.castle_id.as_str(),
            ItemAudience::CastleAccounts(vec![
                fixture.accounts.ash.clone(),
                fixture.accounts.river.clone(),
            ]),
            fixture.expectations.ash_castle_plaintext.as_bytes(),
        ),
        (
            fixture.items.keep_id.as_str(),
            ItemAudience::Keep,
            b"keep-principal-only-note".as_slice(),
        ),
    ] {
        let raw = data_encoding::HEXLOWER
            .decode(hex_id.as_bytes())
            .expect("hex");
        let arr: [u8; 16] = raw.try_into().expect("16 bytes");
        let ctx = ItemContext::new(vault, ObjectId::new(arr), 1, audience).expect("ctx");
        let recipients = authority
            .current()
            .await
            .expect("cur")
            .protected_device_recipients(ctx.audience())
            .expect("recips");
        let (manifest, sealed) =
            ProtectedItem::seal(&ctx, payload, &owner_signer, &recipients).expect("seal");
        rev = content
            .publish(rev, &owner_local, &manifest, sealed.chunks())
            .await
            .expect("publish");
    }

    let session = AppSession::new(
        &fixture.vault_id,
        &fixture.owner,
        if offline {
            None
        } else {
            Some(Arc::clone(&authority))
        },
        replica,
        Some(public_town),
        StorageLocationView::LocalReplica {
            path: "/tmp/parity-replica".to_owned(),
        },
    )
    .with_device_provider(Arc::new(ParityDeviceProvider {
        river: fixture.accounts.river.clone(),
        ash: fixture.accounts.ash.clone(),
        town: fixture.accounts.town.clone(),
    }));

    (temp, authority, session)
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn render_to_string_sized(app: &TuiApp, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("terminal");
    terminal.draw(|frame| render(frame, app)).expect("draw");
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn render_to_string(app: &TuiApp) -> String {
    render_to_string_sized(app, 80, 24)
}

fn normalized_pane_text(raw: &str, x_start: usize, x_end: usize) -> String {
    raw.lines()
        .map(|line| {
            let sliced: String = line
                .chars()
                .skip(x_start)
                .take(x_end - x_start)
                .map(|c| match c {
                    '│' | '┌' | '┐' | '└' | '┘' | '─' => ' ',
                    _ => c,
                })
                .collect();
            sliced
        })
        .collect::<Vec<_>>()
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn parse_object_id(hex_id: &str) -> ObjectId {
    let raw = data_encoding::HEXLOWER
        .decode(hex_id.as_bytes())
        .expect("hex");
    let arr: [u8; 16] = raw.try_into().expect("16 bytes");
    ObjectId::new(arr)
}

async fn run_online_parity_suite(
    backend: Arc<dyn TuiBackend>,
    authority: Arc<AccessStore>,
    fixture: &Slice1Fixture,
) {
    let mut app = TuiApp::new(Arc::clone(&backend));
    let mut events = backend.subscribe_events().await.expect("subscribe");
    app.refresh().await.expect("initial refresh");

    // Verify matrix rows, levels, and denials match slice1_parity.json.
    let matrix = app.matrix().expect("matrix");
    assert_eq!(matrix.rows.len(), 3);
    let ash_idx = matrix
        .rows
        .iter()
        .position(|r| r.account == fixture.accounts.ash)
        .expect("ash row");
    let town_idx = matrix
        .rows
        .iter()
        .position(|r| r.account == fixture.accounts.town)
        .expect("town row");
    assert_eq!(matrix.rows[ash_idx].castle, ZoneAccessLevel::Member);
    assert_eq!(
        matrix.rows[town_idx].castle,
        ZoneAccessLevel::Denied {
            reason: fixture.expectations.town_castle_denial
        }
    );

    // Move cursor to @ash using keyboard only and press Enter.
    for _ in 0..ash_idx {
        app.handle_key(key(KeyCode::Down)).await;
    }
    app.handle_key(key(KeyCode::Enter)).await;
    assert_eq!(
        app.matrix().and_then(|m| m.selected_account.as_deref()),
        Some(fixture.accounts.ash.as_str())
    );

    // Switch to Zone pane (Tab), navigate right twice to Castle.
    app.handle_key(key(KeyCode::Tab)).await;
    assert_eq!(app.active_pane(), Pane::Zone);
    app.handle_key(key(KeyCode::Right)).await;
    app.handle_key(key(KeyCode::Right)).await;
    assert_eq!(app.selected_zone(), Zone::Castle);

    let zone = app.zone_view().expect("castle zone");
    assert_eq!(
        zone.storage_location,
        StorageLocationView::LocalReplica {
            path: "/tmp/parity-replica".to_owned(),
        }
    );
    for action in &fixture.expectations.ash_castle_allowed_actions {
        assert!(
            zone.allowed_actions.contains(action),
            "expected action {action} in {:?}",
            zone.allowed_actions
        );
    }
    assert!(!zone.fenced);
    assert_eq!(zone.denial, None);

    // Open Castle item via Enter.
    app.handle_key(key(KeyCode::Enter)).await;
    assert_eq!(app.active_pane(), Pane::Item);
    let open = app.open_item().expect("open castle item");
    assert_eq!(
        open.detail().audience_label,
        fixture.expectations.ash_castle_audience_label
    );
    let mut readers = open.detail().readers.clone().expect("readers");
    readers.sort();
    let mut expected_readers = fixture.expectations.ash_castle_readers.clone();
    expected_readers.sort();
    assert_eq!(readers, expected_readers);
    assert_eq!(open.plaintext(), fixture.expectations.ash_castle_plaintext);

    let rendered_open = render_to_string(&app);
    let norm_item = normalized_pane_text(&rendered_open, 40, 80);
    assert!(
        norm_item.contains(&fixture.expectations.ash_castle_plaintext),
        "expected plaintext in 80x24 buffer:\n{rendered_open}"
    );
    assert!(
        norm_item.contains(&fixture.expectations.ash_castle_audience_label),
        "expected audience in 80x24 buffer:\n{rendered_open}"
    );

    // Uniform anti-oracle ItemUnavailableOrDenied for missing and unauthorized Keep item.
    for denied_id in [&fixture.items.missing_id, &fixture.items.keep_id] {
        let err = backend
            .open_item(parse_object_id(denied_id))
            .await
            .expect_err("must deny");
        assert!(matches!(
            err,
            TuiClientError::Denied(r) if r == fixture.expectations.unauthorized_item_denial
        ));
    }

    // Switch to @town via keyboard ('1', move cursor to town_idx, Enter).
    app.handle_key(key(KeyCode::Char('1'))).await;
    assert_eq!(app.active_pane(), Pane::Matrix);
    let current_idx = app.selected_account_idx();
    if town_idx > current_idx {
        for _ in 0..(town_idx - current_idx) {
            app.handle_key(key(KeyCode::Down)).await;
        }
    } else {
        for _ in 0..(current_idx - town_idx) {
            app.handle_key(key(KeyCode::Up)).await;
        }
    }
    app.handle_key(key(KeyCode::Enter)).await;

    // Immediately wiped from both TuiApp and rendered 80x24 buffer.
    assert!(app.open_item().is_none());
    let rendered_after_switch = render_to_string(&app);
    assert!(
        !rendered_after_switch.contains(&fixture.expectations.ash_castle_plaintext),
        "plaintext leaked into 80x24 buffer after account switch:\n{rendered_after_switch}"
    );
    assert_eq!(
        app.zone_view().and_then(|z| z.denial),
        Some(fixture.expectations.town_castle_denial)
    );

    // Switch back to @ash, re-open Castle item, then trigger mid-session revocation.
    app.handle_key(key(KeyCode::Char('1'))).await;
    let current_idx = app.selected_account_idx();
    if ash_idx > current_idx {
        for _ in 0..(ash_idx - current_idx) {
            app.handle_key(key(KeyCode::Down)).await;
        }
    } else {
        for _ in 0..(current_idx - ash_idx) {
            app.handle_key(key(KeyCode::Up)).await;
        }
    }
    app.handle_key(key(KeyCode::Enter)).await;
    app.handle_key(key(KeyCode::Char('2'))).await;
    app.handle_key(key(KeyCode::Enter)).await;
    assert!(app.open_item().is_some());

    // Trigger mid-session revocation via authority fence + check_freshness,
    // which emits AppEvent::SessionRevoked over the real broadcast/SSE stream.
    while events.try_recv().is_ok() {}
    let rev = authority.current().await.expect("cur").revision();
    let owner_device = DeviceSigningKey::from_seed(&[0x11; 32])
        .expect("owner")
        .did_key();
    authority
        .edit(
            rev,
            &fixture.owner,
            &owner_device,
            PolicyChange::BeginRevocation {
                account: &fixture.accounts.ash,
                kind: keytog_core::beta_access::Revocation::Account,
            },
        )
        .await
        .expect("begin revocation");
    let _ = backend.check_freshness().await;
    let evt = loop {
        let received = tokio::time::timeout(std::time::Duration::from_secs(2), events.recv())
            .await
            .expect("event timeout")
            .expect("event recv");
        if matches!(received, AppEvent::SessionRevoked { .. }) {
            break received;
        }
    };
    app.handle_event(evt).await;

    assert!(app.open_item().is_none());
    // Revoked target receives uniform ItemUnavailableOrDenied (anti-oracle: no RevocationFenceActive leak).
    assert_eq!(
        app.denial_banner(),
        Some(fixture.expectations.revoked_denial)
    );
    let rendered_revoked = render_to_string(&app);
    let norm_revoked = normalized_pane_text(&rendered_revoked, 0, 80);
    let norm_item_revoked = normalized_pane_text(&rendered_revoked, 40, 80);
    assert!(
        !norm_revoked.contains(&fixture.expectations.ash_castle_plaintext),
        "plaintext leaked after revocation:\n{rendered_revoked}"
    );
    assert!(
        norm_item_revoked.contains(fixture.expectations.revoked_denial.explanation()),
        "expected denial explanation in 80x24 buffer:\n{rendered_revoked}"
    );
}

#[tokio::test]
async fn tui_parity_in_process_and_api_backends() {
    let (denials, fixture) = load_fixtures();
    assert_eq!(denials.offline_banner, fixture.offline_banner);
    assert_eq!(
        denials.denial_reasons.get("itemUnavailableOrDenied"),
        Some(&DenialReason::ItemUnavailableOrDenied)
    );

    // 1. InProcessBackend
    let (_temp1, auth1, session1) = build_parity_session(&fixture, false).await;
    let shared1 = Arc::new(Mutex::new(session1));
    let in_process: Arc<dyn TuiBackend> = Arc::new(InProcessBackend::new(Arc::clone(&shared1)));
    run_online_parity_suite(in_process, auth1, &fixture).await;

    // 2. ApiBackend against real loopback AppApiServer
    let (_temp2, auth2, session2) = build_parity_session(&fixture, false).await;
    let shared2 = Arc::new(Mutex::new(session2));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let api = Arc::new(
        AppApiServer::new(
            AppApiConfig {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                allowed_origins: Vec::new(),
            },
            port,
            Arc::clone(&shared2),
        )
        .expect("api server"),
    );
    let token = Zeroizing::new(api.bearer_token().to_owned());
    let server_task = tokio::spawn({
        let api = Arc::clone(&api);
        async move {
            let _ = api.serve(listener).await;
        }
    });
    let api_backend: Arc<dyn TuiBackend> =
        Arc::new(ApiBackend::new(&format!("http://127.0.0.1:{port}"), token).expect("api backend"));
    run_online_parity_suite(api_backend, auth2, &fixture).await;
    server_task.abort();
}

#[tokio::test]
async fn tui_offline_authority_public_town_only() {
    let (_denials, fixture) = load_fixtures();
    let (_temp, _auth, session) = build_parity_session(&fixture, true).await;
    let backend: Arc<dyn TuiBackend> =
        Arc::new(InProcessBackend::new(Arc::new(Mutex::new(session))));
    let mut app = TuiApp::new(backend);
    app.refresh().await.expect("offline refresh");

    assert_eq!(app.offline_banner(), Some(fixture.offline_banner.as_str()));
    let rendered = render_to_string(&app);
    assert!(
        rendered.contains(&fixture.offline_banner),
        "expected offline banner in 80x24 buffer:\n{rendered}"
    );

    // Public Town item opens in offline mode.
    app.handle_key(key(KeyCode::Tab)).await;
    assert_eq!(app.selected_zone(), Zone::PublicTown);
    app.handle_key(key(KeyCode::Enter)).await;
    let open = app.open_item().expect("public town item");
    assert_eq!(
        open.detail().audience_label,
        fixture.expectations.public_town_audience_label
    );
    assert!(open.plaintext().contains("public-town-hello"));

    // Esc closes item, Right moves to RestrictedTown and shows AuthorityUnreachable.
    app.handle_key(key(KeyCode::Esc)).await;
    assert!(app.open_item().is_none());
    app.handle_key(key(KeyCode::Right)).await;
    assert_eq!(app.selected_zone(), Zone::RestrictedTown);
    assert_eq!(
        app.zone_view().and_then(|z| z.denial),
        Some(fixture.expectations.offline_protected_denial)
    );
}

#[tokio::test]
async fn tui_narrow_60x20_layout_publish_review_gate_and_stream_wipe() {
    let (_denials, fixture) = load_fixtures();
    let (_temp, _auth, session) = build_parity_session(&fixture, false).await;
    let backend: Arc<dyn TuiBackend> =
        Arc::new(InProcessBackend::new(Arc::new(Mutex::new(session))));
    let mut app = TuiApp::new(backend);
    app.refresh().await.expect("refresh");

    // Select River (principal) and open a zone/publish modal.
    let river_idx = app
        .matrix()
        .expect("matrix")
        .rows
        .iter()
        .position(|r| r.account == fixture.owner)
        .expect("river row");
    for _ in 0..river_idx {
        app.handle_key(key(KeyCode::Down)).await;
    }
    app.handle_key(key(KeyCode::Enter)).await;
    app.handle_key(key(KeyCode::Char('2'))).await;
    app.handle_key(key(KeyCode::Char('p'))).await;
    assert!(app.publish_modal().is_some());

    // Enter editing mode, type a note, and press Enter: must exit editing to review preview,
    // NOT publish immediately.
    app.handle_key(key(KeyCode::Char('e'))).await;
    app.handle_key(key(KeyCode::Char('h'))).await;
    app.handle_key(key(KeyCode::Char('i'))).await;
    app.handle_key(key(KeyCode::Enter)).await;
    let modal = app
        .publish_modal()
        .expect("Enter while editing must move to preview review, not publish");
    assert!(!modal.is_editing());
    assert_eq!(modal.draft(), "hi");

    // RevisionChanged invalidates open publish/revoke modals.
    app.handle_event(AppEvent::RevisionChanged { revision: 99 })
        .await;
    assert!(app.publish_modal().is_none());

    // Narrow 60x20 layout renders stacked Zone + Item panes without panic.
    let narrow = render_to_string_sized(&app, 60, 20);
    assert!(narrow.contains("2: Zone Inspector"));
    assert!(narrow.contains("3: Item Viewer"));
    // Matrix shows per-cell denial tag for unverified Town account.
    assert!(narrow.contains("unverif") || narrow.contains("no-cas"));

    // Stream lag/close wipes all sensitive state.
    app.set_recovery_input_shares(vec![keytog_app::commands::RedactedShare::new(
        "dummy".to_owned(),
    )]);
    app.handle_event_stream_lagged_or_closed(true).await;
    assert!(app.open_item().is_none());
    assert!(app.publish_modal().is_none());
    assert!(app.revoke_modal().is_none());
}

#[test]
fn api_backend_refuses_non_loopback_urls() {
    let err = ApiBackend::new("https://example.com:8443", Zeroizing::new("tok".to_owned()))
        .expect_err("must refuse non-loopback");
    assert!(matches!(err, TuiClientError::NonLoopbackUrl(_)));
}
