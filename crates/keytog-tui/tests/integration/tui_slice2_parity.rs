//! End-to-end Slice 2 (Mutations & Ceremonies) parity tests for `keytog-tui`
//! over both `InProcessBackend` and `ApiBackend` (real loopback `AppApiServer`).

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use keytog_api::{AppApiConfig, AppApiServer};
use keytog_app::commands::{PublishAudience, RevocationScope};
use keytog_app::{AppError, AppSession, DenialReason, DeviceKeyProvider, StorageLocationView};
use keytog_atproto::MemoryAdapter;
use keytog_atproto::beta_access_store::{AccessStore, PolicyChange};
use keytog_atproto::beta_enrollment_sessions::EnrollmentSessions;
use keytog_atproto::beta_identity::{EnrollmentOAuthRoute, EnrollmentResolver};
use keytog_atproto::oauth::VerifiedDeviceEnrollment;
use keytog_core::beta_access::{Admission, Zone};
use keytog_core::beta_enrollment::BetaDeviceEnrollment;
use keytog_core::castle::{DeviceSigningKey, DeviceWrapKey};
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
struct Slice1Fixture {
    vault_id: String,
    owner: String,
    accounts: Slice1Accounts,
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
struct Slice2Fixture {
    revocation_headline: String,
    public_town_warning: String,
    castle_narrow_audience_label: String,
    castle_narrow_plaintext: String,
    non_principal_denial: DenialReason,
    insufficient_shares_denial: DenialReason,
    required_confirmations: usize,
    required_recovery_threshold: usize,
    clean_device_warning: String,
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

fn load_fixtures() -> (Slice1Fixture, Slice2Fixture) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates")
        .parent()
        .expect("workspace");
    let slice1_raw = fs::read_to_string(root.join("tests/fixtures/beta-access/slice1_parity.json"))
        .expect("slice1_parity.json");
    let slice2_raw =
        fs::read_to_string(root.join("tests/fixtures/beta-access/slice2_mutations.json"))
            .expect("slice2_mutations.json");
    let mut slice1: Slice1Fixture = serde_json::from_str(&slice1_raw).expect("parse slice1");
    slice1.owner = pad_did_plc(&slice1.owner);
    slice1.accounts.river = pad_did_plc(&slice1.accounts.river);
    slice1.accounts.ash = pad_did_plc(&slice1.accounts.ash);
    slice1.accounts.town = pad_did_plc(&slice1.accounts.town);
    let slice2: Slice2Fixture = serde_json::from_str(&slice2_raw).expect("parse slice2");
    (slice1, slice2)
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

async fn build_slice2_session(fixture: &Slice1Fixture) -> (TempDir, AppSession) {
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
    let _snap = authority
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
    let replica = Arc::new(
        MemoryAdapter::new(&fixture.owner)
            .expect("mem")
            .with_vault_id(&fixture.vault_id)
            .expect("vid"),
    );

    let session = AppSession::new(
        &fixture.vault_id,
        &fixture.owner,
        Some(authority),
        replica,
        Some(public_town),
        StorageLocationView::LocalReplica {
            path: "/tmp/slice2-replica".to_owned(),
        },
    )
    .with_device_provider(Arc::new(ParityDeviceProvider {
        river: fixture.accounts.river.clone(),
        ash: fixture.accounts.ash.clone(),
        town: fixture.accounts.town.clone(),
    }));

    (temp, session)
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn render_to_string(app: &TuiApp) -> String {
    let backend = TestBackend::new(80, 24);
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

fn normalized_text(raw: &str) -> String {
    raw.lines()
        .map(|line| {
            line.chars()
                .map(|c| match c {
                    '│' | '┌' | '┐' | '└' | '┘' | '─' => ' ',
                    _ => c,
                })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

async fn move_to_account(app: &mut TuiApp, account: &str) {
    app.handle_key(key(KeyCode::Char('1'))).await;
    let target_idx = app
        .matrix()
        .expect("matrix")
        .rows
        .iter()
        .position(|r| r.account == account)
        .expect("account row");
    let current = app.selected_account_idx();
    if target_idx > current {
        for _ in 0..(target_idx - current) {
            app.handle_key(key(KeyCode::Down)).await;
        }
    } else {
        for _ in 0..(current - target_idx) {
            app.handle_key(key(KeyCode::Up)).await;
        }
    }
}

async fn run_slice2_suite(
    backend: Arc<dyn TuiBackend>,
    slice1: &Slice1Fixture,
    slice2: &Slice2Fixture,
) {
    let mut app = TuiApp::new(Arc::clone(&backend));
    app.refresh().await.expect("initial refresh");

    // Select @river (principal + publisher).
    move_to_account(&mut app, &slice1.accounts.river).await;
    app.handle_key(key(KeyCode::Enter)).await;

    // Precondition error (400 precondition_required in ApiBackend) maps to TuiClientError::App.
    let pub_preview = backend
        .preview_publish(&PublishAudience::PublicTown)
        .await
        .expect("public town preview");
    let precond = backend
        .publish_item(
            &PublishAudience::PublicTown,
            b"unacked",
            false,
            &pub_preview.binding,
        )
        .await
        .expect_err("unacknowledged publish must fail");
    assert!(matches!(precond, TuiClientError::App(_)));

    // 1. Publish preview & confirm for PublicTown via 'p', verify warning + Esc zeroizes draft.
    app.handle_key(key(KeyCode::Char('2'))).await;
    assert_eq!(app.selected_zone(), Zone::PublicTown);
    app.handle_key(key(KeyCode::Char('p'))).await;
    let modal = app.publish_modal().expect("public town publish modal");
    assert!(modal.preview().is_public_plaintext);
    assert!(
        modal
            .preview()
            .warnings
            .contains(&slice2.public_town_warning)
    );
    let rendered_pub = normalized_text(&render_to_string(&app));
    assert!(rendered_pub.contains(&slice2.public_town_warning));
    app.set_publish_draft("secret-draft-to-cancel");
    assert!(!format!("{app:?}").contains("secret-draft-to-cancel"));
    app.handle_key(key(KeyCode::Esc)).await;
    assert!(app.publish_modal().is_none());

    // Publish a narrow Castle grant and confirm with 'y', then verify Zone refreshes with 1 item.
    app.handle_key(key(KeyCode::Right)).await;
    app.handle_key(key(KeyCode::Right)).await;
    assert_eq!(app.selected_zone(), Zone::Castle);
    app.open_publish_for_audience(PublishAudience::CastleAccounts {
        accounts: vec![slice1.accounts.ash.clone(), slice1.accounts.river.clone()],
    })
    .await;
    let narrow_modal = app.publish_modal().expect("narrow castle modal");
    assert_eq!(
        narrow_modal.preview().audience_label,
        slice2.castle_narrow_audience_label
    );
    let rendered_narrow = normalized_text(&render_to_string(&app));
    assert!(rendered_narrow.contains(&slice2.castle_narrow_audience_label));
    app.set_publish_draft(&slice2.castle_narrow_plaintext);
    app.handle_key(key(KeyCode::Char('y'))).await;
    assert!(app.publish_modal().is_none());
    assert_eq!(app.zone_view().expect("castle zone").items.len(), 1);

    // Unauthorized publish as @town renders structured denial.
    move_to_account(&mut app, &slice1.accounts.town).await;
    app.handle_key(key(KeyCode::Enter)).await;
    app.handle_key(key(KeyCode::Char('p'))).await;
    assert!(app.publish_modal().is_none());
    assert_eq!(app.denial_banner(), Some(DenialReason::MissingCastleKey));
    let rendered_denied = normalized_text(&render_to_string(&app));
    assert!(rendered_denied.contains(DenialReason::MissingCastleKey.explanation()));

    // Switch back to @river for revocation & recovery ceremony.
    move_to_account(&mut app, &slice1.accounts.river).await;
    app.handle_key(key(KeyCode::Enter)).await;

    // 2. Revocation consequence workflow ('x'): D3 headline, 's' scope toggle, 'y' confirm.
    move_to_account(&mut app, &slice1.accounts.ash).await;
    app.handle_key(key(KeyCode::Char('x'))).await;
    let rev_modal = app.revoke_modal().expect("revoke modal");
    assert_eq!(rev_modal.preview().headline, slice2.revocation_headline);
    assert_eq!(rev_modal.scope(), RevocationScope::Account);
    let rendered_rev = normalized_text(&render_to_string(&app));
    assert!(rendered_rev.contains(&slice2.revocation_headline));

    app.handle_key(key(KeyCode::Char('s'))).await;
    assert_eq!(
        app.revoke_modal().expect("toggled").scope(),
        RevocationScope::CastleOnly
    );
    app.handle_key(key(KeyCode::Char('s'))).await;
    assert_eq!(
        app.revoke_modal().expect("toggled back").scope(),
        RevocationScope::Account
    );
    app.handle_key(key(KeyCode::Char('y'))).await;
    assert!(app.revoke_modal().is_none());
    assert!(
        !app.matrix()
            .expect("matrix")
            .rows
            .iter()
            .any(|r| r.account == slice1.accounts.ash),
        "revoked account should be removed from matrix"
    );

    // Non-principal (@town) attempting recovery issue gets nonPrincipalDenial.
    move_to_account(&mut app, &slice1.accounts.town).await;
    app.handle_key(key(KeyCode::Enter)).await;
    app.handle_key(key(KeyCode::Char('g'))).await;
    assert_eq!(app.active_pane(), Pane::Recovery);
    app.handle_key(key(KeyCode::Char('i'))).await;
    assert_eq!(app.denial_banner(), Some(slice2.non_principal_denial));

    // Switch back to @river and complete full 3-of-5 recovery ceremony.
    move_to_account(&mut app, &slice1.accounts.river).await;
    app.handle_key(key(KeyCode::Enter)).await;
    app.handle_key(key(KeyCode::Char('4'))).await;
    assert_eq!(app.active_pane(), Pane::Recovery);

    app.handle_key(key(KeyCode::Char('i'))).await;
    assert_eq!(app.issued_share_count(), slice2.required_confirmations);
    let shares = app.issued_shares_cloned().expect("issued shares");
    // Debug must never leak share material.
    assert!(!format!("{app:?}").contains(shares[0].as_str()));

    for _ in 0..slice2.required_confirmations {
        app.handle_key(key(KeyCode::Char('m'))).await;
    }
    assert_eq!(
        app.recovery_status_view()
            .expect("status")
            .confirmed_share_ids
            .len(),
        slice2.required_confirmations
    );

    app.handle_key(key(KeyCode::Char('d'))).await;
    assert!(app.recovery_status_view().expect("drilled").drilled);

    app.handle_key(key(KeyCode::Char('a'))).await;
    let activated = app.recovery_status_view().expect("activated");
    assert_eq!(activated.active_generation, Some(1));
    assert_eq!(activated.pending_generation, None);

    // 2-share account-free recovery fails with InsufficientRecoveryShares.
    app.handle_key(key(KeyCode::Char('c'))).await;
    app.set_recovery_input_shares(shares[..slice2.required_recovery_threshold - 1].to_vec());
    app.handle_key(key(KeyCode::Char('v'))).await;
    assert_eq!(app.denial_banner(), Some(slice2.insufficient_shares_denial));

    // 3-share account-free recovery unlocks with E10 clean-device warning.
    app.set_recovery_input_shares(shares[..slice2.required_recovery_threshold].to_vec());
    app.handle_key(key(KeyCode::Char('v'))).await;
    let unlock = app.recovery_unlock().expect("recovery unlock");
    assert_eq!(unlock.warning, slice2.clean_device_warning);
    let rendered_rec = normalized_text(&render_to_string(&app));
    assert!(rendered_rec.contains(&slice2.clean_device_warning));
}

#[tokio::test]
async fn tui_slice2_parity_in_process_and_api_backends() {
    let (slice1, slice2) = load_fixtures();

    // 1. InProcessBackend
    let (_temp1, session1) = build_slice2_session(&slice1).await;
    let in_process: Arc<dyn TuiBackend> =
        Arc::new(InProcessBackend::new(Arc::new(Mutex::new(session1))));
    run_slice2_suite(in_process, &slice1, &slice2).await;

    // 2. ApiBackend over real loopback AppApiServer
    let (_temp2, session2) = build_slice2_session(&slice1).await;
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
    run_slice2_suite(api_backend, &slice1, &slice2).await;
    server_task.abort();
}
