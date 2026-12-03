//! Deterministic Slice 1 parity server for `apps/web` Playwright tests and
//! cross-client verification against `tests/fixtures/beta-access/slice1_parity.json`.

use std::io::{self, BufRead, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use keytog_api::{AppApiConfig, AppApiServer};
use keytog_app::{AppError, AppSession, DenialReason, DeviceKeyProvider, StorageLocationView};
use keytog_atproto::beta_access_store::content::{LocalDevice, ProtectedContent};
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

const VAULT_ID: &str = "11111111-1111-1111-1111-111111111111";
const RIVER_DID: &str = "did:plc:riverowneraaaaaaaaaaaaaa";
const ASH_DID: &str = "did:plc:ashmemberaaaaaaaaaaaaaaa";
const TOWN_DID: &str = "did:plc:townreaderaaaaaaaaaaaaaa";

const RESTRICTED_TOWN_ID: [u8; 16] = [0x22; 16];
const CASTLE_ID: [u8; 16] = [0x33; 16];
const KEEP_ID: [u8; 16] = [0x44; 16];

struct ParityDeviceProvider;

impl DeviceKeyProvider for ParityDeviceProvider {
    fn load_device_keys(
        &self,
        account: &str,
    ) -> Result<Option<(DeviceSigningKey, DeviceWrapKey)>, AppError> {
        let (s, w) = match account {
            RIVER_DID => ([0x11; 32], [0x12; 32]),
            ASH_DID => ([0x21; 32], [0x22; 32]),
            TOWN_DID => ([0x31; 32], [0x32; 32]),
            _ => return Ok(None),
        };
        let signer = DeviceSigningKey::from_seed(&s)
            .map_err(|_| AppError::Denied(DenialReason::UnverifiedAccount))?;
        Ok(Some((signer, DeviceWrapKey::from_seed(&w))))
    }
}

async fn verify_enrollment(
    request: BetaDeviceEnrollment,
) -> Result<VerifiedDeviceEnrollment, String> {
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
    let resolver = EnrollmentResolver::new(&plc.uri(), &[]).map_err(|e| e.to_string())?;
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
        .map_err(|e| e.to_string())?;
    let requests = issuer
        .received_requests()
        .await
        .ok_or_else(|| "missing requests".to_owned())?;
    let par = requests
        .iter()
        .find(|r| r.url.path() == "/oauth/par")
        .ok_or_else(|| "missing par".to_owned())?;
    let mut url = reqwest::Url::parse("https://fixture.example").map_err(|e| e.to_string())?;
    url.set_query(Some(
        std::str::from_utf8(&par.body).map_err(|e| e.to_string())?,
    ));
    let state = url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .ok_or_else(|| "missing state".to_owned())?
        .1
        .into_owned();
    let mut form = reqwest::Url::parse("https://fixture.example").map_err(|e| e.to_string())?;
    form.query_pairs_mut().append_pair("v", &issuer.uri());
    let iss_enc = form
        .query()
        .and_then(|q| q.strip_prefix("v="))
        .ok_or_else(|| "missing iss".to_owned())?;
    let callback =
        format!("https://authority.example/enrollment/callback?code=c&state={state}&iss={iss_enc}");
    sessions
        .complete(login.handle(), &callback)
        .await
        .map_err(|e| e.to_string())
}

fn parse_allowed_origins() -> Vec<String> {
    let mut origins = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--allow-origin"
            && let Some(origin) = args.next()
        {
            origins.push(origin);
        }
    }
    origins
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let allowed_origins = parse_allowed_origins();
    let temp = TempDir::new()?;
    let auth_dir = temp.path().join("authority");
    let owner_signer = DeviceSigningKey::from_seed(&[0x11; 32])?;
    let owner_wrap = DeviceWrapKey::from_seed(&[0x12; 32]);
    let owner_req = BetaDeviceEnrollment::sign(
        VAULT_ID,
        RIVER_DID,
        1,
        &owner_signer,
        &owner_wrap.public_key(),
    )?;
    let authority = Arc::new(AccessStore::initialize_with_owner_keys(&auth_dir, &owner_req).await?);

    let ash_signer = DeviceSigningKey::from_seed(&[0x21; 32])?;
    let ash_wrap = DeviceWrapKey::from_seed(&[0x22; 32]);
    let ash_req =
        BetaDeviceEnrollment::sign(VAULT_ID, ASH_DID, 1, &ash_signer, &ash_wrap.public_key())?;
    let snap = authority
        .edit(
            1,
            RIVER_DID,
            &owner_signer.did_key(),
            PolicyChange::ApproveVerifiedDevice(&verify_enrollment(ash_req).await?),
        )
        .await?;
    let snap = authority
        .edit(
            snap.revision(),
            RIVER_DID,
            &owner_signer.did_key(),
            PolicyChange::IssueAdmission {
                account: ASH_DID,
                admission: Admission::Castle,
            },
        )
        .await?;

    let town_signer = DeviceSigningKey::from_seed(&[0x31; 32])?;
    let town_wrap = DeviceWrapKey::from_seed(&[0x32; 32]);
    let town_req = BetaDeviceEnrollment::sign(
        VAULT_ID,
        TOWN_DID,
        snap.revision(),
        &town_signer,
        &town_wrap.public_key(),
    )?;
    let snap = authority
        .edit(
            snap.revision(),
            RIVER_DID,
            &owner_signer.did_key(),
            PolicyChange::ApproveVerifiedDevice(&verify_enrollment(town_req).await?),
        )
        .await?;
    let snap = authority
        .edit(
            snap.revision(),
            RIVER_DID,
            &owner_signer.did_key(),
            PolicyChange::IssueAdmission {
                account: TOWN_DID,
                admission: Admission::Town,
            },
        )
        .await?;
    let snap = authority
        .edit(
            snap.revision(),
            RIVER_DID,
            &owner_signer.did_key(),
            PolicyChange::AppointPublisher(RIVER_DID),
        )
        .await?;

    let public_town = Arc::new(MemoryAdapter::new(RIVER_DID)?.with_vault_id(VAULT_ID)?);
    let town_entry = public_town
        .create_record(
            "dev.keytog.townEntry",
            "000000000001",
            &json!({"$type": "dev.keytog.townEntry", "seq": 1, "body": "public-town-hello"}),
        )
        .await?;

    let replica = Arc::new(MemoryAdapter::new(RIVER_DID)?.with_vault_id(VAULT_ID)?);
    let content = ProtectedContent::new(&authority, replica.as_ref())?;
    let owner_local = LocalDevice {
        account: RIVER_DID,
        signer: &owner_signer,
        wrapping: &owner_wrap,
    };
    let vault = vault_id_from_string(VAULT_ID)?;
    let mut rev = snap.revision();
    for (id_bytes, audience, payload) in [
        (
            RESTRICTED_TOWN_ID,
            ItemAudience::RestrictedTown,
            b"restricted-town-note".as_slice(),
        ),
        (
            CASTLE_ID,
            ItemAudience::CastleAccounts(vec![ASH_DID.to_owned(), RIVER_DID.to_owned()]),
            b"castle-secret-for-river-and-ash".as_slice(),
        ),
        (
            KEEP_ID,
            ItemAudience::Keep,
            b"keep-principal-only-note".as_slice(),
        ),
    ] {
        let ctx = ItemContext::new(vault, ObjectId::new(id_bytes), 1, audience)?;
        let recipients = authority
            .current()
            .await?
            .protected_device_recipients(ctx.audience())?;
        let (manifest, sealed) = ProtectedItem::seal(&ctx, payload, &owner_signer, &recipients)?;
        rev = content
            .publish(rev, &owner_local, &manifest, sealed.chunks())
            .await?;
    }

    let storage_location = StorageLocationView::LocalReplica {
        path: "/tmp/parity-replica".to_owned(),
    };
    let mut session = AppSession::new(
        VAULT_ID,
        RIVER_DID,
        Some(Arc::clone(&authority)),
        Arc::clone(&replica) as Arc<dyn StorageAdapter + Send + Sync>,
        Some(Arc::clone(&public_town) as Arc<dyn StorageAdapter + Send + Sync>),
        storage_location.clone(),
    )
    .with_device_provider(Arc::new(ParityDeviceProvider));
    session.select_registered_account(ASH_DID).await?;
    let session = Arc::new(Mutex::new(session));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let api = Arc::new(AppApiServer::new(
        AppApiConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            allowed_origins,
        },
        port,
        Arc::clone(&session),
    )?);
    let ready = json!({
        "apiBaseUrl": format!("http://127.0.0.1:{port}"),
        "bearerToken": api.bearer_token(),
        "vaultId": VAULT_ID,
        "publicTownItemId": town_entry.cid,
        "restrictedTownItemId": "22222222222222222222222222222222",
        "castleItemId": "33333333333333333333333333333333",
        "keepItemId": "44444444444444444444444444444444",
        "missingItemId": "99999999999999999999999999999999"
    });
    println!("{ready}");
    io::stdout().flush()?;

    let server_task = tokio::spawn(Arc::clone(&api).serve(listener));
    let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::channel::<String>(16);
    std::thread::spawn(move || {
        let stdin = io::stdin();
        for line in stdin.lock().lines().map_while(Result::ok) {
            if cmd_tx.blocking_send(line).is_err() {
                break;
            }
        }
    });

    while let Some(line) = cmd_rx.recv().await {
        let trimmed = line.trim();
        if trimmed == "quit" {
            break;
        }
        if let Some(target) = trimmed.strip_prefix("revoke ") {
            let cur_rev = authority.current().await?.revision();
            let _ = authority
                .edit(
                    cur_rev,
                    RIVER_DID,
                    &owner_signer.did_key(),
                    PolicyChange::BeginRevocation {
                        account: target.trim(),
                        kind: Revocation::Account,
                    },
                )
                .await?;
            let mut guard = session.lock().await;
            let _ = guard.check_open_item_freshness().await;
        } else if trimmed == "offline" {
            let mut guard = session.lock().await;
            let mut offline = AppSession::new(
                VAULT_ID,
                RIVER_DID,
                None,
                Arc::clone(&replica) as Arc<dyn StorageAdapter + Send + Sync>,
                Some(Arc::clone(&public_town) as Arc<dyn StorageAdapter + Send + Sync>),
                storage_location.clone(),
            )
            .with_device_provider(Arc::new(ParityDeviceProvider));
            let _ = offline.check_open_item_freshness().await;
            *guard = offline;
        }
    }

    server_task.abort();
    Ok(())
}
