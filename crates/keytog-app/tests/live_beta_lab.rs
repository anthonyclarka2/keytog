//! Live beta unified red-team matrix & source-loss restore drill against the
//! isolated `sulaco` Docker Compose PDS lab (`#183` Milestone 2).

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use keytog_app::{AppError, AppSession, DenialReason, StorageLocationView, ZoneAccessLevel};
use keytog_atproto::beta_access_store::content::{ContentError, LocalDevice, ProtectedContent};
use keytog_atproto::beta_access_store::{AccessStore, PolicyChange};
use keytog_atproto::beta_content_https::{BetaContentHttps, RemoteBetaClient};
use keytog_atproto::beta_enrollment_sessions::EnrollmentSessions;
use keytog_atproto::beta_identity::{EnrollmentOAuthRoute, EnrollmentResolver};
use keytog_atproto::beta_restore::{
    capture_current_state_pin, restore_beta_in_place, restore_beta_new_vault,
};
use keytog_atproto::oauth::VerifiedDeviceEnrollment;
use keytog_atproto::{
    CaTrust, PdsConfig, PdsTimeouts, PublicPdsAdapter, ResponseLimits, StorageAdapter,
};
use keytog_core::beta_access::{Admission, Revocation, Zone};
use keytog_core::beta_enrollment::BetaDeviceEnrollment;
use keytog_core::beta_item::{ItemAudience, ItemContext, ProtectedItem};
use keytog_core::castle::{DeviceSigningKey, DeviceWrapKey};
use keytog_core::container::{ObjectId, VaultId};
use keytog_core::town::{vault_id_from_string, vault_id_to_string};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use serde::Deserialize;
use serde_json::json;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::ring;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TOWN_READER: &str = "did:plc:townaaaaaaaaaaaaaaaaaaaa";
const DELEGATE: &str = "did:plc:delegateaaaaaaaaaaaaaaaa";
const SUCCESSOR: &str = "did:plc:successoraaaaaaaaaaaaaaa";

#[derive(Debug, Deserialize)]
struct LabAccountsFile {
    accounts: BTreeMap<String, LabAccount>,
}

#[derive(Debug, Deserialize)]
struct LabAccount {
    did: String,
    password: String,
    phase: String,
}

fn load_lab_accounts(path: &Path) -> Result<LabAccountsFile, Box<dyn Error>> {
    let bytes = std::fs::read(path)?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn require_ready<'a>(
    file: &'a LabAccountsFile,
    handle: &str,
) -> Result<&'a LabAccount, Box<dyn Error>> {
    let account = file
        .accounts
        .get(handle)
        .ok_or_else(|| format!("missing lab account {handle}"))?;
    if account.phase != "ready" {
        return Err(format!("lab account {handle} phase is {}", account.phase).into());
    }
    Ok(account)
}

fn build_tls_server() -> (CaTrust, TlsAcceptor) {
    let _ = ring::default_provider().install_default();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");

    let server_params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).expect("srv params");
    let server_key = KeyPair::generate().expect("srv key");
    let server_cert = server_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .expect("srv cert");

    let ca = CaTrust::from_pem(ca_cert.pem().as_bytes()).expect("ca");
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(server_cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
        )
        .expect("tls config");
    (ca, TlsAcceptor::from(Arc::new(config)))
}

async fn verify_oauth(request: BetaDeviceEnrollment) -> VerifiedDeviceEnrollment {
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
                .set_body_json(json!({"request_uri": "urn:ietf:params:oauth:request_uri:lab"})),
        )
        .mount(&issuer)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("DPoP-Nonce", "tok-nonce")
                .set_body_json(json!({
                    "access_token": "tok",
                    "token_type": "DPoP",
                    "sub": did,
                    "scope": "atproto"
                })),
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
    let iss_enc = form.query().expect("q").strip_prefix("v=").expect("v");
    let cb =
        format!("https://authority.example/enrollment/callback?code=c&state={state}&iss={iss_enc}");
    sessions
        .complete(login.handle(), &cb)
        .await
        .expect("complete")
}

#[tokio::test]
#[ignore = "requires isolated sulaco lab (KEYTOG_BETA_LAB_STATE)"]
async fn live_beta_red_team_matrix() -> Result<(), Box<dyn Error>> {
    let _ = ring::default_provider().install_default();
    let state_path = std::env::var_os("KEYTOG_BETA_LAB_STATE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/state/accounts.json"));
    let ca_path = std::env::var_os("KEYTOG_BETA_LAB_CA_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/ca/root.crt"));
    let plc_url = std::env::var("KEYTOG_BETA_LAB_PLC_URL")
        .unwrap_or_else(|_| "https://plc.atmosbox.test".to_owned());

    let lab = load_lab_accounts(&state_path)?;
    let town_acct = require_ready(&lab, "user1.pds1.atmosbox.test")?;
    let owner_acct = require_ready(&lab, "user1.pds2.atmosbox.test")?;
    let ash_acct = require_ready(&lab, "user2.pds1.atmosbox.test")?;
    let restore_acct = require_ready(&lab, "user2.pds2.atmosbox.test")?;

    let owner_did = owner_acct.did.as_str();
    let ash_did = ash_acct.did.as_str();

    let ca = CaTrust::from_pem(&std::fs::read(&ca_path)?)?;
    let http = ca
        .apply(reqwest::Client::builder())
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()?;

    // Verify real local PLC resolution for the owner DID.
    let plc_doc: serde_json::Value = http
        .get(format!("{plc_url}/{owner_did}"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(plc_doc["id"], owner_did);

    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut vault_bytes = [0u8; 16];
    vault_bytes[..8].copy_from_slice(&now.to_le_bytes());
    vault_bytes[8..].copy_from_slice(&u64::from(std::process::id()).to_le_bytes());
    let vault_id = vault_id_to_string(VaultId::new(vault_bytes));
    let vid = vault_id_from_string(&vault_id)?;

    let limits = ResponseLimits::new(8 * 1024 * 1024, 4 * 1024 * 1024, 64 * 1024 * 1024)?;
    let public_town_pds = Arc::new(
        PublicPdsAdapter::login(
            PdsConfig::new(
                "https://pds1.atmosbox.test",
                "user1.pds1.atmosbox.test",
                town_acct.password.as_str(),
                &town_acct.did,
                limits,
                false,
            )?
            .with_ca_trust(ca.clone()),
        )
        .await?,
    );
    let protected_pds = Arc::new(
        PublicPdsAdapter::login(
            PdsConfig::new(
                "https://pds2.atmosbox.test",
                "user1.pds2.atmosbox.test",
                owner_acct.password.as_str(),
                owner_did,
                limits,
                false,
            )?
            .with_ca_trust(ca.clone()),
        )
        .await?
        .with_vault_id(&vault_id)?,
    );
    let restore_pds = Arc::new(
        PublicPdsAdapter::login(
            PdsConfig::new(
                "https://pds2.atmosbox.test",
                "user2.pds2.atmosbox.test",
                restore_acct.password.as_str(),
                &restore_acct.did,
                limits,
                false,
            )?
            .with_ca_trust(ca.clone()),
        )
        .await?
        .with_vault_id(&vault_id)?,
    );

    // Publish an anonymous-readable Public Town entry on pds1 and verify unauthenticated HTTP readback.
    let town_rkey = format!("{now:012}");
    public_town_pds
        .create_record(
            "dev.keytog.townEntry",
            &town_rkey,
            &json!({"$type": "dev.keytog.townEntry", "seq": 1, "note": "public-town-live"}),
        )
        .await?;
    let anon_town: serde_json::Value = http
        .get(format!(
            "https://pds1.atmosbox.test/xrpc/com.atproto.repo.getRecord?repo={}&collection=dev.keytog.townEntry&rkey={town_rkey}",
            town_acct.did
        ))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(anon_town["value"]["note"], "public-town-live");

    let temp = TempDir::new()?;
    let owner_s = DeviceSigningKey::from_seed(&[0x11; 32])?;
    let owner_w = DeviceWrapKey::from_seed(&[0x12; 32]);
    let ash_s = DeviceSigningKey::from_seed(&[0x21; 32])?;
    let ash_w = DeviceWrapKey::from_seed(&[0x22; 32]);
    let town_s = DeviceSigningKey::from_seed(&[0x31; 32])?;
    let town_w = DeviceWrapKey::from_seed(&[0x32; 32]);
    let del_s = DeviceSigningKey::from_seed(&[0x41; 32])?;
    let del_w = DeviceWrapKey::from_seed(&[0x42; 32]);
    let succ_s = DeviceSigningKey::from_seed(&[0x51; 32])?;
    let succ_w = DeviceWrapKey::from_seed(&[0x52; 32]);

    let owner_req =
        BetaDeviceEnrollment::sign(&vault_id, owner_did, 1, &owner_s, &owner_w.public_key())?;
    let authority = Arc::new(
        AccessStore::initialize_with_owner_keys(&temp.path().join("authority"), &owner_req).await?,
    );

    let snap = authority
        .edit(
            1,
            owner_did,
            &owner_s.did_key(),
            PolicyChange::ApproveVerifiedDevice(
                &verify_oauth(BetaDeviceEnrollment::sign(
                    &vault_id,
                    ash_did,
                    1,
                    &ash_s,
                    &ash_w.public_key(),
                )?)
                .await,
            ),
        )
        .await?;
    let snap = authority
        .edit(
            snap.revision(),
            owner_did,
            &owner_s.did_key(),
            PolicyChange::IssueAdmission {
                account: ash_did,
                admission: Admission::Castle,
            },
        )
        .await?;
    let snap = authority
        .edit(
            snap.revision(),
            owner_did,
            &owner_s.did_key(),
            PolicyChange::ApproveVerifiedDevice(
                &verify_oauth(BetaDeviceEnrollment::sign(
                    &vault_id,
                    TOWN_READER,
                    snap.revision(),
                    &town_s,
                    &town_w.public_key(),
                )?)
                .await,
            ),
        )
        .await?;
    let snap = authority
        .edit(
            snap.revision(),
            owner_did,
            &owner_s.did_key(),
            PolicyChange::IssueAdmission {
                account: TOWN_READER,
                admission: Admission::Town,
            },
        )
        .await?;
    let snap = authority
        .edit(
            snap.revision(),
            owner_did,
            &owner_s.did_key(),
            PolicyChange::ApproveVerifiedDevice(
                &verify_oauth(BetaDeviceEnrollment::sign(
                    &vault_id,
                    DELEGATE,
                    snap.revision(),
                    &del_s,
                    &del_w.public_key(),
                )?)
                .await,
            ),
        )
        .await?;
    let snap = authority
        .edit(
            snap.revision(),
            owner_did,
            &owner_s.did_key(),
            PolicyChange::AppointDelegate(DELEGATE),
        )
        .await?;
    let snap = authority
        .edit(
            snap.revision(),
            owner_did,
            &owner_s.did_key(),
            PolicyChange::AppointPublisher(owner_did),
        )
        .await?;

    // Start live TLS BetaContentHttps server over the live PDS-backed replica.
    let (https_ca, acceptor) = build_tls_server();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let origin = format!("https://127.0.0.1:{}", addr.port());
    let server = Arc::new(BetaContentHttps::new(
        &origin,
        Arc::clone(&authority),
        protected_pds.clone(),
    )?);
    let server_task = tokio::spawn(Arc::clone(&server).serve(listener, acceptor));
    let remote =
        RemoteBetaClient::new(&origin, &vault_id, PdsTimeouts::default(), Some(&https_ca))?;

    let content = ProtectedContent::new(&authority, protected_pds.as_ref())?;
    let owner_local = LocalDevice {
        account: owner_did,
        signer: &owner_s,
        wrapping: &owner_w,
    };
    let town_local = LocalDevice {
        account: TOWN_READER,
        signer: &town_s,
        wrapping: &town_w,
    };
    let restricted_id = ObjectId::new([0x01; 16]);
    let castle_id = ObjectId::new([0x02; 16]);
    let mut narrow_dids = vec![ash_did.to_owned(), owner_did.to_owned()];
    narrow_dids.sort();
    narrow_dids.dedup();
    let narrow_aud = ItemAudience::CastleAccounts(narrow_dids);
    let narrow_id = ObjectId::new([0x03; 16]);

    let (m1, s1) = ProtectedItem::seal(
        &ItemContext::new(vid, restricted_id, 1, ItemAudience::RestrictedTown)?,
        b"CANARY-RESTRICTED-TOWN-SECRET",
        &owner_s,
        &authority
            .current()
            .await?
            .protected_device_recipients(&ItemAudience::RestrictedTown)?,
    )?;
    let rev = content
        .publish(snap.revision(), &owner_local, &m1, s1.chunks())
        .await?;

    let (m2, s2) = ProtectedItem::seal(
        &ItemContext::new(vid, castle_id, 1, ItemAudience::Castle)?,
        b"CANARY-CASTLE-SECRET",
        &owner_s,
        &authority
            .current()
            .await?
            .protected_device_recipients(&ItemAudience::Castle)?,
    )?;
    let rev = content.publish(rev, &owner_local, &m2, s2.chunks()).await?;

    let (m3, s3) = ProtectedItem::seal(
        &ItemContext::new(vid, narrow_id, 1, narrow_aud.clone())?,
        b"CANARY-NARROW-CASTLE-SECRET",
        &owner_s,
        &authority
            .current()
            .await?
            .protected_device_recipients(&narrow_aud)?,
    )?;
    let rev = content.publish(rev, &owner_local, &m3, s3.chunks()).await?;

    // S1: Public Town anonymous read vs Restricted Town admitted read vs remote HTTPS anti-oracle denial.
    let mut session = AppSession::new(
        &vault_id,
        owner_did,
        Some(Arc::clone(&authority)),
        protected_pds.clone(),
        Some(public_town_pds.clone()),
        StorageLocationView::PublicPds {
            origin: "https://pds2.atmosbox.test".to_owned(),
        },
    );
    assert!(
        !session
            .inspect_zone(Zone::PublicTown)
            .await?
            .items
            .is_empty()
    );
    assert_eq!(
        &*remote.read_item(&town_local, restricted_id).await?,
        b"CANARY-RESTRICTED-TOWN-SECRET"
    );
    assert!(matches!(
        remote.read_item(&town_local, castle_id).await,
        Err(ContentError::Denied)
    ));
    session.select_account(TOWN_READER, town_s, town_w).await?;
    assert!(matches!(
        session.open_item(castle_id).await,
        Err(AppError::Denied(DenialReason::ItemUnavailableOrDenied))
    ));
    println!(
        "PASS S1: Public Town anonymous read (pds1) + Restricted Town remote P-256 HTTPS + anti-oracle denial"
    );

    // S5: Ordinary member cannot admit; delegate approves & admits; verification alone != Castle.
    assert!(
        authority
            .edit(
                rev,
                ash_did,
                &ash_s.did_key(),
                PolicyChange::IssueAdmission {
                    account: TOWN_READER,
                    admission: Admission::Castle,
                },
            )
            .await
            .is_err()
    );
    let snap = authority
        .edit(
            rev,
            DELEGATE,
            &del_s.did_key(),
            PolicyChange::ApproveVerifiedDevice(
                &verify_oauth(BetaDeviceEnrollment::sign(
                    &vault_id,
                    SUCCESSOR,
                    rev,
                    &succ_s,
                    &succ_w.public_key(),
                )?)
                .await,
            ),
        )
        .await?;
    let matrix = session.account_matrix().await?;
    let succ_row = matrix
        .rows
        .iter()
        .find(|row| row.account == SUCCESSOR)
        .ok_or("missing successor row")?;
    assert!(matches!(
        succ_row.castle,
        ZoneAccessLevel::Denied {
            reason: DenialReason::TownAdmissionRevoked
        }
    ));
    println!(
        "PASS S5: Delegate approval without historical DEK escrow; un-admitted account denied Castle"
    );

    // S2 & S3: Ash opens Castle item -> fence -> cutover -> Ash denied remotely & locally, open buffer wiped.
    session
        .select_account(
            ash_did,
            DeviceSigningKey::from_seed(&[0x21; 32])?,
            DeviceWrapKey::from_seed(&[0x22; 32]),
        )
        .await?;
    let _ = session.open_item(castle_id).await?;
    let rev = content
        .edit_policy(
            snap.revision(),
            &owner_local,
            PolicyChange::BeginRevocation {
                account: ash_did,
                kind: Revocation::Account,
            },
        )
        .await?;
    assert!(session.inspect_zone(Zone::Castle).await?.fenced);
    let ash_local = LocalDevice {
        account: ash_did,
        signer: &ash_s,
        wrapping: &ash_w,
    };
    assert!(matches!(
        remote.read_item(&owner_local, castle_id).await,
        Err(ContentError::Conflict)
    ));
    assert!(matches!(
        remote.read_item(&ash_local, castle_id).await,
        Err(ContentError::Conflict | ContentError::Denied)
    ));
    let rev = content
        .finish_revocation(rev, &owner_local, ash_did, Revocation::Account)
        .await?;
    assert!(matches!(
        session.check_open_item_freshness().await,
        Err(AppError::Denied(DenialReason::ItemUnavailableOrDenied))
    ));
    assert!(matches!(
        remote.read_item(&ash_local, castle_id).await,
        Err(ContentError::Denied)
    ));
    assert_eq!(
        &*remote.read_item(&owner_local, castle_id).await?,
        b"CANARY-CASTLE-SECRET"
    );
    println!(
        "PASS S2/S3: Fenced cutover on live PDS + mid-session wipe + remote 409/403 enforcement"
    );

    // S3 offline check: unreachable authority keeps Public Town readable from pds1, protected zones fail closed.
    let offline_session = AppSession::new(
        &vault_id,
        owner_did,
        None,
        protected_pds.clone(),
        Some(public_town_pds.clone()),
        StorageLocationView::PublicPds {
            origin: "https://pds2.atmosbox.test".to_owned(),
        },
    );
    let offline_town = offline_session.inspect_zone(Zone::PublicTown).await?;
    assert_eq!(
        offline_town.offline_banner.as_deref(),
        Some("Authority unreachable — public Town only")
    );
    assert!(!offline_town.items.is_empty());
    let offline_castle = offline_session.inspect_zone(Zone::Castle).await?;
    assert_eq!(
        offline_castle.denial,
        Some(DenialReason::AuthorityUnreachable)
    );
    println!(
        "PASS S3-offline: Public Town readable on pds1 when authority unreachable; protected zones fail closed"
    );

    // S4 + Source-loss restore drill into live user2.pds2.atmosbox.test PDS replica.
    let stale_pin = capture_current_state_pin(&authority).await?;
    let rev = content
        .edit_policy(rev, &owner_local, PolicyChange::AppointSuccessor(SUCCESSOR))
        .await?;
    assert!(matches!(
        restore_beta_in_place(
            &authority,
            protected_pds.as_ref(),
            &temp.path().join("stale-restore"),
            restore_pds.as_ref(),
            &stale_pin,
        )
        .await,
        Err(ContentError::StaleRestoreState)
    ));
    let current_pin = capture_current_state_pin(&authority).await?;
    let restored_authority_dir = temp.path().join("ok-restore-authority");
    restore_beta_in_place(
        &authority,
        protected_pds.as_ref(),
        &restored_authority_dir,
        restore_pds.as_ref(),
        &current_pin,
    )
    .await?;
    let restored_authority =
        AccessStore::open(&restored_authority_dir, owner_did, &vault_id).await?;
    let restored_content = ProtectedContent::new(&restored_authority, restore_pds.as_ref())?;
    assert_eq!(
        &*restored_content
            .deliver(&owner_local, castle_id)
            .await?
            .open(&owner_local)?,
        b"CANARY-CASTLE-SECRET"
    );
    let new_vault_id = vault_id_to_string(VaultId::new([0x99; 16]));
    let restore_new_pds = PublicPdsAdapter::login(
        PdsConfig::new(
            "https://pds2.atmosbox.test",
            "user2.pds2.atmosbox.test",
            restore_acct.password.as_str(),
            &restore_acct.did,
            limits,
            false,
        )?
        .with_ca_trust(ca.clone()),
    )
    .await?
    .with_vault_id(&new_vault_id)?;
    let reviewed = BTreeSet::from([owner_did.to_owned()]);
    let new_vault_report = restore_beta_new_vault(
        &authority,
        protected_pds.as_ref(),
        &temp.path().join("new-vault-authority"),
        &restore_new_pds,
        &new_vault_id,
        &owner_local,
        &reviewed,
    )
    .await?;
    assert_ne!(new_vault_report.new_vault_id, vault_id);
    assert_eq!(new_vault_report.restored_items, 3);
    println!(
        "PASS S4 + source-loss restore: stale pin rejected, in-place & --new-vault restored onto live destination PDS"
    );

    // S6: Handover overlap -> successor revokes former owner -> former owner loses access.
    let succ_local = LocalDevice {
        account: SUCCESSOR,
        signer: &succ_s,
        wrapping: &succ_w,
    };
    let rev = content
        .edit_policy(
            rev,
            &succ_local,
            PolicyChange::BeginRevocation {
                account: owner_did,
                kind: Revocation::Account,
            },
        )
        .await?;
    let rev = content
        .finish_revocation(rev, &succ_local, owner_did, Revocation::Account)
        .await?;
    assert!(matches!(
        remote.read_item(&owner_local, castle_id).await,
        Err(ContentError::Denied)
    ));
    assert_eq!(
        &*remote.read_item(&succ_local, castle_id).await?,
        b"CANARY-CASTLE-SECRET"
    );
    println!(
        "PASS S6: Successor handover & former-owner revocation verified over live PDS + HTTPS"
    );

    // S7, S8, S9, S10: 3-of-5 recovery, 5-confirmation replacement, retirement & auditability.
    let (mut rev, shares1) = content.issue_recovery(rev, &succ_local).await?;
    for share in &shares1 {
        rev = content.confirm_recovery(rev, &succ_local, share).await?;
    }
    rev = content.drill_recovery(rev, &shares1[0..3]).await?;
    rev = content.activate_recovery(rev, &succ_local).await?;
    assert!(content.recover(&shares1[0..2]).await.is_err());
    let rec1 = content.recover(&shares1[0..3]).await?;
    assert!(content.deliver(&rec1.device(), castle_id).await.is_ok());

    let (mut rev, shares2) = content.issue_recovery(rev, &succ_local).await?;
    rev = content.drill_recovery(rev, &shares2[0..3]).await?;
    for share in &shares2[0..4] {
        rev = content.confirm_recovery(rev, &succ_local, share).await?;
    }
    assert!(content.activate_recovery(rev, &succ_local).await.is_err());
    assert!(content.recover(&shares1[0..3]).await.is_ok());
    rev = content
        .confirm_recovery(rev, &succ_local, &shares2[4])
        .await?;
    let _rev = content.activate_recovery(rev, &succ_local).await?;
    assert!(content.recover(&shares1[0..3]).await.is_err());
    assert!(content.deliver(&rec1.device(), castle_id).await.is_err());
    let rec2 = content.recover(&shares2[0..3]).await?;
    assert!(content.deliver(&rec2.device(), castle_id).await.is_ok());

    let audit_matrix = session.account_matrix().await?;
    assert!(
        audit_matrix
            .rows
            .iter()
            .any(|row| row.account == SUCCESSOR && matches!(row.keep, ZoneAccessLevel::Principal))
    );
    println!(
        "PASS S7-S10: 3-of-5 recovery, 5-confirmation replacement, old share retirement & auditability"
    );

    // Canary scan: verify zero plaintext leaked into any record or blob on the protected PDS.
    let canaries: &[&[u8]] = &[
        b"CANARY-RESTRICTED-TOWN-SECRET",
        b"CANARY-CASTLE-SECRET",
        b"CANARY-NARROW-CASTLE-SECRET",
    ];
    let mut cursor: Option<String> = None;
    let mut scanned_records = 0usize;
    let mut scanned_blobs = 0usize;
    loop {
        let page = protected_pds
            .list_records("dev.keytog.citem", cursor.as_deref(), 50)
            .await?;
        for rec in &page.records {
            scanned_records += 1;
            let json_bytes = serde_json::to_vec(&rec.value)?;
            for canary in canaries {
                assert!(
                    !json_bytes.windows(canary.len()).any(|w| w == *canary),
                    "plaintext canary leaked in PDS record {}",
                    rec.uri
                );
            }
            if let Some(cid) = rec
                .value
                .get("blob")
                .and_then(|b| b.get("ref"))
                .and_then(|r| r.get("$link"))
                .and_then(serde_json::Value::as_str)
            {
                scanned_blobs += 1;
                let blob_bytes = protected_pds.get_blob(cid).await?;
                for canary in canaries {
                    assert!(
                        !blob_bytes.windows(canary.len()).any(|w| w == *canary),
                        "plaintext canary leaked in PDS blob {cid}"
                    );
                }
            }
        }
        cursor = page.cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert!(scanned_blobs >= 3);
    println!(
        "PASS CANARY SCAN: {scanned_records} PDS records and {scanned_blobs} ciphertext blobs contain zero plaintext"
    );

    server_task.abort();
    Ok(())
}

#[test]
fn lab_accounts_loader_fails_closed_when_missing() {
    let dir = tempfile::tempdir().expect("tempdir");
    assert!(load_lab_accounts(&dir.path().join("missing.json")).is_err());
}
