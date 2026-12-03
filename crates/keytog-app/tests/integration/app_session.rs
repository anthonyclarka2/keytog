//! Tests for `keytog-app` shared boundary, single-active-session zeroization,
//! anti-oracle denials, and offline Public Town behavior.

use std::sync::Arc;

use keytog_app::{
    AppError, AppEvent, AppSession, DenialReason, DeviceKeyProvider, StorageLocationView,
    ZoneAccessLevel,
};
use keytog_atproto::beta_access_store::content::ProtectedContent;
use keytog_atproto::beta_access_store::{AccessStore, PolicyChange};
use keytog_atproto::beta_enrollment_sessions::EnrollmentSessions;
use keytog_atproto::beta_identity::{EnrollmentOAuthRoute, EnrollmentResolver};
use keytog_atproto::oauth::VerifiedDeviceEnrollment;
use keytog_atproto::{MemoryAdapter, StorageAdapter};
use keytog_core::beta_access::{Admission, Revocation, Zone};
use keytog_core::beta_enrollment::BetaDeviceEnrollment;
use keytog_core::beta_item::{ItemAudience, ItemContext, ProtectedItem};
use keytog_core::castle::{DeviceSigningKey, DeviceWrapKey};
use keytog_core::container::ObjectId;
use keytog_core::town::vault_id_from_string;
use serde_json::json;
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const OWNER_DID: &str = "did:plc:owneraaaaaaaaaaaaaaaaaaa";
const MEMBER_DID: &str = "did:plc:memberaaaaaaaaaaaaaaaaaa";
const TOWN_DID: &str = "did:plc:townaaaaaaaaaaaaaaaaaaaa";
const OUTSIDER_DID: &str = "did:plc:outsideraaaaaaaaaaaaaaaa";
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
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": pds.uri()
            }]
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
async fn app_session_enforces_matrix_switching_anti_oracle_and_mid_session_revocation() {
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

    let town_signer = DeviceSigningKey::from_seed(&[0x31; 32]).expect("town");
    let town_wrap = DeviceWrapKey::from_seed(&[0x32; 32]);
    let town_req = BetaDeviceEnrollment::sign(
        VAULT_ID,
        TOWN_DID,
        snap.revision(),
        &town_signer,
        &town_wrap.public_key(),
    )
    .expect("town req");
    let snap = authority
        .edit(
            snap.revision(),
            OWNER_DID,
            &owner_signer.did_key(),
            PolicyChange::ApproveVerifiedDevice(verify_enrollment(town_req).await),
        )
        .await
        .expect("approve town");
    let snap = authority
        .edit(
            snap.revision(),
            OWNER_DID,
            &owner_signer.did_key(),
            PolicyChange::IssueAdmission {
                account: TOWN_DID,
                admission: Admission::Town,
            },
        )
        .await
        .expect("admit town");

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
    let obj_id = ObjectId::new([0x55; 16]);
    let ctx = ItemContext::new(
        vault_id_from_string(VAULT_ID).expect("vid"),
        obj_id,
        1,
        ItemAudience::CastleAccounts(vec![MEMBER_DID.to_owned(), OWNER_DID.to_owned()]),
    )
    .expect("ctx");
    let recipients = authority
        .current()
        .await
        .expect("cur")
        .protected_device_recipients(ctx.audience())
        .expect("recips");
    let (manifest, sealed) =
        ProtectedItem::seal(&ctx, b"secret for castle", &owner_signer, &recipients).expect("seal");
    let rev = content
        .publish(snap.revision(), &owner_local, &manifest, sealed.chunks())
        .await
        .expect("publish");

    let mut session = AppSession::new(
        VAULT_ID,
        OWNER_DID,
        Some(Arc::clone(&authority)),
        replica.clone(),
        None,
        StorageLocationView::LocalReplica {
            path: "/tmp/replica".to_owned(),
        },
    );
    let mut rx = session.subscribe_events();

    let matrix = session.account_matrix().await.expect("matrix");
    assert!(matrix.authority_reachable);
    let town_row = matrix
        .rows
        .iter()
        .find(|r| r.account == TOWN_DID)
        .expect("town row");
    assert_eq!(town_row.town_restricted, ZoneAccessLevel::Admitted);
    assert_eq!(
        town_row.castle,
        ZoneAccessLevel::Denied {
            reason: DenialReason::MissingCastleKey
        }
    );

    // Wrong account for device is rejected.
    let err = session
        .select_account(
            OUTSIDER_DID,
            DeviceSigningKey::from_seed(&[0x21; 32]).expect("member"),
            DeviceWrapKey::from_seed(&[0x22; 32]),
        )
        .await
        .expect_err("wrong account");
    assert!(matches!(
        err,
        AppError::Denied(DenialReason::WrongAccountForDevice)
    ));
    let _ = rx.recv().await.expect("event");

    // Select member, open item, then switch to town-only account -> clears open item.
    session
        .select_account(MEMBER_DID, member_signer, member_wrap)
        .await
        .expect("select member");
    assert!(matches!(
        rx.recv().await.expect("ev"),
        AppEvent::SessionSwitched { account: Some(_) }
    ));
    let (detail, plaintext) = session.open_item(obj_id).await.expect("open");
    assert_eq!(&*plaintext, b"secret for castle");
    assert_eq!(detail.readers.as_ref().expect("readers").len(), 2);

    // Town-only account gets MissingCastleKey on Castle zone and uniform ItemUnavailableOrDenied on item.
    session
        .select_account(TOWN_DID, town_signer, town_wrap)
        .await
        .expect("select town");
    let _ = rx.recv().await.expect("ev");
    let castle_view = session.inspect_zone(Zone::Castle).await.expect("castle");
    assert_eq!(castle_view.denial, Some(DenialReason::MissingCastleKey));
    let err_unauth = session.open_item(obj_id).await.expect_err("unauth");
    let err_missing = session
        .open_item(ObjectId::new([0x99; 16]))
        .await
        .expect_err("missing");
    assert!(matches!(
        err_unauth,
        AppError::Denied(DenialReason::ItemUnavailableOrDenied)
    ));
    assert!(matches!(
        err_missing,
        AppError::Denied(DenialReason::ItemUnavailableOrDenied)
    ));

    // Re-select member, open item, then revoke member mid-session -> freshness check wipes & emits SessionRevoked.
    let member_signer2 = DeviceSigningKey::from_seed(&[0x21; 32]).expect("member");
    let member_wrap2 = DeviceWrapKey::from_seed(&[0x22; 32]);
    session
        .select_account(MEMBER_DID, member_signer2, member_wrap2)
        .await
        .expect("select member2");
    let _ = rx.recv().await.expect("ev");
    let _ = session.open_item(obj_id).await.expect("open2");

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
    let revoked_err = session
        .check_open_item_freshness()
        .await
        .expect_err("revoked");
    assert!(matches!(
        revoked_err,
        AppError::Denied(DenialReason::ItemUnavailableOrDenied)
    ));
    assert!(matches!(
        rx.recv().await.expect("ev"),
        AppEvent::SessionRevoked {
            reason: DenialReason::ItemUnavailableOrDenied
        }
    ));
}

#[tokio::test]
async fn unreachable_authority_leaves_public_town_readable_and_fails_closed_on_protected_zones() {
    let public_town = Arc::new(
        MemoryAdapter::new(OWNER_DID)
            .expect("mem")
            .with_vault_id(VAULT_ID)
            .expect("vault"),
    );
    public_town
        .create_record(
            "dev.keytog.townEntry",
            "000000000001",
            &json!({"$type": "dev.keytog.townEntry", "seq": 1}),
        )
        .await
        .expect("create town entry");
    let protected = Arc::new(
        MemoryAdapter::new(OWNER_DID)
            .expect("mem")
            .with_vault_id(VAULT_ID)
            .expect("vault"),
    );

    let mut session = AppSession::new(
        VAULT_ID,
        OWNER_DID,
        None,
        protected,
        Some(public_town),
        StorageLocationView::PublicPds {
            origin: "https://pds.example".to_owned(),
        },
    );

    let matrix = session.account_matrix().await.expect("matrix");
    assert!(!matrix.authority_reachable);
    assert_eq!(
        matrix.offline_banner.as_deref(),
        Some("Authority unreachable — public Town only")
    );

    let town_view = session
        .inspect_zone(Zone::PublicTown)
        .await
        .expect("public town");
    assert_eq!(town_view.denial, None);
    assert_eq!(town_view.items.len(), 1);

    let castle_view = session.inspect_zone(Zone::Castle).await.expect("castle");
    assert_eq!(castle_view.denial, Some(DenialReason::AuthorityUnreachable));
    assert!(castle_view.items.is_empty());

    let err = session
        .open_item(ObjectId::new([0x11; 16]))
        .await
        .expect_err("offline open");
    assert!(matches!(
        err,
        AppError::Denied(DenialReason::AuthorityUnreachable)
    ));
}

struct SeedDeviceProvider {
    entries: Vec<(String, [u8; 32], [u8; 32])>,
}

impl DeviceKeyProvider for SeedDeviceProvider {
    fn load_device_keys(
        &self,
        account: &str,
    ) -> Result<Option<(DeviceSigningKey, DeviceWrapKey)>, AppError> {
        for (acct, s_seed, w_seed) in &self.entries {
            if acct == account {
                let signer = DeviceSigningKey::from_seed(s_seed)
                    .map_err(|_| AppError::Denied(DenialReason::UnverifiedAccount))?;
                let wrap = DeviceWrapKey::from_seed(w_seed);
                return Ok(Some((signer, wrap)));
            }
        }
        Ok(None)
    }
}

#[test]
fn denial_reason_explanations_are_non_empty_and_uniform_for_items() {
    let all = [
        DenialReason::UnverifiedAccount,
        DenialReason::MissingCastleKey,
        DenialReason::TownAdmissionRevoked,
        DenialReason::AuthorityUnreachable,
        DenialReason::RevocationFenceActive,
        DenialReason::InsufficientRecoveryShares,
        DenialReason::WrongAccountForDevice,
        DenialReason::AlphaVaultUnsupported,
        DenialReason::ItemUnavailableOrDenied,
    ];
    for reason in all {
        assert!(!reason.explanation().is_empty());
    }
    let item_msg = DenialReason::ItemUnavailableOrDenied.explanation();
    assert!(!item_msg.contains("exists"));
    assert!(!item_msg.contains("missing"));
}

#[tokio::test]
async fn select_registered_account_and_open_public_town_item() {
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
            &json!({"$type": "dev.keytog.townEntry", "seq": 1, "note": "public hello"}),
        )
        .await
        .expect("create town entry");

    let protected = Arc::new(
        MemoryAdapter::new(OWNER_DID)
            .expect("mem")
            .with_vault_id(VAULT_ID)
            .expect("vault"),
    );

    let provider = Arc::new(SeedDeviceProvider {
        entries: vec![
            (OWNER_DID.to_owned(), [0x11; 32], [0x12; 32]),
            (MEMBER_DID.to_owned(), [0x21; 32], [0x22; 32]),
            // Mismatched keys for OUTSIDER_DID (actually member's keys).
            (OUTSIDER_DID.to_owned(), [0x21; 32], [0x22; 32]),
        ],
    });

    let mut session = AppSession::new(
        VAULT_ID,
        OWNER_DID,
        Some(Arc::clone(&authority)),
        Arc::clone(&protected) as Arc<dyn StorageAdapter + Send + Sync>,
        Some(Arc::clone(&public_town) as Arc<dyn StorageAdapter + Send + Sync>),
        StorageLocationView::LocalReplica {
            path: "/tmp/replica".to_owned(),
        },
    )
    .with_device_provider(provider);
    let mut rx = session.subscribe_events();

    session
        .select_registered_account(MEMBER_DID)
        .await
        .expect("select member via provider");
    assert_eq!(session.selected_account(), Some(MEMBER_DID));
    assert!(matches!(
        rx.recv().await.expect("ev"),
        AppEvent::SessionSwitched { account: Some(ref acct) } if acct == MEMBER_DID
    ));

    session
        .select_registered_account(OWNER_DID)
        .await
        .expect("switch to owner via provider");
    assert_eq!(session.selected_account(), Some(OWNER_DID));
    assert!(matches!(
        rx.recv().await.expect("ev"),
        AppEvent::SessionSwitched { account: Some(ref acct) } if acct == OWNER_DID
    ));

    let err = session
        .select_registered_account("did:plc:unknownaaaaaaaaaaaaaaaaa")
        .await
        .expect_err("unknown account");
    assert!(matches!(
        err,
        AppError::Denied(DenialReason::UnverifiedAccount)
    ));
    assert_eq!(session.selected_account(), None);
    assert!(matches!(
        rx.recv().await.expect("ev"),
        AppEvent::SessionSwitched { account: None }
    ));

    let err_wrong = session
        .select_registered_account(OUTSIDER_DID)
        .await
        .expect_err("wrong device");
    assert!(matches!(
        err_wrong,
        AppError::Denied(DenialReason::WrongAccountForDevice)
    ));

    // Open Public Town entry online.
    let (detail, bytes) = session
        .open_public_town_item(&created.cid)
        .await
        .expect("open public town item");
    assert_eq!(detail.object_id, created.cid);
    assert_eq!(detail.zone, "publicTown");
    assert_eq!(detail.audience_label, "Public (anyone)");
    assert_eq!(detail.readers, None);
    assert!(
        std::str::from_utf8(&bytes)
            .expect("utf8")
            .contains("public hello")
    );

    // Missing Public Town entry returns uniform ItemUnavailableOrDenied.
    let missing_err = session
        .open_public_town_item("bafyreimissing")
        .await
        .expect_err("missing public town item");
    assert!(matches!(
        missing_err,
        AppError::Denied(DenialReason::ItemUnavailableOrDenied)
    ));

    // Public Town entry also opens when authority is unreachable (offline).
    let mut offline_session = AppSession::new(
        VAULT_ID,
        OWNER_DID,
        None,
        protected,
        Some(public_town),
        StorageLocationView::LocalReplica {
            path: "/tmp/replica".to_owned(),
        },
    );
    let (offline_detail, _) = offline_session
        .open_public_town_item(&created.cid)
        .await
        .expect("open public town offline");
    assert_eq!(offline_detail.object_id, created.cid);
}

#[tokio::test]
async fn unauthorized_caller_in_fenced_zone_gets_item_unavailable_not_fence_oracle() {
    let dir = TempDir::new().expect("dir");
    let auth_dir = dir.path().join("authority");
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

    let town_signer = DeviceSigningKey::from_seed(&[0x31; 32]).expect("town");
    let town_wrap = DeviceWrapKey::from_seed(&[0x32; 32]);
    let town_req = BetaDeviceEnrollment::sign(
        VAULT_ID,
        TOWN_DID,
        snap.revision(),
        &town_signer,
        &town_wrap.public_key(),
    )
    .expect("town req");
    let snap = authority
        .edit(
            snap.revision(),
            OWNER_DID,
            &owner_signer.did_key(),
            PolicyChange::ApproveVerifiedDevice(verify_enrollment(town_req).await),
        )
        .await
        .expect("approve town");
    let snap = authority
        .edit(
            snap.revision(),
            OWNER_DID,
            &owner_signer.did_key(),
            PolicyChange::IssueAdmission {
                account: TOWN_DID,
                admission: Admission::Town,
            },
        )
        .await
        .expect("admit town");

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
    let obj_id = ObjectId::new([0x71; 16]);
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
    let (manifest, sealed) =
        ProtectedItem::seal(&ctx, b"castle secret", &owner_signer, &recipients).expect("seal");
    let rev = content
        .publish(snap.revision(), &owner_local, &manifest, sealed.chunks())
        .await
        .expect("publish");

    // Fence Castle by starting a revocation for MEMBER_DID.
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

    // Unauthorized Town member must receive uniform ItemUnavailableOrDenied, not RevocationFenceActive.
    let mut town_session = AppSession::new(
        VAULT_ID,
        OWNER_DID,
        Some(Arc::clone(&authority)),
        Arc::clone(&replica) as Arc<dyn StorageAdapter + Send + Sync>,
        None,
        StorageLocationView::LocalReplica {
            path: "/tmp/replica".to_owned(),
        },
    );
    town_session
        .select_account(TOWN_DID, town_signer, town_wrap)
        .await
        .expect("select town");
    let town_err = town_session
        .open_item(obj_id)
        .await
        .expect_err("town denied");
    assert!(
        matches!(
            town_err,
            AppError::Denied(DenialReason::ItemUnavailableOrDenied)
        ),
        "expected ItemUnavailableOrDenied for unauthorized caller, got {town_err:?}"
    );

    // Authorized owner in the fenced zone still receives RevocationFenceActive.
    let mut owner_session = AppSession::new(
        VAULT_ID,
        OWNER_DID,
        Some(Arc::clone(&authority)),
        Arc::clone(&replica) as Arc<dyn StorageAdapter + Send + Sync>,
        None,
        StorageLocationView::LocalReplica {
            path: "/tmp/replica".to_owned(),
        },
    );
    owner_session
        .select_account(OWNER_DID, owner_signer, owner_wrap)
        .await
        .expect("select owner");
    let owner_err = owner_session
        .open_item(obj_id)
        .await
        .expect_err("owner fenced");
    assert!(
        matches!(
            owner_err,
            AppError::Denied(DenialReason::RevocationFenceActive)
        ),
        "expected RevocationFenceActive for authorized caller, got {owner_err:?}"
    );
}

#[tokio::test]
async fn narrow_grant_denial_wipes_open_item_even_when_caller_remains_castle_member() {
    let dir = TempDir::new().expect("dir");
    let auth_dir = dir.path().join("authority");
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
    let obj_id = ObjectId::new([0x72; 16]);
    let ctx_v1 = ItemContext::new(
        vault_id_from_string(VAULT_ID).expect("vid"),
        obj_id,
        1,
        ItemAudience::CastleAccounts(vec![MEMBER_DID.to_owned(), OWNER_DID.to_owned()]),
    )
    .expect("ctx v1");
    let recips_v1 = authority
        .current()
        .await
        .expect("cur")
        .protected_device_recipients(ctx_v1.audience())
        .expect("recips v1");
    let (manifest_v1, sealed_v1) =
        ProtectedItem::seal(&ctx_v1, b"narrow v1", &owner_signer, &recips_v1).expect("seal v1");
    let rev = content
        .publish(
            snap.revision(),
            &owner_local,
            &manifest_v1,
            sealed_v1.chunks(),
        )
        .await
        .expect("publish v1");

    let mut member_session = AppSession::new(
        VAULT_ID,
        OWNER_DID,
        Some(Arc::clone(&authority)),
        Arc::clone(&replica) as Arc<dyn StorageAdapter + Send + Sync>,
        None,
        StorageLocationView::LocalReplica {
            path: "/tmp/replica".to_owned(),
        },
    );
    let mut rx = member_session.subscribe_events();
    member_session
        .select_account(MEMBER_DID, member_signer, member_wrap)
        .await
        .expect("select member");
    let _ = rx.recv().await.expect("switched event");

    let (_, pt) = member_session.open_item(obj_id).await.expect("open v1");
    assert_eq!(&*pt, b"narrow v1");

    // Narrow the item grant to OWNER_DID only, while MEMBER_DID remains a Castle member.
    let ctx_v2 = ItemContext::new(
        vault_id_from_string(VAULT_ID).expect("vid"),
        obj_id,
        2,
        ItemAudience::CastleAccounts(vec![OWNER_DID.to_owned()]),
    )
    .expect("ctx v2");
    let recips_v2 = authority
        .current()
        .await
        .expect("cur")
        .protected_device_recipients(ctx_v2.audience())
        .expect("recips v2");
    let (manifest_v2, sealed_v2) =
        ProtectedItem::seal(&ctx_v2, b"narrow v2", &owner_signer, &recips_v2).expect("seal v2");
    content
        .publish(rev, &owner_local, &manifest_v2, sealed_v2.chunks())
        .await
        .expect("publish v2");

    let err = member_session
        .check_open_item_freshness()
        .await
        .expect_err("narrowed item must deny");
    assert!(matches!(
        err,
        AppError::Denied(DenialReason::ItemUnavailableOrDenied)
    ));
    let ev = rx.recv().await.expect("session revoked event");
    assert!(
        matches!(
            ev,
            AppEvent::SessionRevoked {
                reason: DenialReason::ItemUnavailableOrDenied
            }
        ),
        "expected SessionRevoked event, got {ev:?}"
    );
    // Open buffer was wiped, so a subsequent freshness check is a no-op Ok(()).
    member_session
        .check_open_item_freshness()
        .await
        .expect("open buffer wiped");
}
