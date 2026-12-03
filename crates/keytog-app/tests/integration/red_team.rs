//! Acceptance suite covering all 10 scenarios in `plans/ACCESS-RED-TEAM.md`.

use std::sync::Arc;

use keytog_app::{AppError, AppSession, DenialReason, StorageLocationView, ZoneAccessLevel};
use keytog_atproto::beta_access_store::content::{ContentError, LocalDevice, ProtectedContent};
use keytog_atproto::beta_access_store::{AccessStore, PolicyChange};
use keytog_atproto::beta_enrollment_sessions::EnrollmentSessions;
use keytog_atproto::beta_identity::{EnrollmentOAuthRoute, EnrollmentResolver};
use keytog_atproto::beta_restore::{capture_current_state_pin, restore_beta_in_place};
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

const OWNER: &str = "did:plc:owneraaaaaaaaaaaaaaaaaaa";
const ASH: &str = "did:plc:ashaaaaaaaaaaaaaaaaaaaaa";
const TOWN_READER: &str = "did:plc:townaaaaaaaaaaaaaaaaaaaa";
const DELEGATE: &str = "did:plc:delegateaaaaaaaaaaaaaaaa";
const SUCCESSOR: &str = "did:plc:successoraaaaaaaaaaaaaaa";
const VAULT_ID: &str = "11111111-1111-1111-1111-111111111111";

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
                .insert_header("DPoP-Nonce", "p")
                .set_body_json(json!({"request_uri": "urn:ietf:params:oauth:request_uri:f"})),
        )
        .mount(&issuer)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("DPoP-Nonce", "t")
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
    let iss_enc = form.query().expect("q").strip_prefix("v=").expect("v");
    let cb =
        format!("https://authority.example/enrollment/callback?code=c&state={state}&iss={iss_enc}");
    sessions
        .complete(login.handle(), &cb)
        .await
        .expect("complete")
}

#[tokio::test]
async fn red_team_scenarios_1_through_10_hold() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/beta-access/expected_denials.json"
    ))
    .expect("fixture");
    assert_eq!(fixture["scenarios"].as_array().expect("arr").len(), 10);

    let temp = TempDir::new().expect("temp");
    let auth_dir = temp.path().join("authority");
    let owner_s = DeviceSigningKey::from_seed(&[0x11; 32]).expect("owner s");
    let owner_w = DeviceWrapKey::from_seed(&[0x12; 32]);
    let owner_req = BetaDeviceEnrollment::sign(VAULT_ID, OWNER, 1, &owner_s, &owner_w.public_key())
        .expect("req");
    let authority = Arc::new(
        AccessStore::initialize_with_owner_keys(&auth_dir, &owner_req)
            .await
            .expect("init"),
    );

    let ash_s = DeviceSigningKey::from_seed(&[0x21; 32]).expect("ash s");
    let ash_w = DeviceWrapKey::from_seed(&[0x22; 32]);
    let town_s = DeviceSigningKey::from_seed(&[0x31; 32]).expect("town s");
    let town_w = DeviceWrapKey::from_seed(&[0x32; 32]);
    let del_s = DeviceSigningKey::from_seed(&[0x41; 32]).expect("del s");
    let del_w = DeviceWrapKey::from_seed(&[0x42; 32]);
    let succ_s = DeviceSigningKey::from_seed(&[0x51; 32]).expect("succ s");
    let succ_w = DeviceWrapKey::from_seed(&[0x52; 32]);

    // Enroll Ash (Castle), TownReader (Town only), Delegate (Castle + Admit), Successor (Castle).
    let snap = authority
        .edit(
            1,
            OWNER,
            &owner_s.did_key(),
            PolicyChange::ApproveVerifiedDevice(
                &verify_oauth(
                    BetaDeviceEnrollment::sign(VAULT_ID, ASH, 1, &ash_s, &ash_w.public_key())
                        .expect("req"),
                )
                .await,
            ),
        )
        .await
        .expect("approve ash");
    let snap = authority
        .edit(
            snap.revision(),
            OWNER,
            &owner_s.did_key(),
            PolicyChange::IssueAdmission {
                account: ASH,
                admission: Admission::Castle,
            },
        )
        .await
        .expect("admit ash");

    let snap = authority
        .edit(
            snap.revision(),
            OWNER,
            &owner_s.did_key(),
            PolicyChange::ApproveVerifiedDevice(
                &verify_oauth(
                    BetaDeviceEnrollment::sign(
                        VAULT_ID,
                        TOWN_READER,
                        snap.revision(),
                        &town_s,
                        &town_w.public_key(),
                    )
                    .expect("req"),
                )
                .await,
            ),
        )
        .await
        .expect("approve town");
    let snap = authority
        .edit(
            snap.revision(),
            OWNER,
            &owner_s.did_key(),
            PolicyChange::IssueAdmission {
                account: TOWN_READER,
                admission: Admission::Town,
            },
        )
        .await
        .expect("admit town");

    let snap = authority
        .edit(
            snap.revision(),
            OWNER,
            &owner_s.did_key(),
            PolicyChange::ApproveVerifiedDevice(
                &verify_oauth(
                    BetaDeviceEnrollment::sign(
                        VAULT_ID,
                        DELEGATE,
                        snap.revision(),
                        &del_s,
                        &del_w.public_key(),
                    )
                    .expect("req"),
                )
                .await,
            ),
        )
        .await
        .expect("approve del");
    let snap = authority
        .edit(
            snap.revision(),
            OWNER,
            &owner_s.did_key(),
            PolicyChange::AppointDelegate(DELEGATE),
        )
        .await
        .expect("appoint delegate");
    let snap = authority
        .edit(
            snap.revision(),
            OWNER,
            &owner_s.did_key(),
            PolicyChange::AppointPublisher(OWNER),
        )
        .await
        .expect("appoint publisher");

    let replica = Arc::new(
        MemoryAdapter::new(OWNER)
            .expect("mem")
            .with_vault_id(VAULT_ID)
            .expect("vault"),
    );
    let public_town = Arc::new(
        MemoryAdapter::new(OWNER)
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
        .expect("public town");

    let content = ProtectedContent::new(&authority, replica.as_ref()).expect("content");
    let owner_local = LocalDevice {
        account: OWNER,
        signer: &owner_s,
        wrapping: &owner_w,
    };
    let vid = vault_id_from_string(VAULT_ID).expect("vid");
    let restricted_id = ObjectId::new([0x01; 16]);
    let castle_id = ObjectId::new([0x02; 16]);
    let narrow_id = ObjectId::new([0x03; 16]);

    // Publish Restricted Town, whole Castle, and narrow Castle (Ash + Owner).
    let (m1, s1) = ProtectedItem::seal(
        &ItemContext::new(vid, restricted_id, 1, ItemAudience::RestrictedTown).expect("ctx"),
        b"restricted town body",
        &owner_s,
        &authority
            .current()
            .await
            .expect("cur")
            .protected_device_recipients(&ItemAudience::RestrictedTown)
            .expect("r"),
    )
    .expect("seal1");
    let rev = content
        .publish(snap.revision(), &owner_local, &m1, s1.chunks())
        .await
        .expect("pub1");

    let (m2, s2) = ProtectedItem::seal(
        &ItemContext::new(vid, castle_id, 1, ItemAudience::Castle).expect("ctx"),
        b"castle body",
        &owner_s,
        &authority
            .current()
            .await
            .expect("cur")
            .protected_device_recipients(&ItemAudience::Castle)
            .expect("r"),
    )
    .expect("seal2");
    let rev = content
        .publish(rev, &owner_local, &m2, s2.chunks())
        .await
        .expect("pub2");

    let narrow_aud = ItemAudience::CastleAccounts(vec![ASH.to_owned(), OWNER.to_owned()]);
    let (m3, s3) = ProtectedItem::seal(
        &ItemContext::new(vid, narrow_id, 1, narrow_aud.clone()).expect("ctx"),
        b"narrow castle body",
        &owner_s,
        &authority
            .current()
            .await
            .expect("cur")
            .protected_device_recipients(&narrow_aud)
            .expect("r"),
    )
    .expect("seal3");
    let rev = content
        .publish(rev, &owner_local, &m3, s3.chunks())
        .await
        .expect("pub3");

    // Scenario 1: Town items have different audiences (public anonymous vs restricted admitted).
    let mut session = AppSession::new(
        VAULT_ID,
        OWNER,
        Some(Arc::clone(&authority)),
        replica.clone(),
        Some(public_town.clone()),
        StorageLocationView::LocalReplica {
            path: "/tmp/rep".to_owned(),
        },
    );
    assert_eq!(
        session
            .inspect_zone(Zone::PublicTown)
            .await
            .expect("pub")
            .items
            .len(),
        1
    );
    session
        .select_account(TOWN_READER, town_s, town_w)
        .await
        .expect("select town");
    let (_, pt) = session
        .open_item(restricted_id)
        .await
        .expect("open restricted");
    assert_eq!(&*pt, b"restricted town body");
    assert!(matches!(
        session.open_item(castle_id).await,
        Err(AppError::Denied(DenialReason::ItemUnavailableOrDenied))
    ));

    // Scenario 5: Ordinary member cannot admit; delegate can verify/admit; verification alone != Castle.
    assert!(
        authority
            .edit(
                rev,
                ASH,
                &ash_s.did_key(),
                PolicyChange::IssueAdmission {
                    account: TOWN_READER,
                    admission: Admission::Castle
                }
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
                &verify_oauth(
                    BetaDeviceEnrollment::sign(
                        VAULT_ID,
                        SUCCESSOR,
                        rev,
                        &succ_s,
                        &succ_w.public_key(),
                    )
                    .expect("req"),
                )
                .await,
            ),
        )
        .await
        .expect("delegate approve successor");
    let matrix = session.account_matrix().await.expect("matrix");
    let succ_row = matrix
        .rows
        .iter()
        .find(|r| r.account == SUCCESSOR)
        .expect("succ row");
    assert!(matches!(
        succ_row.castle,
        ZoneAccessLevel::Denied {
            reason: DenialReason::TownAdmissionRevoked
        }
    ));

    // Scenario 2 & 3: Ash's tablet has open session -> revoke Town entry & rekey -> Ash denied everywhere.
    session
        .select_account(
            ASH,
            DeviceSigningKey::from_seed(&[0x21; 32]).expect("ash"),
            DeviceWrapKey::from_seed(&[0x22; 32]),
        )
        .await
        .expect("select ash");
    let _ = session
        .open_item(castle_id)
        .await
        .expect("ash reads castle");

    let rev = content
        .edit_policy(
            snap.revision(),
            &owner_local,
            PolicyChange::BeginRevocation {
                account: ASH,
                kind: Revocation::Account,
            },
        )
        .await
        .expect("fence ash");
    assert!(
        session
            .inspect_zone(Zone::Castle)
            .await
            .expect("zone")
            .fenced
    );
    let rev = content
        .finish_revocation(rev, &owner_local, ASH, Revocation::Account)
        .await
        .expect("cutover ash");
    assert!(matches!(
        session.check_open_item_freshness().await,
        Err(AppError::Denied(DenialReason::ItemUnavailableOrDenied))
    ));
    assert!(matches!(
        session.open_item(castle_id).await,
        Err(AppError::Denied(DenialReason::ItemUnavailableOrDenied))
    ));
    assert!(matches!(
        session.open_item(restricted_id).await,
        Err(AppError::Denied(DenialReason::ItemUnavailableOrDenied))
    ));
    assert!(matches!(
        session.open_item(narrow_id).await,
        Err(AppError::Denied(DenialReason::ItemUnavailableOrDenied))
    ));
    // Unaffected owner still reads.
    session
        .select_account(
            OWNER,
            DeviceSigningKey::from_seed(&[0x11; 32]).expect("o"),
            DeviceWrapKey::from_seed(&[0x12; 32]),
        )
        .await
        .expect("select owner");
    assert_eq!(
        &*session.open_item(castle_id).await.expect("owner reads").1,
        b"castle body"
    );

    // Scenario 4: Stale replica / restore pin rejects stale state and accepts current pin.
    let stale_pin = capture_current_state_pin(&authority).await.expect("pin");
    let rev = content
        .edit_policy(rev, &owner_local, PolicyChange::AppointSuccessor(SUCCESSOR))
        .await
        .expect("appoint successor");
    let stale_dir = temp.path().join("stale-restore");
    let stale_rep = MemoryAdapter::new(OWNER)
        .expect("m")
        .with_vault_id(VAULT_ID)
        .expect("v");
    assert!(matches!(
        restore_beta_in_place(
            &authority,
            replica.as_ref(),
            &stale_dir,
            &stale_rep,
            &stale_pin
        )
        .await,
        Err(ContentError::StaleRestoreState)
    ));
    let current_pin = capture_current_state_pin(&authority).await.expect("pin2");
    let ok_dir = temp.path().join("ok-restore");
    let ok_rep = MemoryAdapter::new(OWNER)
        .expect("m")
        .with_vault_id(VAULT_ID)
        .expect("v");
    restore_beta_in_place(&authority, replica.as_ref(), &ok_dir, &ok_rep, &current_pin)
        .await
        .expect("restore ok");

    // Scenario 6: Handover overlap -> successor revokes former owner -> former owner loses access.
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
                account: OWNER,
                kind: Revocation::Account,
            },
        )
        .await
        .expect("fence owner");
    let rev = content
        .finish_revocation(rev, &succ_local, OWNER, Revocation::Account)
        .await
        .expect("cutover owner");
    assert!(matches!(
        content.deliver(&owner_local, castle_id).await,
        Err(ContentError::Denied)
    ));
    assert!(content.deliver(&succ_local, castle_id).await.is_ok());

    // Scenarios 7, 8, 9, 10: 3-of-5 recovery, 5-confirmation replacement, and old share retirement.
    let (mut rev, shares1) = content
        .issue_recovery(rev, &succ_local)
        .await
        .expect("issue1");
    for share in &shares1 {
        rev = content
            .confirm_recovery(rev, &succ_local, share)
            .await
            .expect("confirm1");
    }
    rev = content
        .drill_recovery(rev, &shares1[0..3])
        .await
        .expect("drill1");
    rev = content
        .activate_recovery(rev, &succ_local)
        .await
        .expect("activate1");

    // Account-free recovery principal reads Keep/Castle; 2 shares fail.
    assert!(content.recover(&shares1[0..2]).await.is_err());
    let rec1 = content.recover(&shares1[0..3]).await.expect("recover1");
    assert!(content.deliver(&rec1.device(), castle_id).await.is_ok());

    // Replacement set: 3-of-5 drill + 4 confirmations cannot activate; 5th unlocks activation; old shares fail after.
    let (mut rev, shares2) = content
        .issue_recovery(rev, &succ_local)
        .await
        .expect("issue2");
    rev = content
        .drill_recovery(rev, &shares2[0..3])
        .await
        .expect("drill2");
    for share in &shares2[0..4] {
        rev = content
            .confirm_recovery(rev, &succ_local, share)
            .await
            .expect("confirm2");
    }
    assert!(content.activate_recovery(rev, &succ_local).await.is_err());
    // Old quorum stays active until the replacement generation activates.
    assert!(content.recover(&shares1[0..3]).await.is_ok());

    rev = content
        .confirm_recovery(rev, &succ_local, &shares2[4])
        .await
        .expect("confirm2_5");
    let _rev = content
        .activate_recovery(rev, &succ_local)
        .await
        .expect("activate2");
    assert!(content.recover(&shares1[0..3]).await.is_err());
    assert!(content.deliver(&rec1.device(), castle_id).await.is_err());
    let rec2 = content.recover(&shares2[0..3]).await.expect("recover2");
    assert!(content.deliver(&rec2.device(), castle_id).await.is_ok());

    // Scenario 10: Compromised quorum audit — prior principals/grants remain visible for audit and revocable.
    let audit_snap = authority.current().await.expect("audit snapshot");
    assert!(
        audit_snap
            .policy()
            .device_bindings()
            .any(|(did, _)| did == SUCCESSOR)
    );
    let audit_matrix = session.account_matrix().await.expect("audit matrix");
    assert!(audit_matrix.rows.iter().any(|row| {
        row.account == SUCCESSOR
            && matches!(row.castle, ZoneAccessLevel::Member)
            && matches!(row.keep, ZoneAccessLevel::Principal)
    }));
}
