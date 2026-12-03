//! Slice 2 TDD tests for compile-time `AuthorizedCommand` bindings, audience
//! previews, D3 revocation consequences, and 3-of-5 / 5-confirmation recovery.

use std::sync::Arc;

use keytog_app::commands::{
    ActivateRecoveryCommand, AuthorizedCommand, CancelRecoveryCommand, CommandAuth,
    ConfirmRecoveryShareCommand, DrillRecoveryCommand, FreshnessPolicy, IssueRecoveryCommand,
    PreviewBinding, PublishAudience, PublishItemCommand, RecoverQuorumCommand, RedactedBytes,
    RevocationScope, RevokeAccessCommand,
};
use keytog_app::{AppError, AppEvent, AppSession, DenialReason, StorageLocationView};
use keytog_atproto::beta_access_store::{AccessStore, PolicyChange};
use keytog_atproto::beta_enrollment_sessions::EnrollmentSessions;
use keytog_atproto::beta_identity::{EnrollmentOAuthRoute, EnrollmentResolver};
use keytog_atproto::oauth::VerifiedDeviceEnrollment;
use keytog_atproto::{MemoryAdapter, StorageAdapter};
use keytog_core::beta_access::{Admission, Permission, Zone};
use keytog_core::beta_enrollment::BetaDeviceEnrollment;
use keytog_core::castle::{DeviceSigningKey, DeviceWrapKey};
use keytog_core::container::ObjectId;
use serde_json::json;
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const RIVER_DID: &str = "did:plc:riverowneraaaaaaaaaaaaaa";
const ASH_DID: &str = "did:plc:ashmemberaaaaaaaaaaaaaaa";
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

#[test]
fn mutating_commands_declare_compile_time_authorization_contracts() {
    let dummy_binding = PreviewBinding {
        vault_id: VAULT_ID.to_owned(),
        acting_account: ASH_DID.to_owned(),
        acting_device: "did:key:zdummy".to_owned(),
        authority_revision: 1,
    };
    let pub_cmd = PublishItemCommand {
        audience: PublishAudience::Castle,
        plaintext: RedactedBytes::from(b"hi".to_vec()),
        acknowledged_preview: true,
        expected_binding: dummy_binding.clone(),
    };
    assert_eq!(
        pub_cmd.required_auth(),
        CommandAuth::Permission(Permission::Write(Zone::Castle))
    );
    assert_eq!(
        PublishItemCommand::FRESHNESS,
        FreshnessPolicy::RequireLiveAuthorityUnfenced
    );

    let rev_cmd = RevokeAccessCommand {
        target_account: ASH_DID.to_owned(),
        scope: RevocationScope::Account,
        acknowledged_consequences: true,
        expected_binding: dummy_binding,
    };
    assert_eq!(
        rev_cmd.required_auth(),
        CommandAuth::Permission(Permission::Administer)
    );
    assert_eq!(
        RevokeAccessCommand::FRESHNESS,
        FreshnessPolicy::RequireLiveAuthorityAllowFence
    );

    assert_eq!(
        IssueRecoveryCommand.required_auth(),
        CommandAuth::Permission(Permission::Administer)
    );
    assert_eq!(
        ActivateRecoveryCommand.required_auth(),
        CommandAuth::Permission(Permission::Administer)
    );
    assert_eq!(
        CancelRecoveryCommand.required_auth(),
        CommandAuth::Permission(Permission::Administer)
    );
    assert_eq!(
        DrillRecoveryCommand { shares: vec![] }.required_auth(),
        CommandAuth::RecoveryQuorum
    );
    assert_eq!(
        RecoverQuorumCommand { shares: vec![] }.required_auth(),
        CommandAuth::RecoveryQuorum
    );
}

#[tokio::test]
async fn slice2_publish_revoke_and_recovery_ceremonies_enforce_previews_and_auth() {
    let temp = TempDir::new().expect("temp");
    let auth_dir = temp.path().join("authority");
    let owner_signer = DeviceSigningKey::from_seed(&[0x11; 32]).expect("owner");
    let owner_wrap = DeviceWrapKey::from_seed(&[0x12; 32]);
    let owner_req = BetaDeviceEnrollment::sign(
        VAULT_ID,
        RIVER_DID,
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
    let ash_req =
        BetaDeviceEnrollment::sign(VAULT_ID, ASH_DID, 1, &ash_signer, &ash_wrap.public_key())
            .expect("ash req");
    let snap = authority
        .edit(
            1,
            RIVER_DID,
            &owner_signer.did_key(),
            PolicyChange::ApproveVerifiedDevice(verify_enrollment(ash_req).await),
        )
        .await
        .expect("approve ash");
    let _snap = authority
        .edit(
            snap.revision(),
            RIVER_DID,
            &owner_signer.did_key(),
            PolicyChange::IssueAdmission {
                account: ASH_DID,
                admission: Admission::Castle,
            },
        )
        .await
        .expect("admit ash");

    let public_town = Arc::new(
        MemoryAdapter::new(RIVER_DID)
            .expect("mem")
            .with_vault_id(VAULT_ID)
            .expect("vault"),
    );
    let replica = Arc::new(
        MemoryAdapter::new(RIVER_DID)
            .expect("mem")
            .with_vault_id(VAULT_ID)
            .expect("vault"),
    );
    let mut session = AppSession::new(
        VAULT_ID,
        RIVER_DID,
        Some(Arc::clone(&authority)),
        Arc::clone(&replica) as Arc<dyn StorageAdapter + Send + Sync>,
        Some(Arc::clone(&public_town) as Arc<dyn StorageAdapter + Send + Sync>),
        StorageLocationView::LocalReplica {
            path: "/tmp/slice2-replica".to_owned(),
        },
    );
    let mut rx = session.subscribe_events();

    // Select @ash (non-principal Castle member).
    session
        .select_account(ASH_DID, ash_signer, ash_wrap)
        .await
        .expect("select ash");
    let _ = rx.recv().await.expect("ev");

    // @ash cannot publish to Keep or revoke @river.
    let ash_castle_preview = session
        .preview_publish(&PublishAudience::Castle)
        .await
        .expect("ash castle preview");
    let keep_denied = session
        .execute(PublishItemCommand {
            audience: PublishAudience::Keep,
            plaintext: RedactedBytes::from(b"nope".to_vec()),
            acknowledged_preview: true,
            expected_binding: ash_castle_preview.binding.clone(),
        })
        .await
        .expect_err("keep denied");
    assert!(matches!(keep_denied, AppError::Denied(_)));

    let revoke_denied = session
        .execute(RevokeAccessCommand {
            target_account: RIVER_DID.to_owned(),
            scope: RevocationScope::Account,
            acknowledged_consequences: true,
            expected_binding: ash_castle_preview.binding,
        })
        .await
        .expect_err("revoke denied");
    assert!(matches!(revoke_denied, AppError::Denied(_)));

    // Switch to @river (principal).
    session
        .select_account(RIVER_DID, owner_signer, owner_wrap)
        .await
        .expect("select river");
    let _ = rx.recv().await.expect("ev");

    // Preview Castle narrow grant and require acknowledgement.
    let narrow = PublishAudience::CastleAccounts {
        accounts: vec![ASH_DID.to_owned(), RIVER_DID.to_owned()],
    };
    let preview = session.preview_publish(&narrow).await.expect("preview");
    assert_eq!(preview.audience_label, "Castle (narrow grant: 2 accounts)");
    assert!(!preview.is_public_plaintext);
    assert_eq!(preview.recipients.as_ref().map(Vec::len), Some(2));

    let unacked = session
        .execute(PublishItemCommand {
            audience: narrow.clone(),
            plaintext: RedactedBytes::from(b"slice2-castle-narrow-note".to_vec()),
            acknowledged_preview: false,
            expected_binding: preview.binding.clone(),
        })
        .await
        .expect_err("requires preview ack");
    assert!(matches!(unacked, AppError::Precondition(_)));

    let published = session
        .execute(PublishItemCommand {
            audience: narrow,
            plaintext: RedactedBytes::from(b"slice2-castle-narrow-note".to_vec()),
            acknowledged_preview: true,
            expected_binding: preview.binding,
        })
        .await
        .expect("publish castle narrow");
    assert_eq!(published.zone, "castle");
    assert!(matches!(
        rx.recv().await.expect("ev"),
        AppEvent::RevisionChanged { .. }
    ));

    // Verify published item opens cleanly.
    let id_bytes: [u8; 16] = data_encoding::HEXLOWER
        .decode(published.object_id.as_bytes())
        .expect("hex")
        .try_into()
        .expect("16");
    let (_, opened) = session
        .open_item(ObjectId::new(id_bytes))
        .await
        .expect("open published");
    assert_eq!(&*opened, b"slice2-castle-narrow-note");

    // Revocation preview shows D3 headline & requires acknowledgement.
    let rev_preview = session
        .preview_revocation(ASH_DID, RevocationScope::Account)
        .await
        .expect("rev preview");
    assert_eq!(
        rev_preview.headline,
        "Stops future access — does not erase historical copies"
    );
    assert!(!rev_preview.revokes_historical_copies);

    let rev_unacked = session
        .execute(RevokeAccessCommand {
            target_account: ASH_DID.to_owned(),
            scope: RevocationScope::Account,
            acknowledged_consequences: false,
            expected_binding: rev_preview.binding.clone(),
        })
        .await
        .expect_err("requires consequence ack");
    assert!(matches!(rev_unacked, AppError::Precondition(_)));

    let rev_res = session
        .execute(RevokeAccessCommand {
            target_account: ASH_DID.to_owned(),
            scope: RevocationScope::Account,
            acknowledged_consequences: true,
            expected_binding: rev_preview.binding,
        })
        .await
        .expect("revoke ash");
    assert_eq!(rev_res.target_account, ASH_DID);
    assert!(matches!(
        rx.recv().await.expect("ev"),
        AppEvent::RevisionChanged { .. }
    ));

    // Distinct 5-confirmation + 3-of-5 drill replacement ceremony.
    let issued = session
        .execute(IssueRecoveryCommand)
        .await
        .expect("issue 5 shares");
    assert_eq!(issued.generation, 1);
    assert_eq!(issued.shares.len(), 5);
    let _ = rx.recv().await.expect("ev");

    // Confirm all 5 shares.
    for share in &issued.shares {
        let status = session
            .execute(ConfirmRecoveryShareCommand {
                share: share.clone(),
            })
            .await
            .expect("confirm share");
        let _ = rx.recv().await.expect("ev");
        assert!(!status.can_activate);
    }

    // Drill with < 3 shares fails with InsufficientRecoveryShares.
    let bad_drill = session
        .execute(DrillRecoveryCommand {
            shares: issued.shares[..2].to_vec(),
        })
        .await
        .expect_err("2 shares insufficient");
    assert!(matches!(
        bad_drill,
        AppError::Denied(DenialReason::InsufficientRecoveryShares)
    ));

    // Drill with 3 shares succeeds.
    let drilled_status = session
        .execute(DrillRecoveryCommand {
            shares: issued.shares[..3].to_vec(),
        })
        .await
        .expect("drill 3 shares");
    assert!(drilled_status.drilled);
    assert!(drilled_status.can_activate);
    let _ = rx.recv().await.expect("ev");

    // Activate replacement set.
    let active_status = session
        .execute(ActivateRecoveryCommand)
        .await
        .expect("activate");
    assert_eq!(active_status.active_generation, Some(1));
    assert_eq!(active_status.pending_generation, None);
    let _ = rx.recv().await.expect("ev");

    // Distinct 3-of-5 account-free recovery unlocks principal identity.
    let bad_recover = session
        .execute(RecoverQuorumCommand {
            shares: issued.shares[..2].to_vec(),
        })
        .await
        .expect_err("2 shares insufficient");
    assert!(matches!(
        bad_recover,
        AppError::Denied(DenialReason::InsufficientRecoveryShares)
    ));

    let unlocked = session
        .execute(RecoverQuorumCommand {
            shares: issued.shares[..3].to_vec(),
        })
        .await
        .expect("recover 3 shares");
    assert!(!unlocked.recovered_identity.is_empty());
    assert!(unlocked.warning.contains("compromised device"));

    // Issue + cancel pending replacement set.
    let _ = session
        .execute(IssueRecoveryCommand)
        .await
        .expect("issue gen 2");
    let _ = rx.recv().await.expect("ev");
    let canceled = session
        .execute(CancelRecoveryCommand)
        .await
        .expect("cancel gen 2");
    assert_eq!(canceled.active_generation, Some(1));
    assert_eq!(canceled.pending_generation, None);
}

#[tokio::test]
async fn preview_binding_rejects_account_switch_revision_advance_and_mismatched_fence() {
    let dir = TempDir::new().expect("dir");
    let auth_dir = dir.path().join("authority");
    let owner_signer = DeviceSigningKey::from_seed(&[0x11; 32]).expect("owner");
    let owner_wrap = DeviceWrapKey::from_seed(&[0x12; 32]);
    let owner_req = BetaDeviceEnrollment::sign(
        VAULT_ID,
        RIVER_DID,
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
    let ash_req =
        BetaDeviceEnrollment::sign(VAULT_ID, ASH_DID, 1, &ash_signer, &ash_wrap.public_key())
            .expect("ash req");
    let snap = authority
        .edit(
            1,
            RIVER_DID,
            &owner_signer.did_key(),
            PolicyChange::ApproveVerifiedDevice(verify_enrollment(ash_req).await),
        )
        .await
        .expect("approve ash");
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
        .await
        .expect("admit ash");
    let rev = authority
        .edit(
            snap.revision(),
            RIVER_DID,
            &owner_signer.did_key(),
            PolicyChange::AppointPublisher(RIVER_DID),
        )
        .await
        .expect("appoint publisher")
        .revision();

    let protected = Arc::new(
        MemoryAdapter::new(RIVER_DID)
            .expect("mem")
            .with_vault_id(VAULT_ID)
            .expect("vault"),
    );
    let public_town = Arc::new(
        MemoryAdapter::new(RIVER_DID)
            .expect("mem")
            .with_vault_id(VAULT_ID)
            .expect("vault"),
    );

    let mut session = AppSession::new(
        VAULT_ID,
        RIVER_DID,
        Some(Arc::clone(&authority)),
        Arc::clone(&protected) as Arc<dyn StorageAdapter + Send + Sync>,
        Some(Arc::clone(&public_town) as Arc<dyn StorageAdapter + Send + Sync>),
        StorageLocationView::LocalReplica {
            path: "/tmp/replica".to_owned(),
        },
    );
    session
        .select_account(
            RIVER_DID,
            DeviceSigningKey::from_seed(&[0x11; 32]).expect("owner"),
            owner_wrap,
        )
        .await
        .expect("select river");

    // 1. Account switch invalidates preview binding.
    let river_preview = session
        .preview_publish(&PublishAudience::Castle)
        .await
        .expect("river preview");
    session
        .select_account(ASH_DID, ash_signer, ash_wrap)
        .await
        .expect("switch to ash");
    let switched_err = session
        .execute(PublishItemCommand {
            audience: PublishAudience::Castle,
            plaintext: RedactedBytes::from(b"stale-account".to_vec()),
            acknowledged_preview: true,
            expected_binding: river_preview.binding.clone(),
        })
        .await
        .expect_err("account switch must fail with StalePreview");
    assert!(matches!(switched_err, AppError::StalePreview(_)));

    // Switch back to RIVER_DID and preview PublicTown.
    session
        .select_account(
            RIVER_DID,
            DeviceSigningKey::from_seed(&[0x11; 32]).expect("owner"),
            DeviceWrapKey::from_seed(&[0x12; 32]),
        )
        .await
        .expect("select river again");
    let town_preview = session
        .preview_publish(&PublishAudience::PublicTown)
        .await
        .expect("town preview");

    // 2. Authority revision advance (e.g. BeginRevocation) invalidates both protected and PublicTown previews.
    let fenced_rev = authority
        .edit(
            rev,
            RIVER_DID,
            &owner_signer.did_key(),
            PolicyChange::BeginRevocation {
                account: ASH_DID,
                kind: keytog_core::beta_access::Revocation::Account,
            },
        )
        .await
        .expect("begin revocation")
        .revision();
    let town_stale = session
        .execute(PublishItemCommand {
            audience: PublishAudience::PublicTown,
            plaintext: RedactedBytes::from(b"stale-town".to_vec()),
            acknowledged_preview: true,
            expected_binding: town_preview.binding,
        })
        .await
        .expect_err("PublicTown must enforce authority revision binding");
    assert!(matches!(town_stale, AppError::StalePreview(_)));

    let castle_stale = session
        .execute(PublishItemCommand {
            audience: PublishAudience::Castle,
            plaintext: RedactedBytes::from(b"stale-rev".to_vec()),
            acknowledged_preview: true,
            expected_binding: river_preview.binding,
        })
        .await
        .expect_err("revision advance must fail with StalePreview");
    assert!(matches!(castle_stale, AppError::StalePreview(_)));

    // 3. Pre-existing pending revocation fence for (ASH_DID, Account) rejects mismatched scope/target.
    let mismatch_preview = session
        .preview_revocation(ASH_DID, RevocationScope::CastleOnly)
        .await
        .expect("mismatch preview");
    assert_eq!(mismatch_preview.binding.authority_revision, fenced_rev);
    let mismatch_err = session
        .execute(RevokeAccessCommand {
            target_account: ASH_DID.to_owned(),
            scope: RevocationScope::CastleOnly,
            acknowledged_consequences: true,
            expected_binding: mismatch_preview.binding,
        })
        .await
        .expect_err("mismatched pending revocation must fail with RevocationFenceActive");
    assert!(matches!(
        mismatch_err,
        AppError::Denied(DenialReason::RevocationFenceActive)
    ));
}
