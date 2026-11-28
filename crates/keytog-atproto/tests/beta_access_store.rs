//! Durable beta access policy through the authority's local store.

use keytog_atproto::beta_access_store::{AccessStore, AccessStoreError, PolicyChange};
use keytog_core::beta_access::{AccessError, Admission, Permission, Revocation, Zone};
use tempfile::tempdir;

const OWNER: &str = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";
const ASH: &str = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
const APPROVE: PolicyChange<'static> = PolicyChange::ApproveDevice {
    account: ASH,
    device: "ash-device",
};
const ADMIT: PolicyChange<'static> = PolicyChange::IssueAdmission {
    account: ASH,
    admission: Admission::Castle,
};
const REVOKE: PolicyChange<'static> = PolicyChange::BeginRevocation {
    account: ASH,
    kind: Revocation::Account,
};

#[tokio::test]
async fn fencing_survives_restart_and_stale_edits_fail() {
    let parent = tempdir().unwrap();
    let path = parent.path().join("authority");
    let store = AccessStore::initialize(&path, OWNER, "beta-test-vault", "owner-device")
        .await
        .unwrap();
    let initial = store.current().await.unwrap();
    let approved = store
        .edit(initial.revision(), OWNER, "owner-device", APPROVE)
        .await
        .unwrap();
    let admitted = store
        .edit(approved.revision(), OWNER, "owner-device", ADMIT)
        .await
        .unwrap();
    let fenced = store
        .edit(admitted.revision(), OWNER, "owner-device", REVOKE)
        .await
        .unwrap();
    drop(store);

    let store = AccessStore::open(&path, OWNER, "beta-test-vault")
        .await
        .unwrap();
    let restarted = store.current().await.unwrap();
    assert_eq!(restarted.revision(), fenced.revision());
    assert!(restarted.policy().pending_revocation().is_some());
    assert!(
        !restarted
            .policy()
            .allows(OWNER, "owner-device", Permission::Read(Zone::Castle))
    );

    let stale = store
        .edit(admitted.revision(), OWNER, "owner-device", ADMIT)
        .await;
    assert!(matches!(stale, Err(AccessStoreError::Conflict)));
    let current = store
        .edit(restarted.revision(), OWNER, "owner-device", ADMIT)
        .await;
    assert!(matches!(
        current,
        Err(AccessStoreError::Policy(AccessError::RevocationPending))
    ));
    assert_eq!(store.current().await.unwrap().revision(), fenced.revision());
}

#[tokio::test]
async fn authority_open_refuses_an_alpha_replica() {
    let parent = tempdir().unwrap();
    let path = parent.path().join("alpha");
    let alpha = keytog_atproto::local::LocalReplicaAdapter::open(&path, OWNER, "alpha-vault")
        .await
        .unwrap();
    drop(alpha);

    let result = AccessStore::open(&path, OWNER, "alpha-vault").await;
    assert!(matches!(result, Err(AccessStoreError::UnsupportedFormat)));
}
