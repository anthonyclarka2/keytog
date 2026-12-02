//! Integration tests for alpha-vault detection and beta current-reference / new-vault restore.

use std::collections::BTreeSet;

use keytog_atproto::beta_access_store::content::{ContentError, LocalDevice, ProtectedContent};
use keytog_atproto::beta_access_store::{AccessStore, PolicyChange};
use keytog_atproto::beta_restore::{
    capture_current_state_pin, ensure_not_alpha_vault, restore_beta_in_place,
    restore_beta_new_vault,
};
use keytog_atproto::{MemoryAdapter, StorageAdapter};
use keytog_core::beta_access::Admission;
use keytog_core::beta_enrollment::BetaDeviceEnrollment;
use keytog_core::beta_item::{ItemAudience, ItemContext, ProtectedItem};
use keytog_core::castle::{DeviceSigningKey, DeviceWrapKey};
use keytog_core::container::ObjectId;
use keytog_core::town::vault_id_from_string;
use serde_json::json;
use tempfile::TempDir;

const OWNER_DID: &str = "did:plc:owner000000000000000000";
const PEER_DID: &str = "did:plc:peer0000000000000000000";
const VAULT_ID: &str = "11111111-1111-1111-1111-111111111111";
const NEW_VAULT_ID: &str = "22222222-2222-2222-2222-222222222222";

fn owner_keys() -> (DeviceSigningKey, DeviceWrapKey) {
    (
        DeviceSigningKey::from_seed(&[0x11; 32]).expect("signer"),
        DeviceWrapKey::from_seed(&[0x12; 32]),
    )
}

#[tokio::test]
async fn alpha_vault_is_detected_and_rejected_before_beta_restore() {
    let alpha_replica = MemoryAdapter::new(OWNER_DID)
        .expect("mem")
        .with_vault_id(VAULT_ID)
        .expect("vault");
    alpha_replica
        .create_record(
            "dev.keytog.townHead",
            "self",
            &json!({"$type": "dev.keytog.townHead"}),
        )
        .await
        .expect("create alpha townHead");

    let err = ensure_not_alpha_vault(&alpha_replica)
        .await
        .expect_err("alpha vault must be rejected");
    assert!(matches!(err, ContentError::AlphaVaultUnsupported));
}

#[tokio::test]
async fn in_place_restore_rejects_stale_pin_and_accepts_current_pin() {
    let temp = TempDir::new().expect("temp");
    let auth_dir = temp.path().join("authority");
    let (signer, wrapping) = owner_keys();
    let owner_req =
        BetaDeviceEnrollment::sign(VAULT_ID, OWNER_DID, 1, &signer, &wrapping.public_key())
            .expect("owner req");
    let authority = AccessStore::initialize_with_owner_keys(&auth_dir, &owner_req)
        .await
        .expect("init");
    let source_replica = MemoryAdapter::new(OWNER_DID)
        .expect("mem")
        .with_vault_id(VAULT_ID)
        .expect("vault");
    let content = ProtectedContent::new(&authority, &source_replica).expect("content");
    let owner = LocalDevice {
        account: OWNER_DID,
        signer: &signer,
        wrapping: &wrapping,
    };

    let pin_at_rev1 = capture_current_state_pin(&authority)
        .await
        .expect("pin rev1");

    let object_id = ObjectId::new([0x33; 16]);
    let ctx = ItemContext::new(
        vault_id_from_string(VAULT_ID).expect("vault id"),
        object_id,
        1,
        ItemAudience::Castle,
    )
    .expect("ctx");
    let recipients = authority
        .current()
        .await
        .expect("current")
        .protected_device_recipients(&ItemAudience::Castle)
        .expect("recipients");
    let (manifest, sealed) =
        ProtectedItem::seal(&ctx, b"castle secret", &signer, &recipients).expect("seal");
    content
        .publish(1, &owner, &manifest, sealed.chunks())
        .await
        .expect("publish");

    // Stale pin (rev 1) must be rejected now that authority is at rev 2.
    let stale_dest_dir = temp.path().join("dest-stale");
    let stale_dest_replica = MemoryAdapter::new(OWNER_DID)
        .expect("mem")
        .with_vault_id(VAULT_ID)
        .expect("vault");
    let err = restore_beta_in_place(
        &authority,
        &source_replica,
        &stale_dest_dir,
        &stale_dest_replica,
        &pin_at_rev1,
    )
    .await
    .expect_err("stale pin must fail");
    assert!(matches!(err, ContentError::StaleRestoreState));
    assert!(!stale_dest_dir.exists());

    // Current pin (rev 2) restores cleanly and decrypts with owner keys.
    let current_pin = capture_current_state_pin(&authority)
        .await
        .expect("pin rev2");
    let ok_dest_dir = temp.path().join("dest-ok");
    let ok_dest_replica = MemoryAdapter::new(OWNER_DID)
        .expect("mem")
        .with_vault_id(VAULT_ID)
        .expect("vault");
    let restored_pin = restore_beta_in_place(
        &authority,
        &source_replica,
        &ok_dest_dir,
        &ok_dest_replica,
        &current_pin,
    )
    .await
    .expect("in-place restore");
    assert_eq!(restored_pin, current_pin);

    let restored_auth = AccessStore::open(&ok_dest_dir, OWNER_DID, VAULT_ID)
        .await
        .expect("reopen restored authority");
    let restored_content =
        ProtectedContent::new(&restored_auth, &ok_dest_replica).expect("restored content");
    let delivery = restored_content
        .deliver(&owner, object_id)
        .await
        .expect("deliver");
    assert_eq!(&*delivery.open(&owner).expect("open"), b"castle secret");
}

#[tokio::test]
async fn new_vault_restore_rekeys_items_and_filters_reviewed_accounts() {
    let temp = TempDir::new().expect("temp");
    let auth_dir = temp.path().join("authority");
    let (signer, wrapping) = owner_keys();
    let owner_req =
        BetaDeviceEnrollment::sign(VAULT_ID, OWNER_DID, 1, &signer, &wrapping.public_key())
            .expect("owner req");
    let authority = AccessStore::initialize_with_owner_keys(&auth_dir, &owner_req)
        .await
        .expect("init");
    let source_replica = MemoryAdapter::new(OWNER_DID)
        .expect("mem")
        .with_vault_id(VAULT_ID)
        .expect("vault");
    let content = ProtectedContent::new(&authority, &source_replica).expect("content");
    let owner = LocalDevice {
        account: OWNER_DID,
        signer: &signer,
        wrapping: &wrapping,
    };

    let object_id = ObjectId::new([0x44; 16]);
    let narrow = ItemAudience::CastleAccounts(vec![OWNER_DID.to_owned(), PEER_DID.to_owned()]);
    let ctx = ItemContext::new(
        vault_id_from_string(VAULT_ID).expect("vault id"),
        object_id,
        1,
        narrow.clone(),
    )
    .expect("ctx");
    let recipients = authority
        .current()
        .await
        .expect("current")
        .protected_device_recipients(&narrow)
        .expect("recipients");
    let (manifest, sealed) =
        ProtectedItem::seal(&ctx, b"historical secret", &signer, &recipients).expect("seal");
    content
        .publish(1, &owner, &manifest, sealed.chunks())
        .await
        .expect("publish");

    let new_auth_dir = temp.path().join("new-authority");
    let new_replica = MemoryAdapter::new(OWNER_DID)
        .expect("mem")
        .with_vault_id(NEW_VAULT_ID)
        .expect("vault");
    let reviewed = BTreeSet::from([OWNER_DID.to_owned()]);
    let report = restore_beta_new_vault(
        &authority,
        &source_replica,
        &new_auth_dir,
        &new_replica,
        NEW_VAULT_ID,
        &owner,
        &reviewed,
    )
    .await
    .expect("new vault restore");
    assert_eq!(report.new_vault_id, NEW_VAULT_ID);
    assert_eq!(report.restored_items, 1);
    assert_eq!(report.skipped_items, 0);

    let new_auth = AccessStore::open(&new_auth_dir, OWNER_DID, NEW_VAULT_ID)
        .await
        .expect("open new auth");
    let new_content = ProtectedContent::new(&new_auth, &new_replica).expect("new content");
    let items = new_content.list_for(&owner).await.expect("list");
    assert_eq!(items.len(), 1);
    let (new_obj, audience) = (
        items[0].context().identity().expect("id").1,
        items[0].context().audience().clone(),
    );
    assert_ne!(new_obj, object_id);
    assert_eq!(
        audience,
        ItemAudience::CastleAccounts(vec![OWNER_DID.to_owned()])
    );
    let opened = new_content
        .deliver(&owner, new_obj)
        .await
        .expect("deliver")
        .open(&owner)
        .expect("open");
    assert_eq!(&*opened, b"historical secret");

    // Unused imports check guard: keep Admission/PolicyChange referenced if needed, or clean up.
    let _ = (Admission::Castle, PolicyChange::AppointDelegate(PEER_DID));
}
