//! Protected content through the private authority and a separate replica.

use keytog_atproto::beta_access_store::{AccessStore, PolicyChange};
use keytog_atproto::beta_content::{ContentError, LocalDevice, ProtectedContent};
use keytog_atproto::local::LocalReplicaAdapter;
use keytog_atproto::storage::StorageAdapter;
use keytog_core::beta_access::Revocation;
use keytog_core::beta_enrollment::BetaDeviceEnrollment;
use keytog_core::beta_item::{ItemAudience, ItemContext, ProtectedItem};
use keytog_core::castle::{DeviceSigningKey, DeviceWrapKey};
use keytog_core::container::{ObjectId, VaultId};
use keytog_core::town::vault_id_to_string;

const OWNER: &str = "did:plc:abcdefghijklmnopqrstuvwx";

#[tokio::test]
async fn publication_is_ciphertext_only_and_requires_current_authority() {
    let directory = tempfile::tempdir().unwrap();
    let vault = VaultId::new([3; 16]);
    let vault_text = vault_id_to_string(vault);
    let signer = DeviceSigningKey::from_seed(&[1; 32]).unwrap();
    let wrap = DeviceWrapKey::from_seed(&[2; 32]);
    let owner =
        BetaDeviceEnrollment::sign(&vault_text, OWNER, 1, &signer, &wrap.public_key()).unwrap();
    let authority =
        AccessStore::initialize_with_owner_keys(&directory.path().join("authority"), &owner)
            .await
            .unwrap();
    let replica = LocalReplicaAdapter::open(&directory.path().join("replica"), OWNER, &vault_text)
        .await
        .unwrap();
    let content = ProtectedContent::new(&authority, &replica).unwrap();
    let actor = LocalDevice {
        account: OWNER,
        signer: &signer,
        wrapping: &wrap,
    };
    let object = ObjectId::new([4; 16]);
    let context = ItemContext::new(vault, object, 1, ItemAudience::Castle).unwrap();
    let snapshot = authority.current().await.unwrap();
    let readers = snapshot
        .protected_device_recipients(&ItemAudience::Castle)
        .unwrap();
    let canary = b"protected beta plaintext canary";
    let (manifest, sealed) = ProtectedItem::seal(&context, canary, &signer, &readers).unwrap();
    assert!(matches!(
        content.publish(0, &actor, &manifest, sealed.chunks()).await,
        Err(ContentError::Conflict)
    ));
    let result = content
        .publish(1, &actor, &manifest, sealed.chunks())
        .await
        .unwrap();
    assert_eq!(result, 2);
    let delivery = content.deliver(&actor, object).await.unwrap();
    assert_eq!(&*delivery.open(&actor).unwrap(), canary);
    let raw = replica.get_blob(&delivery.blob_cids()[0]).await.unwrap();
    assert!(!raw.windows(canary.len()).any(|window| window == canary));
    let outsider = DeviceSigningKey::from_seed(&[7; 32]).unwrap();
    let fake = LocalDevice {
        account: OWNER,
        signer: &outsider,
        wrapping: &wrap,
    };
    assert!(matches!(
        content.deliver(&fake, object).await,
        Err(ContentError::Denied)
    ));
    assert!(matches!(
        authority
            .edit(
                1,
                OWNER,
                &signer.did_key(),
                PolicyChange::BeginRevocation {
                    account: OWNER,
                    kind: Revocation::Account,
                }
            )
            .await,
        Err(keytog_atproto::beta_access_store::AccessStoreError::Conflict)
    ));
}

#[tokio::test]
async fn recovery_wraps_activate_only_after_a_drill_and_all_five_confirmations() {
    let directory = tempfile::tempdir().unwrap();
    let vault = VaultId::new([3; 16]);
    let vault_text = vault_id_to_string(vault);
    let signer = DeviceSigningKey::from_seed(&[1; 32]).unwrap();
    let wrap = DeviceWrapKey::from_seed(&[2; 32]);
    let owner =
        BetaDeviceEnrollment::sign(&vault_text, OWNER, 1, &signer, &wrap.public_key()).unwrap();
    let authority =
        AccessStore::initialize_with_owner_keys(&directory.path().join("authority"), &owner)
            .await
            .unwrap();
    let replica = LocalReplicaAdapter::open(&directory.path().join("replica"), OWNER, &vault_text)
        .await
        .unwrap();
    let content = ProtectedContent::new(&authority, &replica).unwrap();
    let owner = LocalDevice {
        account: OWNER,
        signer: &signer,
        wrapping: &wrap,
    };
    let object = ObjectId::new([4; 16]);
    let context = ItemContext::new(vault, object, 1, ItemAudience::Keep).unwrap();
    let recipients = authority
        .current()
        .await
        .unwrap()
        .protected_device_recipients(&ItemAudience::Keep)
        .unwrap();
    let (manifest, sealed) =
        ProtectedItem::seal(&context, b"recoverable", &signer, &recipients).unwrap();
    let mut revision = content
        .publish(1, &owner, &manifest, sealed.chunks())
        .await
        .unwrap();
    let (current_revision, initial) = content.issue_recovery(revision, &owner).await.unwrap();
    revision = current_revision;
    assert!(content.recover(&initial[..3]).await.is_err());
    revision = content
        .drill_recovery(revision, &initial[..3])
        .await
        .unwrap();
    for share in &initial {
        revision = content
            .confirm_recovery(revision, &owner, share)
            .await
            .unwrap();
    }
    revision = content.activate_recovery(revision, &owner).await.unwrap();
    let recovered = content.recover(&initial[..3]).await.unwrap();
    let admin = recovered.device();
    assert_eq!(
        &*content
            .deliver(&admin, object)
            .await
            .unwrap()
            .open(&admin)
            .unwrap(),
        b"recoverable"
    );
    revision = content
        .edit_policy(revision, &admin, PolicyChange::AppointPublisher(OWNER))
        .await
        .unwrap();

    let (new_revision, replacement) = content.issue_recovery(revision, &admin).await.unwrap();
    revision = content
        .drill_recovery(new_revision, &replacement[..3])
        .await
        .unwrap();
    for share in &replacement[..4] {
        revision = content
            .confirm_recovery(revision, &admin, share)
            .await
            .unwrap();
    }
    assert!(content.activate_recovery(revision, &admin).await.is_err());
    assert!(content.recover(&initial[..3]).await.is_ok());
    drop(authority);
    let authority = AccessStore::open(&directory.path().join("authority"), OWNER, &vault_text)
        .await
        .unwrap();
    let content = ProtectedContent::new(&authority, &replica).unwrap();
    assert!(content.recover(&initial[..3]).await.is_ok());
    assert!(content.activate_recovery(revision, &admin).await.is_err());

    revision = content
        .confirm_recovery(revision, &admin, &replacement[4])
        .await
        .unwrap();
    content.activate_recovery(revision, &admin).await.unwrap();
    assert!(content.recover(&initial[..3]).await.is_err());
    assert!(matches!(
        content.deliver(&admin, object).await,
        Err(ContentError::Denied)
    ));
    let new = content.recover(&replacement[2..]).await.unwrap();
    let admin = new.device();
    assert_eq!(
        &*content
            .deliver(&admin, object)
            .await
            .unwrap()
            .open(&admin)
            .unwrap(),
        b"recoverable"
    );
}

#[tokio::test]
async fn public_pds_staged_blobs_are_associated_before_readback() {
    use std::collections::{HashMap, HashSet};
    use std::sync::Mutex;

    use async_trait::async_trait;
    use keytog_atproto::{
        BlobRef, MemoryAdapter, Placement, RecordPage, RecordRef, RecordWrite, StorageAdapter,
        StorageError, StoredRecord,
    };
    use keytog_core::beta_item::{ItemAudience, ItemContext, ProtectedItem};
    use keytog_core::container::ObjectId;
    use keytog_core::town::vault_id_from_string;

    struct PdsBlobGate {
        inner: MemoryAdapter,
        staged: Mutex<HashMap<String, Vec<u8>>>,
        associated: Mutex<HashSet<String>>,
    }

    impl PdsBlobGate {
        fn new(did: &str, vault_id: &str) -> Self {
            Self {
                inner: MemoryAdapter::new(did)
                    .unwrap()
                    .with_vault_id(vault_id)
                    .unwrap(),
                staged: Mutex::new(HashMap::new()),
                associated: Mutex::new(HashSet::new()),
            }
        }

        fn associate_from_value(&self, value: &serde_json::Value) {
            if let Some(cid) = value
                .get("blob")
                .and_then(|b| b.get("ref"))
                .and_then(|r| r.get("$link"))
                .and_then(serde_json::Value::as_str)
            {
                self.associated.lock().unwrap().insert(cid.to_owned());
            }
        }
    }

    #[async_trait]
    impl StorageAdapter for PdsBlobGate {
        fn repository_did(&self) -> Option<&str> {
            Some(self.inner.repository_did())
        }
        fn vault_id(&self) -> Option<&str> {
            self.inner.vault_id()
        }
        fn placement(&self) -> Placement {
            Placement::Public
        }
        async fn get_record(
            &self,
            collection: &str,
            rkey: &str,
        ) -> Result<Option<StoredRecord>, StorageError> {
            self.inner.get_record(collection, rkey).await
        }
        async fn list_records(
            &self,
            collection: &str,
            cursor: Option<&str>,
            limit: u8,
        ) -> Result<RecordPage, StorageError> {
            self.inner.list_records(collection, cursor, limit).await
        }
        async fn create_record(
            &self,
            collection: &str,
            rkey: &str,
            value: &serde_json::Value,
        ) -> Result<RecordRef, StorageError> {
            self.associate_from_value(value);
            self.inner.create_record(collection, rkey, value).await
        }
        async fn put_record(
            &self,
            collection: &str,
            rkey: &str,
            value: &serde_json::Value,
            swap_cid: Option<&str>,
        ) -> Result<RecordRef, StorageError> {
            self.associate_from_value(value);
            self.inner
                .put_record(collection, rkey, value, swap_cid)
                .await
        }
        async fn delete_record(&self, collection: &str, rkey: &str) -> Result<(), StorageError> {
            self.inner.delete_record(collection, rkey).await
        }
        async fn upload_blob(
            &self,
            bytes: &[u8],
            content_type: &str,
        ) -> Result<BlobRef, StorageError> {
            let uploaded = self.inner.upload_blob(bytes, content_type).await?;
            self.staged
                .lock()
                .unwrap()
                .insert(uploaded.cid.clone(), bytes.to_vec());
            Ok(uploaded)
        }
        async fn get_blob(&self, cid: &str) -> Result<Vec<u8>, StorageError> {
            if !self.associated.lock().unwrap().contains(cid) {
                return Err(StorageError::NotFound);
            }
            self.staged
                .lock()
                .unwrap()
                .get(cid)
                .cloned()
                .ok_or(StorageError::NotFound)
        }
        async fn apply_writes(&self, writes: &[RecordWrite]) -> Result<(), StorageError> {
            self.inner.apply_writes(writes).await
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let vault_id = vault_id_to_string(VaultId::new([0x33; 16]));
    let owner_s = DeviceSigningKey::from_seed(&[0x11; 32]).unwrap();
    let owner_w = DeviceWrapKey::from_seed(&[0x12; 32]);
    let owner_req =
        BetaDeviceEnrollment::sign(&vault_id, OWNER, 1, &owner_s, &owner_w.public_key()).unwrap();
    let authority =
        AccessStore::initialize_with_owner_keys(&dir.path().join("authority"), &owner_req)
            .await
            .unwrap();
    let replica = PdsBlobGate::new(OWNER, &vault_id);
    let content = ProtectedContent::new(&authority, &replica).unwrap();

    let object = ObjectId::new([0x77; 16]);
    let context = ItemContext::new(
        vault_id_from_string(&vault_id).unwrap(),
        object,
        1,
        ItemAudience::Keep,
    )
    .unwrap();
    let recipients = authority
        .current()
        .await
        .unwrap()
        .protected_device_recipients(&ItemAudience::Keep)
        .unwrap();
    let (manifest, sealed) =
        ProtectedItem::seal(&context, b"pds-associated-bytes", &owner_s, &recipients).unwrap();
    let owner_local = LocalDevice {
        account: OWNER,
        signer: &owner_s,
        wrapping: &owner_w,
    };
    let rev = content
        .publish(1, &owner_local, &manifest, sealed.chunks())
        .await
        .unwrap();
    assert_eq!(rev, 2);
    assert_eq!(
        &*content
            .deliver(&owner_local, object)
            .await
            .unwrap()
            .open(&owner_local)
            .unwrap(),
        b"pds-associated-bytes"
    );
}
