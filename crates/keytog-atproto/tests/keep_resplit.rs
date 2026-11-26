//! Keep repository integration for the `pk_recovery` re-split (`SM-35`).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use keytog_atproto::{
    FileKeepHeadStore, FileKeepIndexStore, KeepHeadStore, KeepLoadLimits, KeepRepository,
    MemoryAdapter, RecordPage, RecordRef, RecordWrite, StorageAdapter, StorageError, StoreRevision,
    StoredRecord,
};
use keytog_core::castle::{DeviceSigningKey, DeviceWrapKey};
use keytog_core::container::{ObjectContext, VaultId, ZoneId, seal_object};
use keytog_core::keep::{
    KeepDevice, KeepError, KeepGenesis, KeepHead, KeepId, KeepIndex, KeepIndexPayloadV1,
    KeepTrustPin, Kenvelope, ResplitPlan, plan_resplit, recover_latest_epoch,
};
use keytog_core::keys::{EpochKey, ObjectDek, RootSeed};
use serde_json::Value;

const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";
static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "keytog-keep-resplit-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("test dir");
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn vault() -> VaultId {
    VaultId::new([0x11; 16])
}

fn signing(seed: u8) -> DeviceSigningKey {
    DeviceSigningKey::from_seed(&[seed; 32]).expect("device signing key")
}

fn wrapping(seed: u8) -> DeviceWrapKey {
    DeviceWrapKey::from_seed(&[seed; 32])
}

fn device(id: u8, signing_seed: u8, wrap_seed: u8) -> KeepDevice {
    KeepDevice::new(
        KeepId::from_bytes([id; 16]),
        &signing(signing_seed).public_key(),
        &wrapping(wrap_seed).public_key(),
        1,
    )
}

fn epoch_copy(key: &EpochKey) -> EpochKey {
    EpochKey::from_bytes(key.epoch(), *key.expose_secret())
}

struct Setup {
    adapter: MemoryAdapter,
    genesis: KeepGenesis,
    dir: TestDir,
}

async fn setup() -> Setup {
    let adapter = MemoryAdapter::new(REPOSITORY).expect("memory");
    let principal = signing(3);
    let genesis = KeepGenesis::generate_with_shares(
        REPOSITORY,
        vault(),
        &principal,
        vec![device(3, 3, 103), device(4, 4, 104)],
        3,
        5,
    )
    .expect("genesis");
    let pin = genesis.pin().clone();
    let verified = genesis.head().verified(&pin).expect("verified");
    let epoch_key = epoch_copy(genesis.epoch_key());
    let index_dek = ObjectDek::generate().expect("dek");
    let plaintext = KeepIndexPayloadV1::encode(Vec::new()).expect("index plaintext");
    let context = ObjectContext {
        vault_id: vault(),
        zone_id: ZoneId::Keep,
        epoch: 1,
        object_id: KeepIndex::object_id(1),
    };
    let sealed = seal_object(&plaintext, &index_dek, &context).expect("seal index");
    let mut blobs = Vec::new();
    for chunk in sealed.chunks() {
        blobs.push(
            adapter
                .upload_blob(chunk, keytog_atproto::GENERIC_MIME)
                .await
                .expect("upload"),
        );
    }
    let index = KeepIndex::seal(
        &pin, &verified, &principal, 1, &epoch_key, &index_dek, blobs,
    )
    .expect("index");
    let dir = TestDir::new();
    let head_store = FileKeepHeadStore::open(&dir.path("heads.jsonl"), &pin)
        .await
        .expect("head store");
    let index_store = FileKeepIndexStore::open(&dir.path("index.jsonl"), &pin)
        .await
        .expect("index store");
    let mut envelopes = genesis.device_envelopes().to_vec();
    envelopes.push(genesis.recovery_envelope().clone());
    KeepRepository::initialize(
        &adapter,
        &pin,
        &head_store,
        &index_store,
        genesis.head(),
        &envelopes,
        &index,
    )
    .await
    .expect("initialize");
    Setup {
        adapter,
        genesis,
        dir,
    }
}

fn plan_for(setup: &Setup, verified: &keytog_core::keep::VerifiedKeepHead<'_>) -> ResplitPlan {
    let head_cid = verified.head().record_cid().expect("head cid");
    plan_resplit(
        verified,
        setup.genesis.pin(),
        &signing(3),
        &head_cid,
        setup.genesis.epoch_key(),
        EpochKey::generate(2).expect("epoch 2"),
        &RootSeed::generate().expect("fresh root"),
        &setup.envelopes(),
        3,
        5,
    )
    .expect("resplit plan")
}

fn json(record: &impl serde::Serialize) -> Value {
    serde_json::to_value(record).expect("json")
}

fn resign_principal<T: serde::de::DeserializeOwned>(mut value: Value) -> T {
    use p256::ecdsa::{Signature, SigningKey, signature::Signer};

    let key = signing(3).did_key();
    let metadata = serde_json::json!({
        "$type": keytog_core::keep::KEEP_SIGNATURE_TYPE,
        "key": key,
    });
    let cid = keytog_core::attest::content_cid(&value, &metadata, REPOSITORY).expect("content cid");
    let signing_key = SigningKey::from_slice(&[3u8; 32]).expect("signing key");
    let signature: Signature = signing_key.sign(cid.to_bytes().as_slice());
    value["signatures"] = serde_json::to_value([keytog_core::keep::KeepSignature::new(
        key,
        cid.to_string(),
        keytog_core::town::Bytes::new(signature.normalize_s().to_bytes().to_vec()),
    )])
    .expect("signature json");
    serde_json::from_value(value).expect("re-signed record")
}

impl Setup {
    fn envelopes(&self) -> Vec<Kenvelope> {
        let mut envelopes = self.genesis.device_envelopes().to_vec();
        envelopes.push(self.genesis.recovery_envelope().clone());
        envelopes
    }
}

async fn open_stores(setup: &Setup, pin: &KeepTrustPin) -> (FileKeepHeadStore, FileKeepIndexStore) {
    let head_store = FileKeepHeadStore::open(&setup.dir.path("heads.jsonl"), pin)
        .await
        .expect("head store");
    let index_store = FileKeepIndexStore::open(&setup.dir.path("index.jsonl"), pin)
        .await
        .expect("index store");
    (head_store, index_store)
}

#[tokio::test]
async fn resplit_commits_from_the_current_epoch_key_alone() {
    let setup = setup().await;
    let pin = setup.genesis.pin().clone();
    let (head_store, index_store) = open_stores(&setup, &pin).await;
    let state = KeepRepository::load_state(
        &setup.adapter,
        &pin,
        &head_store,
        &index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("state");
    let checked = state.require_checked().expect("checked");
    let verified = state.verified_head(&pin).expect("verified");

    // The caller supplies the current epoch key and never reads the old share
    // set (a lost-share re-split must not need a threshold of old shares).
    let plan = plan_resplit(
        &verified,
        &pin,
        &signing(3),
        &state.head().record_cid().expect("cid"),
        setup.genesis.epoch_key(),
        EpochKey::generate(2).expect("epoch"),
        &RootSeed::generate().expect("root"),
        state.envelopes(),
        3,
        5,
    )
    .expect("plan");
    KeepRepository::resplit_recovery(&setup.adapter, &pin, &head_store, &checked, &plan)
        .await
        .expect("resplit");

    drop(head_store);
    drop(index_store);
    let (new_head_store, new_index_store) = open_stores(&setup, &plan.new_trust_pin).await;
    let new_state = KeepRepository::load_state(
        &setup.adapter,
        &plan.new_trust_pin,
        &new_head_store,
        &new_index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("post-resplit state");
    assert_eq!(new_state.head().epoch(), 2);
    let new_verified = new_state
        .verified_head(&plan.new_trust_pin)
        .expect("new head");
    let recovery_envelope = new_state
        .envelopes()
        .iter()
        .find(|envelope| envelope.is_recovery())
        .expect("recovery envelope");
    let latest = recover_latest_epoch(
        &plan.new_shares[..3],
        &plan.new_trust_pin,
        recovery_envelope,
        &new_verified,
    )
    .expect("new shares recover the new epoch");
    assert_eq!(latest.epoch(), 2);
}

#[tokio::test]
async fn resplit_commits_new_records_and_deletes_old_recovery_envelopes() {
    let setup = setup().await;
    let pin = setup.genesis.pin().clone();
    let (head_store, index_store) = open_stores(&setup, &pin).await;
    let state = KeepRepository::load_state(
        &setup.adapter,
        &pin,
        &head_store,
        &index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("state");
    let checked = state.require_checked().expect("checked");
    let verified = state.verified_head(&pin).expect("verified");
    let plan = plan_for(&setup, &verified);
    let old_recovery = setup.genesis.recovery_envelope().rkey();
    let old_head_cid = state.head_cid().to_string();

    KeepRepository::resplit_recovery(&setup.adapter, &pin, &head_store, &checked, &plan)
        .await
        .expect("resplit");

    assert!(
        setup
            .adapter
            .get_record(keytog_core::keep::KENVELOPE_TYPE, &old_recovery.to_text())
            .await
            .expect("read")
            .is_none(),
        "old recovery envelope must be deleted"
    );
    for envelope in setup.genesis.device_envelopes() {
        assert!(
            setup
                .adapter
                .get_record(
                    keytog_core::keep::KENVELOPE_TYPE,
                    &envelope.rkey().to_text()
                )
                .await
                .expect("read")
                .is_some(),
            "device envelopes stay live"
        );
    }
    for link in std::iter::once(plan.epoch_link.rkey()) {
        assert!(
            setup
                .adapter
                .get_record(keytog_core::keep::KEEP_EPOCH_LINK_TYPE, &link.to_text())
                .await
                .expect("read")
                .is_some()
        );
    }
    let live_head = setup
        .adapter
        .get_record(
            keytog_core::keep::KEEP_HEAD_TYPE,
            keytog_core::keep::SINGLETON_RKEY,
        )
        .await
        .expect("read")
        .expect("head");
    assert_ne!(live_head.cid, old_head_cid);

    drop(head_store);
    drop(index_store);
    let (new_head_store, new_index_store) = open_stores(&setup, &plan.new_trust_pin).await;
    let new_state = KeepRepository::load_state(
        &setup.adapter,
        &plan.new_trust_pin,
        &new_head_store,
        &new_index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("post-resplit state");
    assert_eq!(new_state.head().epoch(), 2);
    assert_eq!(new_state.head().head_seq(), 2);
    assert!(new_state.rollback_checked());
    assert_eq!(new_state.head_cid(), live_head.cid);
    assert_eq!(new_state.head().superseded_pk_recovery().len(), 1);

    let new_recovery = plan
        .envelopes
        .iter()
        .find(|envelope| envelope.is_recovery())
        .expect("new recovery envelope");
    let new_verified = new_state
        .verified_head(&plan.new_trust_pin)
        .expect("new verified");
    assert!(matches!(
        recover_latest_epoch(
            &setup.genesis.shares()[..3],
            &plan.new_trust_pin,
            new_recovery,
            &new_verified,
        ),
        Err(KeepError::Shamir(_))
    ));
    let recovered = recover_latest_epoch(
        &plan.new_shares[..3],
        &plan.new_trust_pin,
        new_recovery,
        &new_verified,
    )
    .expect("new shares");
    assert_eq!(
        recovered.expose_secret(),
        plan.next_epoch_key.expose_secret()
    );

    // The retained device envelopes and the old epoch link still verify under
    // the new head; `load_state` above already audited them, and the index
    // remains anchored at its original epoch.
    assert_eq!(new_state.index().epoch(), 1);
}

#[tokio::test]
async fn resplit_deletes_every_historical_recovery_envelope_and_recovers_all_epochs() {
    use std::collections::BTreeSet;

    use keytog_core::keep::recover_all_epochs;

    let setup = setup().await;
    let pin = setup.genesis.pin().clone();
    let (head_store, index_store) = open_stores(&setup, &pin).await;
    let state = KeepRepository::load_state(
        &setup.adapter,
        &pin,
        &head_store,
        &index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("state");
    let checked = state.require_checked().expect("checked");
    let verified = state.verified_head(&pin).expect("verified");
    let rotation = verified
        .rotate_epoch(
            &pin,
            &signing(3),
            &state.head().record_cid().expect("cid"),
            setup.genesis.epoch_key(),
            EpochKey::generate(2).expect("epoch"),
        )
        .expect("rotation");
    let mut rotation_envelopes = rotation.device_envelopes().to_vec();
    rotation_envelopes.push(rotation.recovery_envelope().clone());
    KeepRepository::update_head(
        &setup.adapter,
        &pin,
        &head_store,
        &checked,
        keytog_atproto::KeepUpdate {
            head: rotation.head(),
            envelopes: &rotation_envelopes,
            epoch_links: std::slice::from_ref(rotation.epoch_link()),
        },
    )
    .await
    .expect("rotation");

    let state = KeepRepository::load_state(
        &setup.adapter,
        &pin,
        &head_store,
        &index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("rotated state");
    let checked = state.require_checked().expect("checked");
    let verified = state.verified_head(&pin).expect("verified");
    assert_eq!(verified.epoch(), 2);
    let recovery_before: BTreeSet<KeepId> = state
        .envelopes()
        .iter()
        .filter(|envelope| envelope.is_recovery())
        .map(Kenvelope::rkey)
        .collect();
    assert_eq!(
        recovery_before.len(),
        2,
        "the rotation keeps the epoch-1 recovery envelope"
    );
    let plan = plan_resplit(
        &verified,
        &pin,
        &signing(3),
        &state.head().record_cid().expect("cid"),
        rotation.next_epoch_key(),
        EpochKey::generate(3).expect("epoch"),
        &RootSeed::generate().expect("root"),
        state.envelopes(),
        3,
        5,
    )
    .expect("plan");
    KeepRepository::resplit_recovery(&setup.adapter, &pin, &head_store, &checked, &plan)
        .await
        .expect("resplit");
    for rkey in &recovery_before {
        assert!(
            setup
                .adapter
                .get_record(keytog_core::keep::KENVELOPE_TYPE, &rkey.to_text())
                .await
                .expect("read")
                .is_none(),
            "every historical recovery envelope is deleted"
        );
    }

    drop(head_store);
    drop(index_store);
    let (new_head_store, new_index_store) = open_stores(&setup, &plan.new_trust_pin).await;
    let new_state = KeepRepository::load_state(
        &setup.adapter,
        &plan.new_trust_pin,
        &new_head_store,
        &new_index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("post-resplit state");
    assert_eq!(new_state.head().epoch(), 3);
    assert_eq!(new_state.epoch_links().len(), 2);
    let new_verified = new_state
        .verified_head(&plan.new_trust_pin)
        .expect("new verified");
    let recovery_envelope = new_state
        .envelopes()
        .iter()
        .find(|envelope| envelope.is_recovery())
        .expect("new recovery envelope");
    let keyring = recover_all_epochs(
        &plan.new_shares[..3],
        &plan.new_trust_pin,
        recovery_envelope,
        new_state.epoch_links(),
        &new_verified,
    )
    .expect("all epochs");
    assert_eq!(keyring.len(), 3);
    assert_eq!(
        keyring.epoch(1).expect("epoch 1").expose_secret(),
        setup.genesis.epoch_key().expose_secret()
    );
    assert_eq!(
        keyring.epoch(2).expect("epoch 2").expose_secret(),
        rotation.next_epoch_key().expose_secret()
    );
    assert_eq!(
        keyring.epoch(3).expect("epoch 3").expose_secret(),
        plan.next_epoch_key.expose_secret()
    );
}

#[tokio::test]
async fn a_full_local_head_chain_refuses_the_resplit_before_writing() {
    let setup = setup().await;
    let pin = setup.genesis.pin().clone();
    let (head_store, index_store) = open_stores(&setup, &pin).await;
    let limits = KeepLoadLimits {
        max_head_chain: 1,
        ..KeepLoadLimits::default()
    };
    let state =
        KeepRepository::load_state(&setup.adapter, &pin, &head_store, &index_store, &limits)
            .await
            .expect("state");
    let checked = state.require_checked().expect("checked");
    let verified = state.verified_head(&pin).expect("verified");
    let plan = plan_for(&setup, &verified);
    let old_cid = state.head_cid().to_string();

    assert!(matches!(
        KeepRepository::resplit_recovery(&setup.adapter, &pin, &head_store, &checked, &plan).await,
        Err(StorageError::ResourceLimit)
    ));

    let after =
        KeepRepository::load_state(&setup.adapter, &pin, &head_store, &index_store, &limits)
            .await
            .expect("old state still loads");
    assert_eq!(after.head_cid(), old_cid);
    assert_eq!(after.head().epoch(), 1);
    let after_verified = after.verified_head(&pin).expect("old head verifies");
    let recovered = recover_latest_epoch(
        &setup.genesis.shares()[..3],
        &pin,
        setup.genesis.recovery_envelope(),
        &after_verified,
    )
    .expect("old recovery key still usable");
    assert_eq!(
        recovered.expose_secret(),
        setup.genesis.epoch_key().expose_secret()
    );
    let live = setup
        .adapter
        .get_record(
            keytog_core::keep::KEEP_HEAD_TYPE,
            keytog_core::keep::SINGLETON_RKEY,
        )
        .await
        .expect("read")
        .expect("head");
    assert_eq!(live.cid, old_cid);
}

#[tokio::test]
async fn a_new_epoch_envelope_claiming_an_older_head_is_rejected() {
    let setup = setup().await;
    let pin = setup.genesis.pin().clone();
    let (head_store, index_store) = open_stores(&setup, &pin).await;
    let state = KeepRepository::load_state(
        &setup.adapter,
        &pin,
        &head_store,
        &index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("state");
    let checked = state.require_checked().expect("checked");
    let verified = state.verified_head(&pin).expect("verified");
    let mut plan = plan_for(&setup, &verified);
    let index = plan
        .envelopes
        .iter()
        .position(|envelope| !envelope.is_recovery())
        .expect("device envelope");
    let mut value = json(&plan.envelopes[index]);
    value["senderHeadSeq"] = serde_json::json!(1);
    let forged: Kenvelope = resign_principal(value);
    let new_head = plan
        .updated_head
        .verified(&plan.new_trust_pin)
        .expect("new head");
    // Without the epoch window this envelope is structurally valid and would
    // count as current-epoch device coverage.
    forged
        .verify(&plan.new_trust_pin, &new_head)
        .expect("valid without the window");
    plan.envelopes[index] = forged;

    let result =
        KeepRepository::resplit_recovery(&setup.adapter, &pin, &head_store, &checked, &plan).await;
    assert!(
        matches!(
            result,
            Err(StorageError::Keep(KeepError::EnvelopeAuthority))
        ),
        "unexpected result: {result:?}"
    );
}

#[tokio::test]
async fn a_post_commit_delete_failure_leaves_the_new_head_committed() {
    struct IgnoreDeletes<'a>(&'a MemoryAdapter);

    #[async_trait]
    impl StorageAdapter for IgnoreDeletes<'_> {
        fn repository_did(&self) -> Option<&str> {
            Some(self.0.repository_did())
        }

        async fn get_record(
            &self,
            collection: &str,
            rkey: &str,
        ) -> Result<Option<StoredRecord>, StorageError> {
            self.0.get_record(collection, rkey).await
        }

        async fn list_records(
            &self,
            collection: &str,
            cursor: Option<&str>,
            limit: u8,
        ) -> Result<RecordPage, StorageError> {
            self.0.list_records(collection, cursor, limit).await
        }

        async fn create_record(
            &self,
            collection: &str,
            rkey: &str,
            value: &Value,
        ) -> Result<RecordRef, StorageError> {
            self.0.create_record(collection, rkey, value).await
        }

        async fn put_record(
            &self,
            collection: &str,
            rkey: &str,
            value: &Value,
            swap_cid: Option<&str>,
        ) -> Result<RecordRef, StorageError> {
            self.0.put_record(collection, rkey, value, swap_cid).await
        }

        async fn delete_record(&self, collection: &str, rkey: &str) -> Result<(), StorageError> {
            self.0.delete_record(collection, rkey).await
        }

        async fn upload_blob(
            &self,
            bytes: &[u8],
            content_type: &str,
        ) -> Result<keytog_atproto::BlobRef, StorageError> {
            self.0.upload_blob(bytes, content_type).await
        }

        async fn get_blob(&self, cid: &str) -> Result<Vec<u8>, StorageError> {
            self.0.get_blob(cid).await
        }

        async fn apply_writes(&self, writes: &[RecordWrite]) -> Result<(), StorageError> {
            let kept: Vec<RecordWrite> = writes
                .iter()
                .filter(|write| !matches!(write, RecordWrite::Delete { .. }))
                .cloned()
                .collect();
            self.0.apply_writes(&kept).await
        }

        async fn repo_revision(&self) -> Result<Option<StoreRevision>, StorageError> {
            self.0.repo_revision().await
        }

        async fn apply_writes_at(
            &self,
            expected: Option<&StoreRevision>,
            writes: &[RecordWrite],
        ) -> Result<(), StorageError> {
            let kept: Vec<RecordWrite> = writes
                .iter()
                .filter(|write| !matches!(write, RecordWrite::Delete { .. }))
                .cloned()
                .collect();
            self.0.apply_writes_at(expected, &kept).await
        }
    }

    let setup = setup().await;
    let pin = setup.genesis.pin().clone();
    let (head_store, index_store) = open_stores(&setup, &pin).await;
    let state = KeepRepository::load_state(
        &setup.adapter,
        &pin,
        &head_store,
        &index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("state");
    let checked = state.require_checked().expect("checked");
    let verified = state.verified_head(&pin).expect("verified");
    let plan = plan_for(&setup, &verified);
    let hostile = IgnoreDeletes(&setup.adapter);

    assert!(matches!(
        KeepRepository::resplit_recovery(&hostile, &pin, &head_store, &checked, &plan).await,
        Err(StorageError::Keep(KeepError::DeleteNotApplied))
    ));

    // The head and new records committed before the delete confirmation
    // failed. The CLI must treat this as a committed re-split.
    let live = setup
        .adapter
        .get_record(
            keytog_core::keep::KEEP_HEAD_TYPE,
            keytog_core::keep::SINGLETON_RKEY,
        )
        .await
        .expect("read")
        .expect("head");
    let live_head: KeepHead = serde_json::from_value(live.value).expect("head json");
    assert_eq!(
        live.cid,
        plan.updated_head.record_cid().expect("cid").to_string()
    );
    assert_eq!(
        live_head.pk_recovery().as_slice(),
        plan.new_trust_pin.pk_recovery_bytes()
    );
    assert!(
        setup
            .adapter
            .get_record(
                keytog_core::keep::KENVELOPE_TYPE,
                &setup.genesis.recovery_envelope().rkey().to_text()
            )
            .await
            .expect("read")
            .is_some(),
        "the hostile adapter skipped the delete that failed the commit"
    );
}

#[tokio::test]
async fn a_failed_batch_leaves_the_old_head_and_recovery_envelope() {
    struct FailWrites<'a>(&'a MemoryAdapter);

    #[async_trait]
    impl StorageAdapter for FailWrites<'_> {
        fn repository_did(&self) -> Option<&str> {
            Some(self.0.repository_did())
        }

        async fn get_record(
            &self,
            collection: &str,
            rkey: &str,
        ) -> Result<Option<StoredRecord>, StorageError> {
            self.0.get_record(collection, rkey).await
        }

        async fn list_records(
            &self,
            collection: &str,
            cursor: Option<&str>,
            limit: u8,
        ) -> Result<RecordPage, StorageError> {
            self.0.list_records(collection, cursor, limit).await
        }

        async fn create_record(
            &self,
            collection: &str,
            rkey: &str,
            value: &Value,
        ) -> Result<RecordRef, StorageError> {
            self.0.create_record(collection, rkey, value).await
        }

        async fn put_record(
            &self,
            collection: &str,
            rkey: &str,
            value: &Value,
            swap_cid: Option<&str>,
        ) -> Result<RecordRef, StorageError> {
            self.0.put_record(collection, rkey, value, swap_cid).await
        }

        async fn delete_record(&self, collection: &str, rkey: &str) -> Result<(), StorageError> {
            self.0.delete_record(collection, rkey).await
        }

        async fn upload_blob(
            &self,
            bytes: &[u8],
            content_type: &str,
        ) -> Result<keytog_atproto::BlobRef, StorageError> {
            self.0.upload_blob(bytes, content_type).await
        }

        async fn get_blob(&self, cid: &str) -> Result<Vec<u8>, StorageError> {
            self.0.get_blob(cid).await
        }

        async fn apply_writes(&self, _writes: &[RecordWrite]) -> Result<(), StorageError> {
            Err(StorageError::Io(std::io::Error::other("injected")))
        }

        async fn repo_revision(&self) -> Result<Option<StoreRevision>, StorageError> {
            self.0.repo_revision().await
        }

        async fn apply_writes_at(
            &self,
            _expected: Option<&StoreRevision>,
            _writes: &[RecordWrite],
        ) -> Result<(), StorageError> {
            Err(StorageError::Io(std::io::Error::other("injected")))
        }
    }

    let setup = setup().await;
    let pin = setup.genesis.pin().clone();
    let (head_store, index_store) = open_stores(&setup, &pin).await;
    let state = KeepRepository::load_state(
        &setup.adapter,
        &pin,
        &head_store,
        &index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("state");
    let checked = state.require_checked().expect("checked");
    let verified = state.verified_head(&pin).expect("verified");
    let plan = plan_for(&setup, &verified);
    let old_cid = state.head_cid().to_string();

    let failing = FailWrites(&setup.adapter);
    assert!(
        KeepRepository::resplit_recovery(&failing, &pin, &head_store, &checked, &plan)
            .await
            .is_err()
    );

    let after = KeepRepository::load_state(
        &setup.adapter,
        &pin,
        &head_store,
        &index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("old state still loads");
    assert_eq!(after.head_cid(), old_cid);
    assert_eq!(after.head().epoch(), 1);
    assert!(
        setup
            .adapter
            .get_record(
                keytog_core::keep::KENVELOPE_TYPE,
                &setup.genesis.recovery_envelope().rkey().to_text()
            )
            .await
            .expect("read")
            .is_some(),
        "the failed batch must not delete the old recovery envelope"
    );
}

#[tokio::test]
async fn a_stale_state_conflicts_without_writing() {
    let setup = setup().await;
    let pin = setup.genesis.pin().clone();
    let (head_store, index_store) = open_stores(&setup, &pin).await;
    let state = KeepRepository::load_state(
        &setup.adapter,
        &pin,
        &head_store,
        &index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("state");
    let checked = state.require_checked().expect("checked");
    let verified = state.verified_head(&pin).expect("verified");
    let plan = plan_for(&setup, &verified);

    let rotation = verified
        .rotate_epoch(
            &pin,
            &signing(3),
            &state.head().record_cid().expect("cid"),
            setup.genesis.epoch_key(),
            EpochKey::generate(2).expect("epoch"),
        )
        .expect("rotation");
    let mut envelopes = rotation.device_envelopes().to_vec();
    envelopes.push(rotation.recovery_envelope().clone());
    KeepRepository::update_head(
        &setup.adapter,
        &pin,
        &head_store,
        &checked,
        keytog_atproto::KeepUpdate {
            head: rotation.head(),
            envelopes: &envelopes,
            epoch_links: std::slice::from_ref(rotation.epoch_link()),
        },
    )
    .await
    .expect("rotation commit");
    let rotated_cid = rotation.head().record_cid().expect("cid").to_string();

    assert!(matches!(
        KeepRepository::resplit_recovery(&setup.adapter, &pin, &head_store, &checked, &plan).await,
        Err(StorageError::Conflict)
    ));
    let after = KeepRepository::load_state(
        &setup.adapter,
        &pin,
        &head_store,
        &index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("state");
    assert_eq!(after.head_cid(), rotated_cid);
}

#[tokio::test]
async fn a_hostile_head_cannot_change_the_recovery_key_without_rotation() {
    struct SwapHead<'a> {
        inner: &'a MemoryAdapter,
        head: StoredRecord,
    }

    #[async_trait]
    impl StorageAdapter for SwapHead<'_> {
        fn repository_did(&self) -> Option<&str> {
            Some(self.inner.repository_did())
        }

        async fn get_record(
            &self,
            collection: &str,
            rkey: &str,
        ) -> Result<Option<StoredRecord>, StorageError> {
            if collection == keytog_core::keep::KEEP_HEAD_TYPE
                && rkey == keytog_core::keep::SINGLETON_RKEY
            {
                return Ok(Some(self.head.clone()));
            }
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
            value: &Value,
        ) -> Result<RecordRef, StorageError> {
            self.inner.create_record(collection, rkey, value).await
        }

        async fn put_record(
            &self,
            collection: &str,
            rkey: &str,
            value: &Value,
            swap_cid: Option<&str>,
        ) -> Result<RecordRef, StorageError> {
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
        ) -> Result<keytog_atproto::BlobRef, StorageError> {
            self.inner.upload_blob(bytes, content_type).await
        }

        async fn get_blob(&self, cid: &str) -> Result<Vec<u8>, StorageError> {
            self.inner.get_blob(cid).await
        }

        async fn apply_writes(&self, writes: &[RecordWrite]) -> Result<(), StorageError> {
            self.inner.apply_writes(writes).await
        }

        async fn repo_revision(&self) -> Result<Option<StoreRevision>, StorageError> {
            self.inner.repo_revision().await
        }
    }

    let setup = setup().await;
    let pin = setup.genesis.pin().clone();
    let (head_store, index_store) = open_stores(&setup, &pin).await;
    let state = KeepRepository::load_state(
        &setup.adapter,
        &pin,
        &head_store,
        &index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("state");
    let checked = state.require_checked().expect("checked");
    let verified = state.verified_head(&pin).expect("verified");
    let plan = plan_for(&setup, &verified);
    KeepRepository::resplit_recovery(&setup.adapter, &pin, &head_store, &checked, &plan)
        .await
        .expect("resplit");
    drop(head_store);
    drop(index_store);

    // Forge a signed successor that names the new recovery key but keeps the
    // old epoch and carries no superseded history.
    let mut value = json(&plan.updated_head);
    value["epoch"] = serde_json::json!(1);
    value
        .as_object_mut()
        .expect("object")
        .remove("supersededPkRecovery");
    let forged: KeepHead = resign_principal(value);
    let forged_cid = forged.record_cid().expect("cid").to_string();
    let forged_record = StoredRecord {
        uri: format!(
            "at://{REPOSITORY}/{}/{}",
            keytog_core::keep::KEEP_HEAD_TYPE,
            keytog_core::keep::SINGLETON_RKEY
        ),
        cid: forged_cid,
        value: json(&forged),
    };

    let other_dir = TestDir::new();
    let other_store = FileKeepHeadStore::open(&other_dir.path("heads.jsonl"), &pin)
        .await
        .expect("store");
    other_store
        .append(
            &keytog_atproto::StoredKeepHead::new(setup.genesis.head().clone(), &pin)
                .expect("stored"),
        )
        .await
        .expect("append old head");
    let other_index = FileKeepIndexStore::open(&other_dir.path("index.jsonl"), &pin)
        .await
        .expect("index store");
    let hostile = SwapHead {
        inner: &setup.adapter,
        head: forged_record,
    };
    let result = KeepRepository::load_state(
        &hostile,
        &plan.new_trust_pin,
        &other_store,
        &other_index,
        &KeepLoadLimits::default(),
    )
    .await;
    assert!(
        matches!(
            result,
            Err(StorageError::Keep(KeepError::RecoveryRotationRequired))
        ),
        "unexpected result: {result:?}"
    );
}
