//! Keep repository integration: genesis, load, transitions, items, index,
//! rebuild, sessions, hostile mutations, offline replicas, and shred.

use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use async_trait::async_trait;
use keytog_atproto::{
    FileKeepHeadStore, FileKeepIndexStore, HostileMutation, HostilePdsAdapter, KeepExistingObject,
    KeepHeadStore, KeepIndexStore, KeepKeySource, KeepLoadLimits, KeepRealObject, KeepRepository,
    KeepSessionExecutor, KeepUpdate, LiveKeepObjects, LocalReplicaAdapter, MemoryAdapter,
    RecordPage, RecordPath, RecordRef, RecordWrite, SessionDelay, StorageAdapter, StorageError,
    StoreRevision, StoredKeepHead, StoredKeepIndex, StoredRecord,
};
use keytog_core::castle::JitterPolicy;
use keytog_core::castle::{DeviceSigningKey, DeviceWrapKey};
use keytog_core::container::{ObjectContext, ObjectId, VaultId, ZoneId, seal_object};
use keytog_core::keep::{
    KeepAuditError, KeepCheckpointStatus, KeepDevice, KeepError, KeepGenesis, KeepHead, KeepId,
    KeepIndex, KeepIndexEntry, KeepIndexPayloadV1, KeepPayloadHeader, KeepShredPlan, KeepTrustPin,
    Kenvelope, Kitem, VerifiedKeepHead,
};
use keytog_core::keys::{EpochKey, ObjectDek};
use keytog_core::wire::BlobRef;

const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const NOW: u64 = 1_800_000_000;
static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!(
            "keytog-keep-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        )))
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Vault {
    adapter: Option<MemoryAdapter>,
    pin: KeepTrustPin,
    head: KeepHead,
    index: KeepIndex,
    epoch_key: EpochKey,
    index_dek: ObjectDek,
    envelopes: Vec<Kenvelope>,
    principal: DeviceSigningKey,
    dir: TestDir,
    head_store: FileKeepHeadStore,
    index_store: FileKeepIndexStore,
}

fn vault_id() -> VaultId {
    VaultId::new([0x11; 16])
}

fn signing(seed: u8) -> DeviceSigningKey {
    DeviceSigningKey::from_seed(&[seed; 32]).expect("signing")
}

fn device(id: u8, signing_seed: u8, wrap_seed: u8, added: u64) -> KeepDevice {
    KeepDevice::new(
        KeepId::from_bytes([id; 16]),
        &signing(signing_seed).public_key(),
        &DeviceWrapKey::from_seed(&[wrap_seed; 32]).public_key(),
        added,
    )
}

fn epoch_copy(key: &EpochKey) -> EpochKey {
    EpochKey::from_bytes(key.epoch(), *key.expose_secret())
}

fn jitter() -> JitterPolicy {
    JitterPolicy::new(1, 5).expect("jitter")
}

async fn upload_plaintext<A: StorageAdapter>(
    adapter: &A,
    plaintext: &[u8],
    dek: &ObjectDek,
    context: &ObjectContext,
) -> Vec<BlobRef> {
    let sealed = seal_object(plaintext, dek, context).expect("seal");
    let mut blobs = Vec::new();
    for chunk in sealed.chunks() {
        blobs.push(
            adapter
                .upload_blob(chunk, keytog_atproto::GENERIC_MIME)
                .await
                .expect("upload"),
        );
    }
    blobs
}

#[allow(clippy::too_many_arguments)]
async fn build_index<A: StorageAdapter>(
    adapter: &A,
    pin: &KeepTrustPin,
    head: &VerifiedKeepHead<'_>,
    seq: u64,
    epoch: u64,
    epoch_key: &EpochKey,
    dek: &ObjectDek,
    signer: &DeviceSigningKey,
    entries: Vec<KeepIndexEntry>,
) -> KeepIndex {
    let plaintext = KeepIndexPayloadV1::encode(entries).expect("encode");
    let context = ObjectContext {
        vault_id: vault_id(),
        zone_id: ZoneId::Keep,
        epoch,
        object_id: KeepIndex::object_id(seq),
    };
    let blobs = upload_plaintext(adapter, &plaintext, dek, &context).await;
    KeepIndex::seal(pin, head, signer, seq, epoch_key, dek, blobs).expect("index")
}

async fn vault() -> Vault {
    let adapter = MemoryAdapter::new(REPOSITORY).expect("memory");
    let principal = signing(3);
    let plan = KeepGenesis::generate(
        REPOSITORY,
        vault_id(),
        &principal,
        vec![device(3, 3, 103, 1), device(4, 4, 104, 1)],
    )
    .expect("genesis");
    let pin = plan.pin().clone();
    let head = plan.head().clone();
    let epoch_key = epoch_copy(plan.epoch_key());
    let index_dek = ObjectDek::generate().expect("dek");
    let verified = head.verified(&pin).expect("verified");
    let index = build_index(
        &adapter,
        &pin,
        &verified,
        1,
        1,
        &epoch_key,
        &index_dek,
        &principal,
        Vec::new(),
    )
    .await;
    let dir = TestDir::new();
    let head_store = FileKeepHeadStore::open(&dir.0.join("heads.jsonl"), &pin)
        .await
        .expect("head store");
    let index_store = FileKeepIndexStore::open(&dir.0.join("index.jsonl"), &pin)
        .await
        .expect("index store");
    let mut envelopes = plan.device_envelopes().to_vec();
    envelopes.push(plan.recovery_envelope().clone());
    Vault {
        adapter: Some(adapter),
        pin,
        head,
        index,
        epoch_key,
        index_dek,
        envelopes,
        principal,
        dir,
        head_store,
        index_store,
    }
}

impl Vault {
    fn adapter(&self) -> &MemoryAdapter {
        self.adapter.as_ref().expect("adapter present")
    }

    fn take_adapter(&mut self) -> MemoryAdapter {
        self.adapter.take().expect("adapter present")
    }

    async fn initialize(&self) -> Result<(), StorageError> {
        KeepRepository::initialize(
            self.adapter(),
            &self.pin,
            &self.head_store,
            &self.index_store,
            &self.head,
            &self.envelopes,
            &self.index,
        )
        .await
    }

    async fn load(&self) -> Result<keytog_atproto::KeepState, StorageError> {
        KeepRepository::load_state(
            self.adapter(),
            &self.pin,
            &self.head_store,
            &self.index_store,
            &KeepLoadLimits::default(),
        )
        .await
    }

    async fn load_checked(&self) -> Result<keytog_atproto::KeepState, StorageError> {
        let state = self.load().await?;
        state.require_checked()?;
        Ok(state)
    }

    fn verified(&self) -> VerifiedKeepHead<'_> {
        self.head.verified(&self.pin).expect("verified head")
    }

    async fn make_item(&self, object: u8, content: &[u8]) -> (Kitem, ObjectDek, Vec<u8>) {
        let dek = ObjectDek::from_bytes([object; 32]);
        let mut header = KeepPayloadHeader::from_unix(NOW, "file").expect("header");
        header.name = Some("private-name.txt".to_string());
        let plaintext = header.encode_with_content(content).expect("plaintext");
        let context = ObjectContext {
            vault_id: vault_id(),
            zone_id: ZoneId::Keep,
            epoch: 1,
            object_id: ObjectId::new([object; 16]),
        };
        let blobs = upload_plaintext(self.adapter(), &plaintext, &dek, &context).await;
        let item = Kitem::seal(
            &self.pin,
            &self.verified(),
            &self.principal,
            KeepId::from_bytes([object; 16]),
            &self.epoch_key,
            &dek,
            blobs,
        )
        .expect("item");
        (item, dek, plaintext)
    }

    async fn make_index(
        &self,
        seq: u64,
        entries: Vec<KeepIndexEntry>,
        dek: &ObjectDek,
    ) -> KeepIndex {
        build_index(
            self.adapter(),
            &self.pin,
            &self.verified(),
            seq,
            1,
            &self.epoch_key,
            dek,
            &self.principal,
            entries,
        )
        .await
    }
}

#[tokio::test]
async fn initialize_then_load_is_clean_and_checked() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load().await.expect("load");
    assert!(state.rollback_checked());
    assert_eq!(state.head().head_seq(), 1);
    assert_eq!(state.index().index_seq(), 1);
    let objects = KeepRepository::list_objects(
        vault.adapter(),
        &vault.pin,
        &state,
        &KeepKeySource {
            epoch_key: &vault.epoch_key,
        },
        &KeepLoadLimits::default(),
    )
    .await
    .expect("list");
    assert!(objects.is_empty());
    state.require_checked().expect("checked");
    let _ = &vault.index_dek;
}

#[tokio::test]
async fn load_requires_an_index() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    vault
        .adapter()
        .delete_record(
            keytog_core::keep::KEEP_INDEX_TYPE,
            keytog_core::keep::SINGLETON_RKEY,
        )
        .await
        .expect("delete index");
    assert!(matches!(vault.load().await, Err(StorageError::NotFound)));
}

#[tokio::test]
async fn update_head_adds_a_device_and_advances_the_checkpoint() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&vault.pin).expect("verified");
    let plan = verified
        .add_device(
            &vault.pin,
            &vault.principal,
            &vault.head.record_cid().expect("cid"),
            &vault.epoch_key,
            device(5, 5, 105, 2),
        )
        .expect("add device");
    KeepRepository::update_head(
        vault.adapter(),
        &vault.pin,
        &vault.head_store,
        &checked,
        KeepUpdate {
            head: plan.head(),
            envelopes: std::slice::from_ref(plan.envelope()),
            epoch_links: &[],
        },
    )
    .await
    .expect("update head");

    let state = vault.load_checked().await.expect("reload");
    assert_eq!(state.head().head_seq(), 2);
    assert_eq!(state.head().devices().len(), 3);
    assert_eq!(state.head_status(), KeepCheckpointStatus::Current);
}

#[tokio::test]
async fn an_unclean_update_writes_nothing() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&vault.pin).expect("verified");
    let plan = verified
        .add_device(
            &vault.pin,
            &vault.principal,
            &vault.head.record_cid().expect("cid"),
            &vault.epoch_key,
            device(5, 5, 105, 2),
        )
        .expect("add device");
    let before = vault.head.record_cid().expect("cid").to_string();
    assert!(matches!(
        KeepRepository::update_head(
            vault.adapter(),
            &vault.pin,
            &vault.head_store,
            &checked,
            KeepUpdate {
                head: plan.head(),
                envelopes: &[],
                epoch_links: &[],
            },
        )
        .await,
        Err(StorageError::Keep(_))
    ));
    let after = vault
        .adapter()
        .get_record(
            keytog_core::keep::KEEP_HEAD_TYPE,
            keytog_core::keep::SINGLETON_RKEY,
        )
        .await
        .expect("get")
        .expect("head")
        .cid;
    assert_eq!(before, after);
}

#[tokio::test]
async fn items_and_index_round_trip() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let (item, dek, plaintext) = vault.make_item(0x77, b"hello keep").await;
    let item_ref = KeepRepository::append_item(
        vault.adapter(),
        &vault.pin,
        &checked,
        &item,
        &LiveKeepObjects::default(),
    )
    .await
    .expect("append item");
    assert_eq!(item_ref.cid, item.record_cid().expect("cid").to_string());

    let seq = checked.index().index_seq() + 1;
    let index_dek = ObjectDek::from_bytes([0x42; 32]);
    let index = vault
        .make_index(
            seq,
            vec![KeepIndexEntry::new(item.object_id(), item.rkey())],
            &index_dek,
        )
        .await;
    KeepRepository::put_index(
        vault.adapter(),
        &vault.pin,
        &vault.index_store,
        &checked,
        &index,
    )
    .await
    .expect("put index");

    let state = vault.load_checked().await.expect("reload");
    let objects = KeepRepository::list_objects(
        vault.adapter(),
        &vault.pin,
        &state,
        &KeepKeySource {
            epoch_key: &vault.epoch_key,
        },
        &KeepLoadLimits::default(),
    )
    .await
    .expect("list");
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].object_id(), item.object_id());

    let object = KeepRepository::load_object(
        vault.adapter(),
        &vault.pin,
        &state,
        &item.rkey().to_text(),
        &KeepKeySource {
            epoch_key: &vault.epoch_key,
        },
        &KeepLoadLimits::default(),
    )
    .await
    .expect("load object");
    assert_eq!(object.content(), b"hello keep");
    assert_eq!(object.header().kind, "file");
    assert!(!format!("{object:?}").contains("hello keep"));
    assert!(!format!("{object:?}").contains("private-name.txt"));
    let _ = (dek, plaintext);

    // A stale next sequence is rejected.
    let state = vault.load_checked().await.expect("reload");
    let checked = state.require_checked().expect("checked");
    let again = vault
        .make_index(
            seq,
            vec![KeepIndexEntry::new(item.object_id(), item.rkey())],
            &ObjectDek::from_bytes([0x44; 32]),
        )
        .await;
    assert!(matches!(
        KeepRepository::put_index(
            vault.adapter(),
            &vault.pin,
            &vault.index_store,
            &checked,
            &again
        )
        .await,
        Err(StorageError::Keep(_))
    ));
}

#[tokio::test]
async fn a_crash_before_the_index_is_repaired_by_rebuild() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let (item, _, _) = vault.make_item(0x78, b"orphan").await;
    KeepRepository::append_item(
        vault.adapter(),
        &vault.pin,
        &checked,
        &item,
        &LiveKeepObjects::default(),
    )
    .await
    .expect("append item");

    let state = vault.load_checked().await.expect("reload");
    let checked = state.require_checked().expect("checked");
    let old_seq = checked.index().index_seq();
    let rebuilt_dek = ObjectDek::from_bytes([0x43; 32]);
    let rebuilt = KeepRepository::rebuild_index(
        vault.adapter(),
        &vault.pin,
        &vault.index_store,
        &checked,
        &vault.principal,
        &vault.epoch_key,
        &rebuilt_dek,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("rebuild");
    assert_eq!(rebuilt.index().index_seq(), old_seq + 1);

    let state = vault.load_checked().await.expect("reload");
    let objects = KeepRepository::list_objects(
        vault.adapter(),
        &vault.pin,
        &state,
        &KeepKeySource {
            epoch_key: &vault.epoch_key,
        },
        &KeepLoadLimits::default(),
    )
    .await
    .expect("list");
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].object_id(), item.object_id());
}

#[tokio::test]
async fn repeated_initialize_writes_no_second_genesis() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let before = record_count(vault.adapter(), keytog_core::keep::KENVELOPE_TYPE).await;
    assert!(matches!(
        vault.initialize().await,
        Err(StorageError::AlreadyExists)
    ));
    assert_eq!(
        record_count(vault.adapter(), keytog_core::keep::KENVELOPE_TYPE).await,
        before,
        "a refused retry must not stage another envelope set"
    );
}

#[tokio::test]
async fn initialize_refuses_a_headless_partial_genesis() {
    let vault = vault().await;
    // A pre-batch genesis could crash after staging envelopes and before the
    // head. That repository must fail closed, not silently run a second
    // ceremony whose envelopes wrap a different epoch key.
    for envelope in &vault.envelopes {
        let value = serde_json::to_value(envelope).expect("json");
        vault
            .adapter()
            .create_record(
                keytog_core::keep::KENVELOPE_TYPE,
                &envelope.rkey().to_text(),
                &value,
            )
            .await
            .expect("stage envelope");
    }
    assert!(matches!(
        vault.initialize().await,
        Err(StorageError::AlreadyExists)
    ));
    assert!(
        vault
            .adapter()
            .get_record(
                keytog_core::keep::KEEP_HEAD_TYPE,
                keytog_core::keep::SINGLETON_RKEY,
            )
            .await
            .expect("get head")
            .is_none()
    );
    assert_eq!(
        record_count(vault.adapter(), keytog_core::keep::KENVELOPE_TYPE).await,
        vault.envelopes.len(),
        "the refused retry must leave the staged set untouched"
    );
}

#[tokio::test]
async fn duplicate_object_ids_are_refused_and_rebuild_picks_a_winner() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let (first, _, _) = vault.make_item(0x79, b"first").await;
    KeepRepository::append_item(
        vault.adapter(),
        &vault.pin,
        &checked,
        &first,
        &LiveKeepObjects::default(),
    )
    .await
    .expect("append first");

    // A retried session sees the orphan (absent from the index) and refuses a
    // second item for the same object identifier.
    let live = KeepRepository::live_object_ids(
        vault.adapter(),
        &vault.pin,
        &checked,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("live objects");
    assert!(live.contains(&first.object_id()));
    let (second, _, _) = vault.make_item(0x79, b"second").await;
    assert_ne!(first.rkey(), second.rkey());
    assert!(matches!(
        KeepRepository::append_item(
            vault.adapter(),
            &vault.pin,
            &checked,
            &second,
            &LiveKeepObjects::new(live),
        )
        .await,
        Err(StorageError::Keep(KeepError::DuplicateObjectId))
    ));

    // A poison state that already exists (created by an older build) no longer
    // bricks recovery: the rebuild is deterministic and reports the loser.
    let value = serde_json::to_value(&second).expect("json");
    vault
        .adapter()
        .create_record(
            keytog_core::keep::KITEM_TYPE,
            &second.rkey().to_text(),
            &value,
        )
        .await
        .expect("poison");
    let rebuilt = KeepRepository::rebuild_index(
        vault.adapter(),
        &vault.pin,
        &vault.index_store,
        &checked,
        &vault.principal,
        &vault.epoch_key,
        &ObjectDek::from_bytes([0x46; 32]),
        &KeepLoadLimits::default(),
    )
    .await
    .expect("rebuild with duplicates");
    assert_eq!(rebuilt.superseded_rkeys().len(), 1);
    let superseded = rebuilt.superseded_rkeys()[0].clone();
    let state = vault.load_checked().await.expect("reload after rebuild");
    let listed = KeepRepository::list_objects(
        vault.adapter(),
        &vault.pin,
        &state,
        &KeepKeySource {
            epoch_key: &vault.epoch_key,
        },
        &KeepLoadLimits::default(),
    )
    .await
    .expect("list");
    assert_eq!(listed.len(), 1);
    assert_ne!(listed[0].rkey().to_text(), superseded);

    // The in-band remedy removes the superseded record and re-reads it.
    let record = vault
        .adapter()
        .get_record(keytog_core::keep::KITEM_TYPE, &superseded)
        .await
        .expect("get")
        .expect("record");
    let state = vault.load_checked().await.expect("reload");
    let checked = state.require_checked().expect("checked");
    KeepRepository::delete_item(
        vault.adapter(),
        &vault.pin,
        &checked,
        &superseded,
        &record.cid,
    )
    .await
    .expect("delete superseded");
    assert!(
        vault
            .adapter()
            .get_record(keytog_core::keep::KITEM_TYPE, &superseded)
            .await
            .expect("get")
            .is_none()
    );
}

#[tokio::test]
async fn rebuild_index_ignores_a_withheld_blob() {
    let mut vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let (item, _, _) = vault.make_item(0x7A, b"withheld").await;
    KeepRepository::append_item(
        vault.adapter(),
        &vault.pin,
        &checked,
        &item,
        &LiveKeepObjects::default(),
    )
    .await
    .expect("append");
    let seq = checked.index().index_seq() + 1;
    let index = vault
        .make_index(
            seq,
            vec![KeepIndexEntry::new(item.object_id(), item.rkey())],
            &ObjectDek::from_bytes([0x47; 32]),
        )
        .await;
    KeepRepository::put_index(
        vault.adapter(),
        &vault.pin,
        &vault.index_store,
        &checked,
        &index,
    )
    .await
    .expect("put index");

    let withheld = item.blobs()[0].cid.clone();
    let adapter = MissingBlobAdapter {
        inner: vault.take_adapter(),
        missing: withheld,
    };
    let state = KeepRepository::load_state(
        &adapter,
        &vault.pin,
        &vault.head_store,
        &vault.index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("load");
    let checked = state.require_checked().expect("checked");
    let rebuilt = KeepRepository::rebuild_index(
        &adapter,
        &vault.pin,
        &vault.index_store,
        &checked,
        &vault.principal,
        &vault.epoch_key,
        &ObjectDek::from_bytes([0x48; 32]),
        &KeepLoadLimits::default(),
    )
    .await
    .expect("recovery must not download blobs");
    assert!(rebuilt.superseded_rkeys().is_empty());

    // Blob liveness is still enforced at load time, where it belongs.
    let state = KeepRepository::load_state(
        &adapter,
        &vault.pin,
        &vault.head_store,
        &vault.index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("reload after rebuild");
    assert!(matches!(
        KeepRepository::load_object(
            &adapter,
            &vault.pin,
            &state,
            &item.rkey().to_text(),
            &KeepKeySource {
                epoch_key: &vault.epoch_key,
            },
            &KeepLoadLimits::default(),
        )
        .await,
        Err(StorageError::NotFound)
    ));
}

#[tokio::test]
async fn keep_limits_must_cover_the_index_capacity() {
    let mut limits = KeepLoadLimits::default();
    assert_eq!(
        limits.max_objects,
        keytog_core::keep::MAX_KEEP_INDEX_ENTRIES
    );
    limits.max_objects = keytog_core::keep::MAX_KEEP_INDEX_ENTRIES - 1;
    assert!(matches!(limits.validate(), Err(StorageError::Config(_))));
}

#[tokio::test]
async fn a_proven_epoch_window_is_derived_from_the_local_chain() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let head_cid = vault.head.record_cid().expect("head cid");
    let next_epoch = EpochKey::generate(2).expect("epoch");
    let rotation = checked
        .verified_head(&vault.pin)
        .expect("verified")
        .rotate_epoch(
            &vault.pin,
            &vault.principal,
            &head_cid,
            &vault.epoch_key,
            next_epoch,
        )
        .expect("rotate");
    let mut envelopes = rotation.device_envelopes().to_vec();
    envelopes.push(rotation.recovery_envelope().clone());
    KeepRepository::update_head(
        vault.adapter(),
        &vault.pin,
        &vault.head_store,
        &checked,
        KeepUpdate {
            head: rotation.head(),
            envelopes: &envelopes,
            epoch_links: std::slice::from_ref(rotation.epoch_link()),
        },
    )
    .await
    .expect("update head");

    // The retained chain reaches the transition, so the loaded state proves
    // when epoch 2 began.
    let state = vault.load_checked().await.expect("reload");
    let verified = state.verified_head(&vault.pin).expect("verified");
    assert_eq!(verified.epoch_start_seq(), Some(2));
}

#[tokio::test]
async fn a_full_checkpoint_degrades_instead_of_failing_the_load() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let dir = TestDir::new();
    let tiny = FileKeepHeadStore::open_with_cap(&dir.0.join("heads.jsonl"), &vault.pin, 16)
        .await
        .expect("store");
    let state = KeepRepository::load_state(
        vault.adapter(),
        &vault.pin,
        &tiny,
        &vault.index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("a full checkpoint must not hide verified data");
    assert_eq!(state.head_status(), KeepCheckpointStatus::Capacity);
    assert_eq!(state.head().head_seq(), 1);
    assert!(!state.rollback_checked());
    assert!(state.require_checked().is_err());
}

#[tokio::test]
async fn shred_reports_an_ignored_deletion_and_keeps_the_keyring() {
    let mut vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&vault.pin).expect("verified");
    let plan = KeepShredPlan::build(
        &vault.pin,
        &verified,
        checked.envelopes(),
        checked.epoch_links(),
        checked.index(),
        true,
    )
    .expect("plan");
    let mut keyring = keytog_core::keep::KeepKeyring::new();
    keyring
        .insert_epoch(1, &epoch_copy(&vault.epoch_key))
        .expect("insert");

    let adapter = DroppingDeletesAdapter {
        inner: vault.take_adapter(),
    };
    let error = KeepRepository::shred(&adapter, &vault.pin, &checked, &plan, &mut keyring)
        .await
        .expect_err("ignored deletion");
    assert!(matches!(
        error,
        StorageError::Keep(KeepError::DeleteNotApplied)
    ));
    assert_eq!(
        keyring.len(),
        1,
        "the keyring must survive an unapplied shred"
    );
    // Nothing was deleted, so the vault still loads.
    KeepRepository::load_state(
        &adapter,
        &vault.pin,
        &vault.head_store,
        &vault.index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("vault still live");
}

#[tokio::test]
async fn stale_checked_states_cannot_write() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&vault.pin).expect("verified");
    let plan = verified
        .add_device(
            &vault.pin,
            &vault.principal,
            &vault.head.record_cid().expect("cid"),
            &vault.epoch_key,
            device(5, 5, 105, 2),
        )
        .expect("add device");
    KeepRepository::update_head(
        vault.adapter(),
        &vault.pin,
        &vault.head_store,
        &checked,
        KeepUpdate {
            head: plan.head(),
            envelopes: std::slice::from_ref(plan.envelope()),
            epoch_links: &[],
        },
    )
    .await
    .expect("update");

    let (item, _, _) = vault.make_item(0x79, b"stale").await;
    assert!(matches!(
        KeepRepository::append_item(
            vault.adapter(),
            &vault.pin,
            &checked,
            &item,
            &LiveKeepObjects::default()
        )
        .await,
        Err(StorageError::Conflict)
    ));
}

#[tokio::test]
async fn only_one_competing_head_commits() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&vault.pin).expect("verified");
    let old_cid = vault.head.record_cid().expect("cid");
    let first = verified
        .add_device(
            &vault.pin,
            &vault.principal,
            &old_cid,
            &vault.epoch_key,
            device(5, 5, 105, 2),
        )
        .expect("first plan");
    let second = verified
        .add_device(
            &vault.pin,
            &vault.principal,
            &old_cid,
            &vault.epoch_key,
            device(6, 6, 106, 2),
        )
        .expect("second plan");

    KeepRepository::update_head(
        vault.adapter(),
        &vault.pin,
        &vault.head_store,
        &checked,
        KeepUpdate {
            head: first.head(),
            envelopes: std::slice::from_ref(first.envelope()),
            epoch_links: &[],
        },
    )
    .await
    .expect("first update");
    assert!(matches!(
        KeepRepository::update_head(
            vault.adapter(),
            &vault.pin,
            &vault.head_store,
            &checked,
            KeepUpdate {
                head: second.head(),
                envelopes: std::slice::from_ref(second.envelope()),
                epoch_links: &[],
            },
        )
        .await,
        Err(StorageError::Conflict)
    ));
    let state = vault.load_checked().await.expect("reload");
    assert_eq!(state.head().head_seq(), 2);
    assert!(state.head().device(KeepId::from_bytes([5u8; 16])).is_some());
    assert!(state.head().device(KeepId::from_bytes([6u8; 16])).is_none());
}

#[tokio::test]
async fn shred_deletes_key_records_and_zeroizes_the_keyring() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&vault.pin).expect("verified");
    let plan = KeepShredPlan::build(
        &vault.pin,
        &verified,
        checked.envelopes(),
        checked.epoch_links(),
        checked.index(),
        true,
    )
    .expect("plan");
    let mut keyring = keytog_core::keep::KeepKeyring::new();
    keyring
        .insert_epoch(1, &epoch_copy(&vault.epoch_key))
        .expect("insert");
    KeepRepository::shred(vault.adapter(), &vault.pin, &checked, &plan, &mut keyring)
        .await
        .expect("shred");
    assert!(keyring.is_empty());
    assert!(matches!(vault.load().await, Err(StorageError::NotFound)));
    assert!(
        vault
            .adapter()
            .get_record(
                keytog_core::keep::KEEP_HEAD_TYPE,
                keytog_core::keep::SINGLETON_RKEY,
            )
            .await
            .expect("head")
            .is_some()
    );
    let (item, _, _) = vault.make_item(0x7A, b"after shred").await;
    assert!(matches!(
        KeepRepository::append_item(
            vault.adapter(),
            &vault.pin,
            &checked,
            &item,
            &LiveKeepObjects::default()
        )
        .await,
        Err(StorageError::NotFound)
    ));
    // A stale state cannot claim to read current objects after deletion.
    assert!(matches!(
        KeepRepository::list_objects(
            vault.adapter(),
            &vault.pin,
            &state,
            &KeepKeySource {
                epoch_key: &vault.epoch_key,
            },
            &KeepLoadLimits::default(),
        )
        .await,
        Err(StorageError::NotFound)
    ));
    assert!(matches!(
        KeepRepository::load_object(
            vault.adapter(),
            &vault.pin,
            &state,
            &item.rkey().to_text(),
            &KeepKeySource {
                epoch_key: &vault.epoch_key,
            },
            &KeepLoadLimits::default(),
        )
        .await,
        Err(StorageError::NotFound)
    ));
}

#[tokio::test]
async fn torn_checkpoint_tails_are_ignored_and_repaired() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let path = vault.dir.0.join("heads.jsonl");
    let mut bytes = tokio::fs::read(&path).await.expect("read");
    bytes.extend_from_slice(&[0xF0, 0x9F, 0x92]);
    tokio::fs::write(&path, &bytes).await.expect("write torn");
    let head = vault
        .head_store
        .latest(vault.pin.vault_id_text())
        .await
        .expect("latest")
        .expect("head");
    assert_eq!(head.head().head_seq(), 1);

    let verified = vault.verified();
    let plan = verified
        .add_device(
            &vault.pin,
            &vault.principal,
            &vault.head.record_cid().expect("cid"),
            &vault.epoch_key,
            device(5, 5, 105, 2),
        )
        .expect("add");
    let cid = plan.head().record_cid().expect("cid").to_string();
    let stored =
        keytog_atproto::StoredKeepHead::from_successor(plan.head().clone(), &vault.pin, &verified)
            .expect("stored");
    vault.head_store.append(&stored).await.expect("append");
    let chain = vault
        .head_store
        .chain(vault.pin.vault_id_text())
        .await
        .expect("chain");
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[1].cid(), cid);
    assert!(tokio::fs::read(&path).await.expect("read").ends_with(b"\n"));
}

#[tokio::test]
async fn forged_checkpoint_lines_are_rejected() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let path = vault.dir.0.join("index.jsonl");
    let text = tokio::fs::read_to_string(&path).await.expect("read");
    let mut value: serde_json::Value = serde_json::from_str(text.trim()).expect("line");
    value["index"]["epoch"] = serde_json::json!(2);
    // Recompute the record CID so the line is internally consistent and only
    // the signature can reject it.
    let cid = keytog_core::datamodel::record_cid(&value["index"]).expect("cid");
    value["cid"] = serde_json::json!(cid.to_string());
    let mut forged = serde_json::to_string(&value).expect("json");
    forged.push('\n');
    tokio::fs::write(&path, forged).await.expect("write");
    assert!(
        vault
            .index_store
            .latest(vault.pin.vault_id_text(), &vault.verified())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn hostile_keep_mutations_are_detected() {
    async fn load(
        adapter: &HostilePdsAdapter<MemoryAdapter>,
        vault: &Vault,
    ) -> Result<keytog_atproto::KeepState, StorageError> {
        KeepRepository::load_state(
            adapter,
            &vault.pin,
            &vault.head_store,
            &vault.index_store,
            &KeepLoadLimits::default(),
        )
        .await
    }

    // Delete a device envelope: the audit reports the missing coverage.
    let mut case = vault().await;
    case.initialize().await.expect("initialize");
    let rkey = case.envelopes[0].rkey().to_text();
    let hostile = HostilePdsAdapter::new(
        case.take_adapter(),
        HostileMutation::DeleteKeepRecord {
            collection: keytog_core::keep::KENVELOPE_TYPE.to_string(),
            rkey,
        },
    );
    assert!(matches!(
        load(&hostile, &case).await,
        Err(StorageError::Keep(KeepError::Audit(
            KeepAuditError::Unclean { missing: 1, .. }
        )))
    ));

    // Relocate an envelope record key: the AT-URI rkey and the signed rkey
    // disagree, rejected before any decryption.
    let mut case2 = vault().await;
    case2.initialize().await.expect("initialize");
    let hostile = HostilePdsAdapter::new(
        case2.take_adapter(),
        HostileMutation::RelocateRkey {
            from: RecordPath::new(
                keytog_core::keep::KENVELOPE_TYPE,
                &case2.envelopes[0].rkey().to_text(),
            ),
            to: "aaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        },
    );
    assert!(matches!(
        load(&hostile, &case2).await,
        Err(StorageError::RkeyMismatch)
    ));

    // Substitute a Castle cenvelope for a Keep envelope: the donor's zone is
    // not `keep`.
    let mut case3 = vault().await;
    case3.initialize().await.expect("initialize");
    case3
        .adapter()
        .create_record(
            "dev.keytog.cenvelope",
            "donor",
            &serde_json::json!({
                "$type": "dev.keytog.cenvelope",
                "zone": "castle",
                "vaultId": case3.pin.vault_id_text(),
                "rkey": case3.envelopes[0].rkey().to_text(),
            }),
        )
        .await
        .expect("donor");
    let hostile = HostilePdsAdapter::new(
        case3.take_adapter(),
        HostileMutation::SubstituteKeepRecord {
            collection: keytog_core::keep::KENVELOPE_TYPE.to_string(),
            rkey: case3.envelopes[0].rkey().to_text(),
            donor_collection: "dev.keytog.cenvelope".to_string(),
            donor_rkey: "donor".to_string(),
        },
    );
    assert!(matches!(
        load(&hostile, &case3).await,
        Err(StorageError::InvalidRecord)
    ));

    // Substitute the index with a differently sequenced signed value: the
    // stale signature no longer covers the record.
    let mut case4 = vault().await;
    case4.initialize().await.expect("initialize");
    let mut changed = serde_json::to_value(&case4.index).expect("json");
    changed["indexSeq"] = serde_json::json!(2);
    let hostile = HostilePdsAdapter::new(
        case4.take_adapter(),
        HostileMutation::SwapKeepIndex { value: changed },
    );
    assert!(matches!(
        load(&hostile, &case4).await,
        Err(StorageError::Keep(KeepError::SignatureCidMismatch))
    ));

    // Rewrite the pinned recovery key in the head: the mutated head has the
    // checkpoint sequence but a different CID, an equivocation.
    let mut case5 = vault().await;
    case5.initialize().await.expect("initialize");
    let mut head_value = serde_json::to_value(&case5.head).expect("json");
    head_value["pkRecovery"] = head_value["devices"][0]["wrapKey"].clone();
    let hostile = HostilePdsAdapter::new(
        case5.take_adapter(),
        HostileMutation::SwapKeepField {
            collection: keytog_core::keep::KEEP_HEAD_TYPE.to_string(),
            rkey: keytog_core::keep::SINGLETON_RKEY.to_string(),
            field: "pkRecovery".to_string(),
            value: head_value["pkRecovery"].clone(),
        },
    );
    assert!(matches!(
        load(&hostile, &case5).await,
        Err(StorageError::Keep(KeepError::HeadEquivocation))
    ));
}

#[tokio::test]
async fn a_session_executes_the_fixed_cadence() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");

    let cadence = keytog_core::keep::KeepCadence::new(2, 2, 1, jitter()).expect("cadence");
    let plan = cadence.plan_session(&[1], &[], 1).expect("plan");
    let dek = ObjectDek::from_bytes([0x21; 32]);
    let header = KeepPayloadHeader::from_unix(NOW, "file").expect("header");
    let plaintext = header.encode_with_content(b"session").expect("plaintext");
    let delay = RecordingDelay::default();
    let executor = KeepSessionExecutor::new(&delay);
    let outcome = executor
        .execute(
            vault.adapter(),
            &vault.pin,
            &vault.index_store,
            &checked,
            &plan,
            &jitter(),
            &vault.epoch_key,
            &vault.principal,
            &[KeepRealObject {
                object_id: KeepId::from_bytes([0x21; 16]),
                plaintext: &plaintext,
                dek: &dek,
                signer: &vault.principal,
            }],
            &[],
        )
        .await
        .expect("session");
    assert_eq!(outcome.uploads(), 2);
    assert_eq!(outcome.records(), 2);
    assert!(delay.all_within(1, 5));

    // A no-op rewrite of the same object at its creation epoch.
    let item = &outcome.items()[0];
    let cid = item.record_cid().expect("cid").to_string();
    let state = vault.load_checked().await.expect("reload");
    let checked = state.require_checked().expect("checked");
    let plan = keytog_core::keep::KeepCadence::new(2, 2, 1, jitter())
        .expect("cadence")
        .plan_session(&[], &[1], 1)
        .expect("plan");
    let epoch_key = epoch_copy(&vault.epoch_key);
    let existing = [keytog_atproto::KeepExistingObject {
        item,
        cid: &cid,
        plaintext: &plaintext,
        dek: &dek,
        epoch_key: &epoch_key,
        signer: &vault.principal,
    }];
    let outcome = executor
        .execute(
            vault.adapter(),
            &vault.pin,
            &vault.index_store,
            &checked,
            &plan,
            &jitter(),
            &vault.epoch_key,
            &vault.principal,
            &[],
            &existing,
        )
        .await
        .expect("no-op session");
    assert_eq!(outcome.records(), 2);
    assert_eq!(outcome.uploads(), 2);

    // A mismatched no-op plaintext aborts before the trailing index.
    let state = vault.load_checked().await.expect("reload");
    let checked = state.require_checked().expect("checked");
    let before = checked.index().index_seq();
    let mut wrong = plaintext.clone();
    wrong.extend_from_slice(b"tampered");
    let existing = [keytog_atproto::KeepExistingObject {
        item: &outcome.items()[0],
        cid: &cid,
        plaintext: &wrong,
        dek: &dek,
        epoch_key: &epoch_key,
        signer: &vault.principal,
    }];
    assert!(
        executor
            .execute(
                vault.adapter(),
                &vault.pin,
                &vault.index_store,
                &checked,
                &plan,
                &jitter(),
                &vault.epoch_key,
                &vault.principal,
                &[],
                &existing,
            )
            .await
            .is_err()
    );
    let state = vault.load_checked().await.expect("reload");
    assert_eq!(state.index().index_seq(), before);

    // Index-only session.
    let state = vault.load_checked().await.expect("reload");
    let checked = state.require_checked().expect("checked");
    let plan = keytog_core::keep::KeepCadence::new(1, 1, 1, jitter())
        .expect("cadence")
        .plan_session(&[], &[], 1)
        .expect("plan");
    let outcome = executor
        .execute(
            vault.adapter(),
            &vault.pin,
            &vault.index_store,
            &checked,
            &plan,
            &jitter(),
            &vault.epoch_key,
            &vault.principal,
            &[],
            &[],
        )
        .await
        .expect("index-only session");
    assert_eq!(outcome.uploads(), 1);
    assert_eq!(outcome.records(), 1);
}

#[derive(Default)]
struct RecordingDelay {
    delays: Mutex<Vec<u64>>,
}

impl RecordingDelay {
    fn all_within(&self, min: u64, max: u64) -> bool {
        self.delays
            .lock()
            .map(|delays| delays.iter().all(|delay| (min..=max).contains(delay)))
            .unwrap_or(false)
    }
}

#[async_trait]
impl SessionDelay for RecordingDelay {
    async fn delay(&self, milliseconds: u64) {
        if let Ok(mut delays) = self.delays.lock() {
            delays.push(milliseconds);
        }
    }
}

#[tokio::test]
async fn offline_local_replica_round_trips_keep_and_town() {
    let dir = TestDir::new();
    let adapter = LocalReplicaAdapter::open(&dir.0, REPOSITORY, "offline-vault")
        .await
        .expect("local replica");

    // Town read/write without Castle authority or a PDS.
    use keytog_core::town::{TakSigningKey, TownTrustPin};
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("tak");
    let town_pin = TownTrustPin::new(REPOSITORY, vault_id(), &tak.did_key()).expect("town pin");
    adapter
        .create_record(
            keytog_core::town::MANIFEST_TYPE,
            "self",
            &serde_json::json!({"$type": "dev.keytog.manifest", "vaultId": town_pin.vault_id_text()}),
        )
        .await
        .expect("town write");
    let town = adapter
        .get_record(keytog_core::town::MANIFEST_TYPE, "self")
        .await
        .expect("town read")
        .expect("manifest");
    assert_eq!(
        town.value.get("vaultId").and_then(|value| value.as_str()),
        Some(town_pin.vault_id_text())
    );

    // Keep genesis and a full write/read cycle on the offline replica.
    let principal = signing(3);
    let plan = KeepGenesis::generate(
        REPOSITORY,
        vault_id(),
        &principal,
        vec![device(3, 3, 103, 1)],
    )
    .expect("genesis");
    let pin = plan.pin().clone();
    let epoch_key = epoch_copy(plan.epoch_key());
    let index_dek = ObjectDek::generate().expect("dek");
    let verified = plan.head().verified(&pin).expect("verified");
    let index = build_index(
        &adapter,
        &pin,
        &verified,
        1,
        1,
        &epoch_key,
        &index_dek,
        &principal,
        Vec::new(),
    )
    .await;
    let head_store = FileKeepHeadStore::open(&dir.0.join("heads.jsonl"), &pin)
        .await
        .expect("head store");
    let index_store = FileKeepIndexStore::open(&dir.0.join("index.jsonl"), &pin)
        .await
        .expect("index store");
    KeepRepository::initialize(
        &adapter,
        &pin,
        &head_store,
        &index_store,
        plan.head(),
        &plan.envelopes().into_iter().cloned().collect::<Vec<_>>(),
        &index,
    )
    .await
    .expect("initialize");
    let state = KeepRepository::load_state(
        &adapter,
        &pin,
        &head_store,
        &index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("load");
    assert!(state.rollback_checked());
    let objects = KeepRepository::list_objects(
        &adapter,
        &pin,
        &state,
        &KeepKeySource {
            epoch_key: &epoch_key,
        },
        &KeepLoadLimits::default(),
    )
    .await
    .expect("list");
    assert!(objects.is_empty());

    // Append a real one-MiB Keep object and commit its index entirely offline.
    let checked = state.require_checked().expect("checked");
    let object_id = KeepId::from_bytes([0x91; 16]);
    let dek = ObjectDek::from_bytes([0x91; 32]);
    let content = vec![0x5A; 1_048_576];
    let header = KeepPayloadHeader::from_unix(NOW, "file").expect("header");
    let plaintext = header.encode_with_content(&content).expect("plaintext");
    let context = ObjectContext {
        vault_id: vault_id(),
        zone_id: ZoneId::Keep,
        epoch: 1,
        object_id: ObjectId::new(*object_id.as_bytes()),
    };
    let blobs = upload_plaintext(&adapter, &plaintext, &dek, &context).await;
    let item = Kitem::seal(
        &pin, &verified, &principal, object_id, &epoch_key, &dek, blobs,
    )
    .expect("item");
    KeepRepository::append_item(&adapter, &pin, &checked, &item, &LiveKeepObjects::default())
        .await
        .expect("offline append");
    let next_index = build_index(
        &adapter,
        &pin,
        &verified,
        checked.index().index_seq() + 1,
        1,
        &epoch_key,
        &ObjectDek::from_bytes([0x92; 32]),
        &principal,
        vec![KeepIndexEntry::new(item.object_id(), item.rkey())],
    )
    .await;
    KeepRepository::put_index(&adapter, &pin, &index_store, &checked, &next_index)
        .await
        .expect("offline index");

    // Reopen both the replica and its checkpoints before reading the object back.
    drop(head_store);
    drop(index_store);
    drop(adapter);
    let adapter = LocalReplicaAdapter::open(&dir.0, REPOSITORY, "offline-vault")
        .await
        .expect("reopen local replica");
    let head_store = FileKeepHeadStore::open(&dir.0.join("heads.jsonl"), &pin)
        .await
        .expect("reopen head store");
    let index_store = FileKeepIndexStore::open(&dir.0.join("index.jsonl"), &pin)
        .await
        .expect("reopen index store");
    let state = KeepRepository::load_state(
        &adapter,
        &pin,
        &head_store,
        &index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("reload");
    assert!(state.rollback_checked());
    let object = KeepRepository::load_object(
        &adapter,
        &pin,
        &state,
        &item.rkey().to_text(),
        &KeepKeySource {
            epoch_key: &epoch_key,
        },
        &KeepLoadLimits::default(),
    )
    .await
    .expect("offline object");
    assert_eq!(object.content().len(), content.len());
    assert!(object.content() == content);

    // A second item crashes after its kitem commit but before its index commit.
    let checked = state.require_checked().expect("checked");
    let orphan_id = KeepId::from_bytes([0x93; 16]);
    let orphan_dek = ObjectDek::from_bytes([0x93; 32]);
    let orphan_header = KeepPayloadHeader::from_unix(NOW, "file").expect("header");
    let orphan_plaintext = orphan_header
        .encode_with_content(b"unindexed offline object")
        .expect("plaintext");
    let orphan_context = ObjectContext {
        vault_id: vault_id(),
        zone_id: ZoneId::Keep,
        epoch: 1,
        object_id: ObjectId::new(*orphan_id.as_bytes()),
    };
    let orphan_blobs =
        upload_plaintext(&adapter, &orphan_plaintext, &orphan_dek, &orphan_context).await;
    let orphan = Kitem::seal(
        &pin,
        &verified,
        &principal,
        orphan_id,
        &epoch_key,
        &orphan_dek,
        orphan_blobs,
    )
    .expect("orphan item");
    let live = LiveKeepObjects::new([item.object_id()]);
    KeepRepository::append_item(&adapter, &pin, &checked, &orphan, &live)
        .await
        .expect("offline unindexed append");

    let state = KeepRepository::load_state(
        &adapter,
        &pin,
        &head_store,
        &index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("crash reload");
    let checked = state.require_checked().expect("checked");
    KeepRepository::rebuild_index(
        &adapter,
        &pin,
        &index_store,
        &checked,
        &principal,
        &epoch_key,
        &ObjectDek::from_bytes([0x94; 32]),
        &KeepLoadLimits::default(),
    )
    .await
    .expect("offline rebuild");
    let state = KeepRepository::load_state(
        &adapter,
        &pin,
        &head_store,
        &index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("rebuilt reload");
    let objects = KeepRepository::list_objects(
        &adapter,
        &pin,
        &state,
        &KeepKeySource {
            epoch_key: &epoch_key,
        },
        &KeepLoadLimits::default(),
    )
    .await
    .expect("rebuilt list");
    let actual: Vec<_> = objects.iter().map(KeepIndexEntry::object_id).collect();
    assert_eq!(actual, vec![item.object_id(), orphan.object_id()]);

    // Offline shred deletes every key record and makes subsequent loads fail.
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&pin).expect("verified");
    let shred = KeepShredPlan::build(
        &pin,
        &verified,
        checked.envelopes(),
        checked.epoch_links(),
        checked.index(),
        true,
    )
    .expect("shred plan");
    let envelope_rkeys: Vec<_> = checked
        .envelopes()
        .iter()
        .map(|envelope| envelope.rkey().to_text())
        .collect();
    let mut keyring = keytog_core::keep::KeepKeyring::new();
    keyring
        .insert_epoch(1, &epoch_copy(&epoch_key))
        .expect("insert");
    KeepRepository::shred(&adapter, &pin, &checked, &shred, &mut keyring)
        .await
        .expect("offline shred");
    assert!(keyring.is_empty());
    for rkey in envelope_rkeys {
        assert!(
            adapter
                .get_record(keytog_core::keep::KENVELOPE_TYPE, &rkey)
                .await
                .expect("envelope")
                .is_none()
        );
    }
    assert!(
        adapter
            .get_record(
                keytog_core::keep::KEEP_INDEX_TYPE,
                keytog_core::keep::SINGLETON_RKEY,
            )
            .await
            .expect("shredded index")
            .is_none()
    );
    assert!(matches!(
        KeepRepository::load_state(
            &adapter,
            &pin,
            &head_store,
            &index_store,
            &KeepLoadLimits::default(),
        )
        .await,
        Err(StorageError::NotFound)
    ));
}

#[test]
fn keep_lexicons_declare_the_singleton_and_per_object_keys() {
    let manifest = |name: &str| -> serde_json::Value {
        serde_json::from_str(match name {
            "keep_head" => include_str!("../../../../lexicons/dev/keytog/keep_head.json"),
            "kenvelope" => include_str!("../../../../lexicons/dev/keytog/kenvelope.json"),
            "keep_epoch_link" => {
                include_str!("../../../../lexicons/dev/keytog/keep_epoch_link.json")
            }
            "kitem" => include_str!("../../../../lexicons/dev/keytog/kitem.json"),
            "keep_index" => include_str!("../../../../lexicons/dev/keytog/keep_index.json"),
            "keep_signature" => {
                include_str!("../../../../lexicons/dev/keytog/keep_signature.json")
            }
            other => panic!("unknown lexicon {other}"),
        })
        .expect("lexicon json")
    };

    for (name, key) in [
        ("keep_head", "literal:self"),
        ("keep_index", "literal:self"),
        ("kenvelope", "any"),
        ("keep_epoch_link", "any"),
        ("kitem", "any"),
    ] {
        let lexicon = manifest(name);
        assert_eq!(lexicon["lexicon"], 1, "{name}");
        assert_eq!(lexicon["defs"]["main"]["type"], "record", "{name}");
        assert_eq!(lexicon["defs"]["main"]["key"], key, "{name}");
        let properties = lexicon["defs"]["main"]["record"]["properties"]
            .as_object()
            .expect("properties");
        assert!(
            properties.get("createdAt").is_none(),
            "{name} must not declare a public creation time"
        );
        if key == "any" {
            assert!(
                properties.get("rkey").is_some(),
                "{name} must carry its signed rkey"
            );
        }
    }

    let head = manifest("keep_head");
    for field in [
        "pkRecovery",
        "devices",
        "headSeq",
        "prev",
        "epoch",
        "zone",
        "vaultId",
    ] {
        assert!(
            head["defs"]["main"]["record"]["properties"]
                .get(field)
                .is_some(),
            "keep head declares {field}"
        );
    }
    let envelope = manifest("kenvelope");
    let envelope_object = &envelope["defs"]["main"]["record"];
    assert_eq!(
        envelope_object["nullable"],
        serde_json::json!(["deviceId"]),
        "nullable names belong on the enclosing object"
    );
    assert!(
        envelope_object["properties"]["deviceId"]
            .get("nullable")
            .is_none(),
        "property-local nullable is not a Lexicon rule"
    );
    let head_record = &head["defs"]["main"]["record"];
    assert_eq!(head_record["nullable"], serde_json::json!(["prev"]));
    assert_eq!(
        head["defs"]["device"]["nullable"],
        serde_json::json!(["removedAtSeq"])
    );
    assert_eq!(
        head_record["properties"]["vaultId"]["minLength"],
        serde_json::json!(36)
    );
    let signature = manifest("keep_signature");
    assert!(signature["defs"]["main"].get("key").is_none());
}

#[test]
fn generated_keep_records_satisfy_the_declared_lexicons() {
    let manifest = |name: &str| -> serde_json::Value {
        serde_json::from_str(match name {
            "keep_head" => include_str!("../../../../lexicons/dev/keytog/keep_head.json"),
            "kenvelope" => include_str!("../../../../lexicons/dev/keytog/kenvelope.json"),
            other => panic!("unknown lexicon {other}"),
        })
        .expect("lexicon json")
    };

    let principal = signing(3);
    let plan = KeepGenesis::generate(
        REPOSITORY,
        vault_id(),
        &principal,
        vec![device(3, 3, 103, 1), device(4, 4, 104, 1)],
    )
    .expect("genesis");

    let head_lexicon = manifest("keep_head");
    let head = serde_json::to_value(plan.head()).expect("head json");
    validate_lexicon_object(&head_lexicon["defs"]["main"]["record"], &head);
    for device in head["devices"].as_array().expect("devices") {
        validate_lexicon_object(&head_lexicon["defs"]["device"], device);
    }

    let envelope_lexicon = manifest("kenvelope");
    for envelope in plan.envelopes() {
        let value = serde_json::to_value(envelope).expect("envelope json");
        validate_lexicon_object(&envelope_lexicon["defs"]["main"]["record"], &value);
    }
}

/// Minimal Lexicon object-shape validator for the generated Keep records.
///
/// This checks the rules the phase relies on: declared required fields, no
/// undeclared fields, object-level `nullable` for null values, and the declared
/// primitive type and string bounds.
fn validate_lexicon_object(schema: &serde_json::Value, value: &serde_json::Value) {
    let object = value.as_object().expect("object value");
    let properties = schema["properties"].as_object().expect("properties");
    let nullable: std::collections::BTreeSet<&str> = schema
        .get("nullable")
        .and_then(serde_json::Value::as_array)
        .map(|names| names.iter().filter_map(serde_json::Value::as_str).collect())
        .unwrap_or_default();
    for required in schema["required"].as_array().expect("required") {
        let name = required.as_str().expect("required name");
        assert!(object.contains_key(name), "missing required {name}");
    }
    for (name, field) in object {
        if name == "$type" {
            continue;
        }
        assert!(properties.contains_key(name), "undeclared field {name}");
        if field.is_null() {
            assert!(nullable.contains(name.as_str()), "{name} is not nullable");
            continue;
        }
        let property = &properties[name];
        match property["type"].as_str().expect("property type") {
            "string" => {
                let text = field.as_str().expect("string field");
                if let Some(min) = property["minLength"].as_u64() {
                    assert!(text.len() as u64 >= min, "{name} below minLength");
                }
                if let Some(max) = property["maxLength"].as_u64() {
                    assert!(text.len() as u64 <= max, "{name} above maxLength");
                }
            }
            "integer" => assert!(field.is_u64() || field.is_i64(), "{name} integer"),
            "array" => {
                let items = field.as_array().expect("array field");
                if let Some(min) = property["minLength"].as_u64() {
                    assert!(items.len() as u64 >= min, "{name} below minLength");
                }
                if let Some(max) = property["maxLength"].as_u64() {
                    assert!(items.len() as u64 <= max, "{name} above maxLength");
                }
            }
            "bytes" | "blob" | "ref" => assert!(field.is_object(), "{name} object"),
            other => panic!("unsupported property type {other}"),
        }
    }
}

#[tokio::test]
async fn historical_objects_open_after_a_head_rotation() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let (item, _, _) = vault.make_item(0x7B, b"historical").await;
    KeepRepository::append_item(
        vault.adapter(),
        &vault.pin,
        &checked,
        &item,
        &LiveKeepObjects::default(),
    )
    .await
    .expect("item");
    let index = vault
        .make_index(
            checked.index().index_seq() + 1,
            vec![KeepIndexEntry::new(item.object_id(), item.rkey())],
            &ObjectDek::from_bytes([0x45; 32]),
        )
        .await;
    KeepRepository::put_index(
        vault.adapter(),
        &vault.pin,
        &vault.index_store,
        &checked,
        &index,
    )
    .await
    .expect("index");

    // Rotate the head to epoch 2, creating one link and fresh envelopes.
    let state = vault.load_checked().await.expect("reload");
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&vault.pin).expect("verified");
    let epoch2 = EpochKey::generate(2).expect("epoch");
    let rotation = verified
        .rotate_epoch(
            &vault.pin,
            &vault.principal,
            &vault.head.record_cid().expect("cid"),
            &vault.epoch_key,
            epoch2,
        )
        .expect("rotation");
    let mut envelopes = rotation.device_envelopes().to_vec();
    envelopes.push(rotation.recovery_envelope().clone());
    KeepRepository::update_head(
        vault.adapter(),
        &vault.pin,
        &vault.head_store,
        &checked,
        KeepUpdate {
            head: rotation.head(),
            envelopes: &envelopes,
            epoch_links: std::slice::from_ref(rotation.epoch_link()),
        },
    )
    .await
    .expect("update head");

    // The new epoch key resolves the epoch-1 index and item through the link.
    let state = vault.load_checked().await.expect("reload");
    assert_eq!(state.head().epoch(), 2);
    let next_epoch = epoch_copy(rotation.next_epoch_key());
    let key_source = KeepKeySource {
        epoch_key: &next_epoch,
    };
    let objects = KeepRepository::list_objects(
        vault.adapter(),
        &vault.pin,
        &state,
        &key_source,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("list");
    assert_eq!(objects.len(), 1);
    let object = KeepRepository::load_object(
        vault.adapter(),
        &vault.pin,
        &state,
        &item.rkey().to_text(),
        &key_source,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("historical load");
    assert_eq!(object.content(), b"historical");

    // A new index sealed at the current epoch rejects the old epoch key.
    let state = vault.load_checked().await.expect("reload");
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&vault.pin).expect("verified");
    let seq = checked.index().index_seq() + 1;
    let current_dek = ObjectDek::from_bytes([0x47; 32]);
    let payload =
        KeepIndexPayloadV1::encode(vec![KeepIndexEntry::new(item.object_id(), item.rkey())])
            .expect("encode");
    let context = ObjectContext {
        vault_id: vault_id(),
        zone_id: ZoneId::Keep,
        epoch: 2,
        object_id: KeepIndex::object_id(seq),
    };
    let blobs = upload_plaintext(vault.adapter(), &payload, &current_dek, &context).await;
    let current_index = KeepIndex::seal(
        &vault.pin,
        &verified,
        &vault.principal,
        seq,
        &next_epoch,
        &current_dek,
        blobs,
    )
    .expect("current index");
    KeepRepository::put_index(
        vault.adapter(),
        &vault.pin,
        &vault.index_store,
        &checked,
        &current_index,
    )
    .await
    .expect("put current index");
    let state = vault.load_checked().await.expect("reload");
    assert!(matches!(
        KeepRepository::list_objects(
            vault.adapter(),
            &vault.pin,
            &state,
            &KeepKeySource {
                epoch_key: &vault.epoch_key,
            },
            &KeepLoadLimits::default(),
        )
        .await,
        Err(StorageError::Keep(KeepError::EpochMismatch))
    ));

    // The old epoch key is rejected for the new head's epoch when sealing.
    assert!(
        KeepRepository::rebuild_index(
            vault.adapter(),
            &vault.pin,
            &vault.index_store,
            &state.require_checked().expect("checked"),
            &vault.principal,
            &vault.epoch_key,
            &ObjectDek::from_bytes([0x46; 32]),
            &KeepLoadLimits::default(),
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn replacement_rejects_a_different_live_identity() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let (item_a, _, _) = vault.make_item(0x31, b"a").await;
    KeepRepository::append_item(
        vault.adapter(),
        &vault.pin,
        &checked,
        &item_a,
        &LiveKeepObjects::default(),
    )
    .await
    .expect("append a");

    // A validly signed item with another identity is served at A's rkey.
    let (item_b, _, _) = vault.make_item(0x32, b"b").await;
    let value_b = serde_json::to_value(&item_b).expect("json");
    let cid_b = keytog_core::datamodel::record_cid(&value_b)
        .expect("cid")
        .to_string();
    vault
        .adapter()
        .put_record(
            keytog_core::keep::KITEM_TYPE,
            &item_a.rkey().to_text(),
            &value_b,
            None,
        )
        .await
        .expect("drift live record");

    let error =
        KeepRepository::replace_item(vault.adapter(), &vault.pin, &checked, &item_a, &cid_b)
            .await
            .expect_err("identity drift");
    assert!(matches!(
        error,
        StorageError::Keep(KeepError::ReplacementMismatch)
    ));
}

#[tokio::test]
async fn session_preflight_rejects_a_wrong_bucket_before_writing() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let delay = RecordingDelay::default();
    let executor = KeepSessionExecutor::new(&delay);
    let plan = keytog_core::keep::KeepCadence::new(3, 3, 1, jitter())
        .expect("cadence")
        .plan_session(&[1, 1], &[], 1)
        .expect("plan");

    let dek_a = ObjectDek::from_bytes([0x33; 32]);
    let mut header_a = KeepPayloadHeader::from_unix(NOW, "file").expect("header");
    header_a.name = Some("small".to_string());
    let plaintext_a = header_a.encode_with_content(b"a").expect("plaintext");
    let dek_b = ObjectDek::from_bytes([0x34; 32]);
    let header_b = KeepPayloadHeader::from_unix(NOW, "file").expect("header");
    // More than one 1 MiB chunk, but the plan reserves one.
    let plaintext_b = header_b
        .encode_with_content(&vec![0x55u8; 1_200_000])
        .expect("plaintext");

    let error = executor
        .execute(
            vault.adapter(),
            &vault.pin,
            &vault.index_store,
            &checked,
            &plan,
            &jitter(),
            &vault.epoch_key,
            &vault.principal,
            &[
                KeepRealObject {
                    object_id: KeepId::from_bytes([0x33; 16]),
                    plaintext: &plaintext_a,
                    dek: &dek_a,
                    signer: &vault.principal,
                },
                KeepRealObject {
                    object_id: KeepId::from_bytes([0x34; 16]),
                    plaintext: &plaintext_b,
                    dek: &dek_b,
                    signer: &vault.principal,
                },
            ],
            &[],
        )
        .await
        .expect_err("bucket mismatch");
    assert!(matches!(error, StorageError::CadenceUnsatisfiable));

    let state = vault.load_checked().await.expect("reload");
    assert_eq!(state.index().index_seq(), 1);
    let objects = KeepRepository::list_objects(
        vault.adapter(),
        &vault.pin,
        &state,
        &KeepKeySource {
            epoch_key: &vault.epoch_key,
        },
        &KeepLoadLimits::default(),
    )
    .await
    .expect("list");
    assert!(objects.is_empty());
}

#[tokio::test]
async fn session_rejects_malformed_kbp1_plaintext_before_writing() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let delay = RecordingDelay::default();
    let executor = KeepSessionExecutor::new(&delay);
    let plan = keytog_core::keep::KeepCadence::new(2, 2, 1, jitter())
        .expect("cadence")
        .plan_session(&[1], &[], 1)
        .expect("plan");
    let dek = ObjectDek::from_bytes([0x35; 32]);
    let error = executor
        .execute(
            vault.adapter(),
            &vault.pin,
            &vault.index_store,
            &checked,
            &plan,
            &jitter(),
            &vault.epoch_key,
            &vault.principal,
            &[KeepRealObject {
                object_id: KeepId::from_bytes([0x35; 16]),
                plaintext: b"not a KBP1 payload",
                dek: &dek,
                signer: &vault.principal,
            }],
            &[],
        )
        .await
        .expect_err("malformed payload");
    assert!(matches!(
        error,
        StorageError::Keep(KeepError::InvalidHeader)
    ));
    let state = vault.load_checked().await.expect("reload");
    assert_eq!(state.index().index_seq(), 1);
}

#[tokio::test]
async fn session_no_op_cid_must_match_the_authenticated_record() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let (item, dek, plaintext) = vault.make_item(0x51, b"noop").await;
    KeepRepository::append_item(
        vault.adapter(),
        &vault.pin,
        &checked,
        &item,
        &LiveKeepObjects::default(),
    )
    .await
    .expect("append");

    let state = vault.load_checked().await.expect("reload");
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&vault.pin).expect("verified");
    let epoch_key = epoch_copy(&vault.epoch_key);
    let context = ObjectContext {
        vault_id: vault_id(),
        zone_id: ZoneId::Keep,
        epoch: item.epoch(),
        object_id: ObjectId::new(*item.object_id().as_bytes()),
    };
    let blobs = upload_plaintext(vault.adapter(), &plaintext, &dek, &context).await;
    let later = item
        .reseal(
            &vault.pin,
            &verified,
            &vault.principal,
            &epoch_key,
            &dek,
            blobs,
        )
        .expect("reseal");
    let later_value = serde_json::to_value(&later).expect("json");
    let later_cid = keytog_core::datamodel::record_cid(&later_value)
        .expect("cid")
        .to_string();
    vault
        .adapter()
        .put_record(
            keytog_core::keep::KITEM_TYPE,
            &item.rkey().to_text(),
            &later_value,
            None,
        )
        .await
        .expect("live later version");

    let delay = RecordingDelay::default();
    let executor = KeepSessionExecutor::new(&delay);
    let plan = keytog_core::keep::KeepCadence::new(2, 2, 1, jitter())
        .expect("cadence")
        .plan_session(&[], &[1], 1)
        .expect("plan");
    let existing = [KeepExistingObject {
        item: &item,
        cid: &later_cid,
        plaintext: &plaintext,
        dek: &dek,
        epoch_key: &epoch_key,
        signer: &vault.principal,
    }];
    let error = executor
        .execute(
            vault.adapter(),
            &vault.pin,
            &vault.index_store,
            &checked,
            &plan,
            &jitter(),
            &vault.epoch_key,
            &vault.principal,
            &[],
            &existing,
        )
        .await
        .expect_err("cid disagreement");
    assert!(matches!(error, StorageError::CidMismatch));
    assert_eq!(checked.index().index_seq(), 1);
}

#[tokio::test]
async fn session_placeholder_rkeys_do_not_collide_with_existing_entries() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let (item, _, _) = vault.make_item(0x61, b"b").await;
    KeepRepository::append_item(
        vault.adapter(),
        &vault.pin,
        &checked,
        &item,
        &LiveKeepObjects::default(),
    )
    .await
    .expect("append");
    let index = vault
        .make_index(
            2,
            vec![KeepIndexEntry::new(item.object_id(), item.rkey())],
            &ObjectDek::from_bytes([0x62; 32]),
        )
        .await;
    KeepRepository::put_index(
        vault.adapter(),
        &vault.pin,
        &vault.index_store,
        &checked,
        &index,
    )
    .await
    .expect("index");

    let state = vault.load_checked().await.expect("reload");
    let checked = state.require_checked().expect("checked");
    let delay = RecordingDelay::default();
    let executor = KeepSessionExecutor::new(&delay);
    let plan = keytog_core::keep::KeepCadence::new(2, 2, 1, jitter())
        .expect("cadence")
        .plan_session(&[1], &[], 1)
        .expect("plan");
    let dek = ObjectDek::from_bytes([0x63; 32]);
    let header = KeepPayloadHeader::from_unix(NOW, "file").expect("header");
    let plaintext = header.encode_with_content(b"c").expect("plaintext");
    // The new object ID equals the existing entry's record key. A placeholder
    // derived from the object ID would falsely collide.
    let outcome = executor
        .execute(
            vault.adapter(),
            &vault.pin,
            &vault.index_store,
            &checked,
            &plan,
            &jitter(),
            &vault.epoch_key,
            &vault.principal,
            &[KeepRealObject {
                object_id: item.rkey(),
                plaintext: &plaintext,
                dek: &dek,
                signer: &vault.principal,
            }],
            &[],
        )
        .await
        .expect("session");
    assert_eq!(outcome.records(), 2);
    assert_ne!(outcome.items()[0].rkey(), item.rkey());
}

#[tokio::test]
async fn session_index_dek_is_fresh_for_each_version() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let delay = RecordingDelay::default();
    let executor = KeepSessionExecutor::new(&delay);

    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let plan = keytog_core::keep::KeepCadence::new(1, 1, 1, jitter())
        .expect("cadence")
        .plan_session(&[], &[], 1)
        .expect("plan");
    let first = executor
        .execute(
            vault.adapter(),
            &vault.pin,
            &vault.index_store,
            &checked,
            &plan,
            &jitter(),
            &vault.epoch_key,
            &vault.principal,
            &[],
            &[],
        )
        .await
        .expect("first index");
    let verified = checked.verified_head(&vault.pin).expect("verified");
    let first_dek = first
        .index()
        .open_verified(&vault.pin, &verified, &vault.epoch_key)
        .expect("open first index");
    assert_ne!(
        first_dek.expose_secret(),
        vault.index_dek.expose_secret(),
        "a session must not reuse the genesis index DEK"
    );

    let state = vault.load_checked().await.expect("reload");
    let checked = state.require_checked().expect("checked");
    let second = executor
        .execute(
            vault.adapter(),
            &vault.pin,
            &vault.index_store,
            &checked,
            &plan,
            &jitter(),
            &vault.epoch_key,
            &vault.principal,
            &[],
            &[],
        )
        .await
        .expect("second index");
    let verified = checked.verified_head(&vault.pin).expect("verified");
    let second_dek = second
        .index()
        .open_verified(&vault.pin, &verified, &vault.epoch_key)
        .expect("open second index");
    assert_ne!(first_dek.expose_secret(), second_dek.expose_secret());
}

#[tokio::test]
async fn shred_rejects_drifted_inventory_and_keeps_the_keyring() {
    let mut vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&vault.pin).expect("verified");
    let plan = KeepShredPlan::build(
        &vault.pin,
        &verified,
        checked.envelopes(),
        checked.epoch_links(),
        checked.index(),
        true,
    )
    .expect("plan");
    let mut keyring = keytog_core::keep::KeepKeyring::new();
    keyring
        .insert_epoch(1, &epoch_copy(&vault.epoch_key))
        .expect("insert");

    let target = checked.envelopes()[0].rkey().to_text();
    let hostile = HostilePdsAdapter::new(
        vault.take_adapter(),
        HostileMutation::SwapKeepField {
            collection: keytog_core::keep::KENVELOPE_TYPE.to_string(),
            rkey: target,
            field: "epoch".to_string(),
            value: serde_json::json!(2),
        },
    );
    let error = KeepRepository::shred(&hostile, &vault.pin, &checked, &plan, &mut keyring)
        .await
        .expect_err("drift");
    assert!(matches!(
        error,
        StorageError::Keep(KeepError::ShredMismatch)
    ));
    assert_eq!(keyring.len(), 1);
    assert!(
        hostile
            .inner()
            .get_record(
                keytog_core::keep::KEEP_INDEX_TYPE,
                keytog_core::keep::SINGLETON_RKEY,
            )
            .await
            .expect("index")
            .is_some()
    );
}

#[tokio::test]
async fn shred_rejects_an_omitted_key_record() {
    let mut vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&vault.pin).expect("verified");
    let plan = KeepShredPlan::build(
        &vault.pin,
        &verified,
        checked.envelopes(),
        checked.epoch_links(),
        checked.index(),
        true,
    )
    .expect("plan");
    let mut keyring = keytog_core::keep::KeepKeyring::new();
    keyring
        .insert_epoch(1, &epoch_copy(&vault.epoch_key))
        .expect("insert");

    let hostile = HostilePdsAdapter::new(
        vault.take_adapter(),
        HostileMutation::DeleteKeepRecord {
            collection: keytog_core::keep::KENVELOPE_TYPE.to_string(),
            rkey: checked.envelopes()[0].rkey().to_text(),
        },
    );
    let error = KeepRepository::shred(&hostile, &vault.pin, &checked, &plan, &mut keyring)
        .await
        .expect_err("omission");
    assert!(matches!(
        error,
        StorageError::Keep(KeepError::ShredMismatch)
    ));
    assert_eq!(keyring.len(), 1);
}

#[tokio::test]
async fn shred_conflict_keeps_inventory_and_keyring() {
    let mut vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&vault.pin).expect("verified");
    let plan = KeepShredPlan::build(
        &vault.pin,
        &verified,
        checked.envelopes(),
        checked.epoch_links(),
        checked.index(),
        true,
    )
    .expect("plan");
    let mut keyring = keytog_core::keep::KeepKeyring::new();
    keyring
        .insert_epoch(1, &epoch_copy(&vault.epoch_key))
        .expect("insert");

    let adapter = ConflictAdapter {
        inner: vault.take_adapter(),
    };
    let error = KeepRepository::shred(&adapter, &vault.pin, &checked, &plan, &mut keyring)
        .await
        .expect_err("conflict");
    assert!(matches!(error, StorageError::Conflict));
    assert_eq!(keyring.len(), 1);
    assert!(
        adapter
            .inner
            .get_record(
                keytog_core::keep::KEEP_INDEX_TYPE,
                keytog_core::keep::SINGLETON_RKEY,
            )
            .await
            .expect("index")
            .is_some()
    );
    assert!(
        adapter
            .inner
            .get_record(
                keytog_core::keep::KENVELOPE_TYPE,
                &checked.envelopes()[0].rkey().to_text(),
            )
            .await
            .expect("envelope")
            .is_some()
    );
}

#[tokio::test]
async fn duplicate_head_appends_are_idempotent_and_normalized() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let vault_id_text = vault.pin.vault_id_text();
    let head = vault
        .head_store
        .latest(vault_id_text)
        .await
        .expect("latest")
        .expect("head");
    let before = tokio::fs::metadata(vault.dir.0.join("heads.jsonl"))
        .await
        .expect("metadata")
        .len();
    vault
        .head_store
        .append(&head)
        .await
        .expect("idempotent append");
    let after = tokio::fs::metadata(vault.dir.0.join("heads.jsonl"))
        .await
        .expect("metadata")
        .len();
    assert_eq!(before, after);
    assert_eq!(
        vault
            .head_store
            .chain(vault_id_text)
            .await
            .expect("chain")
            .len(),
        1
    );

    // An older writer's exact duplicate is collapsed on read.
    let path = vault.dir.0.join("heads.jsonl");
    let line = tokio::fs::read_to_string(&path).await.expect("read");
    let line = line.lines().next().expect("line").to_string();
    tokio::fs::write(&path, format!("{line}\n{line}\n"))
        .await
        .expect("write duplicate");
    assert_eq!(
        vault
            .head_store
            .chain(vault_id_text)
            .await
            .expect("chain")
            .len(),
        1
    );
}

#[tokio::test]
async fn a_non_principal_tip_is_replayed_through_a_reopened_checkpoint() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");

    // Head 2: the pinned principal adds a device.
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&vault.pin).expect("verified");
    let second = verified
        .add_device(
            &vault.pin,
            &vault.principal,
            &vault.head.record_cid().expect("cid"),
            &vault.epoch_key,
            device(5, 5, 105, 2),
        )
        .expect("add second");
    KeepRepository::update_head(
        vault.adapter(),
        &vault.pin,
        &vault.head_store,
        &checked,
        KeepUpdate {
            head: second.head(),
            envelopes: std::slice::from_ref(second.envelope()),
            epoch_links: &[],
        },
    )
    .await
    .expect("head 2");

    // Head 3: the device enrolled at sequence 2 signs the transition.
    let state = vault.load_checked().await.expect("checked 2");
    let checked = state.require_checked().expect("checked 2");
    let verified2 = checked.verified_head(&vault.pin).expect("verified 2");
    let third = verified2
        .add_device(
            &vault.pin,
            &signing(5),
            &second.head().record_cid().expect("cid"),
            &vault.epoch_key,
            device(6, 6, 106, 3),
        )
        .expect("add third");
    KeepRepository::update_head(
        vault.adapter(),
        &vault.pin,
        &vault.head_store,
        &checked,
        KeepUpdate {
            head: third.head(),
            envelopes: std::slice::from_ref(third.envelope()),
            epoch_links: &[],
        },
    )
    .await
    .expect("head 3");

    // The remote tip is signed by a later-added device, so static
    // verification refuses it; only the local chain can prove continuity.
    assert!(matches!(
        third.head().verify(&vault.pin),
        Err(KeepError::PrincipalSignerMismatch)
    ));

    // A fresh process would reopen the checkpoint files; do the same with new
    // store handles over the same paths. The old handles must be dropped first
    // because each store holds its interprocess lock for its whole lifetime.
    let Vault {
        adapter,
        pin,
        dir,
        head_store,
        index_store,
        ..
    } = vault;
    drop((head_store, index_store));
    let reopened_heads = FileKeepHeadStore::open(&dir.0.join("heads.jsonl"), &pin)
        .await
        .expect("reopen heads");
    let reopened_index = FileKeepIndexStore::open(&dir.0.join("index.jsonl"), &pin)
        .await
        .expect("reopen index");
    let state = KeepRepository::load_state(
        adapter.as_ref().expect("adapter present"),
        &pin,
        &reopened_heads,
        &reopened_index,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("reload the non-principal tip");
    assert_eq!(state.head().head_seq(), 3);
    assert_eq!(state.head_status(), KeepCheckpointStatus::Current);
    assert!(state.rollback_checked());
    let checked = state.require_checked().expect("checked tip");
    assert_eq!(checked.head().head_seq(), 3);
    assert_eq!(
        checked
            .verified_head(&pin)
            .expect("verified tip")
            .head_seq(),
        3
    );
}

#[tokio::test]
async fn initialize_checkpoint_failure_is_repaired_by_verified_load() {
    let vault = vault().await;
    // A separate checkpoint path: the fixture's head store holds its
    // interprocess lock while this injected-failure wrapper fails every append.
    let failing = FailingHeadStore {
        inner: FileKeepHeadStore::open(&vault.dir.0.join("failing-heads.jsonl"), &vault.pin)
            .await
            .expect("head store"),
    };
    let error = KeepRepository::initialize(
        vault.adapter(),
        &vault.pin,
        &failing,
        &vault.index_store,
        &vault.head,
        &vault.envelopes,
        &vault.index,
    )
    .await
    .expect_err("checkpoint failure");
    assert!(matches!(error, StorageError::Config(_)));

    // Both remote singletons exist, so a verified load repairs the baseline.
    assert!(
        vault
            .adapter()
            .get_record(
                keytog_core::keep::KEEP_HEAD_TYPE,
                keytog_core::keep::SINGLETON_RKEY,
            )
            .await
            .expect("head")
            .is_some()
    );
    assert!(
        vault
            .adapter()
            .get_record(
                keytog_core::keep::KEEP_INDEX_TYPE,
                keytog_core::keep::SINGLETON_RKEY,
            )
            .await
            .expect("index")
            .is_some()
    );
    let repaired = vault.load().await.expect("verified repair");
    assert_eq!(repaired.head().head_seq(), 1);
    assert_eq!(repaired.index().index_seq(), 1);
    // The repair establishes the baseline; the next verified load is checked.
    let checked = vault.load().await.expect("second load");
    assert!(checked.rollback_checked());
}

#[tokio::test]
async fn head_byte_cap_is_enforced() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let limits = KeepLoadLimits {
        max_head_bytes: 64,
        ..KeepLoadLimits::default()
    };
    let error = KeepRepository::load_state(
        vault.adapter(),
        &vault.pin,
        &vault.head_store,
        &vault.index_store,
        &limits,
    )
    .await
    .expect_err("head cap");
    assert!(matches!(error, StorageError::ResourceLimit));
}

#[tokio::test]
async fn checkpoint_paths_scoped_to_a_temp_dir_append_and_reread() {
    let vault = vault().await;
    let dir = TestDir::new();
    let head_name = dir.0.join("heads.jsonl");
    let index_name = dir.0.join("index.jsonl");
    let head_store = FileKeepHeadStore::open(&head_name, &vault.pin)
        .await
        .expect("scoped head store");
    let index_store = FileKeepIndexStore::open(&index_name, &vault.pin)
        .await
        .expect("scoped index store");
    let head = StoredKeepHead::from_parts(
        vault.head.clone(),
        vault.head.record_cid().expect("cid").to_string(),
        &vault.pin,
    )
    .expect("stored head");
    head_store.append(&head).await.expect("head append");
    let verified = vault.verified();
    let index = StoredKeepIndex::from_parts(
        vault.index.clone(),
        vault.index.record_cid().expect("cid").to_string(),
        &vault.pin,
        &verified,
    )
    .expect("stored index");
    index_store
        .append(&index, &verified)
        .await
        .expect("index append");
    assert_eq!(
        head_store
            .chain(vault.pin.vault_id_text())
            .await
            .expect("chain")
            .len(),
        1
    );
    assert!(
        index_store
            .latest(vault.pin.vault_id_text(), &verified)
            .await
            .expect("latest")
            .is_some()
    );
    // `dir` drops with the test and removes both files on every exit path.
}

#[tokio::test]
async fn truncated_keep_head_reports_rollback_not_a_zone_substitution() {
    let mut vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&vault.pin).expect("verified");
    let plan = verified
        .add_device(
            &vault.pin,
            &vault.principal,
            &vault.head.record_cid().expect("cid"),
            &vault.epoch_key,
            device(5, 5, 105, 2),
        )
        .expect("add device");
    KeepRepository::update_head(
        vault.adapter(),
        &vault.pin,
        &vault.head_store,
        &checked,
        KeepUpdate {
            head: plan.head(),
            envelopes: std::slice::from_ref(plan.envelope()),
            epoch_links: &[],
        },
    )
    .await
    .expect("update");

    let hostile = HostilePdsAdapter::new(
        vault.take_adapter(),
        HostileMutation::TruncateKeepHead { head_seq: 1 },
    );
    hostile.observe_keep_head(&serde_json::to_value(&vault.head).expect("head json"));
    // Observed last, so a sequence-only selector would pick the wrong zone.
    hostile.observe_castle_head(&serde_json::json!({
        "$type": "dev.keytog.castleHead",
        "headSeq": 1
    }));
    let error = KeepRepository::load_state(
        &hostile,
        &vault.pin,
        &vault.head_store,
        &vault.index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect_err("rollback");
    assert!(matches!(error, StorageError::Keep(KeepError::HeadRollback)));
}

#[tokio::test]
async fn initialize_rejects_a_different_repository() {
    let vault = vault().await;
    let wrong = MemoryAdapter::new("did:plc:zyxwvutsrqponmlkjihgfedcba").expect("adapter");
    let error = KeepRepository::initialize(
        &wrong,
        &vault.pin,
        &vault.head_store,
        &vault.index_store,
        &vault.head,
        &vault.envelopes,
        &vault.index,
    )
    .await
    .expect_err("wrong repository");
    assert!(matches!(error, StorageError::Config(_)));
    assert!(
        wrong
            .get_record(
                keytog_core::keep::KEEP_HEAD_TYPE,
                keytog_core::keep::SINGLETON_RKEY,
            )
            .await
            .expect("head")
            .is_none()
    );
}

#[tokio::test]
async fn head_chain_cap_is_enforced_on_load() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let verified = vault.verified();
    let plan = verified
        .add_device(
            &vault.pin,
            &vault.principal,
            &vault.head.record_cid().expect("cid"),
            &vault.epoch_key,
            device(5, 5, 105, 2),
        )
        .expect("add device");
    // Write the successor records remotely without advancing the local chain.
    vault
        .adapter()
        .create_record(
            keytog_core::keep::KENVELOPE_TYPE,
            &plan.envelope().rkey().to_text(),
            &serde_json::to_value(plan.envelope()).expect("envelope json"),
        )
        .await
        .expect("remote envelope");
    vault
        .adapter()
        .put_record(
            keytog_core::keep::KEEP_HEAD_TYPE,
            keytog_core::keep::SINGLETON_RKEY,
            &serde_json::to_value(plan.head()).expect("json"),
            None,
        )
        .await
        .expect("remote advance");

    let limits = KeepLoadLimits {
        max_head_chain: 1,
        ..KeepLoadLimits::default()
    };
    let error = KeepRepository::load_state(
        vault.adapter(),
        &vault.pin,
        &vault.head_store,
        &vault.index_store,
        &limits,
    )
    .await
    .expect_err("load cap");
    assert!(matches!(error, StorageError::ResourceLimit));
    assert_eq!(
        vault
            .head_store
            .chain(vault.pin.vault_id_text())
            .await
            .expect("chain")
            .len(),
        1
    );
}

#[tokio::test]
async fn head_update_refuses_to_grow_the_local_chain_past_the_cap() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&vault.pin).expect("verified");
    let first = verified
        .add_device(
            &vault.pin,
            &vault.principal,
            &vault.head.record_cid().expect("cid"),
            &vault.epoch_key,
            device(5, 5, 105, 2),
        )
        .expect("first update");
    KeepRepository::update_head(
        vault.adapter(),
        &vault.pin,
        &vault.head_store,
        &checked,
        KeepUpdate {
            head: first.head(),
            envelopes: std::slice::from_ref(first.envelope()),
            epoch_links: &[],
        },
    )
    .await
    .expect("first update");

    let capped = KeepRepository::load_state(
        vault.adapter(),
        &vault.pin,
        &vault.head_store,
        &vault.index_store,
        &KeepLoadLimits {
            max_head_chain: 2,
            ..KeepLoadLimits::default()
        },
    )
    .await
    .expect("capped baseline");
    let checked = capped.require_checked().expect("checked");
    let second = checked
        .verified_head(&vault.pin)
        .expect("verified")
        .add_device(
            &vault.pin,
            &vault.principal,
            &first.head().record_cid().expect("cid"),
            &vault.epoch_key,
            device(6, 6, 106, 3),
        )
        .expect("second update");
    let error = KeepRepository::update_head(
        vault.adapter(),
        &vault.pin,
        &vault.head_store,
        &checked,
        KeepUpdate {
            head: second.head(),
            envelopes: std::slice::from_ref(second.envelope()),
            epoch_links: &[],
        },
    )
    .await
    .expect_err("update cap");
    assert!(matches!(error, StorageError::ResourceLimit));
    assert_eq!(
        vault
            .head_store
            .chain(vault.pin.vault_id_text())
            .await
            .expect("chain")
            .len(),
        2
    );
}

async fn record_count(adapter: &impl StorageAdapter, collection: &str) -> usize {
    let mut total = 0usize;
    let mut cursor: Option<String> = None;
    loop {
        let page = adapter
            .list_records(collection, cursor.as_deref(), 50)
            .await
            .expect("list");
        total += page.records.len();
        match page.cursor {
            Some(next) => cursor = Some(next),
            None => return total,
        }
    }
}

struct MissingBlobAdapter {
    inner: MemoryAdapter,
    missing: String,
}

#[async_trait]
impl StorageAdapter for MissingBlobAdapter {
    fn repository_did(&self) -> Option<&str> {
        Some(self.inner.repository_did())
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
        self.inner.create_record(collection, rkey, value).await
    }

    async fn put_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &serde_json::Value,
        swap_cid: Option<&str>,
    ) -> Result<RecordRef, StorageError> {
        self.inner
            .put_record(collection, rkey, value, swap_cid)
            .await
    }

    async fn delete_record(&self, collection: &str, rkey: &str) -> Result<(), StorageError> {
        self.inner.delete_record(collection, rkey).await
    }

    async fn upload_blob(&self, bytes: &[u8], content_type: &str) -> Result<BlobRef, StorageError> {
        self.inner.upload_blob(bytes, content_type).await
    }

    async fn get_blob(&self, cid: &str) -> Result<Vec<u8>, StorageError> {
        if cid == self.missing {
            return Err(StorageError::NotFound);
        }
        self.inner.get_blob(cid).await
    }

    async fn apply_writes(&self, writes: &[RecordWrite]) -> Result<(), StorageError> {
        self.inner.apply_writes(writes).await
    }

    async fn repo_revision(&self) -> Result<Option<StoreRevision>, StorageError> {
        self.inner.repo_revision().await
    }

    async fn apply_writes_at(
        &self,
        expected: Option<&StoreRevision>,
        writes: &[RecordWrite],
    ) -> Result<(), StorageError> {
        self.inner.apply_writes_at(expected, writes).await
    }
}

struct DroppingDeletesAdapter {
    inner: MemoryAdapter,
}

#[async_trait]
impl StorageAdapter for DroppingDeletesAdapter {
    fn repository_did(&self) -> Option<&str> {
        Some(self.inner.repository_did())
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
        self.inner.create_record(collection, rkey, value).await
    }

    async fn put_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &serde_json::Value,
        swap_cid: Option<&str>,
    ) -> Result<RecordRef, StorageError> {
        self.inner
            .put_record(collection, rkey, value, swap_cid)
            .await
    }

    async fn delete_record(&self, collection: &str, rkey: &str) -> Result<(), StorageError> {
        self.inner.delete_record(collection, rkey).await
    }

    async fn upload_blob(&self, bytes: &[u8], content_type: &str) -> Result<BlobRef, StorageError> {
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
        self.inner.apply_writes_at(expected, &kept).await
    }
}

struct ConflictAdapter {
    inner: MemoryAdapter,
}

#[async_trait]
impl StorageAdapter for ConflictAdapter {
    fn repository_did(&self) -> Option<&str> {
        Some(self.inner.repository_did())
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
        self.inner.create_record(collection, rkey, value).await
    }

    async fn put_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &serde_json::Value,
        swap_cid: Option<&str>,
    ) -> Result<RecordRef, StorageError> {
        self.inner
            .put_record(collection, rkey, value, swap_cid)
            .await
    }

    async fn delete_record(&self, collection: &str, rkey: &str) -> Result<(), StorageError> {
        self.inner.delete_record(collection, rkey).await
    }

    async fn upload_blob(&self, bytes: &[u8], content_type: &str) -> Result<BlobRef, StorageError> {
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

    async fn apply_writes_at(
        &self,
        _expected: Option<&StoreRevision>,
        _writes: &[RecordWrite],
    ) -> Result<(), StorageError> {
        Err(StorageError::Conflict)
    }
}

struct FailingHeadStore {
    inner: FileKeepHeadStore,
}

#[async_trait]
impl KeepHeadStore for FailingHeadStore {
    async fn append(&self, _head: &StoredKeepHead) -> Result<(), StorageError> {
        Err(StorageError::Config("injected head checkpoint failure"))
    }

    async fn latest(&self, vault_id: &str) -> Result<Option<StoredKeepHead>, StorageError> {
        self.inner.latest(vault_id).await
    }

    async fn chain(&self, vault_id: &str) -> Result<Vec<StoredKeepHead>, StorageError> {
        self.inner.chain(vault_id).await
    }
}

#[tokio::test]
async fn load_rejects_an_unverified_index_store_checkpoint() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let mut value = serde_json::to_value(&vault.index).expect("index json");
    value["epoch"] = serde_json::json!(2);
    let cid = keytog_core::datamodel::record_cid(&value)
        .expect("cid")
        .to_string();
    let forged: StoredKeepIndex =
        serde_json::from_value(serde_json::json!({ "index": value, "cid": cid }))
            .expect("forged checkpoint");
    let store = CorruptIndexStore {
        // A separate path: the fixture's index store holds its interprocess
        // lock, and this wrapper serves only the forged latest entry.
        inner: FileKeepIndexStore::open(&vault.dir.0.join("corrupt-index.jsonl"), &vault.pin)
            .await
            .expect("index store"),
        forged,
    };
    let error = KeepRepository::load_state(
        vault.adapter(),
        &vault.pin,
        &vault.head_store,
        &store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect_err("forged checkpoint");
    assert!(matches!(error, StorageError::Keep(_)));
}

struct CorruptIndexStore {
    inner: FileKeepIndexStore,
    forged: StoredKeepIndex,
}

#[async_trait]
impl KeepIndexStore for CorruptIndexStore {
    async fn append(
        &self,
        index: &StoredKeepIndex,
        head: &VerifiedKeepHead<'_>,
    ) -> Result<(), StorageError> {
        self.inner.append(index, head).await
    }

    async fn latest(
        &self,
        _vault_id: &str,
        _head: &VerifiedKeepHead<'_>,
    ) -> Result<Option<StoredKeepIndex>, StorageError> {
        Ok(Some(self.forged.clone()))
    }
}

#[tokio::test]
async fn session_accepts_over_padded_reservations() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let delay = RecordingDelay::default();
    let executor = KeepSessionExecutor::new(&delay);
    // One-chunk item and index deliberately reserved as two chunks each.
    let plan = keytog_core::keep::KeepCadence::new(4, 2, 1, jitter())
        .expect("cadence")
        .plan_session(&[2], &[], 2)
        .expect("plan");
    let dek = ObjectDek::from_bytes([0x71; 32]);
    let header = KeepPayloadHeader::from_unix(NOW, "file").expect("header");
    let plaintext = header.encode_with_content(b"padded").expect("plaintext");
    let outcome = executor
        .execute(
            vault.adapter(),
            &vault.pin,
            &vault.index_store,
            &checked,
            &plan,
            &jitter(),
            &vault.epoch_key,
            &vault.principal,
            &[KeepRealObject {
                object_id: KeepId::from_bytes([0x71; 16]),
                plaintext: &plaintext,
                dek: &dek,
                signer: &vault.principal,
            }],
            &[],
        )
        .await
        .expect("over-padded session");
    assert_eq!(outcome.uploads(), 4);
    assert_eq!(outcome.items()[0].blobs().len(), 2);
    assert_eq!(outcome.index().blobs().len(), 2);
}

#[tokio::test]
async fn rotation_without_link_is_not_written() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&vault.pin).expect("verified");
    let rotation = verified
        .rotate_epoch(
            &vault.pin,
            &vault.principal,
            &vault.head.record_cid().expect("head CID"),
            &vault.epoch_key,
            EpochKey::generate(2).expect("epoch 2"),
        )
        .expect("rotation");
    let staged: Vec<Kenvelope> = rotation.envelopes().into_iter().cloned().collect();
    let before = vault.head.record_cid().expect("head CID").to_string();

    let error = KeepRepository::update_head(
        vault.adapter(),
        &vault.pin,
        &vault.head_store,
        &checked,
        KeepUpdate {
            head: rotation.head(),
            envelopes: &staged,
            epoch_links: &[],
        },
    )
    .await
    .expect_err("rotation without link must fail");
    assert!(matches!(error, StorageError::Keep(KeepError::ChainBroken)));
    let after = vault
        .adapter()
        .get_record(
            keytog_core::keep::KEEP_HEAD_TYPE,
            keytog_core::keep::SINGLETON_RKEY,
        )
        .await
        .expect("head")
        .expect("head present")
        .cid;
    assert_eq!(after, before);
    assert_eq!(
        vault
            .head_store
            .chain(vault.pin.vault_id_text())
            .await
            .expect("head chain")
            .len(),
        1
    );
    for envelope in &staged {
        assert!(
            vault
                .adapter()
                .get_record(
                    keytog_core::keep::KENVELOPE_TYPE,
                    &envelope.rkey().to_text(),
                )
                .await
                .expect("envelope")
                .is_none()
        );
    }
    assert!(
        vault
            .adapter()
            .get_record(
                keytog_core::keep::KEEP_EPOCH_LINK_TYPE,
                &rotation.epoch_link().rkey().to_text(),
            )
            .await
            .expect("epoch link")
            .is_none()
    );
}

#[tokio::test]
async fn rotation_missing_device_envelope_is_not_written() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&vault.pin).expect("verified");
    let rotation = verified
        .rotate_epoch(
            &vault.pin,
            &vault.principal,
            &vault.head.record_cid().expect("head CID"),
            &vault.epoch_key,
            EpochKey::generate(2).expect("epoch 2"),
        )
        .expect("rotation");
    let staged: Vec<Kenvelope> = rotation.envelopes().into_iter().cloned().collect();
    let mut incomplete = rotation.device_envelopes()[1..].to_vec();
    incomplete.push(rotation.recovery_envelope().clone());
    let before = vault.head.record_cid().expect("head CID").to_string();

    let error = KeepRepository::update_head(
        vault.adapter(),
        &vault.pin,
        &vault.head_store,
        &checked,
        KeepUpdate {
            head: rotation.head(),
            envelopes: &incomplete,
            epoch_links: std::slice::from_ref(rotation.epoch_link()),
        },
    )
    .await
    .expect_err("incomplete rotation must fail");
    assert!(matches!(
        error,
        StorageError::Keep(KeepError::Audit(
            keytog_core::keep::KeepAuditError::Unclean { missing: 1, .. }
        ))
    ));
    let after = vault
        .adapter()
        .get_record(
            keytog_core::keep::KEEP_HEAD_TYPE,
            keytog_core::keep::SINGLETON_RKEY,
        )
        .await
        .expect("head")
        .expect("head present")
        .cid;
    assert_eq!(after, before);
    for envelope in &staged {
        assert!(
            vault
                .adapter()
                .get_record(
                    keytog_core::keep::KENVELOPE_TYPE,
                    &envelope.rkey().to_text(),
                )
                .await
                .expect("envelope")
                .is_none()
        );
    }
    assert!(
        vault
            .adapter()
            .get_record(
                keytog_core::keep::KEEP_EPOCH_LINK_TYPE,
                &rotation.epoch_link().rkey().to_text(),
            )
            .await
            .expect("epoch link")
            .is_none()
    );
}

async fn commit_epoch_two_rotation(vault: &Vault) -> keytog_core::keep::KeepRotation {
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&vault.pin).expect("verified");
    let rotation = verified
        .rotate_epoch(
            &vault.pin,
            &vault.principal,
            &vault.head.record_cid().expect("head CID"),
            &vault.epoch_key,
            EpochKey::generate(2).expect("epoch 2"),
        )
        .expect("rotation");
    let mut envelopes = rotation.device_envelopes().to_vec();
    envelopes.push(rotation.recovery_envelope().clone());
    KeepRepository::update_head(
        vault.adapter(),
        &vault.pin,
        &vault.head_store,
        &checked,
        KeepUpdate {
            head: rotation.head(),
            envelopes: &envelopes,
            epoch_links: std::slice::from_ref(rotation.epoch_link()),
        },
    )
    .await
    .expect("commit rotation");
    rotation
}

#[tokio::test]
async fn multi_epoch_shred_deletes_the_epoch_link_and_names_all_epochs() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let rotation = commit_epoch_two_rotation(&vault).await;
    let state = vault.load_checked().await.expect("reloaded rotation");
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&vault.pin).expect("verified");
    let plan = KeepShredPlan::build(
        &vault.pin,
        &verified,
        checked.envelopes(),
        checked.epoch_links(),
        checked.index(),
        true,
    )
    .expect("multi-epoch shred plan");
    assert_eq!(plan.epoch_link_rkeys().len(), 1);
    assert_eq!(plan.epochs_destroyed().collect::<Vec<_>>(), vec![1, 2]);
    let link_rkey = rotation.epoch_link().rkey().to_text();
    let mut keyring = keytog_core::keep::KeepKeyring::new();
    keyring
        .insert_epoch(1, &epoch_copy(&vault.epoch_key))
        .expect("epoch 1");
    keyring
        .insert_epoch(2, rotation.next_epoch_key())
        .expect("epoch 2");

    KeepRepository::shred(vault.adapter(), &vault.pin, &checked, &plan, &mut keyring)
        .await
        .expect("multi-epoch shred");
    assert!(keyring.is_empty());
    assert!(
        vault
            .adapter()
            .get_record(keytog_core::keep::KEEP_EPOCH_LINK_TYPE, &link_rkey)
            .await
            .expect("deleted link")
            .is_none()
    );
    assert_eq!(
        record_count(vault.adapter(), keytog_core::keep::KENVELOPE_TYPE).await,
        0
    );
    assert!(matches!(vault.load().await, Err(StorageError::NotFound)));
}

#[tokio::test]
async fn shred_rejects_an_omitted_epoch_link_and_keeps_the_keyring() {
    let mut vault = vault().await;
    vault.initialize().await.expect("initialize");
    let rotation = commit_epoch_two_rotation(&vault).await;
    let state = vault.load_checked().await.expect("reloaded rotation");
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&vault.pin).expect("verified");
    let plan = KeepShredPlan::build(
        &vault.pin,
        &verified,
        checked.envelopes(),
        checked.epoch_links(),
        checked.index(),
        true,
    )
    .expect("multi-epoch shred plan");
    let target = rotation.epoch_link().rkey().to_text();
    let mut keyring = keytog_core::keep::KeepKeyring::new();
    keyring
        .insert_epoch(1, &epoch_copy(&vault.epoch_key))
        .expect("epoch 1");
    keyring
        .insert_epoch(2, rotation.next_epoch_key())
        .expect("epoch 2");
    let hostile = HostilePdsAdapter::new(
        vault.take_adapter(),
        HostileMutation::DeleteKeepRecord {
            collection: keytog_core::keep::KEEP_EPOCH_LINK_TYPE.to_string(),
            rkey: target.clone(),
        },
    );

    let error = KeepRepository::shred(&hostile, &vault.pin, &checked, &plan, &mut keyring)
        .await
        .expect_err("omitted epoch link must stop shred");
    assert!(matches!(
        error,
        StorageError::Keep(KeepError::ShredMismatch)
    ));
    assert_eq!(keyring.len(), 2);
    assert!(keyring.epoch(1).is_some());
    assert!(keyring.epoch(2).is_some());
    assert!(
        hostile
            .inner()
            .get_record(keytog_core::keep::KEEP_EPOCH_LINK_TYPE, &target)
            .await
            .expect("physical link")
            .is_some()
    );
    assert!(
        hostile
            .inner()
            .get_record(
                keytog_core::keep::KEEP_INDEX_TYPE,
                keytog_core::keep::SINGLETON_RKEY,
            )
            .await
            .expect("index")
            .is_some()
    );
}

#[derive(Clone, Copy)]
enum BlobMutation {
    Flip,
    Truncate,
    Extend,
    Missing,
}

struct InterceptAdapter<A: StorageAdapter> {
    inner: A,
    blob_mutation: Option<(String, BlobMutation)>,
    wrong_upload_size: bool,
    uploads: AtomicUsize,
    record_writes: AtomicUsize,
}

impl<A: StorageAdapter> InterceptAdapter<A> {
    fn new(inner: A) -> Self {
        Self {
            inner,
            blob_mutation: None,
            wrong_upload_size: false,
            uploads: AtomicUsize::new(0),
            record_writes: AtomicUsize::new(0),
        }
    }

    fn with_blob_mutation(mut self, cid: String, mutation: BlobMutation) -> Self {
        self.blob_mutation = Some((cid, mutation));
        self
    }

    fn with_wrong_upload_size(mut self) -> Self {
        self.wrong_upload_size = true;
        self
    }

    fn upload_count(&self) -> usize {
        self.uploads.load(Ordering::Relaxed)
    }

    fn record_write_count(&self) -> usize {
        self.record_writes.load(Ordering::Relaxed)
    }
}

#[async_trait]
impl<A: StorageAdapter> StorageAdapter for InterceptAdapter<A> {
    fn repository_did(&self) -> Option<&str> {
        self.inner.repository_did()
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
        self.record_writes.fetch_add(1, Ordering::Relaxed);
        self.inner.create_record(collection, rkey, value).await
    }

    async fn put_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &serde_json::Value,
        swap_cid: Option<&str>,
    ) -> Result<RecordRef, StorageError> {
        self.record_writes.fetch_add(1, Ordering::Relaxed);
        self.inner
            .put_record(collection, rkey, value, swap_cid)
            .await
    }

    async fn delete_record(&self, collection: &str, rkey: &str) -> Result<(), StorageError> {
        self.record_writes.fetch_add(1, Ordering::Relaxed);
        self.inner.delete_record(collection, rkey).await
    }

    async fn upload_blob(&self, bytes: &[u8], content_type: &str) -> Result<BlobRef, StorageError> {
        self.uploads.fetch_add(1, Ordering::Relaxed);
        let mut reference = self.inner.upload_blob(bytes, content_type).await?;
        if self.wrong_upload_size {
            reference.size += 1;
        }
        Ok(reference)
    }

    async fn get_blob(&self, cid: &str) -> Result<Vec<u8>, StorageError> {
        let mut bytes = self.inner.get_blob(cid).await?;
        let Some((target, mutation)) = &self.blob_mutation else {
            return Ok(bytes);
        };
        if target != cid {
            return Ok(bytes);
        }
        match mutation {
            BlobMutation::Flip => {
                let midpoint = bytes.len() / 2;
                bytes[midpoint] ^= 1;
                Ok(bytes)
            }
            BlobMutation::Truncate => {
                bytes.pop();
                Ok(bytes)
            }
            BlobMutation::Extend => {
                bytes.push(0);
                Ok(bytes)
            }
            BlobMutation::Missing => Err(StorageError::NotFound),
        }
    }

    async fn apply_writes(&self, writes: &[RecordWrite]) -> Result<(), StorageError> {
        self.record_writes.fetch_add(1, Ordering::Relaxed);
        self.inner.apply_writes(writes).await
    }

    async fn repo_revision(&self) -> Result<Option<StoreRevision>, StorageError> {
        self.inner.repo_revision().await
    }

    async fn apply_writes_at(
        &self,
        expected: Option<&StoreRevision>,
        writes: &[RecordWrite],
    ) -> Result<(), StorageError> {
        self.record_writes.fetch_add(1, Ordering::Relaxed);
        self.inner.apply_writes_at(expected, writes).await
    }
}

async fn vault_with_two_indexed_items() -> (Vault, Kitem, Kitem) {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let (target, _, _) = vault.make_item(0x61, b"target").await;
    let (survivor, _, _) = vault.make_item(0x62, b"survivor").await;
    KeepRepository::append_item(
        vault.adapter(),
        &vault.pin,
        &checked,
        &target,
        &LiveKeepObjects::default(),
    )
    .await
    .expect("append target");
    KeepRepository::append_item(
        vault.adapter(),
        &vault.pin,
        &checked,
        &survivor,
        &LiveKeepObjects::new([target.object_id()]),
    )
    .await
    .expect("append survivor");
    let index = vault
        .make_index(
            checked.index().index_seq() + 1,
            vec![
                KeepIndexEntry::new(target.object_id(), target.rkey()),
                KeepIndexEntry::new(survivor.object_id(), survivor.rkey()),
            ],
            &ObjectDek::from_bytes([0x63; 32]),
        )
        .await;
    KeepRepository::put_index(
        vault.adapter(),
        &vault.pin,
        &vault.index_store,
        &checked,
        &index,
    )
    .await
    .expect("index");
    (vault, target, survivor)
}

async fn tampered_item_load_error(mutation: BlobMutation) -> (StorageError, Vec<u8>) {
    let (mut vault, target, survivor) = vault_with_two_indexed_items().await;
    let target_cid = target.blobs()[0].cid.clone();
    let adapter =
        InterceptAdapter::new(vault.take_adapter()).with_blob_mutation(target_cid, mutation);
    let state = KeepRepository::load_state(
        &adapter,
        &vault.pin,
        &vault.head_store,
        &vault.index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("load state");
    let error = KeepRepository::load_object(
        &adapter,
        &vault.pin,
        &state,
        &target.rkey().to_text(),
        &KeepKeySource {
            epoch_key: &vault.epoch_key,
        },
        &KeepLoadLimits::default(),
    )
    .await
    .expect_err("tampered blob must not load");
    let other = KeepRepository::load_object(
        &adapter,
        &vault.pin,
        &state,
        &survivor.rkey().to_text(),
        &KeepKeySource {
            epoch_key: &vault.epoch_key,
        },
        &KeepLoadLimits::default(),
    )
    .await
    .expect("unrelated object still loads");
    (error, other.content().to_vec())
}

#[tokio::test]
async fn flipped_blob_fails_cid_verification_and_other_objects_still_load() {
    let (error, other) = tampered_item_load_error(BlobMutation::Flip).await;
    assert!(matches!(error, StorageError::CidMismatch));
    assert_eq!(other, b"survivor");
}

#[tokio::test]
async fn truncated_blob_fails_size_verification_and_other_objects_still_load() {
    let (error, other) = tampered_item_load_error(BlobMutation::Truncate).await;
    assert!(matches!(error, StorageError::SizeMismatch));
    assert_eq!(other, b"survivor");
}

#[tokio::test]
async fn extended_blob_fails_size_verification_and_other_objects_still_load() {
    let (error, other) = tampered_item_load_error(BlobMutation::Extend).await;
    assert!(matches!(error, StorageError::SizeMismatch));
    assert_eq!(other, b"survivor");
}

#[tokio::test]
async fn missing_blob_is_not_found_and_other_objects_still_load() {
    let (error, other) = tampered_item_load_error(BlobMutation::Missing).await;
    assert!(matches!(error, StorageError::NotFound));
    assert_eq!(other, b"survivor");
}

async fn append_item_blob_error(mutation: BlobMutation) -> StorageError {
    let mut vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let (item, _, _) = vault.make_item(0x64, b"uncommitted").await;
    let index_cid = state.index_cid().to_string();
    let adapter = InterceptAdapter::new(vault.take_adapter())
        .with_blob_mutation(item.blobs()[0].cid.clone(), mutation);
    let error = KeepRepository::append_item(
        &adapter,
        &vault.pin,
        &checked,
        &item,
        &LiveKeepObjects::default(),
    )
    .await
    .expect_err("bad blob must reject append");
    assert_eq!(
        record_count(&adapter, keytog_core::keep::KITEM_TYPE).await,
        0
    );
    assert_eq!(adapter.record_write_count(), 0);
    assert_eq!(
        adapter
            .get_record(
                keytog_core::keep::KEEP_INDEX_TYPE,
                keytog_core::keep::SINGLETON_RKEY,
            )
            .await
            .expect("index")
            .expect("index present")
            .cid,
        index_cid
    );
    error
}

#[tokio::test]
async fn append_item_rejects_wrong_cid_blob_without_writing_a_kitem() {
    let error = append_item_blob_error(BlobMutation::Flip).await;
    assert!(matches!(error, StorageError::CidMismatch));
}

#[tokio::test]
async fn append_item_rejects_wrong_size_blob_without_writing_a_kitem() {
    let error = append_item_blob_error(BlobMutation::Truncate).await;
    assert!(matches!(error, StorageError::SizeMismatch));
}

#[tokio::test]
async fn session_upload_counts_are_observed_by_the_adapter() {
    let mut vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let adapter = InterceptAdapter::new(vault.take_adapter());
    let plan = keytog_core::keep::KeepCadence::new(6, 2, 3, jitter())
        .expect("cadence")
        .plan_session(&[1], &[], 1)
        .expect("plan");
    let dek = ObjectDek::from_bytes([0x81; 32]);
    let plaintext = KeepPayloadHeader::from_unix(NOW, "file")
        .expect("header")
        .encode_with_content(b"counted session")
        .expect("plaintext");
    let delay = RecordingDelay::default();
    let outcome = KeepSessionExecutor::new(&delay)
        .execute(
            &adapter,
            &vault.pin,
            &vault.index_store,
            &checked,
            &plan,
            &jitter(),
            &vault.epoch_key,
            &vault.principal,
            &[KeepRealObject {
                object_id: KeepId::from_bytes([0x81; 16]),
                plaintext: &plaintext,
                dek: &dek,
                signer: &vault.principal,
            }],
            &[],
        )
        .await
        .expect("counted session");
    assert_eq!(adapter.upload_count(), outcome.uploads());
    assert_eq!(outcome.uploads(), plan.upload_count() as usize);
    assert_eq!(adapter.upload_count(), 6);
    assert_eq!(adapter.record_write_count(), 2);
}

#[tokio::test]
async fn session_non_generic_mime_exhausts_attempts_without_record_writes() {
    let mut vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let index_cid = state.index_cid().to_string();
    let hostile = HostilePdsAdapter::new(
        vault.take_adapter(),
        HostileMutation::MimeOverride {
            mime_type: "image/png".to_string(),
        },
    );
    let adapter = InterceptAdapter::new(hostile);
    let plan = keytog_core::keep::KeepCadence::new(6, 2, 3, jitter())
        .expect("cadence")
        .plan_session(&[1], &[], 1)
        .expect("plan");
    let dek = ObjectDek::from_bytes([0x82; 32]);
    let plaintext = KeepPayloadHeader::from_unix(NOW, "file")
        .expect("header")
        .encode_with_content(b"non-generic session")
        .expect("plaintext");
    let delay = RecordingDelay::default();
    let error = KeepSessionExecutor::new(&delay)
        .execute(
            &adapter,
            &vault.pin,
            &vault.index_store,
            &checked,
            &plan,
            &jitter(),
            &vault.epoch_key,
            &vault.principal,
            &[KeepRealObject {
                object_id: KeepId::from_bytes([0x82; 16]),
                plaintext: &plaintext,
                dek: &dek,
                signer: &vault.principal,
            }],
            &[],
        )
        .await
        .expect_err("non-generic MIME must abort the session");
    assert!(matches!(error, StorageError::MimeNotGeneric));
    assert_eq!(adapter.upload_count(), 3);
    assert_eq!(adapter.record_write_count(), 0);
    assert_eq!(
        record_count(&adapter, keytog_core::keep::KITEM_TYPE).await,
        0
    );
    assert_eq!(
        adapter
            .get_record(
                keytog_core::keep::KEEP_INDEX_TYPE,
                keytog_core::keep::SINGLETON_RKEY,
            )
            .await
            .expect("index")
            .expect("index present")
            .cid,
        index_cid
    );
}

#[tokio::test]
async fn session_size_mismatch_does_not_retry_or_write_records() {
    let mut vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let index_cid = state.index_cid().to_string();
    let adapter = InterceptAdapter::new(vault.take_adapter()).with_wrong_upload_size();
    let plan = keytog_core::keep::KeepCadence::new(6, 2, 3, jitter())
        .expect("cadence")
        .plan_session(&[1], &[], 1)
        .expect("plan");
    let dek = ObjectDek::from_bytes([0x83; 32]);
    let plaintext = KeepPayloadHeader::from_unix(NOW, "file")
        .expect("header")
        .encode_with_content(b"size mismatch session")
        .expect("plaintext");
    let delay = RecordingDelay::default();
    let error = KeepSessionExecutor::new(&delay)
        .execute(
            &adapter,
            &vault.pin,
            &vault.index_store,
            &checked,
            &plan,
            &jitter(),
            &vault.epoch_key,
            &vault.principal,
            &[KeepRealObject {
                object_id: KeepId::from_bytes([0x83; 16]),
                plaintext: &plaintext,
                dek: &dek,
                signer: &vault.principal,
            }],
            &[],
        )
        .await
        .expect_err("size mismatch must abort before retries");
    assert!(matches!(error, StorageError::SizeMismatch));
    assert_eq!(adapter.upload_count(), 1);
    assert_eq!(adapter.record_write_count(), 0);
    assert_eq!(
        record_count(&adapter, keytog_core::keep::KITEM_TYPE).await,
        0
    );
    assert_eq!(
        adapter
            .get_record(
                keytog_core::keep::KEEP_INDEX_TYPE,
                keytog_core::keep::SINGLETON_RKEY,
            )
            .await
            .expect("index")
            .expect("index present")
            .cid,
        index_cid
    );
}

#[tokio::test]
async fn relocated_kitem_and_epoch_link_fail_with_rkey_mismatch() {
    // A relocated `kitem` is rejected by the listing path that verifies every
    // stored item against its AT-URI.
    let mut vault1 = vault().await;
    vault1.initialize().await.expect("initialize");
    let state = vault1.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let (item, _, _) = vault1.make_item(0x84, b"relocated item").await;
    KeepRepository::append_item(
        vault1.adapter(),
        &vault1.pin,
        &checked,
        &item,
        &LiveKeepObjects::default(),
    )
    .await
    .expect("append");
    let hostile = HostilePdsAdapter::new(
        vault1.take_adapter(),
        HostileMutation::RelocateRkey {
            from: RecordPath::new(keytog_core::keep::KITEM_TYPE, &item.rkey().to_text()),
            to: "bbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        },
    );
    assert!(matches!(
        KeepRepository::live_object_ids(
            &hostile,
            &vault1.pin,
            &checked,
            &KeepLoadLimits::default()
        )
        .await,
        Err(StorageError::RkeyMismatch)
    ));

    // A relocated `keepEpochLink` is rejected by `load_state`, which loads and
    // verifies the epoch-link collection.
    let mut vault2 = vault().await;
    vault2.initialize().await.expect("initialize");
    let state = vault2.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&vault2.pin).expect("verified");
    let rotation = verified
        .rotate_epoch(
            &vault2.pin,
            &vault2.principal,
            &vault2.head.record_cid().expect("cid"),
            &vault2.epoch_key,
            EpochKey::generate(2).expect("epoch 2"),
        )
        .expect("rotation");
    let staged: Vec<Kenvelope> = rotation.envelopes().into_iter().cloned().collect();
    KeepRepository::update_head(
        vault2.adapter(),
        &vault2.pin,
        &vault2.head_store,
        &checked,
        KeepUpdate {
            head: rotation.head(),
            envelopes: &staged,
            epoch_links: std::slice::from_ref(rotation.epoch_link()),
        },
    )
    .await
    .expect("update");
    let link_rkey = rotation.epoch_link().rkey().to_text();
    let hostile = HostilePdsAdapter::new(
        vault2.take_adapter(),
        HostileMutation::RelocateRkey {
            from: RecordPath::new(keytog_core::keep::KEEP_EPOCH_LINK_TYPE, &link_rkey),
            to: "cccccccccccccccccccccccccc".to_string(),
        },
    );
    assert!(matches!(
        KeepRepository::load_state(
            &hostile,
            &vault2.pin,
            &vault2.head_store,
            &vault2.index_store,
            &KeepLoadLimits::default(),
        )
        .await,
        Err(StorageError::RkeyMismatch)
    ));
}

#[tokio::test]
async fn signature_attacks_fail_with_typed_errors() {
    // A stripped signature list is not silently accepted.
    let mut vault1 = vault().await;
    vault1.initialize().await.expect("initialize");
    let hostile = HostilePdsAdapter::new(
        vault1.take_adapter(),
        HostileMutation::StripSignatures {
            collection: keytog_core::keep::KENVELOPE_TYPE.to_string(),
            rkey: vault1.envelopes[0].rkey().to_text(),
        },
    );
    assert!(matches!(
        KeepRepository::load_state(
            &hostile,
            &vault1.pin,
            &vault1.head_store,
            &vault1.index_store,
            &KeepLoadLimits::default(),
        )
        .await,
        Err(StorageError::Keep(KeepError::MissingSignatures))
    ));

    // Re-pointing the sender at another active device leaves the signature key
    // unauthorized for the claimed sender.
    let mut vault2 = vault().await;
    vault2.initialize().await.expect("initialize");
    let hostile = HostilePdsAdapter::new(
        vault2.take_adapter(),
        HostileMutation::SwapKeepField {
            collection: keytog_core::keep::KENVELOPE_TYPE.to_string(),
            rkey: vault2.envelopes[0].rkey().to_text(),
            field: "senderDeviceId".to_string(),
            value: serde_json::json!(KeepId::from_bytes([4u8; 16])),
        },
    );
    assert!(matches!(
        KeepRepository::load_state(
            &hostile,
            &vault2.pin,
            &vault2.head_store,
            &vault2.index_store,
            &KeepLoadLimits::default(),
        )
        .await,
        Err(StorageError::Keep(KeepError::UnknownSigner))
    ));
}

#[tokio::test]
async fn put_index_rejects_wrong_epoch() {
    let vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&vault.pin).expect("verified");
    let rotation = verified
        .rotate_epoch(
            &vault.pin,
            &vault.principal,
            &vault.head.record_cid().expect("cid"),
            &vault.epoch_key,
            EpochKey::generate(2).expect("epoch 2"),
        )
        .expect("rotation");
    let staged: Vec<Kenvelope> = rotation.envelopes().into_iter().cloned().collect();
    KeepRepository::update_head(
        vault.adapter(),
        &vault.pin,
        &vault.head_store,
        &checked,
        KeepUpdate {
            head: rotation.head(),
            envelopes: &staged,
            epoch_links: std::slice::from_ref(rotation.epoch_link()),
        },
    )
    .await
    .expect("update");
    let state = vault.load_checked().await.expect("reload");
    let checked = state.require_checked().expect("checked");

    // The next sequence but sealed under the stale epoch-1 key: it verifies,
    // sequences correctly, and must then fail the current-epoch requirement.
    let wrong_epoch_index = vault
        .make_index(
            checked.index().index_seq() + 1,
            Vec::new(),
            &ObjectDek::from_bytes([0x82; 32]),
        )
        .await;
    assert!(matches!(
        KeepRepository::put_index(
            vault.adapter(),
            &vault.pin,
            &vault.index_store,
            &checked,
            &wrong_epoch_index,
        )
        .await,
        Err(StorageError::Keep(KeepError::EpochMismatch))
    ));
    // Nothing was written: the singleton index is still the committed one.
    let stored = vault
        .adapter()
        .get_record(
            keytog_core::keep::KEEP_INDEX_TYPE,
            keytog_core::keep::SINGLETON_RKEY,
        )
        .await
        .expect("index read")
        .expect("index present");
    assert_eq!(stored.cid, state.index_cid());
    assert_eq!(stored.value["indexSeq"], serde_json::json!(1));
}

#[tokio::test]
async fn index_rollback_and_equivocation_fail_with_typed_errors() {
    // Rollback: after committing index seq 2, serving the old seq-1 value
    // fails with `IndexRollback`.
    let mut vault1 = vault().await;
    vault1.initialize().await.expect("initialize");
    let state = vault1.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&vault1.pin).expect("verified");
    let index2 = build_index(
        vault1.adapter(),
        &vault1.pin,
        &verified,
        2,
        1,
        &vault1.epoch_key,
        &ObjectDek::from_bytes([0x87; 32]),
        &vault1.principal,
        Vec::new(),
    )
    .await;
    KeepRepository::put_index(
        vault1.adapter(),
        &vault1.pin,
        &vault1.index_store,
        &checked,
        &index2,
    )
    .await
    .expect("index 2");
    let old_value = serde_json::to_value(&vault1.index).expect("old index json");
    let hostile = HostilePdsAdapter::new(
        vault1.take_adapter(),
        HostileMutation::SwapKeepIndex { value: old_value },
    );
    assert!(matches!(
        KeepRepository::load_state(
            &hostile,
            &vault1.pin,
            &vault1.head_store,
            &vault1.index_store,
            &KeepLoadLimits::default(),
        )
        .await,
        Err(StorageError::Keep(KeepError::IndexRollback))
    ));

    // Equivocation: a second, validly signed index at the checkpoint sequence
    // is rejected with `IndexEquivocation`.
    let mut vault2 = vault().await;
    vault2.initialize().await.expect("initialize");
    let state = vault2.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let verified = checked.verified_head(&vault2.pin).expect("verified");
    let index2 = build_index(
        vault2.adapter(),
        &vault2.pin,
        &verified,
        2,
        1,
        &vault2.epoch_key,
        &ObjectDek::from_bytes([0x88; 32]),
        &vault2.principal,
        Vec::new(),
    )
    .await;
    KeepRepository::put_index(
        vault2.adapter(),
        &vault2.pin,
        &vault2.index_store,
        &checked,
        &index2,
    )
    .await
    .expect("index 2");
    let fork = build_index(
        vault2.adapter(),
        &vault2.pin,
        &verified,
        2,
        1,
        &vault2.epoch_key,
        &ObjectDek::from_bytes([0x89; 32]),
        &vault2.principal,
        Vec::new(),
    )
    .await;
    let hostile = HostilePdsAdapter::new(
        vault2.take_adapter(),
        HostileMutation::SwapKeepIndex {
            value: serde_json::to_value(&fork).expect("fork json"),
        },
    );
    assert!(matches!(
        KeepRepository::load_state(
            &hostile,
            &vault2.pin,
            &vault2.head_store,
            &vault2.index_store,
            &KeepLoadLimits::default(),
        )
        .await,
        Err(StorageError::Keep(KeepError::IndexEquivocation))
    ));
}

#[tokio::test]
async fn a_write_with_an_empty_rkey_is_rejected() {
    let adapter = MemoryAdapter::new(REPOSITORY).expect("memory");
    assert!(matches!(
        adapter
            .create_record(
                keytog_core::keep::KITEM_TYPE,
                "",
                &serde_json::json!({"$type": keytog_core::keep::KITEM_TYPE}),
            )
            .await,
        Err(StorageError::InvalidPath)
    ));
}

/// A wrapper that serves synthetic full pages for one collection. Pages either
/// repeat one cursor value forever (a cycle) or mint a fresh cursor on every
/// call (an endless flood).
struct FloodAdapter {
    inner: MemoryAdapter,
    collection: String,
    record: StoredRecord,
    repeat_cursor: bool,
    pages_served: AtomicU64,
}

impl FloodAdapter {
    fn repeating(inner: MemoryAdapter, collection: &str, record: StoredRecord) -> Self {
        Self {
            inner,
            collection: collection.to_string(),
            record,
            repeat_cursor: true,
            pages_served: AtomicU64::new(0),
        }
    }

    fn flooding(inner: MemoryAdapter, collection: &str, record: StoredRecord) -> Self {
        Self {
            inner,
            collection: collection.to_string(),
            record,
            repeat_cursor: false,
            pages_served: AtomicU64::new(0),
        }
    }
}

#[async_trait]
impl StorageAdapter for FloodAdapter {
    fn repository_did(&self) -> Option<&str> {
        Some(self.inner.repository_did())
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
        if collection != self.collection {
            return self.inner.list_records(collection, cursor, limit).await;
        }
        let pages = self.pages_served.fetch_add(1, Ordering::Relaxed) + 1;
        let cursor = if self.repeat_cursor {
            Some("flood:loop".to_string())
        } else {
            Some(format!("flood:{pages}"))
        };
        Ok(RecordPage {
            records: vec![self.record.clone()],
            cursor,
        })
    }

    async fn create_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &serde_json::Value,
    ) -> Result<RecordRef, StorageError> {
        self.inner.create_record(collection, rkey, value).await
    }

    async fn put_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &serde_json::Value,
        swap_cid: Option<&str>,
    ) -> Result<RecordRef, StorageError> {
        self.inner
            .put_record(collection, rkey, value, swap_cid)
            .await
    }

    async fn delete_record(&self, collection: &str, rkey: &str) -> Result<(), StorageError> {
        self.inner.delete_record(collection, rkey).await
    }

    async fn upload_blob(&self, bytes: &[u8], content_type: &str) -> Result<BlobRef, StorageError> {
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

    async fn apply_writes_at(
        &self,
        expected: Option<&StoreRevision>,
        writes: &[RecordWrite],
    ) -> Result<(), StorageError> {
        self.inner.apply_writes_at(expected, writes).await
    }
}

async fn first_envelope_record(adapter: &MemoryAdapter) -> StoredRecord {
    adapter
        .list_records(keytog_core::keep::KENVELOPE_TYPE, None, 1)
        .await
        .expect("list")
        .records
        .into_iter()
        .next()
        .expect("envelope record")
}

#[tokio::test]
async fn a_list_records_cursor_cycle_fails_the_load() {
    let mut vault = vault().await;
    vault.initialize().await.expect("initialize");
    let record = first_envelope_record(vault.adapter()).await;
    let inner = vault.take_adapter();
    let flood = FloodAdapter::repeating(inner, keytog_core::keep::KENVELOPE_TYPE, record);
    let error = KeepRepository::load_state(
        &flood,
        &vault.pin,
        &vault.head_store,
        &vault.index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect_err("cycle");
    assert!(matches!(error, StorageError::MalformedArchive));
}

#[tokio::test]
async fn endless_envelope_pages_hit_the_scan_cap() {
    let mut vault = vault().await;
    vault.initialize().await.expect("initialize");
    let record = first_envelope_record(vault.adapter()).await;
    let inner = vault.take_adapter();
    let flood = FloodAdapter::flooding(inner, keytog_core::keep::KENVELOPE_TYPE, record);
    let limits = KeepLoadLimits {
        max_envelopes: 4,
        ..KeepLoadLimits::default()
    };
    let error = KeepRepository::load_state(
        &flood,
        &vault.pin,
        &vault.head_store,
        &vault.index_store,
        &limits,
    )
    .await
    .expect_err("flood");
    assert!(matches!(error, StorageError::ResourceLimit));
}

#[tokio::test]
async fn initialize_refuses_a_flooded_envelope_collection() {
    let mut vault = vault().await;
    let inner = vault.take_adapter();
    let flood = FloodAdapter::flooding(
        inner,
        keytog_core::keep::KENVELOPE_TYPE,
        StoredRecord {
            uri: format!(
                "at://{REPOSITORY}/{}/flooded",
                keytog_core::keep::KENVELOPE_TYPE
            ),
            cid: "bafyreifake".to_string(),
            value: serde_json::json!({}),
        },
    );
    let error = KeepRepository::initialize(
        &flood,
        &vault.pin,
        &vault.head_store,
        &vault.index_store,
        &vault.head,
        &vault.envelopes,
        &vault.index,
    )
    .await
    .expect_err("flood");
    assert!(matches!(error, StorageError::ResourceLimit));
}

#[tokio::test]
async fn an_item_scan_stops_at_a_cursor_cycle() {
    let mut vault = vault().await;
    vault.initialize().await.expect("initialize");
    let state = vault.load_checked().await.expect("checked");
    let checked = state.require_checked().expect("checked");
    let (item, _, _) = vault.make_item(0x66, b"flood item").await;
    let value = serde_json::to_value(&item).expect("json");
    let cid = keytog_core::datamodel::record_cid(&value)
        .expect("cid")
        .to_string();
    let record = StoredRecord {
        uri: format!(
            "at://{REPOSITORY}/{}/{}",
            keytog_core::keep::KITEM_TYPE,
            item.rkey().to_text()
        ),
        cid,
        value,
    };
    let inner = vault.take_adapter();
    let flood = FloodAdapter::repeating(inner, keytog_core::keep::KITEM_TYPE, record);
    let error =
        KeepRepository::live_object_ids(&flood, &vault.pin, &checked, &KeepLoadLimits::default())
            .await
            .expect_err("cycle");
    assert!(matches!(error, StorageError::MalformedArchive));
}
