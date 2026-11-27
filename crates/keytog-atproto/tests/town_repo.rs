//! Town repository integration tests: initialization, atomic append, anchor
//! loading, limits, and the hostile-PDS mutations.

use std::sync::Mutex;

use async_trait::async_trait;
use keytog_atproto::{
    AnchorPublisher, HostileMutation, HostilePdsAdapter, MemoryAdapter, RecordPage, RecordPath,
    RecordWrite, StorageAdapter, StorageError, StoredRecord, TownLoadLimits, TownRepository,
};
use keytog_core::container::VaultId;
use keytog_core::town::{
    ENTRY_TYPE, MANIFEST_TYPE, PublisherDelegation, PublisherSigningKey, TOWN_HEAD_TYPE,
    TakSigningKey, TownAnchor, TownEntry, TownHead, TownManifest, TownTrustPin, TownWriter,
};
use serde_json::{Value, json};

const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const NOW: u64 = 1_700_000_000;

struct Fixture {
    tak: TakSigningKey,
    publisher: PublisherSigningKey,
    pin: TownTrustPin,
    manifest: TownManifest,
    genesis: TownHead,
}

fn fixture() -> Fixture {
    let vault = VaultId::new([0x11; 16]);
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("tak");
    let publisher = PublisherSigningKey::from_seed(&[2u8; 32]).expect("publisher");
    let pin = TownTrustPin::new(DID, vault, &tak.did_key()).expect("pin");
    let delegation =
        PublisherDelegation::new(vault, DID, &publisher.public_key(), 0, NOW + 10_000, &tak)
            .expect("delegation");
    let manifest = TownManifest::new(&pin, 1, NOW, &tak, vec![delegation]).expect("manifest");
    let genesis = TownHead::genesis(&manifest, &pin, NOW, &tak).expect("genesis");
    Fixture {
        tak,
        publisher,
        pin,
        manifest,
        genesis,
    }
}

fn limits() -> TownLoadLimits {
    TownLoadLimits::new(100, 100, 1_000_000, 32, 10_000).expect("limits")
}

fn memory() -> MemoryAdapter {
    MemoryAdapter::new(DID).expect("memory")
}

async fn initialize(adapter: &MemoryAdapter, fixture: &Fixture) {
    TownRepository::initialize(adapter, &fixture.pin, &fixture.manifest, &fixture.genesis)
        .await
        .expect("initialize");
}

async fn append(
    adapter: &MemoryAdapter,
    fixture: &Fixture,
    previous: &TownHead,
    text: &str,
    now: u64,
) -> (keytog_core::town::TownEntry, TownHead) {
    let mut writer = TownWriter::with_publisher(
        fixture.manifest.clone(),
        fixture.pin.clone(),
        &fixture.publisher,
    )
    .expect("writer");
    let (entry, head) = writer
        .append(
            previous,
            json!({"$type": "dev.keytog.test.note", "text": text}),
            now,
        )
        .expect("append");
    TownRepository::append(adapter, &fixture.pin, &entry, &head)
        .await
        .expect("repository append");
    (entry, head)
}

async fn town_with_entries(count: usize) -> (MemoryAdapter, Fixture, Vec<TownHead>) {
    let adapter = memory();
    let fixture = fixture();
    initialize(&adapter, &fixture).await;
    let mut heads = vec![fixture.genesis.clone()];
    for index in 0..count {
        let (_, head) = append(
            &adapter,
            &fixture,
            heads.last().expect("previous"),
            &format!("entry {index}"),
            NOW + 1 + index as u64,
        )
        .await;
        heads.push(head);
    }
    (adapter, fixture, heads)
}

#[derive(Default)]
struct MemoryAnchors {
    anchors: Mutex<Vec<TownAnchor>>,
}

#[async_trait]
impl AnchorPublisher for MemoryAnchors {
    async fn append(&self, anchor: &TownAnchor) -> Result<(), StorageError> {
        let mut anchors = self
            .anchors
            .lock()
            .map_err(|_| StorageError::Config("anchor lock poisoned"))?;
        if let Some(previous) = anchors
            .iter()
            .rev()
            .find(|previous| previous.vault_id() == anchor.vault_id())
        {
            anchor.check_monotonic(previous)?;
        }
        anchors.push(anchor.clone());
        Ok(())
    }

    async fn latest(&self, vault_id: &str) -> Result<Option<TownAnchor>, StorageError> {
        Ok(self
            .anchors
            .lock()
            .map_err(|_| StorageError::Config("anchor lock poisoned"))?
            .iter()
            .rev()
            .find(|anchor| anchor.vault_id() == vault_id)
            .cloned())
    }
}

#[tokio::test]
async fn genesis_initializes_and_loads_without_an_anchor() {
    let adapter = memory();
    let fixture = fixture();
    initialize(&adapter, &fixture).await;
    let anchors = MemoryAnchors::default();
    let summary = TownRepository::load(&adapter, &anchors, &fixture.pin, &limits())
        .await
        .expect("load");
    assert_eq!(summary.entry_seq, 0);
    assert_eq!(summary.entry_count, 0);
    assert!(!summary.rollback_checked);
}

#[tokio::test]
async fn entries_load_through_cursor_pages_and_an_anchor_sets_rollback_checked() {
    let (adapter, fixture, heads) = town_with_entries(3).await;
    let anchors = MemoryAnchors::default();
    let summary = TownRepository::load(&adapter, &anchors, &fixture.pin, &limits())
        .await
        .expect("load");
    assert_eq!(summary.entry_seq, 3);
    assert_eq!(summary.entry_count, 3);
    assert!(!summary.rollback_checked);

    let anchor = TownAnchor::new(
        &fixture.manifest,
        heads.last().expect("head"),
        &fixture.pin,
        NOW + 100,
        &fixture.tak,
    )
    .expect("anchor");
    anchors.append(&anchor).await.expect("append anchor");
    let summary = TownRepository::load(&adapter, &anchors, &fixture.pin, &limits())
        .await
        .expect("anchored load");
    assert_eq!(summary.entry_seq, 3);
    assert!(summary.rollback_checked);

    let page_limits = TownLoadLimits::new(1, 100, 1_000_000, 32, 10_000).expect("limits");
    let summary = TownRepository::load(&adapter, &anchors, &fixture.pin, &page_limits)
        .await
        .expect("paged load");
    assert_eq!(summary.entry_count, 3);
}

#[tokio::test]
async fn initialize_rejects_a_bad_genesis_head() {
    let adapter = memory();
    let fixture = fixture();
    initialize(&adapter, &fixture).await;
    let (_, non_genesis) = append(&adapter, &fixture, &fixture.genesis, "x", NOW + 1).await;
    let result =
        TownRepository::initialize(&adapter, &fixture.pin, &fixture.manifest, &non_genesis).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn hostile_flip_payload_is_rejected() {
    let (adapter, fixture, _) = town_with_entries(2).await;
    let hostile = HostilePdsAdapter::new(
        adapter,
        HostileMutation::FlipPayload {
            collection: ENTRY_TYPE.to_string(),
            rkey: "000000000001".to_string(),
        },
    );
    let anchors = MemoryAnchors::default();
    assert!(
        TownRepository::load(&hostile, &anchors, &fixture.pin, &limits())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn hostile_stripped_signatures_are_rejected() {
    let (adapter, fixture, _) = town_with_entries(2).await;
    let hostile = HostilePdsAdapter::new(
        adapter,
        HostileMutation::StripSignatures {
            collection: ENTRY_TYPE.to_string(),
            rkey: "000000000001".to_string(),
        },
    );
    let anchors = MemoryAnchors::default();
    assert!(matches!(
        TownRepository::load(&hostile, &anchors, &fixture.pin, &limits()).await,
        Err(StorageError::Town(_))
    ));
}

#[tokio::test]
async fn hostile_swapped_manifest_is_rejected() {
    let (adapter, fixture, _) = town_with_entries(1).await;
    let other_pin = TownTrustPin::new(DID, VaultId::new([0x22; 16]), &fixture.tak.did_key())
        .expect("other pin");
    let other_manifest =
        TownManifest::new(&other_pin, 1, NOW, &fixture.tak, Vec::new()).expect("other manifest");
    let hostile = HostilePdsAdapter::new(
        adapter,
        HostileMutation::SwapManifest {
            value: serde_json::to_value(&other_manifest).expect("value"),
        },
    );
    let anchors = MemoryAnchors::default();
    assert!(
        TownRepository::load(&hostile, &anchors, &fixture.pin, &limits())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn hostile_deleted_middle_entry_is_rejected() {
    let (adapter, fixture, _) = town_with_entries(3).await;
    let hostile = HostilePdsAdapter::new(adapter, HostileMutation::DeleteMiddleEntry { seq: 2 });
    let anchors = MemoryAnchors::default();
    assert!(matches!(
        TownRepository::load(&hostile, &anchors, &fixture.pin, &limits()).await,
        Err(StorageError::Town(_))
    ));
}

#[tokio::test]
async fn hostile_truncated_head_fails_against_a_newer_anchor() {
    let (adapter, fixture, heads) = town_with_entries(3).await;
    let hostile = HostilePdsAdapter::new(adapter, HostileMutation::TruncateHead { seq: 1 });
    hostile.observe_head(&serde_json::to_value(&heads[1]).expect("head value"));
    let anchors = MemoryAnchors::default();
    let anchor = TownAnchor::new(
        &fixture.manifest,
        heads.last().expect("head"),
        &fixture.pin,
        NOW + 100,
        &fixture.tak,
    )
    .expect("anchor");
    anchors.append(&anchor).await.expect("append anchor");
    assert!(matches!(
        TownRepository::load(&hostile, &anchors, &fixture.pin, &limits()).await,
        Err(StorageError::Town(_))
    ));
}

#[tokio::test]
async fn hostile_relocated_rkey_is_rejected() {
    let (adapter, fixture, _) = town_with_entries(2).await;
    let hostile = HostilePdsAdapter::new(
        adapter,
        HostileMutation::RelocateRkey {
            from: RecordPath::new(ENTRY_TYPE, "000000000001"),
            to: "000000000099".to_string(),
        },
    );
    let anchors = MemoryAnchors::default();
    assert!(matches!(
        TownRepository::load(&hostile, &anchors, &fixture.pin, &limits()).await,
        Err(StorageError::InvalidPath)
    ));
}

struct CidLie(MemoryAdapter);

#[async_trait]
impl StorageAdapter for CidLie {
    fn repository_did(&self) -> Option<&str> {
        Some(self.0.repository_did())
    }

    fn vault_id(&self) -> Option<&str> {
        self.0.vault_id()
    }

    async fn get_record(
        &self,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<StoredRecord>, StorageError> {
        Ok(self
            .0
            .get_record(collection, rkey)
            .await?
            .map(|mut record| {
                record.cid =
                    "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
                record
            }))
    }

    async fn list_records(
        &self,
        collection: &str,
        cursor: Option<&str>,
        limit: u8,
    ) -> Result<RecordPage, StorageError> {
        let mut page = self.0.list_records(collection, cursor, limit).await?;
        for record in &mut page.records {
            record.cid = "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
        }
        Ok(page)
    }

    async fn create_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &Value,
    ) -> Result<keytog_atproto::RecordRef, StorageError> {
        self.0.create_record(collection, rkey, value).await
    }

    async fn put_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &Value,
        swap_cid: Option<&str>,
    ) -> Result<keytog_atproto::RecordRef, StorageError> {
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
        self.0.apply_writes(writes).await
    }
}

#[tokio::test]
async fn pds_reported_cid_mismatch_is_rejected() {
    let (adapter, fixture, _) = town_with_entries(2).await;
    let lying = CidLie(adapter);
    let anchors = MemoryAnchors::default();
    assert!(matches!(
        TownRepository::load(&lying, &anchors, &fixture.pin, &limits()).await,
        Err(StorageError::CidMismatch)
    ));
}

struct LoopCursor(MemoryAdapter);

#[async_trait]
impl StorageAdapter for LoopCursor {
    fn repository_did(&self) -> Option<&str> {
        Some(self.0.repository_did())
    }

    fn vault_id(&self) -> Option<&str> {
        self.0.vault_id()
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
        _collection: &str,
        _cursor: Option<&str>,
        _limit: u8,
    ) -> Result<RecordPage, StorageError> {
        Ok(RecordPage {
            records: Vec::new(),
            cursor: Some("loop".to_string()),
        })
    }

    async fn create_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &Value,
    ) -> Result<keytog_atproto::RecordRef, StorageError> {
        self.0.create_record(collection, rkey, value).await
    }

    async fn put_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &Value,
        swap_cid: Option<&str>,
    ) -> Result<keytog_atproto::RecordRef, StorageError> {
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
        self.0.apply_writes(writes).await
    }
}

#[tokio::test]
async fn an_empty_page_with_a_cursor_is_rejected() {
    let (adapter, fixture, _) = town_with_entries(1).await;
    let looping = LoopCursor(adapter);
    let anchors = MemoryAnchors::default();
    assert!(matches!(
        TownRepository::load(&looping, &anchors, &fixture.pin, &limits()).await,
        Err(StorageError::MalformedArchive)
    ));
}

#[tokio::test]
async fn load_limits_are_enforced() {
    assert!(TownLoadLimits::new(0, 1, 1, 1, 1).is_err());
    assert!(TownLoadLimits::new(1, 0, 1, 1, 1).is_err());
    let (adapter, fixture, _) = town_with_entries(2).await;
    let anchors = MemoryAnchors::default();
    let tight = TownLoadLimits::new(100, 1, 1_000_000, 32, 10_000).expect("limits");
    assert!(matches!(
        TownRepository::load(&adapter, &anchors, &fixture.pin, &tight).await,
        Err(StorageError::ResourceLimit)
    ));
    let tiny_bytes = TownLoadLimits::new(100, 100, 10, 32, 10_000).expect("limits");
    assert!(matches!(
        TownRepository::load(&adapter, &anchors, &fixture.pin, &tiny_bytes).await,
        Err(StorageError::ResourceLimit)
    ));
}

#[tokio::test]
async fn append_rejects_an_invalid_entry_signature() {
    let adapter = memory();
    let fixture = fixture();
    initialize(&adapter, &fixture).await;
    let mut writer = TownWriter::with_publisher(
        fixture.manifest.clone(),
        fixture.pin.clone(),
        &fixture.publisher,
    )
    .expect("writer");
    let (entry, _) = writer
        .append(
            &fixture.genesis,
            json!({"$type": "dev.keytog.test.note", "text": "x"}),
            NOW + 1,
        )
        .expect("append");
    let mut value = serde_json::to_value(&entry).expect("entry value");
    value["signatures"][0]["signature"]["$bytes"] = json!("AAAA");
    let tampered: TownEntry = serde_json::from_value(value).expect("tampered entry");
    let tampered_cid = tampered.record_cid().expect("tampered cid").to_string();
    let tampered_head = TownHead::for_manifest(
        &fixture.manifest,
        &fixture.pin,
        Some(&tampered_cid),
        tampered.seq(),
        NOW + 1,
        &fixture.tak,
    )
    .expect("tampered head");

    assert!(matches!(
        TownRepository::append(&adapter, &fixture.pin, &tampered, &tampered_head).await,
        Err(StorageError::Town(_))
    ));
    let stored_head = adapter
        .get_record(TOWN_HEAD_TYPE, "self")
        .await
        .expect("get")
        .expect("head");
    assert_eq!(stored_head.value["entrySeq"], 0);
}

#[tokio::test]
async fn append_rejects_an_invalid_head_signature() {
    let adapter = memory();
    let fixture = fixture();
    initialize(&adapter, &fixture).await;
    let mut writer = TownWriter::with_publisher(
        fixture.manifest.clone(),
        fixture.pin.clone(),
        &fixture.publisher,
    )
    .expect("writer");
    let (entry, head) = writer
        .append(
            &fixture.genesis,
            json!({"$type": "dev.keytog.test.note", "text": "x"}),
            NOW + 1,
        )
        .expect("append");
    let mut value = serde_json::to_value(&head).expect("head value");
    value["signatures"][0]["signature"]["$bytes"] = json!("AAAA");
    let tampered: TownHead = serde_json::from_value(value).expect("tampered head");

    assert!(matches!(
        TownRepository::append(&adapter, &fixture.pin, &entry, &tampered).await,
        Err(StorageError::Town(_))
    ));
    let stored_head = adapter
        .get_record(TOWN_HEAD_TYPE, "self")
        .await
        .expect("get")
        .expect("head");
    assert_eq!(stored_head.value["entrySeq"], 0);
}

#[tokio::test]
async fn append_failure_leaves_neither_half_visible() {
    let adapter = memory();
    let fixture = fixture();
    initialize(&adapter, &fixture).await;
    // Occupy the next entry rkey so the batch must fail atomically.
    adapter
        .create_record(
            ENTRY_TYPE,
            "000000000001",
            &json!({"$type": "dev.keytog.test"}),
        )
        .await
        .expect("occupy");
    let mut writer = TownWriter::with_publisher(
        fixture.manifest.clone(),
        fixture.pin.clone(),
        &fixture.publisher,
    )
    .expect("writer");
    let (entry, head) = writer
        .append(
            &fixture.genesis,
            json!({"$type": "dev.keytog.test.note", "text": "x"}),
            NOW + 1,
        )
        .expect("append");
    assert!(matches!(
        TownRepository::append(&adapter, &fixture.pin, &entry, &head).await,
        Err(StorageError::AlreadyExists)
    ));
    let stored_head = adapter
        .get_record(TOWN_HEAD_TYPE, "self")
        .await
        .expect("get")
        .expect("head");
    assert_eq!(stored_head.value["entrySeq"], 0);
}

#[tokio::test]
async fn concurrent_appends_cannot_both_commit_the_next_sequence() {
    let adapter = memory();
    let fixture = fixture();
    initialize(&adapter, &fixture).await;
    let mut writer = TownWriter::with_publisher(
        fixture.manifest.clone(),
        fixture.pin.clone(),
        &fixture.publisher,
    )
    .expect("writer");
    let (entry, head) = writer
        .append(
            &fixture.genesis,
            json!({"$type": "dev.keytog.test.note", "text": "x"}),
            NOW + 1,
        )
        .expect("append");
    let first = TownRepository::append(&adapter, &fixture.pin, &entry, &head);
    let second = TownRepository::append(&adapter, &fixture.pin, &entry, &head);
    let (first, second) = tokio::join!(first, second);
    assert_eq!(usize::from(first.is_ok()) + usize::from(second.is_ok()), 1);
    let stored_head = adapter
        .get_record(TOWN_HEAD_TYPE, "self")
        .await
        .expect("get")
        .expect("head");
    assert_eq!(stored_head.value["entrySeq"], 1);
}

#[tokio::test]
async fn manifest_update_preserves_the_entry_head() {
    let (adapter, fixture, heads) = town_with_entries(1).await;
    let revised = fixture
        .manifest
        .revise(&fixture.pin, NOW + 50, &fixture.tak, Vec::new())
        .expect("revise");
    let head = heads.last().expect("head");
    let updated_head = TownHead::for_manifest(
        &revised,
        &fixture.pin,
        head.entry_head(),
        head.entry_seq(),
        NOW + 50,
        &fixture.tak,
    )
    .expect("updated head");
    TownRepository::update_manifest(&adapter, &fixture.pin, &revised, &updated_head)
        .await
        .expect("update");
    let anchors = MemoryAnchors::default();
    let summary = TownRepository::load(&adapter, &anchors, &fixture.pin, &limits())
        .await
        .expect("load");
    assert_eq!(summary.manifest_seq, 2);
    assert_eq!(summary.entry_seq, 1);
}

#[tokio::test]
async fn manifest_update_rejects_a_sequence_skip() {
    let (adapter, fixture, heads) = town_with_entries(1).await;
    let revised_once = fixture
        .manifest
        .revise(&fixture.pin, NOW + 50, &fixture.tak, Vec::new())
        .expect("revise once");
    let revised_twice = revised_once
        .revise(&fixture.pin, NOW + 100, &fixture.tak, Vec::new())
        .expect("revise twice");
    assert_eq!(revised_twice.manifest_seq(), 3);
    let head = heads.last().expect("head");
    let updated_head = TownHead::for_manifest(
        &revised_twice,
        &fixture.pin,
        head.entry_head(),
        head.entry_seq(),
        NOW + 100,
        &fixture.tak,
    )
    .expect("updated head");
    assert!(matches!(
        TownRepository::update_manifest(&adapter, &fixture.pin, &revised_twice, &updated_head)
            .await,
        Err(StorageError::InvalidRecord)
    ));
}

#[tokio::test]
async fn manifest_update_rejects_an_unverified_current_head() {
    let (adapter, fixture, heads) = town_with_entries(1).await;
    let head = heads.last().expect("head");
    let mut forged = serde_json::to_value(head).expect("head value");
    forged["signatures"] = json!([]);
    adapter
        .put_record(TOWN_HEAD_TYPE, "self", &forged, None)
        .await
        .expect("replace head with an unsigned copy");

    let revised = fixture
        .manifest
        .revise(&fixture.pin, NOW + 50, &fixture.tak, Vec::new())
        .expect("revise");
    let updated_head = TownHead::for_manifest(
        &revised,
        &fixture.pin,
        head.entry_head(),
        head.entry_seq(),
        NOW + 50,
        &fixture.tak,
    )
    .expect("updated head");
    assert!(matches!(
        TownRepository::update_manifest(&adapter, &fixture.pin, &revised, &updated_head).await,
        Err(StorageError::Town(_))
    ));
}

#[tokio::test]
async fn manifest_and_head_collections_are_singletons() {
    let adapter = memory();
    let fixture = fixture();
    initialize(&adapter, &fixture).await;
    assert!(
        adapter
            .get_record(MANIFEST_TYPE, "self")
            .await
            .expect("get")
            .is_some()
    );
    assert!(
        adapter
            .get_record(TOWN_HEAD_TYPE, "self")
            .await
            .expect("get")
            .is_some()
    );
}
