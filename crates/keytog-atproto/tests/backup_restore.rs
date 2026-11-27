//! Backup, restore, and sync integration over in-memory replicas.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use keytog_atproto::{
    BlobRef, CastleLoadLimits, CastleRepository, CastleRestoreVerify, CastleUpdate,
    FileCastleHeadStore, FileKeepHeadStore, FileKeepIndexStore, KeepHeadStore, KeepKeySource,
    KeepLoadLimits, KeepRepository, KeepRestoreVerify, KeepUpdate, MemoryAdapter, RecordPage,
    RecordRef, RecordWrite, RestoreVerifyContext, StorageAdapter, StorageError, StoreRevision,
    StoredRecord, TransferVerifyContext, backup_vault, backup_vault_with_chain, replicas_match,
    restore_vault, sync_replica, validate_keep_head_chain, verify_backup, verify_restored_vault,
};
use keytog_core::backup::{
    BackupKeepHead, BackupLimits, BackupManifest, EvidenceKey, referenced_blob_refs,
};
use keytog_core::castle::{
    CastleDevice, CastleHead, CastleId, CastleMember, CastlePayloadHeader, CastleRotationParams,
    Cenvelope, Citem, DeviceEnvelope, DeviceSigningKey, DeviceWrapKey, Puk,
};
use keytog_core::container::{ObjectContext, ObjectId, VaultId, ZoneId, seal_object};
use keytog_core::datamodel::drisl_bytes;
use keytog_core::keep::{
    KeepDevice, KeepGenesis, KeepId, KeepIndex, KeepIndexPayloadV1, KeepPayloadHeader,
    KeepTrustPin, Kitem,
};
use keytog_core::keys::{EpochKey, ObjectDek};
use keytog_core::town::{
    PublisherDelegation, PublisherSigningKey, TakSigningKey, TownHead, TownManifest, TownTrustPin,
};
use sha2::{Digest, Sha256};

use serde_json::{Value, json};

const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";
static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!(
            "keytog-backup-{}-{}",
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

struct Fixture {
    pin: TownTrustPin,
    tak: TakSigningKey,
    device: DeviceSigningKey,
    member_id: CastleId,
    device_id: CastleId,
    puk: Puk,
    epoch_key: EpochKey,
    head: CastleHead,
    cenvelope: Cenvelope,
    device_envelope: DeviceEnvelope,
    dir: TestDir,
    store: FileCastleHeadStore,
}

fn vault_id() -> VaultId {
    VaultId::new([0x11; 16])
}

async fn fixture() -> Fixture {
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("tak");
    let pin = TownTrustPin::new(REPOSITORY, vault_id(), &tak.did_key()).expect("pin");
    let puk = Puk::from_seed(&[2u8; 32]);
    let member_id = CastleId::from_bytes([1u8; 16]);
    let device_id = CastleId::from_bytes([3u8; 16]);
    let device = DeviceSigningKey::from_seed(&[3u8; 32]).expect("device");
    let wrap = DeviceWrapKey::from_seed(&[103u8; 32]);
    let member = CastleMember::new(
        member_id,
        CastleId::from_bytes([2u8; 16]),
        &puk.public_key(),
        1,
        1,
    );
    let castle_device = CastleDevice::new(
        device_id,
        member_id,
        &device.public_key(),
        &wrap.public_key(),
        1,
    );
    let head = CastleHead::genesis(&pin, &tak, member, vec![castle_device]).expect("head");
    let epoch_key = EpochKey::generate(1).expect("epoch");
    let verified = head.verified(&pin).expect("verified");
    let cenvelope =
        Cenvelope::seal(&pin, &verified, &device, member_id, &epoch_key).expect("cenvelope");
    let device_envelope =
        DeviceEnvelope::seal(&pin, &verified, &device, device_id, &puk).expect("device envelope");
    let dir = TestDir::new();
    let store = FileCastleHeadStore::open(&dir.0.join("castle.jsonl"), &pin)
        .await
        .expect("store");
    Fixture {
        pin,
        tak,
        device,
        member_id,
        device_id,
        puk,
        epoch_key,
        head,
        cenvelope,
        device_envelope,
        dir,
        store,
    }
}

async fn seeded_source(fixture: &Fixture, adapter: &MemoryAdapter) -> (String, [u8; 32]) {
    seeded_source_with_store(fixture, adapter, &fixture.store).await
}

async fn seeded_source_with_store(
    fixture: &Fixture,
    adapter: &MemoryAdapter,
    store: &FileCastleHeadStore,
) -> (String, [u8; 32]) {
    CastleRepository::initialize(
        adapter,
        &fixture.pin,
        store,
        &fixture.head,
        std::slice::from_ref(&fixture.cenvelope),
        std::slice::from_ref(&fixture.device_envelope),
        &[],
    )
    .await
    .expect("initialize castle");
    let publisher = PublisherSigningKey::from_seed(&[9u8; 32]).expect("publisher");
    let delegation = PublisherDelegation::new(
        vault_id(),
        REPOSITORY,
        &publisher.public_key(),
        1_800_000_000,
        1_800_000_000 + 10_000,
        &fixture.tak,
    )
    .expect("delegation");
    let manifest = TownManifest::new(
        &fixture.pin,
        1,
        1_800_000_000,
        &fixture.tak,
        vec![delegation],
    )
    .expect("manifest");
    let head =
        TownHead::genesis(&manifest, &fixture.pin, 1_800_000_000, &fixture.tak).expect("town head");
    keytog_atproto::TownRepository::initialize(adapter, &fixture.pin, &manifest, &head)
        .await
        .expect("town init");

    let object_id = CastleId::from_bytes([7u8; 16]);
    let content = b"sample restore content";
    let mut header = CastlePayloadHeader::from_unix(1_800_000_000, "file").expect("header");
    header.name = Some("sample.txt".into());
    let plaintext = header.encode_with_content(content).expect("plaintext");
    let dek = ObjectDek::from_bytes([8u8; 32]);
    let context = ObjectContext {
        vault_id: vault_id(),
        zone_id: ZoneId::Castle,
        epoch: 1,
        object_id: ObjectId::new(*object_id.as_bytes()),
    };
    let sealed = seal_object(&plaintext, &dek, &context).expect("seal");
    let mut blobs = Vec::new();
    for chunk in sealed.chunks() {
        blobs.push(
            adapter
                .upload_blob(chunk, keytog_atproto::GENERIC_MIME)
                .await
                .expect("upload"),
        );
    }
    let state =
        CastleRepository::load_state(adapter, &fixture.pin, store, &CastleLoadLimits::default())
            .await
            .expect("state");
    let checked = state.require_checked().expect("checked");
    let verified = state.head().verified(&fixture.pin).expect("verified");
    let item = Citem::seal(
        &fixture.pin,
        &verified,
        &fixture.device,
        object_id,
        &fixture.epoch_key,
        &dek,
        blobs,
    )
    .expect("citem");
    CastleRepository::append_item(adapter, &fixture.pin, &checked, &item)
        .await
        .expect("append");
    let digest = atproto_dasl::compute_raw_cid(content)
        .hash()
        .digest()
        .to_vec();
    (item.rkey().to_text(), digest.try_into().expect("digest"))
}

async fn seed_two_castle_replicas(
    fixture: &Fixture,
) -> (
    MemoryAdapter,
    FileCastleHeadStore,
    MemoryAdapter,
    FileCastleHeadStore,
    String,
) {
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("dest")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let source_store = FileCastleHeadStore::open(
        &fixture.dir.0.join("source-castle-heads.jsonl"),
        &fixture.pin,
    )
    .await
    .expect("source head store");
    let dest_store =
        FileCastleHeadStore::open(&fixture.dir.0.join("dest-castle-heads.jsonl"), &fixture.pin)
            .await
            .expect("dest head store");
    let (source_rkey, _) = seeded_source_with_store(fixture, &source, &source_store).await;
    seeded_source_with_store(fixture, &dest, &dest_store).await;

    let record = source
        .get_record("dev.keytog.citem", &source_rkey)
        .await
        .expect("source item")
        .expect("source item present");
    let item: Citem = serde_json::from_value(record.value.clone()).expect("source citem");
    for blob in item.blobs() {
        let bytes = source.get_blob(&blob.cid).await.expect("source blob");
        dest.upload_blob(&bytes, keytog_atproto::GENERIC_MIME)
            .await
            .expect("dest blob");
    }
    let destination_items = dest
        .list_records("dev.keytog.citem", None, 100)
        .await
        .expect("destination items")
        .records;
    for existing in destination_items {
        let rkey = existing.uri.rsplit('/').next().expect("destination rkey");
        dest.delete_record("dev.keytog.citem", rkey)
            .await
            .expect("delete destination item");
    }
    dest.create_record("dev.keytog.citem", &source_rkey, &record.value)
        .await
        .expect("copy source item");
    (source, source_store, dest, dest_store, source_rkey)
}

async fn reseal_seeded_castle_item(
    fixture: &Fixture,
    adapter: &MemoryAdapter,
    store: &FileCastleHeadStore,
    rkey: &str,
) -> Citem {
    let record = adapter
        .get_record("dev.keytog.citem", rkey)
        .await
        .expect("item")
        .expect("item present");
    let item: Citem = serde_json::from_value(record.value).expect("citem");
    let state =
        CastleRepository::load_state(adapter, &fixture.pin, store, &CastleLoadLimits::default())
            .await
            .expect("state");
    let head = state.head().verified(&fixture.pin).expect("head");
    let dek = ObjectDek::from_bytes([8u8; 32]);
    let context = ObjectContext {
        vault_id: vault_id(),
        zone_id: ZoneId::Castle,
        epoch: item.epoch(),
        object_id: ObjectId::new(*item.object_id().as_bytes()),
    };
    let plaintext = CastlePayloadHeader::from_unix(1_800_000_100, "file")
        .expect("header")
        .encode_with_content(b"resenaled content")
        .expect("payload");
    let sealed = seal_object(&plaintext, &dek, &context).expect("seal");
    let mut blobs = Vec::new();
    for chunk in sealed.chunks() {
        blobs.push(
            adapter
                .upload_blob(chunk, keytog_atproto::GENERIC_MIME)
                .await
                .expect("upload"),
        );
    }
    let resealed = item
        .reseal(
            &fixture.pin,
            &head,
            &fixture.device,
            &fixture.epoch_key,
            &dek,
            blobs,
        )
        .expect("reseal");
    adapter
        .put_record(
            "dev.keytog.citem",
            rkey,
            &serde_json::to_value(&resealed).expect("json"),
            Some(&record.cid),
        )
        .await
        .expect("write resealed item");
    resealed
}

async fn add_castle_device(
    fixture: &Fixture,
    adapter: &MemoryAdapter,
    store: &FileCastleHeadStore,
    device_seed: u8,
) {
    let state =
        CastleRepository::load_state(adapter, &fixture.pin, store, &CastleLoadLimits::default())
            .await
            .expect("state");
    let checked = state.require_checked().expect("checked");
    let old_head = state.head().verified(&fixture.pin).expect("head");
    let next_seq = old_head.head_seq() + 1;
    let signing = DeviceSigningKey::from_seed(&[device_seed; 32]).expect("device signing");
    let wrap = DeviceWrapKey::from_seed(&[device_seed.wrapping_add(1); 32]);
    let device = CastleDevice::new(
        CastleId::from_bytes([device_seed; 16]),
        fixture.member_id,
        &signing.public_key(),
        &wrap.public_key(),
        next_seq,
    );
    let next = old_head
        .add_device(&fixture.pin, &fixture.tak, device)
        .expect("add device");
    let next_verified = next.verified(&fixture.pin).expect("next head");
    let envelope = DeviceEnvelope::seal(
        &fixture.pin,
        &next_verified,
        &fixture.device,
        CastleId::from_bytes([device_seed; 16]),
        &fixture.puk,
    )
    .expect("device envelope");
    CastleRepository::update_head(
        adapter,
        &fixture.pin,
        store,
        &checked,
        CastleUpdate {
            head: &next,
            cenvelopes: &[],
            device_envelopes: std::slice::from_ref(&envelope),
            rotations: &[],
            epoch_links: &[],
        },
    )
    .await
    .expect("add device head");
}

async fn rotate_castle_head(
    fixture: &Fixture,
    adapter: &MemoryAdapter,
    store: &FileCastleHeadStore,
    current: &EpochKey,
    next_epoch: u64,
    next_seed: u8,
) -> EpochKey {
    let state =
        CastleRepository::load_state(adapter, &fixture.pin, store, &CastleLoadLimits::default())
            .await
            .expect("state");
    let checked = state.require_checked().expect("checked");
    let old_head = state.head().verified(&fixture.pin).expect("head");
    let next = EpochKey::from_bytes(next_epoch, [next_seed; 32]);
    let plan = old_head
        .rotate_epoch(CastleRotationParams {
            trust_pin: &fixture.pin,
            tak: &fixture.tak,
            principal_signer: &fixture.device,
            current_epoch_key: current,
            next_epoch_key: &next,
        })
        .expect("rotation");
    CastleRepository::update_head(
        adapter,
        &fixture.pin,
        store,
        &checked,
        CastleUpdate {
            head: plan.head(),
            cenvelopes: plan.cenvelopes(),
            device_envelopes: &[],
            rotations: &[],
            epoch_links: std::slice::from_ref(plan.epoch_link()),
        },
    )
    .await
    .expect("update head");
    next
}

struct KeepSyncZone {
    source: MemoryAdapter,
    dest: MemoryAdapter,
    pin: KeepTrustPin,
    epoch_key: EpochKey,
    signing: DeviceSigningKey,
    head_store: FileKeepHeadStore,
    index_store: FileKeepIndexStore,
    dest_head_store: FileKeepHeadStore,
    dest_index_store: FileKeepIndexStore,
    item_rkey: String,
    _dir: TestDir,
}

async fn seed_two_keep_replicas() -> KeepSyncZone {
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("dest")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let signing = keep_signing(3);
    let genesis = KeepGenesis::generate(
        REPOSITORY,
        VaultId::new([0x11; 16]),
        &signing,
        vec![keep_device(3, 3, 103, 1)],
    )
    .expect("genesis");
    let pin = genesis.pin().clone();
    let epoch_key = EpochKey::from_bytes(
        genesis.epoch_key().epoch(),
        *genesis.epoch_key().expose_secret(),
    );
    let dir = TestDir::new();
    let head_store = FileKeepHeadStore::open(&dir.0.join("heads.jsonl"), &pin)
        .await
        .expect("head store");
    let index_store = FileKeepIndexStore::open(&dir.0.join("index.jsonl"), &pin)
        .await
        .expect("index store");
    let dest_head_store = FileKeepHeadStore::open(&dir.0.join("dest-heads.jsonl"), &pin)
        .await
        .expect("destination head store");
    let dest_index_store = FileKeepIndexStore::open(&dir.0.join("dest-index.jsonl"), &pin)
        .await
        .expect("destination index store");
    let verified = genesis.head().verified(&pin).expect("head");
    let index_dek = ObjectDek::from_bytes([9u8; 32]);
    let index_plaintext = KeepIndexPayloadV1::encode(Vec::new()).expect("index");
    let index_blobs = upload_sealed_keep(
        &source,
        &index_plaintext,
        &index_dek,
        KeepIndex::object_id(1),
        &epoch_key,
    )
    .await;
    let index = KeepIndex::seal(
        &pin,
        &verified,
        &signing,
        1,
        &epoch_key,
        &index_dek,
        index_blobs,
    )
    .expect("seal index");
    let mut envelopes = genesis.device_envelopes().to_vec();
    envelopes.push(genesis.recovery_envelope().clone());
    KeepRepository::initialize(
        &source,
        &pin,
        &head_store,
        &index_store,
        genesis.head(),
        &envelopes,
        &index,
    )
    .await
    .expect("initialize");

    let dek = ObjectDek::from_bytes([8u8; 32]);
    let object_id = KeepId::from_bytes([7u8; 16]);
    let mut header = KeepPayloadHeader::from_unix(1_800_000_000, "file").expect("header");
    header.name = Some("keep.txt".to_string());
    let plaintext = header
        .encode_with_content(b"same-head keep reseal")
        .expect("payload");
    let blobs = upload_sealed_keep(
        &source,
        &plaintext,
        &dek,
        ObjectId::new(*object_id.as_bytes()),
        &epoch_key,
    )
    .await;
    let item = Kitem::seal(
        &pin, &verified, &signing, object_id, &epoch_key, &dek, blobs,
    )
    .expect("kitem");
    let item_rkey = item.rkey().to_text();
    let state = KeepRepository::load_state(
        &source,
        &pin,
        &head_store,
        &index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("state");
    let checked = state.require_checked().expect("checked");
    KeepRepository::append_item(&source, &pin, &checked, &item, &Default::default())
        .await
        .expect("append item");

    for blob in index.blobs() {
        let bytes = source.get_blob(&blob.cid).await.expect("index blob");
        dest.upload_blob(&bytes, keytog_atproto::GENERIC_MIME)
            .await
            .expect("copy index blob");
    }
    KeepRepository::initialize(
        &dest,
        &pin,
        &dest_head_store,
        &dest_index_store,
        genesis.head(),
        &envelopes,
        &index,
    )
    .await
    .expect("initialize destination");
    for blob in item.blobs() {
        let bytes = source.get_blob(&blob.cid).await.expect("item blob");
        dest.upload_blob(&bytes, keytog_atproto::GENERIC_MIME)
            .await
            .expect("copy item blob");
    }
    dest.create_record(
        "dev.keytog.kitem",
        &item_rkey,
        &serde_json::to_value(&item).expect("kitem json"),
    )
    .await
    .expect("copy item");

    KeepSyncZone {
        source,
        dest,
        pin,
        epoch_key,
        signing,
        head_store,
        index_store,
        dest_head_store,
        dest_index_store,
        item_rkey,
        _dir: dir,
    }
}

async fn upload_sealed_keep(
    adapter: &MemoryAdapter,
    plaintext: &[u8],
    dek: &ObjectDek,
    object_id: keytog_core::container::ObjectId,
    epoch_key: &EpochKey,
) -> Vec<BlobRef> {
    let context = ObjectContext {
        vault_id: VaultId::new([0x11; 16]),
        zone_id: ZoneId::Keep,
        epoch: epoch_key.epoch(),
        object_id,
    };
    let sealed = seal_object(plaintext, dek, &context).expect("seal keep object");
    let mut blobs = Vec::new();
    for chunk in sealed.chunks() {
        blobs.push(
            adapter
                .upload_blob(chunk, keytog_atproto::GENERIC_MIME)
                .await
                .expect("upload keep object"),
        );
    }
    blobs
}

async fn add_keep_device(zone: &KeepSyncZone, seed: u8) {
    add_keep_device_to(
        &zone.source,
        &zone.pin,
        &zone.head_store,
        &zone.index_store,
        &zone.signing,
        &zone.epoch_key,
        seed,
    )
    .await;
}

async fn add_keep_device_to(
    adapter: &MemoryAdapter,
    pin: &KeepTrustPin,
    head_store: &FileKeepHeadStore,
    index_store: &FileKeepIndexStore,
    signing: &DeviceSigningKey,
    epoch_key: &EpochKey,
    seed: u8,
) {
    let state = KeepRepository::load_state(
        adapter,
        pin,
        head_store,
        index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("state");
    let checked = state.require_checked().expect("checked");
    let verified = state.verified_head(pin).expect("verified head");
    let previous = verified.head().record_cid().expect("head cid");
    let device = KeepDevice::new(
        KeepId::from_bytes([seed; 16]),
        &keep_signing(seed).public_key(),
        &keep_wrap(seed.wrapping_add(1)).public_key(),
        verified.head_seq() + 1,
    );
    let plan = verified
        .add_device(pin, signing, &previous, epoch_key, device)
        .expect("add device");
    KeepRepository::update_head(
        adapter,
        pin,
        head_store,
        &checked,
        KeepUpdate {
            head: plan.head(),
            envelopes: std::slice::from_ref(plan.envelope()),
            epoch_links: &[],
        },
    )
    .await
    .expect("update head");
}

async fn reseal_keep_item(zone: &KeepSyncZone) -> Kitem {
    let record = zone
        .source
        .get_record("dev.keytog.kitem", &zone.item_rkey)
        .await
        .expect("kitem")
        .expect("kitem present");
    let item: Kitem = serde_json::from_value(record.value).expect("kitem json");
    let state = KeepRepository::load_state(
        &zone.source,
        &zone.pin,
        &zone.head_store,
        &zone.index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("keep state");
    let head = state.verified_head(&zone.pin).expect("keep head");
    let dek = item
        .open_verified(&zone.pin, &head, &zone.epoch_key)
        .expect("item dek");
    let mut header = KeepPayloadHeader::from_unix(1_800_000_100, "file").expect("header");
    header.name = Some("keep-resenaled.txt".to_string());
    let plaintext = header
        .encode_with_content(b"same-head keep reseal after rewrite")
        .expect("payload");
    let blobs = upload_sealed_keep(
        &zone.source,
        &plaintext,
        &dek,
        ObjectId::new(*item.object_id().as_bytes()),
        &zone.epoch_key,
    )
    .await;
    let resealed = item
        .reseal(
            &zone.pin,
            &head,
            &zone.signing,
            &zone.epoch_key,
            &dek,
            blobs,
        )
        .expect("reseal kitem");
    zone.source
        .put_record(
            "dev.keytog.kitem",
            &zone.item_rkey,
            &serde_json::to_value(&resealed).expect("json"),
            Some(&record.cid),
        )
        .await
        .expect("write resealed kitem");
    resealed
}

async fn append_second_castle_item(fixture: &Fixture, adapter: &MemoryAdapter) -> (String, String) {
    let object_id = CastleId::from_bytes([9u8; 16]);
    let content = b"non-sampled restore blob";
    let mut header = CastlePayloadHeader::from_unix(1_800_000_001, "file").expect("header");
    header.name = Some("second.txt".into());
    let plaintext = header.encode_with_content(content).expect("plaintext");
    let dek = ObjectDek::from_bytes([11u8; 32]);
    let context = ObjectContext {
        vault_id: vault_id(),
        zone_id: ZoneId::Castle,
        epoch: 1,
        object_id: ObjectId::new(*object_id.as_bytes()),
    };
    let sealed = seal_object(&plaintext, &dek, &context).expect("seal");
    let mut blobs = Vec::new();
    for chunk in sealed.chunks() {
        blobs.push(
            adapter
                .upload_blob(chunk, keytog_atproto::GENERIC_MIME)
                .await
                .expect("upload"),
        );
    }
    let state = CastleRepository::load_state(
        adapter,
        &fixture.pin,
        &fixture.store,
        &CastleLoadLimits::default(),
    )
    .await
    .expect("state");
    let checked = state.require_checked().expect("checked");
    let verified = state.head().verified(&fixture.pin).expect("verified");
    let item = Citem::seal(
        &fixture.pin,
        &verified,
        &fixture.device,
        object_id,
        &fixture.epoch_key,
        &dek,
        blobs.clone(),
    )
    .expect("citem");
    CastleRepository::append_item(adapter, &fixture.pin, &checked, &item)
        .await
        .expect("append");
    (
        item.rkey().to_text(),
        blobs.first().expect("blob").cid.clone(),
    )
}

/// Wraps a destination and optionally returns altered bytes for one blob
/// after writes are published. It can also fault in a concurrent record write
/// to move the destination revision during readback.
#[derive(Clone, Copy)]
enum HiddenBlobError {
    Plain,
    TypedBlob,
    XrpcBlob,
    XrpcRepo,
}

#[derive(Clone, Copy)]
enum BadUploadMetadata {
    Cid,
    Size,
    Mime,
}

impl HiddenBlobError {
    fn error(self) -> StorageError {
        match self {
            Self::Plain => StorageError::NotFound,
            Self::TypedBlob => StorageError::BlobNotFound,
            Self::XrpcBlob => StorageError::Xrpc {
                status: 404,
                code: "BlobNotFound".to_string(),
                message: String::new(),
            },
            Self::XrpcRepo => StorageError::Xrpc {
                status: 404,
                code: "RepoNotFound".to_string(),
                message: String::new(),
            },
        }
    }
}

/// Simulates a PDS that hides uploaded blobs until a record references them.
struct TemporaryBlobAdapter<'a> {
    inner: &'a MemoryAdapter,
    hidden: HiddenBlobError,
    expose_after_association: bool,
    bad_upload: Option<BadUploadMetadata>,
    max_batch_writes: Option<usize>,
    max_batch_bytes: Option<usize>,
    fail_batch_at: Option<usize>,
    failed_batch: AtomicBool,
    batch_calls: AtomicUsize,
    uploaded: Mutex<BTreeSet<String>>,
    visible: Mutex<BTreeSet<String>>,
}

impl<'a> TemporaryBlobAdapter<'a> {
    fn new(inner: &'a MemoryAdapter, hidden: HiddenBlobError) -> Self {
        Self {
            inner,
            hidden,
            expose_after_association: true,
            bad_upload: None,
            max_batch_writes: None,
            max_batch_bytes: None,
            fail_batch_at: None,
            failed_batch: AtomicBool::new(false),
            batch_calls: AtomicUsize::new(0),
            uploaded: Mutex::new(BTreeSet::new()),
            visible: Mutex::new(BTreeSet::new()),
        }
    }

    fn never_exposes(inner: &'a MemoryAdapter, hidden: HiddenBlobError) -> Self {
        let mut adapter = Self::new(inner, hidden);
        adapter.expose_after_association = false;
        adapter
    }

    fn bad_upload(inner: &'a MemoryAdapter, bad_upload: BadUploadMetadata) -> Self {
        let mut adapter = Self::new(inner, HiddenBlobError::Plain);
        adapter.bad_upload = Some(bad_upload);
        adapter
    }

    fn with_batch_limits(mut self, writes: Option<usize>, bytes: Option<usize>) -> Self {
        self.max_batch_writes = writes;
        self.max_batch_bytes = bytes;
        self
    }

    fn fail_batch_once_at(mut self, at: usize) -> Self {
        self.fail_batch_at = Some(at);
        self
    }

    fn batch_calls(&self) -> usize {
        self.batch_calls.load(Ordering::SeqCst)
    }

    fn uploaded_count(&self) -> usize {
        self.uploaded.lock().expect("uploaded blobs").len()
    }

    fn mark_writes(&self, writes: &[RecordWrite]) {
        if !self.expose_after_association {
            return;
        }
        let mut visible = self.visible.lock().expect("visible blobs");
        for write in writes {
            let (collection, value) = match write {
                RecordWrite::Create {
                    collection, value, ..
                }
                | RecordWrite::Put {
                    collection, value, ..
                } => (collection, value),
                RecordWrite::Delete { .. } => continue,
            };
            if let Ok(references) = referenced_blob_refs(collection, value) {
                visible.extend(references.into_iter().map(|reference| reference.blob_cid));
            }
        }
    }
}

#[async_trait::async_trait]
impl StorageAdapter for TemporaryBlobAdapter<'_> {
    fn repository_did(&self) -> Option<&str> {
        Some(self.inner.repository_did())
    }

    fn vault_id(&self) -> Option<&str> {
        self.inner.vault_id()
    }

    fn max_batch_writes(&self) -> Option<usize> {
        self.max_batch_writes
    }

    fn max_batch_bytes(&self) -> Option<usize> {
        self.max_batch_bytes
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
        value: &Value,
    ) -> Result<RecordRef, StorageError> {
        let reference = self.inner.create_record(collection, rkey, value).await?;
        self.mark_writes(&[RecordWrite::Create {
            collection: collection.to_string(),
            rkey: rkey.to_string(),
            value: value.clone(),
        }]);
        Ok(reference)
    }

    async fn put_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &Value,
        swap_cid: Option<&str>,
    ) -> Result<RecordRef, StorageError> {
        let reference = self
            .inner
            .put_record(collection, rkey, value, swap_cid)
            .await?;
        self.mark_writes(&[RecordWrite::Put {
            collection: collection.to_string(),
            rkey: rkey.to_string(),
            value: value.clone(),
        }]);
        Ok(reference)
    }

    async fn delete_record(&self, collection: &str, rkey: &str) -> Result<(), StorageError> {
        self.inner.delete_record(collection, rkey).await
    }

    async fn upload_blob(&self, bytes: &[u8], content_type: &str) -> Result<BlobRef, StorageError> {
        let mut reference = self.inner.upload_blob(bytes, content_type).await?;
        match self.bad_upload {
            Some(BadUploadMetadata::Cid) => {
                reference.cid = atproto_dasl::compute_raw_cid(b"wrong blob").to_string();
            }
            Some(BadUploadMetadata::Size) => reference.size = reference.size.saturating_add(1),
            Some(BadUploadMetadata::Mime) => reference.mime_type = "text/plain".to_string(),
            None => {}
        }
        self.uploaded
            .lock()
            .expect("uploaded blobs")
            .insert(reference.cid.clone());
        Ok(reference)
    }

    async fn get_blob(&self, cid: &str) -> Result<Vec<u8>, StorageError> {
        let hidden = self.uploaded.lock().expect("uploaded blobs").contains(cid)
            && !self.visible.lock().expect("visible blobs").contains(cid);
        if hidden {
            return Err(self.hidden.error());
        }
        self.inner.get_blob(cid).await
    }

    fn supports_atomic_conditional_batch(&self) -> bool {
        self.inner.supports_atomic_conditional_batch()
    }

    async fn repo_revision(&self) -> Result<Option<StoreRevision>, StorageError> {
        self.inner.repo_revision().await
    }

    async fn apply_writes(&self, writes: &[RecordWrite]) -> Result<(), StorageError> {
        self.inner.apply_writes(writes).await?;
        self.mark_writes(writes);
        Ok(())
    }

    async fn apply_writes_at(
        &self,
        expected: Option<&StoreRevision>,
        writes: &[RecordWrite],
    ) -> Result<(), StorageError> {
        let call = self.batch_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if self.fail_batch_at == Some(call) && !self.failed_batch.swap(true, Ordering::SeqCst) {
            return Err(StorageError::Conflict);
        }
        self.inner.apply_writes_at(expected, writes).await?;
        self.mark_writes(writes);
        Ok(())
    }
}

struct BlobInterference<'a> {
    inner: &'a MemoryAdapter,
    target_cid: String,
    armed: AtomicBool,
    alter: bool,
    change_revision: bool,
    changed: AtomicBool,
}

impl<'a> BlobInterference<'a> {
    fn new(inner: &'a MemoryAdapter, target_cid: String) -> Self {
        Self {
            inner,
            target_cid,
            armed: AtomicBool::new(false),
            alter: true,
            change_revision: false,
            changed: AtomicBool::new(false),
        }
    }

    fn armed(inner: &'a MemoryAdapter, target_cid: String) -> Self {
        let mut interference = Self::new(inner, target_cid);
        interference.armed = AtomicBool::new(true);
        interference
    }

    fn racing(inner: &'a MemoryAdapter, target_cid: String) -> Self {
        let mut interference = Self::new(inner, target_cid);
        interference.alter = false;
        interference.change_revision = true;
        interference
    }
}

#[async_trait::async_trait]
impl StorageAdapter for BlobInterference<'_> {
    fn repository_did(&self) -> Option<&str> {
        Some(self.inner.repository_did())
    }

    fn vault_id(&self) -> Option<&str> {
        self.inner.vault_id()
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

    async fn upload_blob(&self, bytes: &[u8], content_type: &str) -> Result<BlobRef, StorageError> {
        self.inner.upload_blob(bytes, content_type).await
    }

    async fn get_blob(&self, cid: &str) -> Result<Vec<u8>, StorageError> {
        let mut bytes = self.inner.get_blob(cid).await?;
        if self.armed.load(Ordering::SeqCst)
            && (self.target_cid.is_empty() || cid == self.target_cid)
        {
            if self.change_revision && !self.changed.swap(true, Ordering::SeqCst) {
                self.inner
                    .create_record(
                        "test.keytog.concurrent",
                        "readback",
                        &json!({"$type": "test.keytog.concurrent"}),
                    )
                    .await?;
            }
            if self.alter {
                bytes[0] ^= 0x01;
            }
        }
        Ok(bytes)
    }

    fn supports_atomic_conditional_batch(&self) -> bool {
        self.inner.supports_atomic_conditional_batch()
    }

    async fn repo_revision(&self) -> Result<Option<StoreRevision>, StorageError> {
        self.inner.repo_revision().await
    }

    async fn apply_writes(&self, writes: &[RecordWrite]) -> Result<(), StorageError> {
        self.inner.apply_writes(writes).await
    }

    async fn apply_writes_at(
        &self,
        expected: Option<&StoreRevision>,
        writes: &[RecordWrite],
    ) -> Result<(), StorageError> {
        self.inner.apply_writes_at(expected, writes).await?;
        self.armed.store(true, Ordering::SeqCst);
        Ok(())
    }
}

/// Wraps a sync destination and replaces one committed record after the write
/// acknowledgement so the acknowledged CID and stored value disagree.
struct RecordLieAdapter<'a> {
    inner: &'a MemoryAdapter,
    collection: &'static str,
    rkey: &'static str,
    replacement: Value,
}

#[async_trait::async_trait]
impl StorageAdapter for RecordLieAdapter<'_> {
    fn repository_did(&self) -> Option<&str> {
        Some(self.inner.repository_did())
    }

    fn vault_id(&self) -> Option<&str> {
        self.inner.vault_id()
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

    async fn upload_blob(&self, bytes: &[u8], content_type: &str) -> Result<BlobRef, StorageError> {
        self.inner.upload_blob(bytes, content_type).await
    }

    async fn get_blob(&self, cid: &str) -> Result<Vec<u8>, StorageError> {
        self.inner.get_blob(cid).await
    }

    fn supports_atomic_conditional_batch(&self) -> bool {
        self.inner.supports_atomic_conditional_batch()
    }

    async fn repo_revision(&self) -> Result<Option<StoreRevision>, StorageError> {
        self.inner.repo_revision().await
    }

    async fn apply_writes(&self, writes: &[RecordWrite]) -> Result<(), StorageError> {
        self.inner.apply_writes(writes).await
    }

    async fn apply_writes_at(
        &self,
        expected: Option<&StoreRevision>,
        writes: &[RecordWrite],
    ) -> Result<(), StorageError> {
        self.inner.apply_writes_at(expected, writes).await?;
        self.inner
            .put_record(self.collection, self.rkey, &self.replacement, None)
            .await?;
        Ok(())
    }
}

fn transfer(pin: &TownTrustPin) -> TransferVerifyContext<'_> {
    TransferVerifyContext {
        vault_id: "11111111-1111-1111-1111-111111111111",
        repository_did: REPOSITORY,
        placement: keytog_atproto::Placement::Local,
        namespace: "dev.keytog",
        town_pin: Some(pin),
        castle_pin: Some(pin),
        keep_pin: None,
    }
}

#[tokio::test]
async fn backup_and_restore_reproduce_every_cid_and_sample() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let (sample_rkey, digest) = seeded_source(&fixture, &source).await;
    let backup = MemoryAdapter::new(REPOSITORY)
        .expect("backup")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let manifest = backup_vault(
        &source,
        &backup,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect("backup");
    assert!(!manifest.records.is_empty());
    assert!(!manifest.blobs.is_empty());
    verify_backup(
        &backup,
        &manifest,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect("verify backup");

    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("dest")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let samples = [(sample_rkey.clone(), digest)];
    let context = RestoreVerifyContext {
        transfer: transfer(&fixture.pin),
        castle: Some(CastleRestoreVerify {
            trust_pin: &fixture.pin,
            epoch_key: &fixture.epoch_key,
            member_id: fixture.member_id,
            puk: &fixture.puk,
            samples: &samples,
            evidence: None,
        }),
        keep: None,
    };
    let report = restore_vault(&backup, &dest, &manifest, &context, &BackupLimits::DEFAULT)
        .await
        .expect("restore");
    assert_eq!(report.records_restored, manifest.records.len());
    assert_eq!(report.blobs_restored, manifest.blobs.len());
    assert!(report.generation_equivalent);
    assert_eq!(report.town_rollback_checked, None);
    assert_eq!(report.castle_rollback_checked, None);
    assert_eq!(report.keep_rollback_checked, None);
    assert_eq!(report.verified_samples.len(), 1);
    assert_eq!(report.verified_samples[0].rkey, sample_rkey);
    assert_eq!(report.verified_samples[0].zone, ZoneId::Castle);
}

#[tokio::test]
async fn restore_rejects_hmac_samples_from_another_key_vault_or_generation() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let (sample_rkey, _) = seeded_source(&fixture, &source).await;
    let backup = MemoryAdapter::new(REPOSITORY)
        .expect("backup")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let manifest = backup_vault(
        &source,
        &backup,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect("backup");

    let manifest_bytes = manifest.to_json_bytes().expect("manifest bytes");
    let manifest_cid = atproto_dasl::compute_raw_cid(&manifest_bytes).to_string();
    let key = [0x42u8; 32];
    let binding = EvidenceKey::new(&key, "11111111-1111-1111-1111-111111111111", &manifest_cid);
    let content = b"sample restore content";
    let hmac = binding
        .hmac(ZoneId::Castle, &sample_rkey, content)
        .expect("hmac");
    let samples = vec![(sample_rkey.clone(), hmac)];

    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("dest")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let context = RestoreVerifyContext {
        transfer: transfer(&fixture.pin),
        castle: Some(CastleRestoreVerify {
            trust_pin: &fixture.pin,
            epoch_key: &fixture.epoch_key,
            member_id: fixture.member_id,
            puk: &fixture.puk,
            samples: &samples,
            evidence: Some(binding),
        }),
        keep: None,
    };
    restore_vault(&backup, &dest, &manifest, &context, &BackupLimits::DEFAULT)
        .await
        .expect("matching HMAC");

    let mut altered = hmac;
    altered[7] ^= 0x01;
    let other_key = [0x43u8; 32];
    let cases = [
        (
            "key",
            EvidenceKey::new(
                &other_key,
                "11111111-1111-1111-1111-111111111111",
                &manifest_cid,
            ),
            vec![(sample_rkey.clone(), hmac)],
        ),
        (
            "vault",
            EvidenceKey::new(&key, "22222222-2222-2222-2222-222222222222", &manifest_cid),
            vec![(sample_rkey.clone(), hmac)],
        ),
        (
            "generation",
            EvidenceKey::new(&key, "11111111-1111-1111-1111-111111111111", "bafkreiwrong"),
            vec![(sample_rkey.clone(), hmac)],
        ),
        ("sample", binding, vec![(sample_rkey.clone(), altered)]),
    ];
    for (label, wrong_binding, wrong_samples) in cases {
        let dest = MemoryAdapter::new(REPOSITORY)
            .expect("dest")
            .with_vault_id("11111111-1111-1111-1111-111111111111")
            .expect("vault");
        let context = RestoreVerifyContext {
            transfer: transfer(&fixture.pin),
            castle: Some(CastleRestoreVerify {
                trust_pin: &fixture.pin,
                epoch_key: &fixture.epoch_key,
                member_id: fixture.member_id,
                puk: &fixture.puk,
                samples: &wrong_samples,
                evidence: Some(wrong_binding),
            }),
            keep: None,
        };
        let error = restore_vault(&backup, &dest, &manifest, &context, &BackupLimits::DEFAULT)
            .await
            .expect_err(label);
        assert!(
            matches!(error, StorageError::SampleMismatch),
            "{label}: {error:?}"
        );
    }
}

#[tokio::test]
async fn backup_refuses_a_non_empty_destination() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    seeded_source(&fixture, &source).await;
    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("dest")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    dest.create_record(
        "dev.keytog.entry",
        "000000000001",
        &serde_json::json!({"$type":"dev.keytog.entry"}),
    )
    .await
    .expect("seed");
    let error = backup_vault(
        &source,
        &dest,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect_err("non-empty destination");
    assert!(matches!(error, keytog_atproto::StorageError::Conflict));
}

#[tokio::test]
async fn restore_refuses_identity_mismatch_and_a_bad_sample() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let (sample_rkey, _) = seeded_source(&fixture, &source).await;
    let backup = MemoryAdapter::new(REPOSITORY)
        .expect("backup")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let manifest = backup_vault(
        &source,
        &backup,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect("backup");

    let mut wrong = transfer(&fixture.pin);
    wrong.repository_did = "did:plc:zzzzzzzzzzzzzzzzzzzzzzzz";
    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("dest")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let context = RestoreVerifyContext {
        transfer: wrong,
        castle: None,
        keep: None,
    };
    let error = restore_vault(&backup, &dest, &manifest, &context, &BackupLimits::DEFAULT)
        .await
        .expect_err("identity mismatch");
    assert!(matches!(error, keytog_atproto::StorageError::Config(_)));

    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("dest")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let bad = [(sample_rkey, [0u8; 32])];
    let context = RestoreVerifyContext {
        transfer: transfer(&fixture.pin),
        castle: Some(CastleRestoreVerify {
            trust_pin: &fixture.pin,
            epoch_key: &fixture.epoch_key,
            member_id: fixture.member_id,
            puk: &fixture.puk,
            samples: &bad,
            evidence: None,
        }),
        keep: None,
    };
    let error = restore_vault(&backup, &dest, &manifest, &context, &BackupLimits::DEFAULT)
        .await
        .expect_err("bad sample");
    assert!(matches!(
        error,
        keytog_atproto::StorageError::SampleMismatch
    ));
}

#[tokio::test]
async fn restore_reads_back_every_blob_including_non_sampled_objects() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let (sample_rkey, digest) = seeded_source(&fixture, &source).await;
    let (_second_rkey, target_cid) = append_second_castle_item(&fixture, &source).await;
    let manifest =
        keytog_atproto::plan_backup(&source, &transfer(&fixture.pin), &BackupLimits::DEFAULT)
            .await
            .expect("manifest");
    let samples = [(sample_rkey.clone(), digest)];
    let context = RestoreVerifyContext {
        transfer: transfer(&fixture.pin),
        castle: Some(CastleRestoreVerify {
            trust_pin: &fixture.pin,
            epoch_key: &fixture.epoch_key,
            member_id: fixture.member_id,
            puk: &fixture.puk,
            samples: &samples,
            evidence: None,
        }),
        keep: None,
    };

    let inner = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let dest = BlobInterference::new(&inner, target_cid);
    let error = restore_vault(&source, &dest, &manifest, &context, &BackupLimits::DEFAULT)
        .await
        .expect_err("tampered non-sampled blob");
    assert!(matches!(error, StorageError::CidMismatch), "{error:?}");

    let intact = MemoryAdapter::new(REPOSITORY)
        .expect("intact destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    restore_vault(
        &source,
        &intact,
        &manifest,
        &context,
        &BackupLimits::DEFAULT,
    )
    .await
    .expect("intact restore");
}

#[tokio::test]
async fn verify_restored_vault_reads_back_every_blob() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let (sample_rkey, digest) = seeded_source(&fixture, &source).await;
    let (_second_rkey, target_cid) = append_second_castle_item(&fixture, &source).await;
    let manifest =
        keytog_atproto::plan_backup(&source, &transfer(&fixture.pin), &BackupLimits::DEFAULT)
            .await
            .expect("manifest");
    let samples = [(sample_rkey.clone(), digest)];
    let context = RestoreVerifyContext {
        transfer: transfer(&fixture.pin),
        castle: Some(CastleRestoreVerify {
            trust_pin: &fixture.pin,
            epoch_key: &fixture.epoch_key,
            member_id: fixture.member_id,
            puk: &fixture.puk,
            samples: &samples,
            evidence: None,
        }),
        keep: None,
    };

    let inner = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    restore_vault(&source, &inner, &manifest, &context, &BackupLimits::DEFAULT)
        .await
        .expect("restore");
    verify_restored_vault(&inner, &manifest, &context, &BackupLimits::DEFAULT)
        .await
        .expect("intact verify");

    let tampered = BlobInterference::armed(&inner, target_cid);
    let error = verify_restored_vault(&tampered, &manifest, &context, &BackupLimits::DEFAULT)
        .await
        .expect_err("tampered blob");
    assert!(matches!(error, StorageError::CidMismatch), "{error:?}");
}

#[tokio::test]
async fn sync_reads_back_every_affected_record_and_blob() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    seeded_source(&fixture, &source).await;
    let manifest =
        keytog_atproto::plan_backup(&source, &transfer(&fixture.pin), &BackupLimits::DEFAULT)
            .await
            .expect("manifest");

    let lie_inner = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let liar = RecordLieAdapter {
        inner: &lie_inner,
        collection: "dev.keytog.castleHead",
        rkey: "self",
        replacement: json!({"$type": "dev.keytog.castleHead"}),
    };
    let error = sync_replica(
        &source,
        &liar,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect_err("lying record adapter");
    assert!(matches!(error, StorageError::CidMismatch), "{error:?}");

    let reused_inner = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let target = manifest.blobs.first().expect("blob").blob_cid.clone();
    reused_inner
        .upload_blob(
            &source.get_blob(&target).await.expect("source blob"),
            keytog_atproto::GENERIC_MIME,
        )
        .await
        .expect("reuse blob");
    let reused = BlobInterference::new(&reused_inner, target);
    let error = sync_replica(
        &source,
        &reused,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect_err("reused blob tamper");
    assert!(matches!(error, StorageError::CidMismatch), "{error:?}");
}

#[tokio::test]
async fn readback_revision_changes_fail_with_conflict() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let (sample_rkey, digest) = seeded_source(&fixture, &source).await;
    let _ = append_second_castle_item(&fixture, &source).await;
    let manifest =
        keytog_atproto::plan_backup(&source, &transfer(&fixture.pin), &BackupLimits::DEFAULT)
            .await
            .expect("manifest");
    let samples = [(sample_rkey.clone(), digest)];
    let context = RestoreVerifyContext {
        transfer: transfer(&fixture.pin),
        castle: Some(CastleRestoreVerify {
            trust_pin: &fixture.pin,
            epoch_key: &fixture.epoch_key,
            member_id: fixture.member_id,
            puk: &fixture.puk,
            samples: &samples,
            evidence: None,
        }),
        keep: None,
    };

    let inner = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let racing = BlobInterference::racing(&inner, String::new());
    let error = restore_vault(
        &source,
        &racing,
        &manifest,
        &context,
        &BackupLimits::DEFAULT,
    )
    .await
    .expect_err("revision changed during restore readback");
    assert!(matches!(error, StorageError::Conflict), "{error:?}");

    let sync_inner = MemoryAdapter::new(REPOSITORY)
        .expect("sync destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let sync_source = MemoryAdapter::new(REPOSITORY)
        .expect("sync source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    seeded_source(&fixture, &sync_source).await;
    let racing = BlobInterference::racing(&sync_inner, String::new());
    let error = sync_replica(
        &sync_source,
        &racing,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect_err("revision changed during sync readback");
    assert!(matches!(error, StorageError::Conflict), "{error:?}");
}

/// Counts list, get-record, and get-blob calls to prove inventory paths are
/// indexed once and each blob is read at most once per readback pass.
struct CountingAdapter<'a> {
    inner: &'a MemoryAdapter,
    lists: std::sync::Mutex<BTreeMap<String, usize>>,
    gets: std::sync::Mutex<BTreeMap<(String, String), usize>>,
    blobs: std::sync::Mutex<BTreeMap<String, usize>>,
}

impl<'a> CountingAdapter<'a> {
    fn new(inner: &'a MemoryAdapter) -> Self {
        Self {
            inner,
            lists: std::sync::Mutex::new(BTreeMap::new()),
            gets: std::sync::Mutex::new(BTreeMap::new()),
            blobs: std::sync::Mutex::new(BTreeMap::new()),
        }
    }
}

#[async_trait::async_trait]
impl StorageAdapter for CountingAdapter<'_> {
    fn repository_did(&self) -> Option<&str> {
        Some(self.inner.repository_did())
    }

    fn vault_id(&self) -> Option<&str> {
        self.inner.vault_id()
    }

    async fn get_record(
        &self,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<StoredRecord>, StorageError> {
        *self
            .gets
            .lock()
            .expect("gets")
            .entry((collection.to_string(), rkey.to_string()))
            .or_default() += 1;
        self.inner.get_record(collection, rkey).await
    }

    async fn list_records(
        &self,
        collection: &str,
        cursor: Option<&str>,
        limit: u8,
    ) -> Result<RecordPage, StorageError> {
        *self
            .lists
            .lock()
            .expect("lists")
            .entry(collection.to_string())
            .or_default() += 1;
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

    async fn upload_blob(&self, bytes: &[u8], content_type: &str) -> Result<BlobRef, StorageError> {
        self.inner.upload_blob(bytes, content_type).await
    }

    async fn get_blob(&self, cid: &str) -> Result<Vec<u8>, StorageError> {
        *self
            .blobs
            .lock()
            .expect("blobs")
            .entry(cid.to_string())
            .or_default() += 1;
        self.inner.get_blob(cid).await
    }

    fn supports_atomic_conditional_batch(&self) -> bool {
        self.inner.supports_atomic_conditional_batch()
    }

    async fn repo_revision(&self) -> Result<Option<StoreRevision>, StorageError> {
        self.inner.repo_revision().await
    }

    async fn apply_writes(&self, writes: &[RecordWrite]) -> Result<(), StorageError> {
        self.inner.apply_writes(writes).await
    }

    async fn apply_writes_at(
        &self,
        expected: Option<&StoreRevision>,
        writes: &[RecordWrite],
    ) -> Result<(), StorageError> {
        self.inner.apply_writes_at(expected, writes).await
    }
}

#[tokio::test]
async fn sync_indexes_inventory_once_and_reads_each_blob_once_per_readback() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let (castle_rkey, _) = seeded_source(&fixture, &source).await;
    let manifest =
        keytog_atproto::plan_backup(&source, &transfer(&fixture.pin), &BackupLimits::DEFAULT)
            .await
            .expect("manifest");

    let inner = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let counting = CountingAdapter::new(&inner);
    sync_replica(
        &source,
        &counting,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect("sync");
    assert_eq!(
        counting
            .gets
            .lock()
            .expect("gets")
            .get(&("dev.keytog.citem".to_string(), castle_rkey)),
        Some(&1),
        "sync should fetch each citem only for readback, not for index lookup"
    );
    assert_eq!(
        counting
            .lists
            .lock()
            .expect("lists")
            .get("dev.keytog.entry"),
        Some(&1),
        "the entry collection should be listed once by the destination index"
    );

    let readback = CountingAdapter::new(&inner);
    verify_backup(
        &readback,
        &manifest,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect("verify backup");
    let blobs = readback.blobs.lock().expect("blobs");
    for blob in &manifest.blobs {
        assert_eq!(
            blobs.get(&blob.blob_cid),
            Some(&1),
            "blob {} was read more than once in one readback pass",
            blob.blob_cid
        );
    }
}

fn no_pin_transfer() -> TransferVerifyContext<'static> {
    TransferVerifyContext {
        vault_id: "11111111-1111-1111-1111-111111111111",
        repository_did: REPOSITORY,
        placement: keytog_atproto::Placement::Local,
        namespace: "dev.keytog",
        town_pin: None,
        castle_pin: None,
        keep_pin: None,
    }
}

async fn add_budget_records(adapter: &MemoryAdapter) {
    let padding = "x".repeat(700);
    for seq in 1..=3u64 {
        adapter
            .create_record(
                "dev.keytog.entry",
                &format!("{seq:012}"),
                &json!({"$type": "dev.keytog.entry", "padding": padding, "seq": seq}),
            )
            .await
            .expect("budget record");
    }
}

struct RetainedBytes {
    records: u64,
    manifest: u64,
    largest_record: u64,
}

impl RetainedBytes {
    fn total(&self) -> u64 {
        self.records + self.manifest
    }
}

async fn retained_bytes(source: &MemoryAdapter) -> RetainedBytes {
    let manifest = keytog_atproto::plan_backup(source, &no_pin_transfer(), &BackupLimits::DEFAULT)
        .await
        .expect("budget manifest");
    let manifest_bytes = u64::try_from(
        manifest
            .to_json_bytes()
            .expect("budget manifest bytes")
            .len(),
    )
    .expect("manifest size fits");
    let (records, largest_record) = manifest_record_totals(source, &manifest).await;
    RetainedBytes {
        records,
        manifest: manifest_bytes,
        largest_record,
    }
}

async fn manifest_record_totals(source: &MemoryAdapter, manifest: &BackupManifest) -> (u64, u64) {
    let mut records = 0u64;
    let mut largest_record = 0u64;
    for entry in &manifest.records {
        let record = source
            .get_record(&entry.collection, &entry.rkey)
            .await
            .expect("manifest record")
            .expect("manifest record present");
        records += u64::try_from(drisl_bytes(&record.value).expect("manifest drisl").len())
            .expect("record size fits");
        // Per-record limits use JSON bytes, while the cumulative cap uses DRISL.
        let json_size = u64::try_from(
            serde_json::to_vec(&record.value)
                .expect("manifest record json")
                .len(),
        )
        .expect("record JSON size fits");
        largest_record = largest_record.max(json_size);
    }
    (records, largest_record)
}

fn tight_record_budget() -> BackupLimits {
    BackupLimits {
        max_records: 10,
        max_blobs: 10,
        max_record_bytes: 1024,
        max_manifest_bytes: 2000,
        max_record_bytes_total: 2000,
        max_total_bytes: 2000,
        max_pages: 100,
    }
}

#[tokio::test]
async fn capture_enforces_cumulative_record_bytes_before_destination_writes() {
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    add_budget_records(&source).await;
    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let error = backup_vault(&source, &dest, &no_pin_transfer(), &tight_record_budget())
        .await
        .expect_err("cumulative record budget");
    assert!(matches!(error, StorageError::ResourceLimit), "{error:?}");
    for collection in keytog_core::backup::VAULT_COLLECTIONS {
        assert!(
            dest.list_records(collection, None, 10)
                .await
                .expect("list")
                .records
                .is_empty(),
            "destination was touched"
        );
    }
}

#[tokio::test]
async fn capture_enforces_retained_record_memory_before_destination_writes() {
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    add_budget_records(&source).await;
    let totals = retained_bytes(&source).await;
    assert!(totals.records > 0, "the fixture must have record bytes");
    let limits = BackupLimits {
        max_records: 10,
        max_blobs: 10,
        max_record_bytes: totals.largest_record,
        max_manifest_bytes: totals.manifest,
        max_record_bytes_total: totals.records - 1,
        max_total_bytes: 1 << 20,
        max_pages: 100,
    };
    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let error = backup_vault(&source, &dest, &no_pin_transfer(), &limits)
        .await
        .expect_err("record memory budget");
    assert!(matches!(error, StorageError::ResourceLimit), "{error:?}");
    for collection in keytog_core::backup::VAULT_COLLECTIONS {
        assert!(
            dest.list_records(collection, None, 10)
                .await
                .expect("list")
                .records
                .is_empty(),
            "destination was touched"
        );
    }
}

#[tokio::test]
async fn retained_records_and_manifest_fit_the_memory_cap_exactly() {
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    add_budget_records(&source).await;
    let totals = retained_bytes(&source).await;
    assert!(
        totals.manifest > 1,
        "the manifest must contribute to the memory cap"
    );
    let at_cap = BackupLimits {
        max_records: 10,
        max_blobs: 10,
        max_record_bytes: totals.largest_record,
        max_manifest_bytes: totals.manifest,
        max_record_bytes_total: totals.total(),
        max_total_bytes: totals.total(),
        max_pages: 100,
    };
    keytog_atproto::plan_backup(&source, &no_pin_transfer(), &at_cap)
        .await
        .expect("exact memory cap");

    let over = BackupLimits {
        max_record_bytes_total: totals.total() - 1,
        ..at_cap
    };
    let error = keytog_atproto::plan_backup(&source, &no_pin_transfer(), &over)
        .await
        .expect_err("one byte over the memory cap");
    assert!(matches!(error, StorageError::ResourceLimit), "{error:?}");
}

#[tokio::test]
async fn restored_verification_enforces_cumulative_record_bytes() {
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    add_budget_records(&source).await;
    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    add_budget_records(&dest).await;
    let generous = BackupLimits {
        max_total_bytes: 1 << 30,
        ..BackupLimits::DEFAULT
    };
    let manifest = keytog_atproto::plan_backup(&source, &no_pin_transfer(), &generous)
        .await
        .expect("manifest");
    let context = RestoreVerifyContext {
        transfer: no_pin_transfer(),
        castle: None,
        keep: None,
    };
    let error = verify_restored_vault(&dest, &manifest, &context, &tight_record_budget())
        .await
        .expect_err("readback record budget");
    assert!(matches!(error, StorageError::ResourceLimit), "{error:?}");
}

#[tokio::test]
async fn sync_copies_missing_records_and_rejects_divergent_rewrites() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    seeded_source(&fixture, &source).await;
    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("dest")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let report = sync_replica(
        &source,
        &dest,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect("sync");
    assert!(report.records_synced > 0);
    assert!(report.blobs_synced > 0);
    let again = sync_replica(
        &source,
        &dest,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect("sync again");
    assert_eq!(again.records_synced, 0);
    assert_eq!(again.blobs_synced, 0);

    // A conflicting non-singleton rewrite is never silently applied.
    let page = dest
        .list_records("dev.keytog.cenvelope", None, 1)
        .await
        .expect("list");
    let rkey = page.records[0]
        .uri
        .rsplit('/')
        .next()
        .expect("rkey")
        .to_string();
    dest.put_record(
        "dev.keytog.cenvelope",
        &rkey,
        &serde_json::json!({"$type":"dev.keytog.cenvelope"}),
        None,
    )
    .await
    .expect("tamper");
    // The destination either fails zone verification or the per-path conflict
    // gate; both refuse the transfer and never silently overwrite.
    assert!(
        sync_replica(
            &source,
            &dest,
            &transfer(&fixture.pin),
            &BackupLimits::DEFAULT
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn sync_uploads_temporary_blobs_before_record_association() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    seeded_source(&fixture, &source).await;
    let manifest =
        keytog_atproto::plan_backup(&source, &transfer(&fixture.pin), &BackupLimits::DEFAULT)
            .await
            .expect("manifest");
    let blob_cid = manifest.blobs[0].blob_cid.clone();
    let expected = source.get_blob(&blob_cid).await.expect("source blob");
    for hidden in [
        HiddenBlobError::Plain,
        HiddenBlobError::TypedBlob,
        HiddenBlobError::XrpcBlob,
        HiddenBlobError::XrpcRepo,
    ] {
        let inner = MemoryAdapter::new(REPOSITORY)
            .expect("destination")
            .with_vault_id("11111111-1111-1111-1111-111111111111")
            .expect("vault");
        let dest = TemporaryBlobAdapter::new(&inner, hidden);
        let report = sync_replica(
            &source,
            &dest,
            &transfer(&fixture.pin),
            &BackupLimits::DEFAULT,
        )
        .await
        .expect("temporary upload");
        assert!(report.blobs_synced > 0);
        assert_eq!(
            inner.get_blob(&blob_cid).await.expect("associated blob"),
            expected
        );
    }
}

#[tokio::test]
async fn restore_uploads_temporary_blobs_before_record_association() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let (sample_rkey, digest) = seeded_source(&fixture, &source).await;
    let manifest =
        keytog_atproto::plan_backup(&source, &transfer(&fixture.pin), &BackupLimits::DEFAULT)
            .await
            .expect("manifest");
    let blob_cid = manifest.blobs[0].blob_cid.clone();
    let expected = source.get_blob(&blob_cid).await.expect("source blob");
    let inner = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let dest = TemporaryBlobAdapter::new(&inner, HiddenBlobError::Plain);
    let samples = [(sample_rkey, digest)];
    let context = RestoreVerifyContext {
        transfer: transfer(&fixture.pin),
        castle: Some(CastleRestoreVerify {
            trust_pin: &fixture.pin,
            epoch_key: &fixture.epoch_key,
            member_id: fixture.member_id,
            puk: &fixture.puk,
            samples: &samples,
            evidence: None,
        }),
        keep: None,
    };
    restore_vault(&source, &dest, &manifest, &context, &BackupLimits::DEFAULT)
        .await
        .expect("restore temporary upload");
    assert_eq!(
        inner.get_blob(&blob_cid).await.expect("associated blob"),
        expected
    );
}

#[tokio::test]
async fn sync_fails_when_an_associated_blob_remains_hidden() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    seeded_source(&fixture, &source).await;
    let inner = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let dest = TemporaryBlobAdapter::never_exposes(&inner, HiddenBlobError::Plain);
    let error = sync_replica(
        &source,
        &dest,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect_err("hidden associated blob");
    assert!(matches!(error, StorageError::NotFound), "{error:?}");
}

#[tokio::test]
async fn sync_rejects_bad_upload_metadata_before_record_association() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    seeded_source(&fixture, &source).await;
    for (bad, expected) in [
        (BadUploadMetadata::Cid, "content ID mismatch"),
        (BadUploadMetadata::Size, "blob size mismatch"),
        (
            BadUploadMetadata::Mime,
            "blob MIME type is not application/octet-stream",
        ),
    ] {
        let inner = MemoryAdapter::new(REPOSITORY)
            .expect("destination")
            .with_vault_id("11111111-1111-1111-1111-111111111111")
            .expect("vault");
        let dest = TemporaryBlobAdapter::bad_upload(&inner, bad);
        let error = sync_replica(
            &source,
            &dest,
            &transfer(&fixture.pin),
            &BackupLimits::DEFAULT,
        )
        .await
        .expect_err("bad upload metadata");
        assert_eq!(error.to_string(), expected);
        for collection in keytog_core::backup::VAULT_COLLECTIONS {
            assert!(
                inner
                    .list_records(collection, None, 10)
                    .await
                    .expect("list")
                    .records
                    .is_empty(),
                "record published after a bad upload"
            );
        }
    }
}

#[tokio::test]
async fn sync_chunks_records_at_adapter_batch_cap() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    seeded_source(&fixture, &source).await;
    let inner = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let dest =
        TemporaryBlobAdapter::new(&inner, HiddenBlobError::Plain).with_batch_limits(Some(2), None);

    let report = sync_replica(
        &source,
        &dest,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect("chunked sync");
    assert!(report.records_synced > 2);
    assert!(dest.batch_calls() > 1);
    assert!(
        replicas_match(
            &source,
            &dest,
            &transfer(&fixture.pin),
            &BackupLimits::DEFAULT
        )
        .await
        .expect("replicas match")
    );
}

#[tokio::test]
async fn restore_chunks_records_at_adapter_batch_cap() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let (sample_rkey, digest) = seeded_source(&fixture, &source).await;
    let manifest =
        keytog_atproto::plan_backup(&source, &transfer(&fixture.pin), &BackupLimits::DEFAULT)
            .await
            .expect("manifest");
    let inner = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let dest =
        TemporaryBlobAdapter::new(&inner, HiddenBlobError::Plain).with_batch_limits(Some(2), None);
    let samples = [(sample_rkey, digest)];
    let context = RestoreVerifyContext {
        transfer: transfer(&fixture.pin),
        castle: Some(CastleRestoreVerify {
            trust_pin: &fixture.pin,
            epoch_key: &fixture.epoch_key,
            member_id: fixture.member_id,
            puk: &fixture.puk,
            samples: &samples,
            evidence: None,
        }),
        keep: None,
    };
    restore_vault(&source, &dest, &manifest, &context, &BackupLimits::DEFAULT)
        .await
        .expect("chunked restore");
    assert!(dest.batch_calls() > 1);
    assert!(
        replicas_match(
            &source,
            &dest,
            &transfer(&fixture.pin),
            &BackupLimits::DEFAULT
        )
        .await
        .expect("replicas match")
    );
}

#[tokio::test]
async fn sync_resumes_after_a_mid_chunk_failure() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    seeded_source(&fixture, &source).await;
    let inner = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let dest = TemporaryBlobAdapter::new(&inner, HiddenBlobError::Plain)
        .with_batch_limits(Some(2), None)
        .fail_batch_once_at(2);

    let error = sync_replica(
        &source,
        &dest,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect_err("mid-chunk failure");
    assert!(matches!(error, StorageError::Conflict), "{error:?}");
    assert!(dest.batch_calls() >= 2);
    let mut partial_records = 0usize;
    for collection in keytog_core::backup::VAULT_COLLECTIONS {
        partial_records += inner
            .list_records(collection, None, 10)
            .await
            .expect("partial records")
            .records
            .len();
    }
    assert!(partial_records > 0, "the first chunk was not committed");

    sync_replica(
        &source,
        &dest,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect("resumed sync");
    assert!(
        replicas_match(
            &source,
            &dest,
            &transfer(&fixture.pin),
            &BackupLimits::DEFAULT
        )
        .await
        .expect("replicas match")
    );
}

#[tokio::test]
async fn sync_rejects_an_oversized_record_batch_before_mutation() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    seeded_source(&fixture, &source).await;
    let inner = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let dest =
        TemporaryBlobAdapter::new(&inner, HiddenBlobError::Plain).with_batch_limits(None, Some(1));

    let error = sync_replica(
        &source,
        &dest,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect_err("oversized batch");
    assert!(matches!(error, StorageError::ResourceLimit), "{error:?}");
    assert_eq!(dest.uploaded_count(), 0);
    for collection in keytog_core::backup::VAULT_COLLECTIONS {
        assert!(
            inner
                .list_records(collection, None, 10)
                .await
                .expect("list")
                .records
                .is_empty()
        );
    }
}

#[tokio::test]
async fn sync_allows_a_same_head_castle_reseal() {
    let fixture = fixture().await;
    let (source, source_store, dest, _, item_rkey) = seed_two_castle_replicas(&fixture).await;
    let resealed = reseal_seeded_castle_item(&fixture, &source, &source_store, &item_rkey).await;

    sync_replica(
        &source,
        &dest,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect("same-head reseal");
    let copied = dest
        .get_record("dev.keytog.citem", &item_rkey)
        .await
        .expect("destination item")
        .expect("destination item present");
    assert_eq!(
        copied.value,
        serde_json::to_value(&resealed).expect("resealed json")
    );
}

#[tokio::test]
async fn sync_allows_a_same_head_keep_reseal() {
    let zone = seed_two_keep_replicas().await;
    let resealed = reseal_keep_item(&zone).await;

    sync_replica(
        &zone.source,
        &zone.dest,
        &keep_transfer(&zone.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect("same-head Keep reseal");
    let copied = zone
        .dest
        .get_record("dev.keytog.kitem", &zone.item_rkey)
        .await
        .expect("destination kitem")
        .expect("destination kitem present");
    assert_eq!(
        copied.value,
        serde_json::to_value(&resealed).expect("resealed json")
    );
}

#[tokio::test]
async fn sync_allows_a_direct_castle_head_successor_replacement() {
    let fixture = fixture().await;
    let (source, source_store, dest, dest_store, item_rkey) =
        seed_two_castle_replicas(&fixture).await;
    rotate_castle_head(
        &fixture,
        &source,
        &source_store,
        &fixture.epoch_key,
        2,
        0x31,
    )
    .await;
    let resealed = reseal_seeded_castle_item(&fixture, &source, &source_store, &item_rkey).await;

    sync_replica(
        &source,
        &dest,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect("direct successor");
    let destination_head = CastleRepository::load_state(
        &dest,
        &fixture.pin,
        &dest_store,
        &CastleLoadLimits::default(),
    )
    .await
    .expect("destination state");
    assert_eq!(destination_head.head().head_seq(), 2);
    let copied = dest
        .get_record("dev.keytog.citem", &item_rkey)
        .await
        .expect("destination item")
        .expect("destination item present");
    assert_eq!(
        copied.value,
        serde_json::to_value(&resealed).expect("resealed json")
    );
}

#[tokio::test]
async fn sync_allows_a_direct_keep_head_successor_replacement() {
    let zone = seed_two_keep_replicas().await;
    add_keep_device(&zone, 5).await;
    let resealed = reseal_keep_item(&zone).await;

    sync_replica(
        &zone.source,
        &zone.dest,
        &keep_transfer(&zone.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect("direct Keep successor");
    let copied = zone
        .dest
        .get_record("dev.keytog.kitem", &zone.item_rkey)
        .await
        .expect("destination kitem")
        .expect("destination kitem present");
    assert_eq!(
        copied.value,
        serde_json::to_value(&resealed).expect("resealed json")
    );
}

#[tokio::test]
async fn sync_rejects_an_independent_higher_keep_head_replacement() {
    let zone = seed_two_keep_replicas().await;
    add_keep_device(&zone, 5).await;
    add_keep_device_to(
        &zone.dest,
        &zone.pin,
        &zone.dest_head_store,
        &zone.dest_index_store,
        &zone.signing,
        &zone.epoch_key,
        6,
    )
    .await;
    add_keep_device(&zone, 7).await;
    reseal_keep_item(&zone).await;

    let error = sync_replica(
        &zone.source,
        &zone.dest,
        &keep_transfer(&zone.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect_err("independent Keep branch");
    assert!(matches!(error, StorageError::Conflict), "{error:?}");
}

#[tokio::test]
async fn sync_rejects_an_independent_higher_castle_head_replacement() {
    let fixture = fixture().await;
    let (source, source_store, dest, dest_store, item_rkey) =
        seed_two_castle_replicas(&fixture).await;
    add_castle_device(&fixture, &source, &source_store, 0x41).await;
    rotate_castle_head(
        &fixture,
        &source,
        &source_store,
        &fixture.epoch_key,
        2,
        0x33,
    )
    .await;
    rotate_castle_head(&fixture, &dest, &dest_store, &fixture.epoch_key, 2, 0x32).await;
    reseal_seeded_castle_item(&fixture, &source, &source_store, &item_rkey).await;
    let before = dest
        .get_record("dev.keytog.castleHead", "self")
        .await
        .expect("destination head")
        .expect("destination head present");

    let error = sync_replica(
        &source,
        &dest,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect_err("independent branch");
    assert!(matches!(error, StorageError::Conflict), "{error:?}");
    let after = dest
        .get_record("dev.keytog.castleHead", "self")
        .await
        .expect("destination head")
        .expect("destination head present");
    assert_eq!(after.cid, before.cid);
}

#[tokio::test]
async fn sync_rejects_an_equivocal_castle_head_at_the_same_sequence() {
    let fixture = fixture().await;
    let (source, source_store, dest, dest_store, _) = seed_two_castle_replicas(&fixture).await;
    add_castle_device(&fixture, &source, &source_store, 0x41).await;
    rotate_castle_head(&fixture, &dest, &dest_store, &fixture.epoch_key, 2, 0x32).await;

    let error = sync_replica(
        &source,
        &dest,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect_err("equivocal head");
    assert!(matches!(error, StorageError::Conflict), "{error:?}");
}

#[tokio::test]
async fn sync_rejects_a_gapped_castle_head_replacement() {
    let fixture = fixture().await;
    let (source, source_store, dest, _, item_rkey) = seed_two_castle_replicas(&fixture).await;
    let source_key2 = rotate_castle_head(
        &fixture,
        &source,
        &source_store,
        &fixture.epoch_key,
        2,
        0x31,
    )
    .await;
    rotate_castle_head(&fixture, &source, &source_store, &source_key2, 3, 0x33).await;
    reseal_seeded_castle_item(&fixture, &source, &source_store, &item_rkey).await;

    let error = sync_replica(
        &source,
        &dest,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect_err("gapped branch");
    assert!(matches!(error, StorageError::Conflict), "{error:?}");
}

#[tokio::test]
async fn sync_rejects_a_sender_sequence_rollback_on_a_direct_successor() {
    let fixture = fixture().await;
    let (source, source_store, dest, dest_store, item_rkey) =
        seed_two_castle_replicas(&fixture).await;
    let source_key2 = rotate_castle_head(
        &fixture,
        &source,
        &source_store,
        &fixture.epoch_key,
        2,
        0x31,
    )
    .await;
    rotate_castle_head(&fixture, &dest, &dest_store, &fixture.epoch_key, 2, 0x31).await;
    rotate_castle_head(&fixture, &source, &source_store, &source_key2, 3, 0x33).await;
    // The destination item is resealed at seq 2; the source still carries the
    // original seq-1 copy. A direct successor head must not apply that rollback.
    reseal_seeded_castle_item(&fixture, &dest, &dest_store, &item_rkey).await;

    let error = sync_replica(
        &source,
        &dest,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect_err("sender sequence rollback");
    assert!(matches!(error, StorageError::Conflict), "{error:?}");
}

#[tokio::test]
async fn replicas_match_is_symmetric_and_detects_destination_only_records() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    seeded_source(&fixture, &source).await;
    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("dest")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    sync_replica(
        &source,
        &dest,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect("sync");

    assert!(
        replicas_match(
            &source,
            &dest,
            &transfer(&fixture.pin),
            &BackupLimits::DEFAULT
        )
        .await
        .expect("identical")
    );
    assert!(
        replicas_match(
            &dest,
            &source,
            &transfer(&fixture.pin),
            &BackupLimits::DEFAULT
        )
        .await
        .expect("identical reversed")
    );

    // Dropping the citem leaves a valid replica whose full peer holds a
    // destination-only record.
    let page = source
        .list_records("dev.keytog.citem", None, 10)
        .await
        .expect("list citems");
    assert_eq!(page.records.len(), 1);
    let rkey = page.records[0]
        .uri
        .rsplit('/')
        .next()
        .expect("rkey")
        .to_string();
    source
        .delete_record("dev.keytog.citem", &rkey)
        .await
        .expect("delete citem");

    assert!(
        !replicas_match(
            &source,
            &dest,
            &transfer(&fixture.pin),
            &BackupLimits::DEFAULT
        )
        .await
        .expect("destination-only")
    );
    assert!(
        !replicas_match(
            &dest,
            &source,
            &transfer(&fixture.pin),
            &BackupLimits::DEFAULT
        )
        .await
        .expect("destination-only reversed")
    );
}

#[tokio::test]
async fn sync_rejects_a_terminal_keep_destination() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    seeded_source(&fixture, &source).await;
    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("dest")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    dest.create_record(
        "dev.keytog.keepHead",
        "self",
        &serde_json::json!({"$type":"dev.keytog.keepHead","headSeq":1}),
    )
    .await
    .expect("head");
    let error = sync_replica(
        &source,
        &dest,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect_err("terminal keep");
    assert!(matches!(error, keytog_atproto::StorageError::Conflict));
}

#[tokio::test]
async fn restore_drill_leaves_the_source_intact() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let (sample_rkey, digest) = seeded_source(&fixture, &source).await;
    let before = source
        .get_record("dev.keytog.castleHead", "self")
        .await
        .expect("head")
        .expect("present");
    let backup = MemoryAdapter::new(REPOSITORY)
        .expect("backup")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let manifest: BackupManifest = backup_vault(
        &source,
        &backup,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect("backup");
    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("dest")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let samples = [(sample_rkey, digest)];
    let context = RestoreVerifyContext {
        transfer: transfer(&fixture.pin),
        castle: Some(CastleRestoreVerify {
            trust_pin: &fixture.pin,
            epoch_key: &fixture.epoch_key,
            member_id: fixture.member_id,
            puk: &fixture.puk,
            samples: &samples,
            evidence: None,
        }),
        keep: None,
    };
    restore_vault(&backup, &dest, &manifest, &context, &BackupLimits::DEFAULT)
        .await
        .expect("restore");
    let after = source
        .get_record("dev.keytog.castleHead", "self")
        .await
        .expect("head")
        .expect("present");
    assert_eq!(before.cid, after.cid);
    let _ = (&fixture.dir, &fixture.tak, fixture.device_id);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Interleaving {
    ChangeDuringRead,
    ChangeAtPublication,
    ChangeDuringAuthorization,
    ChangeDuringBlobRead,
    MissingRevision,
    CheckThenWrite,
}

struct InterleavingAdapter<'a> {
    inner: &'a MemoryAdapter,
    mode: Interleaving,
    changed: AtomicBool,
}

impl<'a> InterleavingAdapter<'a> {
    fn new(inner: &'a MemoryAdapter, mode: Interleaving) -> Self {
        Self {
            inner,
            mode,
            changed: AtomicBool::new(false),
        }
    }

    async fn change(&self) -> Result<(), StorageError> {
        if !self.changed.swap(true, Ordering::SeqCst) {
            let collection = match self.mode {
                Interleaving::ChangeDuringAuthorization | Interleaving::ChangeDuringBlobRead => {
                    "test.keytog.concurrent"
                }
                _ => "dev.keytog.entry",
            };
            self.inner
                .create_record(collection, "concurrent", &json!({"$type": collection}))
                .await?;
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl StorageAdapter for InterleavingAdapter<'_> {
    fn repository_did(&self) -> Option<&str> {
        Some(self.inner.repository_did())
    }

    fn vault_id(&self) -> Option<&str> {
        self.inner.vault_id()
    }

    async fn get_record(
        &self,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<StoredRecord>, StorageError> {
        let record = self.inner.get_record(collection, rkey).await?;
        if (self.mode == Interleaving::ChangeDuringRead && collection == "dev.keytog.keepIndex")
            || (self.mode == Interleaving::ChangeDuringAuthorization
                && collection == "dev.keytog.castleHead")
        {
            self.change().await?;
        }
        Ok(record)
    }

    async fn list_records(
        &self,
        collection: &str,
        cursor: Option<&str>,
        limit: u8,
    ) -> Result<RecordPage, StorageError> {
        let page = self.inner.list_records(collection, cursor, limit).await?;
        if self.mode == Interleaving::ChangeDuringRead && collection == "dev.keytog.keepIndex" {
            self.change().await?;
        }
        Ok(page)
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

    async fn upload_blob(&self, bytes: &[u8], content_type: &str) -> Result<BlobRef, StorageError> {
        self.inner.upload_blob(bytes, content_type).await
    }

    async fn get_blob(&self, cid: &str) -> Result<Vec<u8>, StorageError> {
        let bytes = self.inner.get_blob(cid).await?;
        if self.mode == Interleaving::ChangeDuringBlobRead {
            self.change().await?;
        }
        Ok(bytes)
    }

    async fn apply_writes(&self, writes: &[RecordWrite]) -> Result<(), StorageError> {
        self.inner.apply_writes(writes).await
    }

    fn supports_atomic_conditional_batch(&self) -> bool {
        self.mode != Interleaving::CheckThenWrite
    }

    async fn repo_revision(&self) -> Result<Option<StoreRevision>, StorageError> {
        if self.mode == Interleaving::MissingRevision {
            return Ok(None);
        }
        self.inner.repo_revision().await
    }

    async fn apply_writes_at(
        &self,
        expected: Option<&StoreRevision>,
        writes: &[RecordWrite],
    ) -> Result<(), StorageError> {
        match self.mode {
            Interleaving::ChangeAtPublication => self.change().await?,
            Interleaving::CheckThenWrite => {
                if self.repo_revision().await?.as_ref() != expected {
                    return Err(StorageError::Conflict);
                }
                return self.apply_writes(writes).await;
            }
            _ => {}
        }
        self.inner.apply_writes_at(expected, writes).await
    }
}

#[tokio::test]
async fn backup_fences_the_destination_before_checking_emptiness() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    seeded_source(&fixture, &source).await;
    let inner = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let dest = InterleavingAdapter::new(&inner, Interleaving::ChangeDuringRead);

    let result = backup_vault(
        &source,
        &dest,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await;

    assert!(matches!(result, Err(StorageError::Conflict)), "{result:?}");
    assert_concurrent_record_only(&inner).await;
}

#[tokio::test]
async fn restore_fences_the_destination_before_checking_emptiness() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let (sample_rkey, digest) = seeded_source(&fixture, &source).await;
    let samples = [(sample_rkey, digest)];
    let context = RestoreVerifyContext {
        transfer: transfer(&fixture.pin),
        castle: Some(CastleRestoreVerify {
            trust_pin: &fixture.pin,
            epoch_key: &fixture.epoch_key,
            member_id: fixture.member_id,
            puk: &fixture.puk,
            samples: &samples,
            evidence: None,
        }),
        keep: None,
    };
    let manifest = keytog_atproto::plan_backup(&source, &context.transfer, &BackupLimits::DEFAULT)
        .await
        .expect("source manifest");
    let inner = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let dest = InterleavingAdapter::new(&inner, Interleaving::ChangeDuringRead);

    let result = restore_vault(&source, &dest, &manifest, &context, &BackupLimits::DEFAULT).await;

    assert!(matches!(result, Err(StorageError::Conflict)), "{result:?}");
    assert_concurrent_record_only(&inner).await;
}

#[tokio::test]
async fn sync_fences_destination_reads_through_publication() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    seeded_source(&fixture, &source).await;
    for mode in [
        Interleaving::ChangeDuringRead,
        Interleaving::ChangeAtPublication,
    ] {
        let inner = MemoryAdapter::new(REPOSITORY)
            .expect("destination")
            .with_vault_id("11111111-1111-1111-1111-111111111111")
            .expect("vault");
        let dest = InterleavingAdapter::new(&inner, mode);

        let result = sync_replica(
            &source,
            &dest,
            &transfer(&fixture.pin),
            &BackupLimits::DEFAULT,
        )
        .await;

        assert!(matches!(result, Err(StorageError::Conflict)), "{result:?}");
        assert_concurrent_record_only(&inner).await;
    }
}

#[tokio::test]
async fn transfers_reject_check_then_write_before_staging_blobs() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    seeded_source(&fixture, &source).await;
    let context = RestoreVerifyContext {
        transfer: transfer(&fixture.pin),
        castle: None,
        keep: None,
    };
    let manifest = keytog_atproto::plan_backup(&source, &context.transfer, &BackupLimits::DEFAULT)
        .await
        .expect("source manifest");
    let inner = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let dest = InterleavingAdapter::new(&inner, Interleaving::CheckThenWrite);

    let limits = &BackupLimits::DEFAULT;
    let backup = backup_vault(&source, &dest, &context.transfer, limits).await;
    assert!(matches!(backup, Err(StorageError::Config(_))), "{backup:?}");
    let restore = restore_vault(&source, &dest, &manifest, &context, limits).await;
    assert!(
        matches!(restore, Err(StorageError::Config(_))),
        "{restore:?}"
    );
    let sync = sync_replica(&source, &dest, &context.transfer, limits).await;
    assert!(matches!(sync, Err(StorageError::Config(_))), "{sync:?}");

    for blob in &manifest.blobs {
        assert!(matches!(
            inner.get_blob(&blob.blob_cid).await,
            Err(StorageError::NotFound)
        ));
    }
}

async fn assert_concurrent_record_only(dest: &MemoryAdapter) {
    assert!(
        dest.get_record("dev.keytog.entry", "concurrent")
            .await
            .expect("read concurrent record")
            .is_some()
    );
    assert!(
        dest.get_record("dev.keytog.castleHead", "self")
            .await
            .expect("read Castle head")
            .is_none()
    );
}

#[tokio::test]
async fn backup_rejects_source_revision_drift_during_blob_capture_before_staging() {
    let fixture = fixture().await;
    let inner = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    seeded_source(&fixture, &inner).await;
    let context = transfer(&fixture.pin);
    let limits = &BackupLimits::DEFAULT;
    let manifest = keytog_atproto::plan_backup(&inner, &context, limits)
        .await
        .expect("source manifest");
    let source = InterleavingAdapter::new(&inner, Interleaving::ChangeDuringBlobRead);
    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");

    let result = backup_vault(&source, &dest, &context, limits).await;

    assert!(matches!(result, Err(StorageError::Conflict)), "{result:?}");
    assert_destination_untouched(&dest, &manifest).await;
}

#[tokio::test]
async fn restore_rejects_a_source_revision_change_during_inventory_before_staging() {
    let fixture = fixture().await;
    let inner = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    seeded_source(&fixture, &inner).await;
    let context = RestoreVerifyContext {
        transfer: transfer(&fixture.pin),
        castle: None,
        keep: None,
    };
    let limits = &BackupLimits::DEFAULT;
    let manifest = keytog_atproto::plan_backup(&inner, &context.transfer, limits)
        .await
        .expect("source manifest");
    let source = InterleavingAdapter::new(&inner, Interleaving::ChangeDuringRead);
    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");

    let result = restore_vault(&source, &dest, &manifest, &context, limits).await;

    assert!(matches!(result, Err(StorageError::Conflict)), "{result:?}");
    assert_destination_untouched(&dest, &manifest).await;
}

#[tokio::test]
async fn sync_rejects_a_source_revision_change_during_authorization_before_staging() {
    let fixture = fixture().await;
    let inner = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    seeded_source(&fixture, &inner).await;
    let context = transfer(&fixture.pin);
    let limits = &BackupLimits::DEFAULT;
    let manifest = keytog_atproto::plan_backup(&inner, &context, limits)
        .await
        .expect("source manifest");
    let source = InterleavingAdapter::new(&inner, Interleaving::ChangeDuringAuthorization);
    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");

    let result = sync_replica(&source, &dest, &context, limits).await;

    assert!(matches!(result, Err(StorageError::Conflict)), "{result:?}");
    assert_destination_untouched(&dest, &manifest).await;
}

#[tokio::test]
async fn planning_rejects_a_source_without_revision_support() {
    let fixture = fixture().await;
    let inner = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    seeded_source(&fixture, &inner).await;
    let source = InterleavingAdapter::new(&inner, Interleaving::MissingRevision);

    let result =
        keytog_atproto::plan_backup(&source, &transfer(&fixture.pin), &BackupLimits::DEFAULT).await;

    assert!(matches!(result, Err(StorageError::Config(_))), "{result:?}");
}

async fn assert_destination_untouched(dest: &MemoryAdapter, manifest: &BackupManifest) {
    for record in &manifest.records {
        assert!(
            dest.get_record(&record.collection, &record.rkey)
                .await
                .expect("record read")
                .is_none()
        );
    }
    for blob in &manifest.blobs {
        assert!(matches!(
            dest.get_blob(&blob.blob_cid).await,
            Err(StorageError::NotFound)
        ));
    }
}

#[tokio::test]
async fn backup_rejects_private_records_without_the_enrolled_pin() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    seeded_source(&fixture, &source).await;
    let mut context = transfer(&fixture.pin);
    let limits = &BackupLimits::DEFAULT;
    let manifest = keytog_atproto::plan_backup(&source, &context, limits)
        .await
        .expect("valid inventory");
    context.castle_pin = None;
    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");

    let result = backup_vault(&source, &dest, &context, limits).await;

    assert!(matches!(result, Err(StorageError::Config(_))), "{result:?}");
    assert_destination_untouched(&dest, &manifest).await;
}

#[tokio::test]
async fn backup_rejects_a_keep_inventory_missing_its_index() {
    let deployment = keytog_atproto::TestDeployment::build(56, Default::default())
        .await
        .expect("deployment");
    let source = deployment.adapter();
    let context = deployment.transfer_context();
    let limits = &BackupLimits::DEFAULT;
    let manifest = keytog_atproto::plan_backup(source, &context, limits)
        .await
        .expect("valid inventory");
    source
        .delete_record("dev.keytog.keepIndex", "self")
        .await
        .expect("remove index");
    let dest = MemoryAdapter::new(context.repository_did)
        .expect("destination")
        .with_vault_id(context.vault_id)
        .expect("vault");

    let result = backup_vault(source, &dest, &context, limits).await;

    assert!(matches!(result, Err(StorageError::NotFound)), "{result:?}");
    assert_destination_untouched(&dest, &manifest).await;
}

#[tokio::test]
async fn backup_rejects_enrolled_zones_omitted_from_the_source() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let context = transfer(&fixture.pin);
    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");

    let result = backup_vault(&source, &dest, &context, &BackupLimits::DEFAULT).await;

    assert!(matches!(result, Err(StorageError::NotFound)), "{result:?}");
}

#[tokio::test]
async fn sync_rejects_a_castle_item_with_missing_signatures() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let (rkey, _) = seeded_source(&fixture, &source).await;
    let context = transfer(&fixture.pin);
    let limits = &BackupLimits::DEFAULT;
    let manifest = keytog_atproto::plan_backup(&source, &context, limits)
        .await
        .expect("valid inventory");
    let mut record = source
        .get_record("dev.keytog.citem", &rkey)
        .await
        .expect("item read")
        .expect("item");
    record.value["signatures"] = json!([]);
    source
        .put_record("dev.keytog.citem", &rkey, &record.value, Some(&record.cid))
        .await
        .expect("write unsigned item");
    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");

    let result = sync_replica(&source, &dest, &context, limits).await;

    assert!(matches!(result, Err(StorageError::Castle(_))), "{result:?}");
    assert_destination_untouched(&dest, &manifest).await;
}

#[tokio::test]
async fn sync_rejects_a_keep_item_with_missing_signatures() {
    let deployment = keytog_atproto::TestDeployment::build(52, Default::default())
        .await
        .expect("deployment");
    let source = deployment.adapter();
    let context = deployment.transfer_context();
    let limits = &BackupLimits::DEFAULT;
    let manifest = keytog_atproto::plan_backup(source, &context, limits)
        .await
        .expect("valid inventory");
    let rkey = &deployment.keep_item_rkeys()[0];
    let mut record = source
        .get_record("dev.keytog.kitem", rkey)
        .await
        .expect("item read")
        .expect("item");
    record.value["signatures"] = json!([]);
    source
        .put_record("dev.keytog.kitem", rkey, &record.value, Some(&record.cid))
        .await
        .expect("write unsigned item");
    let dest = MemoryAdapter::new(context.repository_did)
        .expect("destination")
        .with_vault_id(context.vault_id)
        .expect("vault");

    let result = sync_replica(source, &dest, &context, limits).await;

    assert!(matches!(result, Err(StorageError::Keep(_))), "{result:?}");
    assert_destination_untouched(&dest, &manifest).await;
}

#[tokio::test]
async fn backup_rejects_a_signed_castle_grant_without_its_item() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let (rkey, _) = seeded_source(&fixture, &source).await;
    let context = transfer(&fixture.pin);
    let limits = &BackupLimits::DEFAULT;
    let manifest = keytog_atproto::plan_backup(&source, &context, limits)
        .await
        .expect("valid inventory");
    let record = source
        .get_record("dev.keytog.citem", &rkey)
        .await
        .expect("item read")
        .expect("item");
    let existing: Citem = serde_json::from_value(record.value).expect("decode item");
    let head = fixture.head.verified(&fixture.pin).expect("verified head");
    let omitted = Citem::seal_mousehole(
        &fixture.pin,
        &head,
        &fixture.device,
        CastleId::from_bytes([59u8; 16]),
        existing.blobs().to_vec(),
    )
    .expect("mousehole item");
    let grant = keytog_core::castle::Grant::seal(
        &fixture.pin,
        &head,
        &fixture.device,
        &omitted,
        fixture.member_id,
        &ObjectDek::from_bytes([7u8; 32]),
    )
    .expect("signed grant");
    let grant_key = grant.rkey().to_text();
    source
        .create_record(
            "dev.keytog.grant",
            &grant_key,
            &serde_json::to_value(grant).expect("grant value"),
        )
        .await
        .expect("write grant without its item");
    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");

    let result = backup_vault(&source, &dest, &context, limits).await;

    assert!(matches!(result, Err(StorageError::NotFound)), "{result:?}");
    assert_destination_untouched(&dest, &manifest).await;
    assert!(
        dest.get_record("dev.keytog.grant", &grant_key)
            .await
            .expect("check grant")
            .is_none()
    );
}

#[tokio::test]
async fn backup_rejects_a_town_head_without_its_manifest() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    seeded_source(&fixture, &source).await;
    let context = transfer(&fixture.pin);
    let limits = &BackupLimits::DEFAULT;
    let manifest = keytog_atproto::plan_backup(&source, &context, limits)
        .await
        .expect("valid inventory");
    source
        .delete_record("dev.keytog.manifest", "self")
        .await
        .expect("remove manifest");
    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");

    let result = backup_vault(&source, &dest, &context, limits).await;

    assert!(matches!(result, Err(StorageError::NotFound)), "{result:?}");
    assert_destination_untouched(&dest, &manifest).await;
}

#[tokio::test]
async fn backup_rejects_castle_records_without_a_zone_head() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    seeded_source(&fixture, &source).await;
    let mut context = transfer(&fixture.pin);
    let limits = &BackupLimits::DEFAULT;
    let manifest = keytog_atproto::plan_backup(&source, &context, limits)
        .await
        .expect("valid inventory");
    // With the Town pin still enrolled, a headless Castle record set is an
    // incomplete trusted transfer even when the Castle pin is omitted.
    context.castle_pin = None;
    source
        .delete_record("dev.keytog.castleHead", "self")
        .await
        .expect("remove Castle head");
    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");

    let result = backup_vault(&source, &dest, &context, limits).await;

    assert!(matches!(result, Err(StorageError::NotFound)), "{result:?}");
    assert_destination_untouched(&dest, &manifest).await;
}

#[tokio::test]
async fn backup_rejects_keep_records_without_a_zone_head() {
    let deployment = keytog_atproto::TestDeployment::build(57, Default::default())
        .await
        .expect("deployment");
    let source = deployment.adapter();
    let mut context = deployment.transfer_context();
    let limits = &BackupLimits::DEFAULT;
    let manifest = keytog_atproto::plan_backup(source, &context, limits)
        .await
        .expect("valid inventory");
    context.keep_pin = None;
    source
        .delete_record("dev.keytog.keepHead", "self")
        .await
        .expect("remove Keep head");
    let dest = MemoryAdapter::new(context.repository_did)
        .expect("destination")
        .with_vault_id(context.vault_id)
        .expect("vault");

    let result = backup_vault(source, &dest, &context, limits).await;

    assert!(matches!(result, Err(StorageError::NotFound)), "{result:?}");
    assert_destination_untouched(&dest, &manifest).await;
}

#[tokio::test]
async fn backup_rejects_a_singleton_record_at_a_non_self_key() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    seeded_source(&fixture, &source).await;
    let context = transfer(&fixture.pin);
    let limits = &BackupLimits::DEFAULT;
    let manifest = keytog_atproto::plan_backup(&source, &context, limits)
        .await
        .expect("valid inventory");
    let head = source
        .get_record("dev.keytog.castleHead", "self")
        .await
        .expect("head read")
        .expect("head");
    source
        .create_record(
            "dev.keytog.castleHead",
            "aaaaaaaaaaaaaaaaaaaaaaaaaa",
            &head.value,
        )
        .await
        .expect("duplicate head at a random key");
    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");

    let result = backup_vault(&source, &dest, &context, limits).await;

    assert!(
        matches!(result, Err(StorageError::InvalidRecord)),
        "{result:?}"
    );
    assert_destination_untouched(&dest, &manifest).await;
}

#[tokio::test]
async fn backup_rejects_a_castle_grant_with_missing_signatures() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let (existing_rkey, _) = seeded_source(&fixture, &source).await;
    let context = transfer(&fixture.pin);
    let limits = &BackupLimits::DEFAULT;
    let manifest = keytog_atproto::plan_backup(&source, &context, limits)
        .await
        .expect("valid inventory");
    let record = source
        .get_record("dev.keytog.citem", &existing_rkey)
        .await
        .expect("item read")
        .expect("item");
    let existing: Citem = serde_json::from_value(record.value).expect("decode item");
    let head = fixture.head.verified(&fixture.pin).expect("verified head");
    let item = Citem::seal_mousehole(
        &fixture.pin,
        &head,
        &fixture.device,
        CastleId::from_bytes([60u8; 16]),
        existing.blobs().to_vec(),
    )
    .expect("mousehole item");
    let item_key = item.rkey().to_text();
    source
        .create_record(
            "dev.keytog.citem",
            &item_key,
            &serde_json::to_value(&item).expect("item value"),
        )
        .await
        .expect("write mousehole item");
    let grant = keytog_core::castle::Grant::seal(
        &fixture.pin,
        &head,
        &fixture.device,
        &item,
        fixture.member_id,
        &ObjectDek::from_bytes([7u8; 32]),
    )
    .expect("signed grant");
    let grant_key = grant.rkey().to_text();
    let grant_value = serde_json::to_value(&grant).expect("grant value");
    let grant_ref = source
        .create_record("dev.keytog.grant", &grant_key, &grant_value)
        .await
        .expect("write grant");
    let mut unsigned = grant_value;
    unsigned["signatures"] = json!([]);
    source
        .put_record(
            "dev.keytog.grant",
            &grant_key,
            &unsigned,
            Some(&grant_ref.cid),
        )
        .await
        .expect("write unsigned grant");
    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("destination")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");

    let result = backup_vault(&source, &dest, &context, limits).await;

    assert!(matches!(result, Err(StorageError::Castle(_))), "{result:?}");
    assert_destination_untouched(&dest, &manifest).await;
}

#[tokio::test]
async fn restore_rejects_a_populated_castle_zone_without_samples() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    seeded_source(&fixture, &source).await;
    let backup = MemoryAdapter::new(REPOSITORY)
        .expect("backup")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let manifest = backup_vault(
        &source,
        &backup,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect("backup");

    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("dest")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let context = RestoreVerifyContext {
        transfer: transfer(&fixture.pin),
        castle: None,
        keep: None,
    };
    let error = restore_vault(&backup, &dest, &manifest, &context, &BackupLimits::DEFAULT)
        .await
        .expect_err("populated castle requires a sample");
    assert!(matches!(error, keytog_atproto::StorageError::Config(_)));
    assert_destination_untouched(&dest, &manifest).await;

    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("dest")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let empty: [(String, [u8; 32]); 0] = [];
    let context = RestoreVerifyContext {
        transfer: transfer(&fixture.pin),
        castle: Some(CastleRestoreVerify {
            trust_pin: &fixture.pin,
            epoch_key: &fixture.epoch_key,
            member_id: fixture.member_id,
            puk: &fixture.puk,
            samples: &empty,
            evidence: None,
        }),
        keep: None,
    };
    let error = restore_vault(&backup, &dest, &manifest, &context, &BackupLimits::DEFAULT)
        .await
        .expect_err("empty samples are not evidence");
    assert!(matches!(error, keytog_atproto::StorageError::Config(_)));
    assert_destination_untouched(&dest, &manifest).await;
}

const KEEP_VAULT_ID: &str = "11111111-1111-1111-1111-111111111111";

fn keep_signing(seed: u8) -> DeviceSigningKey {
    DeviceSigningKey::from_seed(&[seed; 32]).expect("Keep device signing key")
}

fn keep_wrap(seed: u8) -> DeviceWrapKey {
    DeviceWrapKey::from_seed(&[seed; 32])
}

fn keep_device(id: u8, signing_seed: u8, wrap_seed: u8, added: u64) -> KeepDevice {
    KeepDevice::new(
        KeepId::from_bytes([id; 16]),
        &keep_signing(signing_seed).public_key(),
        &keep_wrap(wrap_seed).public_key(),
        added,
    )
}

struct LaterSignerKeep {
    source: MemoryAdapter,
    pin: KeepTrustPin,
    epoch_key: EpochKey,
    item_rkey: String,
    content: Vec<u8>,
    chain: Vec<keytog_atproto::StoredKeepHead>,
    _dir: TestDir,
}

/// Builds a Keep zone whose tip head is signed by a device enrolled after
/// genesis. The pinned principal remains in the device table but does not sign
/// the tip.
async fn later_signer_keep(vault: VaultId) -> LaterSignerKeep {
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let principal = keep_signing(3);
    let later = keep_signing(4);
    let genesis = KeepGenesis::generate(
        REPOSITORY,
        vault,
        &principal,
        vec![keep_device(3, 3, 103, 1)],
    )
    .expect("Keep genesis");
    let pin = genesis.pin().clone();
    let epoch_key = EpochKey::from_bytes(
        genesis.epoch_key().epoch(),
        *genesis.epoch_key().expose_secret(),
    );
    let dir = TestDir::new();
    let head_store = FileKeepHeadStore::open(&dir.0.join("heads.jsonl"), &pin)
        .await
        .expect("head store");
    let index_store = FileKeepIndexStore::open(&dir.0.join("index.jsonl"), &pin)
        .await
        .expect("index store");

    let index_dek = ObjectDek::from_bytes([9u8; 32]);
    let index_plaintext = KeepIndexPayloadV1::encode(Vec::new()).expect("index payload");
    let index_context = ObjectContext {
        vault_id: vault,
        zone_id: ZoneId::Keep,
        epoch: 1,
        object_id: KeepIndex::object_id(1),
    };
    let sealed_index =
        seal_object(&index_plaintext, &index_dek, &index_context).expect("seal index");
    let mut index_blobs = Vec::new();
    for chunk in sealed_index.chunks() {
        index_blobs.push(
            source
                .upload_blob(chunk, keytog_atproto::GENERIC_MIME)
                .await
                .expect("index blob"),
        );
    }
    let verified = genesis.head().verified(&pin).expect("genesis verified");
    let index = KeepIndex::seal(
        &pin,
        &verified,
        &principal,
        1,
        &epoch_key,
        &index_dek,
        index_blobs,
    )
    .expect("Keep index");
    let mut envelopes = genesis.device_envelopes().to_vec();
    envelopes.push(genesis.recovery_envelope().clone());
    KeepRepository::initialize(
        &source,
        &pin,
        &head_store,
        &index_store,
        genesis.head(),
        &envelopes,
        &index,
    )
    .await
    .expect("initialize Keep");

    let content = b"later-signed recovery history".to_vec();
    let mut header = KeepPayloadHeader::from_unix(1_800_000_000, "file").expect("payload header");
    header.name = Some("history.txt".to_string());
    let plaintext = header.encode_with_content(&content).expect("payload");
    let dek = ObjectDek::from_bytes([8u8; 32]);
    let object_id = KeepId::from_bytes([7u8; 16]);
    let context = ObjectContext {
        vault_id: vault,
        zone_id: ZoneId::Keep,
        epoch: 1,
        object_id: ObjectId::new(*object_id.as_bytes()),
    };
    let sealed = seal_object(&plaintext, &dek, &context).expect("seal object");
    let mut blobs = Vec::new();
    for chunk in sealed.chunks() {
        blobs.push(
            source
                .upload_blob(chunk, keytog_atproto::GENERIC_MIME)
                .await
                .expect("object blob"),
        );
    }
    let state = KeepRepository::load_state(
        &source,
        &pin,
        &head_store,
        &index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("state");
    let checked = state.require_checked().expect("checked");
    let verified = state.verified_head(&pin).expect("verified");
    let item = Kitem::seal(
        &pin, &verified, &principal, object_id, &epoch_key, &dek, blobs,
    )
    .expect("Keep item");
    let item_rkey = item.rkey().to_text();
    KeepRepository::append_item(&source, &pin, &checked, &item, &Default::default())
        .await
        .expect("append item");

    // Sequence 2: principal enrolls the later device.
    let state = KeepRepository::load_state(
        &source,
        &pin,
        &head_store,
        &index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("state");
    let checked = state.require_checked().expect("checked");
    let verified = state.verified_head(&pin).expect("verified");
    let previous = verified.head().record_cid().expect("head cid");
    let plan = verified
        .add_device(
            &pin,
            &principal,
            &previous,
            &epoch_key,
            keep_device(4, 4, 104, 2),
        )
        .expect("enroll later device");
    KeepRepository::update_head(
        &source,
        &pin,
        &head_store,
        &checked,
        KeepUpdate {
            head: plan.head(),
            envelopes: std::slice::from_ref(plan.envelope()),
            epoch_links: &[],
        },
    )
    .await
    .expect("commit later-device enrollment");

    // Sequence 3: the later device signs the new tip.
    let state = KeepRepository::load_state(
        &source,
        &pin,
        &head_store,
        &index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("state");
    let checked = state.require_checked().expect("checked");
    let verified = state.verified_head(&pin).expect("verified");
    let previous = verified.head().record_cid().expect("head cid");
    let plan = verified
        .add_device(
            &pin,
            &later,
            &previous,
            &epoch_key,
            keep_device(5, 5, 105, 3),
        )
        .expect("later-device plan");
    KeepRepository::update_head(
        &source,
        &pin,
        &head_store,
        &checked,
        KeepUpdate {
            head: plan.head(),
            envelopes: std::slice::from_ref(plan.envelope()),
            epoch_links: &[],
        },
    )
    .await
    .expect("commit later-signed tip");

    let chain = head_store
        .heads(pin.vault_id_text())
        .await
        .expect("stored chain");
    assert_eq!(chain.len(), 3);
    LaterSignerKeep {
        source,
        pin,
        epoch_key,
        item_rkey,
        content,
        chain,
        _dir: dir,
    }
}

fn keep_transfer(pin: &KeepTrustPin) -> TransferVerifyContext<'_> {
    TransferVerifyContext {
        vault_id: KEEP_VAULT_ID,
        repository_did: REPOSITORY,
        placement: keytog_atproto::Placement::Local,
        namespace: "dev.keytog",
        town_pin: None,
        castle_pin: None,
        keep_pin: Some(pin),
    }
}

#[tokio::test]
async fn keep_head_chain_bytes_count_toward_the_memory_cap() {
    let fixture = later_signer_keep(VaultId::new([0x11; 16])).await;
    let manifest = keytog_atproto::plan_backup_with_chain(
        &fixture.source,
        &keep_transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
        &fixture.chain,
    )
    .await
    .expect("manifest with chain");
    let mut base = manifest.clone();
    base.keep_head_chain.clear();
    let base_bytes = u64::try_from(base.to_json_bytes().expect("base manifest bytes").len())
        .expect("base size fits");
    let manifest_bytes = u64::try_from(
        manifest
            .to_json_bytes()
            .expect("chained manifest bytes")
            .len(),
    )
    .expect("manifest size fits");
    assert!(
        manifest_bytes > base_bytes,
        "the chain must add manifest bytes"
    );

    let (record_bytes, largest_record) = manifest_record_totals(&fixture.source, &manifest).await;
    let memory_cap = record_bytes + manifest_bytes - 1;
    let limits = BackupLimits {
        max_records: 100,
        max_blobs: 100,
        max_record_bytes: largest_record,
        max_manifest_bytes: manifest_bytes,
        max_record_bytes_total: memory_cap,
        max_total_bytes: 16 << 20,
        max_pages: 100,
    };
    let error = keytog_atproto::plan_backup_with_chain(
        &fixture.source,
        &keep_transfer(&fixture.pin),
        &limits,
        &fixture.chain,
    )
    .await
    .expect_err("chain memory budget");
    assert!(matches!(error, StorageError::ResourceLimit), "{error:?}");
}

#[tokio::test]
async fn later_enrolled_keep_signer_restores_from_carried_head_history() {
    let fixture = later_signer_keep(VaultId::new([0x11; 16])).await;
    let backup = MemoryAdapter::new(REPOSITORY)
        .expect("backup")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");

    // Baseline: without a carried chain the later-signed tip is not statically
    // verifiable and the backup fails closed.
    let error = backup_vault(
        &fixture.source,
        &backup,
        &keep_transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect_err("later signer needs signed history");
    assert!(matches!(
        error,
        StorageError::Keep(keytog_core::keep::KeepError::PrincipalSignerMismatch)
    ));

    let backup = MemoryAdapter::new(REPOSITORY)
        .expect("backup")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let manifest = backup_vault_with_chain(
        &fixture.source,
        &backup,
        &keep_transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
        &fixture.chain,
    )
    .await
    .expect("backup with carried history");
    assert_eq!(manifest.keep_head_chain.len(), 3);
    assert_eq!(
        manifest.keep_head_chain.last().expect("tip").cid,
        fixture.chain.last().expect("stored tip").cid()
    );

    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("dest")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let digest: [u8; 32] = Sha256::digest(&fixture.content).into();
    let samples = [(fixture.item_rkey.clone(), digest)];
    let context = RestoreVerifyContext {
        transfer: keep_transfer(&fixture.pin),
        castle: None,
        keep: Some(KeepRestoreVerify {
            trust_pin: &fixture.pin,
            epoch_key: &fixture.epoch_key,
            samples: &samples,
            evidence: None,
        }),
    };
    restore_vault(&backup, &dest, &manifest, &context, &BackupLimits::DEFAULT)
        .await
        .expect("restore with carried history");

    // Fresh local checkpoints: an empty store cannot authorize the tip, while
    // the validated carried chain can.
    let fresh = TestDir::new();
    let empty_store = FileKeepHeadStore::open(&fresh.0.join("empty-heads.jsonl"), &fixture.pin)
        .await
        .expect("empty head store");
    let empty_index = FileKeepIndexStore::open(&fresh.0.join("empty-index.jsonl"), &fixture.pin)
        .await
        .expect("empty index store");
    KeepRepository::load_state(
        &dest,
        &fixture.pin,
        &empty_store,
        &empty_index,
        &KeepLoadLimits::default(),
    )
    .await
    .expect_err("empty checkpoint cannot authorize a later signer");

    let imported = validate_keep_head_chain(&manifest, &fixture.pin, &BackupLimits::DEFAULT)
        .expect("chain validates");
    let head_store = FileKeepHeadStore::open(&fresh.0.join("heads.jsonl"), &fixture.pin)
        .await
        .expect("head store");
    let index_store = FileKeepIndexStore::open(&fresh.0.join("index.jsonl"), &fixture.pin)
        .await
        .expect("index store");
    for stored in &imported {
        head_store.append(stored).await.expect("seed head");
    }
    let state = KeepRepository::load_state(
        &dest,
        &fixture.pin,
        &head_store,
        &index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("load with carried history");
    assert_eq!(state.head().head_seq(), 3);
    let object = KeepRepository::load_object(
        &dest,
        &fixture.pin,
        &state,
        &fixture.item_rkey,
        &KeepKeySource {
            epoch_key: &fixture.epoch_key,
        },
        &KeepLoadLimits::default(),
    )
    .await
    .expect("read old object");
    assert_eq!(object.content(), fixture.content.as_slice());
}

#[tokio::test]
async fn carried_keep_head_chain_tampering_fails_before_mutation() {
    let fixture = later_signer_keep(VaultId::new([0x11; 16])).await;
    let backup = MemoryAdapter::new(REPOSITORY)
        .expect("backup")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let manifest = backup_vault_with_chain(
        &fixture.source,
        &backup,
        &keep_transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
        &fixture.chain,
    )
    .await
    .expect("backup");

    let other = later_signer_keep(VaultId::new([0x22; 16])).await;
    let other_chain: Vec<BackupKeepHead> = other
        .chain
        .iter()
        .map(|stored| BackupKeepHead {
            head: stored.head().clone(),
            cid: stored.cid().to_string(),
        })
        .collect();

    let mut dropped = manifest.clone();
    dropped.keep_head_chain.remove(1);
    let mut altered = manifest.clone();
    altered.keep_head_chain[1].cid = altered.keep_head_chain[0].cid.clone();
    let mut swapped_tip = manifest.clone();
    swapped_tip.keep_head_chain.truncate(2);
    let mut reordered = manifest.clone();
    reordered.keep_head_chain.swap(0, 1);
    let mut cross_vault = manifest.clone();
    cross_vault.keep_head_chain = other_chain;

    let digest: [u8; 32] = Sha256::digest(&fixture.content).into();
    let samples = [(fixture.item_rkey.clone(), digest)];
    for (label, tampered) in [
        ("dropped middle head", dropped),
        ("altered head CID", altered),
        ("swapped tip", swapped_tip),
        ("reordered chain", reordered),
        ("cross-vault chain", cross_vault),
    ] {
        let dest = MemoryAdapter::new(REPOSITORY)
            .expect("dest")
            .with_vault_id("11111111-1111-1111-1111-111111111111")
            .expect("vault");
        let context = RestoreVerifyContext {
            transfer: keep_transfer(&fixture.pin),
            castle: None,
            keep: Some(KeepRestoreVerify {
                trust_pin: &fixture.pin,
                epoch_key: &fixture.epoch_key,
                samples: &samples,
                evidence: None,
            }),
        };
        let error = restore_vault(&backup, &dest, &tampered, &context, &BackupLimits::DEFAULT)
            .await
            .expect_err(label);
        assert!(
            !matches!(error, StorageError::NotFound),
            "{label}: unexpected error {error:?}"
        );
        assert_destination_untouched(&dest, &tampered).await;
    }

    let mut verify_tampered = manifest.clone();
    verify_tampered.keep_head_chain[1].cid = verify_tampered.keep_head_chain[0].cid.clone();
    let error = verify_backup(
        &backup,
        &verify_tampered,
        &keep_transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect_err("verify rejects a tampered chain");
    assert!(matches!(error, StorageError::Backup(_)));
}

struct PrincipalKeep {
    source: MemoryAdapter,
    pin: KeepTrustPin,
    _dir: TestDir,
}

async fn principal_keep() -> PrincipalKeep {
    let source = MemoryAdapter::new(REPOSITORY)
        .expect("source")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let principal = keep_signing(3);
    let genesis = KeepGenesis::generate(
        REPOSITORY,
        VaultId::new([0x11; 16]),
        &principal,
        vec![keep_device(3, 3, 103, 1)],
    )
    .expect("Keep genesis");
    let pin = genesis.pin().clone();
    let dir = TestDir::new();
    let head_store = FileKeepHeadStore::open(&dir.0.join("heads.jsonl"), &pin)
        .await
        .expect("head store");
    let index_store = FileKeepIndexStore::open(&dir.0.join("index.jsonl"), &pin)
        .await
        .expect("index store");
    let index_dek = ObjectDek::from_bytes([9u8; 32]);
    let plaintext = KeepIndexPayloadV1::encode(Vec::new()).expect("index payload");
    let context = ObjectContext {
        vault_id: VaultId::new([0x11; 16]),
        zone_id: ZoneId::Keep,
        epoch: 1,
        object_id: KeepIndex::object_id(1),
    };
    let sealed = seal_object(&plaintext, &index_dek, &context).expect("seal index");
    let mut blobs = Vec::new();
    for chunk in sealed.chunks() {
        blobs.push(
            source
                .upload_blob(chunk, keytog_atproto::GENERIC_MIME)
                .await
                .expect("index blob"),
        );
    }
    let verified = genesis.head().verified(&pin).expect("verified");
    let index = KeepIndex::seal(
        &pin,
        &verified,
        &principal,
        1,
        genesis.epoch_key(),
        &index_dek,
        blobs,
    )
    .expect("index");
    let mut envelopes = genesis.device_envelopes().to_vec();
    envelopes.push(genesis.recovery_envelope().clone());
    KeepRepository::initialize(
        &source,
        &pin,
        &head_store,
        &index_store,
        genesis.head(),
        &envelopes,
        &index,
    )
    .await
    .expect("initialize");
    PrincipalKeep {
        source,
        pin,
        _dir: dir,
    }
}

#[tokio::test]
async fn legacy_manifest_without_chain_restores_principal_signed_keep() {
    let fixture = principal_keep().await;
    let backup = MemoryAdapter::new(REPOSITORY)
        .expect("backup")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let manifest = backup_vault(
        &fixture.source,
        &backup,
        &keep_transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect("backup");
    assert!(manifest.keep_head_chain.is_empty());

    let dest = MemoryAdapter::new(REPOSITORY)
        .expect("dest")
        .with_vault_id("11111111-1111-1111-1111-111111111111")
        .expect("vault");
    let context = RestoreVerifyContext {
        transfer: keep_transfer(&fixture.pin),
        castle: None,
        keep: None,
    };
    restore_vault(&backup, &dest, &manifest, &context, &BackupLimits::DEFAULT)
        .await
        .expect("legacy restore");

    let fresh = TestDir::new();
    let head_store = FileKeepHeadStore::open(&fresh.0.join("heads.jsonl"), &fixture.pin)
        .await
        .expect("head store");
    let index_store = FileKeepIndexStore::open(&fresh.0.join("index.jsonl"), &fixture.pin)
        .await
        .expect("index store");
    let state = KeepRepository::load_state(
        &dest,
        &fixture.pin,
        &head_store,
        &index_store,
        &KeepLoadLimits::default(),
    )
    .await
    .expect("static principal head verifies");
    assert_eq!(state.head().head_seq(), 1);
}
