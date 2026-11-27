//! Seeded deployment simulation, countermeasure ablations, and chaos drills.
//!
//! This is Seam 2 of the SPEC §17 adversarial harness. It builds a real
//! Town/Castle/Keep deployment through the existing repositories over a
//! [`MemoryAdapter`], copies it to a [`LocalReplicaAdapter`] R-3 replica with
//! [`sync_replica`], and hands the public bytes to
//! [`keytog_core::adversary::analyze_view`].
//!
//! The builder is deterministic in its key material, payload shapes, record
//! set, and commit transcript. `seal_object` and the Castle/Keep envelope
//! wrappers still draw OS entropy for ciphertext. Assertions score structural
//! and metadata properties that hold for every honest run; the baseline
//! equality-class counter relies on distinct 24-byte nonces, whose collision
//! probability is negligible (2^-192 per chunk pair).
//!
//! The harness models the five ablation axes:
//!
//! - `encryption = false` publishes the real plaintext payload bytes in
//!   fixed-size chunks instead of sealing them. Identical Castle objects then
//!   produce identical chunks, and the plaintext payload header exposes its
//!   RFC 3339 `logicalCreatedAt` value.
//! - `bucket_padding = false` publishes only the meaningful ciphertext chunks,
//!   so the signed `blobs` array carries the exact object chunk count.
//! - `jitter = false` emits a fixed commit transcript. The transcript is
//!   simulated because `MemoryAdapter` has no timestamped commit log; the real
//!   `JitterPolicy` path is exercised by a focused integration test and by the
//!   Castle/Keep session executors.
//! - `mime_gate = false` uploads the real blob with a non-generic adapter MIME
//!   label and records the returned label per CID. Signed Castle/Keep records
//!   stay `application/octet-stream` because the record validator forbids any
//!   other label; the leak is the upload metadata, not the record.
//! - `audit_and_signatures = false` strips signatures from one Castle item and
//!   one Keep item and deletes a current-epoch Castle and Keep envelope. The
//!   report's detection counters are then filled from the real verifier and
//!   repository-audit outcomes, not from a hard-coded value.
//!
//! Exact plaintext lengths are an analyzer-sensitivity input, not a
//! deployment-behavior claim: `declared_plaintext_len` is harness-only and
//! represents what a leaky writer would publish. The signed keytog record
//! format never carries it.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use keytog_core::adversary::{
    AdversaryReport, AttackerView, BlobInput, Countermeasures, analyze_view,
};
use keytog_core::backup::BackupLimits;
use keytog_core::castle::{
    CASTLE_EPOCH_LINK_TYPE, CASTLE_HEAD_TYPE, CENVELOPE_TYPE, CITEM_TYPE, CastleDevice, CastleHead,
    CastleId, CastleMember, CastlePayloadHeader, Cenvelope, Citem, DEVICE_ENVELOPE_TYPE,
    DeviceSigningKey, DeviceWrapKey, GRANT_TYPE, PUK_ROTATION_TYPE, Puk,
};
use keytog_core::container::{
    CHUNK_PLAINTEXT_LEN, CHUNK_TOTAL_LEN, FIRST_CHUNK_PAYLOAD_LEN, ObjectContext, ObjectId,
    VaultId, ZoneId, chunk_count_for_len, padded_chunk_count, seal_object,
};
use keytog_core::keep::{
    KEEP_EPOCH_LINK_TYPE, KEEP_HEAD_TYPE, KEEP_INDEX_TYPE, KENVELOPE_TYPE, KITEM_TYPE, KeepDevice,
    KeepHead, KeepId, KeepIndex, KeepIndexEntry, KeepIndexPayloadV1, KeepPayloadHeader,
    KeepTrustPin, Kenvelope, Kitem,
};
use keytog_core::keys::{EpochKey, ObjectDek, RootSeed, XWingPrivateKey};
use keytog_core::town::{
    PublisherDelegation, PublisherSigningKey, TakSigningKey, TownAnchor, TownHead, TownManifest,
    TownTrustPin, TownWriter,
};
use keytog_core::wire::BlobRef;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::anchor_store::AnchorPublisher;
use crate::backup::TransferVerifyContext;
use crate::castle_checkpoint::{CastleHeadStore, StoredCastleHead};
use crate::castle_repo::{CastleKeySource, CastleLoadLimits, CastleRepository};
use crate::hostile::{HostileMutation, HostilePdsAdapter, RecordPath};
use crate::keep_checkpoint::{KeepHeadStore, KeepIndexStore, StoredKeepHead, StoredKeepIndex};
use crate::keep_repo::{KeepLoadLimits, KeepObject, KeepRepository};
use crate::local::{LocalRecordArchiveLimits, LocalReplicaAdapter, RepoArchive, RepoFormat};
use crate::storage::{
    MemoryAdapter, RecordPage, RecordRef, RecordWrite, StorageAdapter, StorageError, StoredRecord,
};
use crate::sync::sync_replica;
use crate::town_repo::TownRepository;

/// Repository DID used by every simulated deployment.
pub const HARNESS_REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";

/// Record namespace used by the simulated deployment.
pub const HARNESS_NAMESPACE: &str = "dev.keytog";

/// Deterministic wall-clock base for the simulated deployment.
pub const HARNESS_NOW: u64 = 1_800_000_000;

const TOWN_HEAD_COLLECTION: &str = "dev.keytog.townHead";
const ENTRY_COLLECTION: &str = "dev.keytog.entry";
const MANIFEST_COLLECTION: &str = "dev.keytog.manifest";
const KEEP_INDEX_COLLECTION: &str = "dev.keytog.keepIndex";

const KEEP_PROBES: &[&[u8]] = &[
    b"castle shared secret alpha",
    b"castle secret gamma",
    b"keep secret delta",
    b"keep secret epsilon",
];

const PUBLIC_LABEL: &str = "image/png";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A deterministic test directory removed on drop.
struct TestDir(PathBuf);

impl TestDir {
    fn new(seed: u64) -> Self {
        Self(std::env::temp_dir().join(format!(
            "keytog-phase6-harness-{}-{}-{}",
            std::process::id(),
            seed,
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        )))
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// An in-memory Keep head checkpoint for the harness.
#[derive(Default)]
struct MemoryKeepHeadStore {
    heads: Mutex<Vec<StoredKeepHead>>,
}

#[async_trait]
impl KeepHeadStore for MemoryKeepHeadStore {
    async fn append(&self, head: &StoredKeepHead) -> Result<(), StorageError> {
        let mut heads = self
            .heads
            .lock()
            .map_err(|_| StorageError::Config("Keep head store lock poisoned"))?;
        if let Some(previous) = heads.last()
            && previous.head().vault_id() == head.head().vault_id()
            && (head.head().head_seq() != previous.head().head_seq() + 1
                || head.head().prev() != Some(previous.cid()))
        {
            return Err(StorageError::Conflict);
        }
        heads.push(head.clone());
        Ok(())
    }

    async fn latest(&self, vault_id: &str) -> Result<Option<StoredKeepHead>, StorageError> {
        let heads = self
            .heads
            .lock()
            .map_err(|_| StorageError::Config("Keep head store lock poisoned"))?;
        Ok(heads
            .iter()
            .rev()
            .find(|head| head.head().vault_id() == vault_id)
            .cloned())
    }

    async fn chain(&self, vault_id: &str) -> Result<Vec<StoredKeepHead>, StorageError> {
        let heads = self
            .heads
            .lock()
            .map_err(|_| StorageError::Config("Keep head store lock poisoned"))?;
        Ok(heads
            .iter()
            .filter(|head| head.head().vault_id() == vault_id)
            .cloned()
            .collect())
    }
}

/// An in-memory Keep index checkpoint for the harness.
#[derive(Default)]
struct MemoryKeepIndexStore {
    indexes: Mutex<Vec<StoredKeepIndex>>,
}

#[async_trait]
impl KeepIndexStore for MemoryKeepIndexStore {
    async fn append(
        &self,
        index: &StoredKeepIndex,
        _head: &keytog_core::keep::VerifiedKeepHead<'_>,
    ) -> Result<(), StorageError> {
        self.indexes
            .lock()
            .map_err(|_| StorageError::Config("Keep index store lock poisoned"))?
            .push(index.clone());
        Ok(())
    }

    async fn latest(
        &self,
        vault_id: &str,
        _head: &keytog_core::keep::VerifiedKeepHead<'_>,
    ) -> Result<Option<StoredKeepIndex>, StorageError> {
        let indexes = self
            .indexes
            .lock()
            .map_err(|_| StorageError::Config("Keep index store lock poisoned"))?;
        Ok(indexes
            .iter()
            .rev()
            .find(|index| index.index().vault_id() == vault_id)
            .cloned())
    }
}

/// An in-memory Castle head checkpoint for the harness.
#[derive(Default)]
struct MemoryCastleHeadStore {
    heads: Mutex<Vec<StoredCastleHead>>,
}

#[async_trait]
impl CastleHeadStore for MemoryCastleHeadStore {
    async fn append(&self, head: &StoredCastleHead) -> Result<(), StorageError> {
        self.heads
            .lock()
            .map_err(|_| StorageError::Config("Castle head store lock poisoned"))?
            .push(head.clone());
        Ok(())
    }

    async fn latest(&self, vault_id: &str) -> Result<Option<StoredCastleHead>, StorageError> {
        let heads = self
            .heads
            .lock()
            .map_err(|_| StorageError::Config("Castle head store lock poisoned"))?;
        Ok(heads
            .iter()
            .rev()
            .find(|head| head.head().vault_id() == vault_id)
            .cloned())
    }
}

/// One blob as the hostile PDS would serve it, including upload metadata.
struct BlobRecord {
    bytes: Vec<u8>,
    cid: String,
    declared_mime: String,
    declared_plaintext_len: Option<u64>,
    private: bool,
}

/// A deterministic Town/Castle/Keep deployment across R-1 (in-memory PDS) and
/// R-3 (local replica).
///
/// The R-2 backup is created by callers with the existing
/// [`crate::backup::backup_vault`] API; keeping it out of the deployment makes
/// the resilience drills explicit about which copy they restore.
pub struct TestDeployment {
    adapter: MemoryAdapter,
    replica: LocalReplicaAdapter,
    town_pin: TownTrustPin,
    castle_pin: TownTrustPin,
    keep_pin: KeepTrustPin,
    castle_epoch_key: EpochKey,
    castle_member_id: CastleId,
    castle_puk: Puk,
    keep_epoch_key: EpochKey,
    keep_head: KeepHead,
    castle_head: CastleHead,
    keep_head_store: MemoryKeepHeadStore,
    keep_index_store: MemoryKeepIndexStore,
    castle_head_store: MemoryCastleHeadStore,
    keep_item_rkeys: Vec<String>,
    castle_item_rkeys: Vec<String>,
    town_entry_rkeys: Vec<String>,
    keep_contents: Vec<Vec<u8>>,
    castle_envelope_rkey: String,
    first_keep_blob_cid: Option<String>,
    observed_heads: Vec<Value>,
    blobs: Vec<BlobRecord>,
    records: Vec<Value>,
    firehose_times: Vec<u64>,
    repo_car_bytes: Vec<u8>,
    repo_car_is_full_repo: bool,
    did_document: Value,
    local_anchors_present: bool,
    anchor_path: PathBuf,
    _dir: TestDir,
}

impl TestDeployment {
    /// Builds one deterministic deployment with the requested countermeasures.
    ///
    /// # Errors
    ///
    /// Returns a storage, signature, encoding, or checkpoint error when the
    /// seeded fixture cannot be built.
    pub async fn build(seed: u64, countermeasures: Countermeasures) -> Result<Self, StorageError> {
        let vault_id = VaultId::new(derive16(seed, b"vault"));
        let vault_text = keytog_core::town::vault_id_to_string(vault_id);
        let adapter = MemoryAdapter::new(HARNESS_REPOSITORY)?.with_vault_id(&vault_text)?;
        let dir = TestDir::new(seed);
        let principal = DeviceSigningKey::from_seed(&derive32(seed, b"principal"))?;

        // Town: manifest, genesis head, three public entries, and one real
        // TAK-signed local anchor.
        let tak = TakSigningKey::from_seed(&derive32(seed, b"tak"))?;
        let publisher = PublisherSigningKey::from_seed(&derive32(seed, b"publisher"))?;
        let town_pin = TownTrustPin::new(HARNESS_REPOSITORY, vault_id, &tak.did_key())?;
        let delegation = PublisherDelegation::new(
            vault_id,
            HARNESS_REPOSITORY,
            &publisher.public_key(),
            HARNESS_NOW - 60,
            HARNESS_NOW + 1_000_000,
            &tak,
        )?;
        let manifest = TownManifest::new(&town_pin, 1, HARNESS_NOW, &tak, vec![delegation])?;
        let genesis = TownHead::genesis(&manifest, &town_pin, HARNESS_NOW, &tak)?;
        TownRepository::initialize(&adapter, &town_pin, &manifest, &genesis).await?;
        let mut writer =
            TownWriter::with_publisher(manifest.clone(), town_pin.clone(), &publisher)?;
        let mut town_head = genesis;
        let mut observed_heads = vec![serde_json::to_value(&town_head)?];
        let mut town_entry_rkeys = Vec::new();
        for (index, text) in ["town alpha", "town beta", "town gamma"]
            .into_iter()
            .enumerate()
        {
            let (entry, next) = writer.append(
                &town_head,
                json!({"$type": "dev.keytog.test.note", "text": text}),
                HARNESS_NOW + 1 + u64::try_from(index).unwrap_or(0),
            )?;
            TownRepository::append(&adapter, &town_pin, &entry, &next).await?;
            town_entry_rkeys.push(entry.rkey().to_string());
            town_head = next;
            observed_heads.push(serde_json::to_value(&town_head)?);
        }
        let anchor = TownAnchor::new(&manifest, &town_head, &town_pin, HARNESS_NOW + 10, &tak)?;
        let anchor_path = dir.0.join("anchors.jsonl");
        let anchors = crate::anchor_store::FileAnchorPublisher::open(&anchor_path).await?;
        anchors.append(&anchor).await?;
        drop(anchors);

        // Castle: one principal member, one device, one current-epoch envelope.
        let puk = Puk::from_seed(&derive32(seed, b"castle-puk"));
        let member_id = CastleId::from_bytes(derive16(seed, b"castle-member"));
        let device_id = CastleId::from_bytes(derive16(seed, b"castle-device"));
        let castle_member = CastleMember::new(member_id, member_id, &puk.public_key(), 1, 1);
        let castle_device = CastleDevice::new(
            device_id,
            member_id,
            &principal.public_key(),
            &DeviceWrapKey::from_seed(&derive32(seed, b"castle-wrap")).public_key(),
            1,
        );
        let castle_head = CastleHead::genesis(&town_pin, &tak, castle_member, vec![castle_device])?;
        let castle_verified = castle_head.verified(&town_pin)?;
        let castle_epoch_key = EpochKey::from_bytes(1, derive32(seed, b"castle-epoch"));
        let cenvelope = Cenvelope::seal(
            &town_pin,
            &castle_verified,
            &principal,
            member_id,
            &castle_epoch_key,
        )?;
        let device_envelope = keytog_core::castle::DeviceEnvelope::seal(
            &town_pin,
            &castle_verified,
            &principal,
            device_id,
            &puk,
        )?;
        let castle_head_store = MemoryCastleHeadStore::default();
        CastleRepository::initialize(
            &adapter,
            &town_pin,
            &castle_head_store,
            &castle_head,
            &[cenvelope],
            &[device_envelope],
            &[],
        )
        .await?;
        let castle_state = CastleRepository::load_state(
            &adapter,
            &town_pin,
            &castle_head_store,
            &CastleLoadLimits::default(),
        )
        .await?;
        let castle_checked = castle_state.require_checked()?;
        observed_heads.push(serde_json::to_value(&castle_head)?);

        let mut blob_plaintext_lens = BTreeMap::new();
        let mut upload_mimes = BTreeMap::new();
        let mut castle_item_rkeys = Vec::new();
        for (index, (chunks, marker)) in [
            (1u32, &b"castle shared secret alpha"[..]),
            (1u32, &b"castle shared secret alpha"[..]),
            (3u32, &b"castle secret gamma"[..]),
        ]
        .into_iter()
        .enumerate()
        {
            let (plaintext, _content) = castle_plaintext(chunks, marker)?;
            let object_id = CastleId::from_bytes(derive16(seed, format!("castle-object-{index}")));
            let dek = ObjectDek::from_bytes(derive32(seed, format!("castle-dek-{index}")));
            let blobs = publish_object(
                &adapter,
                vault_id,
                &plaintext,
                ZoneId::Castle,
                1,
                ObjectId::new(*object_id.as_bytes()),
                &dek,
                countermeasures,
                &mut blob_plaintext_lens,
                &mut upload_mimes,
            )
            .await?;
            let item = Citem::seal(
                &town_pin,
                &castle_verified,
                &principal,
                object_id,
                &castle_epoch_key,
                &dek,
                blobs,
            )?;
            CastleRepository::append_item(&adapter, &town_pin, &castle_checked, &item).await?;
            castle_item_rkeys.push(item.rkey().to_text());
        }

        // Keep: deterministic recovery key, one device, one recovery envelope,
        // two objects, and a committed index.
        let keep_device_id = KeepId::from_bytes(derive16(seed, b"keep-device"));
        let root = RootSeed::from_bytes(derive32(seed, b"keep-root"));
        let recovery_key = XWingPrivateKey::from_root_seed(&root);
        let keep_pin = KeepTrustPin::new(
            HARNESS_REPOSITORY,
            vault_id,
            &recovery_key.public_key(),
            &principal.did_key(),
        )?;
        let keep_device = KeepDevice::new(
            keep_device_id,
            &principal.public_key(),
            &DeviceWrapKey::from_seed(&derive32(seed, b"keep-wrap")).public_key(),
            1,
        );
        let keep_head = KeepHead::genesis(&keep_pin, &principal, vec![keep_device])?;
        let keep_verified = keep_head.verified(&keep_pin)?;
        observed_heads.push(serde_json::to_value(&keep_head)?);
        let keep_epoch_key = EpochKey::from_bytes(1, derive32(seed, b"keep-epoch"));
        let device_envelope = Kenvelope::seal_device(
            &keep_pin,
            &keep_verified,
            &principal,
            keep_device_id,
            &keep_epoch_key,
        )?;
        let recovery_envelope =
            Kenvelope::seal_recovery(&keep_pin, &keep_verified, &principal, &keep_epoch_key)?;

        let head_store = MemoryKeepHeadStore::default();
        let index_store = MemoryKeepIndexStore::default();
        let first_index_dek = ObjectDek::from_bytes(derive32(seed, b"keep-index-dek-1"));
        let first_index_plaintext = KeepIndexPayloadV1::encode(Vec::new())?;
        let first_index_blobs = publish_object(
            &adapter,
            vault_id,
            &first_index_plaintext,
            ZoneId::Keep,
            1,
            KeepIndex::object_id(1),
            &first_index_dek,
            countermeasures,
            &mut blob_plaintext_lens,
            &mut upload_mimes,
        )
        .await?;
        let first_index = KeepIndex::seal(
            &keep_pin,
            &keep_verified,
            &principal,
            1,
            &keep_epoch_key,
            &first_index_dek,
            first_index_blobs,
        )?;
        KeepRepository::initialize(
            &adapter,
            &keep_pin,
            &head_store,
            &index_store,
            &keep_head,
            &[device_envelope, recovery_envelope],
            &first_index,
        )
        .await?;
        let keep_state = KeepRepository::load_state(
            &adapter,
            &keep_pin,
            &head_store,
            &index_store,
            &KeepLoadLimits::default(),
        )
        .await?;
        let keep_checked = keep_state.require_checked()?;

        let mut keep_item_rkeys = Vec::new();
        let mut keep_contents = Vec::new();
        let mut index_entries = Vec::new();
        let mut first_keep_blob_cid = None;
        for (index, (chunks, marker)) in [
            (2u32, &b"keep secret delta"[..]),
            (4u32, &b"keep secret epsilon"[..]),
        ]
        .into_iter()
        .enumerate()
        {
            let (plaintext, content) = keep_plaintext(chunks, marker)?;
            let object_id = KeepId::from_bytes(derive16(seed, format!("keep-object-{index}")));
            let dek = ObjectDek::from_bytes(derive32(seed, format!("keep-dek-{index}")));
            let blobs = publish_object(
                &adapter,
                vault_id,
                &plaintext,
                ZoneId::Keep,
                1,
                ObjectId::new(*object_id.as_bytes()),
                &dek,
                countermeasures,
                &mut blob_plaintext_lens,
                &mut upload_mimes,
            )
            .await?;
            if first_keep_blob_cid.is_none() {
                first_keep_blob_cid = blobs.first().map(|blob| blob.cid.clone());
            }
            let item = Kitem::seal(
                &keep_pin,
                &keep_verified,
                &principal,
                object_id,
                &keep_epoch_key,
                &dek,
                blobs,
            )?;
            KeepRepository::append_item(
                &adapter,
                &keep_pin,
                &keep_checked,
                &item,
                &crate::keep_repo::LiveKeepObjects::default(),
            )
            .await?;
            index_entries.push(KeepIndexEntry::new(item.object_id(), item.rkey()));
            keep_item_rkeys.push(item.rkey().to_text());
            keep_contents.push(content);
        }
        let second_index_dek = ObjectDek::from_bytes(derive32(seed, b"keep-index-dek-2"));
        let second_index_plaintext = KeepIndexPayloadV1::encode(index_entries)?;
        let second_index_blobs = publish_object(
            &adapter,
            vault_id,
            &second_index_plaintext,
            ZoneId::Keep,
            1,
            KeepIndex::object_id(2),
            &second_index_dek,
            countermeasures,
            &mut blob_plaintext_lens,
            &mut upload_mimes,
        )
        .await?;
        let second_index = KeepIndex::seal(
            &keep_pin,
            &keep_verified,
            &principal,
            2,
            &keep_epoch_key,
            &second_index_dek,
            second_index_blobs,
        )?;
        KeepRepository::put_index(
            &adapter,
            &keep_pin,
            &index_store,
            &keep_checked,
            &second_index,
        )
        .await?;

        // R-3 copy through the guarded sync path, then export the record CAR
        // bytes the attacker could obtain from a replica.
        let replica =
            LocalReplicaAdapter::open(&dir.0.join("r3"), HARNESS_REPOSITORY, &vault_text).await?;
        let transfer = TransferVerifyContext {
            vault_id: keep_pin.vault_id_text(),
            repository_did: HARNESS_REPOSITORY,
            placement: crate::storage::Placement::Local,
            namespace: HARNESS_NAMESPACE,
            town_pin: Some(&town_pin),
            castle_pin: Some(&town_pin),
            keep_pin: Some(&keep_pin),
        };
        sync_replica(&adapter, &replica, &transfer, &BackupLimits::default()).await?;
        let archive = replica.export_records(&record_archive_limits()?).await?;

        let records = collect_records(&adapter).await?;
        let blobs = collect_blobs(
            &records,
            &adapter,
            countermeasures,
            &blob_plaintext_lens,
            &upload_mimes,
        )
        .await?;
        let firehose_times = commit_times(seed, countermeasures.jitter);
        let did_document = did_document(&tak.did_key());
        let castle_envelope_rkey = cenvelope_rkey(&adapter).await?;
        let local_anchors_present = anchor_path.exists();

        Ok(Self {
            adapter,
            replica,
            town_pin,
            castle_pin: TownTrustPin::new(HARNESS_REPOSITORY, vault_id, &tak.did_key())?,
            keep_pin,
            castle_epoch_key,
            castle_member_id: member_id,
            castle_puk: puk,
            keep_epoch_key,
            keep_head,
            castle_head,
            keep_head_store: head_store,
            keep_index_store: index_store,
            castle_head_store,
            keep_item_rkeys,
            castle_item_rkeys,
            town_entry_rkeys,
            keep_contents,
            castle_envelope_rkey,
            first_keep_blob_cid,
            observed_heads,
            blobs,
            records,
            firehose_times,
            repo_car_bytes: archive.bytes,
            repo_car_is_full_repo: false,
            did_document,
            local_anchors_present,
            anchor_path,
            _dir: dir,
        })
    }

    /// Returns the R-1 in-memory PDS adapter.
    #[must_use]
    pub fn adapter(&self) -> &MemoryAdapter {
        &self.adapter
    }

    /// Returns the R-3 local replica.
    #[must_use]
    pub fn replica(&self) -> &LocalReplicaAdapter {
        &self.replica
    }

    /// Returns the persisted TAK-signed Town anchor log path.
    #[must_use]
    pub fn anchor_log_path(&self) -> &std::path::Path {
        &self.anchor_path
    }

    /// Returns the Town trust pin.
    #[must_use]
    pub fn town_pin(&self) -> &TownTrustPin {
        &self.town_pin
    }

    /// Returns the Castle trust pin.
    #[must_use]
    pub fn castle_pin(&self) -> &TownTrustPin {
        &self.castle_pin
    }

    /// Returns the Castle epoch key used by the deployment.
    #[must_use]
    pub fn castle_epoch_key(&self) -> &EpochKey {
        &self.castle_epoch_key
    }

    /// Returns the principal Castle member identifier.
    #[must_use]
    pub fn castle_member_id(&self) -> CastleId {
        self.castle_member_id
    }

    /// Returns the principal Castle PUK.
    #[must_use]
    pub fn castle_puk(&self) -> &Puk {
        &self.castle_puk
    }

    /// Returns the Keep trust pin.
    #[must_use]
    pub fn keep_pin(&self) -> &KeepTrustPin {
        &self.keep_pin
    }

    /// Returns the Keep epoch key.
    #[must_use]
    pub fn keep_epoch_key(&self) -> &EpochKey {
        &self.keep_epoch_key
    }

    /// Returns the Keep item record keys in creation order.
    #[must_use]
    pub fn keep_item_rkeys(&self) -> &[String] {
        &self.keep_item_rkeys
    }

    /// Returns the Castle item record keys in creation order.
    #[must_use]
    pub fn castle_item_rkeys(&self) -> &[String] {
        &self.castle_item_rkeys
    }

    /// Returns the Town entry record keys in creation order.
    #[must_use]
    pub fn town_entry_rkeys(&self) -> &[String] {
        &self.town_entry_rkeys
    }

    /// Returns the Castle current-epoch envelope record key.
    #[must_use]
    pub fn castle_envelope_rkey(&self) -> &str {
        &self.castle_envelope_rkey
    }

    /// Returns the first Keep blob CID, when one was published.
    #[must_use]
    pub fn first_keep_blob_cid(&self) -> Option<&str> {
        self.first_keep_blob_cid.as_deref()
    }

    /// Returns the Keep object content at `index`.
    #[must_use]
    pub fn keep_content(&self, index: usize) -> Option<&[u8]> {
        self.keep_contents.get(index).map(Vec::as_slice)
    }

    /// Returns the head snapshots a chaos plan can use for truncation steps.
    #[must_use]
    pub fn observed_heads(&self) -> &[Value] {
        &self.observed_heads
    }

    /// Returns a transfer context pinned to this deployment.
    #[must_use]
    pub fn transfer_context(&self) -> TransferVerifyContext<'_> {
        TransferVerifyContext {
            vault_id: self.keep_pin.vault_id_text(),
            repository_did: HARNESS_REPOSITORY,
            placement: crate::storage::Placement::Local,
            namespace: HARNESS_NAMESPACE,
            town_pin: Some(&self.town_pin),
            castle_pin: Some(&self.castle_pin),
            keep_pin: Some(&self.keep_pin),
        }
    }

    /// Replaces the default record-only archive with a full repository CAR.
    ///
    /// The caller must obtain the bytes from a full `com.atproto.sync.getRepo`
    /// export and verify them with
    /// [`keytog_core::car::verify_repo_car`] before calling this method.
    /// `TestDeployment` only checks the format tag.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] when `archive` is not a full
    /// [`RepoFormat::AtprotoRepoCarV1`] archive.
    pub fn with_full_repo_car(mut self, archive: RepoArchive) -> Result<Self, StorageError> {
        if archive.format != RepoFormat::AtprotoRepoCarV1 {
            return Err(StorageError::Config("full repository CAR required"));
        }
        self.repo_car_bytes = archive.bytes;
        self.repo_car_is_full_repo = true;
        Ok(self)
    }

    /// Returns whether the current attacker CAR is a full repository CAR.
    #[must_use]
    pub fn repo_car_is_full_repo(&self) -> bool {
        self.repo_car_is_full_repo
    }

    /// Returns the current attacker CAR bytes.
    #[must_use]
    pub fn repo_car_bytes(&self) -> &[u8] {
        &self.repo_car_bytes
    }

    /// Returns the attacker's complete snapshot of this deployment.
    #[must_use]
    pub fn attacker_view(&self) -> AttackerView<'_> {
        let blobs = self
            .blobs
            .iter()
            .map(|blob| {
                let mut input =
                    BlobInput::new(&blob.bytes, &blob.cid).with_declared_mime(&blob.declared_mime);
                if blob.private {
                    input = input.with_private();
                }
                match blob.declared_plaintext_len {
                    Some(len) => input.with_declared_plaintext_len(len),
                    None => input,
                }
            })
            .collect();
        AttackerView {
            blobs,
            records: self.records.clone(),
            firehose_commit_times_ms: self.firehose_times.clone(),
            repo_car_bytes: Some(&self.repo_car_bytes),
            did_document: Some(self.did_document.clone()),
            local_anchors_present: self.local_anchors_present,
        }
    }

    /// Uploads a private-zone blob with no referencing record and adds it to
    /// the attacker view.
    ///
    /// This models an orphan left in storage after its referencing record was
    /// deleted or a partial upload. The returned CID is the raw blob CID the
    /// adapter assigned. Only the R-1 store receives the blob.
    ///
    /// # Errors
    ///
    /// Returns the adapter's upload or validation error.
    pub async fn inject_private_orphan_blob(
        &mut self,
        bytes: Vec<u8>,
    ) -> Result<String, StorageError> {
        let blob = self
            .adapter
            .upload_blob(&bytes, crate::mime::GENERIC_MIME)
            .await?;
        let cid = blob.cid.clone();
        self.blobs.push(BlobRecord {
            bytes,
            cid: cid.clone(),
            declared_mime: blob.mime_type,
            declared_plaintext_len: None,
            private: true,
        });
        Ok(cid)
    }

    /// Returns the private known-plaintext probes for this deployment.
    #[must_use]
    pub fn known_plaintexts(&self) -> Vec<&'static [u8]> {
        KEEP_PROBES.to_vec()
    }

    /// Loads and digests one Castle object from `adapter` for restore evidence.
    ///
    /// # Errors
    ///
    /// Returns a Castle load, verification, or decryption error.
    pub async fn castle_sample_from<A: StorageAdapter>(
        &self,
        adapter: &A,
        rkey: &str,
    ) -> Result<(String, [u8; 32]), StorageError> {
        let state = CastleRepository::load_state(
            adapter,
            &self.castle_pin,
            &self.castle_head_store,
            &CastleLoadLimits::default(),
        )
        .await?;
        let key_source = CastleKeySource {
            epoch_key: &self.castle_epoch_key,
            member_id: self.castle_member_id,
            puk: &self.castle_puk,
        };
        let object = CastleRepository::load_object(
            adapter,
            &self.castle_pin,
            &state,
            rkey,
            &key_source,
            &CastleLoadLimits::default(),
        )
        .await?;
        Ok((rkey.to_string(), Sha256::digest(object.content()).into()))
    }

    /// Loads and decrypts one Keep object from `adapter` using this
    /// deployment's pinned keys and checkpoints.
    ///
    /// # Errors
    ///
    /// Returns a Keep load, verification, or decryption error.
    pub async fn load_keep_object_from<A: StorageAdapter>(
        &self,
        adapter: &A,
        rkey: &str,
    ) -> Result<KeepObject, StorageError> {
        let state = KeepRepository::load_state(
            adapter,
            &self.keep_pin,
            &self.keep_head_store,
            &self.keep_index_store,
            &KeepLoadLimits::default(),
        )
        .await?;
        KeepRepository::load_object(
            adapter,
            &self.keep_pin,
            &state,
            rkey,
            &crate::keep_repo::KeepKeySource {
                epoch_key: &self.keep_epoch_key,
            },
            &KeepLoadLimits::default(),
        )
        .await
    }

    /// Applies the audit/signature ablation to the live deployment.
    ///
    /// The deployment is built honestly first; this method then removes two
    /// signatures and two current-epoch envelopes, so both the public-shape
    /// analyzer and the real verifier/auditor can detect the result.
    async fn apply_audit_ablation(&mut self) -> Result<(), StorageError> {
        let citem_rkey = self
            .castle_item_rkeys
            .first()
            .ok_or(StorageError::NotFound)?
            .clone();
        let mut citem_value = self
            .adapter
            .get_record(keytog_core::castle::CITEM_TYPE, &citem_rkey)
            .await?
            .ok_or(StorageError::NotFound)?
            .value;
        citem_value
            .as_object_mut()
            .ok_or(StorageError::InvalidRecord)?
            .remove("signatures");
        self.adapter
            .put_record(
                keytog_core::castle::CITEM_TYPE,
                &citem_rkey,
                &citem_value,
                None,
            )
            .await?;

        let kitem_rkey = self
            .keep_item_rkeys
            .first()
            .ok_or(StorageError::NotFound)?
            .clone();
        let mut kitem_value = self
            .adapter
            .get_record(keytog_core::keep::KITEM_TYPE, &kitem_rkey)
            .await?
            .ok_or(StorageError::NotFound)?
            .value;
        kitem_value
            .as_object_mut()
            .ok_or(StorageError::InvalidRecord)?
            .remove("signatures");
        self.adapter
            .put_record(
                keytog_core::keep::KITEM_TYPE,
                &kitem_rkey,
                &kitem_value,
                None,
            )
            .await?;

        let envelope_rkey = self
            .adapter
            .list_records(keytog_core::keep::KENVELOPE_TYPE, None, 100)
            .await?
            .records
            .into_iter()
            .find(|record| {
                record
                    .value
                    .get("deviceId")
                    .is_some_and(|value| !value.is_null())
            })
            .ok_or(StorageError::NotFound)?
            .uri
            .rsplit('/')
            .next()
            .ok_or(StorageError::InvalidPath)?
            .to_string();
        self.adapter
            .delete_record(keytog_core::keep::KENVELOPE_TYPE, &envelope_rkey)
            .await?;
        self.adapter
            .delete_record(
                keytog_core::castle::CENVELOPE_TYPE,
                &self.castle_envelope_rkey,
            )
            .await?;

        self.records = collect_records(&self.adapter).await?;
        self.refresh_record_archive().await?;
        Ok(())
    }

    /// Re-exports the current (possibly ablated) records as a record archive.
    ///
    /// The archive must describe the same record values the attacker view
    /// exposes, so an ablation never pairs post-ablation records with a
    /// pre-ablation CAR.
    async fn refresh_record_archive(&mut self) -> Result<(), StorageError> {
        let path = self._dir.0.join(format!(
            "record-export-{}",
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let exporter =
            LocalReplicaAdapter::open(&path, HARNESS_REPOSITORY, self.keep_pin.vault_id_text())
                .await?;
        for (collection, rkey, value) in collect_record_paths(&self.adapter).await? {
            exporter.create_record(&collection, &rkey, &value).await?;
        }
        let archive = exporter.export_records(&record_archive_limits()?).await?;
        self.repo_car_bytes = archive.bytes;
        self.repo_car_is_full_repo = false;
        Ok(())
    }

    /// Runs the real verifier and repository-audit checks and returns
    /// `(signature failures detected, audit failures detected)`.
    async fn detection_counts(&self) -> Result<(u64, u64), StorageError> {
        let mut signatures = 0u64;
        let mut audits = 0u64;

        if let Some(rkey) = self.keep_item_rkeys.first()
            && let Some(record) = self
                .adapter
                .get_record(keytog_core::keep::KITEM_TYPE, rkey)
                .await?
        {
            let item: Kitem = serde_json::from_value(record.value).map_err(StorageError::Json)?;
            let verified = self.keep_head.verified(&self.keep_pin)?;
            if item.verify(&self.keep_pin, &verified).is_err() {
                signatures = signatures.saturating_add(1);
            }
        }
        if let Some(rkey) = self.castle_item_rkeys.first()
            && let Some(record) = self
                .adapter
                .get_record(keytog_core::castle::CITEM_TYPE, rkey)
                .await?
        {
            let item: Citem = serde_json::from_value(record.value).map_err(StorageError::Json)?;
            let verified = self.castle_head.verified(&self.castle_pin)?;
            if item.verify(&self.castle_pin, &verified).is_err() {
                signatures = signatures.saturating_add(1);
            }
        }

        if KeepRepository::load_state(
            &self.adapter,
            &self.keep_pin,
            &self.keep_head_store,
            &self.keep_index_store,
            &KeepLoadLimits::default(),
        )
        .await
        .is_err()
        {
            audits = audits.saturating_add(1);
        }
        if CastleRepository::load_state(
            &self.adapter,
            &self.castle_pin,
            &self.castle_head_store,
            &CastleLoadLimits::default(),
        )
        .await
        .is_err()
        {
            audits = audits.saturating_add(1);
        }
        Ok((signatures, audits))
    }
}

/// Simulates one deployment and returns its SPEC §17.1 report.
///
/// With all countermeasures enabled, every Castle/Keep confidentiality metric
/// is zero and `timestamps_jittered` is true. Each single ablation changes its
/// corresponding metric. Signature and audit counters are filled from real
/// verifier and repository-audit outcomes.
///
/// # Errors
///
/// Returns a storage, signature, encoding, or checkpoint error when the seeded
/// deployment cannot be built. An analyzer rejection is returned as
/// [`StorageError::InvalidRecord`].
pub async fn simulate_deployment(
    seed: u64,
    countermeasures: Countermeasures,
) -> Result<AdversaryReport, StorageError> {
    let mut deployment = TestDeployment::build(seed, countermeasures).await?;
    if !countermeasures.audit_and_signatures {
        deployment.apply_audit_ablation().await?;
    }
    let view = deployment.attacker_view();
    let probes = deployment.known_plaintexts();
    let mut report = analyze_view(&view, &probes).map_err(|_| StorageError::InvalidRecord)?;
    let (signature_failures, audit_failures) = deployment.detection_counts().await?;
    report.signature_failures_detected = signature_failures;
    report.audit_failures_detected = audit_failures;
    Ok(report)
}

/// One planned chaos action.
#[derive(Clone, Debug)]
pub enum ChaosStep {
    /// Apply one [`HostileMutation`] to a borrowed adapter.
    Mutation(HostileMutation),
    /// Make the PDS unavailable for one probe read.
    Fault(ChaosFault),
}

/// A resilience fault exercised by [`run_chaos`].
#[derive(Clone, Debug)]
pub enum ChaosFault {
    /// Every adapter call fails while the probe read is attempted.
    Unavailable {
        /// Record path used to demonstrate the outage.
        probe: RecordPath,
    },
}

/// A deterministic chaos sequence plus observed head snapshots for truncation
/// mutations.
#[derive(Clone, Debug, Default)]
pub struct ChaosPlan {
    steps: Vec<ChaosStep>,
    observed_heads: Vec<Value>,
}

impl ChaosPlan {
    /// Builds a plan from ordered steps.
    #[must_use]
    pub fn new(steps: Vec<ChaosStep>) -> Self {
        Self {
            steps,
            observed_heads: Vec::new(),
        }
    }

    /// Adds one older head snapshot available to truncation mutations.
    #[must_use]
    pub fn with_observed_head(mut self, value: Value) -> Self {
        self.observed_heads.push(value);
        self
    }

    /// Returns the planned steps.
    #[must_use]
    pub fn steps(&self) -> &[ChaosStep] {
        &self.steps
    }

    /// Returns the observed head snapshots.
    #[must_use]
    pub fn observed_heads(&self) -> &[Value] {
        &self.observed_heads
    }
}

/// The outcome of one chaos step.
#[derive(Clone, Debug)]
pub struct ChaosStepReport {
    /// The step that ran.
    pub step: ChaosStep,
    /// Whether the hostile behavior was observable.
    pub detected: bool,
    /// Whether the honest adapter still served the expected record, blob, or
    /// generic MIME label after the hostile read.
    ///
    /// This does **not** mean a backup was restored. [`Self::backup_restored`]
    /// records that separate fact.
    pub honest_copy_readable: bool,
    /// Whether a real backup restore was performed and verified for this step.
    ///
    /// [`run_chaos`] never restores a backup, so it always leaves this `false`.
    /// A caller that actually runs `restore_vault` (or
    /// `verify_restored_vault`) may set it with
    /// [`ChaosReport::mark_backup_restored`] only after that succeeds.
    pub backup_restored: bool,
}

/// Per-step chaos outcomes.
#[derive(Clone, Debug, Default)]
pub struct ChaosReport {
    steps: Vec<ChaosStepReport>,
}

impl ChaosReport {
    /// Returns the per-step outcomes in plan order.
    #[must_use]
    pub fn steps(&self) -> &[ChaosStepReport] {
        &self.steps
    }

    /// Returns true when every planned step was detected.
    #[must_use]
    pub fn all_detected(&self) -> bool {
        self.steps.iter().all(|step| step.detected)
    }

    /// Returns true when every planned step left an honest copy readable.
    ///
    /// This is the old `all_recovered` meaning; it does not claim a backup was
    /// restored.
    #[must_use]
    pub fn all_honest_copies_readable(&self) -> bool {
        self.steps.iter().all(|step| step.honest_copy_readable)
    }

    /// Returns true when every planned step's backup was actually restored and
    /// verified.
    #[must_use]
    pub fn all_backups_restored(&self) -> bool {
        self.steps.iter().all(|step| step.backup_restored)
    }

    /// Marks one step's backup as restored and verified.
    ///
    /// Callers must invoke this only after a real restore path (for example
    /// [`crate::backup::restore_vault`]) has succeeded and been verified. The
    /// harness cannot infer this from an honest-copy read.
    ///
    /// Returns `false` when `index` is out of range.
    pub fn mark_backup_restored(&mut self, index: usize) -> bool {
        let Some(step) = self.steps.get_mut(index) else {
            return false;
        };
        step.backup_restored = true;
        true
    }
}

/// Runs a deterministic chaos plan against one adapter.
///
/// Every planned step is applied through a fresh hostile wrapper. Detection is
/// a comparison with the unwrapped adapter: a changed value, a corrupted blob,
/// a replaced MIME label, or an unavailable read. `honest_copy_readable` means
/// the unwrapped adapter still exposes the honest record or a blob whose bytes
/// hash to the requested CID. It is not a backup-restore claim; `run_chaos`
/// always leaves `backup_restored` false.
///
/// # Errors
///
/// Returns an adapter error when the probe itself cannot be read through the
/// honest adapter.
pub async fn run_chaos<A: StorageAdapter>(
    adapter: &A,
    plan: ChaosPlan,
) -> Result<ChaosReport, StorageError> {
    let observed_heads = plan.observed_heads;
    let mut reports = Vec::with_capacity(plan.steps.len());
    for step in plan.steps {
        let report = match step {
            ChaosStep::Mutation(mutation) => {
                let hostile = HostilePdsAdapter::new(Borrowed(adapter), mutation.clone());
                for head in &observed_heads {
                    match head.get("$type").and_then(Value::as_str) {
                        Some("dev.keytog.townHead") => hostile.observe_head(head),
                        Some("dev.keytog.castleHead") => hostile.observe_castle_head(head),
                        Some("dev.keytog.keepHead") => hostile.observe_keep_head(head),
                        _ => {}
                    }
                }
                let (detected, honest_copy_readable) =
                    detect_mutation(&hostile, adapter, &mutation).await?;
                ChaosStepReport {
                    step: ChaosStep::Mutation(mutation),
                    detected,
                    honest_copy_readable,
                    backup_restored: false,
                }
            }
            ChaosStep::Fault(ChaosFault::Unavailable { probe }) => {
                let down = DownAdapter(adapter);
                let detected = down
                    .get_record(&probe.collection, &probe.rkey)
                    .await
                    .is_err();
                let honest_copy_readable = adapter
                    .get_record(&probe.collection, &probe.rkey)
                    .await
                    .is_ok();
                ChaosStepReport {
                    step: ChaosStep::Fault(ChaosFault::Unavailable { probe }),
                    detected,
                    honest_copy_readable,
                    backup_restored: false,
                }
            }
        };
        reports.push(report);
    }
    Ok(ChaosReport { steps: reports })
}

/// Detects one mutation by comparing hostile and honest reads.
async fn detect_mutation<A: StorageAdapter>(
    hostile: &HostilePdsAdapter<Borrowed<'_, A>>,
    inner: &A,
    mutation: &HostileMutation,
) -> Result<(bool, bool), StorageError> {
    match mutation {
        HostileMutation::CorruptBlob { cid } => {
            let hostile_result = hostile.get_blob(cid).await;
            let inner_result = inner.get_blob(cid).await;
            let detected = match (&hostile_result, &inner_result) {
                (Ok(hostile), Ok(inner)) => hostile != inner,
                (Err(_), _) => true,
                (Ok(_), Err(_)) => true,
            };
            let recovered = inner_result
                .is_ok_and(|bytes| atproto_dasl::compute_raw_cid(&bytes).to_string() == *cid);
            Ok((detected, recovered))
        }
        HostileMutation::MimeOverride { mime_type } => {
            let probe = b"keytog chaos MIME probe";
            let hostile = hostile
                .upload_blob(probe, crate::mime::GENERIC_MIME)
                .await?;
            let honest = inner.upload_blob(probe, crate::mime::GENERIC_MIME).await?;
            let detected = hostile.mime_type == *mime_type && hostile.mime_type != honest.mime_type;
            let recovered = honest
                .mime_type
                .eq_ignore_ascii_case(crate::mime::GENERIC_MIME);
            Ok((detected, recovered))
        }
        HostileMutation::DeleteMiddleEntry { seq } => {
            let hostile_records = list_all_records(hostile, ENTRY_COLLECTION).await?;
            let inner_records = list_all_records(inner, ENTRY_COLLECTION).await?;
            let contains = |records: &[StoredRecord]| {
                records
                    .iter()
                    .any(|record| record.value.get("seq").and_then(Value::as_u64) == Some(*seq))
            };
            let honest_has = contains(&inner_records);
            Ok((honest_has && !contains(&hostile_records), honest_has))
        }
        HostileMutation::SwapManifest { .. } => {
            compare_record(hostile, inner, MANIFEST_COLLECTION, "self").await
        }
        HostileMutation::TruncateHead { .. } => {
            compare_record(hostile, inner, TOWN_HEAD_COLLECTION, "self").await
        }
        HostileMutation::TruncateCastleHead { .. } => {
            compare_record(
                hostile,
                inner,
                keytog_core::castle::CASTLE_HEAD_TYPE,
                "self",
            )
            .await
        }
        HostileMutation::TruncateKeepHead { .. } => {
            compare_record(hostile, inner, keytog_core::keep::KEEP_HEAD_TYPE, "self").await
        }
        HostileMutation::SwapKeepIndex { .. } => {
            compare_record(hostile, inner, KEEP_INDEX_COLLECTION, "self").await
        }
        HostileMutation::FlipPayload { collection, rkey }
        | HostileMutation::StripSignatures { collection, rkey }
        | HostileMutation::DeleteCastleRecord { collection, rkey }
        | HostileMutation::StaleCastleEnvelope {
            collection, rkey, ..
        }
        | HostileMutation::SwapGrant {
            collection, rkey, ..
        }
        | HostileMutation::DeleteKeepRecord { collection, rkey }
        | HostileMutation::SwapKeepField {
            collection, rkey, ..
        }
        | HostileMutation::SubstituteKeepRecord {
            collection, rkey, ..
        } => compare_record(hostile, inner, collection, rkey).await,
        HostileMutation::RelocateRkey { from, .. } => {
            compare_record(hostile, inner, &from.collection, &from.rkey).await
        }
    }
}

/// Lists every record in one collection, following cursors.
async fn list_all_records<A: StorageAdapter>(
    adapter: &A,
    collection: &str,
) -> Result<Vec<StoredRecord>, StorageError> {
    let mut records = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let page = adapter
            .list_records(collection, cursor.as_deref(), 100)
            .await?;
        if page.records.is_empty() {
            break;
        }
        records.extend(page.records);
        match page.cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    Ok(records)
}

/// Compares one record through the hostile and honest paths.
async fn compare_record<A: StorageAdapter>(
    hostile: &HostilePdsAdapter<Borrowed<'_, A>>,
    inner: &A,
    collection: &str,
    rkey: &str,
) -> Result<(bool, bool), StorageError> {
    let hostile = hostile.get_record(collection, rkey).await?;
    let honest = inner.get_record(collection, rkey).await?;
    let detected = hostile != honest;
    let recovered = honest.is_some();
    Ok((detected, recovered))
}

/// A borrowing adapter so a chaos wrapper can observe an existing store.
struct Borrowed<'a, A: StorageAdapter>(&'a A);

#[async_trait]
impl<A: StorageAdapter> StorageAdapter for Borrowed<'_, A> {
    fn repository_did(&self) -> Option<&str> {
        self.0.repository_did()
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

    async fn upload_blob(&self, bytes: &[u8], content_type: &str) -> Result<BlobRef, StorageError> {
        self.0.upload_blob(bytes, content_type).await
    }

    async fn get_blob(&self, cid: &str) -> Result<Vec<u8>, StorageError> {
        self.0.get_blob(cid).await
    }

    fn supports_atomic_conditional_batch(&self) -> bool {
        self.0.supports_atomic_conditional_batch()
    }

    async fn repo_revision(&self) -> Result<Option<crate::storage::StoreRevision>, StorageError> {
        self.0.repo_revision().await
    }

    async fn apply_writes(&self, writes: &[RecordWrite]) -> Result<(), StorageError> {
        self.0.apply_writes(writes).await
    }

    async fn apply_writes_at(
        &self,
        expected: Option<&crate::storage::StoreRevision>,
        writes: &[RecordWrite],
    ) -> Result<(), StorageError> {
        self.0.apply_writes_at(expected, writes).await
    }
}

/// An adapter that fails every data operation for an outage drill.
struct DownAdapter<'a, A: StorageAdapter>(&'a A);

#[async_trait]
impl<A: StorageAdapter> StorageAdapter for DownAdapter<'_, A> {
    fn repository_did(&self) -> Option<&str> {
        self.0.repository_did()
    }

    fn vault_id(&self) -> Option<&str> {
        self.0.vault_id()
    }

    async fn get_record(
        &self,
        _collection: &str,
        _rkey: &str,
    ) -> Result<Option<StoredRecord>, StorageError> {
        Err(StorageError::Http)
    }

    async fn list_records(
        &self,
        _collection: &str,
        _cursor: Option<&str>,
        _limit: u8,
    ) -> Result<RecordPage, StorageError> {
        Err(StorageError::Http)
    }

    async fn create_record(
        &self,
        _collection: &str,
        _rkey: &str,
        _value: &Value,
    ) -> Result<RecordRef, StorageError> {
        Err(StorageError::Http)
    }

    async fn put_record(
        &self,
        _collection: &str,
        _rkey: &str,
        _value: &Value,
        _swap_cid: Option<&str>,
    ) -> Result<RecordRef, StorageError> {
        Err(StorageError::Http)
    }

    async fn delete_record(&self, _collection: &str, _rkey: &str) -> Result<(), StorageError> {
        Err(StorageError::Http)
    }

    async fn upload_blob(
        &self,
        _bytes: &[u8],
        _content_type: &str,
    ) -> Result<BlobRef, StorageError> {
        Err(StorageError::Http)
    }

    async fn get_blob(&self, _cid: &str) -> Result<Vec<u8>, StorageError> {
        Err(StorageError::Http)
    }

    async fn repo_revision(&self) -> Result<Option<crate::storage::StoreRevision>, StorageError> {
        Err(StorageError::Http)
    }

    async fn apply_writes(&self, _writes: &[RecordWrite]) -> Result<(), StorageError> {
        Err(StorageError::Http)
    }

    async fn apply_writes_at(
        &self,
        _expected: Option<&crate::storage::StoreRevision>,
        _writes: &[RecordWrite],
    ) -> Result<(), StorageError> {
        Err(StorageError::Http)
    }
}

/// Derives 32 deterministic fixture bytes from `seed` and a domain label.
fn derive32(seed: u64, domain: impl AsRef<[u8]>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"keytog-phase6-harness");
    hasher.update(seed.to_be_bytes());
    let domain = domain.as_ref();
    hasher.update(
        u64::try_from(domain.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    hasher.update(domain);
    hasher.finalize().into()
}

/// Derives 16 deterministic fixture bytes from `seed` and a domain label.
fn derive16(seed: u64, domain: impl AsRef<[u8]>) -> [u8; 16] {
    let bytes = derive32(seed, domain);
    let mut output = [0u8; 16];
    output.copy_from_slice(&bytes[..16]);
    output
}

/// Encodes a Castle payload with an exact true chunk count.
fn castle_plaintext(true_chunks: u32, marker: &[u8]) -> Result<(Vec<u8>, Vec<u8>), StorageError> {
    let header = CastlePayloadHeader::from_unix(HARNESS_NOW, "file")?;
    encode_payload_with_chunks(&header.encode_with_content(&[])?, true_chunks, marker)
}

/// Encodes a Keep payload with an exact true chunk count.
fn keep_plaintext(true_chunks: u32, marker: &[u8]) -> Result<(Vec<u8>, Vec<u8>), StorageError> {
    let header = KeepPayloadHeader::from_unix(HARNESS_NOW, "file")?;
    encode_payload_with_chunks(&header.encode_with_content(&[])?, true_chunks, marker)
}

/// Appends marker-filled content until the encoded payload needs exactly
/// `true_chunks` chunks.
fn encode_payload_with_chunks(
    empty_header: &[u8],
    true_chunks: u32,
    marker: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), StorageError> {
    let target_len = if true_chunks == 1 {
        FIRST_CHUNK_PAYLOAD_LEN as u64
    } else {
        FIRST_CHUNK_PAYLOAD_LEN as u64 + u64::from(true_chunks - 1) * CHUNK_PLAINTEXT_LEN as u64
    };
    let header_len = u64::try_from(empty_header.len()).map_err(|_| StorageError::ResourceLimit)?;
    if target_len <= header_len {
        return Err(StorageError::ResourceLimit);
    }
    let content_len =
        usize::try_from(target_len - header_len).map_err(|_| StorageError::ResourceLimit)?;
    let mut content = Vec::with_capacity(content_len);
    while content.len() < content_len {
        let take = (content_len - content.len()).min(marker.len());
        content.extend_from_slice(&marker[..take]);
    }
    let mut plaintext = Vec::with_capacity(usize::try_from(target_len).unwrap_or(0));
    plaintext.extend_from_slice(empty_header);
    plaintext.extend_from_slice(&content);
    Ok((plaintext, content))
}

/// Publishes one object as sealed or raw chunks and returns its blob refs.
#[allow(clippy::too_many_arguments)]
async fn publish_object<A: StorageAdapter>(
    adapter: &A,
    vault_id: VaultId,
    plaintext: &[u8],
    zone: ZoneId,
    epoch: u64,
    object_id: ObjectId,
    dek: &ObjectDek,
    countermeasures: Countermeasures,
    plaintext_lens: &mut BTreeMap<String, u64>,
    upload_mimes: &mut BTreeMap<String, String>,
) -> Result<Vec<BlobRef>, StorageError> {
    let context = ObjectContext {
        vault_id,
        zone_id: zone,
        epoch,
        object_id,
    };
    let true_chunks = chunk_count_for_len(
        u64::try_from(plaintext.len()).map_err(|_| StorageError::ResourceLimit)?,
    )?;
    let padded_chunks = padded_chunk_count(true_chunks)?;
    let chunks: Vec<Vec<u8>> = if countermeasures.encryption {
        let sealed = seal_object(plaintext, dek, &context)?;
        if countermeasures.bucket_padding {
            sealed.into_chunks()
        } else {
            sealed
                .into_chunks()
                .into_iter()
                .take(usize::try_from(true_chunks).unwrap_or(usize::MAX))
                .collect()
        }
    } else {
        let mut chunks = raw_chunks(plaintext);
        if countermeasures.bucket_padding {
            chunks.resize(
                usize::try_from(padded_chunks).unwrap_or(usize::MAX),
                vec![0u8; CHUNK_TOTAL_LEN],
            );
        }
        chunks
    };

    let upload_mime = if countermeasures.mime_gate {
        crate::mime::GENERIC_MIME
    } else {
        PUBLIC_LABEL
    };
    let mut blobs = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let mut blob = adapter.upload_blob(&chunk, upload_mime).await?;
        // Record what the adapter actually reported. The signed record must
        // stay generic because the record validator rejects any other label.
        upload_mimes.insert(blob.cid.clone(), blob.mime_type.clone());
        blob.mime_type = crate::mime::GENERIC_MIME.to_string();
        plaintext_lens.insert(
            blob.cid.clone(),
            u64::try_from(plaintext.len()).map_err(|_| StorageError::ResourceLimit)?,
        );
        blobs.push(blob);
    }
    Ok(blobs)
}

/// Splits plaintext into `tck-frame/v1`-capacity chunks and zero-pads each to
/// one MiB. Used only by the encryption-off ablation.
fn raw_chunks(plaintext: &[u8]) -> Vec<Vec<u8>> {
    let mut chunks = Vec::new();
    let mut rest = plaintext;
    let mut capacity = FIRST_CHUNK_PAYLOAD_LEN;
    while !rest.is_empty() {
        let take = rest.len().min(capacity);
        let mut chunk = vec![0u8; CHUNK_TOTAL_LEN];
        chunk[..take].copy_from_slice(&rest[..take]);
        chunks.push(chunk);
        rest = &rest[take..];
        capacity = CHUNK_PLAINTEXT_LEN;
    }
    chunks
}

/// Limits for the harness-owned record archive exports.
fn record_archive_limits() -> Result<LocalRecordArchiveLimits, StorageError> {
    LocalRecordArchiveLimits::new(16 * 1024 * 1024, 4096, 32, 100_000)
}

/// Collects every record path and value in deterministic order.
async fn collect_record_paths<A: StorageAdapter>(
    adapter: &A,
) -> Result<Vec<(String, String, Value)>, StorageError> {
    let mut records = Vec::new();
    for collection in keytog_core::backup::VAULT_COLLECTIONS {
        let mut cursor: Option<String> = None;
        loop {
            let page = adapter
                .list_records(collection, cursor.as_deref(), 100)
                .await?;
            if page.records.is_empty() {
                break;
            }
            for record in page.records {
                let rkey = record
                    .uri
                    .rsplit('/')
                    .next()
                    .ok_or(StorageError::InvalidPath)?
                    .to_string();
                records.push((collection.to_string(), rkey, record.value));
            }
            match page.cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
    }
    Ok(records)
}

/// Collects every record value in deterministic collection/rkey order.
async fn collect_records<A: StorageAdapter>(adapter: &A) -> Result<Vec<Value>, StorageError> {
    Ok(collect_record_paths(adapter)
        .await?
        .into_iter()
        .map(|(_, _, value)| value)
        .collect())
}

/// Returns whether a record belongs to a Castle or Keep private zone.
fn is_private_zone_value(value: &Value) -> bool {
    matches!(
        value.get("$type").and_then(Value::as_str),
        Some(
            CASTLE_HEAD_TYPE
                | CENVELOPE_TYPE
                | DEVICE_ENVELOPE_TYPE
                | PUK_ROTATION_TYPE
                | CASTLE_EPOCH_LINK_TYPE
                | CITEM_TYPE
                | GRANT_TYPE
                | KEEP_HEAD_TYPE
                | KENVELOPE_TYPE
                | KEEP_EPOCH_LINK_TYPE
                | KITEM_TYPE
                | KEEP_INDEX_TYPE
        )
    )
}

/// Collects one blob record per published object chunk reference.
async fn collect_blobs<A: StorageAdapter>(
    records: &[Value],
    adapter: &A,
    countermeasures: Countermeasures,
    plaintext_lens: &BTreeMap<String, u64>,
    upload_mimes: &BTreeMap<String, String>,
) -> Result<Vec<BlobRecord>, StorageError> {
    let mut blobs = Vec::new();
    for record in records {
        let Some(references) = record.get("blobs").and_then(Value::as_array) else {
            continue;
        };
        for reference in references {
            let cid = reference
                .get("ref")
                .and_then(|reference| reference.get("$link"))
                .and_then(Value::as_str)
                .ok_or(StorageError::InvalidRecord)?;
            let bytes = adapter.get_blob(cid).await?;
            let declared_mime = upload_mimes
                .get(cid)
                .cloned()
                .unwrap_or_else(|| crate::mime::GENERIC_MIME.to_string());
            let declared_plaintext_len = if countermeasures.bucket_padding {
                None
            } else {
                plaintext_lens.get(cid).copied()
            };
            blobs.push(BlobRecord {
                bytes,
                cid: cid.to_string(),
                declared_mime,
                declared_plaintext_len,
                private: is_private_zone_value(record),
            });
        }
    }
    Ok(blobs)
}

/// Returns the current Castle envelope record key.
async fn cenvelope_rkey<A: StorageAdapter>(adapter: &A) -> Result<String, StorageError> {
    adapter
        .list_records(keytog_core::castle::CENVELOPE_TYPE, None, 100)
        .await?
        .records
        .first()
        .map(|record| {
            record
                .uri
                .rsplit('/')
                .next()
                .unwrap_or_default()
                .to_string()
        })
        .ok_or(StorageError::NotFound)
}

/// Builds a deterministic commit-time transcript.
fn commit_times(seed: u64, jitter: bool) -> Vec<u64> {
    const GAPS: [u64; 8] = [137, 421, 233, 811, 191, 557, 307, 269];
    let mut time = HARNESS_NOW * 1000;
    (0..8)
        .map(|index| {
            let gap = if jitter {
                GAPS[(index + usize::try_from(seed % 8).unwrap_or(0)) % GAPS.len()]
            } else {
                1_000
            };
            time = time.saturating_add(gap);
            time
        })
        .collect()
}

/// Builds the synthetic public DID document an attacker can fetch.
fn did_document(tak_did_key: &str) -> Value {
    json!({
        "id": HARNESS_REPOSITORY,
        "alsoKnownAs": ["at://keytog.example"],
        "verificationMethod": [{
            "id": format!("{HARNESS_REPOSITORY}#atproto"),
            "type": "Multikey",
            "controller": HARNESS_REPOSITORY,
            "publicKeyMultibase": tak_did_key.trim_start_matches("did:key:"),
        }],
        "service": [{
            "id": "#atproto_pds",
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": "https://pds.example",
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::{LocalRecordArchive, LocalRecordArchiveFormat};

    #[tokio::test]
    async fn audit_ablation_re_exports_a_consistent_record_archive() {
        let mut deployment = TestDeployment::build(7, Countermeasures::default())
            .await
            .expect("deployment");
        deployment.apply_audit_ablation().await.expect("ablation");
        let view = deployment.attacker_view();
        let car = view.repo_car_bytes.expect("record archive").to_vec();
        assert!(!car.is_empty());

        let check = LocalReplicaAdapter::open(
            &deployment._dir.0.join("archive-check"),
            HARNESS_REPOSITORY,
            deployment.keep_pin.vault_id_text(),
        )
        .await
        .expect("archive check replica");
        let archive = LocalRecordArchive {
            format: LocalRecordArchiveFormat::LocalRecordArchiveV1,
            bytes: car,
        };
        check
            .import_records(&archive, &record_archive_limits().expect("limits"))
            .await
            .expect("import archive");
        let imported = collect_records(&check).await.expect("imported records");
        assert_eq!(imported, view.records);
    }
}
