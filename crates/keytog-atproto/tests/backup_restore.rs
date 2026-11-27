//! Backup, restore, and sync integration over in-memory replicas.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use keytog_atproto::{
    BlobRef, CastleLoadLimits, CastleRepository, CastleRestoreVerify, FileCastleHeadStore,
    MemoryAdapter, RecordPage, RecordRef, RecordWrite, RestoreVerifyContext, StorageAdapter,
    StorageError, StoreRevision, StoredRecord, TransferVerifyContext, backup_vault, replicas_match,
    restore_vault, sync_replica, verify_backup,
};
use keytog_core::backup::{BackupLimits, BackupManifest, EvidenceKey};
use keytog_core::castle::{
    CastleDevice, CastleHead, CastleId, CastleMember, CastlePayloadHeader, Cenvelope, Citem,
    DeviceEnvelope, DeviceSigningKey, DeviceWrapKey, Puk,
};
use keytog_core::container::{ObjectContext, ObjectId, VaultId, ZoneId, seal_object};
use keytog_core::keys::{EpochKey, ObjectDek};
use keytog_core::town::{
    PublisherDelegation, PublisherSigningKey, TakSigningKey, TownHead, TownManifest, TownTrustPin,
};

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
    CastleRepository::initialize(
        adapter,
        &fixture.pin,
        &fixture.store,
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

fn transfer(pin: &TownTrustPin) -> TransferVerifyContext<'_> {
    TransferVerifyContext {
        vault_id: "11111111-1111-1111-1111-111111111111",
        repository_did: REPOSITORY,
        namespace: "dev.keytog",
        town_pin: Some(pin),
        castle_pin: Some(pin),
        keep_pin: None,
    }
}

#[tokio::test]
async fn backup_and_restore_reproduce_every_cid_and_sample() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY).expect("source");
    let (sample_rkey, digest) = seeded_source(&fixture, &source).await;
    let backup = MemoryAdapter::new(REPOSITORY).expect("backup");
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

    let dest = MemoryAdapter::new(REPOSITORY).expect("dest");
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
    let source = MemoryAdapter::new(REPOSITORY).expect("source");
    let (sample_rkey, _) = seeded_source(&fixture, &source).await;
    let backup = MemoryAdapter::new(REPOSITORY).expect("backup");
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

    let dest = MemoryAdapter::new(REPOSITORY).expect("dest");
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
        let dest = MemoryAdapter::new(REPOSITORY).expect("dest");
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
    let source = MemoryAdapter::new(REPOSITORY).expect("source");
    seeded_source(&fixture, &source).await;
    let dest = MemoryAdapter::new(REPOSITORY).expect("dest");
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
    let source = MemoryAdapter::new(REPOSITORY).expect("source");
    let (sample_rkey, _) = seeded_source(&fixture, &source).await;
    let backup = MemoryAdapter::new(REPOSITORY).expect("backup");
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
    let dest = MemoryAdapter::new(REPOSITORY).expect("dest");
    let context = RestoreVerifyContext {
        transfer: wrong,
        castle: None,
        keep: None,
    };
    let error = restore_vault(&backup, &dest, &manifest, &context, &BackupLimits::DEFAULT)
        .await
        .expect_err("identity mismatch");
    assert!(matches!(error, keytog_atproto::StorageError::Config(_)));

    let dest = MemoryAdapter::new(REPOSITORY).expect("dest");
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
async fn sync_copies_missing_records_and_rejects_divergent_rewrites() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY).expect("source");
    seeded_source(&fixture, &source).await;
    let dest = MemoryAdapter::new(REPOSITORY).expect("dest");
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
async fn replicas_match_is_symmetric_and_detects_destination_only_records() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY).expect("source");
    seeded_source(&fixture, &source).await;
    let dest = MemoryAdapter::new(REPOSITORY).expect("dest");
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
    let source = MemoryAdapter::new(REPOSITORY).expect("source");
    seeded_source(&fixture, &source).await;
    let dest = MemoryAdapter::new(REPOSITORY).expect("dest");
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
    let source = MemoryAdapter::new(REPOSITORY).expect("source");
    let (sample_rkey, digest) = seeded_source(&fixture, &source).await;
    let before = source
        .get_record("dev.keytog.castleHead", "self")
        .await
        .expect("head")
        .expect("present");
    let backup = MemoryAdapter::new(REPOSITORY).expect("backup");
    let manifest: BackupManifest = backup_vault(
        &source,
        &backup,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect("backup");
    let dest = MemoryAdapter::new(REPOSITORY).expect("dest");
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
    let source = MemoryAdapter::new(REPOSITORY).expect("source");
    seeded_source(&fixture, &source).await;
    let inner = MemoryAdapter::new(REPOSITORY).expect("destination");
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
    let source = MemoryAdapter::new(REPOSITORY).expect("source");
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
    let inner = MemoryAdapter::new(REPOSITORY).expect("destination");
    let dest = InterleavingAdapter::new(&inner, Interleaving::ChangeDuringRead);

    let result = restore_vault(&source, &dest, &manifest, &context, &BackupLimits::DEFAULT).await;

    assert!(matches!(result, Err(StorageError::Conflict)), "{result:?}");
    assert_concurrent_record_only(&inner).await;
}

#[tokio::test]
async fn sync_fences_destination_reads_through_publication() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY).expect("source");
    seeded_source(&fixture, &source).await;
    for mode in [
        Interleaving::ChangeDuringRead,
        Interleaving::ChangeAtPublication,
    ] {
        let inner = MemoryAdapter::new(REPOSITORY).expect("destination");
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
    let source = MemoryAdapter::new(REPOSITORY).expect("source");
    seeded_source(&fixture, &source).await;
    let context = RestoreVerifyContext {
        transfer: transfer(&fixture.pin),
        castle: None,
        keep: None,
    };
    let manifest = keytog_atproto::plan_backup(&source, &context.transfer, &BackupLimits::DEFAULT)
        .await
        .expect("source manifest");
    let inner = MemoryAdapter::new(REPOSITORY).expect("destination");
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
    let inner = MemoryAdapter::new(REPOSITORY).expect("source");
    seeded_source(&fixture, &inner).await;
    let context = transfer(&fixture.pin);
    let limits = &BackupLimits::DEFAULT;
    let manifest = keytog_atproto::plan_backup(&inner, &context, limits)
        .await
        .expect("source manifest");
    let source = InterleavingAdapter::new(&inner, Interleaving::ChangeDuringBlobRead);
    let dest = MemoryAdapter::new(REPOSITORY).expect("destination");

    let result = backup_vault(&source, &dest, &context, limits).await;

    assert!(matches!(result, Err(StorageError::Conflict)), "{result:?}");
    assert_destination_untouched(&dest, &manifest).await;
}

#[tokio::test]
async fn restore_rejects_a_source_revision_change_during_inventory_before_staging() {
    let fixture = fixture().await;
    let inner = MemoryAdapter::new(REPOSITORY).expect("source");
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
    let dest = MemoryAdapter::new(REPOSITORY).expect("destination");

    let result = restore_vault(&source, &dest, &manifest, &context, limits).await;

    assert!(matches!(result, Err(StorageError::Conflict)), "{result:?}");
    assert_destination_untouched(&dest, &manifest).await;
}

#[tokio::test]
async fn sync_rejects_a_source_revision_change_during_authorization_before_staging() {
    let fixture = fixture().await;
    let inner = MemoryAdapter::new(REPOSITORY).expect("source");
    seeded_source(&fixture, &inner).await;
    let context = transfer(&fixture.pin);
    let limits = &BackupLimits::DEFAULT;
    let manifest = keytog_atproto::plan_backup(&inner, &context, limits)
        .await
        .expect("source manifest");
    let source = InterleavingAdapter::new(&inner, Interleaving::ChangeDuringAuthorization);
    let dest = MemoryAdapter::new(REPOSITORY).expect("destination");

    let result = sync_replica(&source, &dest, &context, limits).await;

    assert!(matches!(result, Err(StorageError::Conflict)), "{result:?}");
    assert_destination_untouched(&dest, &manifest).await;
}

#[tokio::test]
async fn planning_rejects_a_source_without_revision_support() {
    let fixture = fixture().await;
    let inner = MemoryAdapter::new(REPOSITORY).expect("source");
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
    let source = MemoryAdapter::new(REPOSITORY).expect("source");
    seeded_source(&fixture, &source).await;
    let mut context = transfer(&fixture.pin);
    let limits = &BackupLimits::DEFAULT;
    let manifest = keytog_atproto::plan_backup(&source, &context, limits)
        .await
        .expect("valid inventory");
    context.castle_pin = None;
    let dest = MemoryAdapter::new(REPOSITORY).expect("destination");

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
    let dest = MemoryAdapter::new(context.repository_did).expect("destination");

    let result = backup_vault(source, &dest, &context, limits).await;

    assert!(matches!(result, Err(StorageError::NotFound)), "{result:?}");
    assert_destination_untouched(&dest, &manifest).await;
}

#[tokio::test]
async fn backup_rejects_enrolled_zones_omitted_from_the_source() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY).expect("source");
    let context = transfer(&fixture.pin);
    let dest = MemoryAdapter::new(REPOSITORY).expect("destination");

    let result = backup_vault(&source, &dest, &context, &BackupLimits::DEFAULT).await;

    assert!(matches!(result, Err(StorageError::NotFound)), "{result:?}");
}

#[tokio::test]
async fn sync_rejects_a_castle_item_with_missing_signatures() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY).expect("source");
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
    let dest = MemoryAdapter::new(REPOSITORY).expect("destination");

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
    let dest = MemoryAdapter::new(context.repository_did).expect("destination");

    let result = sync_replica(source, &dest, &context, limits).await;

    assert!(matches!(result, Err(StorageError::Keep(_))), "{result:?}");
    assert_destination_untouched(&dest, &manifest).await;
}

#[tokio::test]
async fn backup_rejects_a_signed_castle_grant_without_its_item() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY).expect("source");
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
    let dest = MemoryAdapter::new(REPOSITORY).expect("destination");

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
    let source = MemoryAdapter::new(REPOSITORY).expect("source");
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
    let dest = MemoryAdapter::new(REPOSITORY).expect("destination");

    let result = backup_vault(&source, &dest, &context, limits).await;

    assert!(matches!(result, Err(StorageError::NotFound)), "{result:?}");
    assert_destination_untouched(&dest, &manifest).await;
}

#[tokio::test]
async fn backup_rejects_castle_records_without_a_zone_head() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY).expect("source");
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
    let dest = MemoryAdapter::new(REPOSITORY).expect("destination");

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
    let dest = MemoryAdapter::new(context.repository_did).expect("destination");

    let result = backup_vault(source, &dest, &context, limits).await;

    assert!(matches!(result, Err(StorageError::NotFound)), "{result:?}");
    assert_destination_untouched(&dest, &manifest).await;
}

#[tokio::test]
async fn backup_rejects_a_singleton_record_at_a_non_self_key() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY).expect("source");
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
    let dest = MemoryAdapter::new(REPOSITORY).expect("destination");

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
    let source = MemoryAdapter::new(REPOSITORY).expect("source");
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
    let dest = MemoryAdapter::new(REPOSITORY).expect("destination");

    let result = backup_vault(&source, &dest, &context, limits).await;

    assert!(matches!(result, Err(StorageError::Castle(_))), "{result:?}");
    assert_destination_untouched(&dest, &manifest).await;
}

#[tokio::test]
async fn restore_rejects_a_populated_castle_zone_without_samples() {
    let fixture = fixture().await;
    let source = MemoryAdapter::new(REPOSITORY).expect("source");
    seeded_source(&fixture, &source).await;
    let backup = MemoryAdapter::new(REPOSITORY).expect("backup");
    let manifest = backup_vault(
        &source,
        &backup,
        &transfer(&fixture.pin),
        &BackupLimits::DEFAULT,
    )
    .await
    .expect("backup");

    let dest = MemoryAdapter::new(REPOSITORY).expect("dest");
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

    let dest = MemoryAdapter::new(REPOSITORY).expect("dest");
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
