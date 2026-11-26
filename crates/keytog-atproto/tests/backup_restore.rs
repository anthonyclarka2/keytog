//! Backup, restore, and sync integration over in-memory replicas.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use keytog_atproto::{
    CastleLoadLimits, CastleRepository, CastleRestoreVerify, FileCastleHeadStore, MemoryAdapter,
    RestoreVerifyContext, StorageAdapter, TransferVerifyContext, backup_vault, restore_vault,
    sync_replica, verify_backup,
};
use keytog_core::backup::{BackupLimits, BackupManifest};
use keytog_core::castle::{
    CastleDevice, CastleHead, CastleId, CastleMember, CastlePayloadHeader, Cenvelope, Citem,
    DeviceEnvelope, DeviceSigningKey, DeviceWrapKey, Puk,
};
use keytog_core::container::{ObjectContext, ObjectId, VaultId, ZoneId, seal_object};
use keytog_core::keys::{EpochKey, ObjectDek};
use keytog_core::town::{
    PublisherDelegation, PublisherSigningKey, TakSigningKey, TownHead, TownManifest, TownTrustPin,
};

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
        }),
        keep: None,
    };
    let report = restore_vault(&backup, &dest, &manifest, &context, &BackupLimits::DEFAULT)
        .await
        .expect("restore");
    assert_eq!(report.records_restored, manifest.records.len());
    assert_eq!(report.blobs_restored, manifest.blobs.len());
    assert_eq!(report.verified_samples.len(), 1);
    assert_eq!(report.verified_samples[0].rkey, sample_rkey);
    assert_eq!(report.verified_samples[0].zone, ZoneId::Castle);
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
