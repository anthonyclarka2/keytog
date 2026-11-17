//! Castle repository integration tests over `MemoryAdapter` and the file
//! checkpoint.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use keytog_atproto::{
    CastleHeadStore, CastleLoadLimits, CastleRepository, CastleUpdate, FileCastleHeadStore,
    HostileMutation, HostilePdsAdapter, MemoryAdapter, StorageAdapter, StorageError,
};
use keytog_core::castle::{
    CASTLE_BLOB_MIME, CastleCheckpointStatus, CastleDevice, CastleError, CastleHead, CastleId,
    CastleMember, CastleRotationParams, Cenvelope, Citem, DeviceEnvelope, DeviceSigningKey,
    DeviceWrapKey, Grant, Puk,
};
use keytog_core::container::VaultId;
use keytog_core::keys::{EpochKey, ObjectDek};
use keytog_core::town::{TakSigningKey, TownTrustPin};
use keytog_core::wire::BlobRef;

const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";
static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!(
            "keytog-castle-repo-{}-{}",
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
    head: CastleHead,
    principal: CastleMember,
    puk: Puk,
    signing: DeviceSigningKey,
    device: CastleDevice,
    epoch_key: EpochKey,
    cenvelopes: Vec<Cenvelope>,
    device_envelopes: Vec<DeviceEnvelope>,
}

fn fixture() -> Fixture {
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
    let pin = TownTrustPin::new(REPOSITORY, VaultId::new([0x11; 16]), &tak.did_key()).expect("pin");
    let puk = Puk::from_seed(&[2u8; 32]);
    let principal = CastleMember::new(
        CastleId::from_bytes([1u8; 16]),
        CastleId::from_bytes([2u8; 16]),
        &puk.public_key(),
        1,
        1,
    );
    let signing = DeviceSigningKey::from_seed(&[3u8; 32]).expect("signing");
    let wrapping = DeviceWrapKey::from_seed(&[103u8; 32]);
    let device = CastleDevice::new(
        CastleId::from_bytes([3u8; 16]),
        principal.member_id(),
        &signing.public_key(),
        &wrapping.public_key(),
        1,
    );
    let head =
        CastleHead::genesis(&pin, &tak, principal.clone(), vec![device.clone()]).expect("genesis");
    let epoch_key = EpochKey::from_bytes(1, [0x30; 32]);
    let verified = head.verified(&pin).expect("head");
    let cenvelopes = vec![
        Cenvelope::seal(&pin, &verified, &signing, principal.member_id(), &epoch_key)
            .expect("cenvelope"),
    ];
    let device_envelopes = vec![
        DeviceEnvelope::seal(&pin, &verified, &signing, device.device_id(), &puk)
            .expect("device envelope"),
    ];
    Fixture {
        pin,
        tak,
        head,
        principal,
        puk,
        signing,
        device,
        epoch_key,
        cenvelopes,
        device_envelopes,
    }
}

fn blob(byte: u8) -> BlobRef {
    let bytes = vec![byte; 1_048_576];
    BlobRef {
        cid: atproto_dasl::compute_raw_cid(&bytes).to_string(),
        mime_type: CASTLE_BLOB_MIME.to_string(),
        size: 1_048_576,
    }
}

struct FailStore;

#[async_trait]
impl CastleHeadStore for FailStore {
    async fn append(&self, _head: &keytog_atproto::StoredCastleHead) -> Result<(), StorageError> {
        Err(StorageError::Config("checkpoint unavailable"))
    }

    async fn latest(
        &self,
        _vault_id: &str,
    ) -> Result<Option<keytog_atproto::StoredCastleHead>, StorageError> {
        Ok(None)
    }
}

async fn initialized(fixture: &Fixture) -> (MemoryAdapter, FileCastleHeadStore, TestDir) {
    let dir = TestDir::new();
    let path = dir.0.join("castle-heads.jsonl");
    let store = FileCastleHeadStore::open(&path, &fixture.pin)
        .await
        .expect("checkpoint");
    let adapter = MemoryAdapter::new(REPOSITORY).expect("memory");
    CastleRepository::initialize(
        &adapter,
        &fixture.pin,
        &store,
        &fixture.head,
        &fixture.cenvelopes,
        &fixture.device_envelopes,
        &[],
    )
    .await
    .expect("initialize");
    (adapter, store, dir)
}

#[tokio::test]
async fn initialization_and_reopen_establish_the_baseline() {
    let fixture = fixture();
    let (adapter, store, _dir) = initialized(&fixture).await;
    let limits = CastleLoadLimits::default();

    let first = CastleRepository::load_state(&adapter, &fixture.pin, &store, &limits)
        .await
        .expect("first load");
    assert_eq!(first.checkpoint(), CastleCheckpointStatus::Current);
    assert!(first.rollback_checked());
    assert_eq!(first.head().head_seq(), 1);

    let second = CastleRepository::load_state(&adapter, &fixture.pin, &store, &limits)
        .await
        .expect("second load");
    assert_eq!(second.checkpoint(), CastleCheckpointStatus::Current);
    assert!(second.rollback_checked());
    assert_eq!(
        CastleRepository::load_head(&adapter, &fixture.pin, &limits)
            .await
            .expect("head")
            .expect("present")
            .head_seq(),
        1
    );
}

#[tokio::test]
async fn checkpoint_failure_after_head_creation_leaves_it_visible() {
    let fixture = fixture();
    let adapter = MemoryAdapter::new(REPOSITORY).expect("memory");
    assert!(
        CastleRepository::initialize(
            &adapter,
            &fixture.pin,
            &FailStore,
            &fixture.head,
            &fixture.cenvelopes,
            &fixture.device_envelopes,
            &[],
        )
        .await
        .is_err()
    );
    assert!(
        CastleRepository::load_head(&adapter, &fixture.pin, &CastleLoadLimits::default())
            .await
            .expect("head")
            .is_some()
    );

    let dir = TestDir::new();
    let store = FileCastleHeadStore::open(&dir.0.join("heads.jsonl"), &fixture.pin)
        .await
        .expect("store");
    let state =
        CastleRepository::load_state(&adapter, &fixture.pin, &store, &CastleLoadLimits::default())
            .await
            .expect("baseline");
    assert_eq!(state.checkpoint(), CastleCheckpointStatus::NoCheckpoint);
    assert!(!state.rollback_checked());
}

#[tokio::test]
async fn stale_envelope_is_rejected_by_the_repository() {
    let fixture = fixture();
    let (adapter, store, _dir) = initialized(&fixture).await;
    let hostile = HostilePdsAdapter::new(
        adapter,
        HostileMutation::StaleCastleEnvelope {
            collection: "dev.keytog.cenvelope".to_string(),
            rkey: fixture.cenvelopes[0].rkey().to_text(),
            puk_id: CastleId::from_bytes([0xEE; 16]).to_text(),
            puk_generation: 1,
        },
    );
    assert!(matches!(
        CastleRepository::load_state(&hostile, &fixture.pin, &store, &CastleLoadLimits::default())
            .await,
        Err(StorageError::Castle(_))
    ));
}

#[tokio::test]
async fn updated_head_is_cas_committed_and_checkpointed() {
    let fixture = fixture();
    let (adapter, store, _dir) = initialized(&fixture).await;
    let limits = CastleLoadLimits::default();
    let checked_state = CastleRepository::load_state(&adapter, &fixture.pin, &store, &limits)
        .await
        .expect("checked");
    let checked = checked_state.require_checked().expect("checked state");
    let old_head = checked.head().verified(&fixture.pin).expect("head");
    let next_key = EpochKey::from_bytes(2, [0x31; 32]);
    let plan = old_head
        .rotate_epoch(CastleRotationParams {
            trust_pin: &fixture.pin,
            tak: &fixture.tak,
            principal_signer: &fixture.signing,
            current_epoch_key: &fixture.epoch_key,
            next_epoch_key: &next_key,
        })
        .expect("rotation");
    CastleRepository::update_head(
        &adapter,
        &fixture.pin,
        &store,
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
    .expect("update");

    let loaded = CastleRepository::load_state(&adapter, &fixture.pin, &store, &limits)
        .await
        .expect("load");
    assert_eq!(loaded.head().epoch(), 2);
    assert_eq!(loaded.checkpoint(), CastleCheckpointStatus::Current);
    assert!(loaded.rollback_checked());

    // A second update based on the stale head writes fresh staged records and
    // then fails the head CAS.
    let other_key = EpochKey::from_bytes(2, [0x32; 32]);
    let stale_plan = old_head
        .rotate_epoch(CastleRotationParams {
            trust_pin: &fixture.pin,
            tak: &fixture.tak,
            principal_signer: &fixture.signing,
            current_epoch_key: &fixture.epoch_key,
            next_epoch_key: &other_key,
        })
        .expect("stale rotation");
    assert!(matches!(
        CastleRepository::update_head(
            &adapter,
            &fixture.pin,
            &store,
            &checked,
            CastleUpdate {
                head: stale_plan.head(),
                cenvelopes: stale_plan.cenvelopes(),
                device_envelopes: &[],
                rotations: &[],
                epoch_links: std::slice::from_ref(stale_plan.epoch_link()),
            },
        )
        .await,
        Err(StorageError::Conflict)
    ));
    assert_eq!(
        CastleRepository::load_head(&adapter, &fixture.pin, &limits)
            .await
            .expect("head")
            .expect("present")
            .epoch(),
        2
    );
}

#[tokio::test]
async fn mutations_require_a_checked_state() {
    let fixture = fixture();
    let adapter = MemoryAdapter::new(REPOSITORY).expect("memory");
    CastleRepository::initialize(
        &adapter,
        &fixture.pin,
        &FailStore,
        &fixture.head,
        &fixture.cenvelopes,
        &fixture.device_envelopes,
        &[],
    )
    .await
    .expect_err("checkpoint failure");
    let dir = TestDir::new();
    let store = FileCastleHeadStore::open(&dir.0.join("heads.jsonl"), &fixture.pin)
        .await
        .expect("store");
    let limits = CastleLoadLimits::default();
    let unchecked = CastleRepository::load_state(&adapter, &fixture.pin, &store, &limits)
        .await
        .expect("baseline");
    assert!(unchecked.require_checked().is_err());
    let item = Citem::seal(
        &fixture.pin,
        &fixture.head.verified(&fixture.pin).expect("head"),
        &fixture.signing,
        CastleId::from_bytes([0x77; 16]),
        &fixture.epoch_key,
        &ObjectDek::from_bytes([7u8; 32]),
        vec![blob(1)],
    )
    .expect("item");
    let checked_state = CastleRepository::load_state(&adapter, &fixture.pin, &store, &limits)
        .await
        .expect("checked");
    let checked = checked_state.require_checked().expect("checked state");
    adapter
        .upload_blob(&vec![1u8; 1_048_576], CASTLE_BLOB_MIME)
        .await
        .expect("upload blob");
    let created = CastleRepository::append_item(&adapter, &fixture.pin, &checked, &item)
        .await
        .expect("append item");
    assert!(
        adapter
            .get_record("dev.keytog.citem", &item.rkey().to_text())
            .await
            .expect("get")
            .is_some()
    );
    assert!(created.uri.ends_with(&item.rkey().to_text()));

    let mousehole = Citem::seal_mousehole(
        &fixture.pin,
        &fixture.head.verified(&fixture.pin).expect("head"),
        &fixture.signing,
        CastleId::from_bytes([0x88; 16]),
        vec![blob(2)],
    )
    .expect("mousehole");
    let grant = Grant::seal(
        &fixture.pin,
        &fixture.head.verified(&fixture.pin).expect("head"),
        &fixture.signing,
        &mousehole,
        fixture.principal.member_id(),
        &ObjectDek::from_bytes([9u8; 32]),
    )
    .expect("grant");
    CastleRepository::append_grant(&adapter, &fixture.pin, &checked, &mousehole, &grant)
        .await
        .expect("append grant");
}

#[tokio::test]
async fn resource_limits_are_enforced() {
    let fixture = fixture();
    let (adapter, store, _dir) = initialized(&fixture).await;
    let limits = CastleLoadLimits {
        max_head_bytes: 1,
        ..CastleLoadLimits::default()
    };
    assert!(matches!(
        CastleRepository::load_head(&adapter, &fixture.pin, &limits).await,
        Err(StorageError::ResourceLimit)
    ));
    assert!(
        CastleRepository::load_state(&adapter, &fixture.pin, &store, &limits)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn unhealthy_initialization_writes_no_head() {
    let fixture = fixture();
    let adapter = MemoryAdapter::new(REPOSITORY).expect("memory");
    let dir = TestDir::new();
    let store = FileCastleHeadStore::open(&dir.0.join("heads.jsonl"), &fixture.pin)
        .await
        .expect("store");
    assert!(
        CastleRepository::initialize(
            &adapter,
            &fixture.pin,
            &store,
            &fixture.head,
            &fixture.cenvelopes,
            &[],
            &[],
        )
        .await
        .is_err()
    );
    assert!(
        CastleRepository::load_head(&adapter, &fixture.pin, &CastleLoadLimits::default())
            .await
            .expect("head")
            .is_none()
    );
}

#[tokio::test]
async fn gap_is_unchecked_and_does_not_advance_the_checkpoint() {
    let fixture = fixture();
    let (adapter, store, _dir) = initialized(&fixture).await;
    let limits = CastleLoadLimits::default();
    let head1 = fixture.head.verified(&fixture.pin).expect("head1");

    let puk2 = Puk::from_seed(&[4u8; 32]);
    let member2 = CastleMember::new(
        CastleId::from_bytes([4u8; 16]),
        CastleId::from_bytes([5u8; 16]),
        &puk2.public_key(),
        1,
        2,
    );
    let signing2 = DeviceSigningKey::from_seed(&[6u8; 32]).expect("signing2");
    let device2 = CastleDevice::new(
        CastleId::from_bytes([6u8; 16]),
        member2.member_id(),
        &signing2.public_key(),
        &DeviceWrapKey::from_seed(&[106u8; 32]).public_key(),
        2,
    );
    let head2 = fixture
        .head
        .add_member(
            &fixture.pin,
            &fixture.tak,
            member2.clone(),
            vec![device2.clone()],
        )
        .expect("head2");

    let puk3 = Puk::from_seed(&[7u8; 32]);
    let member3 = CastleMember::new(
        CastleId::from_bytes([7u8; 16]),
        CastleId::from_bytes([8u8; 16]),
        &puk3.public_key(),
        1,
        3,
    );
    let signing3 = DeviceSigningKey::from_seed(&[9u8; 32]).expect("signing3");
    let device3 = CastleDevice::new(
        CastleId::from_bytes([9u8; 16]),
        member3.member_id(),
        &signing3.public_key(),
        &DeviceWrapKey::from_seed(&[109u8; 32]).public_key(),
        3,
    );
    let head3 = head2
        .add_member(
            &fixture.pin,
            &fixture.tak,
            member3.clone(),
            vec![device3.clone()],
        )
        .expect("head3");
    let head3_verified = head3.verified(&fixture.pin).expect("head3");

    for member in [&fixture.principal, &member2, &member3] {
        let envelope = Cenvelope::seal(
            &fixture.pin,
            &head3_verified,
            &fixture.signing,
            member.member_id(),
            &fixture.epoch_key,
        )
        .expect("cenvelope");
        adapter
            .create_record(
                "dev.keytog.cenvelope",
                &envelope.rkey().to_text(),
                &serde_json::to_value(&envelope).expect("json"),
            )
            .await
            .expect("create cenvelope");
    }
    for (device, signing, puk) in [
        (&fixture.device, &fixture.signing, &fixture.puk),
        (&device2, &signing2, &puk2),
        (&device3, &signing3, &puk3),
    ] {
        let envelope = DeviceEnvelope::seal(
            &fixture.pin,
            &head3_verified,
            signing,
            device.device_id(),
            puk,
        )
        .expect("device envelope");
        adapter
            .create_record(
                "dev.keytog.deviceEnvelope",
                &envelope.rkey().to_text(),
                &serde_json::to_value(&envelope).expect("json"),
            )
            .await
            .expect("create device envelope");
    }
    let head1_cid = head1.record_cid().expect("cid").to_string();
    adapter
        .put_record(
            "dev.keytog.castleHead",
            "self",
            &serde_json::to_value(&head3).expect("json"),
            Some(&head1_cid),
        )
        .await
        .expect("head gap");

    let state = CastleRepository::load_state(&adapter, &fixture.pin, &store, &limits)
        .await
        .expect("gap state");
    assert_eq!(state.checkpoint(), CastleCheckpointStatus::Gap);
    assert!(!state.rollback_checked());
    assert_eq!(state.head().head_seq(), 3);
    assert_eq!(
        store
            .latest(fixture.pin.vault_id_text())
            .await
            .expect("checkpoint")
            .expect("present")
            .head()
            .head_seq(),
        1
    );
    assert!(state.require_checked().is_err());
}

#[tokio::test]
async fn missing_envelope_and_relocated_head_fail_closed() {
    let fixture = fixture();
    let (adapter, store, _dir) = initialized(&fixture).await;
    let limits = CastleLoadLimits::default();
    let hostile = HostilePdsAdapter::new(
        adapter,
        HostileMutation::DeleteCastleRecord {
            collection: "dev.keytog.deviceEnvelope".to_string(),
            rkey: fixture.device_envelopes[0].rkey().to_text(),
        },
    );
    assert!(matches!(
        CastleRepository::load_state(&hostile, &fixture.pin, &store, &limits).await,
        Err(StorageError::Castle(_))
    ));

    let hostile = HostilePdsAdapter::new(
        MemoryAdapter::new(REPOSITORY).expect("memory"),
        HostileMutation::RelocateRkey {
            from: keytog_atproto::RecordPath::new("dev.keytog.castleHead", "self"),
            to: "other".to_string(),
        },
    );
    hostile
        .create_record(
            "dev.keytog.castleHead",
            "self",
            &serde_json::to_value(&fixture.head).expect("json"),
        )
        .await
        .expect("head");
    assert!(matches!(
        CastleRepository::load_head(&hostile, &fixture.pin, &limits).await,
        Err(StorageError::InvalidPath)
    ));
}

#[test]
fn audit_error_is_a_castle_error() {
    let error: StorageError = CastleError::MissingSignatures.into();
    assert!(matches!(error, StorageError::Castle(_)));
}

#[tokio::test]
async fn stale_checked_state_cannot_append_after_a_head_transition() {
    let fixture = fixture();
    let (adapter, store, _dir) = initialized(&fixture).await;
    let state =
        CastleRepository::load_state(&adapter, &fixture.pin, &store, &CastleLoadLimits::default())
            .await
            .expect("state");
    let checked = state.require_checked().expect("checked");
    let next_key = EpochKey::from_bytes(2, [0x31; 32]);
    let plan = fixture
        .head
        .verified(&fixture.pin)
        .expect("head")
        .rotate_epoch(CastleRotationParams {
            trust_pin: &fixture.pin,
            tak: &fixture.tak,
            principal_signer: &fixture.signing,
            current_epoch_key: &fixture.epoch_key,
            next_epoch_key: &next_key,
        })
        .expect("rotation");
    CastleRepository::update_head(
        &adapter,
        &fixture.pin,
        &store,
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
    .expect("head update");

    let stale_head = fixture.head.verified(&fixture.pin).expect("old head");
    let item = Citem::seal(
        &fixture.pin,
        &stale_head,
        &fixture.signing,
        CastleId::from_bytes([0x77; 16]),
        &fixture.epoch_key,
        &ObjectDek::from_bytes([7u8; 32]),
        vec![blob(1)],
    )
    .expect("item");
    adapter
        .upload_blob(&vec![1u8; 1_048_576], CASTLE_BLOB_MIME)
        .await
        .expect("blob");
    assert!(matches!(
        CastleRepository::append_item(&adapter, &fixture.pin, &checked, &item).await,
        Err(StorageError::Conflict)
    ));
}

#[tokio::test]
async fn update_head_rejects_a_missing_current_epoch_cenvelope() {
    let fixture = fixture();
    let (adapter, store, _dir) = initialized(&fixture).await;
    let state =
        CastleRepository::load_state(&adapter, &fixture.pin, &store, &CastleLoadLimits::default())
            .await
            .expect("state");
    let checked = state.require_checked().expect("checked");
    let next_key = EpochKey::from_bytes(2, [0x31; 32]);
    let plan = fixture
        .head
        .verified(&fixture.pin)
        .expect("head")
        .rotate_epoch(CastleRotationParams {
            trust_pin: &fixture.pin,
            tak: &fixture.tak,
            principal_signer: &fixture.signing,
            current_epoch_key: &fixture.epoch_key,
            next_epoch_key: &next_key,
        })
        .expect("rotation");
    assert!(
        CastleRepository::update_head(
            &adapter,
            &fixture.pin,
            &store,
            &checked,
            CastleUpdate {
                head: plan.head(),
                cenvelopes: &[],
                device_envelopes: &[],
                rotations: &[],
                epoch_links: std::slice::from_ref(plan.epoch_link()),
            },
        )
        .await
        .is_err()
    );
    let state =
        CastleRepository::load_state(&adapter, &fixture.pin, &store, &CastleLoadLimits::default())
            .await
            .expect("state after rejected update");
    assert_eq!(state.head().head_seq(), 1);
}
