//! Fixed-cadence session executor tests.

use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use keytog_atproto::{
    CastleExistingObject, CastleKeySource, CastleLoadLimits, CastleRealObject, CastleRepository,
    CastleSessionExecutor, FileCastleHeadStore, HostileMutation, HostilePdsAdapter,
    LocalReplicaAdapter, MemoryAdapter, SessionDelay, StorageAdapter, StorageError,
};
use keytog_core::castle::{
    CASTLE_BLOB_MIME, CastleCadence, CastleDevice, CastleHead, CastleId, CastleMember,
    CastlePayloadHeader, Cenvelope, Citem, DeviceEnvelope, DeviceSigningKey, DeviceWrapKey,
    JitterPolicy, Puk,
};
use keytog_core::container::{
    CHUNK_PLAINTEXT_LEN, FIRST_CHUNK_PAYLOAD_LEN, ObjectContext, ObjectId, VaultId, ZoneId,
    seal_object_with_min_padding,
};
use keytog_core::keys::{EpochKey, ObjectDek};
use keytog_core::town::{TakSigningKey, TownTrustPin};
use keytog_core::wire::BlobRef;

const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";
static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!(
            "keytog-castle-session-{}-{}",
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

#[derive(Default)]
struct RecordingDelay(Mutex<Vec<u64>>);

impl RecordingDelay {
    fn delays(&self) -> Vec<u64> {
        self.0
            .lock()
            .map(|delays| delays.clone())
            .unwrap_or_default()
    }
}

#[async_trait]
impl SessionDelay for RecordingDelay {
    async fn delay(&self, milliseconds: u64) {
        if let Ok(mut delays) = self.0.lock() {
            delays.push(milliseconds);
        }
    }
}

struct Fixture {
    pin: TownTrustPin,
    head: CastleHead,
    principal: CastleMember,
    puk: Puk,
    signing: DeviceSigningKey,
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
    let device = CastleDevice::new(
        CastleId::from_bytes([3u8; 16]),
        principal.member_id(),
        &signing.public_key(),
        &DeviceWrapKey::from_seed(&[103u8; 32]).public_key(),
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
        head,
        principal,
        puk,
        signing,
        epoch_key,
        cenvelopes,
        device_envelopes,
    }
}

async fn setup(fixture: &Fixture) -> (MemoryAdapter, FileCastleHeadStore, TestDir) {
    let dir = TestDir::new();
    let store = FileCastleHeadStore::open(&dir.0.join("heads.jsonl"), &fixture.pin)
        .await
        .expect("store");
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

fn context(fixture: &Fixture, object_id: CastleId, epoch: u64) -> ObjectContext {
    ObjectContext {
        vault_id: fixture.pin.vault_id(),
        zone_id: ZoneId::Castle,
        epoch,
        object_id: ObjectId::new(*object_id.as_bytes()),
    }
}

fn payload(chunks: u32) -> Vec<u8> {
    let first = FIRST_CHUNK_PAYLOAD_LEN;
    let len = match chunks {
        1 => 64,
        2 => first + CHUNK_PLAINTEXT_LEN / 2,
        4 => first + CHUNK_PLAINTEXT_LEN + CHUNK_PLAINTEXT_LEN / 2,
        _ => first,
    };
    let mut header = CastlePayloadHeader::from_unix(1_700_000_000, "file").expect("header");
    header.name = Some("session-object".to_string());
    header
        .encode_with_content(&vec![0x42; len])
        .expect("payload")
}

async fn upload(
    adapter: &impl keytog_atproto::StorageAdapter,
    plaintext: &[u8],
    dek: &ObjectDek,
    context: &ObjectContext,
    padded: u32,
) -> Vec<BlobRef> {
    let sealed = seal_object_with_min_padding(plaintext, dek, context, padded).expect("seal");
    let mut blobs = Vec::new();
    for chunk in sealed.chunks() {
        blobs.push(
            adapter
                .upload_blob(chunk, CASTLE_BLOB_MIME)
                .await
                .expect("upload"),
        );
    }
    blobs
}

#[tokio::test]
async fn session_sends_exactly_the_planned_uploads_and_records() {
    let fixture = fixture();
    let (adapter, store, _dir) = setup(&fixture).await;
    let state =
        CastleRepository::load_state(&adapter, &fixture.pin, &store, &CastleLoadLimits::default())
            .await
            .expect("state");
    let checked = state.require_checked().expect("checked");
    let head = fixture.head.verified(&fixture.pin).expect("head");

    let existing_id = CastleId::from_bytes([0x90; 16]);
    let existing_dek = ObjectDek::from_bytes([0x40; 32]);
    let existing_plaintext = payload(4);
    let existing_blobs = upload(
        &adapter,
        &existing_plaintext,
        &existing_dek,
        &context(&fixture, existing_id, 1),
        4,
    )
    .await;
    let existing = Citem::seal(
        &fixture.pin,
        &head,
        &fixture.signing,
        existing_id,
        &fixture.epoch_key,
        &existing_dek,
        existing_blobs,
    )
    .expect("existing item");
    CastleRepository::append_item(&adapter, &fixture.pin, &checked, &existing)
        .await
        .expect("append existing");
    let existing_record = adapter
        .get_record("dev.keytog.citem", &existing.rkey().to_text())
        .await
        .expect("get")
        .expect("present");

    let cadence =
        CastleCadence::new(12, 2, 2, JitterPolicy::new(1, 3).expect("jitter")).expect("cadence");
    let plan = cadence.plan_session(&[2], &[4]).expect("plan");
    let delay = RecordingDelay::default();
    let executor = CastleSessionExecutor::new(&delay);
    let real_id = CastleId::from_bytes([0x91; 16]);
    let real_dek = ObjectDek::from_bytes([0x41; 32]);
    let real_plaintext = payload(2);
    let outcome = executor
        .execute(
            &adapter,
            &fixture.pin,
            &checked,
            &plan,
            cadence.jitter(),
            &fixture.epoch_key,
            &[CastleRealObject {
                object_id: real_id,
                plaintext: &real_plaintext,
                dek: &real_dek,
                signer: &fixture.signing,
            }],
            &[CastleExistingObject {
                item: &existing,
                cid: &existing_record.cid,
                plaintext: &existing_plaintext,
                dek: &existing_dek,
                epoch_key: &fixture.epoch_key,
                signer: &fixture.signing,
            }],
        )
        .await
        .expect("session");
    assert_eq!(outcome.uploads(), 12);
    assert_eq!(outcome.records(), 2);
    assert_eq!(outcome.items().len(), 2);
    let delays = delay.delays();
    assert_eq!(delays.len(), 14);
    assert!(delays.iter().all(|delay| (1..=3).contains(delay)));

    let items =
        CastleRepository::list_items(&adapter, &fixture.pin, &state, &CastleLoadLimits::default())
            .await
            .expect("list");
    assert_eq!(items.len(), 2);
    let updated = items
        .iter()
        .find(|item| item.item().rkey() == existing.rkey())
        .expect("existing item");
    assert_ne!(updated.cid(), existing_record.cid);
    assert_eq!(updated.item().object_id(), existing_id);
    assert_eq!(updated.item().epoch(), 1);
    CastleRepository::load_object(
        &adapter,
        &fixture.pin,
        &state,
        &updated.item().rkey().to_text(),
        &CastleKeySource {
            epoch_key: &fixture.epoch_key,
            member_id: fixture.principal.member_id(),
            puk: &fixture.puk,
        },
        &CastleLoadLimits::default(),
    )
    .await
    .expect("load rewritten object");
}

#[tokio::test]
async fn session_writes_no_item_when_every_attempt_is_non_generic() {
    let fixture = fixture();
    let (adapter, store, _dir) = setup(&fixture).await;
    let state =
        CastleRepository::load_state(&adapter, &fixture.pin, &store, &CastleLoadLimits::default())
            .await
            .expect("state");
    let checked = state.require_checked().expect("checked");
    let hostile = HostilePdsAdapter::new(
        adapter,
        HostileMutation::MimeOverride {
            mime_type: "video/mp2t".to_string(),
        },
    );
    let cadence =
        CastleCadence::new(2, 1, 2, JitterPolicy::new(0, 0).expect("jitter")).expect("cadence");
    let plan = cadence.plan_session(&[1], &[]).expect("plan");
    let delay = RecordingDelay::default();
    let executor = CastleSessionExecutor::new(&delay);
    let object_id = CastleId::from_bytes([0x92; 16]);
    let dek = ObjectDek::from_bytes([0x42; 32]);
    let plaintext = payload(1);
    assert!(matches!(
        executor
            .execute(
                &hostile,
                &fixture.pin,
                &checked,
                &plan,
                cadence.jitter(),
                &fixture.epoch_key,
                &[CastleRealObject {
                    object_id,
                    plaintext: &plaintext,
                    dek: &dek,
                    signer: &fixture.signing,
                }],
                &[],
            )
            .await,
        Err(StorageError::MimeNotGeneric)
    ));
    assert!(
        hostile
            .list_records("dev.keytog.citem", None, 10)
            .await
            .expect("list")
            .records
            .is_empty()
    );
}

#[tokio::test]
async fn session_rejects_objects_that_do_not_match_the_plan() {
    let fixture = fixture();
    let (adapter, store, _dir) = setup(&fixture).await;
    let state =
        CastleRepository::load_state(&adapter, &fixture.pin, &store, &CastleLoadLimits::default())
            .await
            .expect("state");
    let checked = state.require_checked().expect("checked");
    let cadence = CastleCadence::new(1, 1, 1, JitterPolicy::default()).expect("cadence");
    let plan = cadence.plan_session(&[1], &[]).expect("plan");
    let delay = RecordingDelay::default();
    assert!(matches!(
        CastleSessionExecutor::new(&delay)
            .execute(
                &adapter,
                &fixture.pin,
                &checked,
                &plan,
                cadence.jitter(),
                &fixture.epoch_key,
                &[],
                &[],
            )
            .await,
        Err(StorageError::CadenceUnsatisfiable)
    ));
}

#[tokio::test]
async fn local_replica_round_trips_a_castle_object() {
    let fixture = fixture();
    let dir = TestDir::new();
    let replica = LocalReplicaAdapter::open(&dir.0, REPOSITORY, fixture.pin.vault_id_text())
        .await
        .expect("replica");
    let store = FileCastleHeadStore::open(&dir.0.join("heads.jsonl"), &fixture.pin)
        .await
        .expect("store");
    CastleRepository::initialize(
        &replica,
        &fixture.pin,
        &store,
        &fixture.head,
        &fixture.cenvelopes,
        &fixture.device_envelopes,
        &[],
    )
    .await
    .expect("initialize");
    let state =
        CastleRepository::load_state(&replica, &fixture.pin, &store, &CastleLoadLimits::default())
            .await
            .expect("state");
    let checked = state.require_checked().expect("checked");
    let object_id = CastleId::from_bytes([0x93; 16]);
    let dek = ObjectDek::from_bytes([0x43; 32]);
    let plaintext = payload(1);
    let blobs = upload(
        &replica,
        &plaintext,
        &dek,
        &context(&fixture, object_id, 1),
        1,
    )
    .await;
    let item = Citem::seal(
        &fixture.pin,
        &fixture.head.verified(&fixture.pin).expect("head"),
        &fixture.signing,
        object_id,
        &fixture.epoch_key,
        &dek,
        blobs,
    )
    .expect("item");
    CastleRepository::append_item(&replica, &fixture.pin, &checked, &item)
        .await
        .expect("append");
    let object = CastleRepository::load_object(
        &replica,
        &fixture.pin,
        &state,
        &item.rkey().to_text(),
        &CastleKeySource {
            epoch_key: &fixture.epoch_key,
            member_id: fixture.principal.member_id(),
            puk: &fixture.puk,
        },
        &CastleLoadLimits::default(),
    )
    .await
    .expect("load");
    assert_eq!(object.content(), &vec![0x42; 64]);
}
