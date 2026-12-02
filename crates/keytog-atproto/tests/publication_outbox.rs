//! End-to-end tests for the durable P1–P8 publication outbox (`SM-49`).

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use keytog_atproto::{
    AuthorizationEvaluator, CastleGrantAuthorizationEvaluator, CastleLoadLimits, CastleRepository,
    CastleUpdate, FileCastleHeadStore, FilePublicationOutbox, MemoryAdapter,
    MemoryPublicationOutbox, PublicationExecutor, PublicationOutboxStore, RecordPage, RecordRef,
    RecordWrite, StorageAdapter, StorageError, StoreRevision, StoredRecord,
};
use keytog_core::castle::{
    CASTLE_BLOB_MIME, CastleDevice, CastleHead, CastleId, CastleMember, CastleRotationParams,
    Cenvelope, Citem, DeviceEnvelope, DeviceSigningKey, DeviceWrapKey, Grant, Puk,
};
use keytog_core::container::VaultId;
use keytog_core::keys::{EpochKey, ObjectDek};
use keytog_core::publication::{
    AuthorizationCheckResult, AuthorizationSnapshot, EvidenceItem, ExposureStatus,
    PreparedPublication, PublicationError, PublicationFact, PublicationRecord, PublicationState,
    StopReason,
};
use keytog_core::town::{TakSigningKey, TownTrustPin};
use keytog_core::wire::BlobRef;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;

const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";
static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!(
            "keytog-pub-outbox-{}-{}",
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

#[derive(Clone, Debug)]
enum CreateFault {
    Pass,
    DropAckAfterWrite,
    FailBeforeWrite,
    WrongCidAck(String),
}

struct FaultyAdapter {
    inner: MemoryAdapter,
    create_faults: Mutex<VecDeque<CreateFault>>,
    tamper_readback: Mutex<Option<(String, String, Value)>>,
}

impl FaultyAdapter {
    fn new(repo_did: &str) -> Self {
        Self {
            inner: MemoryAdapter::new(repo_did).expect("memory adapter"),
            create_faults: Mutex::new(VecDeque::new()),
            tamper_readback: Mutex::new(None),
        }
    }

    fn push_fault(&self, fault: CreateFault) {
        self.create_faults.lock().expect("lock").push_back(fault);
    }

    fn set_tamper_readback(&self, collection: &str, rkey: &str, value: Value) {
        *self.tamper_readback.lock().expect("lock") =
            Some((collection.to_string(), rkey.to_string(), value));
    }
}

#[async_trait]
impl StorageAdapter for FaultyAdapter {
    fn repository_did(&self) -> Option<&str> {
        Some(self.inner.repository_did())
    }

    async fn get_record(
        &self,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<StoredRecord>, StorageError> {
        let mut res = self.inner.get_record(collection, rkey).await?;
        if let Some((tc, tr, tv)) = self.tamper_readback.lock().expect("lock").clone()
            && tc == collection
            && tr == rkey
            && let Some(ref mut rec) = res
        {
            rec.value = tv;
        }
        Ok(res)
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
        let fault = self.create_faults.lock().expect("lock").pop_front();
        match fault {
            Some(CreateFault::FailBeforeWrite) => Err(StorageError::Http),
            Some(CreateFault::DropAckAfterWrite) => {
                let _ = self.inner.create_record(collection, rkey, value).await?;
                Err(StorageError::Http)
            }
            Some(CreateFault::WrongCidAck(cid)) => {
                let mut written = self.inner.create_record(collection, rkey, value).await?;
                written.cid = cid;
                Ok(written)
            }
            Some(CreateFault::Pass) | None => {
                self.inner.create_record(collection, rkey, value).await
            }
        }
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

    async fn apply_writes(&self, writes: &[RecordWrite]) -> Result<(), StorageError> {
        self.inner.apply_writes(writes).await
    }

    async fn repo_revision(&self) -> Result<Option<StoreRevision>, StorageError> {
        self.inner.repo_revision().await
    }

    async fn apply_writes_at(
        &self,
        expected_revision: Option<&StoreRevision>,
        writes: &[RecordWrite],
    ) -> Result<(), StorageError> {
        self.inner.apply_writes_at(expected_revision, writes).await
    }
}

struct StaticAuth(AuthorizationCheckResult);

#[async_trait]
impl AuthorizationEvaluator for StaticAuth {
    async fn evaluate(
        &self,
        _prepared: &PreparedPublication,
    ) -> Result<AuthorizationCheckResult, StorageError> {
        Ok(self.0.clone())
    }
}

fn sample_prepared(with_two_evidence: bool) -> PreparedPublication {
    let ev1 = EvidenceItem::record(
        "dev.keytog.citem",
        "ev-1",
        json!({ "$type": "dev.keytog.citem", "n": 1 }),
    )
    .expect("ev1");
    let evidence = if with_two_evidence {
        let ev2 = EvidenceItem::record(
            "dev.keytog.citem",
            "ev-2",
            json!({ "$type": "dev.keytog.citem", "n": 2 }),
        )
        .expect("ev2");
        vec![ev1, ev2]
    } else {
        vec![ev1]
    };
    let digest = AuthorizationSnapshot::compute_digest("keytog/test/v1", &["vault-1", "head-1"]);
    let auth = AuthorizationSnapshot::new("vault-1", "head-1", digest).expect("auth");
    PreparedPublication::new(
        REPOSITORY,
        "dev.keytog.castleGrant",
        "grant-1",
        json!({ "$type": "dev.keytog.castleGrant", "grant": 1 }),
        evidence,
        auth,
    )
    .expect("prepared")
}

#[tokio::test]
async fn drop_ack_after_write_reloads_outcome_unknown_and_reconciles_to_acknowledged() {
    let dir = TestDir::new();
    let outbox_path = dir.0.join("outbox.jsonl");
    let adapter = FaultyAdapter::new(REPOSITORY);
    adapter.push_fault(CreateFault::Pass);
    adapter.push_fault(CreateFault::DropAckAfterWrite);

    let prepared = sample_prepared(false);
    let id = prepared.issuance_id().to_string();
    let auth = StaticAuth(AuthorizationCheckResult::Ready(
        prepared.authorization().clone(),
    ));

    {
        let store = FilePublicationOutbox::open(&outbox_path)
            .await
            .expect("open outbox");
        let exec = PublicationExecutor::new(&adapter, &store);
        exec.prepare(prepared).await.expect("P1 prepare");
        exec.upload_evidence(&id).await.expect("P2 evidence");
        let rec = exec.submit(&id, &auth).await.expect("P3 submit");
        assert_eq!(rec.state(), PublicationState::OutcomeUnknown);
        assert_eq!(rec.exposure(), ExposureStatus::Uncertain);
    }

    let store = FilePublicationOutbox::open(&outbox_path)
        .await
        .expect("reopen outbox");
    let reloaded = store.load(&id).await.expect("load").expect("present");
    assert_eq!(reloaded.state(), PublicationState::OutcomeUnknown);

    let exec = PublicationExecutor::new(&adapter, &store);
    let reconciled = exec.reconcile_readback(&id).await.expect("P4 readback");
    assert_eq!(reconciled.state(), PublicationState::Acknowledged);
    assert!(reconciled.ever_acknowledged());
    assert_eq!(reconciled.exposure(), ExposureStatus::Acknowledged);
}

#[tokio::test]
async fn fail_before_write_reconciles_absent_then_p5_retries_identical_bytes() {
    let dir = TestDir::new();
    let outbox_path = dir.0.join("outbox.jsonl");
    let adapter = FaultyAdapter::new(REPOSITORY);
    adapter.push_fault(CreateFault::Pass);
    adapter.push_fault(CreateFault::FailBeforeWrite);

    let prepared = sample_prepared(false);
    let id = prepared.issuance_id().to_string();
    let auth = StaticAuth(AuthorizationCheckResult::Ready(
        prepared.authorization().clone(),
    ));

    let store = FilePublicationOutbox::open(&outbox_path)
        .await
        .expect("open");
    let exec = PublicationExecutor::new(&adapter, &store);
    exec.prepare(prepared).await.expect("prepare");
    exec.upload_evidence(&id).await.expect("evidence");

    let rec = exec.submit(&id, &auth).await.expect("submit");
    assert_eq!(rec.state(), PublicationState::OutcomeUnknown);

    let reconciled = exec.reconcile_readback(&id).await.expect("readback");
    assert_eq!(reconciled.state(), PublicationState::OutcomeUnknown);
    assert_eq!(reconciled.exposure(), ExposureStatus::Uncertain);

    let retried = exec.submit(&id, &auth).await.expect("P5 retry");
    assert_eq!(retried.state(), PublicationState::Acknowledged);
    assert_eq!(retried.submission_attempts(), 2);
}

#[tokio::test]
async fn integrity_mismatch_on_ack_or_readback_stops_publication() {
    let adapter = FaultyAdapter::new(REPOSITORY);
    adapter.push_fault(CreateFault::Pass);
    adapter.push_fault(CreateFault::WrongCidAck("bafyreihwrong".to_string()));
    let store = MemoryPublicationOutbox::new();
    let exec = PublicationExecutor::new(&adapter, &store);

    let prepared = sample_prepared(false);
    let id = prepared.issuance_id().to_string();
    let auth = StaticAuth(AuthorizationCheckResult::Ready(
        prepared.authorization().clone(),
    ));
    exec.prepare(prepared).await.expect("prepare");
    exec.upload_evidence(&id).await.expect("evidence");
    let rec = exec.submit(&id, &auth).await.expect("submit");
    assert_eq!(rec.state(), PublicationState::Stopped);
    assert_eq!(rec.stop_reason(), Some(StopReason::IntegrityMismatch));

    let err = exec
        .submit(&id, &auth)
        .await
        .expect_err("stopped refuses retry");
    assert!(matches!(
        err,
        StorageError::Publication(PublicationError::AlreadyStopped)
    ));

    let adapter2 = FaultyAdapter::new(REPOSITORY);
    adapter2.push_fault(CreateFault::Pass);
    adapter2.push_fault(CreateFault::DropAckAfterWrite);
    let store2 = MemoryPublicationOutbox::new();
    let exec2 = PublicationExecutor::new(&adapter2, &store2);
    let prepared2 = sample_prepared(false);
    let id2 = prepared2.issuance_id().to_string();
    let auth2 = StaticAuth(AuthorizationCheckResult::Ready(
        prepared2.authorization().clone(),
    ));
    exec2.prepare(prepared2).await.expect("prepare");
    exec2.upload_evidence(&id2).await.expect("evidence");
    exec2.submit(&id2, &auth2).await.expect("submit");
    adapter2.set_tamper_readback(
        "dev.keytog.castleGrant",
        "grant-1",
        json!({ "$type": "dev.keytog.castleGrant", "grant": 999 }),
    );
    let rec2 = exec2.reconcile_readback(&id2).await.expect("readback");
    assert_eq!(rec2.state(), PublicationState::Stopped);
    assert_eq!(rec2.stop_reason(), Some(StopReason::IntegrityMismatch));
}

#[tokio::test]
async fn p2_resumes_partial_evidence_and_p6_and_p8_enforce_rules() {
    let dir = TestDir::new();
    let outbox_path = dir.0.join("outbox.jsonl");
    let adapter = FaultyAdapter::new(REPOSITORY);
    adapter.push_fault(CreateFault::Pass);
    adapter.push_fault(CreateFault::FailBeforeWrite);

    let prepared = sample_prepared(true);
    let id = prepared.issuance_id().to_string();
    let auth = StaticAuth(AuthorizationCheckResult::Ready(
        prepared.authorization().clone(),
    ));

    {
        let store = FilePublicationOutbox::open(&outbox_path)
            .await
            .expect("open");
        let exec = PublicationExecutor::new(&adapter, &store);
        exec.prepare(prepared).await.expect("prepare");
        assert!(exec.upload_evidence(&id).await.is_err());

        let partial = store.load(&id).await.expect("load").expect("present");
        assert_eq!(partial.state(), PublicationState::Prepared);
        assert_eq!(partial.remaining_evidence().len(), 1);
    }

    let store = FilePublicationOutbox::open(&outbox_path)
        .await
        .expect("reopen");
    let exec = PublicationExecutor::new(&adapter, &store);
    let done_ev = exec.upload_evidence(&id).await.expect("resume P2");
    assert!(done_ev.all_evidence_published());

    assert!(matches!(
        exec.forward(&id, &auth).await,
        Err(StorageError::Publication(PublicationError::NotAcknowledged))
    ));

    adapter.push_fault(CreateFault::DropAckAfterWrite);
    let uncertain = exec.submit(&id, &auth).await.expect("submit");
    assert_eq!(uncertain.state(), PublicationState::OutcomeUnknown);

    let stopped = exec
        .stop(&id, StopReason::Cancelled)
        .await
        .expect("P7 stop");
    assert_eq!(stopped.state(), PublicationState::Stopped);
    assert_eq!(stopped.exposure(), ExposureStatus::Uncertain);

    let late = exec
        .reconcile_readback(&id)
        .await
        .expect("P8 late readback");
    assert_eq!(late.state(), PublicationState::Stopped);
    assert_eq!(late.stop_reason(), Some(StopReason::Cancelled));
    assert!(late.ever_acknowledged());
    assert_eq!(late.exposure(), ExposureStatus::Acknowledged);
    assert!(matches!(
        late.facts().last(),
        Some(PublicationFact::LateAcknowledged { .. })
    ));
}

#[tokio::test]
async fn file_outbox_enforces_lock_symlink_torn_tail_rollback_and_read_only() {
    let dir = TestDir::new();
    tokio::fs::create_dir_all(&dir.0).await.expect("mkdir");
    let outbox_path = dir.0.join("outbox.jsonl");

    let store = FilePublicationOutbox::open(&outbox_path)
        .await
        .expect("open");
    assert!(matches!(
        FilePublicationOutbox::open(&outbox_path).await,
        Err(StorageError::Conflict)
    ));

    let prepared = sample_prepared(false);
    let id = prepared.issuance_id().to_string();
    let rec = PublicationRecord::prepare(prepared.clone()).expect("prepare");
    store.save(&rec).await.expect("save");
    drop(store);

    let mut file = tokio::fs::OpenOptions::new()
        .append(true)
        .open(&outbox_path)
        .await
        .expect("open append");
    file.write_all(&[0xff, 0xfe, b'{'])
        .await
        .expect("write torn");
    file.sync_all().await.expect("sync");
    drop(file);

    let ro = FilePublicationOutbox::open_read_only(&outbox_path)
        .await
        .expect("open ro");
    assert!(ro.load(&id).await.expect("load ro").is_some());
    assert!(matches!(ro.save(&rec).await, Err(StorageError::Config(_))));

    let rw = FilePublicationOutbox::open(&outbox_path)
        .await
        .expect("reopen rw");
    assert!(rw.load(&id).await.expect("load rw").is_some());
    drop(rw);

    // Rolled-back / non-monotonic line in log is rejected on open.
    let rollback_path = dir.0.join("rollback.jsonl");
    {
        let s = FilePublicationOutbox::open(&rollback_path)
            .await
            .expect("open rollback");
        let mut advanced = rec.clone();
        let ev_key = prepared.evidence()[0].key();
        advanced.mark_evidence_published(ev_key).expect("mark ev");
        s.save(&advanced).await.expect("save advanced");
    }
    let mut rfile = tokio::fs::OpenOptions::new()
        .append(true)
        .open(&rollback_path)
        .await
        .expect("open append rollback");
    let mut regressed = serde_json::to_vec(&rec).expect("serialize");
    regressed.push(b'\n');
    rfile.write_all(&regressed).await.expect("write regressed");
    rfile.sync_all().await.expect("sync");
    drop(rfile);
    assert!(matches!(
        FilePublicationOutbox::open(&rollback_path).await,
        Err(StorageError::MalformedArchive)
    ));

    #[cfg(unix)]
    {
        let link = dir.0.join("link.jsonl");
        std::os::unix::fs::symlink(&outbox_path, &link).expect("symlink");
        assert!(matches!(
            FilePublicationOutbox::open(&link).await,
            Err(StorageError::InvalidPath)
        ));
    }
}

#[tokio::test]
async fn castle_grant_outbox_publishes_and_stops_on_revocation() {
    let dir = TestDir::new();
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
    let pin = TownTrustPin::new(REPOSITORY, VaultId::new([0x11; 16]), &tak.did_key()).expect("pin");
    let adapter = MemoryAdapter::new(REPOSITORY).expect("memory");
    let checkpoint = FileCastleHeadStore::open(&dir.0.join("castle.jsonl"), &pin)
        .await
        .expect("checkpoint");
    let limits = CastleLoadLimits::default();

    let puk1 = Puk::from_seed(&[2u8; 32]);
    let principal = CastleMember::new(
        CastleId::from_bytes([1u8; 16]),
        CastleId::from_bytes([2u8; 16]),
        &puk1.public_key(),
        1,
        1,
    );
    let signing1 = DeviceSigningKey::from_seed(&[3u8; 32]).expect("signing1");
    let wrap1 = DeviceWrapKey::from_seed(&[103u8; 32]);
    let device1 = CastleDevice::new(
        CastleId::from_bytes([3u8; 16]),
        principal.member_id(),
        &signing1.public_key(),
        &wrap1.public_key(),
        1,
    );

    let puk2 = Puk::from_seed(&[4u8; 32]);
    let member2 = CastleMember::new(
        CastleId::from_bytes([4u8; 16]),
        CastleId::from_bytes([5u8; 16]),
        &puk2.public_key(),
        1,
        2,
    );
    let signing2 = DeviceSigningKey::from_seed(&[5u8; 32]).expect("signing2");
    let wrap2 = DeviceWrapKey::from_seed(&[105u8; 32]);
    let device2 = CastleDevice::new(
        CastleId::from_bytes([6u8; 16]),
        member2.member_id(),
        &signing2.public_key(),
        &wrap2.public_key(),
        2,
    );

    let head =
        CastleHead::genesis(&pin, &tak, principal.clone(), vec![device1.clone()]).expect("genesis");
    let epoch_key = EpochKey::from_bytes(1, [0x30; 32]);
    let verified = head.verified(&pin).expect("head");
    let cenvelopes = vec![
        Cenvelope::seal(
            &pin,
            &verified,
            &signing1,
            principal.member_id(),
            &epoch_key,
        )
        .expect("cenvelope"),
    ];
    let device_envelopes = vec![
        DeviceEnvelope::seal(&pin, &verified, &signing1, device1.device_id(), &puk1)
            .expect("device_envelope"),
    ];

    CastleRepository::initialize(
        &adapter,
        &pin,
        &checkpoint,
        &head,
        &cenvelopes,
        &device_envelopes,
        &[],
    )
    .await
    .expect("init");
    let state = CastleRepository::load_state(&adapter, &pin, &checkpoint, &limits)
        .await
        .expect("load state 1");
    let checked = state.require_checked().expect("checked");

    // Add member2 at seq 2 so we can issue a mousehole grant to member2.
    let head2 = checked
        .head()
        .add_member(&pin, &tak, member2.clone(), vec![device2.clone()])
        .expect("add_member");
    let verified2 = head2.verified(&pin).expect("v2");
    let cenv2 = Cenvelope::seal(&pin, &verified2, &signing1, member2.member_id(), &epoch_key)
        .expect("cenv2");
    let denv2 = DeviceEnvelope::seal(&pin, &verified2, &signing2, device2.device_id(), &puk2)
        .expect("denv2");
    CastleRepository::update_head(
        &adapter,
        &pin,
        &checkpoint,
        &checked,
        CastleUpdate {
            head: &head2,
            cenvelopes: &[cenv2],
            device_envelopes: &[denv2],
            rotations: &[],
            epoch_links: &[],
        },
    )
    .await
    .expect("seq 2");

    let state2 = CastleRepository::load_state(&adapter, &pin, &checkpoint, &limits)
        .await
        .expect("load state 2");
    let checked2 = state2.require_checked().expect("checked2");
    let verified2 = checked2.head().verified(&pin).expect("v2 loaded");

    let blob_bytes = vec![0x42u8; 1_048_576];
    let uploaded = adapter
        .upload_blob(&blob_bytes, CASTLE_BLOB_MIME)
        .await
        .expect("upload blob");
    let dek = ObjectDek::from_bytes([0x55; 32]);
    let citem = Citem::seal_mousehole(
        &pin,
        &verified2,
        &signing1,
        CastleId::from_bytes([9u8; 16]),
        vec![BlobRef {
            cid: uploaded.cid,
            mime_type: CASTLE_BLOB_MIME.to_string(),
            size: 1_048_576,
        }],
    )
    .expect("citem");
    let grant = Grant::seal(
        &pin,
        &verified2,
        &signing1,
        &citem,
        member2.member_id(),
        &dek,
    )
    .expect("grant");

    let prepared = CastleRepository::prepare_grant_publication(&pin, &checked2, &citem, &grant)
        .expect("prepare grant pub");
    let id = prepared.issuance_id().to_string();

    let outbox = FilePublicationOutbox::open(&dir.0.join("grant-outbox.jsonl"))
        .await
        .expect("open outbox");
    let exec = PublicationExecutor::new(&adapter, &outbox);
    let evaluator = CastleGrantAuthorizationEvaluator::new(&adapter, &pin, limits);

    exec.prepare(prepared).await.expect("P1");
    exec.upload_evidence(&id).await.expect("P2");
    let acked = exec.submit(&id, &evaluator).await.expect("P3+P4");
    assert_eq!(acked.state(), PublicationState::Acknowledged);

    // Revoke member2 at seq 3 -> P6 forward must stop via P7 (LostAuthority)
    // while preserving ever_acknowledged == true and exposure == Acknowledged.
    let epoch_key2 = EpochKey::from_bytes(2, [0x31; 32]);
    let plan3 = verified2
        .revoke_member(
            CastleRotationParams {
                trust_pin: &pin,
                tak: &tak,
                principal_signer: &signing1,
                current_epoch_key: &epoch_key,
                next_epoch_key: &epoch_key2,
            },
            member2.member_id(),
        )
        .expect("revoke_member");
    CastleRepository::update_head(
        &adapter,
        &pin,
        &checkpoint,
        &checked2,
        CastleUpdate {
            head: plan3.head(),
            cenvelopes: plan3.cenvelopes(),
            device_envelopes: &[],
            rotations: &[],
            epoch_links: std::slice::from_ref(plan3.epoch_link()),
        },
    )
    .await
    .expect("seq 3");

    let forwarded = exec.forward(&id, &evaluator).await.expect("P6 forward");
    assert!(forwarded.is_none());
    let final_rec = outbox.load(&id).await.expect("load").expect("present");
    assert_eq!(final_rec.state(), PublicationState::Stopped);
    assert_eq!(final_rec.stop_reason(), Some(StopReason::LostAuthority));
    assert!(final_rec.ever_acknowledged());
    assert_eq!(final_rec.exposure(), ExposureStatus::Acknowledged);
}
