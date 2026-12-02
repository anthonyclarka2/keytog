//! Durable P1–P8 publication outbox store and executor (`SM-49`).
//!
//! Persists `OutcomeUnknown` *before* submitting the record to a remote
//! `StorageAdapter`, reconciles timeouts or `AlreadyExists` responses by exact
//! CID + DRISL readback, enforces `Ready` authorization before any release, and
//! restricts direct forwarding to `Acknowledged` publications.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use data_encoding::HEXLOWER;
use keytog_core::datamodel;
use keytog_core::publication::{
    AuthorizationCheckResult, EvidenceItem, ForwardDecision, PreparedPublication, PublicationError,
    PublicationObservation, PublicationRecord, PublicationState, StopReason, SubmitDecision,
};
use keytog_core::wire::BlobRef;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock};

use crate::append_log;
use crate::lock::{FileLock, lock_path_for};
use crate::mime::verify_blob_bytes;
use crate::storage::{StorageAdapter, StorageError};

/// Maximum bytes read from a file-backed publication outbox log.
pub const MAX_PUBLICATION_OUTBOX_BYTES: u64 = 16 * 1024 * 1024;

/// Durable persistence seam for P1–P8 [`PublicationRecord`] entries.
#[async_trait]
pub trait PublicationOutboxStore: Send + Sync {
    /// Durably persists `record`, enforcing invariants and monotonic progression.
    async fn save(&self, record: &PublicationRecord) -> Result<(), StorageError>;

    /// Loads the latest record for `issuance_id`, if present.
    async fn load(&self, issuance_id: &str) -> Result<Option<PublicationRecord>, StorageError>;

    /// Lists all latest records keyed by `issuance_id`.
    async fn list(&self) -> Result<Vec<PublicationRecord>, StorageError>;
}

/// Evaluates whether a [`PreparedPublication`] is currently authorized for
/// release (P3, P5, P6).
#[async_trait]
pub trait AuthorizationEvaluator: Send + Sync {
    /// Evaluates current authority and returns [`AuthorizationCheckResult`].
    async fn evaluate(
        &self,
        prepared: &PreparedPublication,
    ) -> Result<AuthorizationCheckResult, StorageError>;
}

/// In-memory [`PublicationOutboxStore`] for tests and ephemeral workflows.
#[derive(Debug, Default)]
pub struct MemoryPublicationOutbox {
    records: RwLock<BTreeMap<String, PublicationRecord>>,
}

impl MemoryPublicationOutbox {
    /// Creates an empty in-memory outbox store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl PublicationOutboxStore for MemoryPublicationOutbox {
    async fn save(&self, record: &PublicationRecord) -> Result<(), StorageError> {
        record.validate()?;
        let mut guard = self.records.write().await;
        let id = record.prepared().issuance_id().to_string();
        if let Some(prev) = guard.get(&id) {
            prev.check_monotonic_successor(record)?;
        }
        guard.insert(id, record.clone());
        Ok(())
    }

    async fn load(&self, issuance_id: &str) -> Result<Option<PublicationRecord>, StorageError> {
        let guard = self.records.read().await;
        Ok(guard.get(issuance_id).cloned())
    }

    async fn list(&self) -> Result<Vec<PublicationRecord>, StorageError> {
        let guard = self.records.read().await;
        Ok(guard.values().cloned().collect())
    }
}

/// File-backed append-only JSONL [`PublicationOutboxStore`] with interprocess
/// locking and torn-tail repair.
#[derive(Debug)]
pub struct FilePublicationOutbox {
    path: PathBuf,
    lock: Mutex<()>,
    // Held for the lifetime of the store; dropping it releases the lock.
    #[allow(dead_code)]
    file_lock: Option<FileLock>,
    read_only: bool,
}

impl FilePublicationOutbox {
    /// Opens or creates a writable publication outbox at `path`.
    ///
    /// Acquires an exclusive interprocess [`FileLock`] on `<path>.lock` for the
    /// lifetime of the store, creates/validates the owner-only `O_NOFOLLOW`
    /// file, and validates every existing complete line.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] for a symlink,
    /// [`StorageError::Conflict`] if locked by another instance, or
    /// [`StorageError::MalformedArchive`] if existing lines fail validation.
    pub async fn open(path: &Path) -> Result<Self, StorageError> {
        append_log::ensure_parent(path).await?;
        let file_lock = FileLock::acquire(&lock_path_for(path)?)?;
        append_log::open_or_create(path).await?;
        let store = Self {
            path: path.to_path_buf(),
            lock: Mutex::new(()),
            file_lock: Some(file_lock),
            read_only: false,
        };
        let _ = store.replay_locked().await?;
        Ok(store)
    }

    /// Opens an existing outbox for read-only inspection without locking or
    /// repairing a torn trailing line.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] if `path` is a symlink or
    /// non-regular file.
    pub async fn open_read_only(path: &Path) -> Result<Self, StorageError> {
        append_log::validate_existing_file(path).await?;
        Ok(Self {
            path: path.to_path_buf(),
            lock: Mutex::new(()),
            file_lock: None,
            read_only: true,
        })
    }

    async fn replay_locked(&self) -> Result<BTreeMap<String, PublicationRecord>, StorageError> {
        let raw = append_log::read_complete(&self.path, MAX_PUBLICATION_OUTBOX_BYTES).await?;
        let mut records: BTreeMap<String, PublicationRecord> = BTreeMap::new();
        for line in raw.lines() {
            if line.is_empty() {
                continue;
            }
            let record: PublicationRecord =
                serde_json::from_str(line).map_err(|_| StorageError::MalformedArchive)?;
            record
                .validate()
                .map_err(|_| StorageError::MalformedArchive)?;
            let id = record.prepared().issuance_id().to_string();
            if let Some(prev) = records.get(&id) {
                prev.check_monotonic_successor(&record)
                    .map_err(|_| StorageError::MalformedArchive)?;
            }
            records.insert(id, record);
        }
        Ok(records)
    }
}

#[async_trait]
impl PublicationOutboxStore for FilePublicationOutbox {
    async fn save(&self, record: &PublicationRecord) -> Result<(), StorageError> {
        if self.read_only {
            return Err(StorageError::Config("publication outbox is read-only"));
        }
        record.validate()?;
        let _guard = self.lock.lock().await;
        let current = self.replay_locked().await?;
        let id = record.prepared().issuance_id();
        if let Some(prev) = current.get(id) {
            prev.check_monotonic_successor(record)?;
        }
        append_log::repair_partial_line(&self.path, MAX_PUBLICATION_OUTBOX_BYTES).await?;
        let mut line = serde_json::to_vec(record)?;
        line.push(b'\n');
        append_log::append_line(&self.path, &line, MAX_PUBLICATION_OUTBOX_BYTES).await
    }

    async fn load(&self, issuance_id: &str) -> Result<Option<PublicationRecord>, StorageError> {
        let _guard = self.lock.lock().await;
        let records = self.replay_locked().await?;
        Ok(records.get(issuance_id).cloned())
    }

    async fn list(&self) -> Result<Vec<PublicationRecord>, StorageError> {
        let _guard = self.lock.lock().await;
        let records = self.replay_locked().await?;
        Ok(records.into_values().collect())
    }
}

/// Orchestrates P1–P8 durable publication against a [`StorageAdapter`] and
/// [`PublicationOutboxStore`].
#[derive(Debug)]
pub struct PublicationExecutor<'a, A, S> {
    adapter: &'a A,
    store: &'a S,
}

impl<'a, A, S> PublicationExecutor<'a, A, S>
where
    A: StorageAdapter,
    S: PublicationOutboxStore,
{
    /// Creates a new executor borrowing `adapter` and `store`.
    #[must_use]
    pub fn new(adapter: &'a A, store: &'a S) -> Self {
        Self { adapter, store }
    }

    /// P1: durably prepares a new publication before any remote I/O.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::AlreadyExists`] if `issuance_id` is already in
    /// the outbox, or validation/store errors.
    pub async fn prepare(
        &self,
        prepared: PreparedPublication,
    ) -> Result<PublicationRecord, StorageError> {
        prepared.validate()?;
        if self.store.load(prepared.issuance_id()).await?.is_some() {
            return Err(StorageError::AlreadyExists);
        }
        let record = PublicationRecord::prepare(prepared)?;
        self.store.save(&record).await?;
        Ok(record)
    }

    /// P2: uploads or verifies remaining evidence items in order without
    /// altering bytes, persisting progress after each item.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::NotFound`] if the issuance or a required blob is
    /// missing, or store/adapter/state-machine errors.
    pub async fn upload_evidence(
        &self,
        issuance_id: &str,
    ) -> Result<PublicationRecord, StorageError> {
        let mut record = self.load_required(issuance_id).await?;
        if record.state() == PublicationState::Stopped {
            return Err(PublicationError::AlreadyStopped.into());
        }
        if record.state() != PublicationState::Prepared {
            return Err(PublicationError::InvalidTransition {
                from: record.state(),
                action: "upload_evidence",
            }
            .into());
        }

        let remaining: Vec<EvidenceItem> =
            record.remaining_evidence().into_iter().cloned().collect();
        for item in remaining {
            match &item {
                EvidenceItem::Record {
                    collection,
                    rkey,
                    cid,
                    drisl_sha256,
                    value,
                } => {
                    if let Some(existing) = self.adapter.get_record(collection, rkey).await? {
                        let matches = existing.cid == *cid
                            && record_matches(&existing.value, cid, drisl_sha256)?;
                        if !matches {
                            record.stop(StopReason::IntegrityMismatch)?;
                            self.store.save(&record).await?;
                            return Ok(record);
                        }
                    } else {
                        let created = self.adapter.create_record(collection, rkey, value).await?;
                        if created.cid != *cid {
                            record.stop(StopReason::IntegrityMismatch)?;
                            self.store.save(&record).await?;
                            return Ok(record);
                        }
                    }
                }
                EvidenceItem::Blob {
                    cid,
                    mime_type,
                    size,
                } => {
                    let bytes = self.adapter.get_blob(cid).await?;
                    let blob_ref = BlobRef {
                        cid: cid.clone(),
                        mime_type: mime_type.clone(),
                        size: *size,
                    };
                    if verify_blob_bytes(&blob_ref, &bytes, None).is_err() {
                        record.stop(StopReason::IntegrityMismatch)?;
                        self.store.save(&record).await?;
                        return Ok(record);
                    }
                }
            }

            record.mark_evidence_published(item.key())?;
            self.store.save(&record).await?;
        }

        Ok(record)
    }

    /// P3 / P5: evaluates `Ready`, persists `OutcomeUnknown` *before* calling
    /// `create_record`, and reconciles the write outcome (P4).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::NotFound`] if the issuance does not exist,
    /// [`StorageError::Publication`] if the state cannot submit/retry or
    /// evidence is incomplete, or store/evaluator errors.
    pub async fn submit<E: AuthorizationEvaluator>(
        &self,
        issuance_id: &str,
        evaluator: &E,
    ) -> Result<PublicationRecord, StorageError> {
        let mut record = self.load_required(issuance_id).await?;
        match record.state() {
            PublicationState::Prepared => {
                if !record.all_evidence_published() {
                    return Err(PublicationError::EvidenceIncomplete.into());
                }
            }
            PublicationState::OutcomeUnknown => {}
            PublicationState::Stopped => return Err(PublicationError::AlreadyStopped.into()),
            from => {
                return Err(PublicationError::InvalidTransition {
                    from,
                    action: "submit",
                }
                .into());
            }
        }

        let auth = evaluator.evaluate(record.prepared()).await?;
        let (collection, rkey, payload, expected_cid, expected_drisl) = {
            let decision = match record.state() {
                PublicationState::Prepared => record.begin_submit(&auth)?,
                PublicationState::OutcomeUnknown => record.begin_retry(&auth)?,
                _ => unreachable!("guarded above"),
            };
            match decision {
                SubmitDecision::Proceed(ticket) => (
                    ticket.identity().collection().to_string(),
                    ticket.identity().rkey().to_string(),
                    ticket.payload().clone(),
                    ticket.identity().cid().to_string(),
                    ticket.identity().drisl_sha256().to_string(),
                ),
                SubmitDecision::Stopped(_) => {
                    self.store.save(&record).await?;
                    return Ok(record);
                }
            }
        };

        // Commit point: persist OutcomeUnknown BEFORE the remote write.
        self.store.save(&record).await?;

        let observation = match self
            .adapter
            .create_record(&collection, &rkey, &payload)
            .await
        {
            Ok(written) => PublicationObservation::WriteAcknowledged { cid: written.cid },
            Err(StorageError::AlreadyExists) => {
                self.observe_readback(&collection, &rkey, &expected_cid, &expected_drisl)
                    .await
            }
            Err(err) => PublicationObservation::Uncertain {
                reason: redact_error(&err),
            },
        };

        record.reconcile(observation)?;
        self.store.save(&record).await?;
        Ok(record)
    }

    /// P4 / P8: reconciles an `OutcomeUnknown` or `Stopped` publication by
    /// reading the target record back from the adapter and verifying its CID
    /// and normalized DRISL-CBOR SHA-256.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::NotFound`] if the issuance does not exist, or
    /// state-machine/store errors.
    pub async fn reconcile_readback(
        &self,
        issuance_id: &str,
    ) -> Result<PublicationRecord, StorageError> {
        let mut record = self.load_required(issuance_id).await?;
        let identity = record.prepared().identity();
        let obs = self
            .observe_readback(
                identity.collection(),
                identity.rkey(),
                identity.cid(),
                identity.drisl_sha256(),
            )
            .await;

        match record.state() {
            PublicationState::OutcomeUnknown => {
                record.reconcile(obs)?;
            }
            PublicationState::Stopped => {
                record.record_late_result(obs)?;
            }
            from => {
                return Err(PublicationError::InvalidTransition {
                    from,
                    action: "reconcile_readback",
                }
                .into());
            }
        }
        self.store.save(&record).await?;
        Ok(record)
    }

    /// P6: authorizes direct forwarding of an `Acknowledged` publication after
    /// re-checking `Ready`, persisting any attempt or P7 stop.
    ///
    /// Returns `Ok(Some(prepared))` when forwarding is authorized, or
    /// `Ok(None)` when P7 transitioned the record to `Stopped`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::NotFound`] if the issuance does not exist,
    /// [`StorageError::Publication`] if not `Acknowledged`, or store/evaluator
    /// errors.
    pub async fn forward<E: AuthorizationEvaluator>(
        &self,
        issuance_id: &str,
        evaluator: &E,
    ) -> Result<Option<PreparedPublication>, StorageError> {
        let mut record = self.load_required(issuance_id).await?;
        if record.state() == PublicationState::Stopped {
            return Err(PublicationError::AlreadyStopped.into());
        }
        if record.state() != PublicationState::Acknowledged {
            return Err(PublicationError::NotAcknowledged.into());
        }

        let auth = evaluator.evaluate(record.prepared()).await?;
        let proceed = matches!(record.begin_forward(&auth)?, ForwardDecision::Proceed(_));
        self.store.save(&record).await?;
        if proceed {
            Ok(Some(record.prepared().clone()))
        } else {
            Ok(None)
        }
    }

    /// P7: durably stops a publication while retaining exposure and facts.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::NotFound`] if the issuance does not exist, or
    /// state-machine/store errors.
    pub async fn stop(
        &self,
        issuance_id: &str,
        reason: StopReason,
    ) -> Result<PublicationRecord, StorageError> {
        let mut record = self.load_required(issuance_id).await?;
        record.stop(reason)?;
        self.store.save(&record).await?;
        Ok(record)
    }

    async fn load_required(&self, issuance_id: &str) -> Result<PublicationRecord, StorageError> {
        self.store
            .load(issuance_id)
            .await?
            .ok_or(StorageError::NotFound)
    }

    async fn observe_readback(
        &self,
        collection: &str,
        rkey: &str,
        expected_cid: &str,
        expected_drisl: &str,
    ) -> PublicationObservation {
        match self.adapter.get_record(collection, rkey).await {
            Ok(Some(stored)) => match record_matches(&stored.value, expected_cid, expected_drisl) {
                Ok(true) if stored.cid == expected_cid => PublicationObservation::ReadbackMatched {
                    cid: stored.cid,
                    drisl_sha256: expected_drisl.to_string(),
                },
                Ok(_) | Err(_) => PublicationObservation::ReadbackMismatch {
                    observed_cid: stored.cid,
                },
            },
            Ok(None) => PublicationObservation::Uncertain {
                reason: "record absent on readback".to_string(),
            },
            Err(err) => PublicationObservation::Uncertain {
                reason: redact_error(&err),
            },
        }
    }
}

fn record_matches(
    value: &serde_json::Value,
    expected_cid: &str,
    expected_drisl: &str,
) -> Result<bool, StorageError> {
    let cid = datamodel::record_cid(value)?.to_string();
    let drisl = HEXLOWER.encode(&Sha256::digest(datamodel::drisl_bytes(value)?));
    Ok(cid == expected_cid && drisl == expected_drisl)
}

fn redact_error(err: &StorageError) -> String {
    match err {
        StorageError::Http => "http transport error".to_string(),
        StorageError::Xrpc { status, .. } => format!("xrpc status {status}"),
        StorageError::Auth => "authentication failed".to_string(),
        StorageError::Conflict => "record conflict".to_string(),
        StorageError::NotFound => "not found".to_string(),
        StorageError::AlreadyExists => "already exists".to_string(),
        _ => "storage error".to_string(),
    }
}
