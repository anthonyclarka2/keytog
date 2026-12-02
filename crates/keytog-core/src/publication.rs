//! Durable P1–P8 publication outbox state machine (SM-49).
//!
//! Adapted from the NBD publication outbox model (`audit.md` P1–P8):
//! an issuance binds immutable record bytes, exact evidence dependencies, and
//! an authorization snapshot before any network I/O. It persists `OutcomeUnknown`
//! *before* submitting the record, reconciles ambiguous writes only against
//! byte-identical readback or authenticated write acknowledgment, forbids
//! direct forwarding until `Acknowledged`, and never treats stopping or
//! failure as proof that a released key or record was unexposed.

use std::collections::BTreeSet;

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::datamodel::{self, DataModelError};

/// Format version for persisted publication outbox records.
pub const PUBLICATION_OUTBOX_VERSION: u32 = 1;

/// Maximum number of evidence items attached to a single publication.
pub const MAX_EVIDENCE_ITEMS: usize = 64;

/// Maximum number of audit facts retained on a single publication record.
pub const MAX_PUBLICATION_FACTS: usize = 1024;

/// Errors returned by the P1–P8 publication state machine.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PublicationError {
    /// The persisted record format version is unsupported.
    #[error("unsupported publication outbox version {0}")]
    UnsupportedVersion(u32),
    /// A required identifier or digest field is empty.
    #[error("required field `{0}` is empty")]
    EmptyField(&'static str),
    /// Too many evidence items were attached to one publication.
    #[error("evidence item count exceeds limit")]
    TooManyEvidenceItems,
    /// Two evidence items share the same collection/rkey or blob CID key.
    #[error("duplicate evidence item")]
    DuplicateEvidenceItem,
    /// An evidence record references the enclosing publication record itself.
    #[error("evidence cannot reference the enclosing publication record")]
    EvidenceReferencesPayload,
    /// Evidence publication was reported for an unknown key.
    #[error("unknown evidence item")]
    UnknownEvidence,
    /// ATProto data model encoding or CID computation failed.
    #[error(transparent)]
    DataModel(#[from] DataModelError),
    /// Stored or observed CID does not match the prepared payload or evidence.
    #[error("content ID mismatch")]
    CidMismatch,
    /// Stored or observed DRISL SHA-256 digest does not match.
    #[error("DRISL digest mismatch")]
    DigestMismatch,
    /// The deterministic issuance ID does not match the prepared fields.
    #[error("issuance ID mismatch")]
    IssuanceIdMismatch,
    /// Submission was attempted before all required evidence was published.
    #[error("required evidence has not been published")]
    EvidenceIncomplete,
    /// Direct forwarding was attempted before the publication was acknowledged.
    #[error("publication has not been acknowledged")]
    NotAcknowledged,
    /// An active-state transition was attempted after the publication stopped.
    #[error("publication is already stopped")]
    AlreadyStopped,
    /// The requested transition is illegal in the current state.
    #[error("invalid transition `{action}` from state {from:?}")]
    InvalidTransition {
        /// Current state.
        from: PublicationState,
        /// Transition attempted.
        action: &'static str,
    },
    /// Persisted fields violate state-machine invariants.
    #[error("invalid publication state invariant: {0}")]
    InvalidStateInvariant(&'static str),
    /// The retained fact log reached [`MAX_PUBLICATION_FACTS`].
    #[error("publication fact limit exceeded")]
    FactLimitExceeded,
}

/// Immutable target identity and digests of the record to be published.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordIdentity {
    repository_did: String,
    collection: String,
    rkey: String,
    cid: String,
    drisl_sha256: String,
}

impl RecordIdentity {
    /// Returns the target repository DID.
    #[must_use]
    pub fn repository_did(&self) -> &str {
        &self.repository_did
    }

    /// Returns the target collection NSID.
    #[must_use]
    pub fn collection(&self) -> &str {
        &self.collection
    }

    /// Returns the target record key.
    #[must_use]
    pub fn rkey(&self) -> &str {
        &self.rkey
    }

    /// Returns the expected ATProto record CID.
    #[must_use]
    pub fn cid(&self) -> &str {
        &self.cid
    }

    /// Returns the lowercase hex SHA-256 of the normalized DRISL-CBOR payload.
    #[must_use]
    pub fn drisl_sha256(&self) -> &str {
        &self.drisl_sha256
    }
}

/// Unique key identifying an evidence dependency.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum EvidenceKey {
    /// An evidence record identified by collection and record key.
    Record {
        /// Collection NSID.
        collection: String,
        /// Record key.
        rkey: String,
    },
    /// An evidence blob identified by raw CID.
    Blob {
        /// Blob CID.
        cid: String,
    },
}

/// Exact immutable evidence required before the publication record is released.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum EvidenceItem {
    /// An ATProto record that must exist with exact CID and DRISL bytes.
    Record {
        /// Collection NSID.
        collection: String,
        /// Record key.
        rkey: String,
        /// Expected record CID.
        cid: String,
        /// Lowercase hex SHA-256 of the normalized DRISL-CBOR bytes.
        #[serde(rename = "drislSha256")]
        drisl_sha256: String,
        /// Exact record JSON value.
        value: Value,
    },
    /// A content-addressed blob that must exist with exact CID and byte size.
    Blob {
        /// Raw blob CID.
        cid: String,
        /// Declared MIME type.
        #[serde(rename = "mimeType")]
        mime_type: String,
        /// Exact byte length.
        size: u64,
    },
}

impl EvidenceItem {
    /// Constructs a record evidence item and computes its CID and DRISL digest.
    ///
    /// # Errors
    ///
    /// Returns [`PublicationError::EmptyField`] if `collection` or `rkey` is
    /// empty, or [`PublicationError::DataModel`] if `value` is not valid under
    /// the ATProto data model.
    pub fn record(
        collection: impl Into<String>,
        rkey: impl Into<String>,
        value: Value,
    ) -> Result<Self, PublicationError> {
        let collection = collection.into();
        let rkey = rkey.into();
        require_non_empty(&collection, "evidence.collection")?;
        require_non_empty(&rkey, "evidence.rkey")?;
        let cid = datamodel::record_cid(&value)?.to_string();
        let drisl_sha256 = sha256_hex(&datamodel::drisl_bytes(&value)?);
        Ok(Self::Record {
            collection,
            rkey,
            cid,
            drisl_sha256,
            value,
        })
    }

    /// Constructs a blob evidence item.
    ///
    /// # Errors
    ///
    /// Returns [`PublicationError::EmptyField`] if `cid` or `mime_type` is empty.
    pub fn blob(
        cid: impl Into<String>,
        mime_type: impl Into<String>,
        size: u64,
    ) -> Result<Self, PublicationError> {
        let cid = cid.into();
        let mime_type = mime_type.into();
        require_non_empty(&cid, "evidence.cid")?;
        require_non_empty(&mime_type, "evidence.mimeType")?;
        Ok(Self::Blob {
            cid,
            mime_type,
            size,
        })
    }

    /// Returns the unique key for this evidence item.
    #[must_use]
    pub fn key(&self) -> EvidenceKey {
        match self {
            Self::Record {
                collection, rkey, ..
            } => EvidenceKey::Record {
                collection: collection.clone(),
                rkey: rkey.clone(),
            },
            Self::Blob { cid, .. } => EvidenceKey::Blob { cid: cid.clone() },
        }
    }

    /// Validates the evidence item's fields and digests.
    ///
    /// # Errors
    ///
    /// Returns [`PublicationError`] if required fields are empty or if a
    /// record's CID or DRISL digest does not match its value.
    pub fn validate(&self) -> Result<(), PublicationError> {
        match self {
            Self::Record {
                collection,
                rkey,
                cid,
                drisl_sha256,
                value,
            } => {
                require_non_empty(collection, "evidence.collection")?;
                require_non_empty(rkey, "evidence.rkey")?;
                require_non_empty(cid, "evidence.cid")?;
                require_non_empty(drisl_sha256, "evidence.drislSha256")?;
                let computed_cid = datamodel::record_cid(value)?.to_string();
                if *cid != computed_cid {
                    return Err(PublicationError::CidMismatch);
                }
                let computed_digest = sha256_hex(&datamodel::drisl_bytes(value)?);
                if *drisl_sha256 != computed_digest {
                    return Err(PublicationError::DigestMismatch);
                }
                Ok(())
            }
            Self::Blob { cid, mime_type, .. } => {
                require_non_empty(cid, "evidence.cid")?;
                require_non_empty(mime_type, "evidence.mimeType")?;
                Ok(())
            }
        }
    }
}

/// Snapshot of the authorization basis under which the publication was prepared.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorizationSnapshot {
    vault_id: String,
    authority_head_cid: String,
    decision_digest: String,
}

impl AuthorizationSnapshot {
    /// Constructs a validated authorization snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`PublicationError::EmptyField`] if any field is empty.
    pub fn new(
        vault_id: impl Into<String>,
        authority_head_cid: impl Into<String>,
        decision_digest: impl Into<String>,
    ) -> Result<Self, PublicationError> {
        let vault_id = vault_id.into();
        let authority_head_cid = authority_head_cid.into();
        let decision_digest = decision_digest.into();
        require_non_empty(&vault_id, "authorization.vaultId")?;
        require_non_empty(&authority_head_cid, "authorization.authorityHeadCid")?;
        require_non_empty(&decision_digest, "authorization.decisionDigest")?;
        Ok(Self {
            vault_id,
            authority_head_cid,
            decision_digest,
        })
    }

    /// Computes a domain-separated, length-prefixed SHA-256 hex digest over
    /// authorization decision fields.
    #[must_use]
    pub fn compute_digest(domain: &str, fields: &[&str]) -> String {
        let mut hasher = Sha256::new();
        hash_len_prefixed(&mut hasher, domain.as_bytes());
        for field in fields {
            hash_len_prefixed(&mut hasher, field.as_bytes());
        }
        HEXLOWER.encode(&hasher.finalize())
    }

    /// Returns the vault identifier.
    #[must_use]
    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    /// Returns the authority head CID at preparation time.
    #[must_use]
    pub fn authority_head_cid(&self) -> &str {
        &self.authority_head_cid
    }

    /// Returns the decision digest.
    #[must_use]
    pub fn decision_digest(&self) -> &str {
        &self.decision_digest
    }

    /// Validates that no authorization fields are empty.
    ///
    /// # Errors
    ///
    /// Returns [`PublicationError::EmptyField`] if any field is empty.
    pub fn validate(&self) -> Result<(), PublicationError> {
        require_non_empty(&self.vault_id, "authorization.vaultId")?;
        require_non_empty(&self.authority_head_cid, "authorization.authorityHeadCid")?;
        require_non_empty(&self.decision_digest, "authorization.decisionDigest")?;
        Ok(())
    }
}

/// Immutable prepared publication payload, identity, evidence, and authorization.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreparedPublication {
    version: u32,
    issuance_id: String,
    identity: RecordIdentity,
    payload: Value,
    evidence: Vec<EvidenceItem>,
    authorization: AuthorizationSnapshot,
}

impl PreparedPublication {
    /// Builds and validates a new prepared publication.
    ///
    /// Computes the payload's ATProto record CID, normalized DRISL-CBOR SHA-256
    /// digest, and deterministic `issuance_id`, and ensures evidence items are
    /// unique and do not reference the enclosing publication record.
    ///
    /// # Errors
    ///
    /// Returns [`PublicationError`] for empty fields, invalid ATProto data model
    /// values, duplicate or self-referencing evidence, or exceeding
    /// [`MAX_EVIDENCE_ITEMS`].
    pub fn new(
        repository_did: impl Into<String>,
        collection: impl Into<String>,
        rkey: impl Into<String>,
        payload: Value,
        evidence: Vec<EvidenceItem>,
        authorization: AuthorizationSnapshot,
    ) -> Result<Self, PublicationError> {
        let repository_did = repository_did.into();
        let collection = collection.into();
        let rkey = rkey.into();
        require_non_empty(&repository_did, "identity.repositoryDid")?;
        require_non_empty(&collection, "identity.collection")?;
        require_non_empty(&rkey, "identity.rkey")?;
        authorization.validate()?;

        if evidence.len() > MAX_EVIDENCE_ITEMS {
            return Err(PublicationError::TooManyEvidenceItems);
        }

        let cid = datamodel::record_cid(&payload)?.to_string();
        let drisl_sha256 = sha256_hex(&datamodel::drisl_bytes(&payload)?);
        let identity = RecordIdentity {
            repository_did,
            collection,
            rkey,
            cid,
            drisl_sha256,
        };

        validate_evidence_list(&identity, &evidence)?;
        let issuance_id =
            compute_issuance_id(PUBLICATION_OUTBOX_VERSION, &identity, &authorization);

        Ok(Self {
            version: PUBLICATION_OUTBOX_VERSION,
            issuance_id,
            identity,
            payload,
            evidence,
            authorization,
        })
    }

    /// Re-validates all fields, digests, evidence, and `issuance_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PublicationError`] if any field was tampered with or violates
    /// invariants.
    pub fn validate(&self) -> Result<(), PublicationError> {
        if self.version != PUBLICATION_OUTBOX_VERSION {
            return Err(PublicationError::UnsupportedVersion(self.version));
        }
        require_non_empty(&self.identity.repository_did, "identity.repositoryDid")?;
        require_non_empty(&self.identity.collection, "identity.collection")?;
        require_non_empty(&self.identity.rkey, "identity.rkey")?;
        require_non_empty(&self.identity.cid, "identity.cid")?;
        require_non_empty(&self.identity.drisl_sha256, "identity.drislSha256")?;
        self.authorization.validate()?;

        let computed_cid = datamodel::record_cid(&self.payload)?.to_string();
        if self.identity.cid != computed_cid {
            return Err(PublicationError::CidMismatch);
        }
        let computed_digest = sha256_hex(&datamodel::drisl_bytes(&self.payload)?);
        if self.identity.drisl_sha256 != computed_digest {
            return Err(PublicationError::DigestMismatch);
        }

        validate_evidence_list(&self.identity, &self.evidence)?;
        let expected_id = compute_issuance_id(self.version, &self.identity, &self.authorization);
        if self.issuance_id != expected_id {
            return Err(PublicationError::IssuanceIdMismatch);
        }
        Ok(())
    }

    /// Returns the format version.
    #[must_use]
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Returns the deterministic issuance identifier.
    #[must_use]
    pub fn issuance_id(&self) -> &str {
        &self.issuance_id
    }

    /// Returns the target record identity and digests.
    #[must_use]
    pub fn identity(&self) -> &RecordIdentity {
        &self.identity
    }

    /// Returns the exact immutable JSON payload.
    #[must_use]
    pub fn payload(&self) -> &Value {
        &self.payload
    }

    /// Returns the exact evidence items.
    #[must_use]
    pub fn evidence(&self) -> &[EvidenceItem] {
        &self.evidence
    }

    /// Returns the recorded authorization snapshot.
    #[must_use]
    pub fn authorization(&self) -> &AuthorizationSnapshot {
        &self.authorization
    }
}

/// Durable lifecycle state of a publication (P1–P8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PublicationState {
    /// P1/P2: saved locally with immutable bytes; evidence may be partial.
    Prepared,
    /// P3/P5: submission started; outcome is unknown until reconciled (P4).
    OutcomeUnknown,
    /// P4: exact write acknowledged or identical bytes read back.
    Acknowledged,
    /// P7/P8: terminal stop; no further release attempts are allowed.
    Stopped,
}

/// Reason a publication entered [`PublicationState::Stopped`] via P7.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StopReason {
    /// Authority was lost or revoked.
    LostAuthority,
    /// Required evidence is missing or unavailable.
    MissingEvidence,
    /// Current authorization no longer matches the prepared snapshot.
    ChangedAuthorization,
    /// Remote store returned or held bytes that differ from the prepared record.
    IntegrityMismatch,
    /// Operator or caller explicitly cancelled the publication.
    Cancelled,
}

/// Retained exposure status; never regresses on stop, cancellation, or failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExposureStatus {
    /// No submission attempt was ever started.
    Unattempted,
    /// At least one submission attempt started without confirmed acknowledgment.
    Uncertain,
    /// Exact publication bytes were confirmed acknowledged or observed on server.
    Acknowledged,
}

/// Result of re-evaluating authorization immediately before release (P3/P5/P6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthorizationCheckResult {
    /// Authorization succeeded with the given snapshot.
    Ready(AuthorizationSnapshot),
    /// Authority was lost or revoked.
    LostAuthority,
    /// Required evidence is missing.
    MissingEvidence,
}

/// Observation from a write response or readback reconciliation (P4/P8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicationObservation {
    /// Remote store acknowledged the write with the reported CID.
    WriteAcknowledged {
        /// Reported record CID.
        cid: String,
    },
    /// Remote readback returned bytes matching both CID and DRISL SHA-256.
    ReadbackMatched {
        /// Observed record CID.
        cid: String,
        /// Observed DRISL-CBOR SHA-256 hex digest.
        drisl_sha256: String,
    },
    /// Remote readback returned a different record or CID.
    ReadbackMismatch {
        /// Observed record CID.
        observed_cid: String,
    },
    /// Network timeout, transport error, or absence left outcome uncertain.
    Uncertain {
        /// Sanitized reason string.
        reason: String,
    },
}

/// Append-only audit fact recorded on a [`PublicationRecord`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum PublicationFact {
    /// P1: publication was durably prepared.
    Prepared,
    /// P2: one evidence dependency was confirmed present on the target store.
    EvidencePublished {
        /// Key of the published evidence item.
        key: EvidenceKey,
    },
    /// P3/P5: a submission attempt was authorized and initiated.
    SubmissionStarted {
        /// 1-based submission attempt number.
        attempt: u32,
    },
    /// P4: publication was confirmed acknowledged with exact bytes.
    Acknowledged {
        /// Confirmed record CID.
        cid: String,
    },
    /// P4: submission outcome remained uncertain.
    OutcomeUncertain {
        /// Sanitized reason.
        reason: String,
    },
    /// P6: direct forwarding of an already-acknowledged publication was authorized.
    Forwarded {
        /// 1-based forward attempt number.
        attempt: u32,
    },
    /// P7: publication entered terminal stopped state.
    Stopped {
        /// Reason for stopping.
        reason: StopReason,
    },
    /// P8: late acknowledgment observed after stopping.
    LateAcknowledged {
        /// Confirmed record CID.
        cid: String,
    },
    /// P8: late uncertain result observed after stopping.
    LateUncertain {
        /// Sanitized reason.
        reason: String,
    },
    /// P8: late integrity mismatch observed after stopping.
    LateIntegrityMismatch {
        /// Observed mismatched CID.
        observed_cid: String,
    },
}

/// Borrowed immutable payload view returned only when `Ready` passes (P3/P5/P6).
#[derive(Clone, Copy, Debug)]
pub struct SubmissionTicket<'a> {
    identity: &'a RecordIdentity,
    payload: &'a Value,
}

impl<'a> SubmissionTicket<'a> {
    /// Returns the target record identity.
    #[must_use]
    pub fn identity(&self) -> &'a RecordIdentity {
        self.identity
    }

    /// Returns the immutable JSON payload to send.
    #[must_use]
    pub fn payload(&self) -> &'a Value {
        self.payload
    }
}

/// Decision returned by P3 (`begin_submit`) and P5 (`begin_retry`).
#[derive(Clone, Copy, Debug)]
pub enum SubmitDecision<'a> {
    /// Proceed with releasing the exact prepared bytes.
    Proceed(SubmissionTicket<'a>),
    /// Publication transitioned to `Stopped` via P7; do not release bytes.
    Stopped(StopReason),
}

/// Decision returned by P6 (`begin_forward`).
#[derive(Clone, Copy, Debug)]
pub enum ForwardDecision<'a> {
    /// Proceed with forwarding the acknowledged record.
    Proceed(SubmissionTicket<'a>),
    /// Publication transitioned to `Stopped` via P7; do not forward.
    Stopped(StopReason),
}

/// Durable P1–P8 publication outbox record.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublicationRecord {
    prepared: PreparedPublication,
    state: PublicationState,
    published_evidence: BTreeSet<EvidenceKey>,
    exposure: ExposureStatus,
    submission_attempts: u32,
    forward_attempts: u32,
    ever_acknowledged: bool,
    stop_reason: Option<StopReason>,
    facts: Vec<PublicationFact>,
}

impl PublicationRecord {
    /// P1: creates a new `Prepared` publication record.
    ///
    /// # Errors
    ///
    /// Returns [`PublicationError`] if `prepared` fails validation.
    pub fn prepare(prepared: PreparedPublication) -> Result<Self, PublicationError> {
        prepared.validate()?;
        Ok(Self {
            prepared,
            state: PublicationState::Prepared,
            published_evidence: BTreeSet::new(),
            exposure: ExposureStatus::Unattempted,
            submission_attempts: 0,
            forward_attempts: 0,
            ever_acknowledged: false,
            stop_reason: None,
            facts: vec![PublicationFact::Prepared],
        })
    }

    /// Validates all internal state-machine invariants.
    ///
    /// # Errors
    ///
    /// Returns [`PublicationError`] if the prepared payload is invalid or any
    /// state combination is impossible.
    pub fn validate(&self) -> Result<(), PublicationError> {
        self.prepared.validate()?;

        let valid_keys: BTreeSet<EvidenceKey> = self
            .prepared
            .evidence()
            .iter()
            .map(EvidenceItem::key)
            .collect();
        if !self.published_evidence.is_subset(&valid_keys) {
            return Err(PublicationError::InvalidStateInvariant(
                "publishedEvidence contains unknown key",
            ));
        }

        if (self.state == PublicationState::Stopped) != self.stop_reason.is_some() {
            return Err(PublicationError::InvalidStateInvariant(
                "stopReason must be present iff state is stopped",
            ));
        }

        match self.state {
            PublicationState::Prepared => {
                if self.submission_attempts != 0
                    || self.forward_attempts != 0
                    || self.ever_acknowledged
                    || self.exposure != ExposureStatus::Unattempted
                {
                    return Err(PublicationError::InvalidStateInvariant(
                        "prepared state cannot have attempts, acknowledgment, or exposure",
                    ));
                }
            }
            PublicationState::OutcomeUnknown => {
                if self.submission_attempts == 0
                    || self.ever_acknowledged
                    || self.exposure != ExposureStatus::Uncertain
                {
                    return Err(PublicationError::InvalidStateInvariant(
                        "outcome-unknown requires >=1 attempt, no ack, and uncertain exposure",
                    ));
                }
            }
            PublicationState::Acknowledged => {
                if self.submission_attempts == 0
                    || !self.ever_acknowledged
                    || self.exposure != ExposureStatus::Acknowledged
                {
                    return Err(PublicationError::InvalidStateInvariant(
                        "acknowledged requires >=1 attempt, ever_acknowledged, and acknowledged exposure",
                    ));
                }
            }
            PublicationState::Stopped => {}
        }

        if self.ever_acknowledged && self.exposure != ExposureStatus::Acknowledged {
            return Err(PublicationError::InvalidStateInvariant(
                "ever_acknowledged requires acknowledged exposure",
            ));
        }
        if self.forward_attempts > 0 && !self.ever_acknowledged {
            return Err(PublicationError::InvalidStateInvariant(
                "forward_attempts requires ever_acknowledged",
            ));
        }
        if self.facts.is_empty() || self.facts.len() > MAX_PUBLICATION_FACTS {
            return Err(PublicationError::InvalidStateInvariant(
                "facts must be non-empty and within MAX_PUBLICATION_FACTS",
            ));
        }

        Ok(())
    }

    /// Checks that `next` is a valid monotonic successor of `self`.
    ///
    /// # Errors
    ///
    /// Returns [`PublicationError`] if `next` is invalid, alters immutable
    /// `prepared` data, regresses state/exposure/counters, or drops prior facts.
    pub fn check_monotonic_successor(&self, next: &Self) -> Result<(), PublicationError> {
        self.validate()?;
        next.validate()?;

        if self.prepared != next.prepared {
            return Err(PublicationError::InvalidStateInvariant(
                "prepared payload/identity/evidence/authorization cannot change",
            ));
        }
        if !next
            .published_evidence
            .is_superset(&self.published_evidence)
        {
            return Err(PublicationError::InvalidStateInvariant(
                "publishedEvidence cannot shrink",
            ));
        }
        if next.submission_attempts < self.submission_attempts
            || next.forward_attempts < self.forward_attempts
        {
            return Err(PublicationError::InvalidStateInvariant(
                "attempt counters cannot decrease",
            ));
        }
        if self.ever_acknowledged && !next.ever_acknowledged {
            return Err(PublicationError::InvalidStateInvariant(
                "ever_acknowledged cannot regress",
            ));
        }
        if next.exposure < self.exposure {
            return Err(PublicationError::InvalidStateInvariant(
                "exposure status cannot regress",
            ));
        }
        if let Some(prev_reason) = self.stop_reason
            && next.stop_reason != Some(prev_reason)
        {
            return Err(PublicationError::InvalidStateInvariant(
                "stopReason cannot change once stopped",
            ));
        }
        if next.facts.len() < self.facts.len() || !next.facts.starts_with(&self.facts) {
            return Err(PublicationError::InvalidStateInvariant(
                "facts must append monotonically",
            ));
        }

        let valid_state_step = matches!(
            (self.state, next.state),
            (
                PublicationState::Prepared,
                PublicationState::Prepared
                    | PublicationState::OutcomeUnknown
                    | PublicationState::Stopped
            ) | (
                PublicationState::OutcomeUnknown,
                PublicationState::OutcomeUnknown
                    | PublicationState::Acknowledged
                    | PublicationState::Stopped
            ) | (
                PublicationState::Acknowledged,
                PublicationState::Acknowledged | PublicationState::Stopped
            ) | (PublicationState::Stopped, PublicationState::Stopped)
        );
        if !valid_state_step {
            return Err(PublicationError::InvalidStateInvariant(
                "state regression is forbidden",
            ));
        }

        Ok(())
    }

    /// Returns the immutable prepared publication.
    #[must_use]
    pub fn prepared(&self) -> &PreparedPublication {
        &self.prepared
    }

    /// Returns the current lifecycle state.
    #[must_use]
    pub fn state(&self) -> PublicationState {
        self.state
    }

    /// Returns the set of evidence keys confirmed published.
    #[must_use]
    pub fn published_evidence(&self) -> &BTreeSet<EvidenceKey> {
        &self.published_evidence
    }

    /// Returns the retained exposure status.
    #[must_use]
    pub fn exposure(&self) -> ExposureStatus {
        self.exposure
    }

    /// Returns the number of submission attempts initiated.
    #[must_use]
    pub fn submission_attempts(&self) -> u32 {
        self.submission_attempts
    }

    /// Returns the number of direct-forward attempts initiated.
    #[must_use]
    pub fn forward_attempts(&self) -> u32 {
        self.forward_attempts
    }

    /// Returns whether this publication was ever confirmed acknowledged.
    #[must_use]
    pub fn ever_acknowledged(&self) -> bool {
        self.ever_acknowledged
    }

    /// Returns the stop reason when [`Self::state`] is [`PublicationState::Stopped`].
    #[must_use]
    pub fn stop_reason(&self) -> Option<StopReason> {
        self.stop_reason
    }

    /// Returns the append-only audit facts.
    #[must_use]
    pub fn facts(&self) -> &[PublicationFact] {
        &self.facts
    }

    /// Returns `true` when every required evidence item has been published.
    #[must_use]
    pub fn all_evidence_published(&self) -> bool {
        self.prepared
            .evidence()
            .iter()
            .all(|item| self.published_evidence.contains(&item.key()))
    }

    /// Returns evidence items not yet marked published, in prepared order.
    #[must_use]
    pub fn remaining_evidence(&self) -> Vec<&EvidenceItem> {
        self.prepared
            .evidence()
            .iter()
            .filter(|item| !self.published_evidence.contains(&item.key()))
            .collect()
    }

    /// P2: marks one evidence dependency as published without altering bytes.
    ///
    /// Idempotent if `key` was already marked published.
    ///
    /// # Errors
    ///
    /// Returns [`PublicationError::AlreadyStopped`] if stopped,
    /// [`PublicationError::InvalidTransition`] if not `Prepared`,
    /// [`PublicationError::UnknownEvidence`] if `key` is not part of `prepared`,
    /// or [`PublicationError::FactLimitExceeded`] if the fact log is full.
    pub fn mark_evidence_published(&mut self, key: EvidenceKey) -> Result<(), PublicationError> {
        match self.state {
            PublicationState::Prepared => {}
            PublicationState::Stopped => return Err(PublicationError::AlreadyStopped),
            from => {
                return Err(PublicationError::InvalidTransition {
                    from,
                    action: "mark_evidence_published",
                });
            }
        }
        let known = self
            .prepared
            .evidence()
            .iter()
            .any(|item| item.key() == key);
        if !known {
            return Err(PublicationError::UnknownEvidence);
        }
        if self.published_evidence.contains(&key) {
            return Ok(());
        }
        self.check_fact_capacity()?;
        self.published_evidence.insert(key.clone());
        self.facts.push(PublicationFact::EvidencePublished { key });
        Ok(())
    }

    /// P3: checks evidence completeness and current authorization, then enters
    /// `OutcomeUnknown` before returning a [`SubmissionTicket`].
    ///
    /// Callers MUST persist this record before sending bytes over the network.
    ///
    /// # Errors
    ///
    /// Returns [`PublicationError::AlreadyStopped`] if stopped,
    /// [`PublicationError::InvalidTransition`] if not `Prepared`,
    /// [`PublicationError::EvidenceIncomplete`] if any evidence is unpublished,
    /// or [`PublicationError::FactLimitExceeded`] if the fact log is full.
    pub fn begin_submit(
        &mut self,
        auth: &AuthorizationCheckResult,
    ) -> Result<SubmitDecision<'_>, PublicationError> {
        match self.state {
            PublicationState::Prepared => {}
            PublicationState::Stopped => return Err(PublicationError::AlreadyStopped),
            from => {
                return Err(PublicationError::InvalidTransition {
                    from,
                    action: "begin_submit",
                });
            }
        }
        if !self.all_evidence_published() {
            return Err(PublicationError::EvidenceIncomplete);
        }
        self.check_fact_capacity()?;

        if let Some(reason) = self.stop_reason_for_auth(auth) {
            self.apply_stop(reason);
            return Ok(SubmitDecision::Stopped(reason));
        }

        let next_attempt = self
            .submission_attempts
            .checked_add(1)
            .ok_or(PublicationError::FactLimitExceeded)?;
        self.state = PublicationState::OutcomeUnknown;
        self.exposure = ExposureStatus::Uncertain;
        self.submission_attempts = next_attempt;
        self.facts.push(PublicationFact::SubmissionStarted {
            attempt: next_attempt,
        });
        Ok(SubmitDecision::Proceed(SubmissionTicket {
            identity: self.prepared.identity(),
            payload: self.prepared.payload(),
        }))
    }

    /// P4: reconciles a write acknowledgment or readback observation in
    /// `OutcomeUnknown`.
    ///
    /// # Errors
    ///
    /// Returns [`PublicationError::AlreadyStopped`] if stopped,
    /// [`PublicationError::InvalidTransition`] if not `OutcomeUnknown`, or
    /// [`PublicationError::FactLimitExceeded`] if the fact log is full.
    pub fn reconcile(
        &mut self,
        observation: PublicationObservation,
    ) -> Result<PublicationState, PublicationError> {
        match self.state {
            PublicationState::OutcomeUnknown => {}
            PublicationState::Stopped => return Err(PublicationError::AlreadyStopped),
            from => {
                return Err(PublicationError::InvalidTransition {
                    from,
                    action: "reconcile",
                });
            }
        }
        self.check_fact_capacity()?;

        match observation {
            PublicationObservation::WriteAcknowledged { cid } => {
                if cid == self.prepared.identity().cid() {
                    self.state = PublicationState::Acknowledged;
                    self.ever_acknowledged = true;
                    self.exposure = ExposureStatus::Acknowledged;
                    self.facts.push(PublicationFact::Acknowledged { cid });
                } else {
                    self.apply_stop(StopReason::IntegrityMismatch);
                }
            }
            PublicationObservation::ReadbackMatched { cid, drisl_sha256 } => {
                if cid == self.prepared.identity().cid()
                    && drisl_sha256 == self.prepared.identity().drisl_sha256()
                {
                    self.state = PublicationState::Acknowledged;
                    self.ever_acknowledged = true;
                    self.exposure = ExposureStatus::Acknowledged;
                    self.facts.push(PublicationFact::Acknowledged { cid });
                } else {
                    self.apply_stop(StopReason::IntegrityMismatch);
                }
            }
            PublicationObservation::ReadbackMismatch { .. } => {
                self.apply_stop(StopReason::IntegrityMismatch);
            }
            PublicationObservation::Uncertain { reason } => {
                self.facts
                    .push(PublicationFact::OutcomeUncertain { reason });
            }
        }
        Ok(self.state)
    }

    /// P5: authorizes a retry of the exact prepared bytes from `OutcomeUnknown`.
    ///
    /// # Errors
    ///
    /// Returns [`PublicationError::AlreadyStopped`] if stopped,
    /// [`PublicationError::InvalidTransition`] if not `OutcomeUnknown`, or
    /// [`PublicationError::FactLimitExceeded`] if the fact log is full.
    pub fn begin_retry(
        &mut self,
        auth: &AuthorizationCheckResult,
    ) -> Result<SubmitDecision<'_>, PublicationError> {
        match self.state {
            PublicationState::OutcomeUnknown => {}
            PublicationState::Stopped => return Err(PublicationError::AlreadyStopped),
            from => {
                return Err(PublicationError::InvalidTransition {
                    from,
                    action: "begin_retry",
                });
            }
        }
        self.check_fact_capacity()?;

        if !self.all_evidence_published() {
            self.apply_stop(StopReason::MissingEvidence);
            return Ok(SubmitDecision::Stopped(StopReason::MissingEvidence));
        }
        if let Some(reason) = self.stop_reason_for_auth(auth) {
            self.apply_stop(reason);
            return Ok(SubmitDecision::Stopped(reason));
        }

        let next_attempt = self
            .submission_attempts
            .checked_add(1)
            .ok_or(PublicationError::FactLimitExceeded)?;
        self.submission_attempts = next_attempt;
        self.facts.push(PublicationFact::SubmissionStarted {
            attempt: next_attempt,
        });
        Ok(SubmitDecision::Proceed(SubmissionTicket {
            identity: self.prepared.identity(),
            payload: self.prepared.payload(),
        }))
    }

    /// P6: authorizes direct forwarding, permitted only when `Acknowledged` and
    /// `Ready` still holds.
    ///
    /// # Errors
    ///
    /// Returns [`PublicationError::AlreadyStopped`] if stopped,
    /// [`PublicationError::NotAcknowledged`] if not `Acknowledged`, or
    /// [`PublicationError::FactLimitExceeded`] if the fact log is full.
    pub fn begin_forward(
        &mut self,
        auth: &AuthorizationCheckResult,
    ) -> Result<ForwardDecision<'_>, PublicationError> {
        match self.state {
            PublicationState::Acknowledged => {}
            PublicationState::Stopped => return Err(PublicationError::AlreadyStopped),
            PublicationState::Prepared | PublicationState::OutcomeUnknown => {
                return Err(PublicationError::NotAcknowledged);
            }
        }
        self.check_fact_capacity()?;

        if !self.all_evidence_published() {
            self.apply_stop(StopReason::MissingEvidence);
            return Ok(ForwardDecision::Stopped(StopReason::MissingEvidence));
        }
        if let Some(reason) = self.stop_reason_for_auth(auth) {
            self.apply_stop(reason);
            return Ok(ForwardDecision::Stopped(reason));
        }

        let next_attempt = self
            .forward_attempts
            .checked_add(1)
            .ok_or(PublicationError::FactLimitExceeded)?;
        self.forward_attempts = next_attempt;
        self.facts.push(PublicationFact::Forwarded {
            attempt: next_attempt,
        });
        Ok(ForwardDecision::Proceed(SubmissionTicket {
            identity: self.prepared.identity(),
            payload: self.prepared.payload(),
        }))
    }

    /// P7: durably stops the publication while retaining exposure and prior facts.
    ///
    /// # Errors
    ///
    /// Returns [`PublicationError::AlreadyStopped`] if already stopped, or
    /// [`PublicationError::FactLimitExceeded`] if the fact log is full.
    pub fn stop(&mut self, reason: StopReason) -> Result<(), PublicationError> {
        if self.state == PublicationState::Stopped {
            return Err(PublicationError::AlreadyStopped);
        }
        self.check_fact_capacity()?;
        self.apply_stop(reason);
        Ok(())
    }

    /// P8: retains late acknowledgment, uncertainty, or integrity evidence after
    /// stopping without resuming delivery or changing the stop reason.
    ///
    /// # Errors
    ///
    /// Returns [`PublicationError::InvalidTransition`] if not `Stopped`, or
    /// [`PublicationError::FactLimitExceeded`] if the fact log is full.
    pub fn record_late_result(
        &mut self,
        observation: PublicationObservation,
    ) -> Result<(), PublicationError> {
        if self.state != PublicationState::Stopped {
            return Err(PublicationError::InvalidTransition {
                from: self.state,
                action: "record_late_result",
            });
        }
        self.check_fact_capacity()?;

        match observation {
            PublicationObservation::WriteAcknowledged { cid } => {
                if cid == self.prepared.identity().cid() {
                    self.ever_acknowledged = true;
                    self.exposure = ExposureStatus::Acknowledged;
                    self.facts.push(PublicationFact::LateAcknowledged { cid });
                } else {
                    self.facts
                        .push(PublicationFact::LateIntegrityMismatch { observed_cid: cid });
                }
            }
            PublicationObservation::ReadbackMatched { cid, drisl_sha256 } => {
                if cid == self.prepared.identity().cid()
                    && drisl_sha256 == self.prepared.identity().drisl_sha256()
                {
                    self.ever_acknowledged = true;
                    self.exposure = ExposureStatus::Acknowledged;
                    self.facts.push(PublicationFact::LateAcknowledged { cid });
                } else {
                    self.facts
                        .push(PublicationFact::LateIntegrityMismatch { observed_cid: cid });
                }
            }
            PublicationObservation::ReadbackMismatch { observed_cid } => {
                self.facts
                    .push(PublicationFact::LateIntegrityMismatch { observed_cid });
            }
            PublicationObservation::Uncertain { reason } => {
                if self.exposure == ExposureStatus::Unattempted {
                    self.exposure = ExposureStatus::Uncertain;
                }
                self.facts.push(PublicationFact::LateUncertain { reason });
            }
        }
        Ok(())
    }

    fn stop_reason_for_auth(&self, auth: &AuthorizationCheckResult) -> Option<StopReason> {
        match auth {
            AuthorizationCheckResult::Ready(snapshot) => {
                if snapshot == self.prepared.authorization() {
                    None
                } else {
                    Some(StopReason::ChangedAuthorization)
                }
            }
            AuthorizationCheckResult::LostAuthority => Some(StopReason::LostAuthority),
            AuthorizationCheckResult::MissingEvidence => Some(StopReason::MissingEvidence),
        }
    }

    fn apply_stop(&mut self, reason: StopReason) {
        self.state = PublicationState::Stopped;
        self.stop_reason = Some(reason);
        self.facts.push(PublicationFact::Stopped { reason });
    }

    fn check_fact_capacity(&self) -> Result<(), PublicationError> {
        if self.facts.len() >= MAX_PUBLICATION_FACTS {
            return Err(PublicationError::FactLimitExceeded);
        }
        Ok(())
    }
}

fn validate_evidence_list(
    identity: &RecordIdentity,
    evidence: &[EvidenceItem],
) -> Result<(), PublicationError> {
    if evidence.len() > MAX_EVIDENCE_ITEMS {
        return Err(PublicationError::TooManyEvidenceItems);
    }
    let mut keys = BTreeSet::new();
    for item in evidence {
        item.validate()?;
        if let EvidenceItem::Record {
            collection,
            rkey,
            cid,
            ..
        } = item
            && ((collection == &identity.collection && rkey == &identity.rkey)
                || cid == &identity.cid)
        {
            return Err(PublicationError::EvidenceReferencesPayload);
        }
        if !keys.insert(item.key()) {
            return Err(PublicationError::DuplicateEvidenceItem);
        }
    }
    Ok(())
}

fn compute_issuance_id(
    version: u32,
    identity: &RecordIdentity,
    authorization: &AuthorizationSnapshot,
) -> String {
    let mut hasher = Sha256::new();
    hash_len_prefixed(&mut hasher, b"keytog/publication-outbox/v1");
    hasher.update(version.to_be_bytes());
    hash_len_prefixed(&mut hasher, identity.repository_did.as_bytes());
    hash_len_prefixed(&mut hasher, identity.collection.as_bytes());
    hash_len_prefixed(&mut hasher, identity.rkey.as_bytes());
    hash_len_prefixed(&mut hasher, identity.cid.as_bytes());
    hash_len_prefixed(&mut hasher, identity.drisl_sha256.as_bytes());
    hash_len_prefixed(&mut hasher, authorization.vault_id.as_bytes());
    hash_len_prefixed(&mut hasher, authorization.authority_head_cid.as_bytes());
    hash_len_prefixed(&mut hasher, authorization.decision_digest.as_bytes());
    HEXLOWER.encode(&hasher.finalize())
}

fn require_non_empty(value: &str, field: &'static str) -> Result<(), PublicationError> {
    if value.is_empty() {
        return Err(PublicationError::EmptyField(field));
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    HEXLOWER.encode(&digest)
}

fn hash_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
}
