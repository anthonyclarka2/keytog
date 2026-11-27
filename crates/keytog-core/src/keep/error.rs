//! Keep error types.
//!
//! Variants carry only public record metadata. No key bytes, plaintext, or
//! logical metadata appear in an error message.

use crate::attest::AttestError;
use crate::container::ContainerError;
use crate::datamodel::DataModelError;
use crate::keys::KeyError;
use crate::shamir::ShamirError;
use crate::wrap::WrapError;

/// Errors from Keep construction, signing, verification, and recovery.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KeepError {
    /// A Keep identifier is not 26 canonical lowercase base32 characters.
    #[error("invalid Keep identifier")]
    InvalidId,
    /// The operating-system CSPRNG failed.
    #[error("operating-system entropy is unavailable")]
    Entropy,
    /// The pinned repository DID is empty or unusable.
    #[error("invalid repository DID")]
    InvalidRepositoryDid,
    /// A P-256 `did:key` is malformed.
    #[error("invalid P-256 did:key")]
    InvalidDidKey,
    /// A P-256 public key is not a valid compressed SEC1 point.
    #[error("invalid P-256 public key")]
    InvalidPublicKey,
    /// A 32-byte seed is not a valid P-256 signing scalar.
    #[error("invalid P-256 signing key")]
    InvalidSigningKey,
    /// A signature is not a 64-byte `r || s` encoding.
    #[error("invalid signature encoding")]
    InvalidSignatureEncoding,
    /// A record has the wrong `$type`.
    #[error("invalid record type: expected {expected}")]
    InvalidRecordType {
        /// The required `$type`.
        expected: &'static str,
    },
    /// A record's zone is not `keep`.
    #[error("invalid Keep zone")]
    InvalidZone,
    /// A record's `vaultId` does not match the trust pin.
    #[error("vault identifier does not match the trust pin")]
    VaultMismatch,
    /// A Keep head sequence is zero.
    #[error("Keep head sequence must be at least 1")]
    InvalidSequence,
    /// A Keep head sequence exceeds the ATProto safe-integer range.
    #[error("Keep head sequence is outside the supported range")]
    SequenceOutOfRange,
    /// A Keep epoch is zero.
    #[error("Keep epoch must be at least 1")]
    InvalidEpoch,
    /// A Keep epoch exceeds the ATProto safe-integer range.
    #[error("Keep epoch is outside the supported range")]
    EpochOutOfRange,
    /// A record names an epoch outside the verified head.
    #[error("epoch does not match the Keep head")]
    EpochMismatch,
    /// A key is all-zero where usable key material is required.
    #[error("Keep key material must not be all zero")]
    InsecureKeyMaterial,
    /// The `prev` field and `headSeq` disagree about genesis.
    #[error("previous CID and head sequence disagree")]
    InvalidPrev,
    /// A successor's `prev` does not name the previous head CID.
    #[error("previous head CID does not match the chain")]
    PrevMismatch,
    /// A successor's sequence does not directly follow the previous head.
    #[error("Keep head sequence does not directly follow the previous head")]
    SequenceGap,
    /// A successor's epoch is lower than the previous head's epoch.
    #[error("Keep epoch decreased")]
    EpochRegression,
    /// A successor's epoch advanced by more than one.
    #[error("Keep epoch skipped a transition")]
    EpochGap,
    /// The pinned principal device key is absent or has not been active since
    /// genesis.
    #[error("pinned principal device is not an active genesis device")]
    PrincipalNotActive,
    /// A signature key is not the pinned principal device key.
    #[error("signature key is not the pinned principal device")]
    PrincipalSignerMismatch,
    /// A device identifier appears twice.
    #[error("duplicate device identifier")]
    DuplicateDeviceId,
    /// Two devices share a signing key or wrap key.
    #[error("duplicate device signing or wrap key")]
    DuplicateDeviceKey,
    /// A device identifier is absent from the head history.
    #[error("device is not in the head history")]
    UnknownDevice,
    /// A device history entry is inconsistent.
    #[error("device history entry is invalid")]
    InvalidHistory,
    /// Removing a device would leave the Keep with no active device.
    #[error("cannot remove the last active device")]
    LastDevice,
    /// A device removal did not advance the Keep epoch.
    #[error("device removal requires an epoch rotation")]
    RotationRequired,
    /// A recovery-key change did not advance the Keep epoch.
    #[error("recovery-key change requires an epoch rotation")]
    RecoveryRotationRequired,
    /// A valid head has no active device.
    #[error("the Keep head has no active device")]
    NoActiveDevice,
    /// The head exceeds a configured device history bound.
    #[error("Keep device history exceeds the configured limit")]
    HistoryLimit,
    /// A record has no signatures.
    #[error("record has no signatures")]
    MissingSignatures,
    /// A signature key is not authorized for this record.
    #[error("signature key is not authorized")]
    UnknownSigner,
    /// A sender device is not an active device.
    #[error("sender device is not an authorized sender")]
    UnauthorizedSender,
    /// An envelope claims the current epoch from a head before that epoch began.
    #[error("envelope sender was not active when the claimed epoch became current")]
    EnvelopeAuthority,
    /// A signature's `cid` does not match its record content CID.
    #[error("signature CID does not match the record content")]
    SignatureCidMismatch,
    /// A wrapped key is malformed or has the wrong length.
    #[error("invalid Keep envelope")]
    InvalidEnvelope,
    /// A blob reference does not match the Keep blob profile.
    #[error("invalid Keep blob reference")]
    InvalidBlob,
    /// The encrypted logical header is malformed or exceeds its cap.
    #[error("invalid Keep payload header")]
    InvalidHeader,
    /// A Keep AEAD operation failed.
    #[error("Keep authentication failed")]
    Authentication,
    /// A sender head sequence lies outside the verified head history.
    #[error("sender head sequence is outside the head history")]
    SenderHeadOutOfRange,
    /// The reconstructed recovery key does not match the pinned key.
    #[error("recovery key does not match the trust pin")]
    RecoveryKeyMismatch,
    /// An opener was used for the wrong recipient kind.
    #[error("envelope recipient kind does not match the opener")]
    RecipientKindMismatch,
    /// A record does not match the verified head state.
    #[error("record does not match the Keep head")]
    HeadMismatch,
    /// The current head is older than the local checkpoint.
    #[error("Keep head rolled back behind the checkpoint")]
    HeadRollback,
    /// Two different heads share the checkpoint sequence.
    #[error("Keep head equivocation at the checkpoint sequence")]
    HeadEquivocation,
    /// The current index is older than the local checkpoint.
    #[error("Keep index rolled back behind the checkpoint")]
    IndexRollback,
    /// Two different indexes share the checkpoint sequence.
    #[error("Keep index equivocation at the checkpoint sequence")]
    IndexEquivocation,
    /// An index sequence is zero or does not advance by one.
    #[error("Keep index sequence is invalid")]
    IndexSequence,
    /// An indexed object ID does not match the signed item.
    #[error("Keep index entry does not match the signed item")]
    IndexMismatch,
    /// A replacement changes an item's identity, record key, or creation epoch.
    #[error("replacement changes item identity")]
    ReplacementMismatch,
    /// An epoch-link chain is missing a transition.
    #[error("Keep epoch chain is broken")]
    ChainBroken,
    /// An epoch-link chain contains a branch or duplicate transition.
    #[error("Keep key chain contains a branch")]
    ChainBranch,
    /// A Keep cadence or jitter policy is invalid.
    #[error("invalid Keep cadence")]
    InvalidCadence,
    /// A Keep session budget cannot be satisfied.
    #[error("Keep session cadence is unsatisfiable")]
    CadenceUnsatisfiable,
    /// A CID string is not a blessed CIDv1.
    #[error("invalid CID")]
    InvalidCid,
    /// A destructive Keep operation was not explicitly confirmed.
    #[error("Keep shred was not confirmed")]
    ShredNotConfirmed,
    /// A shred plan does not match the current repository inventory.
    #[error("Keep shred plan does not match the current inventory")]
    ShredMismatch,
    /// A live `kitem` already names this object identifier.
    #[error("a live Keep item already uses this object identifier")]
    DuplicateObjectId,
    /// A deletion reported success but the record is still live.
    #[error("the record is still present after deletion")]
    DeleteNotApplied,
    /// No-op material does not match the authenticated existing object.
    #[error("no-op object material does not match the authenticated object")]
    PlaintextMismatch,
    /// The Keep audit found a structural problem or unclean coverage.
    #[error(transparent)]
    Audit(#[from] KeepAuditError),
    /// JSON serialization or deserialization failed.
    #[error("JSON encoding failed")]
    Encoding,
    /// The record cannot be encoded under the ATProto data model.
    #[error(transparent)]
    DataModel(#[from] DataModelError),
    /// A content CID or signature failed attestation validation.
    #[error(transparent)]
    Attest(AttestError),
    /// An HPKE envelope operation failed.
    #[error(transparent)]
    Wrap(#[from] WrapError),
    /// A recovery-share operation failed.
    #[error(transparent)]
    Shamir(#[from] ShamirError),
    /// A `tck-frame/v1` container operation failed.
    #[error(transparent)]
    Container(#[from] ContainerError),
}

impl From<KeyError> for KeepError {
    fn from(error: KeyError) -> Self {
        match error {
            KeyError::Entropy => Self::Entropy,
            KeyError::InvalidLength => Self::InsecureKeyMaterial,
            KeyError::InvalidPublicKey => Self::InvalidPublicKey,
        }
    }
}

impl From<AttestError> for KeepError {
    fn from(error: AttestError) -> Self {
        match error {
            AttestError::DataModel(error) => Self::DataModel(error),
            other => Self::Attest(other),
        }
    }
}

impl From<crate::castle::CastleError> for KeepError {
    fn from(error: crate::castle::CastleError) -> Self {
        match error {
            crate::castle::CastleError::DataModel(error) => Self::DataModel(error),
            crate::castle::CastleError::Attest(error) => Self::from(error),
            crate::castle::CastleError::Authentication => Self::Authentication,
            crate::castle::CastleError::InvalidEnvelope => Self::InvalidEnvelope,
            crate::castle::CastleError::InvalidCid => Self::InvalidCid,
            crate::castle::CastleError::Entropy => Self::Entropy,
            crate::castle::CastleError::InvalidId => Self::InvalidId,
            _ => Self::Encoding,
        }
    }
}

/// Structural failures and unclean coverage from [`crate::keep::KeepAuditor`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KeepAuditError {
    /// Two devices share a signing key or wrap key.
    #[error("duplicate device signing or wrap key")]
    DuplicateDeviceKey,
    /// The audit completed but found stale, missing, or ambiguous records.
    #[error(
        "Keep audit found {stale} stale, {missing} missing, and {ambiguous} ambiguous record(s)"
    )]
    Unclean {
        /// Number of stale records.
        stale: usize,
        /// Number of missing current records.
        missing: usize,
        /// Number of duplicate current-epoch envelopes beyond the first.
        ambiguous: usize,
    },
}
