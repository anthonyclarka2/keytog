//! Castle error type.

use crate::attest::AttestError;
use crate::datamodel::DataModelError;
use crate::town::TownError;
use crate::wrap::WrapError;

/// Errors from Castle construction, signing, and verification.
///
/// Messages and variants carry only public record metadata. No key bytes,
/// plaintext, or logical metadata appear in an error.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CastleError {
    /// A Castle identifier is not 26 canonical lowercase base32 characters.
    #[error("invalid Castle identifier")]
    InvalidId,
    /// The operating-system CSPRNG failed.
    #[error("operating-system entropy is unavailable")]
    Entropy,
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
    /// A record's zone is not `castle`.
    #[error("invalid Castle zone")]
    InvalidZone,
    /// A record's `vaultId` does not match the trust pin.
    #[error("vault identifier does not match the trust pin")]
    VaultMismatch,
    /// A Castle head sequence is zero.
    #[error("Castle head sequence must be at least 1")]
    InvalidSequence,
    /// A Castle head sequence exceeds the ATProto safe-integer range.
    #[error("Castle head sequence is outside the supported range")]
    SequenceOutOfRange,
    /// A Castle epoch is zero.
    #[error("Castle epoch must be at least 1")]
    InvalidEpoch,
    /// A rotation input is all-zero key material.
    #[error("Castle rotation key material must not be all zero")]
    InsecureKeyMaterial,
    /// A Castle epoch exceeds the ATProto safe-integer range.
    #[error("Castle epoch is outside the supported range")]
    EpochOutOfRange,
    /// The `prev` field and `headSeq` disagree about genesis.
    #[error("previous CID and head sequence disagree")]
    InvalidPrev,
    /// A successor's `prev` does not name the previous head CID.
    #[error("previous head CID does not match the chain")]
    PrevMismatch,
    /// A successor's sequence does not directly follow the previous head.
    #[error("Castle head sequence does not directly follow the previous head")]
    SequenceGap,
    /// A successor's epoch is lower than the previous head's epoch.
    #[error("Castle epoch decreased")]
    EpochRegression,
    /// A successor's epoch advanced by more than one.
    #[error("Castle epoch skipped a transition")]
    EpochGap,
    /// `principalMemberId` does not name a member.
    #[error("principal member is not present")]
    PrincipalNotMember,
    /// The principal member cannot be removed.
    #[error("the principal member cannot be removed")]
    PrincipalRemoval,
    /// A member identifier appears twice.
    #[error("duplicate member identifier")]
    DuplicateMemberId,
    /// A device identifier appears twice.
    #[error("duplicate device identifier")]
    DuplicateDeviceId,
    /// A PUK identifier appears twice.
    #[error("duplicate PUK identifier")]
    DuplicatePukId,
    /// A member identifier is absent from the head history.
    #[error("member is not in the head history")]
    UnknownMember,
    /// A device identifier is absent from the head history.
    #[error("device is not in the head history")]
    UnknownDevice,
    /// A member or device history entry is inconsistent.
    #[error("member history entry is invalid")]
    InvalidHistory,
    /// Removing a device would leave its member with no active device.
    #[error("cannot remove a member's last active device")]
    LastDevice,
    /// An active member has no active device in the head.
    #[error("an active Castle member has no active device")]
    ActiveMemberWithoutDevice,
    /// The head exceeds a configured member, device, or history bound.
    #[error("Castle history exceeds the configured limit")]
    HistoryLimit,
    /// A record has no signatures.
    #[error("record has no signatures")]
    MissingSignatures,
    /// A signature key is not the pinned TAK.
    #[error("signature key is not the pinned TAK")]
    TakSignerMismatch,
    /// A signature key is not authorized for this record.
    #[error("signature key is not authorized")]
    UnknownSigner,
    /// A signature's `cid` does not match its record content CID.
    #[error("signature CID does not match the record content")]
    SignatureCidMismatch,
    /// A wrapped key is malformed or has the wrong length.
    #[error("invalid Castle envelope")]
    InvalidEnvelope,
    /// A Castle AEAD operation failed.
    #[error("Castle authentication failed")]
    Authentication,
    /// A sender head sequence lies outside the verified head history.
    #[error("sender head sequence is outside the head history")]
    SenderHeadOutOfRange,
    /// A sender device is not an active principal device.
    #[error("sender device is not an authorized sender")]
    UnauthorizedSender,
    /// An envelope or rotation does not match the head state.
    #[error("record does not match the Castle head")]
    HeadMismatch,
    /// An opened PUK does not derive the head's public key.
    #[error("PUK does not match the head")]
    PukMismatch,
    /// A record names an epoch outside the head's history.
    #[error("epoch does not match the Castle head")]
    EpochMismatch,
    /// A mousehole item has no inline DEK and no usable grant.
    #[error("item requires a grant")]
    NotGranted,
    /// A blob reference does not match the Castle blob profile.
    #[error("invalid Castle blob reference")]
    InvalidBlob,
    /// A grant does not match its item, recipient, or PUK state.
    #[error("grant does not match the item or recipient")]
    GrantMismatch,
    /// The encrypted logical header is malformed or exceeds its cap.
    #[error("invalid Castle payload header")]
    InvalidHeader,
    /// The current head is older than the local checkpoint.
    #[error("Castle head rolled back behind the checkpoint")]
    HeadRollback,
    /// Two different heads share the checkpoint sequence.
    #[error("Castle head equivocation at the checkpoint sequence")]
    HeadEquivocation,
    /// The Castle audit found a structural problem or unclean coverage.
    #[error(transparent)]
    Audit(#[from] CastleAuditError),
    /// A Castle cadence or jitter policy is invalid.
    #[error("invalid Castle cadence")]
    InvalidCadence,
    /// A Castle session budget cannot be satisfied.
    #[error("Castle session cadence is unsatisfiable")]
    CadenceUnsatisfiable,
    /// An epoch-link chain is missing a transition.
    #[error("Castle epoch chain is broken")]
    ChainBroken,
    /// An epoch-link or PUK chain contains a branch or cycle.
    #[error("Castle key chain contains a branch or cycle")]
    ChainBranch,
    /// A PUK rotation does not bind the head member.
    #[error("PUK rotation does not match the head")]
    RotationMismatch,
    /// A PUK chain is missing a rotation or generation.
    #[error("PUK chain is broken")]
    PukChainBroken,
    /// A CID string is not a blessed CIDv1.
    #[error("invalid CID")]
    InvalidCid,
    /// JSON serialization of a record failed.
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
}

impl From<AttestError> for CastleError {
    fn from(error: AttestError) -> Self {
        match error {
            AttestError::DataModel(error) => Self::DataModel(error),
            other => Self::Attest(other),
        }
    }
}

/// Structural failures and unclean coverage from [`crate::castle::CastleAuditor`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CastleAuditError {
    /// Two members share one PUK public key.
    #[error("duplicate member PUK public key")]
    DuplicatePukKey,
    /// Two devices share a signing key or wrap key.
    #[error("duplicate device signing or wrap key")]
    DuplicateDeviceKey,
    /// The audit completed but found stale or missing records.
    #[error("Castle audit found {stale} stale and {missing} missing record(s)")]
    Unclean {
        /// Number of stale records.
        stale: usize,
        /// Number of missing current records.
        missing: usize,
    },
}

impl From<TownError> for CastleError {
    fn from(error: TownError) -> Self {
        match error {
            TownError::DataModel(error) => Self::DataModel(error),
            TownError::Attest(error) => Self::from(error),
            TownError::InvalidPublicKey => Self::InvalidPublicKey,
            _ => Self::InvalidSignatureEncoding,
        }
    }
}
