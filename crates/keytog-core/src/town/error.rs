//! Town error type.

use crate::attest::AttestError;
use crate::datamodel::DataModelError;

/// Errors from Town construction, signing, and verification.
///
/// The variants carry only public record metadata: no key bytes, plaintext, or
/// other secret material appears in an error message.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TownError {
    /// A `did:key` is not multibase base58btc over multicodec `0x1200`.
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
    /// The operating-system CSPRNG failed.
    #[error("operating-system entropy is unavailable")]
    Entropy,
    /// A timestamp is not canonical UTC RFC 3339 with millisecond precision.
    #[error("invalid canonical timestamp")]
    InvalidTimestamp,
    /// A timestamp is outside the supported range.
    #[error("timestamp is outside the supported range")]
    TimestampOutOfRange,
    /// A vault identifier is not a canonical UUID-shaped 16-byte value.
    #[error("invalid vault identifier")]
    InvalidVaultId,
    /// The repository DID is empty.
    #[error("invalid repository DID")]
    InvalidRepositoryDid,
    /// A record has the wrong `$type`.
    #[error("invalid record type: expected {expected}")]
    InvalidRecordType {
        /// The required `$type`.
        expected: &'static str,
    },
    /// A record has a zone other than `town`.
    #[error("invalid Town zone")]
    InvalidZone,
    /// A record's `vaultId` does not match the trust pin.
    #[error("vault identifier does not match the trust pin")]
    VaultMismatch,
    /// A manifest sequence is zero or a non-genesis `new` sequence.
    #[error("genesis manifest sequence must be 1")]
    InvalidManifestSequence,
    /// A manifest sequence exceeds the ATProto safe-integer range.
    #[error("manifest sequence is outside the supported range")]
    ManifestSequenceOutOfRange,
    /// An entry sequence is zero.
    #[error("entry sequence must be at least 1")]
    InvalidEntrySequence,
    /// An entry sequence exceeds [`super::MAX_ENTRY_SEQ`].
    #[error("entry sequence {seq} exceeds the maximum")]
    EntrySequenceOverflow {
        /// The rejected sequence.
        seq: u64,
    },
    /// An entry sequence is not the next expected value.
    #[error("entry sequence {found} does not follow {expected}")]
    EntrySequence {
        /// The expected sequence.
        expected: u64,
        /// The received sequence.
        found: u64,
    },
    /// An entry's in-record `rkey` is not its zero-padded decimal sequence.
    #[error("entry rkey does not match its sequence")]
    RkeyMismatch,
    /// An entry's `prev` does not match the previous record CID.
    #[error("previous entry CID does not match the chain")]
    PrevMismatch,
    /// A Town head does not bind the verified manifest.
    #[error("TownHead does not bind the manifest")]
    HeadManifestMismatch,
    /// A Town head's entry sequence and entry CID disagree with the chain.
    #[error("TownHead entry sequence and entry CID disagree")]
    HeadEntryMismatch,
    /// A writer already advanced past the supplied previous head.
    #[error("writer has already advanced past the supplied head")]
    WriterFork,
    /// An entry sequence and entry CID nullability disagree.
    #[error("entry sequence and entry CID nullability disagree")]
    EntryHeadMismatch,
    /// A record has no signatures.
    #[error("record has no signatures")]
    MissingSignatures,
    /// A signature key is not the TAK or a delegated publisher.
    #[error("signature key is not authorized")]
    UnknownSigner,
    /// A signature's `cid` does not match its record content CID.
    #[error("signature CID does not match the record content")]
    SignatureCidMismatch,
    /// A delegation's vault does not match the manifest vault.
    #[error("delegation vault does not match")]
    DelegationVaultMismatch,
    /// A delegation's scope is not `town.write`.
    #[error("delegation scope is not town.write")]
    DelegationScope,
    /// A delegation's validity interval is inverted.
    #[error("delegation validity interval is invalid")]
    DelegationInterval,
    /// A delegation time is outside the ATProto safe-integer range.
    #[error("delegation time is outside the supported range")]
    DelegationIntervalOutOfRange,
    /// A publisher signature predates every delegation interval.
    #[error("publisher delegation is not yet valid")]
    DelegationNotYetValid,
    /// A publisher signature postdates every delegation interval.
    #[error("publisher delegation has expired")]
    DelegationExpired,
    /// A publisher signature is at or after a revocation time.
    #[error("publisher delegation has been revoked")]
    DelegationRevoked,
    /// A publisher signature falls in a gap between delegation intervals.
    #[error("publisher delegation is not active")]
    DelegationNotCovered,
    /// Two different publisher keys have overlapping active intervals.
    #[error("publisher delegation intervals overlap")]
    DelegationOverlap,
    /// The writer's publisher key is absent from the manifest.
    #[error("publisher is not delegated in this manifest")]
    PublisherNotDelegated,
    /// The TAK signer does not match the trust pin.
    #[error("TAK signer does not match the trust pin")]
    TakSignerMismatch,
    /// A payload is not a JSON object.
    #[error("payload must be a JSON object")]
    PayloadNotObject,
    /// A payload has no non-empty `$type`.
    #[error("payload must have a non-empty $type")]
    PayloadMissingType,
    /// A payload contains an ATProto blob object.
    #[error("payload contains an ATProto blob")]
    BlobNotAllowed,
    /// A CID string is not a blessed CIDv1.
    #[error("invalid CID")]
    InvalidCid,
    /// A CID does not match the recomputed record.
    #[error("CID does not match the recomputed record")]
    CidMismatch,
    /// An anchor's manifest sequence is ahead of the verified manifest.
    #[error("anchor manifest sequence is ahead of the manifest")]
    AnchorManifestAhead,
    /// An anchor's entry sequence is ahead of the Town head.
    #[error("anchor entry sequence is ahead of the TownHead")]
    TruncatedHead,
    /// An anchored entry does not match the chain at its sequence.
    #[error("anchored entry does not match the chain")]
    AnchorEntryMismatch,
    /// The anchored entry never appeared in the pushed chain.
    #[error("anchored entry was not present in the chain")]
    AnchorEntryMissing,
    /// A newer anchor has a lower manifest or entry sequence.
    #[error("anchor sequence moved backwards")]
    AnchorRollback,
    /// Two anchors at the same sequence carry different CIDs.
    #[error("anchors at the same sequence disagree")]
    AnchorEquivocation,
    /// An anchor belongs to another vault.
    #[error("anchor vault does not match")]
    AnchorVaultMismatch,
    /// A Town head sequence is outside the supported range.
    #[error("TownHead sequence is outside the supported range")]
    HeadSequenceOutOfRange,
    /// JSON serialization of a record failed.
    #[error("JSON encoding failed")]
    Encoding,
    /// The record cannot be encoded under the ATProto data model.
    #[error(transparent)]
    DataModel(#[from] DataModelError),
    /// A content CID or signature failed attestation validation.
    #[error(transparent)]
    Attest(AttestError),
}

impl From<AttestError> for TownError {
    fn from(error: AttestError) -> Self {
        match error {
            AttestError::DataModel(error) => Self::DataModel(error),
            other => Self::Attest(other),
        }
    }
}
