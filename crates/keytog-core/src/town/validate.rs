//! Shared manifest, head, delegation, and anchor validation.

use atproto_dasl::CidCore;
use serde_json::Value;

use crate::datamodel;
use crate::town::keys::{PublisherPublicKey, TakPublicKey};
use crate::town::model::{
    InlineSignature, PublisherDelegation, TownAnchor, TownEntry, TownHead, TownManifest, to_value,
};
use crate::town::sign::signature_content_cid;
use crate::town::timestamp::parse_timestamp;
use crate::town::{
    ANCHOR_TYPE, DELEGATION_TYPE, ENTRY_TYPE, MANIFEST_TYPE, MAX_ENTRY_SEQ, MAX_SAFE_INTEGER,
    SCOPE, SIGNATURE_TYPE, TOWN_HEAD_TYPE, TownError, TownTrustPin, ZONE,
};

/// A validated publisher delegation entry.
#[derive(Clone)]
pub(crate) struct DelegationState {
    pub(crate) key: PublisherPublicKey,
    pub(crate) not_before: u64,
    pub(crate) not_after: u64,
    pub(crate) revoked_at: Option<u64>,
}

/// A validated manifest.
pub(crate) struct ManifestState {
    pub(crate) cid: CidCore,
    pub(crate) seq: u64,
    pub(crate) tak: TakPublicKey,
    pub(crate) tak_did_key: String,
    pub(crate) delegations: Vec<DelegationState>,
}

/// A validated Town head.
pub(crate) struct HeadState {
    pub(crate) entry_seq: u64,
    pub(crate) entry_head: Option<CidCore>,
}

/// A validated local anchor.
pub(crate) struct AnchorState {
    pub(crate) manifest_cid: CidCore,
    pub(crate) manifest_seq: u64,
    pub(crate) entry_seq: u64,
    pub(crate) entry_head: Option<CidCore>,
}

/// Validates a manifest against the trusted pin.
pub(crate) fn validate_manifest(
    manifest: &TownManifest,
    pin: &TownTrustPin,
) -> Result<ManifestState, TownError> {
    if manifest.record_type() != MANIFEST_TYPE {
        return Err(TownError::InvalidRecordType {
            expected: MANIFEST_TYPE,
        });
    }
    if manifest.zone() != ZONE {
        return Err(TownError::InvalidZone);
    }
    if manifest.vault_id() != pin.vault_id_text() {
        return Err(TownError::VaultMismatch);
    }
    let seq = manifest.manifest_seq();
    if seq == 0 {
        return Err(TownError::InvalidManifestSequence);
    }
    check_safe_integer(seq, TownError::ManifestSequenceOutOfRange)?;
    parse_timestamp(manifest.created_at())?;

    if manifest.tak_did_key() != pin.tak_did_key() {
        return Err(TownError::TakSignerMismatch);
    }
    if manifest.tak_public_key().as_slice() != pin.tak_public_key().to_sec1_compressed() {
        return Err(TownError::InvalidPublicKey);
    }

    let value = to_value(manifest)?;
    verify_tak_signatures(&value, manifest.signatures(), pin)?;

    let mut delegations = Vec::with_capacity(manifest.publisher_delegations().len());
    for delegation in manifest.publisher_delegations() {
        delegations.push(validate_delegation(delegation, pin)?);
    }
    check_delegation_overlaps(&delegations)?;

    let cid = datamodel::record_cid(&value).map_err(TownError::from)?;
    Ok(ManifestState {
        cid,
        seq,
        tak: pin.tak_public_key().clone(),
        tak_did_key: pin.tak_did_key().to_string(),
        delegations,
    })
}

/// Validates one delegation and returns its parsed state.
pub(crate) fn validate_delegation(
    delegation: &PublisherDelegation,
    pin: &TownTrustPin,
) -> Result<DelegationState, TownError> {
    if delegation.record_type() != DELEGATION_TYPE {
        return Err(TownError::InvalidRecordType {
            expected: DELEGATION_TYPE,
        });
    }
    if delegation.vault_id() != pin.vault_id_text() {
        return Err(TownError::DelegationVaultMismatch);
    }
    if delegation.scope() != SCOPE {
        return Err(TownError::DelegationScope);
    }
    let not_before = delegation.not_before();
    let not_after = delegation.not_after();
    check_safe_integer(not_before, TownError::DelegationIntervalOutOfRange)?;
    check_safe_integer(not_after, TownError::DelegationIntervalOutOfRange)?;
    if not_before > not_after {
        return Err(TownError::DelegationInterval);
    }
    if let Some(revoked_at) = delegation.revoked_at() {
        check_safe_integer(revoked_at, TownError::DelegationIntervalOutOfRange)?;
    }

    let key = PublisherPublicKey::from_did_key(delegation.key())?;
    let value = to_value(delegation)?;
    verify_tak_signatures(&value, delegation.signatures(), pin)?;
    Ok(DelegationState {
        key,
        not_before,
        not_after,
        revoked_at: delegation.revoked_at(),
    })
}

/// Validates a Town head against a validated manifest and pin.
pub(crate) fn validate_head(
    head: &TownHead,
    manifest: &ManifestState,
    pin: &TownTrustPin,
) -> Result<HeadState, TownError> {
    if head.record_type() != TOWN_HEAD_TYPE {
        return Err(TownError::InvalidRecordType {
            expected: TOWN_HEAD_TYPE,
        });
    }
    if head.zone() != ZONE {
        return Err(TownError::InvalidZone);
    }
    if head.vault_id() != pin.vault_id_text() {
        return Err(TownError::VaultMismatch);
    }
    let manifest_cid = parse_record_cid(head.manifest_cid())?;
    if manifest_cid != manifest.cid || head.manifest_seq() != manifest.seq {
        return Err(TownError::HeadManifestMismatch);
    }
    let entry_seq = head.entry_seq();
    check_entry_seq(entry_seq)?;
    let entry_head = match head.entry_head() {
        Some(text) => Some(parse_record_cid(text)?),
        None => None,
    };
    if (entry_seq == 0) != entry_head.is_none() {
        return Err(TownError::EntryHeadMismatch);
    }
    parse_timestamp(head.created_at())?;

    let value = to_value(head)?;
    verify_record_signatures(&value, head.signatures(), manifest, pin.repository_did())?;
    Ok(HeadState {
        entry_seq,
        entry_head,
    })
}

/// Validates a local anchor against the manifest, head, and pin.
pub(crate) fn validate_anchor(
    anchor: &TownAnchor,
    manifest: &ManifestState,
    head: &HeadState,
    pin: &TownTrustPin,
) -> Result<AnchorState, TownError> {
    if anchor.record_type() != ANCHOR_TYPE {
        return Err(TownError::InvalidRecordType {
            expected: ANCHOR_TYPE,
        });
    }
    if anchor.vault_id() != pin.vault_id_text() {
        return Err(TownError::AnchorVaultMismatch);
    }
    let manifest_cid = parse_record_cid(anchor.manifest_cid())?;
    let manifest_seq = anchor.manifest_seq();
    if manifest_seq == 0 {
        return Err(TownError::InvalidManifestSequence);
    }
    check_safe_integer(manifest_seq, TownError::ManifestSequenceOutOfRange)?;
    if manifest_seq > manifest.seq {
        return Err(TownError::AnchorManifestAhead);
    }
    if manifest_seq == manifest.seq && manifest_cid != manifest.cid {
        return Err(TownError::AnchorEquivocation);
    }

    let entry_seq = anchor.entry_seq();
    check_entry_seq(entry_seq)?;
    let entry_head = match anchor.entry_head() {
        Some(text) => Some(parse_record_cid(text)?),
        None => None,
    };
    if (entry_seq == 0) != entry_head.is_none() {
        return Err(TownError::EntryHeadMismatch);
    }
    if entry_seq > head.entry_seq {
        return Err(TownError::TruncatedHead);
    }
    if entry_seq == head.entry_seq && entry_head != head.entry_head {
        return Err(TownError::AnchorEquivocation);
    }
    check_safe_integer(anchor.anchored_at(), TownError::TimestampOutOfRange)?;

    let value = to_value(anchor)?;
    verify_tak_signatures(&value, anchor.signatures(), pin)?;
    Ok(AnchorState {
        manifest_cid,
        manifest_seq,
        entry_seq,
        entry_head,
    })
}

/// Validates an entry's static shape and signatures.
///
/// The caller checks the sequence, `prev`, and anchor position.
pub(crate) fn validate_entry_static(
    entry: &TownEntry,
    manifest: &ManifestState,
    repository_did: &str,
    vault_id_text: &str,
) -> Result<Value, TownError> {
    if entry.record_type() != ENTRY_TYPE {
        return Err(TownError::InvalidRecordType {
            expected: ENTRY_TYPE,
        });
    }
    if entry.zone() != ZONE {
        return Err(TownError::InvalidZone);
    }
    if entry.vault_id() != vault_id_text {
        return Err(TownError::VaultMismatch);
    }
    parse_timestamp(entry.created_at())?;

    let payload = entry.payload();
    let payload_object = payload.as_object().ok_or(TownError::PayloadNotObject)?;
    if !payload_object
        .get("$type")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.is_empty())
    {
        return Err(TownError::PayloadMissingType);
    }

    let value = to_value(entry)?;
    verify_record_signatures(&value, entry.signatures(), manifest, repository_did)?;
    Ok(value)
}

/// Verifies that every signature is a TAK signature over the record content.
pub(crate) fn verify_tak_signatures(
    record: &Value,
    signatures: &[InlineSignature],
    pin: &TownTrustPin,
) -> Result<(), TownError> {
    if signatures.is_empty() {
        return Err(TownError::MissingSignatures);
    }
    for signature in signatures {
        if signature.record_type() != SIGNATURE_TYPE {
            return Err(TownError::InvalidRecordType {
                expected: SIGNATURE_TYPE,
            });
        }
        if signature.key() != pin.tak_did_key() {
            return Err(TownError::UnknownSigner);
        }
        let cid = signature_content_cid(record, signature, pin.repository_did())?;
        if signature.cid() != cid.to_string() {
            return Err(TownError::SignatureCidMismatch);
        }
        parse_timestamp(signature.issued_at())?;
        pin.tak_public_key()
            .verify_low_s(cid.to_bytes().as_slice(), signature.signature_bytes())?;
    }
    Ok(())
}

/// Verifies a record signed by the TAK or a delegated publisher.
pub(crate) fn verify_record_signatures(
    record: &Value,
    signatures: &[InlineSignature],
    manifest: &ManifestState,
    repository: &str,
) -> Result<(), TownError> {
    if signatures.is_empty() {
        return Err(TownError::MissingSignatures);
    }
    for signature in signatures {
        if signature.record_type() != SIGNATURE_TYPE {
            return Err(TownError::InvalidRecordType {
                expected: SIGNATURE_TYPE,
            });
        }
        let cid = signature_content_cid(record, signature, repository)?;
        if signature.cid() != cid.to_string() {
            return Err(TownError::SignatureCidMismatch);
        }
        let issued_at = parse_timestamp(signature.issued_at())?;
        if signature.key() == manifest.tak_did_key {
            manifest
                .tak
                .verify_low_s(cid.to_bytes().as_slice(), signature.signature_bytes())?;
            continue;
        }
        let delegation = manifest
            .delegations
            .iter()
            .find(|delegation| delegation.key.did_key() == signature.key())
            .ok_or(TownError::UnknownSigner)?;
        delegation
            .key
            .verify_low_s(cid.to_bytes().as_slice(), signature.signature_bytes())?;
        delegation_allows(&manifest.delegations, signature.key(), issued_at)?;
    }
    Ok(())
}

/// Checks whether a publisher signature at `issued_at` is authorized.
pub(crate) fn delegation_allows(
    delegations: &[DelegationState],
    key: &str,
    issued_at: i64,
) -> Result<(), TownError> {
    let entries: Vec<&DelegationState> = delegations
        .iter()
        .filter(|delegation| delegation.key.did_key() == key)
        .collect();
    if entries.is_empty() {
        return Err(TownError::UnknownSigner);
    }
    if issued_at < 0 {
        return Err(TownError::DelegationNotCovered);
    }
    let unix = u64::try_from(issued_at).map_err(|_| TownError::DelegationNotCovered)?;
    if entries
        .iter()
        .any(|delegation| delegation.revoked_at.is_some_and(|revoked| revoked <= unix))
    {
        return Err(TownError::DelegationRevoked);
    }
    if entries
        .iter()
        .any(|delegation| delegation.not_before <= unix && unix <= delegation.not_after)
    {
        return Ok(());
    }
    if entries
        .iter()
        .all(|delegation| unix < delegation.not_before)
    {
        return Err(TownError::DelegationNotYetValid);
    }
    if entries.iter().all(|delegation| unix > delegation.not_after) {
        return Err(TownError::DelegationExpired);
    }
    Err(TownError::DelegationNotCovered)
}

/// Checks whether a publisher may write at `now`.
pub(crate) fn delegation_allows_now(
    delegations: &[DelegationState],
    key: &str,
    now: u64,
) -> Result<(), TownError> {
    let entries: Vec<&DelegationState> = delegations
        .iter()
        .filter(|delegation| delegation.key.did_key() == key)
        .collect();
    if entries.is_empty() {
        return Err(TownError::PublisherNotDelegated);
    }
    if entries
        .iter()
        .any(|delegation| delegation.revoked_at.is_some_and(|revoked| revoked <= now))
    {
        return Err(TownError::DelegationRevoked);
    }
    if entries
        .iter()
        .any(|delegation| delegation.not_before <= now && now <= delegation.not_after)
    {
        return Ok(());
    }
    if entries.iter().all(|delegation| now < delegation.not_before) {
        return Err(TownError::DelegationNotYetValid);
    }
    if entries.iter().all(|delegation| now > delegation.not_after) {
        return Err(TownError::DelegationExpired);
    }
    Err(TownError::DelegationNotCovered)
}

/// Rejects overlapping active intervals between different publisher keys.
pub(crate) fn check_delegation_overlaps(delegations: &[DelegationState]) -> Result<(), TownError> {
    for (index, first) in delegations.iter().enumerate() {
        for second in delegations.iter().skip(index + 1) {
            if first.key == second.key {
                continue;
            }
            let (Some(first_end), Some(second_end)) = (active_end(first), active_end(second))
            else {
                continue;
            };
            if first.not_before <= second_end && second.not_before <= first_end {
                return Err(TownError::DelegationOverlap);
            }
        }
    }
    Ok(())
}

/// Returns the last second a delegation can authorize, or `None` if empty.
fn active_end(delegation: &DelegationState) -> Option<u64> {
    match delegation.revoked_at {
        Some(revoked) if revoked <= delegation.not_before => None,
        Some(revoked) => Some(delegation.not_after.min(revoked - 1)),
        None => Some(delegation.not_after),
    }
}

/// Checks an entry sequence against the 12-digit limit; zero is allowed for
/// heads and anchors.
pub(crate) fn check_entry_seq(seq: u64) -> Result<(), TownError> {
    if seq > MAX_ENTRY_SEQ {
        return Err(TownError::EntrySequenceOverflow { seq });
    }
    Ok(())
}

/// Checks a value against the ATProto safe-integer limit.
pub(crate) fn check_safe_integer(value: u64, error: TownError) -> Result<(), TownError> {
    if value > MAX_SAFE_INTEGER {
        return Err(error);
    }
    Ok(())
}

/// Parses a blessed CIDv1 dag-cbor SHA-256 string.
pub(crate) fn parse_record_cid(text: &str) -> Result<CidCore, TownError> {
    let cid: CidCore = text.parse().map_err(|_| TownError::InvalidCid)?;
    let bytes = cid.to_bytes();
    match bytes.as_slice() {
        [0x01, 0x71, 0x12, 0x20, ..] if bytes.len() == 36 => Ok(cid),
        _ => Err(TownError::InvalidCid),
    }
}
