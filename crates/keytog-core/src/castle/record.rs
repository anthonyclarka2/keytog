//! Shared authorization and shape checks for Castle records.
//!
//! Envelopes, items, and grants all bind to a [`VerifiedCastleHead`] and derive
//! their sender from retained head history. These helpers live in one module so
//! every record type applies the same rules.

use crate::castle::{CASTLE_ZONE, CastleDevice, CastleError, CastleHead, VerifiedCastleHead};
use crate::town::TownTrustPin;

/// Checks the record `$type`, zone, and vault against the trust pin.
pub(crate) fn check_common(
    record_type: &str,
    expected: &'static str,
    vault_id: &str,
    zone: &str,
    trust_pin: &TownTrustPin,
) -> Result<(), CastleError> {
    if record_type != expected {
        return Err(CastleError::InvalidRecordType { expected });
    }
    if zone != CASTLE_ZONE {
        return Err(CastleError::InvalidZone);
    }
    if vault_id != trust_pin.vault_id_text() {
        return Err(CastleError::VaultMismatch);
    }
    Ok(())
}

/// Finds an active-or-removed device by its signing `did:key`.
pub(crate) fn signing_device<'a>(
    head: &'a CastleHead,
    did_key: &str,
) -> Result<&'a CastleDevice, CastleError> {
    head.devices()
        .iter()
        .find(|device| device.signing_key() == did_key)
        .ok_or(CastleError::UnknownDevice)
}

/// Finds a sender device that was active at the claimed head sequence.
pub(crate) fn sender_device<'a>(
    head: &'a VerifiedCastleHead<'_>,
    sender_device_id: crate::castle::CastleId,
    sender_head_seq: u64,
) -> Result<&'a CastleDevice, CastleError> {
    if sender_head_seq == 0 || sender_head_seq > head.head_seq() {
        return Err(CastleError::SenderHeadOutOfRange);
    }
    let device = head
        .device(sender_device_id)
        .ok_or(CastleError::UnknownDevice)?;
    if !device.is_active_at(sender_head_seq) {
        return Err(CastleError::UnauthorizedSender);
    }
    Ok(device)
}

/// Finds a sender device that was an active principal device at the claimed
/// head sequence.
pub(crate) fn principal_sender<'a>(
    head: &'a VerifiedCastleHead<'_>,
    sender_device_id: crate::castle::CastleId,
    sender_head_seq: u64,
) -> Result<&'a CastleDevice, CastleError> {
    let device = sender_device(head, sender_device_id, sender_head_seq)?;
    if !head.is_principal_device_active_at(sender_device_id, sender_head_seq) {
        return Err(CastleError::UnauthorizedSender);
    }
    Ok(device)
}
