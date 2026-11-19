//! Shared authorization and shape checks for Keep records.
//!
//! Envelopes, items, indexes, and epoch links bind to a
//! [`crate::keep::VerifiedKeepHead`] and derive their sender from retained head
//! history. These helpers live in one module so every record type applies the
//! same rules.

use crate::keep::{KEEP_ZONE, KeepDevice, KeepError, KeepHead, KeepId, VerifiedKeepHead};

/// Checks the record `$type`, zone, and vault against the trust pin.
pub(crate) fn check_common(
    record_type: &str,
    expected: &'static str,
    vault_id: &str,
    zone: &str,
    trust_pin: &crate::keep::KeepTrustPin,
) -> Result<(), KeepError> {
    if record_type != expected {
        return Err(KeepError::InvalidRecordType { expected });
    }
    if zone != KEEP_ZONE {
        return Err(KeepError::InvalidZone);
    }
    if vault_id != trust_pin.vault_id_text() {
        return Err(KeepError::VaultMismatch);
    }
    Ok(())
}

/// Finds a device by its signing `did:key`, including removed devices.
pub(crate) fn signing_device<'a>(
    head: &'a KeepHead,
    did_key: &str,
) -> Result<&'a KeepDevice, KeepError> {
    head.devices()
        .iter()
        .find(|device| device.signing_key() == did_key)
        .ok_or(KeepError::UnknownDevice)
}

/// Finds a sender device that was active at the claimed head sequence.
pub(crate) fn sender_device<'a>(
    head: &VerifiedKeepHead<'a>,
    sender_device_id: KeepId,
    sender_head_seq: u64,
) -> Result<&'a KeepDevice, KeepError> {
    if sender_head_seq == 0 || sender_head_seq > head.head_seq() {
        return Err(KeepError::SenderHeadOutOfRange);
    }
    let device = head
        .device(sender_device_id)
        .ok_or(KeepError::UnknownDevice)?;
    if !device.is_active_at(sender_head_seq) {
        return Err(KeepError::UnauthorizedSender);
    }
    Ok(device)
}
