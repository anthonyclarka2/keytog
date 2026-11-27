//! Keep envelopes, backward epoch links, and the epoch resolver.
//!
//! Every record is verified before any HPKE or symmetric unwrap. Sender
//! authorization comes from the retained Keep head history, never from the
//! envelope itself.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::castle::zone::{WRAPPED_KEY_LEN, unwrap_previous_epoch, wrap_previous_epoch};
use crate::castle::{CastleError, DeviceWrapKey};
use crate::keep::aad::{keep_epoch_link_aad, kenvelope_aad, kenvelope_recovery_aad};
use crate::keep::keys::{KeepSignature, sign_keep_record, verify_keep_signature};
use crate::keep::record::{check_common, sender_device, signing_device};
use crate::keep::{
    KEEP_EPOCH_LINK_TYPE, KEEP_ZONE, KENVELOPE_TYPE, KeepError, KeepId, KeepTrustPin,
    VerifiedKeepHead, record_value,
};
use crate::keys::{EpochKey, XWingPrivateKey, XWingPublicKey};
use crate::town::Bytes;
use crate::wrap::{KeyEnvelope, open_secret, seal_secret};

/// A `dev.keytog.kenvelope` record wrapping the Keep epoch key to one recipient.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Kenvelope {
    #[serde(rename = "$type")]
    pub(crate) record_type: String,
    pub(crate) vault_id: String,
    pub(crate) zone: String,
    pub(crate) rkey: KeepId,
    pub(crate) epoch: u64,
    #[serde(deserialize_with = "deserialize_explicit_option")]
    pub(crate) device_id: Option<KeepId>,
    pub(crate) wrapped: Bytes,
    pub(crate) sender_device_id: KeepId,
    pub(crate) sender_head_seq: u64,
    #[serde(default)]
    pub(crate) signatures: Vec<KeepSignature>,
}

impl Kenvelope {
    /// Seals the current Keep epoch key to one active device.
    ///
    /// `head` must be the target, already verified head. The signer must be a
    /// device active in that head.
    ///
    /// # Errors
    ///
    /// Returns a signature, sender-authorization, head-binding, or HPKE error.
    pub fn seal_device(
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
        signer: &crate::castle::DeviceSigningKey,
        recipient_device_id: KeepId,
        epoch_key: &EpochKey,
    ) -> Result<Self, KeepError> {
        head.ensure_trust_pin(trust_pin)?;
        if epoch_key.epoch() != head.epoch() {
            return Err(KeepError::EpochMismatch);
        }
        if epoch_key.is_zero() {
            return Err(KeepError::InsecureKeyMaterial);
        }
        let sender = signing_device(head.head(), &signer.did_key())?;
        if !sender.is_active_at(head.head_seq()) {
            return Err(KeepError::UnauthorizedSender);
        }
        let recipient = head
            .device(recipient_device_id)
            .ok_or(KeepError::UnknownDevice)?;
        if !recipient.is_active_at(head.head_seq()) {
            return Err(KeepError::UnknownDevice);
        }
        let aad = kenvelope_aad(
            trust_pin.vault_id(),
            epoch_key.epoch(),
            recipient_device_id,
            sender.device_id(),
            head.head_seq(),
        );
        let recipient_key = XWingPublicKey::try_from(recipient.wrap_key().as_slice())
            .map_err(|_| KeepError::InvalidPublicKey)?;
        let wrapped = seal_secret(&recipient_key, epoch_key.expose_secret(), &aad)?;
        Self::build(
            trust_pin,
            head,
            signer,
            sender.device_id(),
            Some(recipient_device_id),
            epoch_key.epoch(),
            wrapped.to_bytes(),
        )
    }

    /// Seals the current Keep epoch key to the pinned recovery key.
    ///
    /// # Errors
    ///
    /// Returns a signature, sender-authorization, head-binding, or HPKE error.
    pub fn seal_recovery(
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
        signer: &crate::castle::DeviceSigningKey,
        epoch_key: &EpochKey,
    ) -> Result<Self, KeepError> {
        head.ensure_trust_pin(trust_pin)?;
        if epoch_key.epoch() != head.epoch() {
            return Err(KeepError::EpochMismatch);
        }
        if epoch_key.is_zero() {
            return Err(KeepError::InsecureKeyMaterial);
        }
        let sender = signing_device(head.head(), &signer.did_key())?;
        if !sender.is_active_at(head.head_seq()) {
            return Err(KeepError::UnauthorizedSender);
        }
        let aad = kenvelope_recovery_aad(
            trust_pin.vault_id(),
            epoch_key.epoch(),
            sender.device_id(),
            head.head_seq(),
        );
        let wrapped = seal_secret(trust_pin.pk_recovery(), epoch_key.expose_secret(), &aad)?;
        Self::build(
            trust_pin,
            head,
            signer,
            sender.device_id(),
            None,
            epoch_key.epoch(),
            wrapped.to_bytes(),
        )
    }

    #[allow(clippy::too_many_arguments)] // The wire record has seven bound fields.
    fn build(
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
        signer: &crate::castle::DeviceSigningKey,
        sender_device_id: KeepId,
        device_id: Option<KeepId>,
        epoch: u64,
        wrapped: [u8; crate::wrap::KEY_ENVELOPE_LEN],
    ) -> Result<Self, KeepError> {
        let mut envelope = Self {
            record_type: KENVELOPE_TYPE.to_string(),
            vault_id: trust_pin.vault_id_text().to_string(),
            zone: KEEP_ZONE.to_string(),
            rkey: KeepId::generate()?,
            epoch,
            device_id,
            wrapped: Bytes::new(wrapped.to_vec()),
            sender_device_id,
            sender_head_seq: head.head_seq(),
            signatures: Vec::new(),
        };
        let value = record_value(&envelope)?;
        envelope.signatures.push(sign_keep_record(
            &value,
            signer,
            trust_pin.repository_did(),
        )?);
        Ok(envelope)
    }

    /// Returns the record `$type`.
    #[must_use]
    pub fn record_type(&self) -> &str {
        &self.record_type
    }

    /// Returns the in-record record key.
    #[must_use]
    pub const fn rkey(&self) -> KeepId {
        self.rkey
    }

    /// Returns the Keep epoch.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Returns the device recipient, or `None` for the recovery recipient.
    #[must_use]
    pub const fn device_id(&self) -> Option<KeepId> {
        self.device_id
    }

    /// Returns whether this envelope is addressed to the recovery key.
    #[must_use]
    pub const fn is_recovery(&self) -> bool {
        self.device_id.is_none()
    }

    /// Returns the encoded HPKE envelope.
    #[must_use]
    pub fn wrapped(&self) -> &Bytes {
        &self.wrapped
    }

    /// Returns the sender device identifier.
    #[must_use]
    pub const fn sender_device_id(&self) -> KeepId {
        self.sender_device_id
    }

    /// Returns the head sequence the sender claimed.
    #[must_use]
    pub const fn sender_head_seq(&self) -> u64 {
        self.sender_head_seq
    }

    /// Returns the signature list.
    #[must_use]
    pub fn signatures(&self) -> &[KeepSignature] {
        &self.signatures
    }

    /// Verifies the envelope's static shape and sender signature.
    ///
    /// This checks the signature before any HPKE opening. A current-epoch
    /// envelope must be authored by a device that is still active at the
    /// verified tip, and (when the verified chain proves the transition)
    /// inside the epoch it claims: a device removed by the rotation that
    /// introduced the epoch, or a device that pre-signed a future epoch
    /// before it began, is rejected.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError`] for a malformed record, an inactive or unknown
    /// sender, [`KeepError::EnvelopeAuthority`] for a pre-epoch signature, or
    /// an invalid signature.
    pub fn verify(
        &self,
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
    ) -> Result<(), KeepError> {
        head.ensure_trust_pin(trust_pin)?;
        check_common(
            &self.record_type,
            KENVELOPE_TYPE,
            &self.vault_id,
            &self.zone,
            trust_pin,
        )?;
        if self.epoch == 0 || self.epoch > head.epoch() {
            return Err(KeepError::EpochMismatch);
        }
        if self.wrapped.as_slice().len() != crate::wrap::KEY_ENVELOPE_LEN {
            return Err(KeepError::InvalidEnvelope);
        }
        if let Some(device_id) = self.device_id {
            let device = head.device(device_id).ok_or(KeepError::UnknownDevice)?;
            if !device.is_active_at(self.sender_head_seq) {
                return Err(KeepError::UnknownDevice);
            }
        }
        let sender = sender_device(head, self.sender_device_id, self.sender_head_seq)?;
        if self.epoch == head.epoch() {
            // A device removal always rotates the epoch, so a device that is not
            // active at the verified tip cannot legitimately author coverage for
            // the current epoch. This rejects an envelope pre-signed by a device
            // that the rotation introducing this epoch removed.
            if !sender.is_active_at(head.head_seq()) {
                return Err(KeepError::UnauthorizedSender);
            }
            // When the retained chain proves when this epoch began, the
            // signature must fall inside that epoch. A still-active device that
            // pre-signed a future epoch claims an older `senderHeadSeq`.
            if head
                .epoch_start_seq()
                .is_some_and(|start| self.sender_head_seq < start)
            {
                return Err(KeepError::EnvelopeAuthority);
            }
        }
        let verifier = crate::castle::DevicePublicKey::from_did_key(sender.signing_key())
            .map_err(|_| KeepError::InvalidDidKey)?;
        let value = record_value(self)?;
        for signature in &self.signatures {
            verify_keep_signature(
                &value,
                signature,
                sender.signing_key(),
                &verifier,
                trust_pin.repository_did(),
            )?;
        }
        if self.signatures.is_empty() {
            return Err(KeepError::MissingSignatures);
        }
        Ok(())
    }

    /// Verifies the envelope, then opens the epoch key with a device wrap key.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::RecipientKindMismatch`] for a recovery envelope, a
    /// signature or head-binding error, [`KeepError::Authentication`] for a
    /// wrong wrap key, or [`KeepError::InsecureKeyMaterial`] for an all-zero
    /// plaintext.
    pub fn open_device_verified(
        &self,
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
        wrap_key: &DeviceWrapKey,
    ) -> Result<EpochKey, KeepError> {
        let device_id = self.device_id.ok_or(KeepError::RecipientKindMismatch)?;
        self.verify(trust_pin, head)?;
        let device = head.device(device_id).ok_or(KeepError::UnknownDevice)?;
        if wrap_key.public_key().to_bytes().as_slice() != device.wrap_key().as_slice() {
            return Err(KeepError::Authentication);
        }
        let aad = kenvelope_aad(
            trust_pin.vault_id(),
            self.epoch,
            device_id,
            self.sender_device_id,
            self.sender_head_seq,
        );
        let envelope = KeyEnvelope::from_bytes(self.wrapped.as_slice())
            .map_err(|_| KeepError::InvalidEnvelope)?;
        let secret = open_secret(&wrap_key.private_key(), &envelope, &aad)
            .map_err(|_| KeepError::Authentication)?;
        Self::bound_epoch_key(self.epoch, &secret)
    }

    /// Verifies the envelope, then opens the epoch key with the recovery key.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::RecipientKindMismatch`] for a device envelope, a
    /// signature or head-binding error, [`KeepError::RecoveryKeyMismatch`] for a
    /// wrong recovery key, or [`KeepError::InsecureKeyMaterial`] for an all-zero
    /// plaintext.
    pub fn open_recovery_verified(
        &self,
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
        recovery_key: &XWingPrivateKey,
    ) -> Result<EpochKey, KeepError> {
        if self.device_id.is_some() {
            return Err(KeepError::RecipientKindMismatch);
        }
        self.verify(trust_pin, head)?;
        if recovery_key.public_key().to_bytes().as_slice() != trust_pin.pk_recovery_bytes() {
            return Err(KeepError::RecoveryKeyMismatch);
        }
        let aad = kenvelope_recovery_aad(
            trust_pin.vault_id(),
            self.epoch,
            self.sender_device_id,
            self.sender_head_seq,
        );
        let envelope = KeyEnvelope::from_bytes(self.wrapped.as_slice())
            .map_err(|_| KeepError::InvalidEnvelope)?;
        let secret =
            open_secret(recovery_key, &envelope, &aad).map_err(|_| KeepError::Authentication)?;
        Self::bound_epoch_key(self.epoch, &secret)
    }

    fn bound_epoch_key(
        epoch: u64,
        secret: &zeroize::Zeroizing<[u8; 32]>,
    ) -> Result<EpochKey, KeepError> {
        if secret.iter().all(|byte| *byte == 0) {
            return Err(KeepError::InsecureKeyMaterial);
        }
        Ok(EpochKey::from_bytes(epoch, **secret))
    }
}

/// A principal-device-signed backward Keep epoch link.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeepEpochLink {
    #[serde(rename = "$type")]
    pub(crate) record_type: String,
    pub(crate) vault_id: String,
    pub(crate) zone: String,
    pub(crate) rkey: KeepId,
    pub(crate) from_epoch: u64,
    pub(crate) to_epoch: u64,
    pub(crate) wrapped_previous: Bytes,
    pub(crate) sender_device_id: KeepId,
    pub(crate) sender_head_seq: u64,
    #[serde(default)]
    pub(crate) signatures: Vec<KeepSignature>,
}

impl KeepEpochLink {
    /// Wraps `from` under `to` in one signed link.
    ///
    /// # Errors
    ///
    /// Returns an epoch, key, sender, wrap, or signature error.
    pub fn seal(
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
        signer: &crate::castle::DeviceSigningKey,
        from_epoch_key: &EpochKey,
        to_epoch_key: &EpochKey,
    ) -> Result<Self, KeepError> {
        head.ensure_trust_pin(trust_pin)?;
        if !adjacent_epochs(from_epoch_key.epoch(), to_epoch_key.epoch()) {
            return Err(if from_epoch_key.epoch() == 0 {
                KeepError::EpochMismatch
            } else {
                KeepError::EpochGap
            });
        }
        if to_epoch_key.epoch() > head.epoch() {
            return Err(KeepError::EpochMismatch);
        }
        if from_epoch_key.is_zero() || to_epoch_key.is_zero() {
            return Err(KeepError::InsecureKeyMaterial);
        }
        if from_epoch_key.expose_secret() == to_epoch_key.expose_secret() {
            return Err(KeepError::EpochMismatch);
        }
        let sender = signing_device(head.head(), &signer.did_key())?;
        if !sender.is_active_at(head.head_seq()) {
            return Err(KeepError::UnauthorizedSender);
        }
        let aad = keep_epoch_link_aad(
            trust_pin.vault_id(),
            from_epoch_key.epoch(),
            to_epoch_key.epoch(),
            sender.device_id(),
            head.head_seq(),
        );
        let wrapped = wrap_previous_epoch(to_epoch_key, from_epoch_key, &aad)?;
        let mut link = Self {
            record_type: KEEP_EPOCH_LINK_TYPE.to_string(),
            vault_id: trust_pin.vault_id_text().to_string(),
            zone: KEEP_ZONE.to_string(),
            rkey: KeepId::generate()?,
            from_epoch: from_epoch_key.epoch(),
            to_epoch: to_epoch_key.epoch(),
            wrapped_previous: Bytes::new(wrapped.to_vec()),
            sender_device_id: sender.device_id(),
            sender_head_seq: head.head_seq(),
            signatures: Vec::new(),
        };
        let value = record_value(&link)?;
        link.signatures.push(sign_keep_record(
            &value,
            signer,
            trust_pin.repository_did(),
        )?);
        Ok(link)
    }

    /// Returns the record `$type`.
    #[must_use]
    pub fn record_type(&self) -> &str {
        &self.record_type
    }

    /// Returns the in-record record key.
    #[must_use]
    pub const fn rkey(&self) -> KeepId {
        self.rkey
    }

    /// Returns the previous epoch.
    #[must_use]
    pub const fn from_epoch(&self) -> u64 {
        self.from_epoch
    }

    /// Returns the newer epoch.
    #[must_use]
    pub const fn to_epoch(&self) -> u64 {
        self.to_epoch
    }

    /// Returns the wrapped previous epoch key.
    #[must_use]
    pub fn wrapped_previous(&self) -> &Bytes {
        &self.wrapped_previous
    }

    /// Returns the sender device identifier.
    #[must_use]
    pub const fn sender_device_id(&self) -> KeepId {
        self.sender_device_id
    }

    /// Returns the head sequence the sender claimed.
    #[must_use]
    pub const fn sender_head_seq(&self) -> u64 {
        self.sender_head_seq
    }

    /// Returns the signature list.
    #[must_use]
    pub fn signatures(&self) -> &[KeepSignature] {
        &self.signatures
    }

    /// Verifies the link's shape, sender, and signature before any unwrap.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError`] for a malformed record, an epoch outside the head,
    /// an inactive or unknown sender, or an invalid signature.
    pub fn verify(
        &self,
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
    ) -> Result<(), KeepError> {
        head.ensure_trust_pin(trust_pin)?;
        check_common(
            &self.record_type,
            KEEP_EPOCH_LINK_TYPE,
            &self.vault_id,
            &self.zone,
            trust_pin,
        )?;
        if !adjacent_epochs(self.from_epoch, self.to_epoch) {
            return Err(KeepError::EpochMismatch);
        }
        if self.to_epoch > head.epoch() {
            return Err(KeepError::EpochMismatch);
        }
        if self.wrapped_previous.as_slice().len() != WRAPPED_KEY_LEN {
            return Err(KeepError::InvalidEnvelope);
        }
        let sender = sender_device(head, self.sender_device_id, self.sender_head_seq)?;
        let verifier = crate::castle::DevicePublicKey::from_did_key(sender.signing_key())
            .map_err(|_| KeepError::InvalidDidKey)?;
        let value = record_value(self)?;
        for signature in &self.signatures {
            verify_keep_signature(
                &value,
                signature,
                sender.signing_key(),
                &verifier,
                trust_pin.repository_did(),
            )?;
        }
        if self.signatures.is_empty() {
            return Err(KeepError::MissingSignatures);
        }
        Ok(())
    }

    /// Verifies the link, then unwraps the previous epoch key under `to_key`.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::EpochMismatch`] when `to_key` is not bound to
    /// `toEpoch`, a verification error, [`KeepError::Authentication`] for a
    /// wrong key, or [`KeepError::InsecureKeyMaterial`] for an all-zero
    /// plaintext.
    pub fn open_previous_verified(
        &self,
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
        to_key: &EpochKey,
    ) -> Result<EpochKey, KeepError> {
        self.verify(trust_pin, head)?;
        if to_key.epoch() != self.to_epoch {
            return Err(KeepError::EpochMismatch);
        }
        if to_key.is_zero() {
            return Err(KeepError::InsecureKeyMaterial);
        }
        let aad = keep_epoch_link_aad(
            trust_pin.vault_id(),
            self.from_epoch,
            self.to_epoch,
            self.sender_device_id,
            self.sender_head_seq,
        );
        let previous = unwrap_previous_epoch(
            to_key,
            self.wrapped_previous.as_slice(),
            &aad,
            self.from_epoch,
        )
        .map_err(|error| match error {
            CastleError::Authentication => KeepError::Authentication,
            CastleError::InvalidEnvelope => KeepError::InvalidEnvelope,
            _ => KeepError::Authentication,
        })?;
        if previous.is_zero() {
            return Err(KeepError::InsecureKeyMaterial);
        }
        Ok(previous)
    }
}

/// Returns whether two epochs form one positive, adjacent transition.
fn adjacent_epochs(from: u64, to: u64) -> bool {
    from != 0 && from.checked_add(1) == Some(to)
}

/// Decodes an optional field that must be present as a value or explicit null.
///
/// Without this, serde would map an omitted field to `None` and accept a wire
/// shape the recovery envelope contract does not allow.
fn deserialize_explicit_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// Resolves the Keep epoch key for `target_epoch`, walking verified links down
/// from `start_key`.
///
/// # Errors
///
/// Returns [`KeepError::EpochMismatch`] when either epoch is outside the head's
/// range or the start key is older than the target,
/// [`KeepError::InsecureKeyMaterial`] for an all-zero start key,
/// [`KeepError::ChainBranch`] for a duplicate transition,
/// [`KeepError::ChainBroken`] for a missing transition, or a verification or
/// authentication error.
pub fn resolve_epoch(
    trust_pin: &KeepTrustPin,
    head: &VerifiedKeepHead<'_>,
    epoch_links: &[KeepEpochLink],
    start_key: &EpochKey,
    target_epoch: u64,
) -> Result<EpochKey, KeepError> {
    head.ensure_trust_pin(trust_pin)?;
    if target_epoch == 0 || target_epoch > head.epoch() {
        return Err(KeepError::EpochMismatch);
    }
    if start_key.epoch() == 0 || start_key.epoch() > head.epoch() {
        return Err(KeepError::EpochMismatch);
    }
    if start_key.is_zero() {
        return Err(KeepError::InsecureKeyMaterial);
    }
    if start_key.epoch() < target_epoch {
        return Err(KeepError::EpochMismatch);
    }
    if start_key.epoch() == target_epoch {
        return Ok(EpochKey::from_bytes(
            target_epoch,
            *start_key.expose_secret(),
        ));
    }

    let mut by_from = BTreeMap::new();
    for link in epoch_links {
        if by_from.insert(link.from_epoch(), link).is_some() {
            return Err(KeepError::ChainBranch);
        }
    }

    let mut current = EpochKey::from_bytes(start_key.epoch(), *start_key.expose_secret());
    while current.epoch() > target_epoch {
        let link = by_from
            .get(&(current.epoch() - 1))
            .ok_or(KeepError::ChainBroken)?;
        if link.to_epoch() != current.epoch() {
            return Err(KeepError::ChainBroken);
        }
        current = link.open_previous_verified(trust_pin, head, &current)?;
        if current.epoch() + 1 != link.to_epoch() {
            return Err(KeepError::ChainBroken);
        }
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::castle::{DeviceSigningKey, DeviceWrapKey};
    use crate::container::VaultId;
    use crate::keep::keys::sign_keep_record;
    use crate::keep::{KeepDevice, KeepGenesis, KeepHead};

    const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";

    fn signing(seed: u8) -> DeviceSigningKey {
        DeviceSigningKey::from_seed(&[seed; 32]).expect("device signing key")
    }

    fn wrapping(seed: u8) -> DeviceWrapKey {
        DeviceWrapKey::from_seed(&[seed; 32])
    }

    fn device(id: u8, signing_seed: u8, wrap_seed: u8) -> KeepDevice {
        KeepDevice::new(
            KeepId::from_bytes([id; 16]),
            &signing(signing_seed).public_key(),
            &wrapping(wrap_seed).public_key(),
            1,
        )
    }

    fn genesis_two() -> (
        KeepTrustPin,
        KeepHead,
        EpochKey,
        DeviceSigningKey,
        DeviceSigningKey,
    ) {
        let principal = signing(3);
        let second = signing(4);
        let plan = KeepGenesis::generate(
            REPOSITORY,
            VaultId::new([0x11; 16]),
            &principal,
            vec![device(3, 3, 103), device(4, 4, 104)],
        )
        .expect("genesis");
        let epoch_key =
            EpochKey::from_bytes(plan.epoch_key().epoch(), *plan.epoch_key().expose_secret());
        (
            plan.pin().clone(),
            plan.head().clone(),
            epoch_key,
            principal,
            second,
        )
    }

    /// Rewrites the signed fields of `envelope` and re-signs it with `signer`.
    ///
    /// This is what a compromised but still-authorized device can do: it holds
    /// a valid signing key and chooses the epoch number in the record.
    fn resign(mut envelope: Kenvelope, signer: &DeviceSigningKey) -> Kenvelope {
        envelope.signatures.clear();
        let value = record_value(&envelope).expect("value");
        envelope
            .signatures
            .push(sign_keep_record(&value, signer, REPOSITORY).expect("sign"));
        envelope
    }

    /// Seals a valid epoch-1 device envelope, rewrites it to claim epoch 2, and
    /// re-signs it. Device 4 is the sender and device 3 the recipient.
    fn poison_future_epoch_envelope(
        pin: &KeepTrustPin,
        verified: &VerifiedKeepHead<'_>,
        epoch_key: &EpochKey,
        second: &DeviceSigningKey,
    ) -> Kenvelope {
        let mut poison = Kenvelope::seal_device(
            pin,
            verified,
            second,
            KeepId::from_bytes([3; 16]),
            epoch_key,
        )
        .expect("seal at epoch 1");
        poison.epoch = 2;
        resign(poison, second)
    }

    #[test]
    fn genesis_proves_the_first_epoch_window() {
        let (pin, head, ..) = genesis_two();
        assert_eq!(
            head.verified(&pin).expect("verified").epoch_start_seq(),
            Some(1)
        );
    }

    #[test]
    fn a_removed_device_cannot_author_current_epoch_coverage() {
        let (pin, head, epoch_key, principal, second) = genesis_two();
        let verified = head.verified(&pin).expect("verified");
        let poison = poison_future_epoch_envelope(&pin, &verified, &epoch_key, &second);

        // The revocation that introduces epoch 2 removes device 4. Its
        // pre-signed epoch-2 envelope is now structurally invalid even though
        // the signature verifies and it was active at the claimed head.
        let head_cid = head.record_cid().expect("head cid");
        let next_epoch = EpochKey::generate(2).expect("epoch");
        let rotation = verified
            .revoke_device(
                &pin,
                &principal,
                &head_cid,
                &epoch_key,
                next_epoch,
                KeepId::from_bytes([4; 16]),
            )
            .expect("revoke");
        let verified2 = rotation
            .head()
            .verified_successor(&pin, &verified)
            .expect("successor");

        assert!(matches!(
            poison.verify(&pin, &verified2),
            Err(KeepError::UnauthorizedSender)
        ));
        assert!(matches!(
            poison.open_device_verified(&pin, &verified2, &wrapping(103)),
            Err(KeepError::UnauthorizedSender)
        ));
        // A genuine current-epoch envelope from an active sender still verifies.
        rotation.device_envelopes()[0]
            .verify(&pin, &verified2)
            .expect("legitimate envelope");
    }

    #[test]
    fn a_pre_signed_future_epoch_envelope_is_rejected_by_the_epoch_window() {
        let (pin, head, epoch_key, principal, second) = genesis_two();
        let verified = head.verified(&pin).expect("verified");
        let poison = poison_future_epoch_envelope(&pin, &verified, &epoch_key, &second);

        // A hygiene rotation keeps device 4 active. Only the head sequence that
        // introduced epoch 2 distinguishes the pre-signed envelope.
        let head_cid = head.record_cid().expect("head cid");
        let next_epoch = EpochKey::generate(2).expect("epoch");
        let rotation = verified
            .rotate_epoch(&pin, &principal, &head_cid, &epoch_key, next_epoch)
            .expect("rotate");
        let verified2 = rotation
            .head()
            .verified_successor(&pin, &verified)
            .expect("successor");

        // Without a proven window a static tip cannot decide; the repository
        // supplies the window whenever its retained chain reaches the
        // transition.
        poison
            .verify(&pin, &verified2)
            .expect("undecidable without the window");
        let verified2 = verified2.with_epoch_start(2);
        assert!(matches!(
            poison.verify(&pin, &verified2),
            Err(KeepError::EnvelopeAuthority)
        ));
        assert!(matches!(
            poison.open_device_verified(&pin, &verified2, &wrapping(103)),
            Err(KeepError::EnvelopeAuthority)
        ));
        // The envelopes issued by the rotation itself are inside the window.
        rotation.device_envelopes()[0]
            .verify(&pin, &verified2)
            .expect("legitimate envelope");
    }

    /// A two-device vault rotated to epoch 2, holding the recovery key and the
    /// envelope/link records of both epochs.
    struct Vault {
        pin: KeepTrustPin,
        head: KeepHead,
        epoch2: EpochKey,
        principal: DeviceSigningKey,
        second: DeviceSigningKey,
        recovery_key: XWingPrivateKey,
        device_envelopes: Vec<Kenvelope>,
        recovery_envelope: Kenvelope,
        epoch_link: KeepEpochLink,
    }

    impl Vault {
        fn verified(&self) -> VerifiedKeepHead<'_> {
            self.head.verified(&self.pin).expect("verified head")
        }
    }

    fn vault() -> Vault {
        let principal = signing(3);
        let second = signing(4);
        let plan = KeepGenesis::generate(
            REPOSITORY,
            VaultId::new([0x11; 16]),
            &principal,
            vec![device(3, 3, 103), device(4, 4, 104)],
        )
        .expect("genesis");
        let root = crate::shamir::combine(&plan.shares()[..3], plan.pin().pk_recovery())
            .expect("recovery root");
        let recovery_key = XWingPrivateKey::from_root_seed(&root);
        let verified = plan.head().verified(plan.pin()).expect("verified");
        let epoch2 = EpochKey::generate(2).expect("epoch 2");
        let rotation = verified
            .rotate_epoch(
                plan.pin(),
                &principal,
                &plan.head().record_cid().expect("head cid"),
                plan.epoch_key(),
                epoch2,
            )
            .expect("rotation");
        Vault {
            pin: plan.pin().clone(),
            head: rotation.head().clone(),
            epoch2: EpochKey::from_bytes(
                rotation.next_epoch_key().epoch(),
                *rotation.next_epoch_key().expose_secret(),
            ),
            principal,
            second,
            recovery_key,
            device_envelopes: rotation.device_envelopes().to_vec(),
            recovery_envelope: rotation.recovery_envelope().clone(),
            epoch_link: rotation.epoch_link().clone(),
        }
    }

    /// Re-signs a mutated epoch link with `signer`.
    fn resign_link(mut link: KeepEpochLink, signer: &DeviceSigningKey) -> KeepEpochLink {
        link.signatures.clear();
        let value = record_value(&link).expect("value");
        link.signatures
            .push(sign_keep_record(&value, signer, REPOSITORY).expect("sign"));
        link
    }

    /// Flips the first byte of an encoded field in place.
    fn flip(bytes: &mut crate::town::Bytes) {
        let mut raw = bytes.as_slice().to_vec();
        raw[0] ^= 0x01;
        *bytes = crate::town::Bytes::new(raw);
    }

    #[test]
    fn every_opener_verifies_the_signature_before_any_unwrap() {
        let vault = vault();
        let verified = vault.verified();

        // Device envelope: corrupt the wrapped HPKE bytes but leave the
        // signature stale. If the opener unwrapped first, the garbage
        // ciphertext would surface as `Authentication`; `SignatureCidMismatch`
        // proves `verify` ran first.
        let mut broken = vault.device_envelopes[0].clone();
        flip(&mut broken.wrapped);
        assert!(matches!(
            broken.open_device_verified(&vault.pin, &verified, &wrapping(103)),
            Err(KeepError::SignatureCidMismatch)
        ));
        // Control: the same corruption re-signed by the authorized sender
        // verifies, reaches the unwrap, and fails the AEAD there.
        let re_signed = resign(broken, &vault.principal);
        assert!(matches!(
            re_signed.open_device_verified(&vault.pin, &verified, &wrapping(103)),
            Err(KeepError::Authentication)
        ));

        // Recovery envelope, same ordering.
        let mut broken = vault.recovery_envelope.clone();
        flip(&mut broken.wrapped);
        assert!(matches!(
            broken.open_recovery_verified(&vault.pin, &verified, &vault.recovery_key),
            Err(KeepError::SignatureCidMismatch)
        ));
        let re_signed = resign(broken, &vault.principal);
        assert!(matches!(
            re_signed.open_recovery_verified(&vault.pin, &verified, &vault.recovery_key),
            Err(KeepError::Authentication)
        ));

        // Epoch link, same ordering.
        let mut broken = vault.epoch_link.clone();
        flip(&mut broken.wrapped_previous);
        assert!(matches!(
            broken.open_previous_verified(&vault.pin, &verified, &vault.epoch2),
            Err(KeepError::SignatureCidMismatch)
        ));
        let re_signed = resign_link(broken, &vault.principal);
        assert!(matches!(
            re_signed.open_previous_verified(&vault.pin, &verified, &vault.epoch2),
            Err(KeepError::Authentication)
        ));
    }

    #[test]
    fn device_opener_binds_every_aad_field_to_the_record() {
        let vault = vault();
        let verified = vault.verified();

        // Re-signed epoch mutation: the epoch field flows into the wrap AAD,
        // so a validly re-signed record claiming epoch 1 fails the AEAD.
        let mut claim_epoch1 = vault.device_envelopes[0].clone();
        claim_epoch1.epoch = 1;
        let re_signed = resign(claim_epoch1, &vault.principal);
        assert!(matches!(
            re_signed.open_device_verified(&vault.pin, &verified, &wrapping(103)),
            Err(KeepError::Authentication)
        ));

        // Re-signed senderHeadSeq mutation binds through the AAD.
        let mut backdated = vault.device_envelopes[0].clone();
        backdated.sender_head_seq = 1;
        let re_signed = resign(backdated, &vault.principal);
        assert!(matches!(
            re_signed.open_device_verified(&vault.pin, &verified, &wrapping(103)),
            Err(KeepError::Authentication)
        ));

        // Re-pointed recipient: opened with the new recipient's own wrap key,
        // only the AAD recipient binding can reject it.
        let mut redirected = vault.device_envelopes[0].clone();
        redirected.device_id = Some(KeepId::from_bytes([4; 16]));
        let re_signed = resign(redirected, &vault.principal);
        assert!(matches!(
            re_signed.open_device_verified(&vault.pin, &verified, &wrapping(104)),
            Err(KeepError::Authentication)
        ));

        // vaultId is gated by the trust pin before any unwrap; its AAD binding
        // is pinned at the primitive level in `aad.rs`.
        let mut wrong_vault = vault.device_envelopes[0].clone();
        wrong_vault.vault_id.push('x');
        let re_signed = resign(wrong_vault, &vault.principal);
        assert!(matches!(
            re_signed.open_device_verified(&vault.pin, &verified, &wrapping(103)),
            Err(KeepError::VaultMismatch)
        ));
    }

    #[test]
    fn recovery_opener_binds_epoch_and_sender_aad() {
        let vault = vault();
        let verified = vault.verified();

        let mut claim_epoch1 = vault.recovery_envelope.clone();
        claim_epoch1.epoch = 1;
        let re_signed = resign(claim_epoch1, &vault.principal);
        assert!(matches!(
            re_signed.open_recovery_verified(&vault.pin, &verified, &vault.recovery_key),
            Err(KeepError::Authentication)
        ));

        let mut backdated = vault.recovery_envelope.clone();
        backdated.sender_head_seq = 1;
        let re_signed = resign(backdated, &vault.principal);
        assert!(matches!(
            re_signed.open_recovery_verified(&vault.pin, &verified, &vault.recovery_key),
            Err(KeepError::Authentication)
        ));

        let mut wrong_vault = vault.recovery_envelope.clone();
        wrong_vault.vault_id.push('x');
        let re_signed = resign(wrong_vault, &vault.principal);
        assert!(matches!(
            re_signed.open_recovery_verified(&vault.pin, &verified, &vault.recovery_key),
            Err(KeepError::VaultMismatch)
        ));
    }

    #[test]
    fn epoch_link_opener_binds_sender_aad() {
        let vault = vault();
        let verified = vault.verified();

        let mut backdated = vault.epoch_link.clone();
        backdated.sender_head_seq = 1;
        let re_signed = resign_link(backdated, &vault.principal);
        assert!(matches!(
            re_signed.open_previous_verified(&vault.pin, &verified, &vault.epoch2),
            Err(KeepError::Authentication)
        ));

        // Re-pointed sender, re-signed by that sender: only the AAD binds it.
        let mut redirected = vault.epoch_link.clone();
        redirected.sender_device_id = KeepId::from_bytes([4; 16]);
        let re_signed = resign_link(redirected, &vault.second);
        assert!(matches!(
            re_signed.open_previous_verified(&vault.pin, &verified, &vault.epoch2),
            Err(KeepError::Authentication)
        ));

        // The from/to epoch fields are structurally gated before the unwrap;
        // their AAD binding is pinned at the primitive level in `aad.rs`.
        let mut gap = vault.epoch_link.clone();
        gap.from_epoch = 2;
        let re_signed = resign_link(gap, &vault.principal);
        assert!(matches!(
            re_signed.open_previous_verified(&vault.pin, &verified, &vault.epoch2),
            Err(KeepError::EpochMismatch)
        ));

        let mut wrong_vault = vault.epoch_link.clone();
        wrong_vault.vault_id.push('x');
        let re_signed = resign_link(wrong_vault, &vault.principal);
        assert!(matches!(
            re_signed.open_previous_verified(&vault.pin, &verified, &vault.epoch2),
            Err(KeepError::VaultMismatch)
        ));
    }
}
