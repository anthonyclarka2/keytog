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
    /// This checks the signature before any HPKE opening.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError`] for a malformed record, an inactive or unknown
    /// sender, or an invalid signature.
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
