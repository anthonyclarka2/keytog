//! Keep device addition, revocation, and epoch rotation plans.
//!
//! A plan carries the signed successor head plus every record that must be
//! written before it. The head is the commit point. A failure before the head
//! leaves only envelopes for unknown devices or future epochs, which readers
//! ignore.

use atproto_dasl::CidCore;

use crate::castle::DeviceSigningKey;
use crate::keep::genesis::seal_current_epoch;
use crate::keep::record::signing_device;
use crate::keep::{
    KeepDevice, KeepEpochLink, KeepError, KeepHead, KeepId, KeepSignature, KeepTrustPin, Kenvelope,
    VerifiedKeepHead,
};
use crate::keys::EpochKey;
use crate::town::Bytes;

/// A successor head plus the one envelope a new device needs.
#[derive(Debug)]
pub struct KeepDeviceAdditionPlan {
    updated_head: KeepHead,
    envelope: Kenvelope,
}

impl KeepDeviceAdditionPlan {
    /// Returns the successor head.
    #[must_use]
    pub fn head(&self) -> &KeepHead {
        &self.updated_head
    }

    /// Returns the new device's envelope.
    #[must_use]
    pub fn envelope(&self) -> &Kenvelope {
        &self.envelope
    }

    /// Returns the number of staged records before the head.
    #[must_use]
    pub fn staged_record_count(&self) -> usize {
        1
    }
}

/// A complete Keep epoch transition.
#[derive(Debug)]
pub struct KeepRotation {
    updated_head: KeepHead,
    next_epoch_key: EpochKey,
    device_envelopes: Vec<Kenvelope>,
    recovery_envelope: Kenvelope,
    epoch_link: KeepEpochLink,
}

impl KeepRotation {
    /// Returns the successor head.
    #[must_use]
    pub fn head(&self) -> &KeepHead {
        &self.updated_head
    }

    /// Returns the new epoch key.
    #[must_use]
    pub fn next_epoch_key(&self) -> &EpochKey {
        &self.next_epoch_key
    }

    /// Returns one current-epoch envelope per remaining active device.
    #[must_use]
    pub fn device_envelopes(&self) -> &[Kenvelope] {
        &self.device_envelopes
    }

    /// Returns the fresh recovery envelope.
    #[must_use]
    pub fn recovery_envelope(&self) -> &Kenvelope {
        &self.recovery_envelope
    }

    /// Returns every staged envelope, device envelopes first.
    #[must_use]
    pub fn envelopes(&self) -> Vec<&Kenvelope> {
        self.device_envelopes
            .iter()
            .chain(std::iter::once(&self.recovery_envelope))
            .collect()
    }

    /// Returns the signed backward epoch link.
    #[must_use]
    pub fn epoch_link(&self) -> &KeepEpochLink {
        &self.epoch_link
    }

    /// Returns the number of staged records before the head.
    #[must_use]
    pub fn staged_record_count(&self) -> usize {
        1 + self.device_envelopes.len() + 1
    }
}

impl<'a> VerifiedKeepHead<'a> {
    /// Builds a successor head that adds one device at the existing epoch.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::PrevMismatch`] when `previous_head_cid` is not this
    /// head, a signer or history error, or an envelope/signature error.
    #[allow(clippy::needless_pass_by_value)] // The split contract takes an owned device.
    pub fn add_device(
        &self,
        trust_pin: &KeepTrustPin,
        signer: &DeviceSigningKey,
        previous_head_cid: &CidCore,
        current_epoch_key: &EpochKey,
        new_device: KeepDevice,
    ) -> Result<KeepDeviceAdditionPlan, KeepError> {
        self.ensure_trust_pin(trust_pin)?;
        self.check_previous_cid(previous_head_cid)?;
        check_signer_active(self, signer)?;
        if current_epoch_key.epoch() != self.epoch() {
            return Err(KeepError::EpochMismatch);
        }
        if current_epoch_key.is_zero() {
            return Err(KeepError::InsecureKeyMaterial);
        }
        let next_seq = self
            .head_seq()
            .checked_add(1)
            .ok_or(KeepError::SequenceOutOfRange)?;
        if new_device.added_at_seq() != next_seq {
            return Err(KeepError::InvalidHistory);
        }
        let mut devices = self.devices().to_vec();
        if devices
            .iter()
            .any(|device| device.device_id() == new_device.device_id())
        {
            return Err(KeepError::DuplicateDeviceId);
        }
        devices.push(new_device.clone());
        let head =
            self.build_successor(trust_pin, signer, previous_head_cid, self.epoch(), devices)?;
        let verified = head.verified_successor(trust_pin, self)?;
        let envelope = Kenvelope::seal_device(
            trust_pin,
            &verified,
            signer,
            new_device.device_id(),
            current_epoch_key,
        )?;
        Ok(KeepDeviceAdditionPlan {
            updated_head: head,
            envelope,
        })
    }

    /// Builds a successor head that removes one device and rotates the epoch.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::LastDevice`] for the last active device,
    /// [`KeepError::UnauthorizedSender`] when the removed device signs,
    /// [`KeepError::InsecureKeyMaterial`] for a reused or zero key, or a
    /// successor, envelope, link, or signature error.
    #[allow(clippy::needless_pass_by_value)] // The split contract takes an owned key.
    pub fn revoke_device(
        &self,
        trust_pin: &KeepTrustPin,
        signer: &DeviceSigningKey,
        previous_head_cid: &CidCore,
        current_epoch_key: &EpochKey,
        next_epoch_key: EpochKey,
        removed_device_id: KeepId,
    ) -> Result<KeepRotation, KeepError> {
        self.ensure_trust_pin(trust_pin)?;
        self.check_previous_cid(previous_head_cid)?;
        check_signer_active(self, signer)?;
        if current_epoch_key.epoch() != self.epoch() {
            return Err(KeepError::EpochMismatch);
        }
        if next_epoch_key.epoch() != self.epoch().saturating_add(1) {
            return Err(KeepError::EpochGap);
        }
        if current_epoch_key.is_zero() || next_epoch_key.is_zero() {
            return Err(KeepError::InsecureKeyMaterial);
        }
        if current_epoch_key.expose_secret() == next_epoch_key.expose_secret() {
            return Err(KeepError::InsecureKeyMaterial);
        }
        let removed = self
            .device(removed_device_id)
            .ok_or(KeepError::UnknownDevice)?;
        if !removed.is_active_at(self.head_seq()) {
            return Err(KeepError::UnknownDevice);
        }
        if self
            .devices()
            .iter()
            .filter(|device| device.is_active_at(self.head_seq()))
            .count()
            <= 1
        {
            return Err(KeepError::LastDevice);
        }
        if removed.signing_key() == signer.did_key() {
            return Err(KeepError::UnauthorizedSender);
        }

        let next_seq = self
            .head_seq()
            .checked_add(1)
            .ok_or(KeepError::SequenceOutOfRange)?;
        let mut devices = self.devices().to_vec();
        for device in &mut devices {
            if device.device_id() == removed_device_id {
                device.removed_at_seq = Some(next_seq);
            }
        }
        let epoch = self
            .epoch()
            .checked_add(1)
            .ok_or(KeepError::EpochOutOfRange)?;
        self.rotation(
            trust_pin,
            signer,
            previous_head_cid,
            current_epoch_key,
            &next_epoch_key,
            epoch,
            devices,
        )
    }

    /// Builds a successor head that rotates the epoch with no membership change.
    ///
    /// # Errors
    ///
    /// Returns an epoch, key, successor, envelope, link, or signature error.
    #[allow(clippy::needless_pass_by_value)] // The split contract takes an owned key.
    pub fn rotate_epoch(
        &self,
        trust_pin: &KeepTrustPin,
        signer: &DeviceSigningKey,
        previous_head_cid: &CidCore,
        current_epoch_key: &EpochKey,
        next_epoch_key: EpochKey,
    ) -> Result<KeepRotation, KeepError> {
        self.ensure_trust_pin(trust_pin)?;
        self.check_previous_cid(previous_head_cid)?;
        check_signer_active(self, signer)?;
        if current_epoch_key.epoch() != self.epoch() {
            return Err(KeepError::EpochMismatch);
        }
        if next_epoch_key.epoch() != self.epoch().saturating_add(1) {
            return Err(KeepError::EpochGap);
        }
        if current_epoch_key.is_zero() || next_epoch_key.is_zero() {
            return Err(KeepError::InsecureKeyMaterial);
        }
        if current_epoch_key.expose_secret() == next_epoch_key.expose_secret() {
            return Err(KeepError::InsecureKeyMaterial);
        }
        let epoch = self
            .epoch()
            .checked_add(1)
            .ok_or(KeepError::EpochOutOfRange)?;
        self.rotation(
            trust_pin,
            signer,
            previous_head_cid,
            current_epoch_key,
            &next_epoch_key,
            epoch,
            self.devices().to_vec(),
        )
    }

    #[allow(clippy::too_many_arguments)] // One transition binds head, keys, and devices.
    fn rotation(
        &self,
        trust_pin: &KeepTrustPin,
        signer: &DeviceSigningKey,
        previous_head_cid: &CidCore,
        current_epoch_key: &EpochKey,
        next_epoch_key: &EpochKey,
        epoch: u64,
        devices: Vec<KeepDevice>,
    ) -> Result<KeepRotation, KeepError> {
        let head = self.build_successor(trust_pin, signer, previous_head_cid, epoch, devices)?;
        let verified = head.verified_successor(trust_pin, self)?;
        let epoch_link = KeepEpochLink::seal(
            trust_pin,
            &verified,
            signer,
            current_epoch_key,
            next_epoch_key,
        )?;
        let reopened = epoch_link.open_previous_verified(trust_pin, &verified, next_epoch_key)?;
        if reopened.expose_secret() != current_epoch_key.expose_secret() {
            return Err(KeepError::EpochMismatch);
        }
        let (device_envelopes, recovery_envelope) =
            seal_current_epoch(trust_pin, &verified, signer, next_epoch_key)?;
        Ok(KeepRotation {
            updated_head: head,
            next_epoch_key: EpochKey::from_bytes(
                next_epoch_key.epoch(),
                *next_epoch_key.expose_secret(),
            ),
            device_envelopes,
            recovery_envelope,
            epoch_link,
        })
    }

    fn check_previous_cid(&self, previous_head_cid: &CidCore) -> Result<(), KeepError> {
        if self.head().record_cid()? != *previous_head_cid {
            return Err(KeepError::PrevMismatch);
        }
        Ok(())
    }

    fn build_successor(
        &self,
        trust_pin: &KeepTrustPin,
        signer: &DeviceSigningKey,
        previous_head_cid: &CidCore,
        epoch: u64,
        devices: Vec<KeepDevice>,
    ) -> Result<KeepHead, KeepError> {
        self.check_previous_cid(previous_head_cid)?;
        let next_seq = self
            .head_seq()
            .checked_add(1)
            .filter(|seq| *seq <= crate::town::MAX_SAFE_INTEGER)
            .ok_or(KeepError::SequenceOutOfRange)?;
        let mut head = KeepHead {
            record_type: crate::keep::KEEP_HEAD_TYPE.to_string(),
            vault_id: trust_pin.vault_id_text().to_string(),
            zone: crate::keep::KEEP_ZONE.to_string(),
            head_seq: next_seq,
            prev: Some(previous_head_cid.to_string()),
            epoch,
            pk_recovery: Bytes::new(trust_pin.pk_recovery_bytes().to_vec()),
            devices,
            superseded_pk_recovery: self.head().superseded_pk_recovery.clone(),
            signatures: Vec::<KeepSignature>::new(),
        };
        head.validate_common(trust_pin, &crate::keep::KeepHistoryLimits::default())?;
        head.sign_in_place(signer, trust_pin.repository_did())?;
        Ok(head)
    }
}

fn check_signer_active(
    head: &VerifiedKeepHead<'_>,
    signer: &DeviceSigningKey,
) -> Result<(), KeepError> {
    let device = signing_device(head.head(), &signer.did_key())
        .map_err(|_| KeepError::UnauthorizedSender)?;
    if !device.is_active_at(head.head_seq()) {
        return Err(KeepError::UnauthorizedSender);
    }
    Ok(())
}
