//! Castle epoch and PUK rotation plans.
//!
//! A plan is the unit of a membership or key transition: it carries the
//! TAK-signed successor head plus every record that must be written before the
//! head. The head is the commit point. A failure before the head leaves only
//! future-epoch or unknown-member records, which readers ignore.

use crate::castle::{
    CASTLE_EPOCH_LINK_TYPE, CastleEpochLink, CastleError, CastleHead, CastleId, Cenvelope,
    DeviceEnvelope, DeviceSigningKey, Puk, PukRotation, VerifiedCastleHead,
};
use crate::keys::EpochKey;
use crate::town::{TakSigningKey, TownTrustPin};

/// Keys and trust inputs for an epoch rotation.
#[derive(Clone, Copy)]
pub struct CastleRotationParams<'a> {
    /// Trusted repository and vault binding.
    pub trust_pin: &'a TownTrustPin,
    /// The pinned TAK that signs the successor head.
    pub tak: &'a TakSigningKey,
    /// An active principal device that signs the epoch link and cenvelopes.
    pub principal_signer: &'a DeviceSigningKey,
    /// The epoch key being replaced.
    pub current_epoch_key: &'a EpochKey,
    /// The new epoch key.
    pub next_epoch_key: &'a EpochKey,
}

/// Keys and inputs for a member PUK rotation.
#[derive(Clone, Copy)]
pub struct PukRotationParams<'a> {
    /// Trusted repository and vault binding.
    pub trust_pin: &'a TownTrustPin,
    /// The pinned TAK that signs the successor head and rotation link.
    pub tak: &'a TakSigningKey,
    /// An active device of the member that signs device envelopes.
    pub member_signer: &'a DeviceSigningKey,
    /// The PUK identifier named by the current head.
    pub from_puk_id: CastleId,
    /// The current PUK seed.
    pub current_puk: &'a Puk,
    /// The replacement PUK seed.
    pub next_puk: &'a Puk,
}

/// Keys and inputs for a device revocation.
#[derive(Clone, Copy)]
pub struct DeviceRevocationParams<'a> {
    /// Epoch rotation inputs, including the principal signer.
    pub epoch: CastleRotationParams<'a>,
    /// A surviving device of the affected member.
    pub member_signer: &'a DeviceSigningKey,
    /// The PUK identifier named by the current head.
    pub from_puk_id: CastleId,
    /// The current PUK seed.
    pub current_puk: &'a Puk,
    /// The replacement PUK seed.
    pub next_puk: &'a Puk,
}

/// A complete Castle epoch transition.
#[derive(Debug)]
pub struct CastleRotation {
    head: CastleHead,
    next_epoch_key: EpochKey,
    cenvelopes: Vec<Cenvelope>,
    epoch_link: CastleEpochLink,
}

impl CastleRotation {
    fn build(
        trust_pin: &TownTrustPin,
        previous: &VerifiedCastleHead<'_>,
        head: CastleHead,
        principal_signer: &DeviceSigningKey,
        current_epoch_key: &EpochKey,
        next_epoch_key: &EpochKey,
    ) -> Result<Self, CastleError> {
        previous.ensure_trust_pin(trust_pin)?;
        if previous.epoch().checked_add(1) != Some(head.epoch()) {
            return Err(CastleError::EpochGap);
        }
        if current_epoch_key.epoch() != previous.epoch() || next_epoch_key.epoch() != head.epoch() {
            return Err(CastleError::EpochMismatch);
        }
        if current_epoch_key.is_zero() || next_epoch_key.is_zero() {
            return Err(CastleError::InsecureKeyMaterial);
        }
        if current_epoch_key.expose_secret() == next_epoch_key.expose_secret() {
            return Err(CastleError::EpochMismatch);
        }
        let verified = head.verified(trust_pin)?;
        verified.check_successor(previous.head())?;
        let epoch_link = CastleEpochLink::seal(
            trust_pin,
            &verified,
            principal_signer,
            current_epoch_key,
            next_epoch_key,
        )?;
        let reopened = epoch_link.open_verified_previous(trust_pin, &verified, next_epoch_key)?;
        if reopened.expose_secret() != current_epoch_key.expose_secret() {
            return Err(CastleError::EpochMismatch);
        }

        let mut cenvelopes = Vec::new();
        for member in verified
            .members()
            .iter()
            .filter(|member| member.is_active_at(verified.head_seq()))
        {
            cenvelopes.push(Cenvelope::seal(
                trust_pin,
                &verified,
                principal_signer,
                member.member_id(),
                next_epoch_key,
            )?);
        }
        Ok(Self {
            head,
            next_epoch_key: EpochKey::from_bytes(
                next_epoch_key.epoch(),
                *next_epoch_key.expose_secret(),
            ),
            cenvelopes,
            epoch_link,
        })
    }

    /// Returns the successor head.
    #[must_use]
    pub fn head(&self) -> &CastleHead {
        &self.head
    }

    /// Returns the new epoch key.
    #[must_use]
    pub fn next_epoch_key(&self) -> &EpochKey {
        &self.next_epoch_key
    }

    /// Returns one current-epoch envelope per active member.
    #[must_use]
    pub fn cenvelopes(&self) -> &[Cenvelope] {
        &self.cenvelopes
    }

    /// Returns the link wrapping the previous epoch key under the new key.
    #[must_use]
    pub fn epoch_link(&self) -> &CastleEpochLink {
        &self.epoch_link
    }

    /// Returns the number of staged records before the head.
    #[must_use]
    pub fn staged_record_count(&self) -> usize {
        1 + self.cenvelopes.len()
    }

    /// Returns whether every staged record carries its expected type.
    #[must_use]
    pub fn has_expected_types(&self) -> bool {
        self.epoch_link.record_type() == CASTLE_EPOCH_LINK_TYPE
            && self
                .cenvelopes
                .iter()
                .all(|envelope| envelope.record_type() == crate::castle::CENVELOPE_TYPE)
    }
}

/// A complete member PUK rotation.
#[derive(Debug)]
pub struct PukRotationPlan {
    head: CastleHead,
    puk_rotation: PukRotation,
    device_envelopes: Vec<DeviceEnvelope>,
}

impl PukRotationPlan {
    #[allow(clippy::too_many_arguments)] // One plan needs the head, signer, and both PUKs.
    fn build(
        trust_pin: &TownTrustPin,
        previous: &VerifiedCastleHead<'_>,
        head: CastleHead,
        tak: &TakSigningKey,
        member_signer: &DeviceSigningKey,
        member_id: CastleId,
        from_puk_id: CastleId,
        current_puk: &Puk,
        next_puk: &Puk,
    ) -> Result<Self, CastleError> {
        previous.ensure_trust_pin(trust_pin)?;
        if current_puk.is_zero() || next_puk.is_zero() {
            return Err(CastleError::InsecureKeyMaterial);
        }
        let verified = head.verified(trust_pin)?;
        verified.check_successor(previous.head())?;
        let previous_member = previous
            .member(member_id)
            .ok_or(CastleError::UnknownMember)?;
        if !previous_member.is_active_at(previous.head_seq())
            || previous_member.puk_id() != from_puk_id
            || previous_member.puk_key().as_slice()
                != current_puk.public_key().to_bytes().as_slice()
            || current_puk.public_key().to_bytes() == next_puk.public_key().to_bytes()
        {
            return Err(CastleError::RotationMismatch);
        }
        let member = verified
            .member(member_id)
            .ok_or(CastleError::UnknownMember)?;
        if !member.is_active_at(verified.head_seq())
            || member.puk_generation < 2
            || member.puk_key().as_slice() != next_puk.public_key().to_bytes().as_slice()
        {
            return Err(CastleError::RotationMismatch);
        }
        let puk_rotation = PukRotation::seal(
            trust_pin,
            &verified,
            tak,
            member_id,
            from_puk_id,
            current_puk,
            next_puk,
        )?;
        let mut device_envelopes = Vec::new();
        for device in verified.devices().iter().filter(|device| {
            device.member_id() == member_id && device.is_active_at(verified.head_seq())
        }) {
            device_envelopes.push(DeviceEnvelope::seal(
                trust_pin,
                &verified,
                member_signer,
                device.device_id(),
                next_puk,
            )?);
        }
        Ok(Self {
            head,
            puk_rotation,
            device_envelopes,
        })
    }

    /// Returns the successor head.
    #[must_use]
    pub fn head(&self) -> &CastleHead {
        &self.head
    }

    /// Returns the TAK-signed PUK rotation link.
    #[must_use]
    pub fn puk_rotation(&self) -> &PukRotation {
        &self.puk_rotation
    }

    /// Returns one envelope per active device of the rotated member.
    #[must_use]
    pub fn device_envelopes(&self) -> &[DeviceEnvelope] {
        &self.device_envelopes
    }

    /// Returns the number of staged records before the head.
    #[must_use]
    pub fn staged_record_count(&self) -> usize {
        1 + self.device_envelopes.len()
    }
}

/// A complete device revocation: PUK rotation, device envelopes, and epoch
/// rotation.
#[derive(Debug)]
pub struct DeviceRevocationPlan {
    head: CastleHead,
    puk_rotation: PukRotation,
    device_envelopes: Vec<DeviceEnvelope>,
    rotation: CastleRotation,
}

impl DeviceRevocationPlan {
    /// Returns the successor head.
    #[must_use]
    pub fn head(&self) -> &CastleHead {
        &self.head
    }

    /// Returns the TAK-signed PUK rotation link.
    #[must_use]
    pub fn puk_rotation(&self) -> &PukRotation {
        &self.puk_rotation
    }

    /// Returns envelopes for the surviving devices of the affected member.
    #[must_use]
    pub fn device_envelopes(&self) -> &[DeviceEnvelope] {
        &self.device_envelopes
    }

    /// Returns the epoch link and new cenvelopes.
    #[must_use]
    pub fn rotation(&self) -> &CastleRotation {
        &self.rotation
    }

    /// Returns the number of staged records before the head.
    #[must_use]
    pub fn staged_record_count(&self) -> usize {
        1 + self.device_envelopes.len() + self.rotation.staged_record_count()
    }
}

impl VerifiedCastleHead<'_> {
    /// Rotates the Castle epoch with no membership change.
    ///
    /// # Errors
    ///
    /// Returns an epoch, signer-authorization, wrap, signature, or head-binding
    /// error.
    pub fn rotate_epoch(
        &self,
        params: CastleRotationParams<'_>,
    ) -> Result<CastleRotation, CastleError> {
        self.ensure_trust_pin(params.trust_pin)?;
        let next_head = self
            .head()
            .with_epoch_rotated(params.trust_pin, params.tak)?;
        CastleRotation::build(
            params.trust_pin,
            self,
            next_head,
            params.principal_signer,
            params.current_epoch_key,
            params.next_epoch_key,
        )
    }

    /// Removes one member and rotates the Castle epoch.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::PrincipalRemoval`] for the principal, or an epoch,
    /// authorization, wrap, signature, or head-binding error.
    pub fn revoke_member(
        &self,
        params: CastleRotationParams<'_>,
        member_id: CastleId,
    ) -> Result<CastleRotation, CastleError> {
        self.ensure_trust_pin(params.trust_pin)?;
        let next_head = self.head().with_member_removed_at_new_epoch(
            params.trust_pin,
            params.tak,
            member_id,
        )?;
        CastleRotation::build(
            params.trust_pin,
            self,
            next_head,
            params.principal_signer,
            params.current_epoch_key,
            params.next_epoch_key,
        )
    }

    /// Rotates one member PUK without changing the Castle epoch.
    ///
    /// The new PUK is also wrapped to every active device of the member.
    ///
    /// # Errors
    ///
    /// Returns a member, generation, signer-authorization, wrap, signature, or
    /// head-binding error.
    pub fn rotate_puk(
        &self,
        params: PukRotationParams<'_>,
        member_id: CastleId,
    ) -> Result<PukRotationPlan, CastleError> {
        self.ensure_trust_pin(params.trust_pin)?;
        let new_puk_id = CastleId::generate()?;
        let next_head = self.head().with_puk_rotated(
            params.trust_pin,
            params.tak,
            member_id,
            new_puk_id,
            &params.next_puk.public_key(),
        )?;
        PukRotationPlan::build(
            params.trust_pin,
            self,
            next_head,
            params.tak,
            params.member_signer,
            member_id,
            params.from_puk_id,
            params.current_puk,
            params.next_puk,
        )
    }

    /// Removes one device, rotates that member's PUK, and rotates the Castle
    /// epoch in one head transition.
    ///
    /// The removed device receives no new envelope. The epoch link and
    /// cenvelopes are signed by the principal device; device envelopes are
    /// signed by a surviving device of the affected member.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::LastDevice`] when the device is the member's last
    /// active device, or an authorization, member, wrap, signature, or
    /// head-binding error.
    pub fn revoke_device(
        &self,
        params: DeviceRevocationParams<'_>,
        device_id: CastleId,
    ) -> Result<DeviceRevocationPlan, CastleError> {
        self.ensure_trust_pin(params.epoch.trust_pin)?;
        let device = self.device(device_id).ok_or(CastleError::UnknownDevice)?;
        let member_id = device.member_id();
        let new_puk_id = CastleId::generate()?;
        let next_head = self.head().with_device_removed_at_new_epoch(
            params.epoch.trust_pin,
            params.epoch.tak,
            device_id,
            new_puk_id,
            &params.next_puk.public_key(),
        )?;
        let puk_plan = PukRotationPlan::build(
            params.epoch.trust_pin,
            self,
            next_head.clone(),
            params.epoch.tak,
            params.member_signer,
            member_id,
            params.from_puk_id,
            params.current_puk,
            params.next_puk,
        )?;
        let rotation = CastleRotation::build(
            params.epoch.trust_pin,
            self,
            next_head,
            params.epoch.principal_signer,
            params.epoch.current_epoch_key,
            params.epoch.next_epoch_key,
        )?;
        Ok(DeviceRevocationPlan {
            head: puk_plan.head,
            puk_rotation: puk_plan.puk_rotation,
            device_envelopes: puk_plan.device_envelopes,
            rotation,
        })
    }
}
