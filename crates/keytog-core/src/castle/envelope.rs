//! Castle envelopes, PUK rotations, and backward epoch links.
//!
//! Every record is verified before any HPKE or symmetric unwrap. Sender
//! authorization comes from the retained Castle head history, never from the
//! envelope itself.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::castle::aad::{
    castle_epoch_link_aad, cenvelope_aad, device_envelope_aad, puk_rotation_aad,
};
use crate::castle::head::CastleHead;
use crate::castle::keys::{CastleSignature, sign_castle_record, verify_castle_signatures};
use crate::castle::zone::{WRAPPED_KEY_LEN, unwrap_previous_epoch, wrap_previous_epoch};
use crate::castle::{
    CASTLE_EPOCH_LINK_TYPE, CASTLE_ZONE, CENVELOPE_TYPE, CastleError, CastleId,
    DEVICE_ENVELOPE_TYPE, DevicePublicKey, DeviceSigningKey, PUK_ROTATION_TYPE, Puk, record_value,
};
use crate::keys::{EpochKey, XWingPublicKey};
use crate::town::{Bytes, TakSigningKey, TownTrustPin};
use crate::wrap::{KeyEnvelope, open_secret, seal_secret};

/// A `dev.keytog.cenvelope` record wrapping the Castle epoch key to a member.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Cenvelope {
    #[serde(rename = "$type")]
    pub(crate) record_type: String,
    pub(crate) vault_id: String,
    pub(crate) zone: String,
    pub(crate) rkey: CastleId,
    pub(crate) epoch: u64,
    pub(crate) member_id: CastleId,
    pub(crate) puk_id: CastleId,
    pub(crate) puk_generation: u64,
    pub(crate) wrapped: Bytes,
    pub(crate) sender_device_id: CastleId,
    pub(crate) sender_head_seq: u64,
    #[serde(default)]
    pub(crate) signatures: Vec<CastleSignature>,
}

impl Cenvelope {
    /// Seals the current Castle epoch key to one active member's PUK.
    ///
    /// `head` must be the target, already TAK-signed head. The signer must be an
    /// active principal device in that head.
    ///
    /// # Errors
    ///
    /// Returns a signature, sender-authorization, head-binding, or HPKE error.
    pub fn seal(
        trust_pin: &TownTrustPin,
        head: &CastleHead,
        signer: &DeviceSigningKey,
        member_id: CastleId,
        epoch_key: &EpochKey,
    ) -> Result<Self, CastleError> {
        head.verify(trust_pin)?;
        let sender = signing_device(head, &signer.did_key())?;
        if !head.is_principal_device_active_at(sender.device_id(), head.head_seq()) {
            return Err(CastleError::UnauthorizedSender);
        }
        let member = head.member(member_id).ok_or(CastleError::UnknownMember)?;
        if !member.is_active_at(head.head_seq()) {
            return Err(CastleError::UnknownMember);
        }
        let aad = cenvelope_aad(
            trust_pin.vault_id(),
            head.epoch(),
            member_id,
            member.puk_id(),
            member.puk_generation(),
            sender.device_id(),
            head.head_seq(),
        );
        let recipient = XWingPublicKey::try_from(member.puk_key().as_slice())
            .map_err(|_| CastleError::InvalidPublicKey)?;
        let wrapped = seal_secret(&recipient, epoch_key.expose_secret(), &aad)?;

        let mut envelope = Self {
            record_type: CENVELOPE_TYPE.to_string(),
            vault_id: trust_pin.vault_id_text().to_string(),
            zone: CASTLE_ZONE.to_string(),
            rkey: CastleId::generate()?,
            epoch: head.epoch(),
            member_id,
            puk_id: member.puk_id(),
            puk_generation: member.puk_generation(),
            wrapped: Bytes::new(wrapped.to_bytes().to_vec()),
            sender_device_id: sender.device_id(),
            sender_head_seq: head.head_seq(),
            signatures: Vec::new(),
        };
        let value = record_value(&envelope)?;
        envelope.signatures.push(sign_castle_record(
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
    pub const fn rkey(&self) -> CastleId {
        self.rkey
    }

    /// Returns the Castle epoch.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Returns the recipient member identifier.
    #[must_use]
    pub const fn member_id(&self) -> CastleId {
        self.member_id
    }

    /// Returns the recipient PUK identifier.
    #[must_use]
    pub const fn puk_id(&self) -> CastleId {
        self.puk_id
    }

    /// Returns the recipient PUK generation.
    #[must_use]
    pub const fn puk_generation(&self) -> u64 {
        self.puk_generation
    }

    /// Returns the encoded HPKE envelope.
    #[must_use]
    pub fn wrapped(&self) -> &Bytes {
        &self.wrapped
    }

    /// Returns the sender device identifier.
    #[must_use]
    pub const fn sender_device_id(&self) -> CastleId {
        self.sender_device_id
    }

    /// Returns the head sequence the sender claimed.
    #[must_use]
    pub const fn sender_head_seq(&self) -> u64 {
        self.sender_head_seq
    }

    /// Returns the signature list.
    #[must_use]
    pub fn signatures(&self) -> &[CastleSignature] {
        &self.signatures
    }

    /// Verifies the envelope's static shape and principal-device signature.
    ///
    /// This checks the signature before any HPKE opening.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError`] for a malformed record, an inactive or
    /// non-principal sender, or an invalid signature.
    pub fn verify(&self, trust_pin: &TownTrustPin, head: &CastleHead) -> Result<(), CastleError> {
        check_common(
            &self.record_type,
            CENVELOPE_TYPE,
            &self.vault_id,
            &self.zone,
            trust_pin,
        )?;
        if self.epoch == 0 || self.epoch > head.epoch() {
            return Err(CastleError::EpochMismatch);
        }
        let member = head
            .member(self.member_id)
            .ok_or(CastleError::UnknownMember)?;
        if !member.is_active_at(self.sender_head_seq) {
            return Err(CastleError::UnknownMember);
        }
        let sender = principal_sender(head, self.sender_device_id, self.sender_head_seq)?;
        let verifier = DevicePublicKey::from_did_key(sender.signing_key())?;
        let value = record_value(self)?;
        verify_castle_signatures(
            &value,
            &self.signatures,
            sender.signing_key(),
            &verifier,
            trust_pin.repository_did(),
        )
    }

    /// Verifies the envelope, then opens the Castle epoch key with `puk`.
    ///
    /// # Errors
    ///
    /// Returns a signature, head-binding, PUK mismatch, or HPKE error.
    pub fn open_verified(
        &self,
        trust_pin: &TownTrustPin,
        head: &CastleHead,
        puk: &Puk,
    ) -> Result<EpochKey, CastleError> {
        self.verify(trust_pin, head)?;
        if let Some(member) = head.member(self.member_id)
            && self.epoch == head.epoch()
            && self.puk_id == member.puk_id()
            && self.puk_generation == member.puk_generation()
            && puk.public_key().to_bytes().as_slice() != member.puk_key().as_slice()
        {
            return Err(CastleError::PukMismatch);
        }
        let aad = cenvelope_aad(
            trust_pin.vault_id(),
            self.epoch,
            self.member_id,
            self.puk_id,
            self.puk_generation,
            self.sender_device_id,
            self.sender_head_seq,
        );
        let envelope = KeyEnvelope::from_bytes(self.wrapped.as_slice())?;
        let secret = open_secret(&puk.private_key(), &envelope, &aad)?;
        Ok(EpochKey::from_bytes(*secret))
    }
}

/// A `dev.keytog.deviceEnvelope` record wrapping a member PUK to one device.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceEnvelope {
    #[serde(rename = "$type")]
    pub(crate) record_type: String,
    pub(crate) vault_id: String,
    pub(crate) zone: String,
    pub(crate) rkey: CastleId,
    pub(crate) member_id: CastleId,
    pub(crate) device_id: CastleId,
    pub(crate) puk_id: CastleId,
    pub(crate) puk_generation: u64,
    pub(crate) wrapped: Bytes,
    pub(crate) sender_device_id: CastleId,
    pub(crate) sender_head_seq: u64,
    #[serde(default)]
    pub(crate) signatures: Vec<CastleSignature>,
}

impl DeviceEnvelope {
    /// Seals the member PUK to one active device's XWing wrap key.
    ///
    /// The sender must be an active device of the same member. A member's first
    /// device self-wraps.
    ///
    /// # Errors
    ///
    /// Returns a signature, sender-authorization, head-binding, or HPKE error.
    pub fn seal(
        trust_pin: &TownTrustPin,
        head: &CastleHead,
        signer: &DeviceSigningKey,
        device_id: CastleId,
        puk: &Puk,
    ) -> Result<Self, CastleError> {
        head.verify(trust_pin)?;
        let sender = signing_device(head, &signer.did_key())?;
        if !sender.is_active_at(head.head_seq()) {
            return Err(CastleError::UnauthorizedSender);
        }
        let device = head.device(device_id).ok_or(CastleError::UnknownDevice)?;
        if !device.is_active_at(head.head_seq()) || device.member_id() != sender.member_id() {
            return Err(CastleError::UnauthorizedSender);
        }
        let member = head
            .member(sender.member_id())
            .ok_or(CastleError::UnknownMember)?;
        if member.puk_generation() == 0 {
            return Err(CastleError::HeadMismatch);
        }
        let aad = device_envelope_aad(
            trust_pin.vault_id(),
            member.member_id(),
            device_id,
            member.puk_id(),
            member.puk_generation(),
            sender.device_id(),
            head.head_seq(),
        );
        let recipient = XWingPublicKey::try_from(device.wrap_key().as_slice())
            .map_err(|_| CastleError::InvalidPublicKey)?;
        let wrapped = seal_secret(&recipient, puk.expose_secret(), &aad)?;

        let mut envelope = Self {
            record_type: DEVICE_ENVELOPE_TYPE.to_string(),
            vault_id: trust_pin.vault_id_text().to_string(),
            zone: CASTLE_ZONE.to_string(),
            rkey: CastleId::generate()?,
            member_id: member.member_id(),
            device_id,
            puk_id: member.puk_id(),
            puk_generation: member.puk_generation(),
            wrapped: Bytes::new(wrapped.to_bytes().to_vec()),
            sender_device_id: sender.device_id(),
            sender_head_seq: head.head_seq(),
            signatures: Vec::new(),
        };
        let value = record_value(&envelope)?;
        envelope.signatures.push(sign_castle_record(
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
    pub const fn rkey(&self) -> CastleId {
        self.rkey
    }

    /// Returns the owning member identifier.
    #[must_use]
    pub const fn member_id(&self) -> CastleId {
        self.member_id
    }

    /// Returns the recipient device identifier.
    #[must_use]
    pub const fn device_id(&self) -> CastleId {
        self.device_id
    }

    /// Returns the wrapped PUK identifier.
    #[must_use]
    pub const fn puk_id(&self) -> CastleId {
        self.puk_id
    }

    /// Returns the wrapped PUK generation.
    #[must_use]
    pub const fn puk_generation(&self) -> u64 {
        self.puk_generation
    }

    /// Returns the encoded HPKE envelope.
    #[must_use]
    pub fn wrapped(&self) -> &Bytes {
        &self.wrapped
    }

    /// Returns the sender device identifier.
    #[must_use]
    pub const fn sender_device_id(&self) -> CastleId {
        self.sender_device_id
    }

    /// Returns the head sequence the sender claimed.
    #[must_use]
    pub const fn sender_head_seq(&self) -> u64 {
        self.sender_head_seq
    }

    /// Returns the signature list.
    #[must_use]
    pub fn signatures(&self) -> &[CastleSignature] {
        &self.signatures
    }

    /// Verifies the envelope's static shape and same-member device signature.
    ///
    /// This checks the signature before any HPKE opening.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError`] for a malformed record, inactive sender or
    /// recipient, cross-member recipient, or invalid signature.
    pub fn verify(&self, trust_pin: &TownTrustPin, head: &CastleHead) -> Result<(), CastleError> {
        check_common(
            &self.record_type,
            DEVICE_ENVELOPE_TYPE,
            &self.vault_id,
            &self.zone,
            trust_pin,
        )?;
        let member = head
            .member(self.member_id)
            .ok_or(CastleError::UnknownMember)?;
        let device = head
            .device(self.device_id)
            .ok_or(CastleError::UnknownDevice)?;
        if device.member_id() != self.member_id
            || !member.is_active_at(self.sender_head_seq)
            || !device.is_active_at(self.sender_head_seq)
        {
            return Err(CastleError::UnauthorizedSender);
        }
        let sender = sender_device(head, self.sender_device_id, self.sender_head_seq)?;
        if sender.member_id() != self.member_id {
            return Err(CastleError::UnauthorizedSender);
        }
        let verifier = DevicePublicKey::from_did_key(sender.signing_key())?;
        let value = record_value(self)?;
        verify_castle_signatures(
            &value,
            &self.signatures,
            sender.signing_key(),
            &verifier,
            trust_pin.repository_did(),
        )
    }

    /// Verifies the envelope, then opens the member PUK with the device wrap key.
    ///
    /// The opened seed must derive the head's PUK public key when the envelope
    /// is for the current PUK generation.
    ///
    /// # Errors
    ///
    /// Returns a signature, head-binding, PUK mismatch, or HPKE error.
    pub fn open_verified(
        &self,
        trust_pin: &TownTrustPin,
        head: &CastleHead,
        device_key: &crate::castle::DeviceWrapKey,
    ) -> Result<Puk, CastleError> {
        self.verify(trust_pin, head)?;
        let device = head
            .device(self.device_id)
            .ok_or(CastleError::UnknownDevice)?;
        if device_key.public_key().to_bytes().as_slice() != device.wrap_key().as_slice() {
            return Err(CastleError::HeadMismatch);
        }
        let aad = device_envelope_aad(
            trust_pin.vault_id(),
            self.member_id,
            self.device_id,
            self.puk_id,
            self.puk_generation,
            self.sender_device_id,
            self.sender_head_seq,
        );
        let envelope = KeyEnvelope::from_bytes(self.wrapped.as_slice())?;
        let secret = open_secret(&device_key.private_key(), &envelope, &aad)?;
        let puk = Puk::from_seed(&secret);
        if let Some(member) = head.member(self.member_id)
            && self.puk_id == member.puk_id()
            && self.puk_generation == member.puk_generation()
            && puk.public_key().to_bytes().as_slice() != member.puk_key().as_slice()
        {
            return Err(CastleError::PukMismatch);
        }
        Ok(puk)
    }
}

/// A TAK-signed `dev.keytog.pukRotation` link wrapping an old PUK to a new PUK.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PukRotation {
    #[serde(rename = "$type")]
    pub(crate) record_type: String,
    pub(crate) vault_id: String,
    pub(crate) zone: String,
    pub(crate) rkey: CastleId,
    pub(crate) member_id: CastleId,
    pub(crate) from_puk_id: CastleId,
    pub(crate) to_puk_id: CastleId,
    pub(crate) to_puk_key: Bytes,
    pub(crate) generation: u64,
    pub(crate) wrapped_previous: Bytes,
    pub(crate) head_seq: u64,
    #[serde(default)]
    pub(crate) signatures: Vec<CastleSignature>,
}

impl PukRotation {
    /// Creates a TAK-signed PUK rotation against the target head.
    ///
    /// The head must already name `to_puk` as the member's current PUK at
    /// `headSeq >= generation`.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::TakSignerMismatch`] for the wrong signer, a
    /// head-binding error, a PUK mismatch, or an HPKE error.
    pub fn seal(
        trust_pin: &TownTrustPin,
        head: &CastleHead,
        tak_signer: &TakSigningKey,
        member_id: CastleId,
        from_puk_id: CastleId,
        from_puk: &Puk,
        to_puk: &Puk,
    ) -> Result<Self, CastleError> {
        if tak_signer.did_key() != trust_pin.tak_did_key() {
            return Err(CastleError::TakSignerMismatch);
        }
        head.verify(trust_pin)?;
        let member = head.member(member_id).ok_or(CastleError::UnknownMember)?;
        if member.puk_generation() < 2 || from_puk_id == member.puk_id() {
            return Err(CastleError::RotationMismatch);
        }
        if to_puk.public_key().to_bytes().as_slice() != member.puk_key().as_slice() {
            return Err(CastleError::PukMismatch);
        }
        let aad = puk_rotation_aad(
            trust_pin.vault_id(),
            member_id,
            from_puk_id,
            member.puk_id(),
            member.puk_generation(),
            head.head_seq(),
        );
        let wrapped = seal_secret(&to_puk.public_key(), from_puk.expose_secret(), &aad)?;

        let mut rotation = Self {
            record_type: PUK_ROTATION_TYPE.to_string(),
            vault_id: trust_pin.vault_id_text().to_string(),
            zone: CASTLE_ZONE.to_string(),
            rkey: CastleId::generate()?,
            member_id,
            from_puk_id,
            to_puk_id: member.puk_id(),
            to_puk_key: member.puk_key().clone(),
            generation: member.puk_generation(),
            wrapped_previous: Bytes::new(wrapped.to_bytes().to_vec()),
            head_seq: head.head_seq(),
            signatures: Vec::new(),
        };
        let value = record_value(&rotation)?;
        rotation.signatures.push(sign_castle_record(
            &value,
            tak_signer,
            trust_pin.repository_did(),
        )?);
        Ok(rotation)
    }

    /// Returns the record `$type`.
    #[must_use]
    pub fn record_type(&self) -> &str {
        &self.record_type
    }

    /// Returns the in-record record key.
    #[must_use]
    pub const fn rkey(&self) -> CastleId {
        self.rkey
    }

    /// Returns the member identifier.
    #[must_use]
    pub const fn member_id(&self) -> CastleId {
        self.member_id
    }

    /// Returns the previous PUK identifier.
    #[must_use]
    pub const fn from_puk_id(&self) -> CastleId {
        self.from_puk_id
    }

    /// Returns the new PUK identifier.
    #[must_use]
    pub const fn to_puk_id(&self) -> CastleId {
        self.to_puk_id
    }

    /// Returns the new PUK public key.
    #[must_use]
    pub fn to_puk_key(&self) -> &Bytes {
        &self.to_puk_key
    }

    /// Returns the new PUK generation.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the encoded HPKE envelope.
    #[must_use]
    pub fn wrapped_previous(&self) -> &Bytes {
        &self.wrapped_previous
    }

    /// Returns the head sequence the rotation is bound to.
    #[must_use]
    pub const fn head_seq(&self) -> u64 {
        self.head_seq
    }

    /// Returns the TAK signatures.
    #[must_use]
    pub fn signatures(&self) -> &[CastleSignature] {
        &self.signatures
    }

    /// Verifies the rotation's TAK signature and head binding.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError`] for a malformed record, a rotation newer than the
    /// head, a member/generation mismatch, or an invalid TAK signature.
    pub fn verify(&self, trust_pin: &TownTrustPin, head: &CastleHead) -> Result<(), CastleError> {
        check_common(
            &self.record_type,
            PUK_ROTATION_TYPE,
            &self.vault_id,
            &self.zone,
            trust_pin,
        )?;
        if self.head_seq == 0 || self.head_seq > head.head_seq() || self.generation < 2 {
            return Err(CastleError::HeadMismatch);
        }
        let member = head
            .member(self.member_id)
            .ok_or(CastleError::UnknownMember)?;
        if member.puk_generation() < self.generation
            || (member.puk_generation() == self.generation && member.puk_id() != self.to_puk_id)
        {
            return Err(CastleError::RotationMismatch);
        }
        XWingPublicKey::try_from(self.to_puk_key.as_slice())
            .map_err(|_| CastleError::InvalidPublicKey)?;
        let verifier = trust_pin.tak_public_key();
        let value = record_value(self)?;
        verify_castle_signatures(
            &value,
            &self.signatures,
            trust_pin.tak_did_key(),
            verifier,
            trust_pin.repository_did(),
        )
    }

    /// Verifies the rotation, then opens the previous PUK seed.
    ///
    /// # Errors
    ///
    /// Returns a signature, PUK mismatch, or HPKE error.
    pub fn open_previous_verified(
        &self,
        trust_pin: &TownTrustPin,
        head: &CastleHead,
        new_puk: &Puk,
    ) -> Result<Puk, CastleError> {
        self.verify(trust_pin, head)?;
        if new_puk.public_key().to_bytes().as_slice() != self.to_puk_key.as_slice() {
            return Err(CastleError::PukMismatch);
        }
        let aad = puk_rotation_aad(
            trust_pin.vault_id(),
            self.member_id,
            self.from_puk_id,
            self.to_puk_id,
            self.generation,
            self.head_seq,
        );
        let envelope = KeyEnvelope::from_bytes(self.wrapped_previous.as_slice())?;
        let secret = open_secret(&new_puk.private_key(), &envelope, &aad)?;
        Ok(Puk::from_seed(&secret))
    }
}

/// A principal-device-signed `dev.keytog.castleEpochLink` record.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CastleEpochLink {
    #[serde(rename = "$type")]
    pub(crate) record_type: String,
    pub(crate) vault_id: String,
    pub(crate) zone: String,
    pub(crate) rkey: CastleId,
    pub(crate) from_epoch: u64,
    pub(crate) to_epoch: u64,
    pub(crate) wrapped_previous: Bytes,
    pub(crate) sender_device_id: CastleId,
    pub(crate) sender_head_seq: u64,
    #[serde(default)]
    pub(crate) signatures: Vec<CastleSignature>,
}

impl CastleEpochLink {
    /// Wraps `previous_key` under `new_key` for one epoch transition.
    ///
    /// `head` must be the target head, whose epoch is `from_epoch + 1`.
    ///
    /// # Errors
    ///
    /// Returns a sender-authorization, head-binding, or AEAD error.
    pub fn seal(
        trust_pin: &TownTrustPin,
        head: &CastleHead,
        signer: &DeviceSigningKey,
        previous_key: &EpochKey,
        new_key: &EpochKey,
    ) -> Result<Self, CastleError> {
        head.verify(trust_pin)?;
        let from_epoch = head
            .epoch()
            .checked_sub(1)
            .filter(|epoch| *epoch >= 1)
            .ok_or(CastleError::EpochMismatch)?;
        let sender = signing_device(head, &signer.did_key())?;
        if !head.is_principal_device_active_at(sender.device_id(), head.head_seq()) {
            return Err(CastleError::UnauthorizedSender);
        }
        let aad = castle_epoch_link_aad(
            trust_pin.vault_id(),
            from_epoch,
            head.epoch(),
            sender.device_id(),
            head.head_seq(),
        );
        let wrapped = wrap_previous_epoch(new_key, previous_key, &aad)?;

        let mut link = Self {
            record_type: CASTLE_EPOCH_LINK_TYPE.to_string(),
            vault_id: trust_pin.vault_id_text().to_string(),
            zone: CASTLE_ZONE.to_string(),
            rkey: CastleId::generate()?,
            from_epoch,
            to_epoch: head.epoch(),
            wrapped_previous: Bytes::new(wrapped.to_vec()),
            sender_device_id: sender.device_id(),
            sender_head_seq: head.head_seq(),
            signatures: Vec::new(),
        };
        let value = record_value(&link)?;
        link.signatures.push(sign_castle_record(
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
    pub const fn rkey(&self) -> CastleId {
        self.rkey
    }

    /// Returns the previous epoch.
    #[must_use]
    pub const fn from_epoch(&self) -> u64 {
        self.from_epoch
    }

    /// Returns the new epoch.
    #[must_use]
    pub const fn to_epoch(&self) -> u64 {
        self.to_epoch
    }

    /// Returns the encoded previous-epoch wrap.
    #[must_use]
    pub fn wrapped_previous(&self) -> &Bytes {
        &self.wrapped_previous
    }

    /// Returns the sender device identifier.
    #[must_use]
    pub const fn sender_device_id(&self) -> CastleId {
        self.sender_device_id
    }

    /// Returns the head sequence the sender claimed.
    #[must_use]
    pub const fn sender_head_seq(&self) -> u64 {
        self.sender_head_seq
    }

    /// Returns the signature list.
    #[must_use]
    pub fn signatures(&self) -> &[CastleSignature] {
        &self.signatures
    }

    /// Verifies the link's epoch step, sender authorization, and signature.
    ///
    /// This checks the signature before any symmetric unwrap.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError`] for a malformed step, an inactive or
    /// non-principal sender, a bad wrap length, or an invalid signature.
    pub fn verify(&self, trust_pin: &TownTrustPin, head: &CastleHead) -> Result<(), CastleError> {
        check_common(
            &self.record_type,
            CASTLE_EPOCH_LINK_TYPE,
            &self.vault_id,
            &self.zone,
            trust_pin,
        )?;
        if self.from_epoch == 0
            || self.from_epoch.checked_add(1) != Some(self.to_epoch)
            || self.to_epoch > head.epoch()
        {
            return Err(CastleError::EpochMismatch);
        }
        if self.wrapped_previous.as_slice().len() != WRAPPED_KEY_LEN {
            return Err(CastleError::InvalidEnvelope);
        }
        let sender = principal_sender(head, self.sender_device_id, self.sender_head_seq)?;
        let verifier = DevicePublicKey::from_did_key(sender.signing_key())?;
        let value = record_value(self)?;
        verify_castle_signatures(
            &value,
            &self.signatures,
            sender.signing_key(),
            &verifier,
            trust_pin.repository_did(),
        )
    }

    /// Verifies the link, then unwraps the previous epoch key.
    ///
    /// # Errors
    ///
    /// Returns a signature, epoch, or AEAD error.
    pub fn open_verified_previous(
        &self,
        trust_pin: &TownTrustPin,
        head: &CastleHead,
        new_key: &EpochKey,
    ) -> Result<EpochKey, CastleError> {
        self.verify(trust_pin, head)?;
        let aad = castle_epoch_link_aad(
            trust_pin.vault_id(),
            self.from_epoch,
            self.to_epoch,
            self.sender_device_id,
            self.sender_head_seq,
        );
        unwrap_previous_epoch(new_key, self.wrapped_previous.as_slice(), &aad)
    }
}

/// Opens the epoch key for `target_epoch` by following verified backward links.
///
/// # Errors
///
/// Returns [`CastleError::EpochMismatch`] when the target is outside the head
/// history, [`CastleError::ChainBroken`] for a missing transition,
/// [`CastleError::ChainBranch`] for duplicate links, or a link verification or
/// AEAD error.
pub fn resolve_epoch(
    trust_pin: &TownTrustPin,
    head: &CastleHead,
    links: &[CastleEpochLink],
    current_key: &EpochKey,
    target_epoch: u64,
) -> Result<EpochKey, CastleError> {
    if target_epoch == 0 || target_epoch > head.epoch() {
        return Err(CastleError::EpochMismatch);
    }
    if target_epoch == head.epoch() {
        return Ok(EpochKey::from_bytes(*current_key.expose_secret()));
    }

    let mut by_from = BTreeMap::new();
    for link in links {
        if link.from_epoch.checked_add(1) != Some(link.to_epoch) || link.to_epoch > head.epoch() {
            continue;
        }
        if by_from.insert(link.from_epoch, link).is_some() {
            return Err(CastleError::ChainBranch);
        }
    }

    let mut epoch = head.epoch();
    let mut key = EpochKey::from_bytes(*current_key.expose_secret());
    let mut visited = BTreeSet::new();
    while epoch > target_epoch {
        if !visited.insert(epoch) {
            return Err(CastleError::ChainBranch);
        }
        let previous_epoch = epoch - 1;
        let link = by_from
            .get(&previous_epoch)
            .ok_or(CastleError::ChainBroken)?;
        if link.to_epoch != epoch {
            return Err(CastleError::ChainBroken);
        }
        key = link.open_verified_previous(trust_pin, head, &key)?;
        epoch = previous_epoch;
    }
    Ok(key)
}

/// Opens the PUK identified by `target_puk_id` by following TAK-signed rotations.
///
/// # Errors
///
/// Returns [`CastleError`] when the member or chain is absent, a rotation does
/// not verify, or the chain branches or cycles.
pub fn resolve_puk(
    trust_pin: &TownTrustPin,
    head: &CastleHead,
    rotations: &[PukRotation],
    member_id: CastleId,
    current_puk: &Puk,
    target_puk_id: CastleId,
) -> Result<Puk, CastleError> {
    let member = head.member(member_id).ok_or(CastleError::UnknownMember)?;
    if member.puk_id() == target_puk_id {
        return Ok(Puk::from_seed(current_puk.expose_secret()));
    }

    let mut by_to = BTreeMap::new();
    for rotation in rotations {
        if rotation.member_id != member_id || rotation.head_seq > head.head_seq() {
            continue;
        }
        if by_to.insert(rotation.to_puk_id, rotation).is_some() {
            return Err(CastleError::ChainBranch);
        }
    }

    let mut puk_id = member.puk_id();
    let mut generation = member.puk_generation();
    let mut puk = Puk::from_seed(current_puk.expose_secret());
    let mut visited = BTreeSet::new();
    while puk_id != target_puk_id {
        if !visited.insert(puk_id) {
            return Err(CastleError::ChainBranch);
        }
        let rotation = by_to.get(&puk_id).ok_or(CastleError::PukChainBroken)?;
        if rotation.generation != generation {
            return Err(CastleError::PukChainBroken);
        }
        puk = rotation.open_previous_verified(trust_pin, head, &puk)?;
        puk_id = rotation.from_puk_id;
        generation = generation
            .checked_sub(1)
            .ok_or(CastleError::PukChainBroken)?;
    }
    Ok(puk)
}

fn signing_device<'a>(
    head: &'a CastleHead,
    did_key: &str,
) -> Result<&'a crate::castle::CastleDevice, CastleError> {
    head.devices()
        .iter()
        .find(|device| device.signing_key() == did_key)
        .ok_or(CastleError::UnknownDevice)
}

fn sender_device(
    head: &CastleHead,
    sender_device_id: CastleId,
    sender_head_seq: u64,
) -> Result<&crate::castle::CastleDevice, CastleError> {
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

fn principal_sender(
    head: &CastleHead,
    sender_device_id: CastleId,
    sender_head_seq: u64,
) -> Result<&crate::castle::CastleDevice, CastleError> {
    let device = sender_device(head, sender_device_id, sender_head_seq)?;
    if !head.is_principal_device_active_at(sender_device_id, sender_head_seq) {
        return Err(CastleError::UnauthorizedSender);
    }
    Ok(device)
}

fn check_common(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::castle::{CastleDevice, CastleMember, DeviceSigningKey, DeviceWrapKey};
    use crate::container::VaultId;
    use serde_json::json;

    const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";

    fn pin_for(tak: &TakSigningKey) -> TownTrustPin {
        TownTrustPin::new(REPOSITORY, VaultId::new([0x11; 16]), &tak.did_key()).expect("pin")
    }

    fn tak() -> TakSigningKey {
        TakSigningKey::from_seed(&[1u8; 32]).expect("TAK")
    }

    fn member(member_seed: u8, puk_seed: u8, added_at_seq: u64) -> (CastleMember, Puk) {
        let puk = Puk::from_seed(&[puk_seed; 32]);
        let member = CastleMember::new(
            CastleId::from_bytes([member_seed; 16]),
            CastleId::from_bytes([puk_seed; 16]),
            &puk.public_key(),
            1,
            added_at_seq,
        );
        (member, puk)
    }

    fn device(
        device_seed: u8,
        member: &CastleMember,
        added_at_seq: u64,
    ) -> (CastleDevice, DeviceSigningKey, DeviceWrapKey) {
        let signing = DeviceSigningKey::from_seed(&[device_seed; 32]).expect("device signing key");
        let wrapping = DeviceWrapKey::from_seed(&[device_seed.wrapping_add(100); 32]);
        let device = CastleDevice::new(
            CastleId::from_bytes([device_seed; 16]),
            member.member_id(),
            &signing.public_key(),
            &wrapping.public_key(),
            added_at_seq,
        );
        (device, signing, wrapping)
    }

    fn genesis(
        tak: &TakSigningKey,
        pin: &TownTrustPin,
    ) -> (
        CastleHead,
        CastleMember,
        CastleDevice,
        Puk,
        DeviceSigningKey,
        DeviceWrapKey,
    ) {
        let (principal, puk) = member(1, 2, 1);
        let (principal_device, signing, wrapping) = device(3, &principal, 1);
        let head = CastleHead::genesis(pin, tak, principal.clone(), vec![principal_device.clone()])
            .expect("genesis");
        (head, principal, principal_device, puk, signing, wrapping)
    }

    fn successor_with_epoch(
        previous: &CastleHead,
        tak: &TakSigningKey,
        pin: &TownTrustPin,
        epoch: u64,
    ) -> CastleHead {
        let mut value = record_value(previous).expect("serialize");
        value["headSeq"] = json!(previous.head_seq() + 1);
        value["prev"] = json!(previous.record_cid().expect("cid").to_string());
        value["epoch"] = json!(epoch);
        let mut head: CastleHead = serde_json::from_value(value).expect("deserialize");
        head.re_sign(pin, tak).expect("re-sign");
        head
    }

    fn successor_with_puk(
        previous: &CastleHead,
        tak: &TakSigningKey,
        pin: &TownTrustPin,
        member_id: CastleId,
        puk_id: CastleId,
        puk: &Puk,
        generation: u64,
    ) -> CastleHead {
        let mut value = record_value(previous).expect("serialize");
        value["headSeq"] = json!(previous.head_seq() + 1);
        value["prev"] = json!(previous.record_cid().expect("cid").to_string());
        let members = value["members"].as_array_mut().expect("members");
        let member = members
            .iter_mut()
            .find(|member| member["memberId"] == json!(member_id.to_text()))
            .expect("member");
        member["pukId"] = json!(puk_id.to_text());
        member["pukKey"] = serde_json::to_value(Bytes::new(puk.public_key().to_bytes().to_vec()))
            .expect("puk key");
        member["pukGeneration"] = json!(generation);
        let mut head: CastleHead = serde_json::from_value(value).expect("deserialize");
        head.re_sign(pin, tak).expect("re-sign");
        head
    }

    #[test]
    fn epoch_link_chain_opens_every_older_epoch() {
        let tak = tak();
        let pin = pin_for(&tak);
        let (head1, _, _, _, signing, _) = genesis(&tak, &pin);
        let key1 = EpochKey::from_bytes([1u8; 32]);
        let key2 = EpochKey::from_bytes([2u8; 32]);
        let key3 = EpochKey::from_bytes([3u8; 32]);

        let head2 = successor_with_epoch(&head1, &tak, &pin, 2);
        let link1 = CastleEpochLink::seal(&pin, &head2, &signing, &key1, &key2).expect("link 1");
        link1.verify(&pin, &head2).expect("verify link 1");

        let head3 = successor_with_epoch(&head2, &tak, &pin, 3);
        let link2 = CastleEpochLink::seal(&pin, &head3, &signing, &key2, &key3).expect("link 2");
        link2.verify(&pin, &head3).expect("verify link 2");

        assert_eq!(
            resolve_epoch(&pin, &head3, &[link1.clone(), link2.clone()], &key3, 1)
                .expect("epoch 1")
                .expose_secret(),
            key1.expose_secret()
        );
        assert_eq!(
            resolve_epoch(&pin, &head3, &[link1.clone(), link2.clone()], &key3, 2)
                .expect("epoch 2")
                .expose_secret(),
            key2.expose_secret()
        );
        assert!(matches!(
            resolve_epoch(&pin, &head3, &[link1.clone(), link1], &key3, 1),
            Err(CastleError::ChainBranch)
        ));
        assert!(matches!(
            resolve_epoch(&pin, &head3, &[link2], &key3, 1),
            Err(CastleError::ChainBroken)
        ));
    }

    #[test]
    fn epoch_link_verifies_before_unwrapping() {
        let tak = tak();
        let pin = pin_for(&tak);
        let (head1, _, _, _, signing, _) = genesis(&tak, &pin);
        let head2 = successor_with_epoch(&head1, &tak, &pin, 2);
        let key1 = EpochKey::from_bytes([1u8; 32]);
        let key2 = EpochKey::from_bytes([2u8; 32]);
        let mut link = CastleEpochLink::seal(&pin, &head2, &signing, &key1, &key2).expect("link");

        let mut tampered = link.wrapped_previous.as_slice().to_vec();
        tampered[0] ^= 0x01;
        link.wrapped_previous = Bytes::new(tampered);
        assert!(matches!(
            link.open_verified_previous(&pin, &head2, &key2),
            Err(CastleError::SignatureCidMismatch)
        ));
        link.wrapped_previous = Bytes::new(vec![0u8; WRAPPED_KEY_LEN]);
        link.signatures.clear();
        let value = record_value(&link).expect("serialize");
        link.signatures
            .push(sign_castle_record(&value, &signing, REPOSITORY).expect("sign"));
        link.verify(&pin, &head2).expect("re-signed link verifies");
        assert!(matches!(
            link.open_verified_previous(&pin, &head2, &key2),
            Err(CastleError::Authentication)
        ));
    }

    #[test]
    fn puk_rotation_chain_opens_old_envelopes() {
        let tak = tak();
        let pin = pin_for(&tak);
        let (head1, principal, _, puk1, signing, _) = genesis(&tak, &pin);
        let puk2 = Puk::from_seed(&[7u8; 32]);
        let puk2_id = CastleId::from_bytes([8u8; 16]);
        let head2 =
            successor_with_puk(&head1, &tak, &pin, principal.member_id(), puk2_id, &puk2, 2);

        let rotation = PukRotation::seal(
            &pin,
            &head2,
            &tak,
            principal.member_id(),
            principal.puk_id(),
            &puk1,
            &puk2,
        )
        .expect("rotation");
        rotation.verify(&pin, &head2).expect("verify rotation");
        assert!(matches!(
            rotation.verify(&pin, &head1),
            Err(CastleError::HeadMismatch)
        ));

        let old_puk = resolve_puk(
            &pin,
            &head2,
            std::slice::from_ref(&rotation),
            principal.member_id(),
            &puk2,
            principal.puk_id(),
        )
        .expect("resolve old PUK");
        assert_eq!(
            old_puk.public_key().to_bytes(),
            puk1.public_key().to_bytes()
        );

        let epoch_key = EpochKey::from_bytes([9u8; 32]);
        let old_envelope =
            Cenvelope::seal(&pin, &head1, &signing, principal.member_id(), &epoch_key)
                .expect("old envelope");
        let opened = old_envelope
            .open_verified(&pin, &head2, &old_puk)
            .expect("open historical envelope");
        assert_eq!(opened.expose_secret(), epoch_key.expose_secret());

        assert!(matches!(
            resolve_puk(
                &pin,
                &head2,
                &[],
                principal.member_id(),
                &puk2,
                principal.puk_id()
            ),
            Err(CastleError::PukChainBroken)
        ));
    }

    #[test]
    fn device_envelope_with_a_different_puk_is_rejected() {
        let tak = tak();
        let pin = pin_for(&tak);
        let (head, _, principal_device, puk, signing, wrapping) = genesis(&tak, &pin);
        let mut forged =
            DeviceEnvelope::seal(&pin, &head, &signing, principal_device.device_id(), &puk)
                .expect("device envelope");

        let other_puk = Puk::from_seed(&[0x99; 32]);
        let aad = device_envelope_aad(
            pin.vault_id(),
            forged.member_id,
            forged.device_id,
            forged.puk_id,
            forged.puk_generation,
            forged.sender_device_id,
            forged.sender_head_seq,
        );
        let recipient =
            XWingPublicKey::try_from(principal_device.wrap_key().as_slice()).expect("wrap key");
        let wrapped =
            seal_secret(&recipient, other_puk.expose_secret(), &aad).expect("seal other PUK");
        forged.wrapped = Bytes::new(wrapped.to_bytes().to_vec());
        forged.signatures.clear();
        let value = record_value(&forged).expect("serialize");
        forged
            .signatures
            .push(sign_castle_record(&value, &signing, REPOSITORY).expect("sign"));

        assert!(matches!(
            forged.open_verified(&pin, &head, &wrapping),
            Err(CastleError::PukMismatch)
        ));
    }

    fn forge_cenvelope(
        pin: &TownTrustPin,
        head: &CastleHead,
        signer: &DeviceSigningKey,
        sender_device_id: CastleId,
        sender_head_seq: u64,
        member_id: CastleId,
        epoch_key: &EpochKey,
    ) -> Cenvelope {
        let member = head.member(member_id).expect("member");
        let aad = cenvelope_aad(
            pin.vault_id(),
            head.epoch(),
            member_id,
            member.puk_id(),
            member.puk_generation(),
            sender_device_id,
            sender_head_seq,
        );
        let recipient = XWingPublicKey::try_from(member.puk_key().as_slice()).expect("puk key");
        let wrapped = seal_secret(&recipient, epoch_key.expose_secret(), &aad).expect("seal");
        let mut envelope = Cenvelope {
            record_type: CENVELOPE_TYPE.to_string(),
            vault_id: pin.vault_id_text().to_string(),
            zone: CASTLE_ZONE.to_string(),
            rkey: CastleId::generate().expect("rkey"),
            epoch: head.epoch(),
            member_id,
            puk_id: member.puk_id(),
            puk_generation: member.puk_generation(),
            wrapped: Bytes::new(wrapped.to_bytes().to_vec()),
            sender_device_id,
            sender_head_seq,
            signatures: Vec::new(),
        };
        let value = record_value(&envelope).expect("serialize");
        envelope
            .signatures
            .push(sign_castle_record(&value, signer, REPOSITORY).expect("sign"));
        envelope
    }

    #[test]
    fn forged_and_removed_senders_are_rejected() {
        let tak = tak();
        let pin = pin_for(&tak);
        let (head, principal, _, _, _, _) = genesis(&tak, &pin);
        let (second, _) = member(4, 5, 2);
        let (second_device, second_signing, _) = device(6, &second, 2);
        let head = head
            .add_member(&pin, &tak, second.clone(), vec![second_device.clone()])
            .expect("add member");
        let epoch_key = EpochKey::from_bytes([9u8; 32]);

        let forged = forge_cenvelope(
            &pin,
            &head,
            &second_signing,
            second_device.device_id(),
            head.head_seq(),
            second.member_id(),
            &epoch_key,
        );
        assert!(matches!(
            forged.verify(&pin, &head),
            Err(CastleError::UnauthorizedSender)
        ));

        let (extra_device, extra_signing, _) = device(7, &principal, 3);
        let with_extra = head
            .add_device(&pin, &tak, extra_device.clone())
            .expect("add device");
        let removed = with_extra
            .with_device_removed(&pin, &tak, extra_device.device_id())
            .expect("remove device");
        let forged = forge_cenvelope(
            &pin,
            &removed,
            &extra_signing,
            extra_device.device_id(),
            removed.head_seq(),
            principal.member_id(),
            &epoch_key,
        );
        assert!(matches!(
            forged.verify(&pin, &removed),
            Err(CastleError::UnauthorizedSender)
        ));
    }

    #[test]
    fn cenvelope_signature_is_checked_before_opening() {
        let tak = tak();
        let pin = pin_for(&tak);
        let (head, principal, _, puk, signing, _) = genesis(&tak, &pin);
        let key = EpochKey::from_bytes([9u8; 32]);
        let mut envelope =
            Cenvelope::seal(&pin, &head, &signing, principal.member_id(), &key).expect("cenvelope");

        envelope.wrapped = Bytes::new(vec![0u8; 10]);
        assert!(matches!(
            envelope.open_verified(&pin, &head, &puk),
            Err(CastleError::SignatureCidMismatch)
        ));
        envelope.signatures.clear();
        let value = record_value(&envelope).expect("serialize");
        envelope
            .signatures
            .push(sign_castle_record(&value, &signing, REPOSITORY).expect("sign"));
        envelope
            .verify(&pin, &head)
            .expect("re-signed envelope verifies");
        assert!(matches!(
            envelope.open_verified(&pin, &head, &puk),
            Err(CastleError::Wrap(crate::wrap::WrapError::InvalidEnvelope))
        ));
    }
}
