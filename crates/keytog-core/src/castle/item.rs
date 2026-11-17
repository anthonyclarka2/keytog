//! Castle items (`citem`) and mousehole grants.
//!
//! A whole-Castle item wraps its object DEK under the creation epoch key. A
//! mousehole item leaves `wrappedDek` null and ships one HPKE grant per selected
//! active member PUK. Every sender is authorized from the verified head history,
//! and every signature is checked before an HPKE or symmetric unwrap.

use serde::{Deserialize, Serialize};

use crate::castle::aad::{castle_dek_aad, grant_aad};
use crate::castle::keys::{
    CastleSignature, DevicePublicKey, DeviceSigningKey, Puk, sign_castle_record,
    verify_castle_signatures,
};
use crate::castle::record::{check_common, sender_device, signing_device};
use crate::castle::zone::{WRAPPED_KEY_LEN, unwrap_dek, wrap_dek};
use crate::castle::{
    CASTLE_ZONE, CITEM_TYPE, CastleError, CastleId, GRANT_TYPE, VerifiedCastleHead, record_value,
};
use crate::container::CHUNK_TOTAL_LEN;
use crate::keys::{EpochKey, ObjectDek, XWingPublicKey};
use crate::town::{Bytes, MAX_SAFE_INTEGER, TownTrustPin};
use crate::wire::{BlobRef, WireError};
use crate::wrap::{KeyEnvelope, open_secret, seal_secret};

/// Maximum number of blobs in one `citem`.
pub const MAX_CITEM_BLOBS: usize = 64;

/// Exact size of every Castle blob.
pub const CASTLE_BLOB_LEN: u64 = CHUNK_TOTAL_LEN as u64;

/// The only MIME type a Castle blob may report.
pub const CASTLE_BLOB_MIME: &str = "application/octet-stream";

/// A `dev.keytog.citem` record for one Castle object.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Citem {
    #[serde(rename = "$type")]
    pub(crate) record_type: String,
    pub(crate) vault_id: String,
    pub(crate) zone: String,
    pub(crate) rkey: CastleId,
    pub(crate) object_id: CastleId,
    pub(crate) epoch: u64,
    pub(crate) blobs: Vec<BlobRef>,
    #[serde(default)]
    pub(crate) wrapped_dek: Option<Bytes>,
    pub(crate) sender_device_id: CastleId,
    pub(crate) sender_head_seq: u64,
    #[serde(default)]
    pub(crate) signatures: Vec<CastleSignature>,
}

impl Citem {
    /// Creates a whole-Castle item, wrapping `dek` under `epoch_key`.
    ///
    /// The epoch is the current head epoch and the sender is an active device.
    /// Blobs must be exactly [`CASTLE_BLOB_LEN`] bytes, report
    /// [`CASTLE_BLOB_MIME`], and use blessed raw CIDv1 values.
    ///
    /// # Errors
    ///
    /// Returns a sender-authorization, blob-shape, wrap, signature, or encoding
    /// error.
    pub fn seal(
        trust_pin: &TownTrustPin,
        head: &VerifiedCastleHead<'_>,
        signer: &DeviceSigningKey,
        object_id: CastleId,
        epoch_key: &EpochKey,
        dek: &ObjectDek,
        blobs: Vec<BlobRef>,
    ) -> Result<Self, CastleError> {
        if epoch_key.epoch() != head.epoch() {
            return Err(CastleError::EpochMismatch);
        }
        let aad = castle_dek_aad(trust_pin.vault_id(), head.epoch(), object_id);
        let wrapped = wrap_dek(epoch_key, dek, &aad)?;
        Self::build(
            trust_pin,
            head,
            signer,
            object_id,
            blobs,
            Some(Bytes::new(wrapped.to_vec())),
        )
    }

    /// Creates a mousehole item with `wrappedDek = null`.
    ///
    /// The object DEK must be shipped in a [`Grant`] to each selected member.
    ///
    /// # Errors
    ///
    /// Returns a sender-authorization, blob-shape, signature, or encoding error.
    pub fn seal_mousehole(
        trust_pin: &TownTrustPin,
        head: &VerifiedCastleHead<'_>,
        signer: &DeviceSigningKey,
        object_id: CastleId,
        blobs: Vec<BlobRef>,
    ) -> Result<Self, CastleError> {
        Self::build(trust_pin, head, signer, object_id, blobs, None)
    }

    fn build(
        trust_pin: &TownTrustPin,
        head: &VerifiedCastleHead<'_>,
        signer: &DeviceSigningKey,
        object_id: CastleId,
        blobs: Vec<BlobRef>,
        wrapped_dek: Option<Bytes>,
    ) -> Result<Self, CastleError> {
        validate_blobs(&blobs)?;
        let sender = signing_device(head, &signer.did_key())?;
        if !sender.is_active_at(head.head_seq()) {
            return Err(CastleError::UnauthorizedSender);
        }
        let mut item = Self {
            record_type: CITEM_TYPE.to_string(),
            vault_id: trust_pin.vault_id_text().to_string(),
            zone: CASTLE_ZONE.to_string(),
            rkey: CastleId::generate()?,
            object_id,
            epoch: head.epoch(),
            blobs,
            wrapped_dek,
            sender_device_id: sender.device_id(),
            sender_head_seq: head.head_seq(),
            signatures: Vec::new(),
        };
        let value = record_value(&item)?;
        item.signatures.push(sign_castle_record(
            &value,
            signer,
            trust_pin.repository_did(),
        )?);
        Ok(item)
    }

    /// Re-seals an existing whole-Castle item with fresh blobs and a new
    /// signature.
    ///
    /// The `rkey`, `objectId`, and creation epoch stay fixed. The caller must
    /// supply the epoch key for `self.epoch()`, which may be historical. This is
    /// the no-op rewrite path: fresh nonces change the blobs and CID without
    /// changing the object identity.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::GrantMismatch`] for a mousehole item, a
    /// verification, sender-authorization, blob-shape, wrap, signature, or
    /// encoding error.
    pub fn reseal(
        &self,
        trust_pin: &TownTrustPin,
        head: &VerifiedCastleHead<'_>,
        signer: &DeviceSigningKey,
        epoch_key: &EpochKey,
        dek: &ObjectDek,
        blobs: Vec<BlobRef>,
    ) -> Result<Self, CastleError> {
        self.verify(trust_pin, head)?;
        if epoch_key.epoch() != self.epoch {
            return Err(CastleError::EpochMismatch);
        }
        if self.wrapped_dek.is_none() {
            return Err(CastleError::GrantMismatch);
        }
        validate_blobs(&blobs)?;
        let sender = signing_device(head, &signer.did_key())?;
        if !sender.is_active_at(head.head_seq()) {
            return Err(CastleError::UnauthorizedSender);
        }
        let aad = castle_dek_aad(trust_pin.vault_id(), self.epoch, self.object_id);
        let wrapped = wrap_dek(epoch_key, dek, &aad)?;
        let mut item = self.clone();
        item.blobs = blobs;
        item.wrapped_dek = Some(Bytes::new(wrapped.to_vec()));
        item.sender_device_id = sender.device_id();
        item.sender_head_seq = head.head_seq();
        item.signatures.clear();
        let value = record_value(&item)?;
        item.signatures.push(sign_castle_record(
            &value,
            signer,
            trust_pin.repository_did(),
        )?);
        Ok(item)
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

    /// Returns the object identifier.
    #[must_use]
    pub const fn object_id(&self) -> CastleId {
        self.object_id
    }

    /// Returns the object's creation epoch.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Returns the ordered blob references.
    #[must_use]
    pub fn blobs(&self) -> &[BlobRef] {
        &self.blobs
    }

    /// Returns the inline wrapped DEK, or `None` for a mousehole item.
    #[must_use]
    pub fn wrapped_dek(&self) -> Option<&Bytes> {
        self.wrapped_dek.as_ref()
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

    /// Verifies the item shape, blob references, sender, and signature.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::InvalidBlob`] for a bad blob count, size, MIME
    /// type, or CID, a sender-authorization or epoch error, or an invalid
    /// signature.
    pub fn verify(
        &self,
        trust_pin: &TownTrustPin,
        head: &VerifiedCastleHead<'_>,
    ) -> Result<(), CastleError> {
        head.ensure_trust_pin(trust_pin)?;
        check_common(
            &self.record_type,
            CITEM_TYPE,
            &self.vault_id,
            &self.zone,
            trust_pin,
        )?;
        if self.epoch == 0 || self.epoch > head.epoch() || self.epoch > MAX_SAFE_INTEGER {
            return Err(CastleError::EpochMismatch);
        }
        validate_blobs(&self.blobs)?;
        if self
            .wrapped_dek
            .as_ref()
            .is_some_and(|wrapped| wrapped.as_slice().len() != WRAPPED_KEY_LEN)
        {
            return Err(CastleError::InvalidEnvelope);
        }
        let sender = sender_device(head, self.sender_device_id, self.sender_head_seq)?;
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

    /// Verifies the item, then unwraps its DEK with the creation-epoch key.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::NotGranted`] for a mousehole item, or a
    /// verification, epoch, format, or AEAD error.
    pub fn open_verified(
        &self,
        trust_pin: &TownTrustPin,
        head: &VerifiedCastleHead<'_>,
        epoch_key: &EpochKey,
    ) -> Result<ObjectDek, CastleError> {
        self.verify(trust_pin, head)?;
        if epoch_key.epoch() != self.epoch {
            return Err(CastleError::EpochMismatch);
        }
        let wrapped = self.wrapped_dek.as_ref().ok_or(CastleError::NotGranted)?;
        let aad = castle_dek_aad(trust_pin.vault_id(), self.epoch, self.object_id);
        unwrap_dek(epoch_key, wrapped.as_slice(), &aad)
    }

    /// Verifies a mousehole item and its grant, then unwraps the DEK with the
    /// recipient member PUK.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::GrantMismatch`] when the item carries an inline
    /// DEK or the grant does not name this item, or a verification, PUK, format,
    /// or HPKE error.
    pub fn open_mousehole_verified(
        &self,
        trust_pin: &TownTrustPin,
        head: &VerifiedCastleHead<'_>,
        grant: &Grant,
        puk: &Puk,
    ) -> Result<ObjectDek, CastleError> {
        self.verify(trust_pin, head)?;
        if self.wrapped_dek.is_some() {
            return Err(CastleError::GrantMismatch);
        }
        grant.open_verified(trust_pin, head, self, puk)
    }
}

/// A `dev.keytog.grant` record wrapping a mousehole object DEK to one member PUK.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Grant {
    #[serde(rename = "$type")]
    pub(crate) record_type: String,
    pub(crate) vault_id: String,
    pub(crate) zone: String,
    pub(crate) rkey: CastleId,
    pub(crate) object_id: CastleId,
    pub(crate) epoch: u64,
    pub(crate) member_id: CastleId,
    pub(crate) puk_id: CastleId,
    pub(crate) puk_generation: u64,
    pub(crate) wrapped_dek: Bytes,
    pub(crate) sender_device_id: CastleId,
    pub(crate) sender_head_seq: u64,
    #[serde(default)]
    pub(crate) signatures: Vec<CastleSignature>,
}

impl Grant {
    /// Grants a mousehole object DEK to one active member PUK.
    ///
    /// Only the citem sender's member or the principal may create a grant. The
    /// recipient must be active at the current head sequence and receive the
    /// grant under its current PUK generation.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::GrantMismatch`] for a whole-Castle item,
    /// [`CastleError::UnauthorizedSender`] for an unauthorized signer or
    /// removed recipient, or a verification, HPKE, signature, or encoding error.
    pub fn seal(
        trust_pin: &TownTrustPin,
        head: &VerifiedCastleHead<'_>,
        signer: &DeviceSigningKey,
        citem: &Citem,
        recipient_member_id: CastleId,
        dek: &ObjectDek,
    ) -> Result<Self, CastleError> {
        citem.verify(trust_pin, head)?;
        if citem.wrapped_dek.is_some() {
            return Err(CastleError::GrantMismatch);
        }
        let sender = signing_device(head, &signer.did_key())?;
        if !sender.is_active_at(head.head_seq()) {
            return Err(CastleError::UnauthorizedSender);
        }
        let citem_sender = sender_device(head, citem.sender_device_id, citem.sender_head_seq)?;
        if sender.member_id() != citem_sender.member_id()
            && sender.member_id() != head.principal_member_id()
        {
            return Err(CastleError::UnauthorizedSender);
        }
        let recipient = head
            .member(recipient_member_id)
            .ok_or(CastleError::UnknownMember)?;
        if !recipient.is_active_at(head.head_seq()) {
            return Err(CastleError::UnauthorizedSender);
        }
        let aad = grant_aad(
            trust_pin.vault_id(),
            citem.object_id,
            citem.epoch,
            recipient.member_id(),
            recipient.puk_id(),
            recipient.puk_generation(),
            sender.device_id(),
            head.head_seq(),
        );
        let recipient_key = XWingPublicKey::try_from(recipient.puk_key().as_slice())
            .map_err(|_| CastleError::InvalidPublicKey)?;
        let wrapped = seal_secret(&recipient_key, dek.expose_secret(), &aad)?;

        let mut grant = Self {
            record_type: GRANT_TYPE.to_string(),
            vault_id: trust_pin.vault_id_text().to_string(),
            zone: CASTLE_ZONE.to_string(),
            rkey: CastleId::generate()?,
            object_id: citem.object_id,
            epoch: citem.epoch,
            member_id: recipient.member_id(),
            puk_id: recipient.puk_id(),
            puk_generation: recipient.puk_generation(),
            wrapped_dek: Bytes::new(wrapped.to_bytes().to_vec()),
            sender_device_id: sender.device_id(),
            sender_head_seq: head.head_seq(),
            signatures: Vec::new(),
        };
        let value = record_value(&grant)?;
        grant.signatures.push(sign_castle_record(
            &value,
            signer,
            trust_pin.repository_did(),
        )?);
        Ok(grant)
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

    /// Returns the granted object identifier.
    #[must_use]
    pub const fn object_id(&self) -> CastleId {
        self.object_id
    }

    /// Returns the object's creation epoch.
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
    pub fn wrapped_dek(&self) -> &Bytes {
        &self.wrapped_dek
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

    /// Verifies the grant against a verified citem.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::GrantMismatch`] for a different object, epoch, or
    /// PUK state, [`CastleError::UnknownMember`] for a missing or removed
    /// recipient, [`CastleError::UnauthorizedSender`] for a sender outside the
    /// citem sender's member and the principal, or an invalid signature.
    pub fn verify(
        &self,
        trust_pin: &TownTrustPin,
        head: &VerifiedCastleHead<'_>,
        citem: &Citem,
    ) -> Result<(), CastleError> {
        head.ensure_trust_pin(trust_pin)?;
        citem.verify(trust_pin, head)?;
        check_common(
            &self.record_type,
            GRANT_TYPE,
            &self.vault_id,
            &self.zone,
            trust_pin,
        )?;
        if self.object_id != citem.object_id || self.epoch != citem.epoch {
            return Err(CastleError::GrantMismatch);
        }
        if self.epoch == 0 || self.epoch > head.epoch() {
            return Err(CastleError::EpochMismatch);
        }
        let recipient = head
            .member(self.member_id)
            .ok_or(CastleError::UnknownMember)?;
        if !recipient.is_active_at(self.sender_head_seq) {
            return Err(CastleError::UnknownMember);
        }
        if self.puk_generation == 0
            || self.puk_generation > recipient.puk_generation()
            || (self.puk_generation == recipient.puk_generation()
                && self.puk_id != recipient.puk_id())
            || (self.sender_head_seq == head.head_seq()
                && self.puk_generation != recipient.puk_generation())
        {
            return Err(CastleError::GrantMismatch);
        }
        let sender = sender_device(head, self.sender_device_id, self.sender_head_seq)?;
        let citem_sender = sender_device(head, citem.sender_device_id, citem.sender_head_seq)?;
        if sender.member_id() != citem_sender.member_id()
            && sender.member_id() != head.principal_member_id()
        {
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

    /// Verifies the grant, then unwraps the object DEK with `puk`.
    ///
    /// # Errors
    ///
    /// Returns a verification, PUK mismatch for the current generation, format,
    /// or HPKE error.
    pub fn open_verified(
        &self,
        trust_pin: &TownTrustPin,
        head: &VerifiedCastleHead<'_>,
        citem: &Citem,
        puk: &Puk,
    ) -> Result<ObjectDek, CastleError> {
        self.verify(trust_pin, head, citem)?;
        let recipient = head
            .member(self.member_id)
            .ok_or(CastleError::UnknownMember)?;
        if self.puk_generation == recipient.puk_generation()
            && puk.public_key().to_bytes().as_slice() != recipient.puk_key().as_slice()
        {
            return Err(CastleError::PukMismatch);
        }
        let aad = grant_aad(
            trust_pin.vault_id(),
            self.object_id,
            self.epoch,
            self.member_id,
            self.puk_id,
            self.puk_generation,
            self.sender_device_id,
            self.sender_head_seq,
        );
        let envelope = KeyEnvelope::from_bytes(self.wrapped_dek.as_slice())?;
        let secret = open_secret(&puk.private_key(), &envelope, &aad)?;
        Ok(ObjectDek::from_bytes(*secret))
    }
}

fn validate_blobs(blobs: &[BlobRef]) -> Result<(), CastleError> {
    if blobs.is_empty() || blobs.len() > MAX_CITEM_BLOBS {
        return Err(CastleError::InvalidBlob);
    }
    for blob in blobs {
        blob.validate().map_err(|error| match error {
            WireError::InvalidCid => CastleError::InvalidCid,
            _ => CastleError::InvalidBlob,
        })?;
        if blob.size != CASTLE_BLOB_LEN || blob.mime_type != CASTLE_BLOB_MIME {
            return Err(CastleError::InvalidBlob);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::castle::{CastleDevice, CastleHead, CastleMember, DeviceSigningKey, DeviceWrapKey};
    use crate::container::VaultId;
    use crate::town::TakSigningKey;

    const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";

    fn pin_for(tak: &TakSigningKey) -> TownTrustPin {
        TownTrustPin::new(REPOSITORY, VaultId::new([0x11; 16]), &tak.did_key()).expect("pin")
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
        let signing = DeviceSigningKey::from_seed(&[device_seed; 32]).expect("signing");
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

    struct Castle {
        head: CastleHead,
        principal: CastleMember,
        principal_puk: Puk,
        principal_signing: DeviceSigningKey,
        second: CastleMember,
        second_signing: DeviceSigningKey,
    }

    fn castle() -> (TownTrustPin, Castle) {
        let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
        let pin = pin_for(&tak);
        let (principal, principal_puk) = member(1, 2, 1);
        let (principal_device, principal_signing, _) = device(3, &principal, 1);
        let head = CastleHead::genesis(&pin, &tak, principal.clone(), vec![principal_device])
            .expect("genesis");

        let (second, _second_puk) = member(4, 5, 2);
        let (second_device, second_signing, _) = device(6, &second, 2);
        let head = head
            .add_member(&pin, &tak, second.clone(), vec![second_device])
            .expect("add member");
        (
            pin,
            Castle {
                head,
                principal,
                principal_puk,
                principal_signing,
                second,
                second_signing,
            },
        )
    }

    fn blob(byte: u8) -> BlobRef {
        let bytes = vec![byte; CASTLE_BLOB_LEN as usize];
        BlobRef {
            cid: atproto_dasl::compute_raw_cid(&bytes).to_string(),
            mime_type: CASTLE_BLOB_MIME.to_string(),
            size: CASTLE_BLOB_LEN,
        }
    }

    #[test]
    fn whole_castle_item_round_trips_and_binds_the_object() {
        let (pin, castle) = castle();
        let head = castle.head.verified(&pin).expect("head");
        let dek = ObjectDek::from_bytes([7u8; 32]);
        let epoch_key = EpochKey::from_bytes(1, [9u8; 32]);
        let object_id = CastleId::from_bytes([0x77; 16]);

        let item = Citem::seal(
            &pin,
            &head,
            &castle.second_signing,
            object_id,
            &epoch_key,
            &dek,
            vec![blob(1)],
        )
        .expect("seal");
        item.verify(&pin, &head).expect("verify");
        let opened = item.open_verified(&pin, &head, &epoch_key).expect("open");
        assert_eq!(opened.expose_secret(), dek.expose_secret());

        let wrapped = item.wrapped_dek().expect("wrapped");
        let wrong_aad = castle_dek_aad(
            pin.vault_id(),
            item.epoch(),
            CastleId::from_bytes([0x78; 16]),
        );
        assert!(matches!(
            unwrap_dek(&epoch_key, wrapped.as_slice(), &wrong_aad),
            Err(CastleError::Authentication)
        ));

        let other_epoch = EpochKey::from_bytes(1, [8u8; 32]);
        assert!(matches!(
            item.open_verified(&pin, &head, &other_epoch),
            Err(CastleError::Authentication)
        ));

        let mut tampered = item.clone();
        let mut bytes = tampered
            .wrapped_dek
            .take()
            .expect("wrapped")
            .as_slice()
            .to_vec();
        bytes[24] ^= 0x01;
        tampered.wrapped_dek = Some(Bytes::new(bytes));
        let value = record_value(&tampered).expect("value");
        tampered.signatures.clear();
        tampered.signatures.push(
            sign_castle_record(&value, &castle.second_signing, pin.repository_did()).expect("sign"),
        );
        assert!(matches!(
            tampered.open_verified(&pin, &head, &epoch_key),
            Err(CastleError::Authentication)
        ));
    }

    #[test]
    fn reseal_rejects_a_key_bound_to_another_epoch() {
        let (pin, castle) = castle();
        let head = castle.head.verified(&pin).expect("head");
        let dek = ObjectDek::from_bytes([7u8; 32]);
        let epoch_key = EpochKey::from_bytes(1, [9u8; 32]);
        let item = Citem::seal(
            &pin,
            &head,
            &castle.second_signing,
            CastleId::from_bytes([0x77; 16]),
            &epoch_key,
            &dek,
            vec![blob(1)],
        )
        .expect("seal");
        let other_epoch = EpochKey::from_bytes(2, [8u8; 32]);
        assert!(matches!(
            item.reseal(
                &pin,
                &head,
                &castle.second_signing,
                &other_epoch,
                &dek,
                vec![blob(2)]
            ),
            Err(CastleError::EpochMismatch)
        ));
    }

    #[test]
    fn mousehole_item_needs_a_grant_from_an_authorized_sender() {
        let (pin, castle) = castle();
        let head = castle.head.verified(&pin).expect("head");
        let dek = ObjectDek::from_bytes([7u8; 32]);
        let object_id = CastleId::from_bytes([0x77; 16]);

        let item = Citem::seal_mousehole(
            &pin,
            &head,
            &castle.second_signing,
            object_id,
            vec![blob(1)],
        )
        .expect("seal");
        assert!(matches!(
            item.open_verified(&pin, &head, &EpochKey::from_bytes(1, [9u8; 32])),
            Err(CastleError::NotGranted)
        ));

        let grant = Grant::seal(
            &pin,
            &head,
            &castle.second_signing,
            &item,
            castle.principal.member_id(),
            &dek,
        )
        .expect("grant");
        grant.verify(&pin, &head, &item).expect("verify");
        let opened = item
            .open_mousehole_verified(&pin, &head, &grant, &castle.principal_puk)
            .expect("open mousehole");
        assert_eq!(opened.expose_secret(), dek.expose_secret());

        let wrong_puk = Puk::from_seed(&[0x55; 32]);
        assert!(matches!(
            item.open_mousehole_verified(&pin, &head, &grant, &wrong_puk),
            Err(CastleError::PukMismatch)
        ));

        assert!(matches!(
            Grant::seal(
                &pin,
                &head,
                &castle.second_signing,
                &item,
                CastleId::from_bytes([0x99; 16]),
                &dek,
            ),
            Err(CastleError::UnknownMember)
        ));

        let whole = Citem::seal(
            &pin,
            &head,
            &castle.second_signing,
            object_id,
            &EpochKey::from_bytes(1, [9u8; 32]),
            &dek,
            vec![blob(1)],
        )
        .expect("whole item");
        assert!(matches!(
            Grant::seal(
                &pin,
                &head,
                &castle.second_signing,
                &whole,
                castle.principal.member_id(),
                &dek,
            ),
            Err(CastleError::GrantMismatch)
        ));
    }

    #[test]
    fn grants_reject_wrong_object_epoch_member_puk_and_sender() {
        let (pin, castle) = castle();
        let head = castle.head.verified(&pin).expect("head");
        let dek = ObjectDek::from_bytes([7u8; 32]);
        let object_id = CastleId::from_bytes([0x77; 16]);
        let item = Citem::seal_mousehole(
            &pin,
            &head,
            &castle.second_signing,
            object_id,
            vec![blob(1)],
        )
        .expect("seal");
        let grant = Grant::seal(
            &pin,
            &head,
            &castle.second_signing,
            &item,
            castle.principal.member_id(),
            &dek,
        )
        .expect("grant");

        let mut wrong_object = grant.clone();
        wrong_object.object_id = CastleId::from_bytes([0x78; 16]);
        resign(&mut wrong_object, &castle.second_signing, &pin);
        assert!(matches!(
            wrong_object.verify(&pin, &head, &item),
            Err(CastleError::GrantMismatch)
        ));

        let mut wrong_epoch = grant.clone();
        wrong_epoch.epoch = 2;
        resign(&mut wrong_epoch, &castle.second_signing, &pin);
        assert!(matches!(
            wrong_epoch.verify(&pin, &head, &item),
            Err(CastleError::GrantMismatch)
        ));

        let mut wrong_member = grant.clone();
        wrong_member.member_id = castle.second.member_id();
        resign(&mut wrong_member, &castle.second_signing, &pin);
        assert!(matches!(
            wrong_member.verify(&pin, &head, &item),
            Err(CastleError::GrantMismatch)
        ));

        let mut wrong_puk = grant;
        wrong_puk.puk_id = CastleId::from_bytes([0x79; 16]);
        resign(&mut wrong_puk, &castle.second_signing, &pin);
        assert!(matches!(
            wrong_puk.verify(&pin, &head, &item),
            Err(CastleError::GrantMismatch)
        ));
    }

    #[test]
    fn unauthorized_grant_senders_are_rejected() {
        let (pin, castle) = castle();
        let head = castle.head.verified(&pin).expect("head");
        let dek = ObjectDek::from_bytes([7u8; 32]);
        let item = Citem::seal_mousehole(
            &pin,
            &head,
            &castle.principal_signing,
            CastleId::from_bytes([0x77; 16]),
            vec![blob(1)],
        )
        .expect("seal");
        // The principal is always allowed, even though it did not send the citem.
        Grant::seal(
            &pin,
            &head,
            &castle.principal_signing,
            &item,
            castle.principal.member_id(),
            &dek,
        )
        .expect("principal grant");

        // A third member cannot grant to itself.
        let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
        let (principal, _) = member(1, 2, 1);
        let (principal_device, _principal_signing, _) = device(3, &principal, 1);
        let mut head2 =
            CastleHead::genesis(&pin, &tak, principal, vec![principal_device]).expect("genesis");
        let (third, _) = member(7, 8, 2);
        let (third_device, third_signing, _) = device(9, &third, 2);
        head2 = head2
            .add_member(&pin, &tak, third.clone(), vec![third_device])
            .expect("add third");
        let (citem_sender, _) = member(10, 11, 3);
        let (citem_device, citem_signing, _) = device(12, &citem_sender, 3);
        head2 = head2
            .add_member(&pin, &tak, citem_sender, vec![citem_device])
            .expect("add sender");
        let head2 = head2.verified(&pin).expect("head2");
        let item2 = Citem::seal_mousehole(
            &pin,
            &head2,
            &citem_signing,
            CastleId::from_bytes([0x77; 16]),
            vec![blob(1)],
        )
        .expect("item2");
        assert!(matches!(
            Grant::seal(
                &pin,
                &head2,
                &third_signing,
                &item2,
                third.member_id(),
                &dek,
            ),
            Err(CastleError::UnauthorizedSender)
        ));
    }

    #[test]
    fn removed_recipients_and_superseded_puks_are_rejected() {
        let (pin, castle) = castle();
        let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
        let head = castle
            .head
            .with_member_removed(&pin, &tak, castle.second.member_id())
            .expect("remove");
        let head = head.verified(&pin).expect("head");
        let item = Citem::seal_mousehole(
            &pin,
            &head,
            &castle.principal_signing,
            CastleId::from_bytes([0x77; 16]),
            vec![blob(1)],
        )
        .expect("item");
        let grant = Grant::seal(
            &pin,
            &head,
            &castle.principal_signing,
            &item,
            castle.principal.member_id(),
            &ObjectDek::from_bytes([7u8; 32]),
        )
        .expect("grant");

        let mut removed = grant.clone();
        removed.member_id = castle.second.member_id();
        resign(&mut removed, &castle.principal_signing, &pin);
        assert!(matches!(
            removed.verify(&pin, &head, &item),
            Err(CastleError::UnknownMember)
        ));

        let mut old_generation = grant;
        old_generation.puk_generation = 2;
        resign(&mut old_generation, &castle.principal_signing, &pin);
        assert!(matches!(
            old_generation.verify(&pin, &head, &item),
            Err(CastleError::GrantMismatch)
        ));
    }

    #[test]
    fn superseded_puk_generation_at_the_sender_sequence_is_rejected() {
        let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
        let pin = pin_for(&tak);
        let puk = Puk::from_seed(&[2u8; 32]);
        let principal = CastleMember::new(
            CastleId::from_bytes([1u8; 16]),
            CastleId::from_bytes([2u8; 16]),
            &puk.public_key(),
            2,
            1,
        );
        let (device, signing, _) = device(3, &principal, 1);
        let head =
            CastleHead::genesis(&pin, &tak, principal.clone(), vec![device]).expect("genesis");
        let head = head.verified(&pin).expect("head");
        let item = Citem::seal_mousehole(
            &pin,
            &head,
            &signing,
            CastleId::from_bytes([0x77; 16]),
            vec![blob(1)],
        )
        .expect("item");
        let grant = Grant::seal(
            &pin,
            &head,
            &signing,
            &item,
            principal.member_id(),
            &ObjectDek::from_bytes([7u8; 32]),
        )
        .expect("grant");
        assert_eq!(grant.puk_generation(), 2);

        let mut superseded = grant;
        superseded.puk_generation = 1;
        superseded.puk_id = CastleId::from_bytes([0x33; 16]);
        resign(&mut superseded, &signing, &pin);
        assert!(matches!(
            superseded.verify(&pin, &head, &item),
            Err(CastleError::GrantMismatch)
        ));
    }

    #[test]
    fn reseal_keeps_identity_and_changes_the_record() {
        let (pin, castle) = castle();
        let head = castle.head.verified(&pin).expect("head");
        let epoch_key = EpochKey::from_bytes(1, [9u8; 32]);
        let dek = ObjectDek::from_bytes([7u8; 32]);
        let object_id = CastleId::from_bytes([0x77; 16]);
        let item = Citem::seal(
            &pin,
            &head,
            &castle.second_signing,
            object_id,
            &epoch_key,
            &dek,
            vec![blob(1)],
        )
        .expect("item");
        let old_cid =
            crate::datamodel::record_cid(&record_value(&item).expect("value")).expect("cid");
        let resealed = item
            .reseal(
                &pin,
                &head,
                &castle.second_signing,
                &epoch_key,
                &dek,
                vec![blob(2)],
            )
            .expect("reseal");
        assert_eq!(resealed.rkey(), item.rkey());
        assert_eq!(resealed.object_id(), item.object_id());
        assert_eq!(resealed.epoch(), item.epoch());
        assert_ne!(resealed.blobs()[0].cid, item.blobs()[0].cid);
        resealed.verify(&pin, &head).expect("verify");
        resealed
            .open_verified(&pin, &head, &epoch_key)
            .expect("open");
        let new_cid =
            crate::datamodel::record_cid(&record_value(&resealed).expect("value")).expect("cid");
        assert_ne!(old_cid, new_cid);
    }

    #[test]
    fn blob_shape_is_enforced() {
        assert!(matches!(validate_blobs(&[]), Err(CastleError::InvalidBlob)));

        let mut wrong_size = blob(1);
        wrong_size.size -= 1;
        assert!(matches!(
            validate_blobs(&[wrong_size]),
            Err(CastleError::InvalidBlob)
        ));

        let mut wrong_mime = blob(1);
        wrong_mime.mime_type = "text/plain".to_string();
        assert!(matches!(
            validate_blobs(&[wrong_mime]),
            Err(CastleError::InvalidBlob)
        ));

        let mut bad_cid = blob(1);
        bad_cid.cid = "not-a-cid".to_string();
        assert!(matches!(
            validate_blobs(&[bad_cid]),
            Err(CastleError::InvalidCid)
        ));

        let too_many = vec![blob(1); MAX_CITEM_BLOBS + 1];
        assert!(matches!(
            validate_blobs(&too_many),
            Err(CastleError::InvalidBlob)
        ));
    }

    fn resign(grant: &mut Grant, signer: &DeviceSigningKey, pin: &TownTrustPin) {
        grant.signatures.clear();
        let value = record_value(grant).expect("value");
        grant
            .signatures
            .push(sign_castle_record(&value, signer, pin.repository_did()).expect("sign"));
    }
}
