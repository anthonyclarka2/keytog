//! Whole-Keep items (`kitem`).
//!
//! A Keep item wraps its object DEK under the creation-epoch key. There are no
//! Keep grants: every item opens with a Keep epoch key, and every sender is
//! authorized from the verified head history. Signature verification takes no
//! secret and always precedes the symmetric unwrap.

use serde::{Deserialize, Serialize};

use crate::castle::zone::{WRAPPED_KEY_LEN, unwrap_dek, wrap_dek};
use crate::castle::{DevicePublicKey, DeviceSigningKey};
use crate::container::CHUNK_TOTAL_LEN;
use crate::keep::aad::keep_dek_aad;
use crate::keep::keys::{KeepSignature, sign_keep_record, verify_keep_signature};
use crate::keep::record::{check_common, sender_device, signing_device};
use crate::keep::{
    KEEP_ZONE, KITEM_TYPE, KeepError, KeepId, KeepTrustPin, VerifiedKeepHead, record_value,
};
use crate::keys::{EpochKey, ObjectDek};
use crate::town::{Bytes, MAX_SAFE_INTEGER};
use crate::wire::{BlobRef, WireError};

/// Maximum number of blobs in one `kitem`.
pub const MAX_KITEM_BLOBS: usize = 64;

/// Exact size of every Keep blob.
pub const KEEP_BLOB_LEN: u64 = CHUNK_TOTAL_LEN as u64;

/// The only MIME type a Keep blob may report.
pub const KEEP_BLOB_MIME: &str = "application/octet-stream";

/// A `dev.keytog.kitem` record for one Keep object.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Kitem {
    #[serde(rename = "$type")]
    pub(crate) record_type: String,
    pub(crate) vault_id: String,
    pub(crate) zone: String,
    pub(crate) rkey: KeepId,
    pub(crate) object_id: KeepId,
    pub(crate) epoch: u64,
    pub(crate) blobs: Vec<BlobRef>,
    pub(crate) wrapped_dek: Bytes,
    pub(crate) sender_device_id: KeepId,
    pub(crate) sender_head_seq: u64,
    #[serde(default)]
    pub(crate) signatures: Vec<KeepSignature>,
}

impl Kitem {
    /// Creates a Keep item, wrapping `dek` under `epoch_key`.
    ///
    /// The epoch is the current head epoch and the sender is an active device.
    /// Blobs must be exactly [`KEEP_BLOB_LEN`] bytes, report
    /// [`KEEP_BLOB_MIME`], and use blessed raw CIDv1 values.
    ///
    /// # Errors
    ///
    /// Returns a sender-authorization, blob-shape, wrap, signature, or encoding
    /// error, or [`KeepError::InsecureKeyMaterial`] for an all-zero key.
    #[allow(clippy::too_many_arguments)] // The wire record binds object, epoch, and blobs.
    pub fn seal(
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
        signer: &DeviceSigningKey,
        object_id: KeepId,
        epoch_key: &EpochKey,
        dek: &ObjectDek,
        blobs: Vec<BlobRef>,
    ) -> Result<Self, KeepError> {
        head.ensure_trust_pin(trust_pin)?;
        if epoch_key.epoch() != head.epoch() {
            return Err(KeepError::EpochMismatch);
        }
        if epoch_key.is_zero() || dek.is_zero() {
            return Err(KeepError::InsecureKeyMaterial);
        }
        let aad = keep_dek_aad(trust_pin.vault_id(), epoch_key.epoch(), object_id);
        let wrapped = wrap_dek(epoch_key, dek, &aad)?;
        Self::build(
            trust_pin,
            head,
            signer,
            object_id,
            epoch_key.epoch(),
            Bytes::new(wrapped.to_vec()),
            blobs,
        )
    }

    #[allow(clippy::too_many_arguments)] // One record binds object, epoch, sender, and blobs.
    fn build(
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
        signer: &DeviceSigningKey,
        object_id: KeepId,
        epoch: u64,
        wrapped_dek: Bytes,
        blobs: Vec<BlobRef>,
    ) -> Result<Self, KeepError> {
        validate_blobs(&blobs)?;
        let sender = signing_device(head.head(), &signer.did_key())?;
        if !sender.is_active_at(head.head_seq()) {
            return Err(KeepError::UnauthorizedSender);
        }
        let mut item = Self {
            record_type: KITEM_TYPE.to_string(),
            vault_id: trust_pin.vault_id_text().to_string(),
            zone: KEEP_ZONE.to_string(),
            rkey: KeepId::generate()?,
            object_id,
            epoch,
            blobs,
            wrapped_dek,
            sender_device_id: sender.device_id(),
            sender_head_seq: head.head_seq(),
            signatures: Vec::new(),
        };
        let value = record_value(&item)?;
        item.signatures.push(sign_keep_record(
            &value,
            signer,
            trust_pin.repository_did(),
        )?);
        Ok(item)
    }

    /// Re-seals an existing item with fresh blobs and a new signature.
    ///
    /// The `rkey`, `objectId`, and creation epoch stay fixed. The caller must
    /// supply the epoch key for `self.epoch()`, which may be historical. This is
    /// the no-op rewrite path: fresh nonces change the blobs and CID without
    /// changing the object identity.
    ///
    /// # Errors
    ///
    /// Returns a verification, epoch, sender, blob, wrap, signature, or encoding
    /// error.
    pub fn reseal(
        &self,
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
        signer: &DeviceSigningKey,
        epoch_key: &EpochKey,
        dek: &ObjectDek,
        blobs: Vec<BlobRef>,
    ) -> Result<Self, KeepError> {
        self.verify(trust_pin, head)?;
        if epoch_key.epoch() != self.epoch {
            return Err(KeepError::EpochMismatch);
        }
        if epoch_key.is_zero() || dek.is_zero() {
            return Err(KeepError::InsecureKeyMaterial);
        }
        validate_blobs(&blobs)?;
        let sender = signing_device(head.head(), &signer.did_key())?;
        if !sender.is_active_at(head.head_seq()) {
            return Err(KeepError::UnauthorizedSender);
        }
        let aad = keep_dek_aad(trust_pin.vault_id(), self.epoch, self.object_id);
        let wrapped = wrap_dek(epoch_key, dek, &aad)?;
        let mut item = self.clone();
        item.blobs = blobs;
        item.wrapped_dek = Bytes::new(wrapped.to_vec());
        item.sender_device_id = sender.device_id();
        item.sender_head_seq = head.head_seq();
        item.signatures.clear();
        let value = record_value(&item)?;
        item.signatures.push(sign_keep_record(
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
    pub const fn rkey(&self) -> KeepId {
        self.rkey
    }

    /// Returns the object identifier.
    #[must_use]
    pub const fn object_id(&self) -> KeepId {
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

    /// Returns the inline wrapped DEK.
    #[must_use]
    pub fn wrapped_dek(&self) -> &Bytes {
        &self.wrapped_dek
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

    /// Computes the record CID over the complete item, signatures included.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::Encoding`] or a data-model error if the record
    /// cannot be encoded.
    pub fn record_cid(&self) -> Result<atproto_dasl::CidCore, KeepError> {
        let value = record_value(self)?;
        crate::datamodel::record_cid(&value).map_err(KeepError::from)
    }

    /// Verifies the item shape, blob references, sender, and signature.
    ///
    /// This takes no secret: auditing a record never opens it.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::InvalidBlob`] for a bad blob count, size, MIME type,
    /// or CID, a sender, epoch, or signature error.
    pub fn verify(
        &self,
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
    ) -> Result<(), KeepError> {
        head.ensure_trust_pin(trust_pin)?;
        check_common(
            &self.record_type,
            KITEM_TYPE,
            &self.vault_id,
            &self.zone,
            trust_pin,
        )?;
        if self.epoch == 0 || self.epoch > head.epoch() || self.epoch > MAX_SAFE_INTEGER {
            return Err(KeepError::EpochMismatch);
        }
        validate_blobs(&self.blobs)?;
        if self.wrapped_dek.as_slice().len() != WRAPPED_KEY_LEN {
            return Err(KeepError::InvalidEnvelope);
        }
        let sender = sender_device(head, self.sender_device_id, self.sender_head_seq)?;
        let verifier = DevicePublicKey::from_did_key(sender.signing_key())
            .map_err(|_| KeepError::InvalidDidKey)?;
        let value = record_value(self)?;
        if self.signatures.is_empty() {
            return Err(KeepError::MissingSignatures);
        }
        for signature in &self.signatures {
            verify_keep_signature(
                &value,
                signature,
                sender.signing_key(),
                &verifier,
                trust_pin.repository_did(),
            )?;
        }
        Ok(())
    }

    /// Verifies the item, then unwraps its DEK with the creation-epoch key.
    ///
    /// # Errors
    ///
    /// Returns a verification, epoch, format, or AEAD error, or
    /// [`KeepError::InsecureKeyMaterial`] for an all-zero key.
    pub fn open_verified(
        &self,
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
        epoch_key: &EpochKey,
    ) -> Result<ObjectDek, KeepError> {
        self.verify(trust_pin, head)?;
        if epoch_key.epoch() != self.epoch {
            return Err(KeepError::EpochMismatch);
        }
        if epoch_key.is_zero() {
            return Err(KeepError::InsecureKeyMaterial);
        }
        let aad = keep_dek_aad(trust_pin.vault_id(), self.epoch, self.object_id);
        let dek = unwrap_dek(epoch_key, self.wrapped_dek.as_slice(), &aad)?;
        if dek.is_zero() {
            return Err(KeepError::InsecureKeyMaterial);
        }
        Ok(dek)
    }
}

/// Validates the Keep blob profile: `1..=64` exact 1 MiB generic blobs.
pub(crate) fn validate_blobs(blobs: &[BlobRef]) -> Result<(), KeepError> {
    if blobs.is_empty() || blobs.len() > MAX_KITEM_BLOBS {
        return Err(KeepError::InvalidBlob);
    }
    for blob in blobs {
        blob.validate().map_err(|error| match error {
            WireError::InvalidCid => KeepError::InvalidCid,
            _ => KeepError::InvalidBlob,
        })?;
        if blob.size != KEEP_BLOB_LEN || blob.mime_type != KEEP_BLOB_MIME {
            return Err(KeepError::InvalidBlob);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::castle::{DeviceSigningKey, DeviceWrapKey};
    use crate::container::VaultId;
    use crate::keep::{KeepDevice, KeepGenesis, KeepHead};

    const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";

    fn signing(seed: u8) -> DeviceSigningKey {
        DeviceSigningKey::from_seed(&[seed; 32]).expect("device signing key")
    }

    fn device(id: u8, signing_seed: u8, wrap_seed: u8) -> KeepDevice {
        KeepDevice::new(
            KeepId::from_bytes([id; 16]),
            &signing(signing_seed).public_key(),
            &DeviceWrapKey::from_seed(&[wrap_seed; 32]).public_key(),
            1,
        )
    }

    fn blob(byte: u8) -> BlobRef {
        let bytes = vec![byte; 1_048_576];
        BlobRef {
            cid: atproto_dasl::compute_raw_cid(&bytes).to_string(),
            mime_type: KEEP_BLOB_MIME.to_string(),
            size: 1_048_576,
        }
    }

    /// A one-device vault with its genesis head and a rotation to epoch 2.
    struct Vault {
        pin: KeepTrustPin,
        genesis: KeepHead,
        head: KeepHead,
        epoch1: EpochKey,
        epoch2: EpochKey,
        principal: DeviceSigningKey,
    }

    fn vault() -> Vault {
        let principal = signing(3);
        let plan = KeepGenesis::generate(
            REPOSITORY,
            VaultId::new([0x11; 16]),
            &principal,
            vec![device(3, 3, 103)],
        )
        .expect("genesis");
        let epoch1 =
            EpochKey::from_bytes(plan.epoch_key().epoch(), *plan.epoch_key().expose_secret());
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
            genesis: plan.head().clone(),
            head: rotation.head().clone(),
            epoch1,
            epoch2: EpochKey::from_bytes(
                rotation.next_epoch_key().epoch(),
                *rotation.next_epoch_key().expose_secret(),
            ),
            principal,
        }
    }

    fn item(
        pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
        signer: &DeviceSigningKey,
        object: u8,
        epoch_key: &EpochKey,
    ) -> Kitem {
        Kitem::seal(
            pin,
            head,
            signer,
            KeepId::from_bytes([object; 16]),
            epoch_key,
            &ObjectDek::from_bytes([0x77; 32]),
            vec![blob(object)],
        )
        .expect("item")
    }

    /// Re-signs a mutated item with `signer`.
    fn resign(mut item: Kitem, signer: &DeviceSigningKey) -> Kitem {
        item.signatures.clear();
        let value = record_value(&item).expect("value");
        item.signatures
            .push(sign_keep_record(&value, signer, REPOSITORY).expect("sign"));
        item
    }

    /// Flips the first byte of an encoded field in place.
    fn flip(bytes: &mut Bytes) {
        let mut raw = bytes.as_slice().to_vec();
        raw[0] ^= 0x01;
        *bytes = Bytes::new(raw);
    }

    #[test]
    fn item_opener_verifies_the_signature_before_unwrapping() {
        let vault = vault();
        let verified = vault.genesis.verified(&vault.pin).expect("verified");
        let sealed = item(&vault.pin, &verified, &vault.principal, 0x77, &vault.epoch1);

        // Corrupted wrappedDek with a stale signature: the signature check
        // must win over the unwrap that would fail on the garbage bytes.
        let mut broken = sealed;
        flip(&mut broken.wrapped_dek);
        assert!(matches!(
            broken.open_verified(&vault.pin, &verified, &vault.epoch1),
            Err(KeepError::SignatureCidMismatch)
        ));
        // Control: the same corruption re-signed by the authorized sender
        // verifies, reaches the unwrap, and fails the AEAD there.
        let re_signed = resign(broken, &vault.principal);
        assert!(matches!(
            re_signed.open_verified(&vault.pin, &verified, &vault.epoch1),
            Err(KeepError::Authentication)
        ));
    }

    #[test]
    fn item_opener_binds_object_and_epoch_aad() {
        let vault = vault();
        let verified1 = vault.genesis.verified(&vault.pin).expect("verified 1");
        let verified2 = vault.head.verified(&vault.pin).expect("verified 2");
        let sealed = item(
            &vault.pin,
            &verified1,
            &vault.principal,
            0x77,
            &vault.epoch1,
        );

        // Re-pointed objectId with a valid signature: only the DEK-wrap AAD
        // binds the object identifier.
        let mut moved = sealed.clone();
        moved.object_id = KeepId::from_bytes([0x78; 16]);
        let re_signed = resign(moved, &vault.principal);
        assert!(matches!(
            re_signed.open_verified(&vault.pin, &verified1, &vault.epoch1),
            Err(KeepError::Authentication)
        ));

        // An epoch-1 item re-signed to claim epoch 2 fails the AEAD even with
        // the genuine epoch-2 key, because the epoch is part of the AAD.
        let mut claim_epoch2 = sealed.clone();
        claim_epoch2.epoch = 2;
        let re_signed = resign(claim_epoch2, &vault.principal);
        assert!(matches!(
            re_signed.open_verified(&vault.pin, &verified2, &vault.epoch2),
            Err(KeepError::Authentication)
        ));

        // vaultId is gated by the trust pin before the unwrap; its AAD binding
        // is pinned at the primitive level in `aad.rs`.
        let mut wrong_vault = sealed;
        wrong_vault.vault_id.push('x');
        let re_signed = resign(wrong_vault, &vault.principal);
        assert!(matches!(
            re_signed.open_verified(&vault.pin, &verified1, &vault.epoch1),
            Err(KeepError::VaultMismatch)
        ));
    }
}
