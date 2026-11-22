//! The singleton encrypted Keep index (`keepIndex`, `KIP1`).
//!
//! The plaintext is `"KIP1" || index_len (u32 BE) || JSON`, where JSON is an
//! object `{"entries": [{"objectId": "…", "rkey": "…"}]}` with no duplicate
//! object IDs or record keys. The record is sealed as one `tck-frame/v1` object
//! under a deterministic object ID and a fresh DEK per version.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::castle::zone::{WRAPPED_KEY_LEN, unwrap_dek, wrap_dek};
use crate::castle::{DevicePublicKey, DeviceSigningKey};
use crate::container::ObjectId;
use crate::keep::aad::{keep_index_aad, keep_index_object_id};
use crate::keep::keys::{KeepSignature, sign_keep_record, verify_keep_signature};
use crate::keep::record::{check_common, sender_device, signing_device};
use crate::keep::{
    KEEP_INDEX_TYPE, KEEP_ZONE, KeepError, KeepId, KeepTrustPin, VerifiedKeepHead, record_value,
};
use crate::keys::{EpochKey, ObjectDek};
use crate::town::{Bytes, MAX_SAFE_INTEGER};
use crate::wire::BlobRef;

use super::item::validate_blobs;

/// Magic bytes that identify the version 1 Keep index payload.
pub const KEEP_INDEX_MAGIC: [u8; 4] = *b"KIP1";

/// Maximum encoded JSON length for one index payload.
pub const MAX_KEEP_INDEX_JSON_LEN: usize = 1024 * 1024;

/// Maximum index entries one `KIP1` payload can encode.
///
/// Every entry is a fixed-size JSON object (`objectId` and `rkey` are both
/// 26-character Keep identifiers), so the capacity is exact:
/// `{"entries":[]}` is 14 bytes, each entry is 77 bytes, and consecutive
/// entries share one comma. The largest `n` with `13 + 78n <=`
/// [`MAX_KEEP_INDEX_JSON_LEN`] is 13_443. A load limit below this value cannot
/// rebuild an index it could otherwise decrypt.
pub const MAX_KEEP_INDEX_ENTRIES: usize = 13_443;

/// One Keep index entry: an object identifier and the record key that names it.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeepIndexEntry {
    /// Object identifier bound into the chunk AAD.
    pub object_id: KeepId,
    /// Record key of the `kitem` for this object.
    pub rkey: KeepId,
}

impl KeepIndexEntry {
    /// Builds an index entry.
    #[must_use]
    pub const fn new(object_id: KeepId, rkey: KeepId) -> Self {
        Self { object_id, rkey }
    }

    /// Returns the object identifier.
    #[must_use]
    pub const fn object_id(&self) -> KeepId {
        self.object_id
    }

    /// Returns the record key.
    #[must_use]
    pub const fn rkey(&self) -> KeepId {
        self.rkey
    }
}

/// The decoded `KIP1` index payload.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeepIndexPayloadV1 {
    /// Objects listed by this index version.
    pub entries: Vec<KeepIndexEntry>,
}

impl KeepIndexPayloadV1 {
    /// Validates and encodes the payload with the reference wire shape.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::IndexSequence`] for a duplicate object ID or record
    /// key, [`KeepError::InvalidHeader`] for an oversized payload, or
    /// [`KeepError::Encoding`] when JSON serialization fails.
    pub fn encode(entries: Vec<KeepIndexEntry>) -> Result<Vec<u8>, KeepError> {
        Self::validate(&entries)?;
        let payload = Self { entries };
        let json = serde_json::to_vec(&payload).map_err(|_| KeepError::Encoding)?;
        if json.is_empty() || json.len() > MAX_KEEP_INDEX_JSON_LEN {
            return Err(KeepError::InvalidHeader);
        }
        let length = u32::try_from(json.len()).map_err(|_| KeepError::InvalidHeader)?;
        let mut encoded = Vec::with_capacity(8 + json.len());
        encoded.extend_from_slice(&KEEP_INDEX_MAGIC);
        encoded.extend_from_slice(&length.to_be_bytes());
        encoded.extend_from_slice(&json);
        Ok(encoded)
    }

    /// Decodes the strict `KIP1` wire shape.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::InvalidHeader`] for a bad magic value, a truncated
    /// or oversized payload, unknown fields, or trailing bytes, and
    /// [`KeepError::IndexSequence`] for a duplicate object ID or record key.
    pub fn decode(plaintext: &[u8]) -> Result<Vec<KeepIndexEntry>, KeepError> {
        let prefix = plaintext.get(..8).ok_or(KeepError::InvalidHeader)?;
        if prefix.get(..4) != Some(KEEP_INDEX_MAGIC.as_slice()) {
            return Err(KeepError::InvalidHeader);
        }
        let length = u32::from_be_bytes(
            prefix
                .get(4..8)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(KeepError::InvalidHeader)?,
        );
        let length = usize::try_from(length).map_err(|_| KeepError::InvalidHeader)?;
        if length == 0 || length > MAX_KEEP_INDEX_JSON_LEN {
            return Err(KeepError::InvalidHeader);
        }
        let end = 8usize
            .checked_add(length)
            .filter(|end| *end <= plaintext.len())
            .ok_or(KeepError::InvalidHeader)?;
        if end != plaintext.len() {
            return Err(KeepError::InvalidHeader);
        }
        let payload: Self =
            serde_json::from_slice(&plaintext[8..end]).map_err(|_| KeepError::InvalidHeader)?;
        Self::validate(&payload.entries)?;
        Ok(payload.entries)
    }

    /// Validates entry uniqueness and bounds.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::IndexSequence`] for a duplicate object ID or record
    /// key, or [`KeepError::InvalidHeader`] for an empty or oversized list.
    pub fn validate(entries: &[KeepIndexEntry]) -> Result<(), KeepError> {
        if entries.len() > MAX_SAFE_INTEGER as usize {
            return Err(KeepError::InvalidHeader);
        }
        let mut object_ids = BTreeSet::new();
        let mut rkeys = BTreeSet::new();
        for entry in entries {
            if !object_ids.insert(entry.object_id) || !rkeys.insert(entry.rkey) {
                return Err(KeepError::IndexSequence);
            }
        }
        Ok(())
    }
}

/// A `dev.keytog.keepIndex` record.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeepIndex {
    #[serde(rename = "$type")]
    pub(crate) record_type: String,
    pub(crate) vault_id: String,
    pub(crate) zone: String,
    pub(crate) index_seq: u64,
    pub(crate) epoch: u64,
    pub(crate) blobs: Vec<BlobRef>,
    pub(crate) wrapped_dek: Bytes,
    pub(crate) sender_device_id: KeepId,
    pub(crate) sender_head_seq: u64,
    #[serde(default)]
    pub(crate) signatures: Vec<KeepSignature>,
}

impl KeepIndex {
    /// Returns the deterministic `tck-frame/v1` object ID for `index_seq`.
    ///
    /// The value is the eight ASCII bytes `keepidx1` followed by the big-endian
    /// sequence number.
    #[must_use]
    pub fn object_id(index_seq: u64) -> ObjectId {
        keep_index_object_id(index_seq)
    }

    /// Seals an index version under the current head epoch.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::IndexSequence`] for a zero sequence, an epoch, blob,
    /// sender, key, wrap, signature, or encoding error.
    #[allow(clippy::too_many_arguments)] // The wire record binds sequence, epoch, and blobs.
    pub fn seal(
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
        signer: &DeviceSigningKey,
        index_seq: u64,
        epoch_key: &EpochKey,
        dek: &ObjectDek,
        blobs: Vec<BlobRef>,
    ) -> Result<Self, KeepError> {
        head.ensure_trust_pin(trust_pin)?;
        if index_seq == 0 || index_seq > MAX_SAFE_INTEGER {
            return Err(KeepError::IndexSequence);
        }
        if epoch_key.epoch() != head.epoch() {
            return Err(KeepError::EpochMismatch);
        }
        if epoch_key.is_zero() || dek.is_zero() {
            return Err(KeepError::InsecureKeyMaterial);
        }
        validate_blobs(&blobs)?;
        let aad = keep_index_aad(trust_pin.vault_id(), epoch_key.epoch(), index_seq);
        let wrapped = wrap_dek(epoch_key, dek, &aad)?;
        let sender = signing_device(head.head(), &signer.did_key())?;
        if !sender.is_active_at(head.head_seq()) {
            return Err(KeepError::UnauthorizedSender);
        }
        let mut index = Self {
            record_type: KEEP_INDEX_TYPE.to_string(),
            vault_id: trust_pin.vault_id_text().to_string(),
            zone: KEEP_ZONE.to_string(),
            index_seq,
            epoch: epoch_key.epoch(),
            blobs,
            wrapped_dek: Bytes::new(wrapped.to_vec()),
            sender_device_id: sender.device_id(),
            sender_head_seq: head.head_seq(),
            signatures: Vec::new(),
        };
        let value = record_value(&index)?;
        index.signatures.push(sign_keep_record(
            &value,
            signer,
            trust_pin.repository_did(),
        )?);
        Ok(index)
    }

    /// Returns the record `$type`.
    #[must_use]
    pub fn record_type(&self) -> &str {
        &self.record_type
    }

    /// Returns the wire `vaultId`.
    #[must_use]
    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    /// Computes the record CID over the complete index, signatures included.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::Encoding`] or a data-model error if the record
    /// cannot be encoded.
    pub fn record_cid(&self) -> Result<atproto_dasl::CidCore, KeepError> {
        let value = record_value(self)?;
        crate::datamodel::record_cid(&value).map_err(KeepError::from)
    }

    /// Returns the index sequence.
    #[must_use]
    pub const fn index_seq(&self) -> u64 {
        self.index_seq
    }

    /// Returns the epoch the index was sealed under.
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

    /// Verifies the index shape, blobs, sender, and signature.
    ///
    /// A historical index epoch (`index.epoch() < head.epoch()`) is legal after a
    /// head rotation but before the next index write.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::IndexSequence`] for a zero sequence, a blob, epoch,
    /// sender, or signature error.
    pub fn verify(
        &self,
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
    ) -> Result<(), KeepError> {
        head.ensure_trust_pin(trust_pin)?;
        check_common(
            &self.record_type,
            KEEP_INDEX_TYPE,
            &self.vault_id,
            &self.zone,
            trust_pin,
        )?;
        if self.index_seq == 0 || self.index_seq > MAX_SAFE_INTEGER {
            return Err(KeepError::IndexSequence);
        }
        if self.epoch == 0 || self.epoch > head.epoch() {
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

    /// Verifies the index, then unwraps its DEK with the index-epoch key.
    ///
    /// # Errors
    ///
    /// Returns a verification, epoch, format, or AEAD error.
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
        let aad = keep_index_aad(trust_pin.vault_id(), self.epoch, self.index_seq);
        let dek = unwrap_dek(epoch_key, self.wrapped_dek.as_slice(), &aad)?;
        if dek.is_zero() {
            return Err(KeepError::InsecureKeyMaterial);
        }
        Ok(dek)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(object: u8, rkey: u8) -> KeepIndexEntry {
        KeepIndexEntry::new(
            KeepId::from_bytes([object; 16]),
            KeepId::from_bytes([rkey; 16]),
        )
    }

    #[test]
    fn payload_round_trips_and_is_strict() {
        let encoded = KeepIndexPayloadV1::encode(vec![entry(1, 2), entry(3, 4)]).expect("encode");
        assert_eq!(&encoded[..4], b"KIP1");
        assert_eq!(
            KeepIndexPayloadV1::decode(&encoded).expect("decode"),
            vec![entry(1, 2), entry(3, 4)]
        );

        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(KeepIndexPayloadV1::decode(&trailing).is_err());
        assert!(KeepIndexPayloadV1::decode(&encoded[..encoded.len() - 1]).is_err());

        let mut bad_magic = encoded;
        bad_magic[0] = b'X';
        assert!(KeepIndexPayloadV1::decode(&bad_magic).is_err());
    }

    #[test]
    fn duplicate_object_ids_and_rkeys_are_rejected() {
        assert!(matches!(
            KeepIndexPayloadV1::encode(vec![entry(1, 2), entry(1, 3)]),
            Err(KeepError::IndexSequence)
        ));
        assert!(matches!(
            KeepIndexPayloadV1::encode(vec![entry(1, 2), entry(3, 2)]),
            Err(KeepError::IndexSequence)
        ));
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let json = br#"{"entries":[{"objectId":"aaaaaaaaaaaaaaaaaaaaaaaaaa","rkey":"bbbbbbbbbbbbbbbbbbbbbbbbbb","extra":1}]}"#;
        let mut encoded = Vec::from(*b"KIP1");
        encoded.extend_from_slice(&u32::try_from(json.len()).expect("len").to_be_bytes());
        encoded.extend_from_slice(json);
        assert!(KeepIndexPayloadV1::decode(&encoded).is_err());
    }

    #[test]
    fn object_id_is_deterministic() {
        assert_eq!(
            KeepIndex::object_id(12).as_bytes(),
            &[
                b'k', b'e', b'e', b'p', b'i', b'd', b'x', b'1', 0, 0, 0, 0, 0, 0, 0, 12
            ]
        );
        assert_ne!(KeepIndex::object_id(1), KeepIndex::object_id(2));
    }

    #[test]
    fn index_capacity_matches_the_payload_cap() {
        // The largest legal index encodes exactly `MAX_KEEP_INDEX_ENTRIES`
        // entries; one more entry cannot fit the 1 MiB JSON cap.
        let at_cap = (0..MAX_KEEP_INDEX_ENTRIES)
            .map(|index| {
                let mut object_id = [0u8; 16];
                let mut rkey = [0u8; 16];
                object_id[..8].copy_from_slice(&(index as u64).to_be_bytes());
                rkey[..8].copy_from_slice(b"capture!");
                rkey[8..].copy_from_slice(&(index as u64).to_be_bytes());
                KeepIndexEntry::new(KeepId::from_bytes(object_id), KeepId::from_bytes(rkey))
            })
            .collect();
        let encoded = KeepIndexPayloadV1::encode(at_cap).expect("capacity fits");
        assert!(encoded.len() - 8 <= MAX_KEEP_INDEX_JSON_LEN);

        let mut over = (0..MAX_KEEP_INDEX_ENTRIES)
            .map(|index| {
                let mut object_id = [1u8; 16];
                let mut rkey = [1u8; 16];
                object_id[..8].copy_from_slice(&(index as u64).to_be_bytes());
                rkey[..8].copy_from_slice(b"capture!");
                rkey[8..].copy_from_slice(&(index as u64).to_be_bytes());
                KeepIndexEntry::new(KeepId::from_bytes(object_id), KeepId::from_bytes(rkey))
            })
            .collect::<Vec<_>>();
        over.push(KeepIndexEntry::new(
            KeepId::from_bytes([2u8; 16]),
            KeepId::from_bytes([3u8; 16]),
        ));
        assert!(matches!(
            KeepIndexPayloadV1::encode(over),
            Err(KeepError::InvalidHeader)
        ));
    }

    use crate::container::VaultId;
    use crate::keep::{KeepDevice, KeepGenesis};

    const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";

    fn signing(seed: u8) -> DeviceSigningKey {
        DeviceSigningKey::from_seed(&[seed; 32]).expect("device signing key")
    }

    fn device(id: u8, signing_seed: u8, wrap_seed: u8) -> KeepDevice {
        KeepDevice::new(
            KeepId::from_bytes([id; 16]),
            &signing(signing_seed).public_key(),
            &crate::castle::DeviceWrapKey::from_seed(&[wrap_seed; 32]).public_key(),
            1,
        )
    }

    fn blob(byte: u8) -> BlobRef {
        let bytes = vec![byte; 1_048_576];
        BlobRef {
            cid: atproto_dasl::compute_raw_cid(&bytes).to_string(),
            mime_type: crate::keep::KEEP_BLOB_MIME.to_string(),
            size: 1_048_576,
        }
    }

    /// A one-device vault with its genesis head and a rotation to epoch 2.
    struct Vault {
        pin: KeepTrustPin,
        genesis: crate::keep::KeepHead,
        head: crate::keep::KeepHead,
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

    fn index(
        pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
        signer: &DeviceSigningKey,
        seq: u64,
        epoch_key: &EpochKey,
    ) -> KeepIndex {
        KeepIndex::seal(
            pin,
            head,
            signer,
            seq,
            epoch_key,
            &ObjectDek::from_bytes([0x66; 32]),
            vec![blob(seq as u8)],
        )
        .expect("index")
    }

    /// Re-signs a mutated index with `signer`.
    fn resign(mut record: KeepIndex, signer: &DeviceSigningKey) -> KeepIndex {
        record.signatures.clear();
        let value = record_value(&record).expect("value");
        record
            .signatures
            .push(sign_keep_record(&value, signer, REPOSITORY).expect("sign"));
        record
    }

    /// Flips the first byte of an encoded field in place.
    fn flip(bytes: &mut Bytes) {
        let mut raw = bytes.as_slice().to_vec();
        raw[0] ^= 0x01;
        *bytes = Bytes::new(raw);
    }

    #[test]
    fn index_opener_verifies_the_signature_before_unwrapping() {
        let vault = vault();
        let verified = vault.genesis.verified(&vault.pin).expect("verified");
        let sealed = index(&vault.pin, &verified, &vault.principal, 1, &vault.epoch1);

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
    fn index_opener_binds_sequence_and_epoch_aad() {
        let vault = vault();
        let verified1 = vault.genesis.verified(&vault.pin).expect("verified 1");
        let verified2 = vault.head.verified(&vault.pin).expect("verified 2");
        let sealed = index(&vault.pin, &verified1, &vault.principal, 1, &vault.epoch1);

        // Re-sequenced index with a valid signature: only the DEK-wrap AAD
        // binds the sequence number.
        let mut resequenced = sealed.clone();
        resequenced.index_seq = 2;
        let re_signed = resign(resequenced, &vault.principal);
        assert!(matches!(
            re_signed.open_verified(&vault.pin, &verified1, &vault.epoch1),
            Err(KeepError::Authentication)
        ));

        // An epoch-1 index re-signed to claim epoch 2 fails the AEAD even with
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
