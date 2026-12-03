//! Beta protected item manifests and ciphertext framing.
//!
//! The authority chooses the authorized sender and exact audience and computes
//! the recipients. This library binds those choices to ciphertext and key wraps.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::beta_enrollment::valid_account_did;
use crate::castle::{DevicePublicKey, DeviceSigningKey};
use crate::container::{
    CHUNK_TOTAL_LEN, ContainerError, MAX_CHUNKS, ObjectContext, ObjectId, SealedObject, VaultId,
    ZoneId, open_object, seal_object,
};
use crate::datamodel;
use crate::keys::{KeyError, ObjectDek, XWingPrivateKey, XWingPublicKey};
use crate::town::{Bytes, vault_id_from_string, vault_id_to_string};
use crate::wrap::{KEY_ENVELOPE_LEN, KeyEnvelope, WrapError, open_key, seal_key};

const VERSION: u8 = 1;
const MANIFEST_DOMAIN: &[u8] = b"keytog/beta-protected-item/v1\0";
const WRAP_DOMAIN: &[u8] = b"keytog/beta-protected-wrap/v1\0";
const MAX_RECIPIENTS: usize = 128;

/// The audience of a protected revision.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(
    tag = "kind",
    content = "accounts",
    rename_all = "camelCase",
    deny_unknown_fields
)]
pub enum ItemAudience {
    /// Active Town admissions.
    RestrictedTown,
    /// Active Castle admissions.
    Castle,
    /// Narrow Castle access, plus authorized full principals. An empty list
    /// means only principals can read the item.
    CastleAccounts(Vec<String>),
    /// Principals and authorized recovery.
    Keep,
}

impl ItemAudience {
    fn zone(&self) -> ZoneId {
        match self {
            Self::RestrictedTown => ZoneId::RestrictedTown,
            Self::Castle | Self::CastleAccounts(_) => ZoneId::Castle,
            Self::Keep => ZoneId::Keep,
        }
    }

    fn validate(&self) -> Result<(), ProtectedItemError> {
        if let Self::CastleAccounts(accounts) = self
            && (accounts.len() > MAX_RECIPIENTS
                || !accounts.iter().all(|account| valid_account_did(account))
                || !accounts.windows(2).all(|pair| pair[0] < pair[1]))
        {
            return Err(ProtectedItemError::Binding);
        }
        Ok(())
    }
}

/// Canonical identity, revision and audience of one protected item.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ItemContext {
    vault_id: String,
    item_id: Bytes,
    revision: String,
    audience: ItemAudience,
}

impl ItemContext {
    /// Constructs an item context. Narrow audiences require sorted unique DIDs.
    ///
    /// # Errors
    ///
    /// Rejects zero revisions and malformed audiences.
    pub fn new(
        vault_id: VaultId,
        item_id: ObjectId,
        revision: u64,
        audience: ItemAudience,
    ) -> Result<Self, ProtectedItemError> {
        let context = Self {
            vault_id: vault_id_to_string(vault_id),
            item_id: Bytes::new(item_id.as_bytes().to_vec()),
            revision: revision.to_string(),
            audience,
        };
        context.frame()?;
        Ok(context)
    }

    /// Returns the canonical vault identifier.
    #[must_use]
    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    /// Returns the audience signed into the context.
    #[must_use]
    pub fn audience(&self) -> &ItemAudience {
        &self.audience
    }

    /// Returns the item identity and revision after checking the context.
    ///
    /// # Errors
    ///
    /// Rejects malformed or noncanonical context fields.
    pub fn identity(&self) -> Result<(VaultId, ObjectId, u64), ProtectedItemError> {
        let frame = self.frame()?;
        Ok((frame.vault_id, frame.object_id, frame.epoch))
    }

    fn frame(&self) -> Result<ObjectContext, ProtectedItemError> {
        self.audience.validate()?;
        let vault_id =
            vault_id_from_string(&self.vault_id).map_err(|_| ProtectedItemError::Binding)?;
        let revision: u64 = self
            .revision
            .parse()
            .map_err(|_| ProtectedItemError::Binding)?;
        if self.vault_id != vault_id_to_string(vault_id)
            || revision == 0
            || self.revision != revision.to_string()
        {
            return Err(ProtectedItemError::Binding);
        }
        let item_id: [u8; 16] = self
            .item_id
            .as_slice()
            .try_into()
            .map_err(|_| ProtectedItemError::Binding)?;
        Ok(ObjectContext {
            vault_id,
            zone_id: self.audience.zone(),
            epoch: revision,
            object_id: ObjectId::new(item_id),
        })
    }
}

/// A failure to seal, authenticate or open a protected item.
#[derive(Debug, Error)]
pub enum ProtectedItemError {
    /// Invalid or mismatched vault, object, revision or audience.
    #[error("protected item context does not match")]
    Binding,
    /// The manifest has an invalid shape.
    #[error("invalid protected item manifest")]
    Manifest,
    /// The expected writer did not sign this revision.
    #[error("protected item signature verification failed")]
    Signature,
    /// The signed manifest has no wrap for this recipient.
    #[error("protected item recipient is absent")]
    Recipient,
    /// The ciphertext does not match the approved manifest.
    #[error("protected ciphertext does not match its manifest")]
    Ciphertext,
    /// The data key could not be generated.
    #[error(transparent)]
    Key(#[from] KeyError),
    /// The frame failed to seal or open.
    #[error(transparent)]
    Frame(#[from] ContainerError),
    /// HPKE failed to wrap or unwrap the data key.
    #[error(transparent)]
    Wrap(#[from] WrapError),
}

/// The private signed manifest of a beta item. The encrypted chunks are separate.
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProtectedItem {
    version: u8,
    context: ItemContext,
    signer: String,
    chunk_hashes: Vec<Bytes>,
    recipients: BTreeMap<String, Bytes>,
    signature: Bytes,
}

impl ProtectedItem {
    /// Seals a new revision with a fresh data key and wraps it to the supplied devices.
    ///
    /// # Errors
    ///
    /// Rejects malformed context or recipient bindings and failed crypto operations.
    pub fn seal(
        context: &ItemContext,
        plaintext: &[u8],
        signer: &DeviceSigningKey,
        recipients: &BTreeMap<String, XWingPublicKey>,
    ) -> Result<(Self, SealedObject), ProtectedItemError> {
        let frame = context.frame()?;
        if recipients.is_empty() || recipients.len() > MAX_RECIPIENTS {
            return Err(ProtectedItemError::Manifest);
        }
        validate_recipient_ids(recipients.keys())?;
        let dek = ObjectDek::generate()?;
        let mut wrapped = BTreeMap::new();
        for (device, public) in recipients {
            let aad = wrap_aad(context, device)?;
            let envelope = seal_key(public, &dek, &aad)?;
            wrapped.insert(device.clone(), Bytes::new(envelope.to_bytes().to_vec()));
        }
        let sealed = seal_object(plaintext, &dek, &frame)?;
        let mut item = Self {
            version: VERSION,
            context: context.clone(),
            signer: signer.did_key(),
            chunk_hashes: sealed
                .chunks()
                .iter()
                .map(|chunk| Bytes::new(Sha256::digest(chunk).to_vec()))
                .collect(),
            recipients: wrapped,
            signature: Bytes::new(Vec::new()),
        };
        item.signature = Bytes::new(
            signer
                .sign_message(&item.signing_message()?)
                .map_err(|_| ProtectedItemError::Signature)?
                .to_vec(),
        );
        Ok((item, sealed))
    }

    /// Returns the signed item context. Verify the manifest before trusting it.
    #[must_use]
    pub fn context(&self) -> &ItemContext {
        &self.context
    }

    /// Returns the claimed signing device. Verify it against authority evidence.
    #[must_use]
    pub fn signer(&self) -> &str {
        &self.signer
    }

    /// Lists device identifiers for which the item has wrapped keys.
    pub fn recipient_ids(&self) -> impl Iterator<Item = &str> {
        self.recipients.keys().map(String::as_str)
    }

    /// Returns the number of encrypted chunks referenced by this manifest.
    #[must_use]
    pub fn chunk_count(&self) -> usize {
        self.chunk_hashes.len()
    }

    /// Returns the expected SHA-256 digest of chunk `index`, if in bounds.
    #[must_use]
    pub fn chunk_hash(&self, index: usize) -> Option<&[u8]> {
        self.chunk_hashes.get(index).map(Bytes::as_slice)
    }

    /// Checks encrypted chunks against the manifest's ordered hashes.
    ///
    /// # Errors
    ///
    /// Returns an error if any chunk is missing, moved, or corrupt.
    pub fn verify_chunks(&self, chunks: &[Vec<u8>]) -> Result<(), ProtectedItemError> {
        if chunks.len() != self.chunk_hashes.len()
            || chunks.iter().zip(&self.chunk_hashes).any(|(chunk, hash)| {
                chunk.len() != CHUNK_TOTAL_LEN
                    || Sha256::digest(chunk).as_slice() != hash.as_slice()
            })
        {
            return Err(ProtectedItemError::Ciphertext);
        }
        Ok(())
    }

    /// Authenticates the private manifest against the expected revision and writer.
    ///
    /// # Errors
    ///
    /// Rejects inconsistent fields, invalid shapes and unexpected signatures.
    pub fn verify(
        &self,
        expected: &ItemContext,
        signer: &DevicePublicKey,
    ) -> Result<(), ProtectedItemError> {
        if &self.context != expected {
            return Err(ProtectedItemError::Binding);
        }
        expected.frame()?;
        if self.version != VERSION
            || self.chunk_hashes.is_empty()
            || self.chunk_hashes.len() > MAX_CHUNKS as usize
            || !self.chunk_hashes.len().is_power_of_two()
            || self
                .chunk_hashes
                .iter()
                .any(|hash| hash.as_slice().len() != 32)
            || self.recipients.is_empty()
            || self.recipients.len() > MAX_RECIPIENTS
            || self
                .recipients
                .values()
                .any(|wrap| wrap.as_slice().len() != KEY_ENVELOPE_LEN)
            || self.signature.as_slice().len() != 64
        {
            return Err(ProtectedItemError::Manifest);
        }
        if self.signer != signer.did_key() {
            return Err(ProtectedItemError::Signature);
        }
        validate_recipient_ids(self.recipients.keys())?;
        signer
            .verify_low_s(&self.signing_message()?, self.signature.as_slice())
            .map_err(|_| ProtectedItemError::Signature)
    }

    /// Verifies the manifest and ciphertext before unwrapping and opening the revision.
    ///
    /// # Errors
    ///
    /// Rejects mismatched contexts, missing recipients, wrong keys and damaged ciphertext.
    pub fn open(
        &self,
        expected: &ItemContext,
        signer: &DevicePublicKey,
        device: &str,
        recipient: &XWingPrivateKey,
        chunks: &[Vec<u8>],
    ) -> Result<Zeroizing<Vec<u8>>, ProtectedItemError> {
        self.verify(expected, signer)?;
        let wrap = self
            .recipients
            .get(device)
            .ok_or(ProtectedItemError::Recipient)?;
        self.verify_chunks(chunks)?;
        let envelope = KeyEnvelope::from_bytes(wrap.as_slice())?;
        let dek = open_key(recipient, &envelope, &wrap_aad(expected, device)?)?;
        Ok(open_object(chunks, &dek, &expected.frame()?)?)
    }

    fn signing_message(&self) -> Result<Vec<u8>, ProtectedItemError> {
        encode_with_domain(
            MANIFEST_DOMAIN,
            &json!({
                "version": self.version,
                "context": self.context,
                "signer": self.signer,
                "chunkHashes": self.chunk_hashes,
                "recipients": self.recipients,
            }),
        )
    }
}

fn validate_recipient_ids<'a>(
    recipients: impl IntoIterator<Item = &'a String>,
) -> Result<(), ProtectedItemError> {
    for device in recipients {
        let key =
            DevicePublicKey::from_did_key(device).map_err(|_| ProtectedItemError::Recipient)?;
        if key.did_key() != device {
            return Err(ProtectedItemError::Recipient);
        }
    }
    Ok(())
}

fn wrap_aad(context: &ItemContext, recipient: &str) -> Result<Vec<u8>, ProtectedItemError> {
    encode_with_domain(
        WRAP_DOMAIN,
        &json!({"context": context, "recipient": recipient}),
    )
}

fn encode_with_domain(domain: &[u8], value: &Value) -> Result<Vec<u8>, ProtectedItemError> {
    let canonical = datamodel::drisl_bytes(value).map_err(|_| ProtectedItemError::Manifest)?;
    let mut bytes = Vec::with_capacity(domain.len() + canonical.len());
    bytes.extend_from_slice(domain);
    bytes.extend_from_slice(&canonical);
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_manifest_and_wrap_aad_vectors() {
        const DEVICE: &str = "did:key:zDnaeQa8zprPhHA7Yuxcgc2Uh6XNQgaKjmFZE4EaA9fk5svmJ";
        let context = ItemContext::new(
            vault_id_from_string("0192f03a-7c8b-7000-8000-112233445566").unwrap(),
            ObjectId::new([7; 16]),
            42,
            ItemAudience::CastleAccounts(vec!["did:plc:abcdefghijklmnopqrstuvwx".to_owned()]),
        )
        .unwrap();
        // @atproto/lex-cbor 0.1.7 and Node crypto, using the Castle vector's
        // P-256 scalar and low-S normalization. The ciphertext fields are
        // fixed placeholders to isolate the signature and encoding contract.
        let item: ProtectedItem = serde_json::from_value(json!({
            "version": 1,
            "context": context,
            "signer": DEVICE,
            "chunkHashes": [Bytes::new(vec![9; 32])],
            "recipients": {DEVICE: Bytes::new(vec![10; KEY_ENVELOPE_LEN])},
            "signature": {
                "$bytes": "L944uCDoyzEgi/W1Uwi83YkgETk01J2yMc4Spxv/sl5du9SFYVwihxqzMlYVVeT9Kvurf03aO5jqiL+Sl1oQwQ=="
            }
        }))
        .unwrap();
        item.verify(&context, &DevicePublicKey::from_did_key(DEVICE).unwrap())
            .unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(wrap_aad(&context, DEVICE).unwrap())),
            "83b11e51687484e6b07d75a857891e3df8733ee2fadd5bb07dfa82f4e0e8e59e"
        );
    }
}
