//! Keep signatures, the trust pin, and in-memory epoch-key storage.
//!
//! Keep records are signed by principal devices with strict low-S P-256 over a
//! repository-bound content CID. Signature metadata is timestamp-free: logical
//! times live only inside ciphertext.

use std::collections::BTreeMap;
use std::fmt;

use atproto_dasl::CidCore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::attest;
use crate::castle::{DevicePublicKey, DeviceSigningKey};
use crate::container::VaultId;
use crate::keep::{KEEP_SIGNATURE_TYPE, KeepError};
use crate::keys::{EpochKey, XWingPublicKey};
use crate::town::{Bytes, vault_id_to_string};

/// An embedded `dev.keytog.keepSignature` attestation.
///
/// Keep signatures carry no timestamp; a record with `createdAt` or `issuedAt`
/// is rejected by the strict record shape.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeepSignature {
    #[serde(rename = "$type")]
    pub(crate) record_type: String,
    pub(crate) key: String,
    pub(crate) cid: String,
    pub(crate) signature: Bytes,
}

impl KeepSignature {
    /// Builds a signature record from its parts.
    ///
    /// This constructor does not verify anything. The verifier checks the
    /// content CID and signature before accepting a record.
    #[must_use]
    pub fn new(key: impl Into<String>, cid: impl Into<String>, signature: Bytes) -> Self {
        Self {
            record_type: KEEP_SIGNATURE_TYPE.to_string(),
            key: key.into(),
            cid: cid.into(),
            signature,
        }
    }

    /// Returns the record `$type`.
    #[must_use]
    pub fn record_type(&self) -> &str {
        &self.record_type
    }

    /// Returns the signer's `did:key`.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Returns the content CID this signature covers.
    #[must_use]
    pub fn cid(&self) -> &str {
        &self.cid
    }

    /// Returns the signature bytes.
    #[must_use]
    pub fn signature_bytes(&self) -> &[u8] {
        self.signature.as_slice()
    }
}

/// Computes a Keep content CID with timestamp-free signature metadata.
pub(crate) fn keep_content_cid(
    record: &Value,
    key: &str,
    repository: &str,
) -> Result<CidCore, KeepError> {
    let metadata = json!({
        "$type": KEEP_SIGNATURE_TYPE,
        "key": key,
    });
    attest::content_cid(record, &metadata, repository).map_err(KeepError::from)
}

/// Signs a record for `signer` and returns its Keep signature.
pub(crate) fn sign_keep_record(
    record: &Value,
    signer: &DeviceSigningKey,
    repository: &str,
) -> Result<KeepSignature, KeepError> {
    let key = signer.did_key();
    let cid = keep_content_cid(record, &key, repository)?;
    let signature = signer
        .sign_message(cid.to_bytes().as_slice())
        .map_err(|_| KeepError::InvalidSigningKey)?;
    Ok(KeepSignature::new(
        key,
        cid.to_string(),
        Bytes::new(signature.to_vec()),
    ))
}

/// Verifies one signature against `record` and the expected signer key.
pub(crate) fn verify_keep_signature(
    record: &Value,
    signature: &KeepSignature,
    expected_key: &str,
    verifier: &DevicePublicKey,
    repository: &str,
) -> Result<(), KeepError> {
    if signature.record_type != KEEP_SIGNATURE_TYPE {
        return Err(KeepError::InvalidRecordType {
            expected: KEEP_SIGNATURE_TYPE,
        });
    }
    if signature.key != expected_key || verifier.did_key() != expected_key {
        return Err(KeepError::UnknownSigner);
    }
    let cid = keep_content_cid(record, &signature.key, repository)?;
    if signature.cid != cid.to_string() {
        return Err(KeepError::SignatureCidMismatch);
    }
    verifier
        .verify_low_s(cid.to_bytes().as_slice(), signature.signature_bytes())
        .map_err(KeepError::from)
}

/// The independently trusted identity of one Keep.
///
/// Construct this from trusted enrollment or caller configuration. Never derive
/// any field from a Keep record: a head that describes its own trust root proves
/// nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeepTrustPin {
    repository_did: String,
    vault_id: VaultId,
    vault_id_text: String,
    pk_recovery: XWingPublicKey,
    pk_recovery_bytes: [u8; crate::keys::XWING_PUBLIC_KEY_LEN],
    principal_device_did_key: String,
    principal_device_key: DevicePublicKey,
}

impl KeepTrustPin {
    /// Creates a pin from the expected repository DID, vault ID, recovery key,
    /// and enrolled principal device `did:key`.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::InvalidRepositoryDid`] for an empty repository DID,
    /// or [`KeepError::InvalidDidKey`] / [`KeepError::InvalidPublicKey`] for a
    /// malformed principal device key.
    pub fn new(
        repository_did: &str,
        vault_id: VaultId,
        pk_recovery: &XWingPublicKey,
        principal_device_did_key: &str,
    ) -> Result<Self, KeepError> {
        if repository_did.is_empty()
            || repository_did.len() > 256
            || repository_did.chars().any(char::is_control)
        {
            return Err(KeepError::InvalidRepositoryDid);
        }
        let principal_device_key = DevicePublicKey::from_did_key(principal_device_did_key)
            .map_err(|_| {
                if principal_device_did_key.starts_with("did:key:") {
                    KeepError::InvalidPublicKey
                } else {
                    KeepError::InvalidDidKey
                }
            })?;
        Ok(Self {
            repository_did: repository_did.to_string(),
            vault_id,
            vault_id_text: vault_id_to_string(vault_id),
            pk_recovery_bytes: pk_recovery.to_bytes(),
            pk_recovery: pk_recovery.clone(),
            principal_device_did_key: principal_device_key.did_key().to_string(),
            principal_device_key,
        })
    }

    /// Returns the expected repository DID.
    #[must_use]
    pub fn repository_did(&self) -> &str {
        &self.repository_did
    }

    /// Returns the expected vault ID.
    #[must_use]
    pub fn vault_id(&self) -> VaultId {
        self.vault_id
    }

    /// Returns the canonical wire `vaultId` string.
    #[must_use]
    pub fn vault_id_text(&self) -> &str {
        &self.vault_id_text
    }

    /// Returns the pinned recovery public key.
    #[must_use]
    pub fn pk_recovery(&self) -> &XWingPublicKey {
        &self.pk_recovery
    }

    /// Returns the encoded pinned recovery public key.
    #[must_use]
    pub fn pk_recovery_bytes(&self) -> &[u8; crate::keys::XWING_PUBLIC_KEY_LEN] {
        &self.pk_recovery_bytes
    }

    /// Returns the pinned principal device `did:key`.
    #[must_use]
    pub fn principal_device_did_key(&self) -> &str {
        &self.principal_device_did_key
    }

    /// Returns the pinned principal device public key.
    #[must_use]
    pub fn principal_device_key(&self) -> &DevicePublicKey {
        &self.principal_device_key
    }

    /// Returns whether `other` is the same trust identity.
    #[must_use]
    pub fn same_identity(&self, other: &Self) -> bool {
        self.vault_id == other.vault_id
            && self.repository_did == other.repository_did
            && self.pk_recovery_bytes == other.pk_recovery_bytes
            && self.principal_device_did_key == other.principal_device_did_key
    }
}

/// In-memory storage for Keep epoch keys.
///
/// `Debug` reports only the number of stored keys. Persistent or secure-element
/// storage is caller-owned.
#[derive(Default)]
pub struct KeepKeyring {
    epochs: BTreeMap<u64, EpochKey>,
}

impl KeepKeyring {
    /// Creates an empty keyring.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores an epoch key under the epoch it is bound to.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::InsecureKeyMaterial`] for an all-zero key.
    pub fn insert(&mut self, key: EpochKey) -> Result<(), KeepError> {
        if key.is_zero() {
            return Err(KeepError::InsecureKeyMaterial);
        }
        self.epochs.insert(key.epoch(), key);
        Ok(())
    }

    /// Stores `key` under its contained epoch.
    ///
    /// The label must be positive and match `key.epoch()`; the contained epoch
    /// is preserved rather than accepting a relabel.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::InvalidEpoch`] for a zero label,
    /// [`KeepError::EpochMismatch`] when `epoch` disagrees with the key, or
    /// [`KeepError::InsecureKeyMaterial`] for an all-zero key.
    pub fn insert_epoch(&mut self, epoch: u64, key: &EpochKey) -> Result<(), KeepError> {
        if epoch == 0 {
            return Err(KeepError::InvalidEpoch);
        }
        if epoch != key.epoch() {
            return Err(KeepError::EpochMismatch);
        }
        self.insert(EpochKey::from_bytes(key.epoch(), *key.expose_secret()))
    }

    /// Returns the epoch key for `epoch`.
    #[must_use]
    pub fn epoch(&self, epoch: u64) -> Option<&EpochKey> {
        self.epochs.get(&epoch)
    }

    /// Returns the number of stored epoch keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.epochs.len()
    }

    /// Returns whether no epoch key is stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.epochs.is_empty()
    }

    /// Returns the highest stored epoch.
    #[must_use]
    pub fn latest_epoch(&self) -> Option<u64> {
        self.epochs.keys().next_back().copied()
    }

    /// Explicitly zeroizes and clears every stored epoch key.
    pub fn shred(&mut self) {
        for key in self.epochs.values_mut() {
            key.zeroize();
        }
        self.epochs.clear();
    }
}

impl fmt::Debug for KeepKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeepKeyring")
            .field("epochs", &self.epochs.len())
            .finish_non_exhaustive()
    }
}

impl ZeroizeOnDrop for KeepKeyring {}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(epoch: u64, byte: u8) -> EpochKey {
        EpochKey::from_bytes(epoch, [byte; 32])
    }

    #[test]
    fn keyring_is_keyed_by_contained_epoch_and_rejects_zero_keys() {
        let mut keyring = KeepKeyring::new();
        keyring.insert(key(2, 2)).expect("insert");
        assert_eq!(keyring.len(), 1);
        assert_eq!(keyring.epoch(2).expect("epoch").expose_secret(), &[2u8; 32]);
        assert!(keyring.epoch(1).is_none());
        assert!(matches!(
            keyring.insert(key(3, 0)),
            Err(KeepError::InsecureKeyMaterial)
        ));
        assert_eq!(keyring.latest_epoch(), Some(2));
    }

    #[test]
    fn insert_epoch_rejects_a_conflicting_or_zero_label() {
        let mut keyring = KeepKeyring::new();
        assert!(matches!(
            keyring.insert_epoch(2, &key(1, 1)),
            Err(KeepError::EpochMismatch)
        ));
        assert!(matches!(
            keyring.insert_epoch(0, &key(0, 1)),
            Err(KeepError::InvalidEpoch)
        ));
        keyring.insert_epoch(1, &key(1, 1)).expect("matching label");
        assert_eq!(keyring.epoch(1).expect("epoch").expose_secret(), &[1u8; 32]);
    }

    #[test]
    fn shred_clears_and_zeroizes_the_keyring() {
        let mut keyring = KeepKeyring::new();
        keyring.insert(key(1, 1)).expect("insert");
        keyring.insert(key(2, 2)).expect("insert");
        keyring.shred();
        assert!(keyring.is_empty());
        assert_eq!(keyring.len(), 0);
        keyring.insert(key(1, 3)).expect("reinsert");
        assert_eq!(keyring.epoch(1).expect("epoch").expose_secret(), &[3u8; 32]);
    }

    #[test]
    fn keyring_debug_redacts_secrets() {
        let mut keyring = KeepKeyring::new();
        keyring.insert(key(1, 0xAB)).expect("insert");
        let rendered = format!("{keyring:?}");
        assert!(!rendered.contains(&hex::encode([0xABu8; 32])));
        assert!(rendered.contains("epochs"));
    }
}
