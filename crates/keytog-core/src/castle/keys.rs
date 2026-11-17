//! Castle PUKs, device keys, signatures, and in-memory key storage.

use std::collections::BTreeMap;
use std::fmt;

use atproto_dasl::CidCore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::attest;
use crate::castle::{CASTLE_SIGNATURE_TYPE, CastleError, CastleId};
use crate::keys::{EpochKey, XWingPrivateKey, XWingPublicKey};
use crate::p256::{P256Error, P256PublicKey, P256SigningKey};
use crate::town::sign::CidSigner;
use crate::town::{Bytes, TakPublicKey, TakSigningKey};

fn map_public_key_error(error: P256Error) -> CastleError {
    match error {
        P256Error::InvalidPublicKey => CastleError::InvalidPublicKey,
        P256Error::Entropy => CastleError::Entropy,
        _ => CastleError::InvalidDidKey,
    }
}

fn map_signing_key_error(error: P256Error) -> CastleError {
    match error {
        P256Error::Entropy => CastleError::Entropy,
        P256Error::InvalidSignatureEncoding => CastleError::InvalidSignatureEncoding,
        _ => CastleError::InvalidSigningKey,
    }
}

/// A 32-byte member Per-User Key seed.
///
/// The PUK is an XWing decryption key in Phase 3. It has no P-256 signing role;
/// PUK rotation is authorized by the TAK.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Puk(Zeroizing<[u8; 32]>);

impl Puk {
    /// Derives a PUK from a raw 32-byte XWing seed.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(Zeroizing::new(*seed))
    }

    /// Generates a PUK seed from the operating-system CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::Entropy`] when the OS CSPRNG fails.
    pub fn generate() -> Result<Self, CastleError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut_slice()).map_err(|_| CastleError::Entropy)?;
        Ok(Self(seed))
    }

    /// Returns the matching XWing public key.
    #[must_use]
    pub fn public_key(&self) -> XWingPublicKey {
        self.private_key().public_key()
    }

    /// Returns the XWing decryption key for opening PUK envelopes.
    #[must_use]
    pub fn private_key(&self) -> XWingPrivateKey {
        XWingPrivateKey::from_seed_bytes(&self.0)
    }

    /// Returns whether the PUK seed is all zero.
    #[must_use]
    pub(crate) fn is_zero(&self) -> bool {
        self.0.iter().all(|byte| *byte == 0)
    }

    pub(crate) fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for Puk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Puk([REDACTED])")
    }
}

impl fmt::Display for Puk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// A P-256 device signing key.
///
/// Member devices sign their own envelopes, `citem`s, and grants. `Debug` and
/// `Display` redact private material; dropping the key zeroizes it.
pub struct DeviceSigningKey {
    inner: P256SigningKey,
}

impl DeviceSigningKey {
    /// Generates a device key from the operating-system CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::Entropy`] when the OS CSPRNG fails and
    /// [`CastleError::InvalidSigningKey`] if the drawn scalar is invalid.
    pub fn generate() -> Result<Self, CastleError> {
        let inner = P256SigningKey::generate().map_err(map_signing_key_error)?;
        Ok(Self { inner })
    }

    /// Derives a device key from a raw 32-byte scalar.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::InvalidSigningKey`] unless the seed is a valid
    /// non-zero P-256 scalar.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, CastleError> {
        let inner = P256SigningKey::from_seed(seed).map_err(map_signing_key_error)?;
        Ok(Self { inner })
    }

    /// Returns the matching public key.
    #[must_use]
    pub fn public_key(&self) -> DevicePublicKey {
        DevicePublicKey(self.inner.public_key())
    }

    /// Returns the canonical `did:key`.
    #[must_use]
    pub fn did_key(&self) -> String {
        self.public_key().did_key().to_string()
    }

    pub(crate) fn sign_message(&self, message: &[u8]) -> Result<[u8; 64], CastleError> {
        self.inner
            .sign_message(message)
            .map_err(map_signing_key_error)
    }
}

impl fmt::Debug for DeviceSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceSigningKey").finish_non_exhaustive()
    }
}

impl fmt::Display for DeviceSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl ZeroizeOnDrop for DeviceSigningKey {}

/// A validated P-256 device public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevicePublicKey(P256PublicKey);

impl DevicePublicKey {
    /// Parses a P-256 `did:key`.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::InvalidDidKey`] for a malformed identifier and
    /// [`CastleError::InvalidPublicKey`] for an invalid curve point.
    pub fn from_did_key(text: &str) -> Result<Self, CastleError> {
        P256PublicKey::from_did_key(text)
            .map(Self)
            .map_err(map_public_key_error)
    }

    /// Validates a compressed SEC1 P-256 point.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::InvalidPublicKey`] unless the input is a valid
    /// 33-byte compressed point.
    pub fn from_sec1_compressed(sec1: &[u8; 33]) -> Result<Self, CastleError> {
        P256PublicKey::from_sec1(*sec1)
            .map(Self)
            .map_err(map_public_key_error)
    }

    /// Returns the canonical `did:key`.
    #[must_use]
    pub fn did_key(&self) -> &str {
        self.0.did_key()
    }

    /// Returns the compressed SEC1 point.
    #[must_use]
    pub fn to_sec1_compressed(&self) -> [u8; 33] {
        self.0.sec1()
    }

    /// Verifies a 64-byte low-S signature over a raw message.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::Attest`] for malformed, high-S, or non-verifying
    /// signatures.
    pub fn verify_low_s(&self, message: &[u8], signature: &[u8]) -> Result<(), CastleError> {
        self.0
            .verify_low_s(message, signature)
            .map_err(CastleError::from)
    }
}

/// A 32-byte device XWing wrap-key seed.
///
/// The wrap key decrypts `deviceEnvelope` records addressed to this device.
/// `Debug` and `Display` redact private material; dropping the key zeroizes it.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DeviceWrapKey(Zeroizing<[u8; 32]>);

impl DeviceWrapKey {
    /// Derives a device wrap key from a raw 32-byte XWing seed.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(Zeroizing::new(*seed))
    }

    /// Generates a device wrap key from the operating-system CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::Entropy`] when the OS CSPRNG fails.
    pub fn generate() -> Result<Self, CastleError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut_slice()).map_err(|_| CastleError::Entropy)?;
        Ok(Self(seed))
    }

    /// Returns the matching XWing public key.
    #[must_use]
    pub fn public_key(&self) -> XWingPublicKey {
        self.private_key().public_key()
    }

    /// Returns the XWing decryption key for opening device envelopes.
    #[must_use]
    pub fn private_key(&self) -> XWingPrivateKey {
        XWingPrivateKey::from_seed_bytes(&self.0)
    }
}

impl fmt::Debug for DeviceWrapKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceWrapKey([REDACTED])")
    }
}

impl fmt::Display for DeviceWrapKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// A role-checked key that verifies a Castle signature.
pub(crate) trait SignatureVerifier {
    /// Returns the verifier's canonical `did:key`.
    fn verifier_did_key(&self) -> &str;

    /// Verifies a low-S signature over a raw message.
    fn verify_message(&self, message: &[u8], signature: &[u8]) -> Result<(), CastleError>;
}

impl SignatureVerifier for DevicePublicKey {
    fn verifier_did_key(&self) -> &str {
        self.did_key()
    }

    fn verify_message(&self, message: &[u8], signature: &[u8]) -> Result<(), CastleError> {
        self.verify_low_s(message, signature)
    }
}

impl SignatureVerifier for TakPublicKey {
    fn verifier_did_key(&self) -> &str {
        self.did_key()
    }

    fn verify_message(&self, message: &[u8], signature: &[u8]) -> Result<(), CastleError> {
        self.verify_low_s(message, signature)
            .map_err(CastleError::from)
    }
}

/// Verifies every signature over `record` for one authorized signer.
pub(crate) fn verify_castle_signatures(
    record: &Value,
    signatures: &[CastleSignature],
    expected_key: &str,
    verifier: &impl SignatureVerifier,
    repository: &str,
) -> Result<(), CastleError> {
    if signatures.is_empty() {
        return Err(CastleError::MissingSignatures);
    }
    for signature in signatures {
        if signature.record_type != CASTLE_SIGNATURE_TYPE {
            return Err(CastleError::InvalidRecordType {
                expected: CASTLE_SIGNATURE_TYPE,
            });
        }
        if signature.key != expected_key || verifier.verifier_did_key() != expected_key {
            return Err(CastleError::UnknownSigner);
        }
        let cid = castle_content_cid(record, &signature.key, repository)?;
        if signature.cid != cid.to_string() {
            return Err(CastleError::SignatureCidMismatch);
        }
        verifier.verify_message(cid.to_bytes().as_slice(), signature.signature_bytes())?;
    }
    Ok(())
}

/// An embedded `dev.keytog.castleSignature` attestation.
///
/// Castle signatures carry no timestamp; logical times live only inside
/// ciphertext.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CastleSignature {
    #[serde(rename = "$type")]
    pub(crate) record_type: String,
    pub(crate) key: String,
    pub(crate) cid: String,
    pub(crate) signature: Bytes,
}

impl CastleSignature {
    /// Builds a signature record from its parts.
    ///
    /// This constructor does not verify anything. The verifier checks the
    /// content CID and signature before accepting a record.
    #[must_use]
    pub fn new(key: impl Into<String>, cid: impl Into<String>, signature: Bytes) -> Self {
        Self {
            record_type: CASTLE_SIGNATURE_TYPE.to_string(),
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
    pub fn signature(&self) -> &Bytes {
        &self.signature
    }

    /// Returns the raw signature bytes.
    #[must_use]
    pub fn signature_bytes(&self) -> &[u8] {
        self.signature.as_slice()
    }
}

/// A role-checked Castle key that can sign a content CID.
pub(crate) trait CastleSigner {
    /// Returns the signer's canonical `did:key`.
    fn signer_did_key(&self) -> String;

    /// Signs a raw message and returns a low-S 64-byte `r || s` signature.
    fn sign_message(&self, message: &[u8]) -> Result<[u8; 64], CastleError>;
}

impl CastleSigner for TakSigningKey {
    fn signer_did_key(&self) -> String {
        self.did_key()
    }

    fn sign_message(&self, message: &[u8]) -> Result<[u8; 64], CastleError> {
        CidSigner::sign_message(self, message).map_err(|_| CastleError::InvalidSigningKey)
    }
}

impl CastleSigner for DeviceSigningKey {
    fn signer_did_key(&self) -> String {
        self.did_key()
    }

    fn sign_message(&self, message: &[u8]) -> Result<[u8; 64], CastleError> {
        DeviceSigningKey::sign_message(self, message)
    }
}

/// Computes a Castle content CID with timestamp-free signature metadata.
pub(crate) fn castle_content_cid(
    record: &Value,
    key: &str,
    repository: &str,
) -> Result<CidCore, CastleError> {
    let metadata = json!({
        "$type": CASTLE_SIGNATURE_TYPE,
        "key": key,
    });
    attest::content_cid(record, &metadata, repository).map_err(CastleError::from)
}

/// Signs a record for `signer` and returns its Castle signature.
pub(crate) fn sign_castle_record(
    record: &Value,
    signer: &impl CastleSigner,
    repository: &str,
) -> Result<CastleSignature, CastleError> {
    let key = signer.signer_did_key();
    let cid = castle_content_cid(record, &key, repository)?;
    let signature = signer.sign_message(cid.to_bytes().as_slice())?;
    Ok(CastleSignature::new(
        key,
        cid.to_string(),
        Bytes::new(signature.to_vec()),
    ))
}

/// In-memory storage for Castle epoch keys and member PUK seeds.
///
/// `Debug` reports only the number of stored keys. Persistent or
/// secure-element storage is caller-owned; this type is a Phase 3 test and
/// session aid.
#[derive(Default)]
pub struct CastleKeyring {
    epochs: BTreeMap<u64, EpochKey>,
    puks: BTreeMap<CastleId, Puk>,
}

impl CastleKeyring {
    /// Creates an empty keyring.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores the Castle epoch key for `epoch`.
    pub fn insert_epoch(&mut self, epoch: u64, key: EpochKey) {
        self.epochs.insert(epoch, key);
    }

    /// Returns the Castle epoch key for `epoch`.
    #[must_use]
    pub fn epoch(&self, epoch: u64) -> Option<&EpochKey> {
        self.epochs.get(&epoch)
    }

    /// Stores a member PUK seed.
    pub fn insert_puk(&mut self, puk_id: CastleId, puk: Puk) {
        self.puks.insert(puk_id, puk);
    }

    /// Returns the member PUK seed for `puk_id`.
    #[must_use]
    pub fn puk(&self, puk_id: CastleId) -> Option<&Puk> {
        self.puks.get(&puk_id)
    }
}

impl fmt::Debug for CastleKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CastleKeyring")
            .field("epochs", &self.epochs.len())
            .field("puks", &self.puks.len())
            .finish_non_exhaustive()
    }
}

impl ZeroizeOnDrop for CastleKeyring {}
