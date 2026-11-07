//! Crate-private P-256 wrappers shared by Town and Castle.
//!
//! Public keys are validated compressed SEC1 points; signing keys are
//! `ZeroizeOnDrop` and never render private material.

use std::fmt;

use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::attest::{self, AttestError};
use crate::town::didkey;

/// Errors from shared P-256 key handling.
#[derive(Clone, Copy, Debug, thiserror::Error)]
pub(crate) enum P256Error {
    /// The `did:key` is malformed or uses another multicodec.
    #[error("invalid P-256 did:key")]
    InvalidDidKey,
    /// The compressed SEC1 point is invalid.
    #[error("invalid P-256 public key")]
    InvalidPublicKey,
    /// The seed is not a valid P-256 signing scalar.
    #[error("invalid P-256 signing key")]
    InvalidSigningKey,
    /// A signature is not a 64-byte `r || s` encoding.
    #[error("invalid signature encoding")]
    InvalidSignatureEncoding,
    /// The operating-system CSPRNG failed.
    #[error("operating-system entropy is unavailable")]
    Entropy,
}

/// A validated P-256 public key shared by the TAK, Publisher, and device
/// wrappers.
#[derive(Clone)]
pub(crate) struct P256PublicKey {
    sec1: [u8; 33],
    did_key: String,
}

impl P256PublicKey {
    pub(crate) fn from_sec1(sec1: [u8; 33]) -> Result<Self, P256Error> {
        VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| P256Error::InvalidPublicKey)?;
        Ok(Self {
            sec1,
            did_key: didkey::encode(&sec1),
        })
    }

    pub(crate) fn from_verifying(verifying: VerifyingKey) -> Self {
        let sec1 = compressed_sec1(&verifying);
        Self {
            sec1,
            did_key: didkey::encode(&sec1),
        }
    }

    pub(crate) fn from_did_key(text: &str) -> Result<Self, P256Error> {
        let sec1 = didkey::decode(text).map_err(|_| P256Error::InvalidDidKey)?;
        Self::from_sec1(sec1)
    }

    pub(crate) fn verify_low_s(&self, message: &[u8], signature: &[u8]) -> Result<(), AttestError> {
        attest::verify_low_s(&self.sec1, message, signature)
    }

    pub(crate) fn did_key(&self) -> &str {
        &self.did_key
    }

    pub(crate) fn sec1(&self) -> [u8; 33] {
        self.sec1
    }
}

impl fmt::Debug for P256PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P256PublicKey")
            .field("did_key", &self.did_key)
            .finish_non_exhaustive()
    }
}

impl PartialEq for P256PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.sec1 == other.sec1
    }
}

impl Eq for P256PublicKey {}

/// A zeroizing P-256 signing key.
pub(crate) struct P256SigningKey {
    inner: SigningKey,
}

impl P256SigningKey {
    pub(crate) fn generate() -> Result<Self, P256Error> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut_slice()).map_err(|_| P256Error::Entropy)?;
        Self::from_seed(&seed)
    }

    pub(crate) fn from_seed(seed: &[u8; 32]) -> Result<Self, P256Error> {
        SigningKey::from_slice(seed)
            .map(|inner| Self { inner })
            .map_err(|_| P256Error::InvalidSigningKey)
    }

    pub(crate) fn public_key(&self) -> P256PublicKey {
        P256PublicKey::from_verifying(*self.inner.verifying_key())
    }

    pub(crate) fn sign_message(&self, message: &[u8]) -> Result<[u8; 64], P256Error> {
        let signature: Signature = self.inner.sign(message);
        let bytes = signature.normalize_s().to_bytes();
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| P256Error::InvalidSignatureEncoding)
    }
}

impl fmt::Debug for P256SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P256SigningKey").finish_non_exhaustive()
    }
}

impl fmt::Display for P256SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl ZeroizeOnDrop for P256SigningKey {}

/// Copies the compressed SEC1 point out of a verifying key.
///
/// P-256 always compresses to 33 bytes; `copy_from_slice` states that invariant
/// without an explicit panic path.
fn compressed_sec1(verifying: &VerifyingKey) -> [u8; 33] {
    let point = verifying.to_sec1_point(true);
    let mut sec1 = [0u8; 33];
    sec1.copy_from_slice(point.as_bytes());
    sec1
}
