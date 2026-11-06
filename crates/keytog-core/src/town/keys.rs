//! P-256 public and zeroizing private Town keys.

use std::fmt;

use atproto_dasl::CidCore;
use hpke::rand_core::TryRng;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::attest;
use crate::entropy::OsEntropy;
use crate::town::didkey;
use crate::town::model::InlineSignature;
use crate::town::sign::CidSigner;
use crate::town::timestamp::format_timestamp;
use crate::town::{Bytes, TownError};

/// A validated P-256 public key shared by the TAK and Publisher wrappers.
#[derive(Clone)]
pub(crate) struct P256PublicKey {
    sec1: [u8; 33],
    did_key: String,
}

impl P256PublicKey {
    fn from_sec1(sec1: [u8; 33]) -> Result<Self, TownError> {
        VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| TownError::InvalidPublicKey)?;
        Ok(Self {
            sec1,
            did_key: didkey::encode(&sec1),
        })
    }

    fn from_verifying(verifying: VerifyingKey) -> Self {
        let sec1 = compressed_sec1(&verifying);
        Self {
            sec1,
            did_key: didkey::encode(&sec1),
        }
    }

    fn from_did_key(text: &str) -> Result<Self, TownError> {
        Self::from_sec1(didkey::decode(text)?)
    }

    fn verify_low_s(&self, message: &[u8], signature: &[u8]) -> Result<(), TownError> {
        attest::verify_low_s(&self.sec1, message, signature).map_err(TownError::from)
    }

    fn did_key(&self) -> &str {
        &self.did_key
    }

    fn sec1(&self) -> [u8; 33] {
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

macro_rules! public_key_wrapper {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct $name(P256PublicKey);

        impl $name {
            /// Parses a P-256 `did:key` and validates the compressed point.
            ///
            /// # Errors
            ///
            /// Returns [`TownError::InvalidDidKey`] for a malformed identifier
            /// and [`TownError::InvalidPublicKey`] for an invalid curve point.
            pub fn from_did_key(text: &str) -> Result<Self, TownError> {
                P256PublicKey::from_did_key(text).map(Self)
            }

            /// Validates a compressed SEC1 P-256 point.
            ///
            /// # Errors
            ///
            /// Returns [`TownError::InvalidPublicKey`] unless the input is a
            /// valid 33-byte compressed point.
            pub fn from_sec1_compressed(sec1: &[u8; 33]) -> Result<Self, TownError> {
                P256PublicKey::from_sec1(*sec1).map(Self)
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
            /// Returns [`TownError::Attest`] for malformed, high-S, or
            /// non-verifying signatures.
            pub fn verify_low_s(&self, message: &[u8], signature: &[u8]) -> Result<(), TownError> {
                self.0.verify_low_s(message, signature)
            }
        }
    };
}

public_key_wrapper! {
    /// The pinned Town Authentication Key public key.
    TakPublicKey
}

public_key_wrapper! {
    /// A delegated Town Publisher public key.
    PublisherPublicKey
}

macro_rules! signing_key_wrapper {
    ($(#[$meta:meta])* $name:ident, $public:ident) => {
        $(#[$meta])*
        pub struct $name {
            inner: SigningKey,
        }

        impl $name {
            /// Generates a key from the operating-system CSPRNG.
            ///
            /// # Errors
            ///
            /// Returns [`TownError::Entropy`] when the OS CSPRNG fails and
            /// [`TownError::InvalidSigningKey`] if the drawn scalar is invalid.
            pub fn generate() -> Result<Self, TownError> {
                let mut entropy = OsEntropy::os();
                let mut seed = Zeroizing::new([0u8; 32]);
                if let Err(never) = entropy.try_fill_bytes(seed.as_mut_slice()) {
                    match never {}
                }
                entropy.finish().map_err(|_| TownError::Entropy)?;
                Self::from_seed(&seed)
            }

            /// Derives a key from a raw 32-byte scalar.
            ///
            /// # Errors
            ///
            /// Returns [`TownError::InvalidSigningKey`] unless the seed is a
            /// valid non-zero P-256 scalar.
            pub fn from_seed(seed: &[u8; 32]) -> Result<Self, TownError> {
                SigningKey::from_slice(seed)
                    .map(|inner| Self { inner })
                    .map_err(|_| TownError::InvalidSigningKey)
            }

            /// Returns the matching public key.
            #[must_use]
            pub fn public_key(&self) -> $public {
                $public(P256PublicKey::from_verifying(
                    self.inner.verifying_key().clone(),
                ))
            }

            /// Returns the canonical `did:key`.
            #[must_use]
            pub fn did_key(&self) -> String {
                self.public_key().did_key().to_string()
            }

            /// Signs a content CID and returns an inline signature.
            ///
            /// # Errors
            ///
            /// Returns [`TownError::TimestampOutOfRange`] for an unrepresentable
            /// `issuedAt`, or an encoding error if the CID cannot be signed.
            pub fn sign_cid(
                &self,
                cid: &CidCore,
                issued_at_unix: u64,
            ) -> Result<InlineSignature, TownError> {
                let issued_at = format_timestamp(issued_at_unix)?;
                let signature = self.sign_message(cid.to_bytes().as_slice())?;
                Ok(InlineSignature::new(
                    self.did_key(),
                    issued_at,
                    cid.to_string(),
                    Bytes::new(signature.to_vec()),
                ))
            }
        }

        impl CidSigner for $name {
            fn signer_did_key(&self) -> String {
                self.did_key()
            }

            fn sign_message(&self, message: &[u8]) -> Result<[u8; 64], TownError> {
                let signature: Signature = self.inner.sign(message);
                let normalized = signature.normalize_s();
                let bytes = normalized.to_bytes();
                bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| TownError::InvalidSignatureEncoding)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("[REDACTED]")
            }
        }
    };
}

signing_key_wrapper! {
    /// The Town Authentication Key private key.
    ///
    /// The inner `p256::ecdsa::SigningKey` is `ZeroizeOnDrop`; `Debug` and
    /// `Display` redact all private material.
    TakSigningKey,
    TakPublicKey
}

signing_key_wrapper! {
    /// A delegated Town Publisher private key.
    ///
    /// The inner `p256::ecdsa::SigningKey` is `ZeroizeOnDrop`; `Debug` and
    /// `Display` redact all private material.
    PublisherSigningKey,
    PublisherPublicKey
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_keys_round_trip_through_did_key_and_sec1() {
        let key = TakSigningKey::from_seed(&[7u8; 32]).expect("key");
        let public = key.public_key();
        let did_key = public.did_key().to_string();
        let decoded = TakPublicKey::from_did_key(&did_key).expect("did:key");
        assert_eq!(decoded, public);
        assert_eq!(decoded.to_sec1_compressed(), public.to_sec1_compressed());
        assert_eq!(public.to_sec1_compressed().len(), 33);
    }

    #[test]
    fn signing_keys_redact_debug_and_display() {
        let tak = TakSigningKey::from_seed(&[0xAB; 32]).expect("tak");
        let publisher = PublisherSigningKey::from_seed(&[0xCD; 32]).expect("publisher");
        assert_eq!(format!("{tak:?}"), "TakSigningKey { .. }");
        assert_eq!(format!("{tak}"), "[REDACTED]");
        assert_eq!(format!("{publisher:?}"), "PublisherSigningKey { .. }");
        assert_eq!(format!("{publisher}"), "[REDACTED]");
        assert!(!format!("{tak:?}").contains(&hex::encode([0xAB; 32])));
        assert!(!format!("{publisher:?}").contains(&hex::encode([0xCD; 32])));
    }

    #[test]
    fn signing_is_low_s() {
        let key = TakSigningKey::from_seed(&[1u8; 32]).expect("key");
        let signature = key.sign_message(b"message").expect("sign");
        let parsed = Signature::from_slice(&signature).expect("signature");
        assert_eq!(parsed.normalize_s(), parsed);
    }

    #[test]
    fn generated_keys_differ_and_are_valid() {
        let first = TakSigningKey::generate().expect("entropy");
        let second = TakSigningKey::generate().expect("entropy");
        assert_ne!(first.did_key(), second.did_key());
    }

    #[test]
    fn invalid_seed_is_rejected() {
        assert!(matches!(
            TakSigningKey::from_seed(&[0u8; 32]),
            Err(TownError::InvalidSigningKey)
        ));
    }
}
