//! Zeroizing secret newtypes and XWing key types.
//!
//! Secret bytes are held in [`zeroize::Zeroizing`] buffers. `Debug` and
//! `Display` never render secret material. Public keys are not secret.

use std::fmt;

use hpke::{
    Deserializable, Serializable,
    kem::{Kem, XWing},
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Length of an XWing public key in bytes.
pub const XWING_PUBLIC_KEY_LEN: usize = 1216;

/// Errors from key construction.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KeyError {
    /// The encoded XWing public key is malformed.
    #[error("invalid XWing public key")]
    InvalidPublicKey,
}

macro_rules! secret32_newtype {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Zeroize, ZeroizeOnDrop)]
        pub struct $name(Zeroizing<[u8; 32]>);

        impl $name {
            /// Wraps an existing 32-byte secret.
            #[must_use]
            pub fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(Zeroizing::new(bytes))
            }

            /// Copies a secret from a slice, or returns `None` unless the slice is
            /// exactly 32 bytes.
            #[must_use]
            pub fn from_slice(bytes: &[u8]) -> Option<Self> {
                let mut secret = Self(Zeroizing::new([0u8; 32]));
                if bytes.len() != secret.0.len() {
                    return None;
                }
                secret.0.copy_from_slice(bytes);
                Some(secret)
            }

            /// Generates a new secret from the operating system CSPRNG.
            ///
            /// The bytes are written straight into the zeroizing buffer, so the
            /// secret never sits in an unprotected local.
            ///
            /// # Errors
            ///
            /// Returns an error when the operating system CSPRNG fails.
            pub fn generate() -> Result<Self, getrandom::Error> {
                let mut secret = Self(Zeroizing::new([0u8; 32]));
                getrandom::fill(secret.0.as_mut_slice())?;
                Ok(secret)
            }

            /// Borrows the secret bytes.
            ///
            /// Callers must not copy, log, or persist these bytes without an
            /// explicit cryptographic purpose.
            #[must_use]
            pub fn expose_secret(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}([REDACTED])", stringify!($name))
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("[REDACTED]")
            }
        }
    };
}

secret32_newtype! {
    /// The Keep genesis root secret. It derives recovery keys and Shamir shares.
    RootSeed
}

secret32_newtype! {
    /// A zone epoch key. Epoch keys are rotated on membership changes.
    EpochKey
}

secret32_newtype! {
    /// A per-object data encryption key used by `tck-frame/v1`.
    ObjectDek
}

type XWingPrivate = <XWing as Kem>::PrivateKey;
type XWingPublic = <XWing as Kem>::PublicKey;

/// An XWing (`MLKEM768-X25519`) public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XWingPublicKey(XWingPublic);

impl XWingPublicKey {
    /// Parses an encoded XWing public key.
    ///
    /// # Errors
    ///
    /// Returns [`KeyError::InvalidPublicKey`] when the encoding is malformed.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyError> {
        <XWingPublic as Deserializable>::from_bytes(bytes)
            .map(Self)
            .map_err(|_| KeyError::InvalidPublicKey)
    }

    /// Encodes the public key.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }

    pub(crate) fn inner(&self) -> &XWingPublic {
        &self.0
    }
}

/// An XWing (`MLKEM768-X25519`) private key.
///
/// The inner key is opaque and never rendered. It is derived deterministically
/// from a 32-byte seed so recovery shares can reproduce it.
pub struct XWingPrivateKey(XWingPrivate);

impl XWingPrivateKey {
    /// Derives the Keep recovery keypair from the root seed.
    ///
    /// `pk_recovery` is public, so recovery is computationally secure, not
    /// information-theoretic: an unbounded adversary can test candidate seeds
    /// against the public key. See `CONTEXT.md`.
    #[must_use]
    pub fn from_root_seed(seed: &RootSeed) -> Self {
        Self::from_seed_bytes(seed.expose_secret())
    }

    /// Derives an XWing keypair from a raw 32-byte KEM seed.
    ///
    /// Crate-private: callers must use a typed secret rather than passing an
    /// ad-hoc byte array through the public API.
    #[must_use]
    pub(crate) fn from_seed_bytes(seed: &[u8; 32]) -> Self {
        let (private, _public) = <XWing as Kem>::derive_keypair(seed);
        Self(private)
    }

    /// Returns the matching public key.
    #[must_use]
    pub fn public_key(&self) -> XWingPublicKey {
        XWingPublicKey(<XWing as Kem>::sk_to_pk(&self.0))
    }

    pub(crate) fn inner(&self) -> &XWingPrivate {
        &self.0
    }
}

impl fmt::Debug for XWingPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("XWingPrivateKey([REDACTED])")
    }
}

impl fmt::Display for XWingPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

// The inner XWing decapsulation key implements `ZeroizeOnDrop`; hpke enables
// the `zeroize` feature on `x-wing`.
impl ZeroizeOnDrop for XWingPrivateKey {}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::{Zeroize, ZeroizeOnDrop};

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn secret_newtypes_redact_debug_and_display() {
        let root = RootSeed::from_bytes([0xAB; 32]);
        let epoch = EpochKey::from_bytes([0xCD; 32]);
        let dek = ObjectDek::from_bytes([0xEF; 32]);

        assert_eq!(format!("{root:?}"), "RootSeed([REDACTED])");
        assert_eq!(format!("{root}"), "[REDACTED]");
        assert_eq!(format!("{epoch:?}"), "EpochKey([REDACTED])");
        assert_eq!(format!("{epoch}"), "[REDACTED]");
        assert_eq!(format!("{dek:?}"), "ObjectDek([REDACTED])");
        assert_eq!(format!("{dek}"), "[REDACTED]");

        for (rendered, secret) in [
            (format!("{root:?}"), [0xABu8; 32]),
            (format!("{epoch:?}"), [0xCDu8; 32]),
            (format!("{dek:?}"), [0xEFu8; 32]),
        ] {
            assert!(!rendered.contains(&hex::encode(secret)), "{rendered}");
        }
    }

    #[test]
    fn secret_newtypes_implement_zeroize_on_drop() {
        assert_zeroize_on_drop::<RootSeed>();
        assert_zeroize_on_drop::<EpochKey>();
        assert_zeroize_on_drop::<ObjectDek>();
        assert_zeroize_on_drop::<XWingPrivateKey>();
    }

    #[test]
    fn explicit_zeroize_clears_backing_memory() {
        let mut root = RootSeed::from_bytes([0xAB; 32]);
        let mut epoch = EpochKey::from_bytes([0xCD; 32]);
        let mut dek = ObjectDek::from_bytes([0xEF; 32]);

        root.zeroize();
        epoch.zeroize();
        dek.zeroize();

        assert_eq!(root.expose_secret(), &[0u8; 32]);
        assert_eq!(epoch.expose_secret(), &[0u8; 32]);
        assert_eq!(dek.expose_secret(), &[0u8; 32]);
    }

    #[test]
    fn xwing_private_key_redacts_debug_and_display() {
        let key = XWingPrivateKey::from_seed_bytes(&[7u8; 32]);

        assert_eq!(format!("{key:?}"), "XWingPrivateKey([REDACTED])");
        assert_eq!(format!("{key}"), "[REDACTED]");
        assert!(!format!("{key:?}").contains(&hex::encode([7u8; 32])));
    }

    #[test]
    fn xwing_public_key_roundtrips() {
        let key = XWingPrivateKey::from_seed_bytes(&[7u8; 32]);
        let public = key.public_key();
        let encoded = public.to_bytes();

        assert_eq!(encoded.len(), XWING_PUBLIC_KEY_LEN);
        let decoded = XWingPublicKey::from_bytes(&encoded).expect("valid public key");
        assert_eq!(decoded, public);
    }

    #[test]
    fn xwing_public_key_rejects_bad_length() {
        assert!(matches!(
            XWingPublicKey::from_bytes(&[0u8; 32]),
            Err(KeyError::InvalidPublicKey)
        ));
    }

    #[test]
    fn from_slice_accepts_only_thirty_two_bytes() {
        let bytes = [0x5A; 32];

        let secret = ObjectDek::from_slice(&bytes).expect("32 bytes");
        assert_eq!(secret.expose_secret(), &bytes);

        assert!(ObjectDek::from_slice(&bytes[..31]).is_none());
        assert!(ObjectDek::from_slice(&[]).is_none());

        let mut longer = bytes.to_vec();
        longer.push(0);
        assert!(ObjectDek::from_slice(&longer).is_none());
    }
}
