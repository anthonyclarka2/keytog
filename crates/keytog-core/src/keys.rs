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
    /// A secret is not exactly 32 bytes.
    #[error("secret must be 32 bytes")]
    InvalidLength,
    /// The operating-system CSPRNG failed.
    #[error("operating-system entropy is unavailable")]
    Entropy,
}

macro_rules! secret32_newtype {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Zeroize, ZeroizeOnDrop)]
        pub struct $name(Zeroizing<[u8; 32]>);

        impl $name {
            /// Copies a secret from a slice.
            ///
            /// # Errors
            ///
            /// Returns [`KeyError::InvalidLength`] unless the slice is exactly
            /// 32 bytes.
            #[must_use]
            pub fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(Zeroizing::new(bytes))
            }

            /// Generates a new secret from the operating system CSPRNG.
            ///
            /// The bytes are written straight into the zeroizing buffer, so the
            /// secret never sits in an unprotected local.
            ///
            /// # Errors
            ///
            /// Returns [`KeyError::Entropy`] when the operating system CSPRNG
            /// fails.
            pub fn generate() -> Result<Self, KeyError> {
                let mut secret = Self(Zeroizing::new([0u8; 32]));
                getrandom::fill(secret.0.as_mut_slice()).map_err(|_| KeyError::Entropy)?;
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

            /// Returns whether the secret material is all zero.
            ///
            /// Generators draw from the OS CSPRNG without rejecting a zero
            /// draw; callers that require usable key material check this.
            #[must_use]
            pub fn is_zero(&self) -> bool {
                self.0.iter().all(|byte| *byte == 0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}([REDACTED])", stringify!($name))
            }
        }

        impl TryFrom<&[u8]> for $name {
            type Error = KeyError;

            fn try_from(bytes: &[u8]) -> Result<Self, KeyError> {
                let bytes: &[u8; 32] = bytes.try_into().map_err(|_| KeyError::InvalidLength)?;
                Ok(Self::from_bytes(*bytes))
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

/// A zone epoch key bound to the epoch it belongs to.
///
/// The epoch binding prevents a caller from re-sealing an old item with the
/// current epoch key: `seal` and `reseal` reject a key whose epoch does not
/// match the item's creation epoch.
pub struct EpochKey {
    epoch: u64,
    key: Zeroizing<[u8; 32]>,
}

impl EpochKey {
    /// Copies a secret from a slice and binds it to `epoch`.
    #[must_use]
    pub fn from_bytes(epoch: u64, bytes: [u8; 32]) -> Self {
        Self {
            epoch,
            key: Zeroizing::new(bytes),
        }
    }

    /// Generates a new secret from the operating system CSPRNG for `epoch`.
    ///
    /// # Errors
    ///
    /// Returns [`KeyError::Entropy`] when the operating system CSPRNG fails.
    pub fn generate(epoch: u64) -> Result<Self, KeyError> {
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::fill(key.as_mut_slice()).map_err(|_| KeyError::Entropy)?;
        Ok(Self { epoch, key })
    }

    /// Returns the epoch this key belongs to.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Returns whether the key material is all zero.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.key.iter().all(|byte| *byte == 0)
    }

    /// Borrows the secret bytes.
    ///
    /// Callers must not copy, log, or persist these bytes without an explicit
    /// cryptographic purpose.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.key
    }
}

impl fmt::Debug for EpochKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EpochKey([REDACTED])")
    }
}

impl Zeroize for EpochKey {
    fn zeroize(&mut self) {
        self.key.zeroize();
        self.epoch = 0;
    }
}

impl ZeroizeOnDrop for EpochKey {}

impl fmt::Display for EpochKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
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
    /// Encodes the public key.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; XWING_PUBLIC_KEY_LEN] {
        let mut encoded = [0u8; XWING_PUBLIC_KEY_LEN];
        self.0.write_exact(&mut encoded);
        encoded
    }

    pub(crate) fn inner(&self) -> &XWingPublic {
        &self.0
    }
}

impl TryFrom<&[u8]> for XWingPublicKey {
    type Error = KeyError;

    fn try_from(bytes: &[u8]) -> Result<Self, KeyError> {
        <XWingPublic as Deserializable>::from_bytes(bytes)
            .map(Self)
            .map_err(|_| KeyError::InvalidPublicKey)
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
        let epoch = EpochKey::from_bytes(1, [0xCD; 32]);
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
        let mut epoch = EpochKey::from_bytes(1, [0xCD; 32]);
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
        let decoded = XWingPublicKey::try_from(encoded.as_slice()).expect("valid public key");
        assert_eq!(decoded, public);
    }

    #[test]
    fn xwing_public_key_rejects_bad_length() {
        assert!(matches!(
            XWingPublicKey::try_from([0u8; 32].as_slice()),
            Err(KeyError::InvalidPublicKey)
        ));
    }

    #[test]
    fn try_from_accepts_only_thirty_two_bytes() {
        let bytes = [0x5A; 32];

        let secret = ObjectDek::try_from(bytes.as_slice()).expect("32 bytes");
        assert_eq!(secret.expose_secret(), &bytes);

        assert!(matches!(
            ObjectDek::try_from(&bytes[..31]),
            Err(KeyError::InvalidLength)
        ));
        assert!(matches!(
            ObjectDek::try_from(&[][..]),
            Err(KeyError::InvalidLength)
        ));

        let mut longer = bytes.to_vec();
        longer.push(0);
        assert!(matches!(
            ObjectDek::try_from(longer.as_slice()),
            Err(KeyError::InvalidLength)
        ));
    }
}
