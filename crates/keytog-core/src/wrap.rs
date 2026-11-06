//! XWing HPKE key wrapping for Keep and Castle envelopes.
//!
//! Every envelope uses `XWing` (`MLKEM768-X25519`) as the KEM,
//! `HkdfSha256` as the KDF, and `ChaCha20Poly1305` as the AEAD. The `info`
//! string is a fixed domain separator; contextual binding belongs in the AAD.
//!
//! # Security
//!
//! These functions use HPKE Base mode. Base mode does not authenticate the
//! sender: anyone who knows the recipient public key can create an envelope
//! that [`open_key`] accepts. Castle/Keep must verify a signature over the
//! envelope before opening it (ROADMAP Phase 3).

use hpke::{
    Deserializable, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    kem::Kem, kem::XWing, rand_core::CryptoRng, setup_receiver, setup_sender_with_rng,
};
use zeroize::Zeroizing;

use crate::entropy::{ByteSource, Entropy, OsEntropy};
use crate::keys::{ObjectDek, XWingPrivateKey, XWingPublicKey};

/// Domain separator for key-wrap envelopes.
const KEY_WRAP_INFO: &[u8] = b"keytog/v1/key-wrap";

/// Length of an XWing encapsulated key in bytes.
pub const XWING_ENCAPSULATED_KEY_LEN: usize = 1120;

/// Length of a wrapped 32-byte DEK plus the 16-byte AEAD tag.
pub const KEY_WRAP_CIPHERTEXT_LEN: usize = 48;

/// Errors from key wrapping and unwrapping.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WrapError {
    /// The envelope could not be sealed.
    #[error("key envelope sealing failed")]
    Seal,
    /// The envelope could not be opened.
    #[error("key envelope opening failed")]
    Open,
    /// The encapsulated key is malformed or has the wrong length.
    #[error("invalid key envelope")]
    InvalidEnvelope,
    /// The operating-system CSPRNG failed.
    #[error("operating-system entropy is unavailable")]
    Entropy,
}

/// An XWing HPKE envelope containing a wrapped 32-byte object DEK.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEnvelope {
    encapsulated_key: [u8; XWING_ENCAPSULATED_KEY_LEN],
    ciphertext: [u8; KEY_WRAP_CIPHERTEXT_LEN],
}

impl KeyEnvelope {
    /// Builds an envelope from fixed-size encoded fields.
    #[must_use]
    pub fn from_parts(
        encapsulated_key: [u8; XWING_ENCAPSULATED_KEY_LEN],
        ciphertext: [u8; KEY_WRAP_CIPHERTEXT_LEN],
    ) -> Self {
        Self {
            encapsulated_key,
            ciphertext,
        }
    }

    /// Returns the encoded XWing encapsulated key.
    #[must_use]
    pub fn encapsulated_key(&self) -> &[u8; XWING_ENCAPSULATED_KEY_LEN] {
        &self.encapsulated_key
    }

    /// Returns the AEAD ciphertext and tag.
    #[must_use]
    pub fn ciphertext(&self) -> &[u8; KEY_WRAP_CIPHERTEXT_LEN] {
        &self.ciphertext
    }
}

/// Seals a 32-byte object DEK to an XWing public key using the OS CSPRNG.
///
/// # Security
///
/// HPKE Base mode does not authenticate the sender. A recipient must verify a
/// signature over the envelope before accepting the DEK.
///
/// # Errors
///
/// Returns [`WrapError::Entropy`] when the OS CSPRNG fails, or
/// [`WrapError::Seal`] when the HPKE context or AEAD sealing fails.
pub fn seal_key(
    recipient: &XWingPublicKey,
    dek: &ObjectDek,
    aad: &[u8],
) -> Result<KeyEnvelope, WrapError> {
    seal_key_with_entropy(recipient, dek, aad, OsEntropy::os())
}

fn seal_key_with_entropy<S>(
    recipient: &XWingPublicKey,
    dek: &ObjectDek,
    aad: &[u8],
    entropy: Entropy<S>,
) -> Result<KeyEnvelope, WrapError>
where
    S: ByteSource,
{
    entropy.run(
        |entropy| seal_key_with_rng(recipient, dek, aad, entropy),
        WrapError::Entropy,
    )
}

/// Seals a 32-byte object DEK with an explicit RNG.
///
/// Crate-private: a predictable RNG would make the HPKE ephemeral key, and so
/// the shared secret, predictable.
///
/// # Errors
///
/// Returns [`WrapError::Seal`] when the HPKE context or AEAD sealing fails.
pub(crate) fn seal_key_with_rng(
    recipient: &XWingPublicKey,
    dek: &ObjectDek,
    aad: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<KeyEnvelope, WrapError> {
    let (encapsulated_key, mut sender) =
        setup_sender_with_rng::<ChaCha20Poly1305, HkdfSha256, XWing>(
            &OpModeS::Base,
            recipient.inner(),
            KEY_WRAP_INFO,
            rng,
        )
        .map_err(|_| WrapError::Seal)?;

    let ciphertext: [u8; KEY_WRAP_CIPHERTEXT_LEN] = sender
        .seal(dek.expose_secret(), aad)
        .map_err(|_| WrapError::Seal)?
        .try_into()
        .map_err(|_| WrapError::Seal)?;

    let mut key_bytes = [0u8; XWING_ENCAPSULATED_KEY_LEN];
    encapsulated_key.write_exact(&mut key_bytes);

    Ok(KeyEnvelope {
        encapsulated_key: key_bytes,
        ciphertext,
    })
}

/// Opens a wrapped object DEK with an XWing private key.
///
/// # Security
///
/// HPKE Base mode does not authenticate the sender. Verify a signature over the
/// envelope before treating the returned DEK as an authorized key grant.
///
/// # Errors
///
/// Returns [`WrapError::InvalidEnvelope`] when the encapsulated key is
/// malformed, or [`WrapError::Open`] when the HPKE context or AEAD opening
/// fails.
pub fn open_key(
    recipient: &XWingPrivateKey,
    envelope: &KeyEnvelope,
    aad: &[u8],
) -> Result<ObjectDek, WrapError> {
    let encapsulated_key = <XWing as Kem>::EncappedKey::from_bytes(&envelope.encapsulated_key)
        .map_err(|_| WrapError::InvalidEnvelope)?;

    let mut receiver = setup_receiver::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeR::Base,
        recipient.inner(),
        &encapsulated_key,
        KEY_WRAP_INFO,
    )
    .map_err(|_| WrapError::Open)?;

    let plaintext = Zeroizing::new(
        receiver
            .open(&envelope.ciphertext, aad)
            .map_err(|_| WrapError::Open)?,
    );

    ObjectDek::try_from(plaintext.as_slice()).map_err(|_| WrapError::Open)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entropy::unavailable;
    use rand_chacha::ChaCha20Rng;
    use rand_chacha::rand_core::SeedableRng;

    const AAD: &[u8] = b"keytog/test/context";

    fn private_key() -> XWingPrivateKey {
        XWingPrivateKey::from_seed_bytes(&[7u8; 32])
    }

    fn dek() -> ObjectDek {
        ObjectDek::from_bytes([0x42; 32])
    }

    fn rng() -> ChaCha20Rng {
        ChaCha20Rng::from_seed([9u8; 32])
    }

    #[test]
    fn seal_open_roundtrip() {
        let key = private_key();
        let envelope = seal_key_with_rng(&key.public_key(), &dek(), AAD, &mut rng()).expect("seal");

        assert_eq!(
            envelope.encapsulated_key().len(),
            XWING_ENCAPSULATED_KEY_LEN
        );
        assert_eq!(envelope.ciphertext().len(), KEY_WRAP_CIPHERTEXT_LEN);

        let opened = open_key(&key, &envelope, AAD).expect("open");
        assert_eq!(opened.expose_secret(), dek().expose_secret());
    }

    #[test]
    fn deterministic_seal_is_reproducible() {
        let key = private_key();
        let first = seal_key_with_rng(&key.public_key(), &dek(), AAD, &mut rng()).expect("seal");
        let second = seal_key_with_rng(&key.public_key(), &dek(), AAD, &mut rng()).expect("seal");

        assert_eq!(first, second);
    }

    #[test]
    fn modified_aad_is_rejected() {
        let key = private_key();
        let envelope = seal_key_with_rng(&key.public_key(), &dek(), AAD, &mut rng()).expect("seal");

        assert!(matches!(
            open_key(&key, &envelope, b"keytog/test/other"),
            Err(WrapError::Open)
        ));
    }

    #[test]
    fn modified_ciphertext_is_rejected() {
        let key = private_key();
        let envelope = seal_key_with_rng(&key.public_key(), &dek(), AAD, &mut rng()).expect("seal");

        let mut ciphertext = envelope.ciphertext().to_vec();
        ciphertext[0] ^= 0x01;
        let tampered = KeyEnvelope::from_parts(
            *envelope.encapsulated_key(),
            ciphertext.try_into().expect("48-byte ciphertext"),
        );

        assert!(matches!(
            open_key(&key, &tampered, AAD),
            Err(WrapError::Open)
        ));
    }

    #[test]
    fn modified_encapsulated_key_is_rejected() {
        let key = private_key();
        let envelope = seal_key_with_rng(&key.public_key(), &dek(), AAD, &mut rng()).expect("seal");

        let mut encapsulated_key = *envelope.encapsulated_key();
        encapsulated_key[0] ^= 0x01;
        let tampered = KeyEnvelope::from_parts(encapsulated_key, *envelope.ciphertext());

        assert!(matches!(
            open_key(&key, &tampered, AAD),
            Err(WrapError::Open)
        ));
    }

    #[test]
    fn wrong_recipient_key_is_rejected() {
        let key = private_key();
        let envelope = seal_key_with_rng(&key.public_key(), &dek(), AAD, &mut rng()).expect("seal");
        let other = XWingPrivateKey::from_seed_bytes(&[8u8; 32]);

        assert!(matches!(
            open_key(&other, &envelope, AAD),
            Err(WrapError::Open)
        ));
    }

    #[test]
    fn envelope_roundtrips_through_parts() {
        let key = private_key();
        let envelope = seal_key_with_rng(&key.public_key(), &dek(), AAD, &mut rng()).expect("seal");
        let rebuilt = KeyEnvelope::from_parts(*envelope.encapsulated_key(), *envelope.ciphertext());

        assert_eq!(rebuilt, envelope);
        let opened = open_key(&key, &rebuilt, AAD).expect("open rebuilt envelope");
        assert_eq!(opened.expose_secret(), dek().expose_secret());
    }

    #[test]
    fn entropy_failure_is_an_error_not_a_panic() {
        let key = private_key();
        let result =
            seal_key_with_entropy(&key.public_key(), &dek(), AAD, Entropy::new(unavailable));

        assert!(matches!(result, Err(WrapError::Entropy)));
    }

    #[test]
    fn os_entropy_seal_roundtrips() {
        let key = private_key();
        let envelope = seal_key(&key.public_key(), &dek(), AAD).expect("seal");
        let opened = open_key(&key, &envelope, AAD).expect("open");

        assert_eq!(opened.expose_secret(), dek().expose_secret());
    }
}
