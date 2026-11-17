//! Castle symmetric wrapping over `XChaCha20Poly1305`.
//!
//! `castleEpochLink` wraps the previous epoch key under the new epoch key.
//! `citem.wrappedDek` wraps an object DEK under the creation-epoch key. Both use
//! the same 72-byte wire shape and a caller-supplied, type-specific AAD.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::castle::CastleError;
use crate::keys::{EpochKey, ObjectDek};
use crate::nonce::NONCE_LEN;

/// Length of a wrapped 32-byte key: nonce, ciphertext, and tag.
pub const WRAPPED_KEY_LEN: usize = NONCE_LEN + 32 + 16;

/// Wraps `previous_key` under `new_key` with a fresh nonce.
///
/// # Errors
///
/// Returns [`CastleError::Entropy`] when the OS CSPRNG fails or
/// [`CastleError::Authentication`] when the AEAD fails.
pub fn wrap_previous_epoch(
    new_key: &EpochKey,
    previous_key: &EpochKey,
    aad: &[u8],
) -> Result<[u8; WRAPPED_KEY_LEN], CastleError> {
    wrap_secret(new_key, previous_key.expose_secret(), aad)
}

/// Unwraps a previous epoch key under `new_key`.
///
/// The caller must verify the enclosing `castleEpochLink` signature before
/// calling this function.
///
/// # Errors
///
/// Returns [`CastleError::InvalidEnvelope`] for a non-72-byte value or
/// [`CastleError::Authentication`] when the AEAD fails.
pub fn unwrap_previous_epoch(
    new_key: &EpochKey,
    wrapped: &[u8],
    aad: &[u8],
    previous_epoch: u64,
) -> Result<EpochKey, CastleError> {
    Ok(EpochKey::from_bytes(
        previous_epoch,
        unwrap_secret(new_key, wrapped, aad)?,
    ))
}

/// Wraps an object DEK under a Castle epoch key with a fresh nonce.
///
/// The caller must pass the `CastleDekAad` for the object's creation epoch and
/// object identifier.
///
/// # Errors
///
/// Returns [`CastleError::Entropy`] when the OS CSPRNG fails or
/// [`CastleError::Authentication`] when the AEAD fails.
pub fn wrap_dek(
    epoch_key: &EpochKey,
    dek: &ObjectDek,
    aad: &[u8],
) -> Result<[u8; WRAPPED_KEY_LEN], CastleError> {
    wrap_secret(epoch_key, dek.expose_secret(), aad)
}

/// Unwraps an object DEK under a Castle epoch key.
///
/// The caller must verify the enclosing `citem` signature and the AAD before
/// calling this function.
///
/// # Errors
///
/// Returns [`CastleError::InvalidEnvelope`] for a non-72-byte value or
/// [`CastleError::Authentication`] when the AEAD fails.
pub fn unwrap_dek(
    epoch_key: &EpochKey,
    wrapped: &[u8],
    aad: &[u8],
) -> Result<ObjectDek, CastleError> {
    Ok(ObjectDek::from_bytes(unwrap_secret(
        epoch_key, wrapped, aad,
    )?))
}

fn wrap_secret(
    key: &EpochKey,
    secret: &[u8; 32],
    aad: &[u8],
) -> Result<[u8; WRAPPED_KEY_LEN], CastleError> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| CastleError::Entropy)?;
    wrap_secret_with_nonce(key, secret, aad, nonce)
}

/// Wraps with an explicit nonce for deterministic tests.
#[cfg(test)]
pub(crate) fn wrap_secret_with_rng(
    key: &EpochKey,
    secret: &[u8; 32],
    aad: &[u8],
    rng: &mut impl hpke::rand_core::CryptoRng,
) -> Result<[u8; WRAPPED_KEY_LEN], CastleError> {
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut nonce);
    wrap_secret_with_nonce(key, secret, aad, nonce)
}

fn wrap_secret_with_nonce(
    key: &EpochKey,
    secret: &[u8; 32],
    aad: &[u8],
    nonce: [u8; NONCE_LEN],
) -> Result<[u8; WRAPPED_KEY_LEN], CastleError> {
    let ciphertext = cipher(key)
        .encrypt(
            &XNonce::from(nonce),
            chacha20poly1305::aead::Payload {
                msg: secret.as_slice(),
                aad,
            },
        )
        .map_err(|_| CastleError::Authentication)?;

    let mut wrapped = [0u8; WRAPPED_KEY_LEN];
    let (nonce_out, ciphertext_out) = wrapped.split_at_mut(NONCE_LEN);
    nonce_out.copy_from_slice(&nonce);
    ciphertext_out.copy_from_slice(&ciphertext);
    Ok(wrapped)
}

fn unwrap_secret(key: &EpochKey, wrapped: &[u8], aad: &[u8]) -> Result<[u8; 32], CastleError> {
    if wrapped.len() != WRAPPED_KEY_LEN {
        return Err(CastleError::InvalidEnvelope);
    }
    let (nonce, ciphertext) = wrapped.split_at(NONCE_LEN);
    let nonce: &[u8; NONCE_LEN] = nonce.try_into().map_err(|_| CastleError::InvalidEnvelope)?;
    let plaintext = Zeroizing::new(
        cipher(key)
            .decrypt(
                &XNonce::from(*nonce),
                chacha20poly1305::aead::Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| CastleError::Authentication)?,
    );
    plaintext
        .as_slice()
        .try_into()
        .map_err(|_| CastleError::Authentication)
}

fn cipher(key: &EpochKey) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(&Key::from(*key.expose_secret()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_chacha::rand_core::SeedableRng;

    const AAD: &[u8] = b"keytog/v1/castle/epoch-link-test";

    fn key(epoch: u64, byte: u8) -> EpochKey {
        EpochKey::from_bytes(epoch, [byte; 32])
    }

    fn dek(byte: u8) -> ObjectDek {
        ObjectDek::from_bytes([byte; 32])
    }

    #[test]
    fn round_trips_and_has_the_fixed_wire_length() {
        let wrapped = wrap_previous_epoch(&key(2, 2), &key(1, 1), AAD).expect("wrap");
        assert_eq!(wrapped.len(), WRAPPED_KEY_LEN);
        assert_eq!(
            unwrap_previous_epoch(&key(2, 2), &wrapped, AAD, 1)
                .expect("unwrap")
                .expose_secret(),
            &[1u8; 32]
        );
    }

    #[test]
    fn wrong_key_and_aad_are_rejected() {
        let wrapped = wrap_previous_epoch(&key(2, 2), &key(1, 1), AAD).expect("wrap");
        assert!(matches!(
            unwrap_previous_epoch(&key(3, 3), &wrapped, AAD, 1),
            Err(CastleError::Authentication)
        ));
        assert!(matches!(
            unwrap_previous_epoch(&key(2, 2), &wrapped, b"other", 1),
            Err(CastleError::Authentication)
        ));
    }

    #[test]
    fn fresh_nonces_change_the_wrapping() {
        let first = wrap_previous_epoch(&key(2, 2), &key(1, 1), AAD).expect("wrap");
        let second = wrap_previous_epoch(&key(2, 2), &key(1, 1), AAD).expect("wrap");
        assert_ne!(first, second);
        assert_ne!(first[..NONCE_LEN], second[..NONCE_LEN]);
    }

    #[test]
    fn wrong_lengths_are_rejected() {
        assert!(matches!(
            unwrap_previous_epoch(&key(2, 2), &[0u8; WRAPPED_KEY_LEN - 1], AAD, 1),
            Err(CastleError::InvalidEnvelope)
        ));
    }

    #[test]
    fn object_dek_wrap_round_trips_and_is_domain_separated() {
        let wrapped = wrap_dek(&key(2, 2), &dek(7), AAD).expect("wrap");
        assert_eq!(
            unwrap_dek(&key(2, 2), &wrapped, AAD)
                .expect("unwrap")
                .expose_secret(),
            &[7u8; 32]
        );
        assert!(matches!(
            unwrap_previous_epoch(&key(2, 2), &wrapped, AAD, 1),
            Ok(opened) if opened.expose_secret() == &[7u8; 32]
        ));
        assert!(matches!(
            unwrap_dek(&key(2, 2), &wrapped, b"other"),
            Err(CastleError::Authentication)
        ));
    }

    #[test]
    fn seeded_dek_wrap_is_frozen() {
        let mut rng = ChaCha20Rng::from_seed([9u8; 32]);
        let wrapped =
            wrap_secret_with_rng(&key(2, 2), dek(7).expose_secret(), AAD, &mut rng).expect("wrap");
        assert_eq!(
            hex::encode(wrapped),
            "f2a76980dfc7a4924b326a129e9e7c7ee381ff8caa2e4fd1b99287ddde29584bebe36cf846ec287fea5eee5495655442b096f097ea133ec62b1f03b253e2eef213b41ab599b10dd1"
        );
    }
}
