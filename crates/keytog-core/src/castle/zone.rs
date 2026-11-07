//! Castle symmetric wrapping over `XChaCha20Poly1305`.
//!
//! `castleEpochLink` wraps the previous epoch key under the new epoch key.
//! Phase 4 adds the object-DEK wrap over the same 72-byte wire shape.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::castle::CastleError;
use crate::keys::EpochKey;
use crate::nonce::NONCE_LEN;

/// Length of the `wrappedPrevious` wire value: nonce, ciphertext, and tag.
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
    let cipher = cipher(new_key);
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| CastleError::Entropy)?;
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            chacha20poly1305::aead::Payload {
                msg: previous_key.expose_secret().as_slice(),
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
) -> Result<EpochKey, CastleError> {
    if wrapped.len() != WRAPPED_KEY_LEN {
        return Err(CastleError::InvalidEnvelope);
    }
    let (nonce, ciphertext) = wrapped.split_at(NONCE_LEN);
    let nonce: &[u8; NONCE_LEN] = nonce.try_into().map_err(|_| CastleError::InvalidEnvelope)?;
    let plaintext = Zeroizing::new(
        cipher(new_key)
            .decrypt(
                &XNonce::from(*nonce),
                chacha20poly1305::aead::Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| CastleError::Authentication)?,
    );
    let secret: [u8; 32] = plaintext
        .as_slice()
        .try_into()
        .map_err(|_| CastleError::Authentication)?;
    Ok(EpochKey::from_bytes(secret))
}

fn cipher(key: &EpochKey) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(&Key::from(*key.expose_secret()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const AAD: &[u8] = b"keytog/v1/castle/epoch-link-test";

    fn key(byte: u8) -> EpochKey {
        EpochKey::from_bytes([byte; 32])
    }

    #[test]
    fn round_trips_and_has_the_fixed_wire_length() {
        let wrapped = wrap_previous_epoch(&key(2), &key(1), AAD).expect("wrap");
        assert_eq!(wrapped.len(), WRAPPED_KEY_LEN);
        assert_eq!(
            unwrap_previous_epoch(&key(2), &wrapped, AAD)
                .expect("unwrap")
                .expose_secret(),
            &[1u8; 32]
        );
    }

    #[test]
    fn wrong_key_and_aad_are_rejected() {
        let wrapped = wrap_previous_epoch(&key(2), &key(1), AAD).expect("wrap");
        assert!(matches!(
            unwrap_previous_epoch(&key(3), &wrapped, AAD),
            Err(CastleError::Authentication)
        ));
        assert!(matches!(
            unwrap_previous_epoch(&key(2), &wrapped, b"other"),
            Err(CastleError::Authentication)
        ));
    }

    #[test]
    fn fresh_nonces_change_the_wrapping() {
        let first = wrap_previous_epoch(&key(2), &key(1), AAD).expect("wrap");
        let second = wrap_previous_epoch(&key(2), &key(1), AAD).expect("wrap");
        assert_ne!(first, second);
        assert_ne!(first[..NONCE_LEN], second[..NONCE_LEN]);
    }

    #[test]
    fn wrong_lengths_are_rejected() {
        assert!(matches!(
            unwrap_previous_epoch(&key(2), &[0u8; WRAPPED_KEY_LEN - 1], AAD),
            Err(CastleError::InvalidEnvelope)
        ));
    }
}
