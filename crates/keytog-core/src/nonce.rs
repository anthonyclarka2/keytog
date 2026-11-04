//! Uniform 24-byte nonces for `tck-frame/v1`.
//!
//! Nonces are plain CSPRNG output. An earlier design rejection-sampled the
//! first byte into `0x01..=0x1E` to avoid `file-type` magic bytes. That left
//! every keytog blob with a recognisable first byte, which breaks SPEC P4
//! ("indistinguishable from random"), and it did not stop sniffing: `file-type`
//! also matches MPEG-TS sync bytes at offsets 4 and 196, about once per 65,536
//! random blobs. Mismatches are handled at upload instead. The storage adapter
//! must use the `mimeType` that `uploadBlob` returns, and re-seal the chunk
//! with a fresh nonce when it is not `application/octet-stream`.

use hpke::rand_core::CryptoRng;

/// Length of a `tck-frame/v1` nonce.
pub const NONCE_LEN: usize = 24;

/// Errors from nonce generation.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NonceError {
    /// The operating system CSPRNG failed.
    #[error("nonce generation failed")]
    Entropy,
}

/// Generates a 24-byte nonce from the OS CSPRNG.
///
/// # Errors
///
/// Returns [`NonceError::Entropy`] when the operating system CSPRNG fails.
pub fn generate_nonce() -> Result<[u8; NONCE_LEN], NonceError> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| NonceError::Entropy)?;
    Ok(nonce)
}

/// Generates a 24-byte nonce from an explicit RNG.
///
/// Crate-private: a caller-chosen RNG can repeat nonces under one DEK. Public
/// sealing uses [`generate_nonce`] and the OS CSPRNG.
pub(crate) fn generate_nonce_with_rng(rng: &mut impl CryptoRng) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut nonce);
    nonce
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_chacha::rand_core::SeedableRng;
    use std::collections::HashSet;

    #[test]
    fn ten_thousand_nonces_are_unique() {
        let mut seen = HashSet::with_capacity(10_000);

        for _ in 0..10_000 {
            let nonce = generate_nonce().expect("OS CSPRNG");
            assert!(
                seen.insert(nonce),
                "duplicate nonce: {}",
                hex::encode(nonce)
            );
        }
    }

    #[test]
    fn first_byte_is_not_restricted_to_the_low_range() {
        let mut first_bytes = [false; 256];

        for _ in 0..10_000 {
            first_bytes[usize::from(generate_nonce().expect("OS CSPRNG")[0])] = true;
        }

        assert!(
            first_bytes[0x1F..].iter().any(|&seen| seen),
            "no nonce started above 0x1E; a first-byte fingerprint is back"
        );
    }

    #[test]
    fn deterministic_rng_path_yields_distinct_nonces() {
        let mut rng = ChaCha20Rng::from_seed([0x33; 32]);
        let first = generate_nonce_with_rng(&mut rng);
        let second = generate_nonce_with_rng(&mut rng);

        assert_ne!(first, second);
    }
}
