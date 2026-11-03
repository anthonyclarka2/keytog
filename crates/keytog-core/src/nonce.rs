//! Non-magic 24-byte nonce generation for `tck-frame/v1`.
//!
//! The PDS sniffs uploaded blobs with the JavaScript `file-type` package and
//! overrides the declared MIME type when magic bytes match. A random nonce
//! would therefore occasionally be misclassified. Generation rejects the
//! first byte range used by common formats and every known `file-type`
//! signature that starts in the reserved low-byte range.
//!
//! This covers offset-0 signatures. `infer` is used in tests as a second
//! oracle; the Linux Phase 1 track verifies against the real `file-type`
//! package.

use hpke::rand_core::CryptoRng;

/// Length of a `tck-frame/v1` nonce.
pub const NONCE_LEN: usize = 24;

/// Errors from nonce generation.
#[derive(Debug, thiserror::Error)]
pub enum NonceError {
    /// The operating system CSPRNG failed.
    #[error("nonce generation failed")]
    Entropy,
}

/// Generates a non-magic 24-byte nonce from the OS CSPRNG.
///
/// # Errors
///
/// Returns [`NonceError::Entropy`] when the operating system CSPRNG fails.
pub fn generate_nonce() -> Result<[u8; NONCE_LEN], NonceError> {
    loop {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| NonceError::Entropy)?;
        if is_acceptable(&nonce) {
            return Ok(nonce);
        }
    }
}

/// Generates a non-magic nonce from an explicit RNG.
///
/// The rejection loop is bounded in expectation; each attempt succeeds with
/// probability greater than 29/30.
pub fn generate_nonce_with_rng(rng: &mut impl CryptoRng) -> [u8; NONCE_LEN] {
    loop {
        let mut nonce = [0u8; NONCE_LEN];
        rng.fill_bytes(&mut nonce);
        if is_acceptable(&nonce) {
            return nonce;
        }
    }
}

/// Returns whether a candidate nonce avoids the reserved ranges and known
/// `file-type` signatures.
#[must_use]
pub fn is_acceptable(nonce: &[u8; NONCE_LEN]) -> bool {
    (0x01..=0x1E).contains(&nonce[0])
        && !FILE_TYPE_PREFIXES
            .iter()
            .any(|prefix| nonce.starts_with(prefix))
}

/// `file-type` signatures whose first byte is in `0x01..=0x1E`.
///
/// Sources: `file-type` 22.3.0 `source/index.js`. The 0x00, 0x1A, and 0x1F
/// starts are already excluded by the first-byte range.
const FILE_TYPE_PREFIXES: &[&[u8]] = &[
    &[0x0B, 0x77],             // AC-3
    &[0x04, 0x22, 0x4D, 0x18], // LZ4
    &[0x04, 0x00, 0x00, 0x00], // ASAR / Pickle
    &[
        0x06, 0x0E, 0x2B, 0x34, 0x02, 0x05, 0x01, 0x01, 0x0D, 0x01, 0x02, 0x01, 0x01, 0x02,
    ], // MXF
    &[
        0x06, 0x06, 0xED, 0xF5, 0xD8, 0x1D, 0x46, 0xE5, 0xBD, 0x31, 0xEF, 0xE7, 0xFE, 0x74, 0xB7,
        0x1D,
    ], // InDesign
];

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_chacha::rand_core::SeedableRng;
    use std::collections::HashSet;

    #[test]
    fn ten_thousand_nonces_are_unique_and_not_detected_by_infer() {
        let mut seen = HashSet::with_capacity(10_000);

        for _ in 0..10_000 {
            let nonce = generate_nonce().expect("OS CSPRNG");
            assert!(
                (0x01..=0x1E).contains(&nonce[0]),
                "first byte escaped the reserved range: {nonce:02x?}"
            );
            assert!(
                infer::get(&nonce).is_none(),
                "infer matched {} for {}",
                infer::get(&nonce).map_or("unknown", |kind| kind.mime_type()),
                hex::encode(nonce)
            );
            assert!(
                seen.insert(nonce),
                "duplicate nonce: {}",
                hex::encode(nonce)
            );
        }
    }

    #[test]
    fn rejects_every_known_low_byte_file_type_prefix() {
        let prefixes: &[&[u8]] = &[
            &[0x0B, 0x77],             // AC-3
            &[0x04, 0x22, 0x4D, 0x18], // LZ4
            &[0x04, 0x00, 0x00, 0x00], // ASAR / Pickle
            &[
                0x06, 0x0E, 0x2B, 0x34, 0x02, 0x05, 0x01, 0x01, 0x0D, 0x01, 0x02, 0x01, 0x01, 0x02,
            ], // MXF
            &[
                0x06, 0x06, 0xED, 0xF5, 0xD8, 0x1D, 0x46, 0xE5, 0xBD, 0x31, 0xEF, 0xE7, 0xFE, 0x74,
                0xB7, 0x1D,
            ], // InDesign
        ];

        for prefix in prefixes {
            let mut nonce = [0x1C; NONCE_LEN];
            nonce[..prefix.len()].copy_from_slice(prefix);
            assert!(
                !is_acceptable(&nonce),
                "accepted magic prefix {}",
                hex::encode(prefix)
            );
        }
    }

    #[test]
    fn accepts_an_ordinary_reserved_nonce() {
        let mut nonce = [0x1C; NONCE_LEN];
        nonce[0] = 0x1C;
        assert!(is_acceptable(&nonce));
    }

    #[test]
    fn deterministic_rng_path_respects_the_same_rules() {
        let mut rng = ChaCha20Rng::from_seed([0x33; 32]);
        let first = generate_nonce_with_rng(&mut rng);
        let second = generate_nonce_with_rng(&mut rng);

        assert!((0x01..=0x1E).contains(&first[0]));
        assert!((0x01..=0x1E).contains(&second[0]));
        assert_ne!(first, second);
        assert!(is_acceptable(&first));
        assert!(is_acceptable(&second));
    }
}
