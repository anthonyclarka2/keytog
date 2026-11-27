//! Shamir secret sharing over GF(2^8) with integrity-checked shares.
//!
//! A share is 44 bytes: format version (1), threshold k (1), share count n
//! (1), set ID (4, random per split), participant ID (1), secret (32), and a
//! CRC32 over the first 40 bytes (4). The CRC32 catches transcription and
//! bitrot errors; it is not an authenticator. `combine` therefore checks the
//! reconstructed seed against the expected recovery public key, so a forged or
//! mis-transcribed share fails instead of yielding a wrong seed.

use std::fmt;

use hpke::rand_core::CryptoRng;
use vsss_rs::{DefaultShare, Gf256, IdentifierGf256, Polynomial};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::entropy::{ByteSource, Entropy, OsEntropy};
use crate::keys::{RootSeed, XWingPrivateKey, XWingPublicKey};

/// Default recovery threshold.
pub const DEFAULT_THRESHOLD: u8 = 3;

/// Default number of recovery shares.
pub const DEFAULT_SHARE_COUNT: u8 = 5;

/// Maximum supported number of shares.
pub const MAX_SHARE_COUNT: u8 = 10;

/// Share format version written by [`Share::encode`].
const FORMAT_VERSION: u8 = 1;

/// Length of the random set identifier shared by every share of one split.
const SET_ID_LEN: usize = 4;

/// Length of the secret value in a share.
const SHARE_VALUE_LEN: usize = 32;

/// Encoded share length: version (1), threshold (1), count (1), set ID (4),
/// participant ID (1), secret (32), and CRC32 (4).
pub const SHARE_ENCODED_LEN: usize = 44;

/// `vsss-rs`'s GF(2^8) share, named here so the split polynomial has an
/// explicit type. Keeping the polynomial in [`Zeroizing`] is what wipes the
/// secret-derived coefficients; the crate's `split_bytes_*` helpers allocate
/// the same polynomial on the heap but drop it without zeroizing.
type GfShare = DefaultShare<IdentifierGf256, IdentifierGf256>;

/// Errors from secret sharing and reconstruction.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ShamirError {
    /// The threshold is outside `2..=count`.
    #[error("threshold must be between 2 and the share count")]
    InvalidThreshold,
    /// The share count is outside `2..=10`.
    #[error("share count must be between 2 and 10")]
    InvalidShareCount,
    /// A share header names an impossible threshold or count.
    #[error("share header is invalid")]
    InvalidShareHeader,
    /// A participant identifier is zero, out of range, or duplicated.
    #[error("share identifier is zero, out of range, or duplicated")]
    InvalidShareId,
    /// The share format version is not supported.
    #[error("unsupported share format version")]
    UnsupportedVersion,
    /// The share checksum does not match its contents.
    #[error("share checksum mismatch")]
    CorruptShare,
    /// The encoded share has the wrong length.
    #[error("share encoding has the wrong length")]
    InvalidShareLength,
    /// No shares were supplied.
    #[error("no shares supplied")]
    NotEnoughShares,
    /// `combine` needs exactly the threshold number of shares.
    #[error("expected {required} shares, got {supplied}")]
    WrongShareCount {
        /// Threshold recorded in the shares.
        required: u8,
        /// Number of shares supplied.
        supplied: usize,
    },
    /// The shares do not all come from one split.
    #[error("shares come from different splits")]
    ShareSetMismatch,
    /// The reconstructed seed does not derive the expected recovery key.
    #[error("reconstructed seed does not match the recovery public key")]
    RecoveryKeyMismatch,
    /// The secret-sharing backend failed.
    #[error("secret sharing failed")]
    Split,
    /// The secret-reconstruction backend failed.
    #[error("secret reconstruction failed")]
    Combine,
    /// The operating-system CSPRNG failed.
    #[error("operating-system entropy is unavailable")]
    Entropy,
}

/// One recovery share. The secret bytes are redacted from `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Share {
    threshold: u8,
    count: u8,
    set_id: [u8; SET_ID_LEN],
    id: u8,
    value: Zeroizing<[u8; SHARE_VALUE_LEN]>,
}

impl Share {
    /// Returns the participant identifier.
    #[must_use]
    pub fn id(&self) -> u8 {
        self.id
    }

    /// Returns the shared set identifier.
    ///
    /// Every share from one split carries the same set ID; `combine` rejects a
    /// mixed set. This is ceremony and doctor metadata, not an authenticator.
    #[must_use]
    pub fn set_id(&self) -> [u8; 4] {
        self.set_id
    }

    /// Returns the reconstruction threshold recorded in the share.
    #[must_use]
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// Returns the total share count recorded in the share.
    #[must_use]
    pub fn count(&self) -> u8 {
        self.count
    }

    /// Encodes the share as `version || k || n || set ID || id || secret || CRC32`.
    ///
    /// The encoding contains the secret, so it is returned in a zeroizing buffer.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<[u8; SHARE_ENCODED_LEN]> {
        const BODY_LEN: usize = SHARE_ENCODED_LEN - 4;
        const VALUE_START: usize = 4 + SET_ID_LEN;

        let mut encoded = Zeroizing::new([0u8; SHARE_ENCODED_LEN]);
        encoded[0] = FORMAT_VERSION;
        encoded[1] = self.threshold;
        encoded[2] = self.count;
        encoded[3..3 + SET_ID_LEN].copy_from_slice(&self.set_id);
        encoded[3 + SET_ID_LEN] = self.id;
        encoded[VALUE_START..BODY_LEN].copy_from_slice(&*self.value);
        let checksum = crc32fast::hash(&encoded[..BODY_LEN]);
        encoded[BODY_LEN..].copy_from_slice(&checksum.to_be_bytes());
        encoded
    }

    /// Decodes and verifies a share.
    ///
    /// # Errors
    ///
    /// Returns [`ShamirError::InvalidShareLength`] for a wrong-sized encoding,
    /// [`ShamirError::CorruptShare`] when the checksum does not match,
    /// [`ShamirError::UnsupportedVersion`] for an unknown format version,
    /// [`ShamirError::InvalidShareHeader`] for an impossible threshold or count,
    /// and [`ShamirError::InvalidShareId`] for a participant identifier outside
    /// `1..=count`.
    pub fn decode(encoded: &[u8]) -> Result<Self, ShamirError> {
        const BODY_LEN: usize = SHARE_ENCODED_LEN - 4;

        let (body, checksum) = encoded
            .split_last_chunk::<4>()
            .ok_or(ShamirError::InvalidShareLength)?;
        if body.len() != BODY_LEN {
            return Err(ShamirError::InvalidShareLength);
        }
        if crc32fast::hash(body) != u32::from_be_bytes(*checksum) {
            return Err(ShamirError::CorruptShare);
        }

        let (version, rest) = body
            .split_first_chunk::<1>()
            .ok_or(ShamirError::InvalidShareLength)?;
        let (threshold, rest) = rest
            .split_first_chunk::<1>()
            .ok_or(ShamirError::InvalidShareLength)?;
        let (count, rest) = rest
            .split_first_chunk::<1>()
            .ok_or(ShamirError::InvalidShareLength)?;
        let (set_id, rest) = rest
            .split_first_chunk::<SET_ID_LEN>()
            .ok_or(ShamirError::InvalidShareLength)?;
        let (id, rest) = rest
            .split_first_chunk::<1>()
            .ok_or(ShamirError::InvalidShareLength)?;
        let (value, rest) = rest
            .split_first_chunk::<SHARE_VALUE_LEN>()
            .ok_or(ShamirError::InvalidShareLength)?;
        if !rest.is_empty() {
            return Err(ShamirError::InvalidShareLength);
        }

        if version[0] != FORMAT_VERSION {
            return Err(ShamirError::UnsupportedVersion);
        }

        let threshold = threshold[0];
        let count = count[0];
        validate_parameters(threshold, count).map_err(|_| ShamirError::InvalidShareHeader)?;

        let id = id[0];
        if id == 0 || id > count {
            return Err(ShamirError::InvalidShareId);
        }

        Ok(Self {
            threshold,
            count,
            set_id: *set_id,
            id,
            value: Zeroizing::new(*value),
        })
    }

    fn to_vsss_share(&self) -> Vec<u8> {
        let mut raw = Vec::with_capacity(1 + SHARE_VALUE_LEN);
        raw.push(self.id);
        raw.extend_from_slice(&*self.value);
        raw
    }

    #[cfg(test)]
    fn value(&self) -> &[u8; 32] {
        &self.value
    }
}

impl fmt::Debug for Share {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Share")
            .field("threshold", &self.threshold)
            .field("count", &self.count)
            .field("set_id", &self.set_id)
            .field("id", &self.id)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

impl TryFrom<&[u8]> for Share {
    type Error = ShamirError;

    fn try_from(encoded: &[u8]) -> Result<Self, ShamirError> {
        Self::decode(encoded)
    }
}

/// Splits a root seed into `count` shares using the OS CSPRNG.
///
/// # Errors
///
/// Returns [`ShamirError::InvalidShareCount`] or
/// [`ShamirError::InvalidThreshold`] for invalid parameters,
/// [`ShamirError::Entropy`] when the OS CSPRNG fails, or
/// [`ShamirError::Split`] when the backend fails.
///
/// # Examples
///
/// ```
/// use keytog_core::keys::RootSeed;
/// use keytog_core::shamir::{combine, recovery_public_key, split};
///
/// let seed = RootSeed::from_bytes([7u8; 32]);
/// let public = recovery_public_key(&seed);
/// let shares = split(&seed, 3, 5)?;
/// let recovered = combine(&shares[..3], &public)?;
/// assert_eq!(recovered.expose_secret(), seed.expose_secret());
/// # Ok::<(), keytog_core::shamir::ShamirError>(())
/// ```
pub fn split(secret: &RootSeed, threshold: u8, count: u8) -> Result<Vec<Share>, ShamirError> {
    split_with_entropy(secret, threshold, count, OsEntropy::os())
}

fn split_with_entropy<S>(
    secret: &RootSeed,
    threshold: u8,
    count: u8,
    entropy: Entropy<S>,
) -> Result<Vec<Share>, ShamirError>
where
    S: ByteSource,
{
    entropy.run(
        |entropy| split_with_rng(secret, threshold, count, entropy),
        ShamirError::Entropy,
    )
}

/// Splits a root seed with an explicit RNG.
///
/// Crate-private: a predictable RNG would let the shares reveal the seed.
///
/// # Errors
///
/// Returns [`ShamirError::InvalidShareCount`] or
/// [`ShamirError::InvalidThreshold`] for invalid parameters, or
/// [`ShamirError::Split`] when the backend fails.
pub(crate) fn split_with_rng(
    secret: &RootSeed,
    threshold: u8,
    count: u8,
    rng: &mut impl CryptoRng,
) -> Result<Vec<Share>, ShamirError> {
    validate_parameters(threshold, count)?;

    let mut set_id = [0u8; SET_ID_LEN];
    rng.fill_bytes(&mut set_id);

    // Use the backend's polynomial evaluation directly instead of
    // `Gf256::split_bytes_with_participant_ids_iter`, which allocates the
    // secret-bearing polynomial and drops it without zeroizing. The algorithm
    // and RNG draw order are identical to the crate helper.
    //
    // Each share is written straight into its zeroizing value buffer. An
    // intermediate buffer grown with `Vec::push` reallocates and frees blocks
    // that still hold share bytes, and those blocks are never wiped.
    let mut shares: Vec<Share> = (1..=count)
        .map(|id| Share {
            threshold,
            count,
            set_id,
            id,
            value: Zeroizing::new([0u8; SHARE_VALUE_LEN]),
        })
        .collect();

    let mut polynomial = Zeroizing::new(<Vec<GfShare> as Polynomial<GfShare>>::create(
        usize::from(threshold),
    ));
    for (index, byte) in secret.expose_secret().iter().enumerate() {
        polynomial
            .fill(
                &IdentifierGf256(Gf256(*byte)),
                &mut *rng,
                usize::from(threshold),
            )
            .map_err(|_| ShamirError::Split)?;

        for share in &mut shares {
            let mut value = Zeroizing::new(IdentifierGf256::default());
            polynomial.evaluate_in_place(
                &IdentifierGf256(Gf256(share.id)),
                usize::from(threshold),
                &mut *value,
            );
            share.value[index] = value.0.0;
        }
    }

    Ok(shares)
}

/// Reconstructs a root seed from exactly the threshold number of shares of one
/// split, then checks it against the expected recovery public key.
///
/// The threshold and share count come from the shares. A forged, corrupted, or
/// mis-transcribed share fails with [`ShamirError::RecoveryKeyMismatch`]; the
/// function never returns a seed that derives a different key.
///
/// # Errors
///
/// Returns [`ShamirError::NotEnoughShares`] for an empty slice,
/// [`ShamirError::WrongShareCount`] unless exactly the threshold number of
/// shares is supplied, [`ShamirError::ShareSetMismatch`] when shares come from
/// different splits, [`ShamirError::InvalidShareId`] for a duplicated
/// identifier, [`ShamirError::Combine`] when interpolation fails, and
/// [`ShamirError::RecoveryKeyMismatch`] when the seed derives another key.
pub fn combine(shares: &[Share], expected: &XWingPublicKey) -> Result<RootSeed, ShamirError> {
    let Some(first) = shares.first() else {
        return Err(ShamirError::NotEnoughShares);
    };
    let required = first.threshold;
    if shares.len() != usize::from(required) {
        return Err(ShamirError::WrongShareCount {
            required,
            supplied: shares.len(),
        });
    }

    let mut seen = [false; 256];
    let mut raw = Zeroizing::new(Vec::with_capacity(shares.len()));
    for share in shares {
        if share.threshold != first.threshold
            || share.count != first.count
            || share.set_id != first.set_id
        {
            return Err(ShamirError::ShareSetMismatch);
        }
        if seen[usize::from(share.id)] {
            return Err(ShamirError::InvalidShareId);
        }
        seen[usize::from(share.id)] = true;
        raw.push(share.to_vsss_share());
    }

    let secret =
        Zeroizing::new(Gf256::combine_bytes(raw.as_slice()).map_err(|_| ShamirError::Combine)?);
    let seed = RootSeed::try_from(secret.as_slice()).map_err(|_| ShamirError::Combine)?;

    if recovery_public_key(&seed) != *expected {
        return Err(ShamirError::RecoveryKeyMismatch);
    }
    Ok(seed)
}

/// Derives the recovery public key for a root seed.
#[must_use]
pub fn recovery_public_key(seed: &RootSeed) -> XWingPublicKey {
    XWingPrivateKey::from_root_seed(seed).public_key()
}

fn validate_parameters(threshold: u8, count: u8) -> Result<(), ShamirError> {
    if !(2..=MAX_SHARE_COUNT).contains(&count) {
        return Err(ShamirError::InvalidShareCount);
    }
    if threshold < 2 || threshold > count {
        return Err(ShamirError::InvalidThreshold);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entropy::unavailable;
    use rand_chacha::ChaCha20Rng;
    use rand_chacha::rand_core::SeedableRng;

    fn rng() -> ChaCha20Rng {
        ChaCha20Rng::from_seed([0x11; 32])
    }

    fn seed() -> RootSeed {
        RootSeed::from_bytes([0x5A; 32])
    }

    /// Recomputes the trailing CRC32 so a tampered share still decodes.
    fn with_valid_checksum(
        mut encoded: Zeroizing<[u8; SHARE_ENCODED_LEN]>,
    ) -> Zeroizing<[u8; SHARE_ENCODED_LEN]> {
        let body_len = encoded.len() - 4;
        let checksum = crc32fast::hash(&encoded[..body_len]);
        encoded[body_len..].copy_from_slice(&checksum.to_be_bytes());
        encoded
    }

    #[test]
    fn any_three_of_five_reconstruct_the_seed() {
        let secret = seed();
        let shares = split_with_rng(&secret, 3, 5, &mut rng()).expect("split");
        assert_eq!(shares.len(), 5);
        let public = recovery_public_key(&secret);

        for first in 0..shares.len() {
            for second in (first + 1)..shares.len() {
                for third in (second + 1)..shares.len() {
                    let subset = [
                        shares[first].clone(),
                        shares[second].clone(),
                        shares[third].clone(),
                    ];
                    let recovered = combine(&subset, &public).expect("combine");
                    assert_eq!(recovered.expose_secret(), secret.expose_secret());
                }
            }
        }
    }

    #[test]
    fn reconstruction_derives_the_same_recovery_public_key() {
        let secret = seed();
        let shares = split_with_rng(&secret, 3, 5, &mut rng()).expect("split");
        let original = XWingPrivateKey::from_root_seed(&secret);

        let recovered = combine(&shares[..3], &recovery_public_key(&secret)).expect("combine");
        let rederived = XWingPrivateKey::from_root_seed(&recovered);

        assert_eq!(
            original.public_key().to_bytes(),
            rederived.public_key().to_bytes()
        );
    }

    #[test]
    fn combine_rejects_a_wrong_recovery_key() {
        let shares = split_with_rng(&seed(), 3, 5, &mut rng()).expect("split");
        let other = recovery_public_key(&RootSeed::from_bytes([0xA5; 32]));

        assert!(matches!(
            combine(&shares[..3], &other),
            Err(ShamirError::RecoveryKeyMismatch)
        ));
    }

    #[test]
    fn combine_rejects_shares_from_different_splits() {
        let secret = seed();
        let first =
            split_with_rng(&secret, 3, 5, &mut ChaCha20Rng::from_seed([0x01; 32])).expect("split");
        let second =
            split_with_rng(&secret, 3, 5, &mut ChaCha20Rng::from_seed([0x02; 32])).expect("split");
        let mixed = [first[0].clone(), first[1].clone(), second[2].clone()];

        assert!(matches!(
            combine(&mixed, &recovery_public_key(&secret)),
            Err(ShamirError::ShareSetMismatch)
        ));
    }

    #[test]
    fn combine_rejects_a_forged_share_with_a_valid_checksum() {
        let secret = seed();
        let shares = split_with_rng(&secret, 3, 5, &mut rng()).expect("split");
        let mut encoded = shares[0].encode();
        encoded[10] ^= 0x01; // inside the 32-byte secret value, bytes 8..40
        let forged =
            Share::decode(with_valid_checksum(encoded).as_slice()).expect("checksum is valid");
        let forged_set = [forged, shares[1].clone(), shares[2].clone()];

        assert!(matches!(
            combine(&forged_set, &recovery_public_key(&secret)),
            Err(ShamirError::RecoveryKeyMismatch)
        ));
    }

    #[test]
    fn too_few_shares_are_rejected() {
        let secret = seed();
        let shares = split_with_rng(&secret, 3, 5, &mut rng()).expect("split");

        assert!(matches!(
            combine(&shares[..2], &recovery_public_key(&secret)),
            Err(ShamirError::WrongShareCount {
                required: 3,
                supplied: 2
            })
        ));
    }

    #[test]
    fn combine_rejects_more_shares_than_the_threshold() {
        let secret = seed();
        let shares = split_with_rng(&secret, 3, 5, &mut rng()).expect("split");

        assert!(matches!(
            combine(&shares[..4], &recovery_public_key(&secret)),
            Err(ShamirError::WrongShareCount {
                required: 3,
                supplied: 4
            })
        ));
    }

    #[test]
    fn invalid_thresholds_and_counts_are_rejected() {
        let secret = seed();

        assert!(matches!(
            split_with_rng(&secret, 1, 5, &mut rng()),
            Err(ShamirError::InvalidThreshold)
        ));
        assert!(matches!(
            split_with_rng(&secret, 6, 5, &mut rng()),
            Err(ShamirError::InvalidThreshold)
        ));
        assert!(matches!(
            split_with_rng(&secret, 3, 1, &mut rng()),
            Err(ShamirError::InvalidShareCount)
        ));
        assert!(matches!(
            split_with_rng(&secret, 3, 11, &mut rng()),
            Err(ShamirError::InvalidShareCount)
        ));
    }

    #[test]
    fn corrupted_checksum_is_rejected_before_interpolation() {
        let secret = seed();
        let shares = split_with_rng(&secret, 3, 5, &mut rng()).expect("split");

        let mut encoded = shares[0].encode();
        let last = encoded.len() - 1;
        encoded[last] ^= 0x01;

        assert!(matches!(
            Share::decode(encoded.as_slice()),
            Err(ShamirError::CorruptShare)
        ));
    }

    #[test]
    fn decode_rejects_an_unknown_format_version() {
        let shares = split_with_rng(&seed(), 3, 5, &mut rng()).expect("split");
        let mut encoded = shares[0].encode();
        encoded[0] = 0x02;

        assert!(matches!(
            Share::decode(with_valid_checksum(encoded).as_slice()),
            Err(ShamirError::UnsupportedVersion)
        ));
    }

    #[test]
    fn decode_rejects_an_invalid_header() {
        let shares = split_with_rng(&seed(), 3, 5, &mut rng()).expect("split");

        let mut threshold_above_count = shares[0].encode();
        threshold_above_count[1] = 6;
        assert!(matches!(
            Share::decode(with_valid_checksum(threshold_above_count).as_slice()),
            Err(ShamirError::InvalidShareHeader)
        ));

        let mut id_above_count = shares[0].encode();
        id_above_count[7] = 6;
        assert!(matches!(
            Share::decode(with_valid_checksum(id_above_count).as_slice()),
            Err(ShamirError::InvalidShareId)
        ));
    }

    #[test]
    fn share_encoding_v1_is_pinned() {
        let shares = split_with_rng(
            &RootSeed::from_bytes([0x5A; 32]),
            3,
            5,
            &mut ChaCha20Rng::from_seed([0x11; 32]),
        )
        .expect("split");
        let encoded = shares[0].encode();

        // Fixed compatibility vector for share format v1. Changing the
        // encoding, the RNG draw order, or the checksum requires a version
        // bump and a migration for previously saved shares.
        assert_eq!(
            hex::encode(*encoded),
            "0103050c222d5901bb4e84400793c8c6e4116d52c56897db1f9f4b065bf9a6a8ab72d8a5ad88caf37edf1339"
        );

        let decoded = Share::decode(encoded.as_slice()).expect("decode the pinned vector");
        assert_eq!(decoded.id(), 1);
        assert_eq!(decoded.threshold(), 3);
        assert_eq!(decoded.count(), 5);
        assert_eq!(decoded.set_id(), [0x0c, 0x22, 0x2d, 0x59]);
        assert_eq!(
            decoded.set_id(),
            shares[1].set_id(),
            "one split shares one set ID"
        );
        assert_eq!(*decoded.encode(), *encoded);
    }

    #[test]
    fn share_encoding_roundtrips() {
        let shares = split_with_rng(&seed(), 3, 5, &mut rng()).expect("split");

        for share in &shares {
            let decoded = Share::decode(share.encode().as_slice()).expect("decode");
            assert_eq!(decoded.id(), share.id());
            assert_eq!(*decoded.encode(), *share.encode());
        }
    }

    #[test]
    fn duplicate_share_ids_are_rejected() {
        let shares = split_with_rng(&seed(), 3, 5, &mut rng()).expect("split");
        let duplicate = [shares[0].clone(), shares[0].clone(), shares[1].clone()];

        assert!(matches!(
            combine(&duplicate, &recovery_public_key(&seed())),
            Err(ShamirError::InvalidShareId)
        ));
    }

    #[test]
    fn two_shares_are_consistent_with_every_single_byte_candidate() {
        let shares = split_with_rng(&seed(), 3, 5, &mut rng()).expect("split");
        let first = &shares[0];
        let second = &shares[1];
        let third_id = 3;

        for candidate_byte in 0u8..=u8::MAX {
            let mut candidate = [0u8; 32];
            candidate[0] = candidate_byte;
            let third = interpolate_third_share(first, second, third_id, &candidate);
            let raw = [
                first.to_vsss_share(),
                second.to_vsss_share(),
                third.to_vsss_share(),
            ];
            let recovered = Gf256::combine_bytes(&raw).expect("combine");
            assert_eq!(recovered, candidate);
        }
    }

    #[test]
    fn two_shares_are_consistent_with_sampled_32_byte_candidates() {
        let shares = split_with_rng(&seed(), 3, 5, &mut rng()).expect("split");
        let first = &shares[0];
        let second = &shares[1];
        let third_id = 3;

        let mut candidates = vec![[0u8; 32], [0xFF; 32]];
        let mut candidate_rng = rng();
        for _ in 0..8 {
            let mut candidate = [0u8; 32];
            rand_chacha::rand_core::Rng::fill_bytes(&mut candidate_rng, &mut candidate);
            candidates.push(candidate);
        }

        for candidate in candidates {
            let third = interpolate_third_share(first, second, third_id, &candidate);
            let raw = [
                first.to_vsss_share(),
                second.to_vsss_share(),
                third.to_vsss_share(),
            ];
            let recovered = Gf256::combine_bytes(&raw).expect("combine");
            assert_eq!(recovered, candidate);
        }
    }

    #[test]
    fn entropy_failure_is_an_error_not_a_panic() {
        let result = split_with_entropy(&seed(), 3, 5, Entropy::new(unavailable));

        assert!(matches!(result, Err(ShamirError::Entropy)));
    }

    #[test]
    fn os_entropy_split_reconstructs_the_seed() {
        let secret = seed();
        let shares = split(&secret, 3, 5).expect("split");
        let recovered = combine(&shares[..3], &recovery_public_key(&secret)).expect("combine");

        assert_eq!(recovered.expose_secret(), secret.expose_secret());
    }

    #[test]
    fn share_secrets_are_zeroized_on_drop() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

        assert_zeroize_on_drop::<Share>();
    }

    /// Interpolates the share a valid `third_id` participant would hold if
    /// `candidate` were the secret. The result is decoded through the real
    /// share format so the test cannot rely on an out-of-range identifier or
    /// malformed bytes.
    fn interpolate_third_share(
        first: &Share,
        second: &Share,
        third_id: u8,
        candidate: &[u8; 32],
    ) -> Share {
        assert!(third_id >= 1 && third_id <= first.count);
        assert!(third_id != first.id() && third_id != second.id());

        let x0 = Gf256(0);
        let x1 = Gf256(first.id());
        let x2 = Gf256(second.id());
        let x3 = Gf256(third_id);

        let l0 = ((x3 - x1) * (x3 - x2)) / ((x0 - x1) * (x0 - x2));
        let l1 = ((x3 - x0) * (x3 - x2)) / ((x1 - x0) * (x1 - x2));
        let l2 = ((x3 - x0) * (x3 - x1)) / ((x2 - x0) * (x2 - x1));

        let mut third = Vec::with_capacity(33);
        third.push(third_id);
        for ((candidate_byte, first_byte), second_byte) in candidate
            .iter()
            .zip(first.value().iter())
            .zip(second.value().iter())
        {
            let value =
                l0 * Gf256(*candidate_byte) + l1 * Gf256(*first_byte) + l2 * Gf256(*second_byte);
            third.push(value.0);
        }

        let share = Share {
            threshold: first.threshold,
            count: first.count,
            set_id: first.set_id,
            id: third_id,
            value: Zeroizing::new(
                third[1..]
                    .try_into()
                    .expect("interpolated share has 32 secret bytes"),
            ),
        };
        Share::decode(share.encode().as_slice())
            .expect("interpolated share is a valid encoded share")
    }
}
