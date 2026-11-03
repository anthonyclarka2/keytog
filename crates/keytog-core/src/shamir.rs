//! Shamir secret sharing over GF(2^8) with integrity-checked shares.
//!
//! Shares are 37 bytes: a one-byte participant identifier, 32 secret bytes,
//! and a four-byte CRC32 over the first 33 bytes. The CRC32 detects
//! transcription errors; it is not an authenticator.

use std::fmt;

use hpke::rand_core::{CryptoRng, UnwrapErr};
use vsss_rs::{Gf256, IdentifierGf256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::keys::{RootSeed, XWingPrivateKey};

/// Default recovery threshold.
pub const DEFAULT_THRESHOLD: u8 = 3;

/// Default number of recovery shares.
pub const DEFAULT_SHARE_COUNT: u8 = 5;

/// Maximum supported number of shares.
pub const MAX_SHARE_COUNT: u8 = 10;

/// Encoded share length: id (1) + secret (32) + checksum (4).
pub const SHARE_ENCODED_LEN: usize = 37;

/// Errors from secret sharing and reconstruction.
#[derive(Debug, thiserror::Error)]
pub enum ShamirError {
    /// The threshold is outside `2..=count`.
    #[error("threshold must be between 2 and the share count")]
    InvalidThreshold,
    /// The share count is outside `2..=10`.
    #[error("share count must be between 2 and 10")]
    InvalidShareCount,
    /// A share identifier is zero or duplicated.
    #[error("share identifier is zero or duplicated")]
    InvalidShareId,
    /// The share checksum does not match its contents.
    #[error("share checksum mismatch")]
    CorruptShare,
    /// The encoded share has the wrong length.
    #[error("share encoding has the wrong length")]
    InvalidShareLength,
    /// Fewer shares were supplied than the threshold requires.
    #[error("not enough shares to meet the threshold")]
    NotEnoughShares,
    /// The secret-sharing backend failed.
    #[error("secret sharing failed")]
    Split,
    /// The secret-reconstruction backend failed.
    #[error("secret reconstruction failed")]
    Combine,
}

/// One recovery share. The secret bytes are redacted from `Debug`.
#[derive(Clone)]
pub struct Share {
    id: u8,
    value: Zeroizing<[u8; 32]>,
    checksum: u32,
}

impl Share {
    /// Returns the participant identifier.
    #[must_use]
    pub fn id(&self) -> u8 {
        self.id
    }

    /// Encodes the share as `id || secret || CRC32(id || secret)`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut encoded = Vec::with_capacity(SHARE_ENCODED_LEN);
        encoded.push(self.id);
        encoded.extend_from_slice(&*self.value);
        encoded.extend_from_slice(&self.checksum.to_be_bytes());
        encoded
    }

    /// Decodes and verifies a share.
    ///
    /// # Errors
    ///
    /// Returns [`ShamirError::InvalidShareLength`] for a wrong-sized encoding,
    /// [`ShamirError::InvalidShareId`] for a zero identifier, and
    /// [`ShamirError::CorruptShare`] when the checksum does not match.
    pub fn decode(encoded: &[u8]) -> Result<Self, ShamirError> {
        if encoded.len() != SHARE_ENCODED_LEN {
            return Err(ShamirError::InvalidShareLength);
        }

        let id = encoded[0];
        if id == 0 {
            return Err(ShamirError::InvalidShareId);
        }

        let mut value = [0u8; 32];
        value.copy_from_slice(&encoded[1..33]);
        let checksum = u32::from_be_bytes(
            encoded[33..37]
                .try_into()
                .map_err(|_| ShamirError::InvalidShareLength)?,
        );

        let share = Self {
            id,
            value: Zeroizing::new(value),
            checksum,
        };
        share.verify_checksum()?;
        Ok(share)
    }

    fn verify_checksum(&self) -> Result<(), ShamirError> {
        let mut encoded = self.to_vsss_share();
        let expected = crc32fast::hash(&encoded);
        encoded.zeroize();

        if expected == self.checksum {
            Ok(())
        } else {
            Err(ShamirError::CorruptShare)
        }
    }

    fn to_vsss_share(&self) -> Vec<u8> {
        let mut raw = Vec::with_capacity(33);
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
            .field("id", &self.id)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

impl Zeroize for Share {
    fn zeroize(&mut self) {
        self.value.zeroize();
        self.checksum = 0;
    }
}

impl ZeroizeOnDrop for Share {}

/// Splits a root seed into `count` shares using the OS CSPRNG.
///
/// # Errors
///
/// Returns [`ShamirError::InvalidShareCount`] or
/// [`ShamirError::InvalidThreshold`] for invalid parameters, or
/// [`ShamirError::Split`] when the backend fails.
///
/// # Panics
///
/// Panics if the operating system CSPRNG fails. Use [`split_with_rng`] to
/// supply a deterministic or fallible RNG.
pub fn split(secret: &RootSeed, threshold: u8, count: u8) -> Result<Vec<Share>, ShamirError> {
    split_with_rng(secret, threshold, count, &mut UnwrapErr(getrandom::SysRng))
}

/// Splits a root seed with an explicit RNG.
///
/// # Errors
///
/// Returns [`ShamirError::InvalidShareCount`] or
/// [`ShamirError::InvalidThreshold`] for invalid parameters, or
/// [`ShamirError::Split`] when the backend fails.
pub fn split_with_rng(
    secret: &RootSeed,
    threshold: u8,
    count: u8,
    rng: &mut impl CryptoRng,
) -> Result<Vec<Share>, ShamirError> {
    validate_parameters(threshold, count)?;

    let ids = (1..=count).map(|id| IdentifierGf256(Gf256(id)));
    let raw = Gf256::split_bytes_with_participant_ids_iter(
        usize::from(threshold),
        usize::from(count),
        secret.expose_secret(),
        rng,
        ids,
    )
    .map_err(|_| ShamirError::Split)?;

    let mut shares = Vec::with_capacity(raw.len());
    for mut item in raw {
        if item.len() != 33 || item[0] == 0 {
            item.zeroize();
            return Err(ShamirError::Split);
        }

        let id = item[0];
        let mut value = [0u8; 32];
        value.copy_from_slice(&item[1..]);
        let checksum = crc32fast::hash(&item);
        item.zeroize();

        shares.push(Share {
            id,
            value: Zeroizing::new(value),
            checksum,
        });
    }

    Ok(shares)
}

/// Reconstructs a root seed from at least `threshold` shares.
///
/// # Errors
///
/// Returns [`ShamirError::InvalidThreshold`] for a threshold below 2,
/// [`ShamirError::NotEnoughShares`] when fewer shares are supplied,
/// [`ShamirError::InvalidShareId`] for a zero or duplicated identifier,
/// [`ShamirError::CorruptShare`] for a bad checksum, or
/// [`ShamirError::Combine`] when interpolation fails.
pub fn combine(shares: &[Share], threshold: u8) -> Result<RootSeed, ShamirError> {
    if threshold < 2 {
        return Err(ShamirError::InvalidThreshold);
    }
    if shares.len() < usize::from(threshold) {
        return Err(ShamirError::NotEnoughShares);
    }

    let mut seen = [false; 256];
    let mut raw: Vec<Vec<u8>> = Vec::with_capacity(shares.len());
    for share in shares {
        share.verify_checksum()?;
        if share.id == 0 || seen[usize::from(share.id)] {
            for item in &mut raw {
                item.zeroize();
            }
            return Err(ShamirError::InvalidShareId);
        }
        seen[usize::from(share.id)] = true;
        raw.push(share.to_vsss_share());
    }

    let result = Gf256::combine_bytes(&raw);
    for item in &mut raw {
        item.zeroize();
    }

    let secret = Zeroizing::new(result.map_err(|_| ShamirError::Combine)?);
    let bytes: [u8; 32] = secret
        .as_slice()
        .try_into()
        .map_err(|_| ShamirError::Combine)?;

    Ok(RootSeed::from_bytes(bytes))
}

/// Derives the recovery public key for a reconstructed root seed.
#[must_use]
pub fn recovery_public_key(seed: &RootSeed) -> crate::keys::XWingPublicKey {
    XWingPrivateKey::from_seed(seed.expose_secret()).public_key()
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
    use rand_chacha::ChaCha20Rng;
    use rand_chacha::rand_core::SeedableRng;

    fn rng() -> ChaCha20Rng {
        ChaCha20Rng::from_seed([0x11; 32])
    }

    fn seed() -> RootSeed {
        RootSeed::from_bytes([0x5A; 32])
    }

    #[test]
    fn any_three_of_five_reconstruct_the_seed() {
        let secret = seed();
        let shares = split_with_rng(&secret, 3, 5, &mut rng()).expect("split");
        assert_eq!(shares.len(), 5);

        for first in 0..shares.len() {
            for second in (first + 1)..shares.len() {
                for third in (second + 1)..shares.len() {
                    let subset = [
                        shares[first].clone(),
                        shares[second].clone(),
                        shares[third].clone(),
                    ];
                    let recovered = combine(&subset, 3).expect("combine");
                    assert_eq!(recovered.expose_secret(), secret.expose_secret());
                }
            }
        }
    }

    #[test]
    fn reconstruction_derives_the_same_recovery_public_key() {
        let secret = seed();
        let shares = split_with_rng(&secret, 3, 5, &mut rng()).expect("split");
        let original = XWingPrivateKey::from_seed(secret.expose_secret());

        let recovered = combine(&shares[..3], 3).expect("combine");
        let rederived = XWingPrivateKey::from_seed(recovered.expose_secret());

        assert_eq!(
            original.public_key().to_bytes(),
            rederived.public_key().to_bytes()
        );
    }

    #[test]
    fn too_few_shares_are_rejected() {
        let secret = seed();
        let shares = split_with_rng(&secret, 3, 5, &mut rng()).expect("split");

        assert!(matches!(
            combine(&shares[..2], 3),
            Err(ShamirError::NotEnoughShares)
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
            Share::decode(&encoded),
            Err(ShamirError::CorruptShare)
        ));
    }

    #[test]
    fn share_encoding_roundtrips() {
        let shares = split_with_rng(&seed(), 3, 5, &mut rng()).expect("split");

        for share in &shares {
            let decoded = Share::decode(&share.encode()).expect("decode");
            assert_eq!(decoded.id(), share.id());
            assert_eq!(decoded.encode(), share.encode());
        }
    }

    #[test]
    fn duplicate_share_ids_are_rejected() {
        let shares = split_with_rng(&seed(), 3, 5, &mut rng()).expect("split");
        let duplicate = [shares[0].clone(), shares[0].clone(), shares[1].clone()];

        assert!(matches!(
            combine(&duplicate, 3),
            Err(ShamirError::InvalidShareId)
        ));
    }

    #[test]
    fn two_shares_are_consistent_with_every_single_byte_candidate() {
        let shares = split_with_rng(&seed(), 3, 5, &mut rng()).expect("split");
        let first = &shares[0];
        let second = &shares[1];
        let third_id = 9;

        for candidate_byte in 0u8..=u8::MAX {
            let mut candidate = [0u8; 32];
            candidate[0] = candidate_byte;
            let third = interpolate_third_share(first, second, third_id, &candidate);
            let raw = [first.to_vsss_share(), second.to_vsss_share(), third];
            let recovered = Gf256::combine_bytes(&raw).expect("combine");
            assert_eq!(recovered, candidate);
        }
    }

    #[test]
    fn two_shares_are_consistent_with_sampled_32_byte_candidates() {
        let shares = split_with_rng(&seed(), 3, 5, &mut rng()).expect("split");
        let first = &shares[0];
        let second = &shares[1];
        let third_id = 9;

        let mut candidates = vec![[0u8; 32], [0xFF; 32]];
        let mut candidate_rng = rng();
        for _ in 0..8 {
            let mut candidate = [0u8; 32];
            rand_chacha::rand_core::Rng::fill_bytes(&mut candidate_rng, &mut candidate);
            candidates.push(candidate);
        }

        for candidate in candidates {
            let third = interpolate_third_share(first, second, third_id, &candidate);
            let raw = [first.to_vsss_share(), second.to_vsss_share(), third];
            let recovered = Gf256::combine_bytes(&raw).expect("combine");
            assert_eq!(recovered, candidate);
        }
    }

    fn interpolate_third_share(
        first: &Share,
        second: &Share,
        third_id: u8,
        candidate: &[u8; 32],
    ) -> Vec<u8> {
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
        third
    }
}
