//! Verification of issued beta recovery sets and their replacement ceremony.
//!
//! The authority must persist ceremony progress and activate a ready generation
//! with a durable conditional commit. A recovered seed alone is not a session.

use std::collections::{BTreeMap, BTreeSet};

use crate::town::Bytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use vsss_rs::subtle::ConstantTimeEq;

use crate::keys::{RootSeed, XWingPublicKey};
use crate::shamir::{self, DEFAULT_SHARE_COUNT, DEFAULT_THRESHOLD, Share};

/// An unsuccessful recovery ceremony operation.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum RecoveryError {
    /// The files do not match the issued set or cannot reconstruct its seed.
    #[error("recovery shares do not match the issued set")]
    InvalidShares,
    /// A different replacement generation is needed.
    #[error("invalid or stale recovery generation")]
    InvalidGeneration,
    /// The same issued file was already confirmed.
    #[error("the recovery file has already been confirmed")]
    DuplicateConfirmation,
    /// The drill and all five confirmations are required.
    #[error("the recovery replacement has not been verified")]
    NotReady,
}

/// Public verification data for one issued 3-of-5 recovery set.
///
/// Commitments bind confirmations and drills to the exact issued files. This
/// value contains no share, seed, or recovered credential.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RecoveryGeneration {
    number: u64,
    key: Bytes,
    commitments: BTreeMap<u8, [u8; 32]>,
}

impl RecoveryGeneration {
    /// Registers all five issued files after checking each possible quorum.
    ///
    /// # Errors
    ///
    /// Returns an error for a zero generation number, non-3-of-5 inputs,
    /// duplicates or any quorum that fails to reconstruct the expected key.
    pub fn from_issued(
        number: u64,
        seed: &RootSeed,
        issued: &[Share],
    ) -> Result<Self, RecoveryError> {
        if number == 0 {
            return Err(RecoveryError::InvalidGeneration);
        }
        if issued.len() != usize::from(DEFAULT_SHARE_COUNT)
            || issued.iter().any(|share| {
                share.count() != DEFAULT_SHARE_COUNT || share.threshold() != DEFAULT_THRESHOLD
            })
        {
            return Err(RecoveryError::InvalidShares);
        }
        let commitments: BTreeMap<_, _> = issued
            .iter()
            .map(|share| (share.id(), commitment(share)))
            .collect();
        if commitments.len() != issued.len() {
            return Err(RecoveryError::InvalidShares);
        }

        let key = shamir::recovery_public_key(seed);
        for (i, first) in issued.iter().enumerate() {
            for (j, second) in issued.iter().enumerate().skip(i + 1) {
                for third in &issued[j + 1..] {
                    let quorum = [first.clone(), second.clone(), third.clone()];
                    shamir::combine(&quorum, &key).map_err(|_| RecoveryError::InvalidShares)?;
                }
            }
        }
        Ok(Self {
            number,
            key: Bytes::new(key.to_bytes().to_vec()),
            commitments,
        })
    }

    /// Returns the generation number used for freshness checks.
    #[must_use]
    pub fn number(&self) -> u64 {
        self.number
    }

    /// Recovers the seed from an exact quorum of issued files.
    ///
    /// # Errors
    ///
    /// Rejects unissued, duplicate or mixed shares and an incorrect threshold.
    pub fn reconstruct(&self, shares: &[Share]) -> Result<RootSeed, RecoveryError> {
        if shares.len() != usize::from(DEFAULT_THRESHOLD) {
            return Err(RecoveryError::InvalidShares);
        }
        for share in shares {
            self.verify_file(share)?;
        }
        shamir::combine(shares, &self.public_key()?).map_err(|_| RecoveryError::InvalidShares)
    }

    /// Parses the public key of the issued recovery generation.
    ///
    /// # Errors
    ///
    /// Rejects an invalid stored key.
    pub fn public_key(&self) -> Result<XWingPublicKey, RecoveryError> {
        XWingPublicKey::try_from(self.key.as_slice()).map_err(|_| RecoveryError::InvalidGeneration)
    }

    /// Checks that a local file matches one of the issued shares exactly.
    ///
    /// # Errors
    ///
    /// Rejects a file from another issuance or a changed share.
    pub fn verify_file(&self, share: &Share) -> Result<(), RecoveryError> {
        let expected = self
            .commitments
            .get(&share.id())
            .ok_or(RecoveryError::InvalidShares)?;
        if bool::from(expected.ct_eq(&commitment(share))) {
            Ok(())
        } else {
            Err(RecoveryError::InvalidShares)
        }
    }
}

fn commitment(share: &Share) -> [u8; 32] {
    Sha256::digest(share.encode().as_slice()).into()
}

/// A pending replacement tied to the generation it will supersede.
pub struct RecoveryReplacement {
    current: RecoveryGeneration,
    pending: RecoveryGeneration,
    confirmed: BTreeSet<u8>,
    drilled: bool,
}

impl RecoveryReplacement {
    /// Starts a replacement using a new recovery key and successor generation.
    ///
    /// # Errors
    ///
    /// Rejects reused recovery keys and nonconsecutive generations.
    pub fn start(
        current: &RecoveryGeneration,
        pending: RecoveryGeneration,
    ) -> Result<Self, RecoveryError> {
        if current.number.checked_add(1) != Some(pending.number) || current.key == pending.key {
            return Err(RecoveryError::InvalidGeneration);
        }
        Ok(Self {
            current: current.clone(),
            pending,
            confirmed: BTreeSet::new(),
            drilled: false,
        })
    }

    /// Confirms one locally checked issued file.
    ///
    /// # Errors
    ///
    /// Rejects a mismatch or repeated confirmation of the same file.
    pub fn confirm(&mut self, share: &Share) -> Result<(), RecoveryError> {
        self.pending.verify_file(share)?;
        if !self.confirmed.insert(share.id()) {
            return Err(RecoveryError::DuplicateConfirmation);
        }
        Ok(())
    }

    /// Checks recovery of the pending generation without issuing live access.
    ///
    /// # Errors
    ///
    /// Rejects a quorum that cannot recover the pending key.
    pub fn drill(&mut self, shares: &[Share]) -> Result<(), RecoveryError> {
        self.pending.reconstruct(shares)?;
        self.drilled = true;
        Ok(())
    }

    /// Returns the verified candidate for the authority's atomic activation.
    ///
    /// The checks and publication must occur against the same current
    /// authority revision. This method leaves the active generation unchanged.
    ///
    /// # Errors
    ///
    /// Rejects stale current state and incomplete verification.
    pub fn ready(&self, current: &RecoveryGeneration) -> Result<RecoveryGeneration, RecoveryError> {
        if current != &self.current {
            return Err(RecoveryError::InvalidGeneration);
        }
        if !self.drilled || self.confirmed.len() != usize::from(DEFAULT_SHARE_COUNT) {
            return Err(RecoveryError::NotReady);
        }
        Ok(self.pending.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commitment_matches_sha256_of_the_pinned_share_encoding() {
        // Use the format-v1 compatibility vector from shamir.rs. The expected
        // digest was calculated independently with Python hashlib.
        let encoded = hex::decode(
            "0103050c222d5901bb4e84400793c8c6e4116d52c56897db1f9f4b065bf9a6a8ab72d8a5ad88caf37edf1339",
        )
        .unwrap();
        let share = Share::decode(&encoded).unwrap();
        assert_eq!(
            hex::encode(commitment(&share)),
            "a54153d1a861b03705c055e76a464bb6a56951c56b47cc101f2b6af95714592e"
        );
    }
}
