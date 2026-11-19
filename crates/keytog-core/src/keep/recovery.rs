//! Keep disaster recovery: shares reconstruct the latest epoch key and the full
//! backward chain.
//!
//! `K_root` and `sk_recovery` are reconstructed only inside a short scope and
//! zeroized before returning. Recovery never opens an object and never exposes
//! `K_root`.

use std::collections::BTreeMap;

use crate::keep::{
    KeepEpochLink, KeepError, KeepKeyring, KeepTrustPin, Kenvelope, VerifiedKeepHead,
};
use crate::keys::{EpochKey, RootSeed, XWingPrivateKey};
use crate::shamir::{self, Share};
use zeroize::Zeroize;

/// Reconstructs the root seed from exactly `k` shares and opens the current
/// recovery envelope.
///
/// The pinned head and the current-epoch recovery envelope are verified before
/// reconstruction and before the HPKE unwrap.
///
/// # Errors
///
/// Returns a Shamir error for a bad share set, [`KeepError::EpochMismatch`] when
/// the envelope is not the head's current epoch,
/// [`KeepError::RecipientKindMismatch`] for a device envelope, or a
/// verification or authentication error.
pub fn recover_latest_epoch(
    shares: &[Share],
    trust_pin: &KeepTrustPin,
    recovery_envelope: &Kenvelope,
    head: &VerifiedKeepHead<'_>,
) -> Result<EpochKey, KeepError> {
    head.ensure_trust_pin(trust_pin)?;
    if !recovery_envelope.is_recovery() {
        return Err(KeepError::RecipientKindMismatch);
    }
    if recovery_envelope.epoch() != head.epoch() {
        return Err(KeepError::EpochMismatch);
    }
    recovery_envelope.verify(trust_pin, head)?;
    let recovery_key = recovery_key_from_shares(shares, trust_pin)?;
    let epoch_key = recovery_envelope.open_recovery_verified(trust_pin, head, &recovery_key)?;
    drop(recovery_key);
    Ok(epoch_key)
}

/// Reconstructs every epoch key from the latest recovery envelope and one
/// backward pass over verified links.
///
/// # Errors
///
/// Returns a Shamir error for a bad share set, [`KeepError::ChainBranch`] for a
/// duplicate transition, [`KeepError::ChainBroken`] for a missing transition, or
/// a verification or authentication error.
pub fn recover_all_epochs(
    shares: &[Share],
    trust_pin: &KeepTrustPin,
    recovery_envelope: &Kenvelope,
    epoch_links: &[KeepEpochLink],
    head: &VerifiedKeepHead<'_>,
) -> Result<KeepKeyring, KeepError> {
    head.ensure_trust_pin(trust_pin)?;
    if !recovery_envelope.is_recovery() {
        return Err(KeepError::RecipientKindMismatch);
    }
    if recovery_envelope.epoch() != head.epoch() {
        return Err(KeepError::EpochMismatch);
    }
    recovery_envelope.verify(trust_pin, head)?;
    let mut by_from = BTreeMap::new();
    for link in epoch_links {
        if by_from.insert(link.from_epoch(), link).is_some() {
            return Err(KeepError::ChainBranch);
        }
    }

    let mut keyring = KeepKeyring::new();
    {
        let recovery_key = recovery_key_from_shares(shares, trust_pin)?;
        let latest = recovery_envelope.open_recovery_verified(trust_pin, head, &recovery_key)?;
        drop(recovery_key);

        let mut current = copy_epoch_key(&latest);
        keyring.insert_epoch(current.epoch(), &current)?;
        while current.epoch() > 1 {
            let link = by_from
                .get(&(current.epoch() - 1))
                .ok_or(KeepError::ChainBroken)?;
            if link.to_epoch() != current.epoch() {
                return Err(KeepError::ChainBroken);
            }
            let previous = link.open_previous_verified(trust_pin, head, &current)?;
            if previous.epoch() + 1 != link.to_epoch() {
                return Err(KeepError::ChainBroken);
            }
            keyring.insert_epoch(previous.epoch(), &previous)?;
            current = previous;
        }
    }
    Ok(keyring)
}

fn copy_epoch_key(key: &EpochKey) -> EpochKey {
    EpochKey::from_bytes(key.epoch(), *key.expose_secret())
}

/// Reconstructs the root and derives the recovery key, rejecting a zero root.
///
/// A share set for an all-zero root can satisfy `combine` when it carries the
/// matching recovery pin; using that root would derive a publicly known
/// recovery key, so both recovery entry points reject it before key derivation.
fn recovery_key_from_shares(
    shares: &[Share],
    trust_pin: &KeepTrustPin,
) -> Result<XWingPrivateKey, KeepError> {
    let mut root: RootSeed = shamir::combine(shares, trust_pin.pk_recovery())?;
    if root.is_zero() {
        root.zeroize();
        return Err(KeepError::InsecureKeyMaterial);
    }
    let recovery_key = XWingPrivateKey::from_root_seed(&root);
    root.zeroize();
    Ok(recovery_key)
}
