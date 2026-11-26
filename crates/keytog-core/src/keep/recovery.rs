//! Keep disaster recovery: shares reconstruct the latest epoch key and the full
//! backward chain.
//!
//! `K_root` and `sk_recovery` are reconstructed only inside a short scope and
//! zeroized before returning. Recovery never opens an object and never exposes
//! `K_root`.

use std::collections::{BTreeMap, BTreeSet};

use atproto_dasl::CidCore;

use crate::castle::DeviceSigningKey;
use crate::keep::genesis::seal_current_epoch;
use crate::keep::record::signing_device;
use crate::keep::{
    KEEP_HEAD_TYPE, KEEP_ZONE, KeepEpochLink, KeepError, KeepHead, KeepHistoryLimits, KeepId,
    KeepKeyring, KeepTrustPin, Kenvelope, SupersededRecoveryKey, VerifiedKeepHead,
};
use crate::keys::{EpochKey, RootSeed, XWingPrivateKey, XWingPublicKey};
use crate::shamir::{self, Share};
use crate::town::Bytes;
use zeroize::Zeroize;

/// A complete recovery-key re-split plan.
///
/// The plan contains the new recovery shares and the next epoch key. Persist
/// [`Self::new_shares`] to owner-only storage before committing the successor
/// head: losing the new shares loses the new recovery key. Drop the plan after
/// the repository commit; secrets are zeroized on drop.
#[derive(Debug)]
pub struct ResplitPlan {
    /// Trust pin for the successor head's recovery key.
    pub new_trust_pin: KeepTrustPin,
    /// Fresh recovery shares for the new root seed.
    pub new_shares: Vec<Share>,
    /// The epoch key bound to `old epoch + 1`.
    pub next_epoch_key: EpochKey,
    /// The signed successor head.
    pub updated_head: KeepHead,
    /// One device envelope per active device plus the new recovery envelope.
    pub envelopes: Vec<Kenvelope>,
    /// The signed backward link from the old epoch to the new one.
    pub epoch_link: KeepEpochLink,
    /// Recovery-envelope record keys to delete after the head commit.
    pub delete_recovery_envelope_rkeys: Vec<KeepId>,
}

/// Builds a recovery-key re-split without the old root seed or old shares.
///
/// The signer must be the pinned principal device and must be active in
/// `old_head`. The current epoch key must be bound to the old head's epoch.
/// `next_epoch_key` must be bound to the next epoch and carry different,
/// non-zero material. `new_root_seed` must be non-zero and derive a recovery
/// key that is neither the current head key nor one already recorded in its
/// superseded history.
///
/// # Errors
///
/// Returns a pin, previous-CID, signer, epoch, key, split, head, envelope,
/// link, or signature error.
#[allow(clippy::too_many_arguments)]
pub fn plan_resplit(
    old_head: &VerifiedKeepHead<'_>,
    old_trust_pin: &KeepTrustPin,
    signer: &DeviceSigningKey,
    previous_head_cid: &CidCore,
    current_epoch_key: &EpochKey,
    next_epoch_key: EpochKey,
    new_root_seed: &RootSeed,
    old_envelopes: &[Kenvelope],
    new_threshold: u8,
    new_count: u8,
) -> Result<ResplitPlan, KeepError> {
    old_head.ensure_trust_pin(old_trust_pin)?;
    if old_head.head().record_cid()? != *previous_head_cid {
        return Err(KeepError::PrevMismatch);
    }
    if signer.did_key() != old_trust_pin.principal_device_did_key() {
        return Err(KeepError::PrincipalSignerMismatch);
    }
    let signer_device = signing_device(old_head.head(), &signer.did_key())
        .map_err(|_| KeepError::UnauthorizedSender)?;
    if !signer_device.is_active_at(old_head.head_seq()) {
        return Err(KeepError::UnauthorizedSender);
    }

    if current_epoch_key.epoch() != old_head.epoch() {
        return Err(KeepError::EpochMismatch);
    }
    if current_epoch_key.is_zero() {
        return Err(KeepError::InsecureKeyMaterial);
    }
    let next_epoch = old_head
        .epoch()
        .checked_add(1)
        .filter(|epoch| *epoch <= crate::town::MAX_SAFE_INTEGER)
        .ok_or(KeepError::EpochOutOfRange)?;
    if next_epoch_key.epoch() != next_epoch {
        return Err(KeepError::EpochGap);
    }
    if next_epoch_key.is_zero() || current_epoch_key.is_zero() {
        return Err(KeepError::InsecureKeyMaterial);
    }
    if current_epoch_key.expose_secret() == next_epoch_key.expose_secret() {
        return Err(KeepError::InsecureKeyMaterial);
    }

    if new_root_seed.is_zero() {
        return Err(KeepError::InsecureKeyMaterial);
    }
    let new_recovery_key = XWingPrivateKey::from_root_seed(new_root_seed);
    let new_pk_recovery = new_recovery_key.public_key();
    if new_pk_recovery.to_bytes().as_slice() == old_head.pk_recovery().as_slice() {
        return Err(KeepError::RecoveryKeyMismatch);
    }
    if old_head
        .head()
        .superseded_pk_recovery()
        .iter()
        .any(|entry| entry.pk_recovery == new_pk_recovery)
    {
        return Err(KeepError::RecoveryKeyMismatch);
    }
    let new_trust_pin = KeepTrustPin::new(
        old_trust_pin.repository_did(),
        old_trust_pin.vault_id(),
        &new_pk_recovery,
        old_trust_pin.principal_device_did_key(),
    )?;
    let new_shares = shamir::split(new_root_seed, new_threshold, new_count)?;

    let mut delete_recovery_envelope_rkeys = BTreeSet::new();
    for envelope in old_envelopes {
        envelope.verify(old_trust_pin, old_head)?;
        if envelope.is_recovery() {
            delete_recovery_envelope_rkeys.insert(envelope.rkey());
        }
    }

    let next_seq = old_head
        .head_seq()
        .checked_add(1)
        .filter(|seq| *seq <= crate::town::MAX_SAFE_INTEGER)
        .ok_or(KeepError::SequenceOutOfRange)?;
    let previous_key = XWingPublicKey::try_from(old_head.pk_recovery().as_slice())
        .map_err(|_| KeepError::InvalidPublicKey)?;
    let mut superseded = old_head.head().superseded_pk_recovery().to_vec();
    superseded.push(SupersededRecoveryKey::new(
        previous_key,
        next_seq,
        next_epoch,
    ));
    let mut updated_head = KeepHead {
        record_type: KEEP_HEAD_TYPE.to_string(),
        vault_id: new_trust_pin.vault_id_text().to_string(),
        zone: KEEP_ZONE.to_string(),
        head_seq: next_seq,
        prev: Some(previous_head_cid.to_string()),
        epoch: next_epoch,
        pk_recovery: Bytes::new(new_pk_recovery.to_bytes().to_vec()),
        devices: old_head.devices().to_vec(),
        superseded_pk_recovery: superseded,
        signatures: Vec::new(),
    };
    updated_head.validate_common(&new_trust_pin, &KeepHistoryLimits::default())?;
    updated_head.sign_in_place(signer, new_trust_pin.repository_did())?;
    let verified =
        updated_head.verified_with_limits(&new_trust_pin, &KeepHistoryLimits::default())?;
    verified.check_resplit_successor(old_head, &new_trust_pin)?;

    let (device_envelopes, recovery_envelope) =
        seal_current_epoch(&new_trust_pin, &verified, signer, &next_epoch_key)?;
    let epoch_link = KeepEpochLink::seal(
        &new_trust_pin,
        &verified,
        signer,
        current_epoch_key,
        &next_epoch_key,
    )?;
    let reopened = epoch_link.open_previous_verified(&new_trust_pin, &verified, &next_epoch_key)?;
    if reopened.expose_secret() != current_epoch_key.expose_secret() {
        return Err(KeepError::EpochMismatch);
    }
    let mut envelopes = device_envelopes;
    envelopes.push(recovery_envelope);

    Ok(ResplitPlan {
        new_trust_pin,
        new_shares,
        next_epoch_key,
        updated_head,
        envelopes,
        epoch_link,
        delete_recovery_envelope_rkeys: delete_recovery_envelope_rkeys.into_iter().collect(),
    })
}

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
