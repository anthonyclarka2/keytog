//! Whole-Keep terminal shred plan.
//!
//! A plan inventories every key record and the singleton index that a
//! destructive operation must delete. It requires an explicit confirmation and
//! a verified head, and it binds the checked snapshot by record CID so execution
//! can reject inventory drift.

use std::ops::RangeInclusive;

use crate::keep::{KeepEpochLink, KeepError, KeepIndex, KeepTrustPin, Kenvelope, VerifiedKeepHead};

/// Maximum key records one shred plan enumerates, per record kind.
pub const MAX_KEEP_SHRED_RECORDS: usize = 4096;

/// Maximum delete writes one shred executes.
///
/// The plan bounds envelopes and epoch links independently and always deletes
/// the singleton index, so the execution bound must be derived from the same
/// constant the plan uses. A smaller execution bound would fail closed on a
/// legitimate terminal key-destruction inventory.
pub const MAX_KEEP_SHRED_WRITES: usize = 2 * MAX_KEEP_SHRED_RECORDS + 1;

/// A confirmed whole-Keep deletion inventory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeepShredPlan {
    vault_id: String,
    repository_did: String,
    pk_recovery: Vec<u8>,
    principal_device_did_key: String,
    head_seq: u64,
    head_cid: String,
    epochs_destroyed: RangeInclusive<u64>,
    envelope_rkeys: Vec<String>,
    envelope_cids: Vec<String>,
    epoch_link_rkeys: Vec<String>,
    epoch_link_cids: Vec<String>,
    index_seq: u64,
    index_cid: String,
}

impl KeepShredPlan {
    /// Builds a shred plan from verified records.
    ///
    /// The plan requires an explicit `confirmed = true` and the current index:
    /// the checked shred path always has one, and deleting the index is part of
    /// the operation.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::ShredNotConfirmed`] when `confirmed` is false,
    /// [`KeepError::HistoryLimit`] above [`MAX_KEEP_SHRED_RECORDS`], or a
    /// verification or encoding error for any inventory record.
    pub fn build(
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
        envelopes: &[Kenvelope],
        epoch_links: &[KeepEpochLink],
        index: &KeepIndex,
        confirmed: bool,
    ) -> Result<Self, KeepError> {
        if !confirmed {
            return Err(KeepError::ShredNotConfirmed);
        }
        head.ensure_trust_pin(trust_pin)?;
        if envelopes.len() > MAX_KEEP_SHRED_RECORDS
            || epoch_links.len() > MAX_KEEP_SHRED_RECORDS
            || envelopes.len() + epoch_links.len() + 1 > MAX_KEEP_SHRED_WRITES
        {
            return Err(KeepError::HistoryLimit);
        }
        let mut envelope_rkeys = Vec::with_capacity(envelopes.len());
        let mut envelope_cids = Vec::with_capacity(envelopes.len());
        for envelope in envelopes {
            envelope.verify(trust_pin, head)?;
            envelope_rkeys.push(envelope.rkey().to_text());
            envelope_cids.push(record_cid(envelope)?);
        }
        let mut epoch_link_rkeys = Vec::with_capacity(epoch_links.len());
        let mut epoch_link_cids = Vec::with_capacity(epoch_links.len());
        for link in epoch_links {
            link.verify(trust_pin, head)?;
            epoch_link_rkeys.push(link.rkey().to_text());
            epoch_link_cids.push(record_cid(link)?);
        }
        index.verify(trust_pin, head)?;
        Ok(Self {
            vault_id: trust_pin.vault_id_text().to_string(),
            repository_did: trust_pin.repository_did().to_string(),
            pk_recovery: trust_pin.pk_recovery_bytes().to_vec(),
            principal_device_did_key: trust_pin.principal_device_did_key().to_string(),
            head_seq: head.head_seq(),
            head_cid: head.head().record_cid()?.to_string(),
            epochs_destroyed: 1..=head.epoch(),
            envelope_rkeys,
            envelope_cids,
            epoch_link_rkeys,
            epoch_link_cids,
            index_seq: index.index_seq(),
            index_cid: index.record_cid()?.to_string(),
        })
    }

    /// Returns the vault this plan destroys.
    #[must_use]
    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    /// Returns whether every pin field matches `trust_pin`.
    ///
    /// Execution must not accept a plan built under a different repository,
    /// recovery key, or principal device.
    #[must_use]
    pub fn matches_pin(&self, trust_pin: &KeepTrustPin) -> bool {
        self.vault_id == trust_pin.vault_id_text()
            && self.repository_did == trust_pin.repository_did()
            && self.pk_recovery == trust_pin.pk_recovery_bytes()
            && self.principal_device_did_key == trust_pin.principal_device_did_key()
    }

    /// Returns the head sequence the plan was built against.
    #[must_use]
    pub const fn head_seq(&self) -> u64 {
        self.head_seq
    }

    /// Returns the head CID the plan was built against.
    #[must_use]
    pub fn head_cid(&self) -> &str {
        &self.head_cid
    }

    /// Returns the bounded range of epochs whose keys this plan destroys.
    #[must_use]
    pub fn epochs_destroyed(&self) -> RangeInclusive<u64> {
        self.epochs_destroyed.clone()
    }

    /// Returns the envelope record keys to delete.
    #[must_use]
    pub fn envelope_rkeys(&self) -> &[String] {
        &self.envelope_rkeys
    }

    /// Returns the envelope record CIDs the plan was built against.
    #[must_use]
    pub fn envelope_cids(&self) -> &[String] {
        &self.envelope_cids
    }

    /// Returns the epoch-link record keys to delete.
    #[must_use]
    pub fn epoch_link_rkeys(&self) -> &[String] {
        &self.epoch_link_rkeys
    }

    /// Returns the epoch-link record CIDs the plan was built against.
    #[must_use]
    pub fn epoch_link_cids(&self) -> &[String] {
        &self.epoch_link_cids
    }

    /// Returns the index sequence the plan was built against.
    #[must_use]
    pub const fn index_seq(&self) -> u64 {
        self.index_seq
    }

    /// Returns the index record CID the plan was built against.
    #[must_use]
    pub fn index_cid(&self) -> &str {
        &self.index_cid
    }
}

fn record_cid<T: serde::Serialize>(record: &T) -> Result<String, KeepError> {
    let value = crate::keep::record_value(record)?;
    crate::datamodel::record_cid(&value)
        .map(|cid| cid.to_string())
        .map_err(KeepError::from)
}
