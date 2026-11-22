//! Keep head and index continuity, coverage audit, and checkpoint comparison.
//!
//! The auditor works from a [`VerifiedKeepHead`] and the records a repository
//! returned. It checks structure, sender authorization, signatures, the backward
//! epoch chain, current-epoch device and recovery coverage, and index
//! continuity. It never opens key material; opening is the caller's
//! responsibility after a clean audit.

use std::collections::{BTreeMap, BTreeSet};

use crate::keep::{
    KeepAuditError, KeepEpochLink, KeepError, KeepId, KeepIndex, KeepTrustPin, Kenvelope,
    VerifiedKeepHead,
};

/// How a verified head relates to the local checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeepCheckpointStatus {
    /// No checkpoint exists; the record is a new baseline.
    NoCheckpoint,
    /// The record exactly matches the checkpoint.
    Current,
    /// The record is the direct successor of the checkpoint.
    Advanced,
    /// The record is more than one sequence newer; continuity is unproven.
    Gap,
    /// The record is verified and continuous, but the local checkpoint log
    /// could not accept it at its configured byte cap.
    ///
    /// The state stays readable; rollback checking for the un-appended
    /// transition is not recorded, so mutations are refused until the cap is
    /// raised or the log is compacted.
    Capacity,
}

impl KeepCheckpointStatus {
    /// Returns whether continuity back to the checkpoint is proven.
    #[must_use]
    pub const fn is_checked(self) -> bool {
        matches!(self, Self::Current | Self::Advanced)
    }
}

/// A local head checkpoint view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeepHeadCheckpoint {
    head_seq: u64,
    cid: String,
    epoch: u64,
}

impl KeepHeadCheckpoint {
    /// Builds a head checkpoint view.
    #[must_use]
    pub fn new(head_seq: u64, cid: impl Into<String>, epoch: u64) -> Self {
        Self {
            head_seq,
            cid: cid.into(),
            epoch,
        }
    }

    /// Returns the checkpointed head sequence.
    #[must_use]
    pub const fn head_seq(&self) -> u64 {
        self.head_seq
    }

    /// Returns the checkpointed record CID.
    #[must_use]
    pub fn cid(&self) -> &str {
        &self.cid
    }

    /// Returns the checkpointed epoch.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }
}

/// A local index checkpoint view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeepIndexCheckpoint {
    index_seq: u64,
    cid: String,
    epoch: u64,
}

impl KeepIndexCheckpoint {
    /// Builds an index checkpoint view.
    #[must_use]
    pub fn new(index_seq: u64, cid: impl Into<String>, epoch: u64) -> Self {
        Self {
            index_seq,
            cid: cid.into(),
            epoch,
        }
    }

    /// Returns the checkpointed index sequence.
    #[must_use]
    pub const fn index_seq(&self) -> u64 {
        self.index_seq
    }

    /// Returns the checkpointed record CID.
    #[must_use]
    pub fn cid(&self) -> &str {
        &self.cid
    }

    /// Returns the checkpointed epoch.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }
}

/// Compares a verified head with an optional local checkpoint.
///
/// The direct-successor status is only reported when the head's signed `prev`
/// names the checkpoint CID, so a valid fork at the checkpoint sequence cannot
/// be presented as a checked advance.
///
/// # Errors
///
/// Returns [`KeepError::HeadRollback`] when the head is older,
/// [`KeepError::HeadEquivocation`] for two different heads at one sequence,
/// [`KeepError::PrevMismatch`] for a broken direct successor, or
/// [`KeepError::EpochRegression`] for a lower epoch.
pub fn compare_head_checkpoint(
    head: &VerifiedKeepHead<'_>,
    checkpoint: Option<&KeepHeadCheckpoint>,
) -> Result<KeepCheckpointStatus, KeepError> {
    let head_seq = head.head_seq();
    let head_epoch = head.epoch();
    let Some(checkpoint) = checkpoint else {
        return Ok(KeepCheckpointStatus::NoCheckpoint);
    };
    if head_seq < checkpoint.head_seq {
        return Err(KeepError::HeadRollback);
    }
    if head_epoch < checkpoint.epoch {
        return Err(KeepError::EpochRegression);
    }
    if head_seq == checkpoint.head_seq {
        let head_cid = head.head().record_cid()?.to_string();
        if head_cid != checkpoint.cid {
            return Err(KeepError::HeadEquivocation);
        }
        if head_epoch != checkpoint.epoch {
            return Err(KeepError::EpochRegression);
        }
        return Ok(KeepCheckpointStatus::Current);
    }
    if checkpoint.head_seq.checked_add(1) == Some(head_seq) {
        if head.head().prev() != Some(checkpoint.cid.as_str()) {
            return Err(KeepError::PrevMismatch);
        }
        return Ok(KeepCheckpointStatus::Advanced);
    }
    Ok(KeepCheckpointStatus::Gap)
}

/// Compares a verified index with an optional local checkpoint.
///
/// # Errors
///
/// Returns [`KeepError::IndexRollback`] when the index is older,
/// [`KeepError::IndexEquivocation`] for two different indexes at one sequence,
/// or [`KeepError::EpochRegression`] for a lower epoch.
pub fn compare_index_checkpoint(
    index_seq: u64,
    index_cid: &str,
    index_epoch: u64,
    checkpoint: Option<&KeepIndexCheckpoint>,
) -> Result<KeepCheckpointStatus, KeepError> {
    let Some(checkpoint) = checkpoint else {
        return Ok(KeepCheckpointStatus::NoCheckpoint);
    };
    if index_seq < checkpoint.index_seq {
        return Err(KeepError::IndexRollback);
    }
    if index_epoch < checkpoint.epoch {
        return Err(KeepError::EpochRegression);
    }
    if index_seq == checkpoint.index_seq {
        if index_cid != checkpoint.cid {
            return Err(KeepError::IndexEquivocation);
        }
        if index_epoch != checkpoint.epoch {
            return Err(KeepError::EpochRegression);
        }
        return Ok(KeepCheckpointStatus::Current);
    }
    if checkpoint.index_seq.checked_add(1) == Some(index_seq) {
        return Ok(KeepCheckpointStatus::Advanced);
    }
    Ok(KeepCheckpointStatus::Gap)
}

/// Coverage for one device in a Keep audit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeepDeviceAudit {
    device_id: KeepId,
    active: bool,
    current_envelopes: usize,
}

impl KeepDeviceAudit {
    /// Returns the device identifier.
    #[must_use]
    pub const fn device_id(&self) -> KeepId {
        self.device_id
    }

    /// Returns whether the device is active at the audited head.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Returns the number of usable current-epoch envelopes for the device.
    #[must_use]
    pub const fn current_envelopes(&self) -> usize {
        self.current_envelopes
    }
}

/// The result of a Keep audit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeepAuditReport {
    head: KeepCheckpointStatus,
    index: KeepCheckpointStatus,
    rollback_checked: bool,
    devices: Vec<KeepDeviceAudit>,
    epoch_links: usize,
    recovery_envelopes: usize,
    stale: usize,
    missing: usize,
    ambiguous: usize,
}

impl KeepAuditReport {
    /// Returns the head checkpoint relation.
    #[must_use]
    pub const fn head_status(&self) -> KeepCheckpointStatus {
        self.head
    }

    /// Returns the index checkpoint relation.
    #[must_use]
    pub const fn index_status(&self) -> KeepCheckpointStatus {
        self.index
    }

    /// Returns whether both head and index continuity back to the local
    /// checkpoints are proven.
    #[must_use]
    pub const fn rollback_checked(&self) -> bool {
        self.rollback_checked
    }

    /// Returns per-device coverage.
    #[must_use]
    pub fn devices(&self) -> &[KeepDeviceAudit] {
        &self.devices
    }

    /// Returns the number of verified epoch links.
    #[must_use]
    pub const fn epoch_links(&self) -> usize {
        self.epoch_links
    }

    /// Returns the number of current-epoch recovery envelopes.
    #[must_use]
    pub const fn recovery_envelopes(&self) -> usize {
        self.recovery_envelopes
    }

    /// Returns the number of stale records.
    #[must_use]
    pub const fn stale(&self) -> usize {
        self.stale
    }

    /// Returns the number of missing current records.
    #[must_use]
    pub const fn missing(&self) -> usize {
        self.missing
    }

    /// Returns the number of current-epoch envelopes beyond the first for one
    /// recipient.
    ///
    /// A duplicate makes key selection ambiguous and is never clean.
    #[must_use]
    pub const fn ambiguous(&self) -> usize {
        self.ambiguous
    }

    /// Returns whether the audit found no stale, missing, or ambiguous records.
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.stale == 0 && self.missing == 0 && self.ambiguous == 0
    }

    /// Rejects an unclean report.
    ///
    /// # Errors
    ///
    /// Returns [`KeepAuditError::Unclean`] when stale or missing records were
    /// counted.
    pub fn require_clean(self) -> Result<Self, KeepError> {
        if self.is_clean() {
            Ok(self)
        } else {
            Err(KeepAuditError::Unclean {
                stale: self.stale,
                missing: self.missing,
                ambiguous: self.ambiguous,
            }
            .into())
        }
    }
}

/// Structural and coverage audit for a Keep state.
pub struct KeepAuditor;

impl KeepAuditor {
    /// Audits a verified head and the records loaded for it.
    ///
    /// Structural errors (bad signatures, unknown senders, duplicate keys, a
    /// broken epoch chain) return an error. Stale, missing, and ambiguous
    /// records are counted in the report; call
    /// [`KeepAuditReport::require_clean`] before using the state for a
    /// mutation.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError`] for a malformed record, an unknown or inactive
    /// sender, duplicate device keys, a broken or branched epoch chain, an
    /// invalid index, or a checkpoint continuity violation.
    pub fn audit(
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
        head_checkpoint: Option<&KeepHeadCheckpoint>,
        index_checkpoint: Option<&KeepIndexCheckpoint>,
        envelopes: &[Kenvelope],
        epoch_links: &[KeepEpochLink],
        index: &KeepIndex,
    ) -> Result<KeepAuditReport, KeepError> {
        head.ensure_trust_pin(trust_pin)?;
        let head_status = compare_head_checkpoint(head, head_checkpoint)?;
        index.verify(trust_pin, head)?;
        let index_status = compare_index_checkpoint(
            index.index_seq(),
            &index.record_cid()?.to_string(),
            index.epoch(),
            index_checkpoint,
        )?;
        let rollback_checked = head_status.is_checked() && index_status.is_checked();

        let mut signing_keys = BTreeSet::new();
        let mut wrap_keys = BTreeSet::new();
        for device in head.devices() {
            if !signing_keys.insert(device.signing_key().to_string())
                || !wrap_keys.insert(device.wrap_key().as_slice().to_vec())
            {
                return Err(KeepAuditError::DuplicateDeviceKey.into());
            }
        }

        let epoch_links_checked = audit_epoch_links(trust_pin, head, epoch_links)?;

        let mut device_coverage: BTreeMap<KeepId, usize> = head
            .devices()
            .iter()
            .map(|device| (device.device_id(), 0))
            .collect();
        let mut recovery_envelopes = 0usize;
        let mut stale = 0usize;
        let mut missing = 0usize;
        // More than one usable current-epoch envelope for one recipient leaves
        // key selection to the untrusted adapter. Fail closed instead of
        // counting the ambiguity as coverage.
        let mut ambiguous = 0usize;

        for envelope in envelopes {
            envelope.verify(trust_pin, head)?;
            match envelope.device_id() {
                Some(device_id) => {
                    let device = head.device(device_id).ok_or(KeepError::UnknownDevice)?;
                    let active = device.is_active_at(head.head_seq());
                    if envelope.epoch() == head.epoch() {
                        if active {
                            let count = device_coverage.entry(device_id).or_default();
                            *count += 1;
                            if *count > 1 {
                                ambiguous += 1;
                            }
                        } else {
                            stale += 1;
                        }
                    }
                }
                None => {
                    if envelope.epoch() == head.epoch() {
                        recovery_envelopes += 1;
                        if recovery_envelopes > 1 {
                            ambiguous += 1;
                        }
                    }
                }
            }
        }

        for device in head.devices() {
            if !device.is_active_at(head.head_seq()) {
                continue;
            }
            if device_coverage
                .get(&device.device_id())
                .copied()
                .unwrap_or(0)
                == 0
            {
                missing += 1;
            }
        }
        if recovery_envelopes == 0 {
            missing += 1;
        }

        let devices = head
            .devices()
            .iter()
            .map(|device| KeepDeviceAudit {
                device_id: device.device_id(),
                active: device.is_active_at(head.head_seq()),
                current_envelopes: device_coverage
                    .get(&device.device_id())
                    .copied()
                    .unwrap_or(0),
            })
            .collect();

        Ok(KeepAuditReport {
            head: head_status,
            index: index_status,
            rollback_checked,
            devices,
            epoch_links: epoch_links_checked,
            recovery_envelopes,
            stale,
            missing,
            ambiguous,
        })
    }
}

fn audit_epoch_links(
    trust_pin: &KeepTrustPin,
    head: &VerifiedKeepHead<'_>,
    epoch_links: &[KeepEpochLink],
) -> Result<usize, KeepError> {
    let mut by_from = BTreeMap::new();
    for link in epoch_links {
        link.verify(trust_pin, head)?;
        if by_from.insert(link.from_epoch(), link).is_some() {
            return Err(KeepError::ChainBranch);
        }
    }
    let mut checked = 0usize;
    let mut epoch = head.epoch();
    while epoch > 1 {
        let from = epoch - 1;
        let link = by_from.get(&from).ok_or(KeepError::ChainBroken)?;
        if link.to_epoch() != epoch {
            return Err(KeepError::ChainBroken);
        }
        checked += 1;
        epoch = from;
    }
    Ok(checked)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::castle::{DeviceSigningKey, DeviceWrapKey};
    use crate::container::VaultId;
    use crate::keep::keys::sign_keep_record;
    use crate::keep::{KeepDevice, KeepGenesis, KeepIndex, KeepSignature, KeepTrustPin};
    use crate::keys::EpochKey;
    use crate::wire::BlobRef;

    const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";

    fn blob() -> BlobRef {
        let bytes = vec![1u8; 1_048_576];
        BlobRef {
            cid: atproto_dasl::compute_raw_cid(&bytes).to_string(),
            mime_type: crate::keep::KEEP_BLOB_MIME.to_string(),
            size: 1_048_576,
        }
    }

    fn fixture() -> (
        KeepTrustPin,
        KeepGenesis,
        DeviceSigningKey,
        DeviceSigningKey,
    ) {
        let principal = DeviceSigningKey::from_seed(&[3u8; 32]).expect("principal");
        let second = DeviceSigningKey::from_seed(&[4u8; 32]).expect("second");
        let devices = vec![
            KeepDevice::new(
                KeepId::from_bytes([3u8; 16]),
                &principal.public_key(),
                &DeviceWrapKey::from_seed(&[103u8; 32]).public_key(),
                1,
            ),
            KeepDevice::new(
                KeepId::from_bytes([4u8; 16]),
                &second.public_key(),
                &DeviceWrapKey::from_seed(&[104u8; 32]).public_key(),
                1,
            ),
        ];
        let plan =
            KeepGenesis::generate(REPOSITORY, VaultId::new([0x11u8; 16]), &principal, devices)
                .expect("genesis");
        (plan.pin().clone(), plan, principal, second)
    }

    #[test]
    fn a_validly_signed_current_envelope_for_a_removed_device_is_stale() {
        let (pin, plan, principal, _second) = fixture();
        let verified = plan.head().verified(&pin).expect("head");
        let epoch2 = EpochKey::generate(2).expect("epoch");
        let rotation = verified
            .revoke_device(
                &pin,
                &principal,
                &plan.head().record_cid().expect("cid"),
                plan.epoch_key(),
                epoch2,
                KeepId::from_bytes([4u8; 16]),
            )
            .expect("revoke");
        let verified2 = rotation
            .head()
            .verified_successor(&pin, &verified)
            .expect("successor");
        let index = KeepIndex::seal(
            &pin,
            &verified2,
            &principal,
            1,
            rotation.next_epoch_key(),
            &crate::keys::ObjectDek::from_bytes([9u8; 32]),
            vec![blob()],
        )
        .expect("index");

        // Take a pre-rotation device envelope, retarget it at the removed device
        // and the new epoch, and re-sign it with an authorized sender. A hostile
        // store can serve exactly this shape.
        let mut stale = plan.device_envelopes()[1].clone();
        stale.epoch = 2;
        stale.device_id = Some(KeepId::from_bytes([4u8; 16]));
        stale.signatures.clear();
        let value = crate::keep::record_value(&stale).expect("value");
        stale.signatures.push(
            sign_keep_record(&value, &principal, REPOSITORY).expect("re-sign stale envelope"),
        );
        stale
            .verify(&pin, &verified2)
            .expect("the stale record is structurally valid");
        assert_eq!(stale.signatures().len(), 1);
        let _: &[KeepSignature] = stale.signatures();

        let report = KeepAuditor::audit(
            &pin,
            &verified2,
            None,
            None,
            &[
                stale,
                rotation.device_envelopes()[0].clone(),
                rotation.recovery_envelope().clone(),
            ],
            std::slice::from_ref(rotation.epoch_link()),
            &index,
        )
        .expect("audit");
        assert_eq!(report.stale(), 1);
        assert_eq!(report.missing(), 0);
        assert!(!report.is_clean());
    }
}
