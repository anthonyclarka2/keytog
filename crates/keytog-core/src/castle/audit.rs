//! Castle head continuity, the Box/Epoch Auditor, and coverage reports.
//!
//! The auditor works from a [`VerifiedCastleHead`] and the records a repository
//! returned. It checks structure, sender authorization, signatures, PUK chains,
//! epoch-link chains, and current-epoch coverage. It never opens key material;
//! opening is the caller's responsibility after a clean audit.

use std::collections::{BTreeMap, BTreeSet};

use crate::castle::{
    CastleAuditError, CastleEpochLink, CastleError, CastleMember, Cenvelope, DeviceEnvelope,
    PukRotation, VerifiedCastleHead,
};
use crate::town::TownTrustPin;

/// How a verified head relates to the local checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CastleCheckpointStatus {
    /// No checkpoint exists; the head is a new baseline.
    NoCheckpoint,
    /// The head exactly matches the checkpoint.
    Current,
    /// The head is the direct successor of the checkpoint.
    DirectSuccessor,
    /// The head is more than one sequence newer; continuity is unproven.
    Gap,
}

impl CastleCheckpointStatus {
    /// Returns whether continuity back to the checkpoint is proven.
    #[must_use]
    pub const fn is_checked(self) -> bool {
        matches!(self, Self::Current | Self::DirectSuccessor)
    }
}

/// Compares a verified head with an optional local checkpoint.
///
/// # Errors
///
/// Returns [`CastleError::HeadRollback`] when the head is older,
/// [`CastleError::HeadEquivocation`] for two different heads at one sequence,
/// [`CastleError::EpochRegression`] for a lower epoch, or a successor continuity
/// error when the head is exactly one sequence newer.
pub fn compare_checkpoint(
    head: &VerifiedCastleHead<'_>,
    checkpoint: Option<&VerifiedCastleHead<'_>>,
) -> Result<CastleCheckpointStatus, CastleError> {
    let Some(checkpoint) = checkpoint else {
        return Ok(CastleCheckpointStatus::NoCheckpoint);
    };
    if head.head_seq() < checkpoint.head_seq() {
        return Err(CastleError::HeadRollback);
    }
    if head.head_seq() == checkpoint.head_seq() {
        if head.record_cid()? != checkpoint.record_cid()? {
            return Err(CastleError::HeadEquivocation);
        }
        if head.epoch() != checkpoint.epoch() {
            return Err(CastleError::EpochRegression);
        }
        return Ok(CastleCheckpointStatus::Current);
    }
    if head.epoch() < checkpoint.epoch() {
        return Err(CastleError::EpochRegression);
    }
    if checkpoint.head_seq().checked_add(1) == Some(head.head_seq()) {
        head.check_successor(checkpoint.head())?;
        return Ok(CastleCheckpointStatus::DirectSuccessor);
    }
    Ok(CastleCheckpointStatus::Gap)
}

/// Coverage for one member in a Castle audit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CastleMemberAudit {
    member_id: crate::castle::CastleId,
    active: bool,
    active_devices: usize,
    current_cenvelopes: usize,
    current_device_envelopes: usize,
}

impl CastleMemberAudit {
    /// Returns the member identifier.
    #[must_use]
    pub const fn member_id(&self) -> crate::castle::CastleId {
        self.member_id
    }

    /// Returns whether the member is active at the audited head.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Returns the number of active devices.
    #[must_use]
    pub const fn active_devices(&self) -> usize {
        self.active_devices
    }

    /// Returns the number of usable current-epoch cenvelopes.
    #[must_use]
    pub const fn current_cenvelopes(&self) -> usize {
        self.current_cenvelopes
    }

    /// Returns the number of active devices with a current-PUK envelope.
    #[must_use]
    pub const fn current_device_envelopes(&self) -> usize {
        self.current_device_envelopes
    }
}

/// The result of a Castle audit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CastleAuditReport {
    checkpoint: CastleCheckpointStatus,
    rollback_checked: bool,
    members: Vec<CastleMemberAudit>,
    epoch_links: usize,
    puk_rotations: usize,
    stale: usize,
    missing: usize,
}

impl CastleAuditReport {
    /// Returns the checkpoint relation.
    #[must_use]
    pub const fn checkpoint(&self) -> CastleCheckpointStatus {
        self.checkpoint
    }

    /// Returns whether head continuity back to the checkpoint is proven.
    #[must_use]
    pub const fn rollback_checked(&self) -> bool {
        self.rollback_checked
    }

    /// Returns per-member coverage.
    #[must_use]
    pub fn members(&self) -> &[CastleMemberAudit] {
        &self.members
    }

    /// Returns the number of verified epoch links.
    #[must_use]
    pub const fn epoch_links(&self) -> usize {
        self.epoch_links
    }

    /// Returns the number of verified PUK rotations.
    #[must_use]
    pub const fn puk_rotations(&self) -> usize {
        self.puk_rotations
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

    /// Returns whether the audit found no stale or missing records.
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.stale == 0 && self.missing == 0
    }

    /// Rejects an unclean report.
    ///
    /// # Errors
    ///
    /// Returns [`CastleAuditError::Unclean`] when stale or missing records were
    /// counted.
    pub fn require_clean(self) -> Result<Self, CastleError> {
        if self.is_clean() {
            Ok(self)
        } else {
            Err(CastleAuditError::Unclean {
                stale: self.stale,
                missing: self.missing,
            }
            .into())
        }
    }
}

/// Structural and coverage audit for a Castle state.
pub struct CastleAuditor;

impl CastleAuditor {
    /// Audits a verified head and the records loaded for it.
    ///
    /// Structural errors (bad signatures, unknown senders, duplicate keys, a
    /// broken epoch or PUK chain) return an error. Stale and missing records are
    /// counted in the report; call [`CastleAuditReport::require_clean`] before
    /// using the state for a membership change, grant, or head update.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError`] for a malformed record, an unknown or inactive
    /// sender, duplicate PUK/device keys, a broken or branched epoch/PUK chain,
    /// or a checkpoint continuity violation.
    pub fn audit(
        trust_pin: &TownTrustPin,
        head: &VerifiedCastleHead<'_>,
        checkpoint: Option<&VerifiedCastleHead<'_>>,
        cenvelopes: &[Cenvelope],
        device_envelopes: &[DeviceEnvelope],
        rotations: &[PukRotation],
        epoch_links: &[CastleEpochLink],
    ) -> Result<CastleAuditReport, CastleError> {
        head.ensure_trust_pin(trust_pin)?;
        if let Some(checkpoint) = checkpoint {
            checkpoint.ensure_trust_pin(trust_pin)?;
        }
        let checkpoint_status = compare_checkpoint(head, checkpoint)?;
        let rollback_checked = checkpoint_status.is_checked();

        let mut puk_keys = BTreeSet::new();
        for member in head.members() {
            if !puk_keys.insert(member.puk_key().as_slice().to_vec()) {
                return Err(CastleAuditError::DuplicatePukKey.into());
            }
        }
        let mut signing_keys = BTreeSet::new();
        let mut wrap_keys = BTreeSet::new();
        for device in head.devices() {
            if !signing_keys.insert(device.signing_key().to_string())
                || !wrap_keys.insert(device.wrap_key().as_slice().to_vec())
            {
                return Err(CastleAuditError::DuplicateDeviceKey.into());
            }
        }

        let puk_chains = build_puk_chains(trust_pin, head, rotations)?;
        let epoch_links_checked = audit_epoch_links(trust_pin, head, epoch_links)?;

        let mut member_coverage: BTreeMap<crate::castle::CastleId, usize> = head
            .members()
            .iter()
            .map(|member| (member.member_id(), 0))
            .collect();
        let mut stale = 0usize;
        let mut missing = 0usize;

        for envelope in cenvelopes {
            let Some(member) = head.member(envelope.member_id()) else {
                stale += 1;
                continue;
            };
            let chain = puk_chains
                .get(&member.member_id())
                .ok_or(CastleError::UnknownMember)?;
            if chain.get(&envelope.puk_id()) != Some(&envelope.puk_generation()) {
                stale += 1;
                continue;
            }
            if envelope.epoch() == head.epoch() && !member.is_active_at(head.head_seq()) {
                stale += 1;
                continue;
            }
            if envelope.epoch() == head.epoch() && member.is_active_at(head.head_seq()) {
                *member_coverage.entry(member.member_id()).or_default() += 1;
            }
            envelope.verify(trust_pin, head)?;
        }

        let mut device_coverage = BTreeSet::new();
        for envelope in device_envelopes {
            let Some(member) = head.member(envelope.member_id()) else {
                stale += 1;
                continue;
            };
            let Some(device) = head.device(envelope.device_id()) else {
                stale += 1;
                continue;
            };
            if device.member_id() != envelope.member_id() {
                stale += 1;
                continue;
            }
            let chain = puk_chains
                .get(&member.member_id())
                .ok_or(CastleError::UnknownMember)?;
            if chain.get(&envelope.puk_id()) != Some(&envelope.puk_generation()) {
                stale += 1;
                continue;
            }
            let member_active = member.is_active_at(head.head_seq());
            let device_active = device.is_active_at(head.head_seq());
            if member_active
                && !device_active
                && envelope.puk_generation() >= member.puk_generation()
            {
                stale += 1;
                continue;
            }
            if member_active
                && device_active
                && envelope.puk_generation() == member.puk_generation()
                && envelope.puk_id() == member.puk_id()
            {
                device_coverage.insert(device.device_id());
            }
            envelope.verify(trust_pin, head)?;
        }

        for member in head.members() {
            if !member.is_active_at(head.head_seq()) {
                continue;
            }
            if member_coverage
                .get(&member.member_id())
                .copied()
                .unwrap_or(0)
                == 0
            {
                missing += 1;
            }
            for device in head.devices().iter().filter(|device| {
                device.member_id() == member.member_id() && device.is_active_at(head.head_seq())
            }) {
                if !device_coverage.contains(&device.device_id()) {
                    missing += 1;
                }
            }
        }

        let members = head
            .members()
            .iter()
            .map(|member| {
                let active = member.is_active_at(head.head_seq());
                let devices: Vec<_> = head
                    .devices()
                    .iter()
                    .filter(|device| {
                        device.member_id() == member.member_id()
                            && device.is_active_at(head.head_seq())
                    })
                    .collect();
                CastleMemberAudit {
                    member_id: member.member_id(),
                    active,
                    active_devices: devices.len(),
                    current_cenvelopes: member_coverage
                        .get(&member.member_id())
                        .copied()
                        .unwrap_or(0),
                    current_device_envelopes: devices
                        .iter()
                        .filter(|device| device_coverage.contains(&device.device_id()))
                        .count(),
                }
            })
            .collect();

        Ok(CastleAuditReport {
            checkpoint: checkpoint_status,
            rollback_checked,
            members,
            epoch_links: epoch_links_checked,
            puk_rotations: rotations.len(),
            stale,
            missing,
        })
    }
}

fn build_puk_chains(
    trust_pin: &TownTrustPin,
    head: &VerifiedCastleHead<'_>,
    rotations: &[PukRotation],
) -> Result<BTreeMap<crate::castle::CastleId, BTreeMap<crate::castle::CastleId, u64>>, CastleError>
{
    let mut by_member: BTreeMap<_, BTreeMap<_, &PukRotation>> = BTreeMap::new();
    for rotation in rotations {
        rotation.verify(trust_pin, head)?;
        let member = head
            .member(rotation.member_id())
            .ok_or(CastleError::UnknownMember)?;
        if rotation.generation() == member.puk_generation()
            && rotation.to_puk_key().as_slice() != member.puk_key().as_slice()
        {
            return Err(CastleError::RotationMismatch);
        }
        if by_member
            .entry(rotation.member_id())
            .or_default()
            .insert(rotation.to_puk_id(), rotation)
            .is_some()
        {
            return Err(CastleError::ChainBranch);
        }
    }

    let mut chains = BTreeMap::new();
    for member in head.members() {
        let empty = BTreeMap::new();
        let rotations = by_member.get(&member.member_id()).unwrap_or(&empty);
        let reachable = reachable_puks(member, rotations)?;
        for rotation in rotations.values() {
            if reachable.get(&rotation.to_puk_id()) != Some(&rotation.generation()) {
                return Err(CastleError::ChainBranch);
            }
        }
        chains.insert(member.member_id(), reachable);
    }
    Ok(chains)
}

fn reachable_puks(
    member: &CastleMember,
    rotations: &BTreeMap<crate::castle::CastleId, &PukRotation>,
) -> Result<BTreeMap<crate::castle::CastleId, u64>, CastleError> {
    let mut reachable = BTreeMap::new();
    reachable.insert(member.puk_id(), member.puk_generation());
    let mut puk_id = member.puk_id();
    let mut generation = member.puk_generation();
    while generation > 1 {
        let rotation = rotations.get(&puk_id).ok_or(CastleError::PukChainBroken)?;
        if rotation.generation() != generation {
            return Err(CastleError::PukChainBroken);
        }
        puk_id = rotation.from_puk_id();
        generation -= 1;
        if reachable.insert(puk_id, generation).is_some() {
            return Err(CastleError::ChainBranch);
        }
    }
    Ok(reachable)
}

fn audit_epoch_links(
    trust_pin: &TownTrustPin,
    head: &VerifiedCastleHead<'_>,
    epoch_links: &[CastleEpochLink],
) -> Result<usize, CastleError> {
    let mut by_from = BTreeMap::new();
    for link in epoch_links {
        link.verify(trust_pin, head)?;
        if by_from.insert(link.from_epoch(), link).is_some() {
            return Err(CastleError::ChainBranch);
        }
    }
    let mut checked = 0usize;
    for epoch in (2..=head.epoch()).rev() {
        let link = by_from.get(&(epoch - 1)).ok_or(CastleError::ChainBroken)?;
        if link.to_epoch() != epoch {
            return Err(CastleError::ChainBroken);
        }
        checked += 1;
    }
    Ok(checked)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::castle::keys::sign_castle_record;
    use crate::castle::{
        CastleDevice, CastleHead, CastleId, CastleMember, CastleRotationParams,
        DeviceRevocationParams, DeviceSigningKey, DeviceWrapKey, Puk, record_value,
    };
    use crate::container::VaultId;
    use crate::keys::EpochKey;
    use crate::town::TakSigningKey;

    const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";

    struct Fixture {
        pin: TownTrustPin,
        tak: TakSigningKey,
        head: CastleHead,
        principal: CastleMember,
        principal_puk: Puk,
        principal_device: CastleDevice,
        principal_signing: DeviceSigningKey,
        second_device: CastleDevice,
        principal_second: CastleDevice,
        principal_second_signing: DeviceSigningKey,
        second: CastleMember,
        second_puk: Puk,
        second_signing: DeviceSigningKey,
    }

    fn fixture() -> Fixture {
        let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
        let pin =
            TownTrustPin::new(REPOSITORY, VaultId::new([0x11; 16]), &tak.did_key()).expect("pin");
        let principal_puk = Puk::from_seed(&[2u8; 32]);
        let principal = CastleMember::new(
            CastleId::from_bytes([1u8; 16]),
            CastleId::from_bytes([2u8; 16]),
            &principal_puk.public_key(),
            1,
            1,
        );
        let principal_signing = DeviceSigningKey::from_seed(&[3u8; 32]).expect("signing");
        let principal_device = CastleDevice::new(
            CastleId::from_bytes([3u8; 16]),
            principal.member_id(),
            &principal_signing.public_key(),
            &DeviceWrapKey::from_seed(&[103u8; 32]).public_key(),
            1,
        );
        let mut head = CastleHead::genesis(
            &pin,
            &tak,
            principal.clone(),
            vec![principal_device.clone()],
        )
        .expect("genesis");

        let principal_second_signing =
            DeviceSigningKey::from_seed(&[7u8; 32]).expect("second signing");
        let principal_second = CastleDevice::new(
            CastleId::from_bytes([7u8; 16]),
            principal.member_id(),
            &principal_second_signing.public_key(),
            &DeviceWrapKey::from_seed(&[107u8; 32]).public_key(),
            2,
        );
        head = head
            .add_device(&pin, &tak, principal_second.clone())
            .expect("add device");

        let second_puk = Puk::from_seed(&[5u8; 32]);
        let second = CastleMember::new(
            CastleId::from_bytes([4u8; 16]),
            CastleId::from_bytes([5u8; 16]),
            &second_puk.public_key(),
            1,
            3,
        );
        let second_signing = DeviceSigningKey::from_seed(&[6u8; 32]).expect("second signing");
        let second_device = CastleDevice::new(
            CastleId::from_bytes([6u8; 16]),
            second.member_id(),
            &second_signing.public_key(),
            &DeviceWrapKey::from_seed(&[106u8; 32]).public_key(),
            3,
        );
        head = head
            .add_member(&pin, &tak, second.clone(), vec![second_device.clone()])
            .expect("add member");
        Fixture {
            pin,
            tak,
            head,
            principal,
            principal_puk,
            principal_device,
            principal_signing,
            second_device,
            principal_second,
            principal_second_signing,
            second,
            second_puk,
            second_signing,
        }
    }

    fn records(fixture: &Fixture, head: &CastleHead) -> (Vec<Cenvelope>, Vec<DeviceEnvelope>) {
        let verified = head.verified(&fixture.pin).expect("head");
        let epoch_key = EpochKey::from_bytes(1, [0x30; 32]);
        let mut cenvelopes = Vec::new();
        for member in [&fixture.principal, &fixture.second] {
            cenvelopes.push(
                Cenvelope::seal(
                    &fixture.pin,
                    &verified,
                    &fixture.principal_signing,
                    member.member_id(),
                    &epoch_key,
                )
                .expect("cenvelope"),
            );
        }
        let device_envelopes = [
            (
                &fixture.principal_device,
                &fixture.principal_signing,
                &fixture.principal_puk,
            ),
            (
                &fixture.principal_second,
                &fixture.principal_second_signing,
                &fixture.principal_puk,
            ),
            (
                &fixture.second_device,
                &fixture.second_signing,
                &fixture.second_puk,
            ),
        ]
        .into_iter()
        .map(|(device, signing, puk)| {
            DeviceEnvelope::seal(&fixture.pin, &verified, signing, device.device_id(), puk)
                .expect("device envelope")
        })
        .collect();
        (cenvelopes, device_envelopes)
    }

    fn resign_cenvelope(envelope: &mut Cenvelope, signer: &DeviceSigningKey, pin: &TownTrustPin) {
        envelope.signatures.clear();
        let value = record_value(envelope).expect("value");
        envelope
            .signatures
            .push(sign_castle_record(&value, signer, pin.repository_did()).expect("sign"));
    }

    fn resign_device_envelope(
        envelope: &mut DeviceEnvelope,
        signer: &DeviceSigningKey,
        pin: &TownTrustPin,
    ) {
        envelope.signatures.clear();
        let value = record_value(envelope).expect("value");
        envelope
            .signatures
            .push(sign_castle_record(&value, signer, pin.repository_did()).expect("sign"));
    }

    #[test]
    fn unknown_sender_is_rejected() {
        let fixture = fixture();
        let (mut cenvelopes, device_envelopes) = records(&fixture, &fixture.head);
        cenvelopes[0].sender_device_id = CastleId::from_bytes([0xEE; 16]);
        resign_cenvelope(&mut cenvelopes[0], &fixture.principal_signing, &fixture.pin);
        let verified = fixture.head.verified(&fixture.pin).expect("head");
        assert!(matches!(
            CastleAuditor::audit(
                &fixture.pin,
                &verified,
                None,
                &cenvelopes,
                &device_envelopes,
                &[],
                &[],
            ),
            Err(CastleError::UnknownDevice)
        ));
    }

    #[test]
    fn stale_puk_envelope_is_counted() {
        let fixture = fixture();
        let (mut cenvelopes, device_envelopes) = records(&fixture, &fixture.head);
        cenvelopes[0].puk_id = CastleId::from_bytes([0xEF; 16]);
        resign_cenvelope(&mut cenvelopes[0], &fixture.principal_signing, &fixture.pin);
        let verified = fixture.head.verified(&fixture.pin).expect("head");
        let report = CastleAuditor::audit(
            &fixture.pin,
            &verified,
            None,
            &cenvelopes,
            &device_envelopes,
            &[],
            &[],
        )
        .expect("audit");
        assert_eq!(report.stale(), 1);
        assert_eq!(report.missing(), 1);
        assert!(matches!(
            report.require_clean(),
            Err(CastleError::Audit(CastleAuditError::Unclean {
                stale: 1,
                missing: 1
            }))
        ));
    }

    #[test]
    fn envelope_for_a_revoked_member_is_stale() {
        let fixture = fixture();
        let verified = fixture.head.verified(&fixture.pin).expect("head");
        let current = EpochKey::from_bytes(1, [0x30; 32]);
        let next = EpochKey::from_bytes(2, [0x31; 32]);
        let plan = verified
            .revoke_member(
                CastleRotationParams {
                    trust_pin: &fixture.pin,
                    tak: &fixture.tak,
                    principal_signer: &fixture.principal_signing,
                    current_epoch_key: &current,
                    next_epoch_key: &next,
                },
                fixture.second.member_id(),
            )
            .expect("revoke");
        let new_head = plan.head().verified(&fixture.pin).expect("new head");
        let (mut cenvelopes, device_envelopes) = records(&fixture, &fixture.head);
        let stale = cenvelopes
            .iter_mut()
            .find(|envelope| envelope.member_id() == fixture.second.member_id())
            .expect("second envelope");
        stale.epoch = 2;
        resign_cenvelope(stale, &fixture.principal_signing, &fixture.pin);
        let mut all_cenvelopes = plan.cenvelopes().to_vec();
        all_cenvelopes.push(stale.clone());

        let report = CastleAuditor::audit(
            &fixture.pin,
            &new_head,
            Some(&verified),
            &all_cenvelopes,
            &device_envelopes,
            &[],
            std::slice::from_ref(plan.epoch_link()),
        )
        .expect("audit");
        assert_eq!(report.stale(), 1);
        assert!(!report.is_clean());
        assert!(report.require_clean().is_err());
    }

    #[test]
    fn envelope_for_a_revoked_device_at_the_new_generation_is_stale() {
        let fixture = fixture();
        let verified = fixture.head.verified(&fixture.pin).expect("head");
        let current = EpochKey::from_bytes(1, [0x30; 32]);
        let next = EpochKey::from_bytes(2, [0x31; 32]);
        let new_puk = Puk::from_seed(&[0x40; 32]);
        let plan = verified
            .revoke_device(
                DeviceRevocationParams {
                    epoch: CastleRotationParams {
                        trust_pin: &fixture.pin,
                        tak: &fixture.tak,
                        principal_signer: &fixture.principal_signing,
                        current_epoch_key: &current,
                        next_epoch_key: &next,
                    },
                    member_signer: &fixture.principal_signing,
                    from_puk_id: fixture.principal.puk_id(),
                    current_puk: &fixture.principal_puk,
                    next_puk: &new_puk,
                },
                fixture.principal_second.device_id(),
            )
            .expect("revoke device");
        let new_head = plan.head().verified(&fixture.pin).expect("new head");

        let (_, mut device_envelopes) = records(&fixture, &fixture.head);
        let stale = device_envelopes
            .iter_mut()
            .find(|envelope| envelope.device_id() == fixture.principal_second.device_id())
            .expect("removed device envelope");
        stale.puk_id = plan.puk_rotation().to_puk_id();
        stale.puk_generation = 2;
        resign_device_envelope(stale, &fixture.principal_signing, &fixture.pin);
        let mut all_device_envelopes = plan.device_envelopes().to_vec();
        all_device_envelopes.extend(device_envelopes);

        let report = CastleAuditor::audit(
            &fixture.pin,
            &new_head,
            Some(&verified),
            plan.rotation().cenvelopes(),
            &all_device_envelopes,
            std::slice::from_ref(plan.puk_rotation()),
            std::slice::from_ref(plan.rotation().epoch_link()),
        )
        .expect("audit");
        assert_eq!(report.stale(), 1);
        assert!(!report.is_clean());
        assert!(report.require_clean().is_err());
    }
}
