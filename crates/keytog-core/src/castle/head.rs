//! TAK-signed Castle head, membership history, and head transitions.

use std::collections::BTreeSet;
use std::fmt;

use atproto_dasl::CidCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::castle::keys::{CastleSignature, CastleSigner, castle_content_cid, sign_castle_record};
use crate::castle::{CASTLE_HEAD_TYPE, CASTLE_SIGNATURE_TYPE, CASTLE_ZONE, CastleError, CastleId};
use crate::datamodel;
use crate::keys::XWingPublicKey;
use crate::town::validate::parse_record_cid;
use crate::town::{Bytes, MAX_SAFE_INTEGER, TakSigningKey, TownTrustPin};

use super::keys::DevicePublicKey;

/// Default maximum member history entries in one head.
pub const DEFAULT_MAX_MEMBERS: usize = 256;

/// Default maximum device history entries in one head.
pub const DEFAULT_MAX_DEVICES: usize = 1024;

/// Hard ceiling for a caller-selected member history bound.
pub const MAX_HISTORY_MEMBERS: usize = 4096;

/// Hard ceiling for a caller-selected device history bound.
pub const MAX_HISTORY_DEVICES: usize = 16_384;

/// Caller-selected bounds for Castle history validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CastleHistoryLimits {
    /// Maximum retained member entries, active and removed.
    pub max_members: usize,
    /// Maximum retained device entries, active and removed.
    pub max_devices: usize,
}

impl Default for CastleHistoryLimits {
    fn default() -> Self {
        Self {
            max_members: DEFAULT_MAX_MEMBERS,
            max_devices: DEFAULT_MAX_DEVICES,
        }
    }
}

impl CastleHistoryLimits {
    /// Creates a limit pair.
    #[must_use]
    pub const fn new(max_members: usize, max_devices: usize) -> Self {
        Self {
            max_members,
            max_devices,
        }
    }
}

/// A member entry in a Castle head.
///
/// Removed members stay in the array with `removedAtSeq` so old envelopes remain
/// sender-verifiable.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CastleMember {
    pub(crate) member_id: CastleId,
    pub(crate) puk_id: CastleId,
    pub(crate) puk_key: Bytes,
    pub(crate) puk_generation: u64,
    pub(crate) added_at_seq: u64,
    pub(crate) removed_at_seq: Option<u64>,
}

impl CastleMember {
    /// Builds a member entry. The caller supplies the head sequence at which
    /// the member became active.
    #[must_use]
    pub fn new(
        member_id: CastleId,
        puk_id: CastleId,
        puk_key: &XWingPublicKey,
        puk_generation: u64,
        added_at_seq: u64,
    ) -> Self {
        Self {
            member_id,
            puk_id,
            puk_key: Bytes::new(puk_key.to_bytes().to_vec()),
            puk_generation,
            added_at_seq,
            removed_at_seq: None,
        }
    }

    /// Returns the member identifier.
    #[must_use]
    pub const fn member_id(&self) -> CastleId {
        self.member_id
    }

    /// Returns the current PUK identifier.
    #[must_use]
    pub const fn puk_id(&self) -> CastleId {
        self.puk_id
    }

    /// Returns the encoded XWing PUK public key.
    #[must_use]
    pub fn puk_key(&self) -> &Bytes {
        &self.puk_key
    }

    /// Returns the PUK generation.
    #[must_use]
    pub const fn puk_generation(&self) -> u64 {
        self.puk_generation
    }

    /// Returns the head sequence at which the member was added.
    #[must_use]
    pub const fn added_at_seq(&self) -> u64 {
        self.added_at_seq
    }

    /// Returns the head sequence at which the member was removed.
    #[must_use]
    pub const fn removed_at_seq(&self) -> Option<u64> {
        self.removed_at_seq
    }

    /// Returns whether the member is active at head sequence `seq`.
    #[must_use]
    pub fn is_active_at(&self, seq: u64) -> bool {
        active_at(self.added_at_seq, self.removed_at_seq, seq)
    }
}

/// A device entry in a Castle head.
///
/// Removed devices stay in the array with `removedAtSeq` so their old
/// signatures remain attributable.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CastleDevice {
    pub(crate) device_id: CastleId,
    pub(crate) member_id: CastleId,
    pub(crate) signing_key: String,
    pub(crate) wrap_key: Bytes,
    pub(crate) added_at_seq: u64,
    pub(crate) removed_at_seq: Option<u64>,
}

impl CastleDevice {
    /// Builds a device entry bound to one member.
    #[must_use]
    pub fn new(
        device_id: CastleId,
        member_id: CastleId,
        signing_key: &DevicePublicKey,
        wrap_key: &XWingPublicKey,
        added_at_seq: u64,
    ) -> Self {
        Self {
            device_id,
            member_id,
            signing_key: signing_key.did_key().to_string(),
            wrap_key: Bytes::new(wrap_key.to_bytes().to_vec()),
            added_at_seq,
            removed_at_seq: None,
        }
    }

    /// Returns the device identifier.
    #[must_use]
    pub const fn device_id(&self) -> CastleId {
        self.device_id
    }

    /// Returns the owning member identifier.
    #[must_use]
    pub const fn member_id(&self) -> CastleId {
        self.member_id
    }

    /// Returns the device signing `did:key`.
    #[must_use]
    pub fn signing_key(&self) -> &str {
        &self.signing_key
    }

    /// Returns the encoded XWing device wrap key.
    #[must_use]
    pub fn wrap_key(&self) -> &Bytes {
        &self.wrap_key
    }

    /// Returns the head sequence at which the device was added.
    #[must_use]
    pub const fn added_at_seq(&self) -> u64 {
        self.added_at_seq
    }

    /// Returns the head sequence at which the device was removed.
    #[must_use]
    pub const fn removed_at_seq(&self) -> Option<u64> {
        self.removed_at_seq
    }

    /// Returns whether the device is active at head sequence `seq`.
    #[must_use]
    pub fn is_active_at(&self, seq: u64) -> bool {
        active_at(self.added_at_seq, self.removed_at_seq, seq)
    }
}

/// A `dev.keytog.castleHead` record.
///
/// The head is the only signed source of Castle membership and current epoch
/// state. Envelopes and epoch links never define membership.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CastleHead {
    #[serde(rename = "$type")]
    pub(crate) record_type: String,
    pub(crate) vault_id: String,
    pub(crate) zone: String,
    pub(crate) head_seq: u64,
    pub(crate) prev: Option<String>,
    pub(crate) epoch: u64,
    pub(crate) principal_member_id: CastleId,
    pub(crate) members: Vec<CastleMember>,
    pub(crate) devices: Vec<CastleDevice>,
    #[serde(default)]
    pub(crate) signatures: Vec<CastleSignature>,
}

/// A Castle head that passed static validation and TAK signature verification.
///
/// Castle records must be verified against a head the pinned TAK signed. Taking
/// this type instead of `&CastleHead` makes that precondition part of the
/// interface rather than caller discipline.
#[derive(Clone, Copy)]
pub struct VerifiedCastleHead<'a> {
    head: &'a CastleHead,
    tak_did_key: &'a str,
}

impl<'a> VerifiedCastleHead<'a> {
    /// Returns the verified head.
    #[must_use]
    pub fn head(&self) -> &'a CastleHead {
        self.head
    }

    /// Returns whether this head was verified under `trust_pin`.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::TakSignerMismatch`] when the pin names a
    /// different TAK. Record verification calls this before trusting the head.
    pub fn ensure_trust_pin(&self, trust_pin: &TownTrustPin) -> Result<(), CastleError> {
        if self.tak_did_key == trust_pin.tak_did_key() {
            Ok(())
        } else {
            Err(CastleError::TakSignerMismatch)
        }
    }
}

impl std::ops::Deref for VerifiedCastleHead<'_> {
    type Target = CastleHead;

    fn deref(&self) -> &Self::Target {
        self.head
    }
}

impl fmt::Debug for VerifiedCastleHead<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedCastleHead")
            .field("head_seq", &self.head.head_seq)
            .field("epoch", &self.head.epoch)
            .finish_non_exhaustive()
    }
}

impl CastleHead {
    /// Verifies this head with default history limits and returns a value that
    /// Castle record APIs accept.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::verify`].
    pub fn verified<'a>(
        &'a self,
        trust_pin: &'a TownTrustPin,
    ) -> Result<VerifiedCastleHead<'a>, CastleError> {
        self.verify(trust_pin)?;
        Ok(VerifiedCastleHead {
            head: self,
            tak_did_key: trust_pin.tak_did_key(),
        })
    }

    /// Verifies this head with explicit history limits and returns a value that
    /// Castle record APIs accept.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::verify_with_limits`].
    pub fn verified_with_limits<'a>(
        &'a self,
        trust_pin: &'a TownTrustPin,
        limits: &CastleHistoryLimits,
    ) -> Result<VerifiedCastleHead<'a>, CastleError> {
        self.verify_with_limits(trust_pin, limits)?;
        Ok(VerifiedCastleHead {
            head: self,
            tak_did_key: trust_pin.tak_did_key(),
        })
    }
}

impl CastleHead {
    /// Creates the genesis head at `headSeq = 1`, `epoch = 1`, `prev = null`.
    ///
    /// The head is signed by the pinned TAK. The principal must carry at least
    /// one device, added at sequence 1.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::TakSignerMismatch`] when the signer is not the
    /// pinned TAK, [`CastleError::InvalidHistory`] for a malformed genesis, or a
    /// signature/encoding error.
    pub fn genesis(
        trust_pin: &TownTrustPin,
        tak_signer: &TakSigningKey,
        principal_member: CastleMember,
        principal_devices: Vec<CastleDevice>,
    ) -> Result<Self, CastleError> {
        if tak_signer.did_key() != trust_pin.tak_did_key() {
            return Err(CastleError::TakSignerMismatch);
        }
        if principal_member.added_at_seq != 1 || principal_devices.is_empty() {
            return Err(CastleError::InvalidHistory);
        }
        if principal_devices.iter().any(|device| {
            device.member_id != principal_member.member_id || device.added_at_seq != 1
        }) {
            return Err(CastleError::InvalidHistory);
        }

        let mut head = Self {
            record_type: CASTLE_HEAD_TYPE.to_string(),
            vault_id: trust_pin.vault_id_text().to_string(),
            zone: CASTLE_ZONE.to_string(),
            head_seq: 1,
            prev: None,
            epoch: 1,
            principal_member_id: principal_member.member_id,
            members: vec![principal_member],
            devices: principal_devices,
            signatures: Vec::new(),
        };
        head.validate_static(trust_pin, &CastleHistoryLimits::default())?;
        head.sign_in_place(tak_signer, trust_pin.repository_did())?;
        Ok(head)
    }

    /// Returns a successor head that adds one member and its initial devices.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::TakSignerMismatch`] when the signer is not the
    /// pinned TAK, [`CastleError::InvalidHistory`] for entries not bound to the
    /// new sequence, [`CastleError::DuplicateMemberId`] for a reused identifier,
    /// or a signature/encoding error.
    pub fn add_member(
        &self,
        trust_pin: &TownTrustPin,
        tak_signer: &TakSigningKey,
        member: CastleMember,
        devices: Vec<CastleDevice>,
    ) -> Result<Self, CastleError> {
        if devices.is_empty() {
            return Err(CastleError::InvalidHistory);
        }
        self.next(trust_pin, tak_signer, |members, all_devices, next_seq| {
            if member.added_at_seq != next_seq
                || devices.iter().any(|device| {
                    device.member_id != member.member_id || device.added_at_seq != next_seq
                })
            {
                return Err(CastleError::InvalidHistory);
            }
            if members
                .iter()
                .any(|existing| existing.member_id == member.member_id)
            {
                return Err(CastleError::DuplicateMemberId);
            }
            members.push(member);
            all_devices.extend(devices);
            Ok(())
        })
    }

    /// Returns a successor head that adds one device to an active member.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::TakSignerMismatch`] when the signer is not the
    /// pinned TAK, [`CastleError::InvalidHistory`] for an entry not bound to the
    /// new sequence, [`CastleError::UnknownMember`] when the member is absent or
    /// removed, [`CastleError::DuplicateDeviceId`] for a reused identifier, or a
    /// signature/encoding error.
    pub fn add_device(
        &self,
        trust_pin: &TownTrustPin,
        tak_signer: &TakSigningKey,
        device: CastleDevice,
    ) -> Result<Self, CastleError> {
        self.next(trust_pin, tak_signer, |members, devices, next_seq| {
            let member = members
                .iter()
                .find(|member| member.member_id == device.member_id)
                .ok_or(CastleError::UnknownMember)?;
            if !member.is_active_at(next_seq) {
                return Err(CastleError::UnknownMember);
            }
            if device.added_at_seq != next_seq {
                return Err(CastleError::InvalidHistory);
            }
            if devices
                .iter()
                .any(|existing| existing.device_id == device.device_id)
            {
                return Err(CastleError::DuplicateDeviceId);
            }
            devices.push(device);
            Ok(())
        })
    }

    /// Returns a successor head that removes one member and all of its devices.
    ///
    /// This is the head-only transition. Phase 3 epoch rotation and PUK re-wrap
    /// are composed around it by the revocation plan.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::TakSignerMismatch`] when the signer is not the
    /// pinned TAK, [`CastleError::UnknownMember`] for an absent member,
    /// [`CastleError::InvalidHistory`] when the member is already removed,
    /// [`CastleError::PrincipalRemoval`] for the principal, or a
    /// signature/encoding error.
    #[cfg(test)]
    pub(crate) fn with_member_removed(
        &self,
        trust_pin: &TownTrustPin,
        tak_signer: &TakSigningKey,
        member_id: CastleId,
    ) -> Result<Self, CastleError> {
        if member_id == self.principal_member_id {
            return Err(CastleError::PrincipalRemoval);
        }
        self.next(trust_pin, tak_signer, |members, devices, next_seq| {
            remove_member_entries(members, devices, next_seq, member_id)
        })
    }

    /// Returns a successor head that removes one device from an active member.
    ///
    /// Removing a member's last active device fails; remove the member instead.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::TakSignerMismatch`] when the signer is not the
    /// pinned TAK, [`CastleError::UnknownDevice`] for an absent device,
    /// [`CastleError::InvalidHistory`] when the device is already removed, or
    /// [`CastleError::LastDevice`] when no other device for that member remains.
    #[cfg(test)]
    pub(crate) fn with_device_removed(
        &self,
        trust_pin: &TownTrustPin,
        tak_signer: &TakSigningKey,
        device_id: CastleId,
    ) -> Result<Self, CastleError> {
        self.next(trust_pin, tak_signer, |_, devices, next_seq| {
            remove_device_entries(devices, next_seq, device_id)
        })
    }

    /// Returns the record `$type`.
    #[must_use]
    pub fn record_type(&self) -> &str {
        &self.record_type
    }

    /// Returns the wire `vaultId`.
    #[must_use]
    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    /// Returns the zone.
    #[must_use]
    pub fn zone(&self) -> &str {
        &self.zone
    }

    /// Returns the head sequence.
    #[must_use]
    pub const fn head_seq(&self) -> u64 {
        self.head_seq
    }

    /// Returns the previous head record CID, or `None` at genesis.
    #[must_use]
    pub fn prev(&self) -> Option<&str> {
        self.prev.as_deref()
    }

    /// Returns the current Castle epoch.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Returns the principal member identifier.
    #[must_use]
    pub const fn principal_member_id(&self) -> CastleId {
        self.principal_member_id
    }

    /// Returns the member history.
    #[must_use]
    pub fn members(&self) -> &[CastleMember] {
        &self.members
    }

    /// Returns the device history.
    #[must_use]
    pub fn devices(&self) -> &[CastleDevice] {
        &self.devices
    }

    /// Returns the TAK signatures.
    #[must_use]
    pub fn signatures(&self) -> &[CastleSignature] {
        &self.signatures
    }

    /// Returns one member by identifier, including removed members.
    #[must_use]
    pub fn member(&self, member_id: CastleId) -> Option<&CastleMember> {
        self.members
            .iter()
            .find(|member| member.member_id == member_id)
    }

    /// Returns one device by identifier, including removed devices.
    #[must_use]
    pub fn device(&self, device_id: CastleId) -> Option<&CastleDevice> {
        self.devices
            .iter()
            .find(|device| device.device_id == device_id)
    }

    /// Returns whether `member_id` is active at head sequence `seq`.
    #[must_use]
    pub fn is_member_active_at(&self, member_id: CastleId, seq: u64) -> bool {
        self.member(member_id)
            .is_some_and(|member| member.is_active_at(seq))
    }

    /// Returns whether `device_id` is active at head sequence `seq`.
    #[must_use]
    pub fn is_device_active_at(&self, device_id: CastleId, seq: u64) -> bool {
        self.device(device_id)
            .is_some_and(|device| device.is_active_at(seq))
    }

    /// Returns whether `device_id` is an active principal device at `seq`.
    #[must_use]
    pub fn is_principal_device_active_at(&self, device_id: CastleId, seq: u64) -> bool {
        self.principal_device_at(device_id, seq).is_some()
    }

    pub(crate) fn principal_device_at(
        &self,
        device_id: CastleId,
        seq: u64,
    ) -> Option<&CastleDevice> {
        self.device(device_id).filter(|device| {
            device.member_id == self.principal_member_id && device.is_active_at(seq)
        })
    }

    /// Returns whether `device_id` belongs to `member_id` and both are active at
    /// `seq`.
    #[must_use]
    pub fn is_member_device_active_at(
        &self,
        member_id: CastleId,
        device_id: CastleId,
        seq: u64,
    ) -> bool {
        self.device(device_id).is_some_and(|device| {
            device.member_id == member_id
                && device.is_active_at(seq)
                && self.is_member_active_at(member_id, seq)
        })
    }

    /// Computes the record CID over the complete head, signatures included.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::Encoding`] or [`CastleError::DataModel`] if the
    /// record cannot be encoded.
    pub fn record_cid(&self) -> Result<CidCore, CastleError> {
        let value = to_value(self)?;
        datamodel::record_cid(&value).map_err(CastleError::from)
    }

    /// Computes one signature's content CID with this head's fields.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError`] if the content CID cannot be computed.
    pub fn content_cid_for(
        &self,
        signature: &CastleSignature,
        repository: &str,
    ) -> Result<CidCore, CastleError> {
        let value = to_value(self)?;
        castle_content_cid(&value, signature.key(), repository)
    }

    /// Revalidates and re-signs a head after a crate-internal state change.
    #[allow(dead_code)] // Phase 3.A5 revocation and rotation plans use this.
    pub(crate) fn re_sign(
        &mut self,
        trust_pin: &TownTrustPin,
        tak_signer: &TakSigningKey,
    ) -> Result<(), CastleError> {
        if tak_signer.did_key() != trust_pin.tak_did_key() {
            return Err(CastleError::TakSignerMismatch);
        }
        self.validate_static(trust_pin, &CastleHistoryLimits::default())?;
        self.sign_in_place(tak_signer, trust_pin.repository_did())
    }

    /// Verifies the head's static shape and TAK signature with default limits.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError`] for a malformed record, history violation,
    /// missing or non-TAK signature, or mismatched content CID.
    pub fn verify(&self, trust_pin: &TownTrustPin) -> Result<(), CastleError> {
        self.verify_with_limits(trust_pin, &CastleHistoryLimits::default())
    }

    /// Verifies the head's static shape and TAK signature.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError`] for a malformed record, history violation,
    /// missing or non-TAK signature, or mismatched content CID.
    pub fn verify_with_limits(
        &self,
        trust_pin: &TownTrustPin,
        limits: &CastleHistoryLimits,
    ) -> Result<(), CastleError> {
        self.validate_static(trust_pin, limits)?;
        let value = to_value(self)?;
        if self.signatures.is_empty() {
            return Err(CastleError::MissingSignatures);
        }
        for signature in &self.signatures {
            if signature.record_type != CASTLE_SIGNATURE_TYPE {
                return Err(CastleError::InvalidRecordType {
                    expected: CASTLE_SIGNATURE_TYPE,
                });
            }
            if signature.key != trust_pin.tak_did_key() {
                return Err(CastleError::TakSignerMismatch);
            }
            let cid = castle_content_cid(&value, &signature.key, trust_pin.repository_did())?;
            if signature.cid != cid.to_string() {
                return Err(CastleError::SignatureCidMismatch);
            }
            trust_pin
                .tak_public_key()
                .verify_low_s(cid.to_bytes().as_slice(), signature.signature_bytes())
                .map_err(CastleError::from)?;
        }
        Ok(())
    }

    /// Checks that `self` is the direct signed successor of `previous`.
    ///
    /// This checks continuity, epoch movement, and retained member/device
    /// history. It does not re-verify either head's signatures; call
    /// [`Self::verify`] first.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::SequenceGap`], [`CastleError::PrevMismatch`],
    /// [`CastleError::EpochRegression`], [`CastleError::EpochGap`], or
    /// [`CastleError::InvalidHistory`] when continuity is broken.
    pub fn check_successor(&self, previous: &Self) -> Result<(), CastleError> {
        let expected = previous
            .head_seq
            .checked_add(1)
            .ok_or(CastleError::SequenceOutOfRange)?;
        if self.head_seq != expected {
            return Err(CastleError::SequenceGap);
        }
        let previous_cid = previous.record_cid()?.to_string();
        if self.prev.as_deref() != Some(previous_cid.as_str()) {
            return Err(CastleError::PrevMismatch);
        }
        if self.epoch < previous.epoch {
            return Err(CastleError::EpochRegression);
        }
        if self.epoch > previous.epoch && self.epoch != next_counter(previous.epoch)? {
            return Err(CastleError::EpochGap);
        }
        if self.principal_member_id != previous.principal_member_id {
            return Err(CastleError::InvalidHistory);
        }

        for old in &previous.members {
            let new = self
                .member(old.member_id)
                .ok_or(CastleError::UnknownMember)?;
            if new.added_at_seq != old.added_at_seq {
                return Err(CastleError::InvalidHistory);
            }
            match old.removed_at_seq {
                Some(removed) if new.removed_at_seq != Some(removed) => {
                    return Err(CastleError::InvalidHistory);
                }
                None if new
                    .removed_at_seq
                    .is_some_and(|removed| removed != self.head_seq) =>
                {
                    return Err(CastleError::InvalidHistory);
                }
                _ => {}
            }
            let puk_changed = new.puk_id != old.puk_id || new.puk_generation != old.puk_generation;
            if puk_changed {
                if new.puk_id == old.puk_id
                    || new.puk_generation != next_counter(old.puk_generation)?
                {
                    return Err(CastleError::InvalidHistory);
                }
            } else if new.puk_key != old.puk_key {
                return Err(CastleError::InvalidHistory);
            }
        }
        for new in &self.members {
            if previous.member(new.member_id).is_none() && new.added_at_seq != self.head_seq {
                return Err(CastleError::InvalidHistory);
            }
        }

        for old in &previous.devices {
            let new = self
                .device(old.device_id)
                .ok_or(CastleError::UnknownDevice)?;
            if new.member_id != old.member_id
                || new.signing_key != old.signing_key
                || new.wrap_key != old.wrap_key
                || new.added_at_seq != old.added_at_seq
            {
                return Err(CastleError::InvalidHistory);
            }
            match old.removed_at_seq {
                Some(removed) if new.removed_at_seq != Some(removed) => {
                    return Err(CastleError::InvalidHistory);
                }
                None if new
                    .removed_at_seq
                    .is_some_and(|removed| removed != self.head_seq) =>
                {
                    return Err(CastleError::InvalidHistory);
                }
                _ => {}
            }
        }
        for new in &self.devices {
            if previous.device(new.device_id).is_none() && new.added_at_seq != self.head_seq {
                return Err(CastleError::InvalidHistory);
            }
        }

        Ok(())
    }

    fn next(
        &self,
        trust_pin: &TownTrustPin,
        tak_signer: &TakSigningKey,
        apply: impl FnOnce(
            &mut Vec<CastleMember>,
            &mut Vec<CastleDevice>,
            u64,
        ) -> Result<(), CastleError>,
    ) -> Result<Self, CastleError> {
        self.next_inner(trust_pin, tak_signer, false, apply)
    }

    fn next_inner(
        &self,
        trust_pin: &TownTrustPin,
        tak_signer: &TakSigningKey,
        rotate_epoch: bool,
        apply: impl FnOnce(
            &mut Vec<CastleMember>,
            &mut Vec<CastleDevice>,
            u64,
        ) -> Result<(), CastleError>,
    ) -> Result<Self, CastleError> {
        if tak_signer.did_key() != trust_pin.tak_did_key() {
            return Err(CastleError::TakSignerMismatch);
        }
        let next_seq = self
            .head_seq
            .checked_add(1)
            .filter(|seq| *seq <= MAX_SAFE_INTEGER)
            .ok_or(CastleError::SequenceOutOfRange)?;
        let next_epoch = if rotate_epoch {
            next_counter(self.epoch)?
        } else {
            self.epoch
        };
        let mut members = self.members.clone();
        let mut devices = self.devices.clone();
        apply(&mut members, &mut devices, next_seq)?;

        let mut head = Self {
            record_type: CASTLE_HEAD_TYPE.to_string(),
            vault_id: trust_pin.vault_id_text().to_string(),
            zone: CASTLE_ZONE.to_string(),
            head_seq: next_seq,
            prev: Some(self.record_cid()?.to_string()),
            epoch: next_epoch,
            principal_member_id: self.principal_member_id,
            members,
            devices,
            signatures: Vec::new(),
        };
        head.validate_static(trust_pin, &CastleHistoryLimits::default())?;
        head.sign_in_place(tak_signer, trust_pin.repository_did())?;
        Ok(head)
    }

    /// Returns a successor with the next Castle epoch and no membership change.
    pub(crate) fn with_epoch_rotated(
        &self,
        trust_pin: &TownTrustPin,
        tak_signer: &TakSigningKey,
    ) -> Result<Self, CastleError> {
        self.next_inner(trust_pin, tak_signer, true, |_, _, _| Ok(()))
    }

    /// Returns a successor that removes a member and rotates the Castle epoch.
    pub(crate) fn with_member_removed_at_new_epoch(
        &self,
        trust_pin: &TownTrustPin,
        tak_signer: &TakSigningKey,
        member_id: CastleId,
    ) -> Result<Self, CastleError> {
        if member_id == self.principal_member_id {
            return Err(CastleError::PrincipalRemoval);
        }
        self.next_inner(
            trust_pin,
            tak_signer,
            true,
            move |members, devices, next_seq| {
                remove_member_entries(members, devices, next_seq, member_id)
            },
        )
    }

    /// Returns a successor that rotates one member's PUK.
    pub(crate) fn with_puk_rotated(
        &self,
        trust_pin: &TownTrustPin,
        tak_signer: &TakSigningKey,
        member_id: CastleId,
        new_puk_id: CastleId,
        new_puk_key: &XWingPublicKey,
    ) -> Result<Self, CastleError> {
        let current_seq = self.head_seq;
        self.next(trust_pin, tak_signer, move |members, _, _| {
            let member = members
                .iter_mut()
                .find(|member| member.member_id == member_id)
                .ok_or(CastleError::UnknownMember)?;
            if !member.is_active_at(current_seq) {
                return Err(CastleError::UnknownMember);
            }
            member.puk_id = new_puk_id;
            member.puk_key = Bytes::new(new_puk_key.to_bytes().to_vec());
            member.puk_generation = next_counter(member.puk_generation)?;
            Ok(())
        })
    }

    /// Returns a successor that removes a device, rotates the member PUK, and
    /// rotates the Castle epoch in one head transition.
    pub(crate) fn with_device_removed_at_new_epoch(
        &self,
        trust_pin: &TownTrustPin,
        tak_signer: &TakSigningKey,
        device_id: CastleId,
        new_puk_id: CastleId,
        new_puk_key: &XWingPublicKey,
    ) -> Result<Self, CastleError> {
        let current_seq = self.head_seq;
        self.next_inner(
            trust_pin,
            tak_signer,
            true,
            move |members, devices, next_seq| {
                let index = devices
                    .iter()
                    .position(|device| device.device_id == device_id)
                    .ok_or(CastleError::UnknownDevice)?;
                if devices[index].removed_at_seq.is_some() {
                    return Err(CastleError::InvalidHistory);
                }
                let member_id = devices[index].member_id;
                let remaining = devices
                    .iter()
                    .filter(|candidate| {
                        candidate.member_id == member_id
                            && candidate.device_id != device_id
                            && candidate.is_active_at(next_seq)
                    })
                    .count();
                if remaining == 0 {
                    return Err(CastleError::LastDevice);
                }
                let member = members
                    .iter_mut()
                    .find(|member| member.member_id == member_id)
                    .ok_or(CastleError::UnknownMember)?;
                if !member.is_active_at(current_seq) {
                    return Err(CastleError::UnknownMember);
                }
                member.puk_id = new_puk_id;
                member.puk_key = Bytes::new(new_puk_key.to_bytes().to_vec());
                member.puk_generation = next_counter(member.puk_generation)?;
                devices[index].removed_at_seq = Some(next_seq);
                Ok(())
            },
        )
    }

    fn sign_in_place(
        &mut self,
        signer: &impl CastleSigner,
        repository: &str,
    ) -> Result<(), CastleError> {
        self.signatures.clear();
        let value = to_value(self)?;
        self.signatures
            .push(sign_castle_record(&value, signer, repository)?);
        Ok(())
    }

    fn validate_static(
        &self,
        trust_pin: &TownTrustPin,
        limits: &CastleHistoryLimits,
    ) -> Result<(), CastleError> {
        if self.record_type != CASTLE_HEAD_TYPE {
            return Err(CastleError::InvalidRecordType {
                expected: CASTLE_HEAD_TYPE,
            });
        }
        if self.zone != CASTLE_ZONE {
            return Err(CastleError::InvalidZone);
        }
        if self.vault_id != trust_pin.vault_id_text() {
            return Err(CastleError::VaultMismatch);
        }
        if self.head_seq == 0 {
            return Err(CastleError::InvalidSequence);
        }
        if self.head_seq > MAX_SAFE_INTEGER {
            return Err(CastleError::SequenceOutOfRange);
        }
        if self.epoch == 0 {
            return Err(CastleError::InvalidEpoch);
        }
        if self.epoch > MAX_SAFE_INTEGER {
            return Err(CastleError::EpochOutOfRange);
        }
        match (self.head_seq, self.prev.as_deref()) {
            (1, None) => {}
            (1, Some(_)) | (_, None) => return Err(CastleError::InvalidPrev),
            (_, Some(prev)) => {
                parse_record_cid(prev).map_err(|_| CastleError::InvalidCid)?;
            }
        }
        if limits.max_members > MAX_HISTORY_MEMBERS
            || limits.max_devices > MAX_HISTORY_DEVICES
            || self.members.len() > limits.max_members
            || self.devices.len() > limits.max_devices
        {
            return Err(CastleError::HistoryLimit);
        }

        let mut member_ids = BTreeSet::new();
        let mut puk_ids = BTreeSet::new();
        for member in &self.members {
            if !member_ids.insert(member.member_id) {
                return Err(CastleError::DuplicateMemberId);
            }
            if !puk_ids.insert(member.puk_id) {
                return Err(CastleError::DuplicatePukId);
            }
            if member.puk_generation == 0
                || !valid_history(member.added_at_seq, member.removed_at_seq, self.head_seq)
            {
                return Err(CastleError::InvalidHistory);
            }
            XWingPublicKey::try_from(member.puk_key.as_slice())
                .map_err(|_| CastleError::InvalidPublicKey)?;
        }
        let principal = self
            .member(self.principal_member_id)
            .ok_or(CastleError::PrincipalNotMember)?;
        if !principal.is_active_at(self.head_seq) {
            return Err(CastleError::PrincipalNotMember);
        }

        let mut device_ids = BTreeSet::new();
        for device in &self.devices {
            if !device_ids.insert(device.device_id) {
                return Err(CastleError::DuplicateDeviceId);
            }
            let member = self
                .member(device.member_id)
                .ok_or(CastleError::UnknownMember)?;
            if !valid_history(device.added_at_seq, device.removed_at_seq, self.head_seq)
                || device.added_at_seq < member.added_at_seq
                || member
                    .removed_at_seq
                    .is_some_and(|removed| device.removed_at_seq.is_none_or(|d| d > removed))
            {
                return Err(CastleError::InvalidHistory);
            }
            DevicePublicKey::from_did_key(&device.signing_key)?;
            XWingPublicKey::try_from(device.wrap_key.as_slice())
                .map_err(|_| CastleError::InvalidPublicKey)?;
        }

        for member in self
            .members
            .iter()
            .filter(|member| member.is_active_at(self.head_seq))
        {
            if !self.devices.iter().any(|device| {
                device.member_id == member.member_id && device.is_active_at(self.head_seq)
            }) {
                return Err(CastleError::ActiveMemberWithoutDevice);
            }
        }
        Ok(())
    }
}

fn remove_member_entries(
    members: &mut [CastleMember],
    devices: &mut [CastleDevice],
    next_seq: u64,
    member_id: CastleId,
) -> Result<(), CastleError> {
    let member = members
        .iter_mut()
        .find(|member| member.member_id == member_id)
        .ok_or(CastleError::UnknownMember)?;
    if member.removed_at_seq.is_some() {
        return Err(CastleError::InvalidHistory);
    }
    member.removed_at_seq = Some(next_seq);
    for device in devices
        .iter_mut()
        .filter(|device| device.member_id == member_id)
    {
        if device.removed_at_seq.is_none() {
            device.removed_at_seq = Some(next_seq);
        }
    }
    Ok(())
}

#[cfg(test)]
fn remove_device_entries(
    devices: &mut [CastleDevice],
    next_seq: u64,
    device_id: CastleId,
) -> Result<(), CastleError> {
    let index = devices
        .iter()
        .position(|device| device.device_id == device_id)
        .ok_or(CastleError::UnknownDevice)?;
    if devices[index].removed_at_seq.is_some() {
        return Err(CastleError::InvalidHistory);
    }
    let member_id = devices[index].member_id;
    let remaining = devices
        .iter()
        .filter(|candidate| {
            candidate.member_id == member_id
                && candidate.device_id != device_id
                && candidate.is_active_at(next_seq)
        })
        .count();
    if remaining == 0 {
        return Err(CastleError::LastDevice);
    }
    devices[index].removed_at_seq = Some(next_seq);
    Ok(())
}

fn active_at(added_at_seq: u64, removed_at_seq: Option<u64>, seq: u64) -> bool {
    added_at_seq <= seq && removed_at_seq.is_none_or(|removed| seq < removed)
}

fn valid_history(added_at_seq: u64, removed_at_seq: Option<u64>, head_seq: u64) -> bool {
    added_at_seq >= 1
        && added_at_seq <= head_seq
        && removed_at_seq.is_none_or(|removed| removed > added_at_seq && removed <= head_seq)
}

fn next_counter(value: u64) -> Result<u64, CastleError> {
    value
        .checked_add(1)
        .filter(|next| *next <= MAX_SAFE_INTEGER)
        .ok_or(CastleError::EpochOutOfRange)
}

fn to_value<T: Serialize>(record: &T) -> Result<Value, CastleError> {
    serde_json::to_value(record).map_err(|_| CastleError::Encoding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::castle::{CastleId, DeviceSigningKey, Puk};
    use crate::container::VaultId;

    const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";

    fn pin(tak: &TakSigningKey) -> TownTrustPin {
        TownTrustPin::new(REPOSITORY, VaultId::new([0x11; 16]), &tak.did_key()).expect("pin")
    }

    fn member(member_seed: u8, puk_seed: u8, added_at_seq: u64) -> CastleMember {
        CastleMember::new(
            CastleId::from_bytes([member_seed; 16]),
            CastleId::from_bytes([puk_seed; 16]),
            &Puk::from_seed(&[puk_seed; 32]).public_key(),
            1,
            added_at_seq,
        )
    }

    fn device(device_seed: u8, member: &CastleMember, added_at_seq: u64) -> CastleDevice {
        let signing = DeviceSigningKey::from_seed(&[device_seed; 32]).expect("device signing key");
        CastleDevice::new(
            CastleId::from_bytes([device_seed; 16]),
            member.member_id(),
            &signing.public_key(),
            &Puk::from_seed(&[device_seed.wrapping_add(100); 32]).public_key(),
            added_at_seq,
        )
    }

    #[test]
    fn active_members_require_an_active_device() {
        let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
        let pin = pin(&tak);
        let principal = member(1, 2, 1);
        let principal_device = device(3, &principal, 1);
        let mut head = CastleHead::genesis(&pin, &tak, principal, vec![principal_device.clone()])
            .expect("genesis");
        head.devices
            .retain(|device| device.device_id != principal_device.device_id());
        head.sign_in_place(&tak, REPOSITORY).expect("sign");
        assert!(matches!(
            head.verify(&pin),
            Err(CastleError::ActiveMemberWithoutDevice)
        ));
    }

    #[test]
    fn caller_history_limits_have_a_hard_ceiling() {
        let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
        let pin = pin(&tak);
        let principal = member(1, 2, 1);
        let head = CastleHead::genesis(
            &pin,
            &tak,
            principal.clone(),
            vec![device(3, &principal, 1)],
        )
        .expect("genesis");
        assert!(matches!(
            head.verify_with_limits(&pin, &CastleHistoryLimits::new(usize::MAX, usize::MAX)),
            Err(CastleError::HistoryLimit)
        ));
    }

    #[test]
    fn removing_members_and_devices_retains_bounded_history() {
        let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
        let pin = pin(&tak);
        let principal = member(1, 2, 1);
        let principal_device = device(3, &principal, 1);
        let head = CastleHead::genesis(
            &pin,
            &tak,
            principal.clone(),
            vec![principal_device.clone()],
        )
        .expect("genesis");
        let second = member(4, 5, 2);
        let second_device = device(6, &second, 2);
        let head = head
            .add_member(&pin, &tak, second.clone(), vec![second_device.clone()])
            .expect("add member");

        let removed = head
            .with_member_removed(&pin, &tak, second.member_id())
            .expect("remove member");
        assert_eq!(removed.head_seq(), 3);
        assert_eq!(
            removed
                .member(second.member_id())
                .expect("member retained")
                .removed_at_seq(),
            Some(3)
        );
        assert_eq!(
            removed
                .device(second_device.device_id())
                .expect("device retained")
                .removed_at_seq(),
            Some(3)
        );
        removed.verify(&pin).expect("verify removed head");
        assert!(removed.is_member_active_at(principal.member_id(), 2));
        assert!(removed.is_member_active_at(second.member_id(), 2));
        assert!(!removed.is_member_active_at(second.member_id(), 1));
        assert!(!removed.is_member_active_at(second.member_id(), 3));

        assert!(matches!(
            removed.with_member_removed(&pin, &tak, principal.member_id()),
            Err(CastleError::PrincipalRemoval)
        ));
        assert!(matches!(
            removed.with_member_removed(&pin, &tak, second.member_id()),
            Err(CastleError::InvalidHistory)
        ));
        assert!(matches!(
            removed.with_device_removed(&pin, &tak, principal_device.device_id()),
            Err(CastleError::LastDevice)
        ));
    }
}
