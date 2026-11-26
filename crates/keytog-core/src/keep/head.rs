//! Principal-device-signed Keep head, device history, and head transitions.
//!
//! The head is the only signed source of Keep device membership and the current
//! epoch. Envelopes and epoch links never define membership. Every head
//! transition grows from a [`VerifiedKeepHead`] and must be signed by devices
//! that were active in the previous verified head.

use std::collections::BTreeSet;
use std::fmt;

use atproto_dasl::CidCore;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::castle::DevicePublicKey;
use crate::datamodel;
use crate::keep::keys::{KeepSignature, keep_content_cid, sign_keep_record, verify_keep_signature};
use crate::keep::record::{check_common, signing_device};
use crate::keep::{
    KEEP_HEAD_TYPE, KEEP_SIGNATURE_TYPE, KeepError, KeepId, KeepTrustPin, record_value,
};
use crate::keys::XWingPublicKey;
use crate::town::validate::parse_record_cid;
use crate::town::{Bytes, MAX_SAFE_INTEGER};

/// Default maximum retained device history entries in one head.
pub const DEFAULT_MAX_DEVICES: usize = 1024;

/// Hard ceiling for a caller-selected device history bound.
pub const MAX_HISTORY_DEVICES: usize = 16_384;

/// Maximum retained superseded recovery keys in one head.
pub const MAX_SUPERSEDED_RECOVERY_KEYS: usize = 256;

/// One recovery key that a re-split replaced, with the transition that
/// superseded it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SupersededRecoveryKey {
    /// The superseded XWing recovery public key.
    #[serde(with = "xwing_public_serde")]
    pub pk_recovery: XWingPublicKey,
    /// The `headSeq` at which the new recovery key became current.
    pub superseded_at_seq: u64,
    /// The Keep epoch at which the new recovery key became current.
    pub superseded_at_epoch: u64,
}

impl SupersededRecoveryKey {
    /// Builds one history entry.
    #[must_use]
    pub fn new(
        pk_recovery: XWingPublicKey,
        superseded_at_seq: u64,
        superseded_at_epoch: u64,
    ) -> Self {
        Self {
            pk_recovery,
            superseded_at_seq,
            superseded_at_epoch,
        }
    }
}

mod xwing_public_serde {
    use super::*;

    pub fn serialize<S: Serializer>(
        key: &XWingPublicKey,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        Bytes::new(key.to_bytes().to_vec()).serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<XWingPublicKey, D::Error> {
        let bytes = Bytes::deserialize(deserializer)?;
        XWingPublicKey::try_from(bytes.as_slice())
            .map_err(|_| serde::de::Error::custom("invalid XWing recovery public key"))
    }
}

/// Caller-selected bounds for Keep head validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeepHistoryLimits {
    /// Maximum retained device entries, active and removed.
    pub max_devices: usize,
}

impl Default for KeepHistoryLimits {
    fn default() -> Self {
        Self {
            max_devices: DEFAULT_MAX_DEVICES,
        }
    }
}

impl KeepHistoryLimits {
    /// Creates a limit pair.
    #[must_use]
    pub const fn new(max_devices: usize) -> Self {
        Self { max_devices }
    }
}

/// A principal device entry in a Keep head.
///
/// Removed devices stay in the array with `removedAtSeq` so their old
/// signatures remain attributable.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeepDevice {
    pub(crate) device_id: KeepId,
    pub(crate) signing_key: String,
    pub(crate) wrap_key: Bytes,
    pub(crate) added_at_seq: u64,
    pub(crate) removed_at_seq: Option<u64>,
}

impl KeepDevice {
    /// Builds a device entry. The caller supplies the head sequence at which
    /// the device became active.
    #[must_use]
    pub fn new(
        device_id: KeepId,
        signing_key: &DevicePublicKey,
        wrap_key: &XWingPublicKey,
        added_at_seq: u64,
    ) -> Self {
        Self {
            device_id,
            signing_key: signing_key.did_key().to_string(),
            wrap_key: Bytes::new(wrap_key.to_bytes().to_vec()),
            added_at_seq,
            removed_at_seq: None,
        }
    }

    /// Returns the device identifier.
    #[must_use]
    pub const fn device_id(&self) -> KeepId {
        self.device_id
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

/// A `dev.keytog.keepHead` record.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeepHead {
    #[serde(rename = "$type")]
    pub(crate) record_type: String,
    pub(crate) vault_id: String,
    pub(crate) zone: String,
    pub(crate) head_seq: u64,
    pub(crate) prev: Option<String>,
    pub(crate) epoch: u64,
    pub(crate) pk_recovery: Bytes,
    pub(crate) devices: Vec<KeepDevice>,
    #[serde(
        rename = "supersededPkRecovery",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub(crate) superseded_pk_recovery: Vec<SupersededRecoveryKey>,
    #[serde(default)]
    pub(crate) signatures: Vec<KeepSignature>,
}

/// A Keep head that passed validation and principal-device signature
/// verification.
///
/// Taking this type instead of `&KeepHead` makes the precondition part of the
/// interface. When verified through a contiguous successor chain the pinned
/// principal device need not be the tip signer, but it remains the trust root at
/// sequence 1.
#[derive(Clone, Copy)]
pub struct VerifiedKeepHead<'a> {
    head: &'a KeepHead,
    trust_pin: &'a KeepTrustPin,
    epoch_start: Option<u64>,
}

impl<'a> VerifiedKeepHead<'a> {
    /// Returns the verified head.
    #[must_use]
    pub fn head(&self) -> &'a KeepHead {
        self.head
    }

    /// Returns the trust pin this head was verified under.
    #[must_use]
    pub fn trust_pin(&self) -> &'a KeepTrustPin {
        self.trust_pin
    }

    /// Returns the head sequence.
    #[must_use]
    pub const fn head_seq(&self) -> u64 {
        self.head.head_seq
    }

    /// Returns the current Keep epoch.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.head.epoch
    }

    /// Returns the head sequence at which the current epoch became current.
    ///
    /// Genesis always returns `Some(1)`. A head verified statically or across
    /// a gap returns `None`, because the transition that introduced the epoch
    /// is not in the retained chain. Callers enforce epoch authority only when
    /// the window is proven.
    #[must_use]
    pub fn epoch_start_seq(&self) -> Option<u64> {
        if self.head.head_seq == 1 {
            Some(1)
        } else {
            self.epoch_start
        }
    }

    /// Attaches the head sequence at which the current epoch became current.
    #[must_use]
    pub fn with_epoch_start(mut self, seq: u64) -> Self {
        self.epoch_start = Some(seq);
        self
    }

    /// Returns the retained device history.
    #[must_use]
    pub fn devices(&self) -> &'a [KeepDevice] {
        &self.head.devices
    }

    /// Returns one device by identifier, including removed devices.
    #[must_use]
    pub fn device(&self, device_id: KeepId) -> Option<&'a KeepDevice> {
        self.head.device(device_id)
    }

    /// Returns whether `device_id` is active at this head's sequence.
    #[must_use]
    pub fn is_device_active(&self, device_id: KeepId) -> bool {
        self.head.is_device_active_at(device_id, self.head.head_seq)
    }

    /// Returns the pinned recovery public key.
    #[must_use]
    pub fn pk_recovery(&self) -> &'a Bytes {
        &self.head.pk_recovery
    }

    /// Returns whether this head was verified under an equivalent pin.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::VaultMismatch`] for a different vault,
    /// [`KeepError::RecoveryKeyMismatch`] for a different recovery key,
    /// [`KeepError::HeadMismatch`] for a different repository, or
    /// [`KeepError::PrincipalSignerMismatch`] for a different pinned principal
    /// device.
    pub fn ensure_trust_pin(&self, trust_pin: &KeepTrustPin) -> Result<(), KeepError> {
        if self.trust_pin.vault_id() != trust_pin.vault_id() {
            return Err(KeepError::VaultMismatch);
        }
        if self.trust_pin.pk_recovery_bytes() != trust_pin.pk_recovery_bytes() {
            return Err(KeepError::RecoveryKeyMismatch);
        }
        if self.trust_pin.repository_did() != trust_pin.repository_did() {
            return Err(KeepError::HeadMismatch);
        }
        if self.trust_pin.principal_device_did_key() != trust_pin.principal_device_did_key() {
            return Err(KeepError::PrincipalSignerMismatch);
        }
        Ok(())
    }

    /// Checks that `self` is the direct signed successor of `previous`.
    ///
    /// Both heads were already verified. The check binds the same trust pin and
    /// re-runs the structural successor and signer-continuity rules.
    ///
    /// # Errors
    ///
    /// Returns a pin-mismatch, sequence, `prev`, epoch, history, or signer
    /// authorization error.
    pub fn check_successor(&self, previous: &VerifiedKeepHead<'_>) -> Result<(), KeepError> {
        self.ensure_trust_pin(previous.trust_pin)?;
        self.head.check_successor(previous.head)
    }

    /// Checks that `self` is the direct re-split successor of `previous`.
    ///
    /// A re-split changes the recovery key and must advance the epoch by
    /// exactly one, keep the device table identical, be signed by a device that
    /// was active in `previous`, and append exactly one
    /// [`SupersededRecoveryKey`] naming the previous key. A recovery-key change
    /// without an epoch rotation and an epoch rotation that reuses the
    /// previous key are both rejected.
    ///
    /// The pin fields other than `pkRecovery` must match the previous head's
    /// pin. This checks structure and signer authorization; it does not
    /// re-verify signature bytes. Call [`KeepHead::verified_resplit_successor`]
    /// or [`KeepHead::verify`] under `new_trust_pin` first.
    ///
    /// # Errors
    ///
    /// Returns a pin-mismatch, sequence, `prev`, epoch, history, recovery-key,
    /// or signer authorization error.
    pub fn check_resplit_successor(
        &self,
        previous: &VerifiedKeepHead<'_>,
        new_trust_pin: &KeepTrustPin,
    ) -> Result<(), KeepError> {
        self.ensure_trust_pin(new_trust_pin)?;
        if new_trust_pin.vault_id() != previous.trust_pin.vault_id() {
            return Err(KeepError::VaultMismatch);
        }
        if new_trust_pin.repository_did() != previous.trust_pin.repository_did() {
            return Err(KeepError::HeadMismatch);
        }
        if new_trust_pin.principal_device_did_key() != previous.trust_pin.principal_device_did_key()
        {
            return Err(KeepError::PrincipalSignerMismatch);
        }

        let expected_seq = previous
            .head_seq()
            .checked_add(1)
            .filter(|seq| *seq <= MAX_SAFE_INTEGER)
            .ok_or(KeepError::SequenceOutOfRange)?;
        if self.head_seq() != expected_seq {
            return Err(KeepError::SequenceGap);
        }
        let previous_cid = previous.head().record_cid()?.to_string();
        if self.head().prev() != Some(previous_cid.as_str()) {
            return Err(KeepError::PrevMismatch);
        }
        if self.epoch() < previous.epoch() {
            return Err(KeepError::EpochRegression);
        }
        if self.epoch() == previous.epoch() {
            return Err(KeepError::RecoveryRotationRequired);
        }
        if self.epoch() != next_counter(previous.epoch())? {
            return Err(KeepError::EpochGap);
        }

        let previous_key = XWingPublicKey::try_from(previous.head().pk_recovery().as_slice())
            .map_err(|_| KeepError::InvalidPublicKey)?;
        let new_key = XWingPublicKey::try_from(self.head().pk_recovery().as_slice())
            .map_err(|_| KeepError::InvalidPublicKey)?;
        if previous_key == new_key {
            return Err(KeepError::RecoveryKeyMismatch);
        }
        if previous
            .head()
            .superseded_pk_recovery()
            .iter()
            .any(|entry| entry.pk_recovery == new_key)
        {
            return Err(KeepError::RecoveryKeyMismatch);
        }
        if self.head().devices() != previous.head().devices() {
            return Err(KeepError::InvalidHistory);
        }

        let expected_history_len = previous.head().superseded_pk_recovery().len() + 1;
        if self.head().superseded_pk_recovery().len() != expected_history_len
            || self
                .head()
                .superseded_pk_recovery()
                .get(..expected_history_len - 1)
                != Some(previous.head().superseded_pk_recovery())
        {
            return Err(KeepError::InvalidHistory);
        }
        let appended = self
            .head()
            .superseded_pk_recovery()
            .last()
            .ok_or(KeepError::InvalidHistory)?;
        if appended.pk_recovery != previous_key
            || appended.superseded_at_seq != self.head_seq()
            || appended.superseded_at_epoch != self.epoch()
        {
            return Err(KeepError::InvalidHistory);
        }

        if self.head().signatures().is_empty() {
            return Err(KeepError::MissingSignatures);
        }
        for signature in self.head().signatures() {
            let device = signing_device(self.head(), &signature.key)
                .map_err(|_| KeepError::UnknownSigner)?;
            if !device.is_active_at(self.head_seq()) || !device.is_active_at(previous.head_seq()) {
                return Err(KeepError::UnauthorizedSender);
            }
        }
        Ok(())
    }
}

impl std::ops::Deref for VerifiedKeepHead<'_> {
    type Target = KeepHead;

    fn deref(&self) -> &Self::Target {
        self.head
    }
}

impl fmt::Debug for VerifiedKeepHead<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedKeepHead")
            .field("head_seq", &self.head.head_seq)
            .field("epoch", &self.head.epoch)
            .field("epoch_start", &self.epoch_start_seq())
            .finish_non_exhaustive()
    }
}

impl KeepHead {
    /// Creates the genesis head at `headSeq = 1`, `epoch = 1`, `prev = null`.
    ///
    /// The head is signed by the pinned principal device. Every supplied device
    /// must be added at sequence 1, and the pinned principal key must be one of
    /// them.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::PrincipalSignerMismatch`] when the signer is not the
    /// pinned principal device, [`KeepError::InvalidHistory`] for a malformed
    /// genesis, or a signature/encoding error.
    pub fn genesis(
        trust_pin: &KeepTrustPin,
        signer: &crate::castle::DeviceSigningKey,
        devices: Vec<KeepDevice>,
    ) -> Result<Self, KeepError> {
        if signer.did_key() != trust_pin.principal_device_did_key() {
            return Err(KeepError::PrincipalSignerMismatch);
        }
        if devices.is_empty()
            || devices
                .iter()
                .any(|device| device.added_at_seq != 1 || device.removed_at_seq.is_some())
            || !devices
                .iter()
                .any(|device| device.signing_key == trust_pin.principal_device_did_key())
        {
            return Err(KeepError::InvalidHistory);
        }
        let mut head = Self {
            record_type: KEEP_HEAD_TYPE.to_string(),
            vault_id: trust_pin.vault_id_text().to_string(),
            zone: crate::keep::KEEP_ZONE.to_string(),
            head_seq: 1,
            prev: None,
            epoch: 1,
            pk_recovery: Bytes::new(trust_pin.pk_recovery_bytes().to_vec()),
            devices,
            superseded_pk_recovery: Vec::new(),
            signatures: Vec::new(),
        };
        head.validate_common(trust_pin, &KeepHistoryLimits::default())?;
        head.sign_in_place(signer, trust_pin.repository_did())?;
        Ok(head)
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

    /// Returns the current Keep epoch.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Returns the encoded recovery public key.
    #[must_use]
    pub fn pk_recovery(&self) -> &Bytes {
        &self.pk_recovery
    }

    /// Returns the superseded recovery-key history, oldest first.
    #[must_use]
    pub fn superseded_pk_recovery(&self) -> &[SupersededRecoveryKey] {
        &self.superseded_pk_recovery
    }

    /// Returns the retained device history.
    #[must_use]
    pub fn devices(&self) -> &[KeepDevice] {
        &self.devices
    }

    /// Returns the signatures.
    #[must_use]
    pub fn signatures(&self) -> &[KeepSignature] {
        &self.signatures
    }

    /// Returns one device by identifier, including removed devices.
    #[must_use]
    pub fn device(&self, device_id: KeepId) -> Option<&KeepDevice> {
        self.devices
            .iter()
            .find(|device| device.device_id == device_id)
    }

    /// Returns whether `device_id` is active at head sequence `seq`.
    #[must_use]
    pub fn is_device_active_at(&self, device_id: KeepId, seq: u64) -> bool {
        self.device(device_id)
            .is_some_and(|device| device.is_active_at(seq))
    }

    /// Computes the record CID over the complete head, signatures included.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::Encoding`] or a data-model error if the record
    /// cannot be encoded.
    pub fn record_cid(&self) -> Result<CidCore, KeepError> {
        let value = record_value(self)?;
        datamodel::record_cid(&value).map_err(KeepError::from)
    }

    /// Computes one signature's content CID with this head's fields.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError`] if the content CID cannot be computed.
    pub fn content_cid_for(
        &self,
        signature: &KeepSignature,
        repository: &str,
    ) -> Result<CidCore, KeepError> {
        let value = record_value(self)?;
        keep_content_cid(&value, signature.key(), repository)
    }

    /// Verifies the head's static shape and principal-device signature.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError`] for a malformed record, history violation, missing
    /// or non-principal signature, or mismatched content CID.
    pub fn verify(&self, trust_pin: &KeepTrustPin) -> Result<(), KeepError> {
        self.verify_with_limits(trust_pin, &KeepHistoryLimits::default())
    }

    /// Verifies the head's static shape and principal-device signature.
    ///
    /// This is the baseline route: it requires the pinned principal device to be
    /// an active genesis device. A valid non-principal tip is accepted only
    /// through [`Self::verified_successor`].
    ///
    /// # Errors
    ///
    /// Returns [`KeepError`] for a malformed record, history violation, missing
    /// or non-principal signature, or mismatched content CID.
    pub fn verify_with_limits(
        &self,
        trust_pin: &KeepTrustPin,
        limits: &KeepHistoryLimits,
    ) -> Result<(), KeepError> {
        self.validate_common(trust_pin, limits)?;
        let principal = self
            .devices
            .iter()
            .find(|device| device.signing_key == trust_pin.principal_device_did_key())
            .ok_or(KeepError::PrincipalNotActive)?;
        if principal.added_at_seq != 1 || !principal.is_active_at(self.head_seq) {
            return Err(KeepError::PrincipalNotActive);
        }
        self.verify_signatures(trust_pin, |device| device.is_active_at(self.head_seq))?;
        if !self
            .signatures
            .iter()
            .any(|signature| signature.key == trust_pin.principal_device_did_key())
        {
            return Err(KeepError::PrincipalSignerMismatch);
        }
        Ok(())
    }

    /// Verifies this head with default limits and returns a value that Keep
    /// record APIs accept.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::verify`].
    pub fn verified<'a>(
        &'a self,
        trust_pin: &'a KeepTrustPin,
    ) -> Result<VerifiedKeepHead<'a>, KeepError> {
        self.verify(trust_pin)?;
        Ok(VerifiedKeepHead {
            head: self,
            trust_pin,
            epoch_start: None,
        })
    }

    /// Verifies this head with explicit limits and returns a value that Keep
    /// record APIs accept.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::verify_with_limits`].
    pub fn verified_with_limits<'a>(
        &'a self,
        trust_pin: &'a KeepTrustPin,
        limits: &KeepHistoryLimits,
    ) -> Result<VerifiedKeepHead<'a>, KeepError> {
        self.verify_with_limits(trust_pin, limits)?;
        Ok(VerifiedKeepHead {
            head: self,
            trust_pin,
            epoch_start: None,
        })
    }

    /// Verifies this head as the direct successor of a verified predecessor.
    ///
    /// This is the only route that accepts a head signed by a later-added
    /// device: the signer must have been active in both heads.
    ///
    /// # Errors
    ///
    /// Returns a pin-mismatch, successor, history, or signature error.
    pub fn verified_successor<'a>(
        &'a self,
        trust_pin: &'a KeepTrustPin,
        previous: &VerifiedKeepHead<'_>,
    ) -> Result<VerifiedKeepHead<'a>, KeepError> {
        self.verified_successor_with_limits(trust_pin, previous, &KeepHistoryLimits::default())
    }

    /// Verifies this head as the direct successor of a verified predecessor with
    /// explicit limits.
    ///
    /// # Errors
    ///
    /// Returns a pin-mismatch, successor, history, or signature error.
    pub fn verified_successor_with_limits<'a>(
        &'a self,
        trust_pin: &'a KeepTrustPin,
        previous: &VerifiedKeepHead<'_>,
        limits: &KeepHistoryLimits,
    ) -> Result<VerifiedKeepHead<'a>, KeepError> {
        previous.ensure_trust_pin(trust_pin)?;
        self.validate_common(trust_pin, limits)?;
        self.check_successor(previous.head)?;
        self.verify_signatures(trust_pin, |device| {
            device.is_active_at(self.head_seq) && device.is_active_at(previous.head.head_seq)
        })?;
        Ok(VerifiedKeepHead {
            head: self,
            trust_pin,
            epoch_start: None,
        })
    }

    /// Verifies this head as the direct re-split successor of a verified
    /// predecessor under the new recovery pin.
    ///
    /// This is the chain-replay route for a head whose `pkRecovery` differs
    /// from the predecessor's. The signer must have been active in both heads.
    ///
    /// # Errors
    ///
    /// Returns a pin-mismatch, successor, recovery-history, or signature error.
    pub fn verified_resplit_successor<'a>(
        &'a self,
        new_trust_pin: &'a KeepTrustPin,
        previous: &VerifiedKeepHead<'_>,
    ) -> Result<VerifiedKeepHead<'a>, KeepError> {
        self.verified_resplit_successor_with_limits(
            new_trust_pin,
            previous,
            &KeepHistoryLimits::default(),
        )
    }

    /// Verifies this head as the direct re-split successor of a verified
    /// predecessor under the new recovery pin with explicit limits.
    ///
    /// # Errors
    ///
    /// Returns a pin-mismatch, successor, recovery-history, or signature error.
    pub fn verified_resplit_successor_with_limits<'a>(
        &'a self,
        new_trust_pin: &'a KeepTrustPin,
        previous: &VerifiedKeepHead<'_>,
        limits: &KeepHistoryLimits,
    ) -> Result<VerifiedKeepHead<'a>, KeepError> {
        self.validate_common(new_trust_pin, limits)?;
        let verified = VerifiedKeepHead {
            head: self,
            trust_pin: new_trust_pin,
            epoch_start: None,
        };
        verified.check_resplit_successor(previous, new_trust_pin)?;
        self.verify_signatures(new_trust_pin, |device| {
            device.is_active_at(self.head_seq) && device.is_active_at(previous.head_seq)
        })?;
        Ok(verified)
    }

    /// Checks that `self` is the direct structural successor of `previous`.
    ///
    /// This checks continuity, epoch movement, retained history, and signer
    /// authorization from the device tables. It does not re-verify signature
    /// bytes; call [`Self::verify`] or [`Self::verified_successor`] first.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::SequenceGap`], [`KeepError::PrevMismatch`],
    /// [`KeepError::EpochRegression`], [`KeepError::EpochGap`],
    /// [`KeepError::RotationRequired`], [`KeepError::InvalidHistory`], or
    /// [`KeepError::MissingSignatures`] when continuity is broken.
    pub fn check_successor(&self, previous: &KeepHead) -> Result<(), KeepError> {
        let expected = previous
            .head_seq
            .checked_add(1)
            .filter(|seq| *seq <= MAX_SAFE_INTEGER)
            .ok_or(KeepError::SequenceOutOfRange)?;
        if self.head_seq != expected {
            return Err(KeepError::SequenceGap);
        }
        let previous_cid = previous.record_cid()?.to_string();
        if self.prev.as_deref() != Some(previous_cid.as_str()) {
            return Err(KeepError::PrevMismatch);
        }
        if self.epoch < previous.epoch {
            return Err(KeepError::EpochRegression);
        }
        if self.epoch > previous.epoch && self.epoch != next_counter(previous.epoch)? {
            return Err(KeepError::EpochGap);
        }
        if self.pk_recovery != previous.pk_recovery {
            return Err(KeepError::RecoveryKeyMismatch);
        }
        // Ordinary successors never supersede a recovery key; only a re-split
        // transition, checked by `check_resplit_successor`, may append history.
        if self.superseded_pk_recovery != previous.superseded_pk_recovery {
            return Err(KeepError::RecoveryKeyMismatch);
        }

        for old in &previous.devices {
            let new = self.device(old.device_id).ok_or(KeepError::UnknownDevice)?;
            if new.signing_key != old.signing_key
                || new.wrap_key != old.wrap_key
                || new.added_at_seq != old.added_at_seq
            {
                return Err(KeepError::InvalidHistory);
            }
            match old.removed_at_seq {
                Some(removed) if new.removed_at_seq != Some(removed) => {
                    return Err(KeepError::InvalidHistory);
                }
                None if new
                    .removed_at_seq
                    .is_some_and(|removed| removed != self.head_seq) =>
                {
                    return Err(KeepError::InvalidHistory);
                }
                _ => {}
            }
        }
        // A retained active device that becomes removed in this successor must
        // rotate away from the key it already holds. The rotation builder does
        // this; external signed heads must meet the same rule.
        let newly_removed = previous.devices.iter().any(|old| {
            old.removed_at_seq.is_none()
                && self
                    .device(old.device_id)
                    .is_some_and(|new| new.removed_at_seq == Some(self.head_seq))
        });
        if newly_removed && self.epoch != next_counter(previous.epoch)? {
            return Err(KeepError::RotationRequired);
        }
        for new in &self.devices {
            if previous.device(new.device_id).is_none() && new.added_at_seq != self.head_seq {
                return Err(KeepError::InvalidHistory);
            }
        }

        if self.signatures.is_empty() {
            return Err(KeepError::MissingSignatures);
        }
        for signature in &self.signatures {
            let device =
                signing_device(self, &signature.key).map_err(|_| KeepError::UnknownSigner)?;
            if !device.is_active_at(self.head_seq) || !device.is_active_at(previous.head_seq) {
                return Err(KeepError::UnauthorizedSender);
            }
        }
        Ok(())
    }

    pub(crate) fn sign_in_place(
        &mut self,
        signer: &crate::castle::DeviceSigningKey,
        repository: &str,
    ) -> Result<(), KeepError> {
        self.signatures.clear();
        let value = record_value(self)?;
        self.signatures
            .push(sign_keep_record(&value, signer, repository)?);
        Ok(())
    }

    pub(crate) fn validate_common(
        &self,
        trust_pin: &KeepTrustPin,
        limits: &KeepHistoryLimits,
    ) -> Result<(), KeepError> {
        check_common(
            &self.record_type,
            KEEP_HEAD_TYPE,
            &self.vault_id,
            &self.zone,
            trust_pin,
        )?;
        if self.head_seq == 0 {
            return Err(KeepError::InvalidSequence);
        }
        if self.head_seq > MAX_SAFE_INTEGER {
            return Err(KeepError::SequenceOutOfRange);
        }
        if self.epoch == 0 {
            return Err(KeepError::InvalidEpoch);
        }
        if self.epoch > MAX_SAFE_INTEGER {
            return Err(KeepError::EpochOutOfRange);
        }
        match (self.head_seq, self.prev.as_deref()) {
            (1, None) => {}
            (1, Some(_)) | (_, None) => return Err(KeepError::InvalidPrev),
            (_, Some(prev)) => {
                parse_record_cid(prev).map_err(|_| KeepError::InvalidCid)?;
            }
        }
        if self.pk_recovery.as_slice() != trust_pin.pk_recovery_bytes() {
            return Err(KeepError::RecoveryKeyMismatch);
        }
        if self.superseded_pk_recovery.len() > MAX_SUPERSEDED_RECOVERY_KEYS {
            return Err(KeepError::InvalidHistory);
        }
        let mut seen_recovery = BTreeSet::new();
        let mut last_seq = 0u64;
        let mut last_epoch = 0u64;
        for entry in &self.superseded_pk_recovery {
            if entry.superseded_at_seq < 2
                || entry.superseded_at_seq > self.head_seq
                || entry.superseded_at_seq <= last_seq
                || entry.superseded_at_epoch < 2
                || entry.superseded_at_epoch > self.epoch
                || entry.superseded_at_epoch <= last_epoch
            {
                return Err(KeepError::InvalidHistory);
            }
            let bytes = entry.pk_recovery.to_bytes();
            if bytes.as_slice() == self.pk_recovery.as_slice()
                || !seen_recovery.insert(bytes.to_vec())
            {
                return Err(KeepError::RecoveryKeyMismatch);
            }
            last_seq = entry.superseded_at_seq;
            last_epoch = entry.superseded_at_epoch;
        }
        if limits.max_devices > MAX_HISTORY_DEVICES
            || self.devices.len() > limits.max_devices
            || self.devices.is_empty()
        {
            return Err(KeepError::HistoryLimit);
        }

        let mut device_ids = BTreeSet::new();
        let mut signing_keys = BTreeSet::new();
        let mut wrap_keys = BTreeSet::new();
        for device in &self.devices {
            if !device_ids.insert(device.device_id) {
                return Err(KeepError::DuplicateDeviceId);
            }
            if !signing_keys.insert(device.signing_key.clone())
                || !wrap_keys.insert(device.wrap_key.as_slice().to_vec())
            {
                return Err(KeepError::DuplicateDeviceKey);
            }
            if !valid_history(device.added_at_seq, device.removed_at_seq, self.head_seq) {
                return Err(KeepError::InvalidHistory);
            }
            DevicePublicKey::from_did_key(&device.signing_key)
                .map_err(|_| KeepError::InvalidDidKey)?;
            XWingPublicKey::try_from(device.wrap_key.as_slice())
                .map_err(|_| KeepError::InvalidPublicKey)?;
        }
        if !self
            .devices
            .iter()
            .any(|device| device.is_active_at(self.head_seq))
        {
            return Err(KeepError::NoActiveDevice);
        }
        Ok(())
    }

    fn verify_signatures(
        &self,
        trust_pin: &KeepTrustPin,
        authorize: impl Fn(&KeepDevice) -> bool,
    ) -> Result<(), KeepError> {
        if self.signatures.is_empty() {
            return Err(KeepError::MissingSignatures);
        }
        let value = record_value(self)?;
        for signature in &self.signatures {
            if signature.record_type != KEEP_SIGNATURE_TYPE {
                return Err(KeepError::InvalidRecordType {
                    expected: KEEP_SIGNATURE_TYPE,
                });
            }
            let device =
                signing_device(self, &signature.key).map_err(|_| KeepError::UnknownSigner)?;
            if !authorize(device) {
                return Err(KeepError::UnauthorizedSender);
            }
            let verifier = DevicePublicKey::from_did_key(&device.signing_key)
                .map_err(|_| KeepError::InvalidDidKey)?;
            verify_keep_signature(
                &value,
                signature,
                &device.signing_key,
                &verifier,
                trust_pin.repository_did(),
            )?;
        }
        Ok(())
    }
}

fn active_at(added_at_seq: u64, removed_at_seq: Option<u64>, seq: u64) -> bool {
    added_at_seq <= seq && removed_at_seq.is_none_or(|removed| seq < removed)
}

fn valid_history(added_at_seq: u64, removed_at_seq: Option<u64>, head_seq: u64) -> bool {
    added_at_seq >= 1
        && added_at_seq <= head_seq
        && removed_at_seq.is_none_or(|removed| removed > added_at_seq && removed <= head_seq)
}

pub(crate) fn next_counter(value: u64) -> Result<u64, KeepError> {
    value
        .checked_add(1)
        .filter(|next| *next <= MAX_SAFE_INTEGER)
        .ok_or(KeepError::EpochOutOfRange)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::castle::{DeviceSigningKey, DeviceWrapKey};
    use crate::container::VaultId;
    use crate::keep::KeepGenesis;

    fn device(id: u8, signing_seed: u8, wrap_seed: u8) -> KeepDevice {
        KeepDevice::new(
            KeepId::from_bytes([id; 16]),
            &DeviceSigningKey::from_seed(&[signing_seed; 32])
                .expect("signing")
                .public_key(),
            &DeviceWrapKey::from_seed(&[wrap_seed; 32]).public_key(),
            1,
        )
    }

    #[test]
    fn removing_an_active_device_without_rotation_is_rejected() {
        let principal = DeviceSigningKey::from_seed(&[3u8; 32]).expect("principal");
        let plan = KeepGenesis::generate(
            "did:plc:abcdefghijklmnopqrstuvwx",
            VaultId::new([0x11u8; 16]),
            &principal,
            vec![device(3, 3, 103), device(4, 4, 104)],
        )
        .expect("genesis");
        let verified = plan.head().verified(plan.pin()).expect("head");

        let mut devices = plan.head().devices().to_vec();
        for device in &mut devices {
            if device.device_id() == KeepId::from_bytes([4u8; 16]) {
                device.removed_at_seq = Some(2);
            }
        }
        let mut head = KeepHead {
            record_type: KEEP_HEAD_TYPE.to_string(),
            vault_id: plan.pin().vault_id_text().to_string(),
            zone: crate::keep::KEEP_ZONE.to_string(),
            head_seq: 2,
            prev: Some(plan.head().record_cid().expect("cid").to_string()),
            epoch: 1,
            pk_recovery: Bytes::new(plan.pin().pk_recovery_bytes().to_vec()),
            devices,
            superseded_pk_recovery: Vec::new(),
            signatures: Vec::new(),
        };
        head.sign_in_place(&principal, plan.pin().repository_did())
            .expect("sign");

        assert!(matches!(
            head.verified_successor(plan.pin(), &verified),
            Err(KeepError::RotationRequired)
        ));
    }
}
