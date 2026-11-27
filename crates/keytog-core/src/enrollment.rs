//! Public device-enrollment requests for Castle and Keep.
//!
//! A new device signs a canonical bundle that binds its vault, zone, member,
//! device identifiers, public signing and wrap keys, and the head it was
//! enrolled against. The bundle contains no private key material. The enrolling
//! device verifies the self-signature and current-head binding before adding
//! the public device entry to a zone.
//!
//! The signature is low-S P-256 over a fixed domain string followed by the
//! canonical DRISL encoding of the unsigned bundle. Any field mutation
//! invalidates the signature.

use atproto_dasl::CidCore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::castle::{
    CASTLE_ZONE, CastleId, DeviceEnvelope, DevicePublicKey, DeviceSigningKey, NewMemberDeviceWrap,
    Puk, VerifiedCastleHead,
};
use crate::datamodel;
use crate::keep::{KEEP_ZONE, KeepId};
use crate::keys::XWingPublicKey;
use crate::town::{Bytes, MAX_SAFE_INTEGER, TownTrustPin, vault_id_from_string};

/// Current device enrollment format version.
pub const ENROLLMENT_VERSION: u64 = 1;

/// Domain separator for the enrollment self-signature.
pub const ENROLLMENT_DOMAIN: &[u8] = b"keytog/device-enrollment/v1";

/// Zone an enrollment request targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnrollmentZone {
    /// Castle zone.
    Castle,
    /// Keep zone.
    Keep,
}

impl EnrollmentZone {
    /// Returns the wire zone string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Castle => CASTLE_ZONE,
            Self::Keep => KEEP_ZONE,
        }
    }
}

/// Public inputs a new device signs into an enrollment request.
#[derive(Clone, Copy, Debug)]
pub struct EnrollmentRequest<'a> {
    /// Vault identifier.
    pub vault_id: &'a str,
    /// Target zone.
    pub zone: EnrollmentZone,
    /// Castle member identifier; absent for Keep.
    pub member_id: Option<&'a str>,
    /// New device identifier.
    pub device_id: &'a str,
    /// New device XWing wrap public key.
    pub wrap_key: &'a XWingPublicKey,
    /// Current signed head CID being requested against.
    pub head_cid: &'a str,
    /// Current signed head sequence.
    pub head_seq: u64,
}

/// Public values an enrolling device checks against its current head.
#[derive(Clone, Copy, Debug)]
pub struct EnrollmentBinding<'a> {
    /// Expected vault identifier.
    pub vault_id: &'a str,
    /// Expected zone.
    pub zone: EnrollmentZone,
    /// Expected Castle member identifier; absent for Keep.
    pub member_id: Option<&'a str>,
    /// Expected device identifier.
    pub device_id: &'a str,
    /// Expected current head CID.
    pub head_cid: &'a str,
    /// Expected current head sequence.
    pub head_seq: u64,
}

/// A public, self-signed device-enrollment request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceEnrollment {
    /// Format version.
    pub version: u64,
    /// Vault identifier.
    pub vault_id: String,
    /// Target zone.
    pub zone: EnrollmentZone,
    /// Castle member identifier; absent for Keep.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_id: Option<String>,
    /// New device identifier.
    pub device_id: String,
    /// New device signing `did:key`.
    pub signing_key: String,
    /// New device XWing wrap public key.
    pub wrap_key: Bytes,
    /// Current signed head CID.
    pub head_cid: String,
    /// Current signed head sequence.
    pub head_seq: u64,
    /// New-member self-wrap and PUK material, when enrolling a first member device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_member: Option<NewMemberEnrollment>,
    /// Domain-separated low-S signature by the new device signing key.
    pub signature: Bytes,
}

/// New-member PUK material and the new device's self-wrap.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewMemberEnrollment {
    /// New member PUK identifier.
    pub puk_id: String,
    /// PUK generation; a new member starts at `1`.
    pub puk_generation: u64,
    /// PUK XWing public key.
    pub puk_key: Bytes,
    /// Castle epoch at the requested successor head.
    pub epoch: u64,
    /// Successor head sequence that will add the member and device.
    pub successor_head_seq: u64,
    /// New device's self-signed device envelope wrapping the PUK.
    pub self_wrap: DeviceEnvelope,
}

/// Inputs for a new-member self-wrap enrollment request.
#[derive(Clone, Copy, Debug)]
pub struct NewMemberRequest<'a> {
    /// Base enrollment binding and public device keys.
    pub enrollment: EnrollmentRequest<'a>,
    /// Repository DID used in the Castle content CID.
    pub repository_did: &'a str,
    /// Castle epoch at the requested successor head.
    pub epoch: u64,
    /// New member PUK identifier.
    pub puk_id: CastleId,
    /// New member PUK, still private to the new device.
    pub puk: &'a Puk,
}

impl DeviceEnrollment {
    /// Signs a new enrollment request with the new device's signing key.
    ///
    /// The private key stays on the device. The returned bundle is public.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError`] for an invalid Vault ID, zone, member,
    /// device, head, or key, or when signing fails.
    pub fn sign(
        request: EnrollmentRequest<'_>,
        signer: &DeviceSigningKey,
    ) -> Result<Self, EnrollmentError> {
        let signing_key = signer.did_key();
        let mut enrollment = Self {
            version: ENROLLMENT_VERSION,
            vault_id: request.vault_id.to_string(),
            zone: request.zone,
            member_id: request.member_id.map(str::to_string),
            device_id: request.device_id.to_string(),
            signing_key,
            wrap_key: Bytes::new(request.wrap_key.to_bytes().to_vec()),
            head_cid: request.head_cid.to_string(),
            head_seq: request.head_seq,
            new_member: None,
            signature: Bytes::new(Vec::new()),
        };
        enrollment.validate_fields()?;
        let message = enrollment.signing_message()?;
        let signature = signer
            .sign_message(&message)
            .map_err(|_| EnrollmentError::InvalidSigningKey)?;
        enrollment.signature = Bytes::new(signature.to_vec());
        Ok(enrollment)
    }

    /// Signs a new-member enrollment request and its device self-wrap.
    ///
    /// The PUK is generated on the new device and wrapped only to that device's
    /// public wrap key. The enrolling device receives the PUK public key, PUK
    /// IDs, epoch/sequence binding, and the public self-wrap.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError`] for a non-Castle request, invalid PUK or
    /// epoch, a missing member, an overflowed successor sequence, or a failed
    /// self-wrap/signature operation.
    pub fn sign_new_member(
        request: NewMemberRequest<'_>,
        signer: &DeviceSigningKey,
    ) -> Result<Self, EnrollmentError> {
        let base = request.enrollment;
        if base.zone != EnrollmentZone::Castle {
            return Err(EnrollmentError::InvalidZone);
        }
        let member_text = base.member_id.ok_or(EnrollmentError::InvalidMember)?;
        let member_id =
            CastleId::from_text(member_text).map_err(|_| EnrollmentError::InvalidMember)?;
        let device_id =
            CastleId::from_text(base.device_id).map_err(|_| EnrollmentError::InvalidDevice)?;
        if request.epoch == 0 || request.epoch > MAX_SAFE_INTEGER {
            return Err(EnrollmentError::InvalidEpoch);
        }
        let vault_id =
            vault_id_from_string(base.vault_id).map_err(|_| EnrollmentError::InvalidVaultId)?;
        let successor_head_seq = base
            .head_seq
            .checked_add(1)
            .filter(|seq| *seq <= MAX_SAFE_INTEGER)
            .ok_or(EnrollmentError::InvalidHeadSequence)?;
        let self_wrap = DeviceEnvelope::seal_new_member(
            NewMemberDeviceWrap {
                vault_id,
                repository_did: request.repository_did,
                member_id,
                device_id,
                wrap_key: base.wrap_key,
                puk_id: request.puk_id,
                puk_generation: 1,
                successor_head_seq,
            },
            signer,
            request.puk,
        )
        .map_err(|_| EnrollmentError::InvalidSelfWrap)?;
        let mut enrollment = Self {
            version: ENROLLMENT_VERSION,
            vault_id: base.vault_id.to_string(),
            zone: EnrollmentZone::Castle,
            member_id: Some(member_text.to_string()),
            device_id: base.device_id.to_string(),
            signing_key: signer.did_key(),
            wrap_key: Bytes::new(base.wrap_key.to_bytes().to_vec()),
            head_cid: base.head_cid.to_string(),
            head_seq: base.head_seq,
            new_member: Some(NewMemberEnrollment {
                puk_id: request.puk_id.to_text(),
                puk_generation: 1,
                puk_key: Bytes::new(request.puk.public_key().to_bytes().to_vec()),
                epoch: request.epoch,
                successor_head_seq,
                self_wrap,
            }),
            signature: Bytes::new(Vec::new()),
        };
        enrollment.validate_fields()?;
        let message = enrollment.signing_message()?;
        let signature = signer
            .sign_message(&message)
            .map_err(|_| EnrollmentError::InvalidSigningKey)?;
        enrollment.signature = Bytes::new(signature.to_vec());
        Ok(enrollment)
    }

    /// Verifies the request fields, current-head binding, and self-signature.
    ///
    /// A new-member request still needs [`Self::verify_new_member`] against the
    /// actual successor head before its carried self-wrap can be trusted.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError`] for an unsupported version, malformed field,
    /// binding mismatch, or invalid signature. The check runs before any
    /// enrollment mutation.
    pub fn verify(&self, binding: &EnrollmentBinding<'_>) -> Result<(), EnrollmentError> {
        self.validate_fields()?;
        if self.vault_id != binding.vault_id {
            return Err(EnrollmentError::BindingMismatch { field: "vaultId" });
        }
        if self.zone != binding.zone {
            return Err(EnrollmentError::BindingMismatch { field: "zone" });
        }
        if self.member_id.as_deref() != binding.member_id {
            return Err(EnrollmentError::BindingMismatch { field: "memberId" });
        }
        if self.device_id != binding.device_id {
            return Err(EnrollmentError::BindingMismatch { field: "deviceId" });
        }
        if self.head_cid != binding.head_cid {
            return Err(EnrollmentError::BindingMismatch { field: "headCid" });
        }
        if self.head_seq != binding.head_seq {
            return Err(EnrollmentError::BindingMismatch { field: "headSeq" });
        }
        let verifier = self.signing_key()?;
        if self.signature.len() != 64 {
            return Err(EnrollmentError::InvalidSignature);
        }
        let message = self.signing_message()?;
        verifier
            .verify_low_s(&message, self.signature.as_slice())
            .map_err(|_| EnrollmentError::InvalidSignature)
    }

    /// Verifies a new-member request against the actual successor head.
    ///
    /// Checked fields include the successor sequence and epoch, PUK public
    /// key/ID/generation, member/device entries and public keys, self-wrap
    /// sender, and the self-wrap signature.
    ///
    /// # Errors
    ///
    /// Returns the base [`Self::verify`] errors plus
    /// [`EnrollmentError::MissingNewMember`], [`EnrollmentError::InvalidPuk`],
    /// [`EnrollmentError::InvalidEpoch`], or
    /// [`EnrollmentError::InvalidSelfWrap`].
    pub fn verify_new_member(
        &self,
        binding: &EnrollmentBinding<'_>,
        trust_pin: &TownTrustPin,
        successor: &VerifiedCastleHead<'_>,
    ) -> Result<(), EnrollmentError> {
        self.verify(binding)?;
        let new_member = self
            .new_member
            .as_ref()
            .ok_or(EnrollmentError::MissingNewMember)?;
        if successor.head_seq() != new_member.successor_head_seq
            || binding
                .head_seq
                .checked_add(1)
                .is_none_or(|seq| seq != successor.head_seq())
        {
            return Err(EnrollmentError::InvalidHeadSequence);
        }
        if successor.epoch() != new_member.epoch {
            return Err(EnrollmentError::InvalidEpoch);
        }
        let member_text = binding.member_id.ok_or(EnrollmentError::InvalidMember)?;
        let member_id =
            CastleId::from_text(member_text).map_err(|_| EnrollmentError::InvalidMember)?;
        let device_id =
            CastleId::from_text(binding.device_id).map_err(|_| EnrollmentError::InvalidDevice)?;
        let puk_id =
            CastleId::from_text(&new_member.puk_id).map_err(|_| EnrollmentError::InvalidPuk)?;
        let member = successor
            .member(member_id)
            .ok_or(EnrollmentError::InvalidMember)?;
        if member.puk_id() != puk_id
            || member.puk_generation() != new_member.puk_generation
            || member.puk_key().as_slice() != new_member.puk_key.as_slice()
        {
            return Err(EnrollmentError::InvalidPuk);
        }
        let device = successor
            .device(device_id)
            .ok_or(EnrollmentError::InvalidDevice)?;
        if device.member_id() != member_id
            || device.signing_key() != self.signing_key
            || device.wrap_key().as_slice() != self.wrap_key.as_slice()
            || !device.is_active_at(successor.head_seq())
        {
            return Err(EnrollmentError::InvalidDevice);
        }
        let self_wrap = &new_member.self_wrap;
        if self_wrap.member_id() != member_id
            || self_wrap.device_id() != device_id
            || self_wrap.puk_id() != puk_id
            || self_wrap.puk_generation() != new_member.puk_generation
            || self_wrap.sender_device_id() != device_id
            || self_wrap.sender_head_seq() != new_member.successor_head_seq
        {
            return Err(EnrollmentError::InvalidSelfWrap);
        }
        self_wrap
            .verify(trust_pin, successor)
            .map_err(|_| EnrollmentError::InvalidSelfWrap)
    }

    /// Returns the new-member material, when present.
    #[must_use]
    pub fn new_member(&self) -> Option<&NewMemberEnrollment> {
        self.new_member.as_ref()
    }

    /// Returns the target zone.
    #[must_use]
    pub const fn zone(&self) -> EnrollmentZone {
        self.zone
    }

    /// Returns the Castle member identifier, when present.
    #[must_use]
    pub fn member_id(&self) -> Option<&str> {
        self.member_id.as_deref()
    }

    /// Returns the new device identifier.
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Returns the new device signing `did:key`.
    #[must_use]
    pub fn signing_key_text(&self) -> &str {
        &self.signing_key
    }

    /// Parses the new device signing key.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::InvalidSigningKey`] for a malformed key.
    pub fn signing_key(&self) -> Result<DevicePublicKey, EnrollmentError> {
        DevicePublicKey::from_did_key(&self.signing_key)
            .map_err(|_| EnrollmentError::InvalidSigningKey)
    }

    /// Parses the new device XWing wrap key.
    ///
    /// # Errors
    ///
    /// Returns [`EnrollmentError::InvalidWrapKey`] for a malformed key.
    pub fn wrap_key(&self) -> Result<XWingPublicKey, EnrollmentError> {
        XWingPublicKey::try_from(self.wrap_key.as_slice())
            .map_err(|_| EnrollmentError::InvalidWrapKey)
    }

    /// Returns the requested head CID.
    #[must_use]
    pub fn head_cid(&self) -> &str {
        &self.head_cid
    }

    /// Returns the requested head sequence.
    #[must_use]
    pub const fn head_seq(&self) -> u64 {
        self.head_seq
    }

    /// Returns the raw self-signature bytes.
    #[must_use]
    pub fn signature(&self) -> &[u8] {
        self.signature.as_slice()
    }

    fn validate_fields(&self) -> Result<(), EnrollmentError> {
        if self.version != ENROLLMENT_VERSION {
            return Err(EnrollmentError::UnsupportedVersion);
        }
        vault_id_from_string(&self.vault_id).map_err(|_| EnrollmentError::InvalidVaultId)?;
        if self.head_seq == 0 || self.head_seq > MAX_SAFE_INTEGER {
            return Err(EnrollmentError::InvalidHeadSequence);
        }
        validate_record_cid(&self.head_cid)?;
        match self.zone {
            EnrollmentZone::Castle => {
                let member = self
                    .member_id
                    .as_deref()
                    .ok_or(EnrollmentError::InvalidMember)?;
                CastleId::from_text(member).map_err(|_| EnrollmentError::InvalidMember)?;
                CastleId::from_text(&self.device_id).map_err(|_| EnrollmentError::InvalidDevice)?;
            }
            EnrollmentZone::Keep => {
                if self.member_id.is_some() {
                    return Err(EnrollmentError::InvalidMember);
                }
                KeepId::from_text(&self.device_id).map_err(|_| EnrollmentError::InvalidDevice)?;
            }
        }
        self.signing_key()?;
        self.wrap_key()?;
        if let Some(new_member) = &self.new_member {
            if self.zone != EnrollmentZone::Castle {
                return Err(EnrollmentError::InvalidZone);
            }
            let member = self
                .member_id
                .as_deref()
                .ok_or(EnrollmentError::InvalidMember)?;
            let member_id =
                CastleId::from_text(member).map_err(|_| EnrollmentError::InvalidMember)?;
            let device_id =
                CastleId::from_text(&self.device_id).map_err(|_| EnrollmentError::InvalidDevice)?;
            let puk_id =
                CastleId::from_text(&new_member.puk_id).map_err(|_| EnrollmentError::InvalidPuk)?;
            if new_member.puk_generation != 1 {
                return Err(EnrollmentError::InvalidPuk);
            }
            XWingPublicKey::try_from(new_member.puk_key.as_slice())
                .map_err(|_| EnrollmentError::InvalidPuk)?;
            if new_member.epoch == 0 || new_member.epoch > MAX_SAFE_INTEGER {
                return Err(EnrollmentError::InvalidEpoch);
            }
            if self.head_seq.checked_add(1) != Some(new_member.successor_head_seq) {
                return Err(EnrollmentError::InvalidHeadSequence);
            }
            let self_wrap = &new_member.self_wrap;
            if self_wrap.member_id() != member_id
                || self_wrap.device_id() != device_id
                || self_wrap.puk_id() != puk_id
                || self_wrap.puk_generation() != new_member.puk_generation
                || self_wrap.sender_device_id() != device_id
                || self_wrap.sender_head_seq() != new_member.successor_head_seq
            {
                return Err(EnrollmentError::InvalidSelfWrap);
            }
        }
        Ok(())
    }

    fn unsigned_value(&self) -> Value {
        json!({
            "version": self.version,
            "vaultId": self.vault_id,
            "zone": self.zone,
            "memberId": self.member_id,
            "deviceId": self.device_id,
            "signingKey": self.signing_key,
            "wrapKey": self.wrap_key,
            "headCid": self.head_cid,
            "headSeq": self.head_seq,
            "newMember": self.new_member,
        })
    }

    fn signing_message(&self) -> Result<Vec<u8>, EnrollmentError> {
        let canonical = datamodel::drisl_bytes(&self.unsigned_value())
            .map_err(|_| EnrollmentError::Encoding)?;
        let mut message = Vec::with_capacity(ENROLLMENT_DOMAIN.len() + 1 + canonical.len());
        message.extend_from_slice(ENROLLMENT_DOMAIN);
        message.push(0);
        message.extend_from_slice(&canonical);
        Ok(message)
    }
}

fn validate_record_cid(text: &str) -> Result<(), EnrollmentError> {
    let cid: CidCore = text.parse().map_err(|_| EnrollmentError::InvalidHead)?;
    let bytes = cid.to_bytes();
    match bytes.as_slice() {
        [0x01, 0x71, 0x12, 0x20, ..] if bytes.len() == 36 => Ok(()),
        _ => Err(EnrollmentError::InvalidHead),
    }
}

/// Errors from device enrollment request creation and verification.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EnrollmentError {
    /// The enrollment version is unsupported.
    #[error("unsupported device enrollment version")]
    UnsupportedVersion,
    /// The vault identifier is malformed.
    #[error("invalid enrollment vault identifier")]
    InvalidVaultId,
    /// The Castle member identifier is missing or malformed.
    #[error("invalid enrollment member identifier")]
    InvalidMember,
    /// The request zone does not support this enrollment kind.
    #[error("invalid enrollment zone")]
    InvalidZone,
    /// The new-member PUK material is invalid.
    #[error("invalid enrollment PUK")]
    InvalidPuk,
    /// The Castle epoch is invalid.
    #[error("invalid enrollment epoch")]
    InvalidEpoch,
    /// A new-member request is missing its self-wrap material.
    #[error("missing new-member self-wrap")]
    MissingNewMember,
    /// The new-member self-wrap is malformed, misbound, or unsigned.
    #[error("invalid new-member self-wrap")]
    InvalidSelfWrap,
    /// The device identifier is malformed for the selected zone.
    #[error("invalid enrollment device identifier")]
    InvalidDevice,
    /// The device signing key is malformed.
    #[error("invalid enrollment signing key")]
    InvalidSigningKey,
    /// The device wrap key is malformed.
    #[error("invalid enrollment wrap key")]
    InvalidWrapKey,
    /// The requested head CID is not a record CID.
    #[error("invalid enrollment head CID")]
    InvalidHead,
    /// The requested head sequence is outside the supported range.
    #[error("invalid enrollment head sequence")]
    InvalidHeadSequence,
    /// One expected enrollment field differs from the bundle.
    #[error("enrollment {field} does not match")]
    BindingMismatch {
        /// The mismatched field name.
        field: &'static str,
    },
    /// The domain-separated self-signature is malformed or does not verify.
    #[error("invalid enrollment self-signature")]
    InvalidSignature,
    /// The canonical enrollment encoding failed.
    #[error("invalid enrollment encoding")]
    Encoding,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::castle::{
        CastleDevice, CastleHead, CastleMember, DeviceSigningKey, DeviceWrapKey, Puk,
    };
    use crate::container::VaultId;
    use crate::datamodel::record_cid;
    use crate::town::TakSigningKey;

    const VAULT: &str = "11111111-1111-1111-1111-111111111111";

    fn head() -> String {
        record_cid(&json!({"$type": "dev.keytog.entry", "seq": 1}))
            .expect("head cid")
            .to_string()
    }

    fn castle_request<'a>(
        member: &'a str,
        device: &'a str,
        wrap: &'a XWingPublicKey,
        head_cid: &'a str,
    ) -> EnrollmentRequest<'a> {
        EnrollmentRequest {
            vault_id: VAULT,
            zone: EnrollmentZone::Castle,
            member_id: Some(member),
            device_id: device,
            wrap_key: wrap,
            head_cid,
            head_seq: 4,
        }
    }

    #[test]
    fn enrollment_signs_and_binds_every_public_field() {
        let signer = DeviceSigningKey::from_seed(&[7u8; 32]).expect("signer");
        let wrap = DeviceWrapKey::from_seed(&[8u8; 32]).public_key();
        let member = CastleId::from_bytes([1u8; 16]).to_text();
        let device = CastleId::from_bytes([2u8; 16]).to_text();
        let head_cid = head();
        let enrollment =
            DeviceEnrollment::sign(castle_request(&member, &device, &wrap, &head_cid), &signer)
                .expect("enroll");
        let binding = EnrollmentBinding {
            vault_id: VAULT,
            zone: EnrollmentZone::Castle,
            member_id: Some(&member),
            device_id: &device,
            head_cid: &head_cid,
            head_seq: 4,
        };
        enrollment.verify(&binding).expect("verify");
        assert_eq!(
            enrollment.signing_key().expect("signing key"),
            signer.public_key()
        );
        assert_eq!(enrollment.wrap_key().expect("wrap key"), wrap);

        let json = serde_json::to_vec(&enrollment).expect("serialize");
        let read: DeviceEnrollment = serde_json::from_slice(&json).expect("deserialize");
        read.verify(&binding).expect("round trip verify");
    }

    #[test]
    fn field_or_binding_mutation_fails() {
        let signer = DeviceSigningKey::from_seed(&[7u8; 32]).expect("signer");
        let wrap = DeviceWrapKey::from_seed(&[8u8; 32]).public_key();
        let member = CastleId::from_bytes([1u8; 16]).to_text();
        let device = CastleId::from_bytes([2u8; 16]).to_text();
        let head_cid = head();
        let enrollment =
            DeviceEnrollment::sign(castle_request(&member, &device, &wrap, &head_cid), &signer)
                .expect("enroll");
        let binding = EnrollmentBinding {
            vault_id: VAULT,
            zone: EnrollmentZone::Castle,
            member_id: Some(&member),
            device_id: &device,
            head_cid: &head_cid,
            head_seq: 4,
        };

        let mut changed = enrollment.clone();
        changed.vault_id = "22222222-2222-2222-2222-222222222222".to_string();
        assert!(changed.verify(&binding).is_err());
        let mut changed = enrollment.clone();
        changed.member_id = Some(CastleId::from_bytes([3u8; 16]).to_text());
        assert!(changed.verify(&binding).is_err());
        let mut changed = enrollment.clone();
        changed.device_id = CastleId::from_bytes([4u8; 16]).to_text();
        assert!(changed.verify(&binding).is_err());
        let mut changed = enrollment.clone();
        changed.head_cid = record_cid(&json!({"$type": "dev.keytog.entry", "seq": 2}))
            .expect("cid")
            .to_string();
        assert!(changed.verify(&binding).is_err());
        let mut changed = enrollment.clone();
        changed.head_seq = 5;
        assert!(changed.verify(&binding).is_err());
        let mut changed = enrollment.clone();
        changed.signing_key = DeviceSigningKey::from_seed(&[9u8; 32])
            .expect("other")
            .did_key();
        assert!(matches!(
            changed.verify(&binding),
            Err(EnrollmentError::InvalidSignature)
        ));
        let mut changed = enrollment.clone();
        let other_wrap = DeviceWrapKey::from_seed(&[10u8; 32]).public_key();
        changed.wrap_key = Bytes::new(other_wrap.to_bytes().to_vec());
        assert!(matches!(
            changed.verify(&binding),
            Err(EnrollmentError::InvalidSignature)
        ));
        let mut changed = enrollment.clone();
        let mut signature = changed.signature.as_slice().to_vec();
        signature[0] ^= 1;
        changed.signature = Bytes::new(signature);
        assert!(matches!(
            changed.verify(&binding),
            Err(EnrollmentError::InvalidSignature)
        ));

        let wrong_bindings = [
            EnrollmentBinding {
                vault_id: "22222222-2222-2222-2222-222222222222",
                ..binding
            },
            EnrollmentBinding {
                zone: EnrollmentZone::Keep,
                ..binding
            },
            EnrollmentBinding {
                member_id: Some(&CastleId::from_bytes([5u8; 16]).to_text()),
                ..binding
            },
            EnrollmentBinding {
                device_id: &CastleId::from_bytes([6u8; 16]).to_text(),
                ..binding
            },
            EnrollmentBinding {
                head_seq: 5,
                ..binding
            },
        ];
        for wrong in wrong_bindings {
            assert!(matches!(
                enrollment.verify(&wrong),
                Err(EnrollmentError::BindingMismatch { .. })
            ));
        }
    }

    #[test]
    fn keep_requests_have_no_member_and_use_keep_ids() {
        let signer = DeviceSigningKey::from_seed(&[11u8; 32]).expect("signer");
        let wrap = DeviceWrapKey::from_seed(&[12u8; 32]).public_key();
        let device = KeepId::from_bytes([13u8; 16]).to_text();
        let head_cid = head();
        let enrollment = DeviceEnrollment::sign(
            EnrollmentRequest {
                vault_id: VAULT,
                zone: EnrollmentZone::Keep,
                member_id: None,
                device_id: &device,
                wrap_key: &wrap,
                head_cid: &head_cid,
                head_seq: 1,
            },
            &signer,
        )
        .expect("enroll");
        enrollment
            .verify(&EnrollmentBinding {
                vault_id: VAULT,
                zone: EnrollmentZone::Keep,
                member_id: None,
                device_id: &device,
                head_cid: &head_cid,
                head_seq: 1,
            })
            .expect("verify");
        let mut changed = enrollment;
        changed.member_id = Some(CastleId::from_bytes([1u8; 16]).to_text());
        assert!(matches!(
            changed.verify(&EnrollmentBinding {
                vault_id: VAULT,
                zone: EnrollmentZone::Keep,
                member_id: None,
                device_id: &device,
                head_cid: &head_cid,
                head_seq: 1,
            }),
            Err(EnrollmentError::InvalidMember)
        ));
    }

    #[test]
    fn new_member_request_self_wraps_the_puk_and_binds_the_successor() {
        const REPO: &str = "did:plc:abcdefghijklmnopqrstuvwx";
        let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("tak");
        let vault_id = VaultId::new([0x11u8; 16]);
        let vault_text = crate::town::vault_id_to_string(vault_id);
        let pin = TownTrustPin::new(REPO, vault_id, &tak.did_key()).expect("pin");
        let principal_puk = Puk::from_seed(&[2u8; 32]);
        let principal_member = CastleId::from_bytes([3u8; 16]);
        let principal_puk_id = CastleId::from_bytes([4u8; 16]);
        let principal_device = CastleId::from_bytes([5u8; 16]);
        let principal_signing = DeviceSigningKey::from_seed(&[6u8; 32]).expect("signing");
        let principal_wrap = DeviceWrapKey::from_seed(&[7u8; 32]);
        let head = CastleHead::genesis(
            &pin,
            &tak,
            CastleMember::new(
                principal_member,
                principal_puk_id,
                &principal_puk.public_key(),
                1,
                1,
            ),
            vec![CastleDevice::new(
                principal_device,
                principal_member,
                &principal_signing.public_key(),
                &principal_wrap.public_key(),
                1,
            )],
        )
        .expect("genesis");
        let head_cid = head.record_cid().expect("cid").to_string();

        let new_member = CastleId::from_bytes([8u8; 16]);
        let new_member_text = new_member.to_text();
        let new_device = CastleId::from_bytes([9u8; 16]);
        let new_device_text = new_device.to_text();
        let puk = Puk::from_seed(&[10u8; 32]);
        let puk_id = CastleId::from_bytes([11u8; 16]);
        let new_signing = DeviceSigningKey::from_seed(&[12u8; 32]).expect("signing");
        let new_wrap = DeviceWrapKey::from_seed(&[13u8; 32]);
        let enrollment = DeviceEnrollment::sign_new_member(
            NewMemberRequest {
                enrollment: EnrollmentRequest {
                    vault_id: &vault_text,
                    zone: EnrollmentZone::Castle,
                    member_id: Some(&new_member_text),
                    device_id: &new_device_text,
                    wrap_key: &new_wrap.public_key(),
                    head_cid: &head_cid,
                    head_seq: 1,
                },
                repository_did: REPO,
                epoch: 1,
                puk_id,
                puk: &puk,
            },
            &new_signing,
        )
        .expect("enroll new member");
        let successor = head
            .add_member(
                &pin,
                &tak,
                CastleMember::new(new_member, puk_id, &puk.public_key(), 1, 2),
                vec![CastleDevice::new(
                    new_device,
                    new_member,
                    &new_signing.public_key(),
                    &new_wrap.public_key(),
                    2,
                )],
            )
            .expect("successor");
        let successor = successor.verified(&pin).expect("verified successor");
        let binding = EnrollmentBinding {
            vault_id: &vault_text,
            zone: EnrollmentZone::Castle,
            member_id: Some(&new_member_text),
            device_id: &new_device_text,
            head_cid: &head_cid,
            head_seq: 1,
        };
        enrollment
            .verify_new_member(&binding, &pin, &successor)
            .expect("self-wrap verifies");
        let opened = enrollment
            .new_member()
            .expect("new member")
            .self_wrap
            .open_verified(&pin, &successor, &new_wrap)
            .expect("open self-wrap");
        assert_eq!(opened.expose_secret(), puk.expose_secret());

        fn resign(enrollment: &mut DeviceEnrollment, signer: &DeviceSigningKey) {
            enrollment.signature = Bytes::new(Vec::new());
            let message = enrollment.signing_message().expect("message");
            let signature = signer.sign_message(&message).expect("sign");
            enrollment.signature = Bytes::new(signature.to_vec());
        }

        let mut changed = enrollment.clone();
        changed.new_member.as_mut().expect("new member").puk_key = Bytes::new(
            DeviceWrapKey::from_seed(&[14u8; 32])
                .public_key()
                .to_bytes()
                .to_vec(),
        );
        resign(&mut changed, &new_signing);
        assert!(matches!(
            changed.verify_new_member(&binding, &pin, &successor),
            Err(EnrollmentError::InvalidPuk)
        ));

        let mut changed = enrollment.clone();
        changed.new_member.as_mut().expect("new member").epoch = 2;
        resign(&mut changed, &new_signing);
        assert!(matches!(
            changed.verify_new_member(&binding, &pin, &successor),
            Err(EnrollmentError::InvalidEpoch)
        ));

        let mut changed = enrollment.clone();
        changed
            .new_member
            .as_mut()
            .expect("new member")
            .successor_head_seq = 3;
        resign(&mut changed, &new_signing);
        assert!(matches!(
            changed.verify_new_member(&binding, &pin, &successor),
            Err(EnrollmentError::InvalidHeadSequence)
        ));

        let mut changed = enrollment.clone();
        changed.new_member.as_mut().expect("new member").puk_id =
            CastleId::from_bytes([15u8; 16]).to_text();
        resign(&mut changed, &new_signing);
        assert!(matches!(
            changed.verify_new_member(&binding, &pin, &successor),
            Err(EnrollmentError::InvalidSelfWrap | EnrollmentError::InvalidPuk)
        ));

        let mut changed = enrollment.clone();
        changed.member_id = Some(CastleId::from_bytes([16u8; 16]).to_text());
        resign(&mut changed, &new_signing);
        assert!(matches!(
            changed.verify_new_member(&binding, &pin, &successor),
            Err(EnrollmentError::BindingMismatch { field: "memberId" }
                | EnrollmentError::InvalidSelfWrap)
        ));

        let mut changed = enrollment.clone();
        let mut self_wrap = changed
            .new_member
            .as_ref()
            .expect("new member")
            .self_wrap
            .clone();
        self_wrap.sender_device_id = principal_device;
        changed.new_member.as_mut().expect("new member").self_wrap = self_wrap;
        resign(&mut changed, &new_signing);
        assert!(matches!(
            changed.verify_new_member(&binding, &pin, &successor),
            Err(EnrollmentError::InvalidSelfWrap)
        ));

        let mut changed = enrollment;
        changed.signature = Bytes::new(vec![0u8; 64]);
        assert!(matches!(
            changed.verify_new_member(&binding, &pin, &successor),
            Err(EnrollmentError::InvalidSignature)
        ));
    }
}
