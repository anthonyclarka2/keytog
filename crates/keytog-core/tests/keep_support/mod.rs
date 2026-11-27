//! Shared Keep fixtures for integration tests.
//!
//! This module is included by each Keep integration test; it exercises only the
//! public `keytog_core::keep` API.

#![allow(dead_code)] // Each test binary includes the whole module.

use keytog_core::castle::{DeviceSigningKey, DeviceWrapKey};
use keytog_core::container::VaultId;
use keytog_core::keep::{
    KeepDevice, KeepGenesis, KeepHead, KeepId, KeepTrustPin, Kenvelope, VerifiedKeepHead,
};
use keytog_core::keys::EpochKey;
use keytog_core::wire::BlobRef;
use serde_json::Value;

/// Repository DID used by every fixture.
pub const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";

/// Returns the fixture vault ID.
pub fn vault() -> VaultId {
    VaultId::new([0x11; 16])
}

/// Derives a device signing key from a seed.
pub fn signing(seed: u8) -> DeviceSigningKey {
    DeviceSigningKey::from_seed(&[seed; 32]).expect("device signing key")
}

/// Derives a device wrap key from a seed.
pub fn wrapping(seed: u8) -> DeviceWrapKey {
    DeviceWrapKey::from_seed(&[seed; 32])
}

/// Builds a Keep device entry from seeds.
pub fn device(id_seed: u8, signing_seed: u8, wrap_seed: u8, added_at_seq: u64) -> KeepDevice {
    let signer = signing(signing_seed);
    KeepDevice::new(
        KeepId::from_bytes([id_seed; 16]),
        &signer.public_key(),
        &wrapping(wrap_seed).public_key(),
        added_at_seq,
    )
}

/// Copies an epoch key without sharing storage.
pub fn epoch_copy(key: &EpochKey) -> EpochKey {
    EpochKey::from_bytes(key.epoch(), *key.expose_secret())
}

/// A one-device genesis fixture.
pub struct Genesis {
    /// Trust pin.
    pub pin: KeepTrustPin,
    /// Genesis head.
    pub head: KeepHead,
    /// Initial epoch key.
    pub epoch_key: EpochKey,
    /// Principal signing key.
    pub principal: DeviceSigningKey,
    /// Principal wrap key.
    pub principal_wrap: DeviceWrapKey,
    /// Device envelopes.
    pub device_envelopes: Vec<Kenvelope>,
    /// Recovery envelope.
    pub recovery_envelope: Kenvelope,
}

/// Runs a one-device genesis ceremony.
pub fn genesis() -> Genesis {
    let principal = signing(3);
    let principal_wrap = wrapping(103);
    let plan = KeepGenesis::generate(REPOSITORY, vault(), &principal, vec![device(3, 3, 103, 1)])
        .expect("genesis");
    Genesis {
        pin: plan.pin().clone(),
        head: plan.head().clone(),
        epoch_key: epoch_copy(plan.epoch_key()),
        principal,
        principal_wrap,
        device_envelopes: plan.device_envelopes().to_vec(),
        recovery_envelope: plan.recovery_envelope().clone(),
    }
}

impl Genesis {
    /// Returns a verified view of the genesis head.
    pub fn verified(&self) -> VerifiedKeepHead<'_> {
        self.head.verified(&self.pin).expect("verified genesis")
    }

    /// Returns the genesis head CID.
    pub fn head_cid(&self) -> atproto_dasl::CidCore {
        self.head.record_cid().expect("head CID")
    }
}

/// A two-device genesis fixture plus the enrolled second device.
pub struct TwoDevices {
    /// Underlying one-device genesis data, already extended.
    pub base: Genesis,
    /// Second device signing key.
    pub second: DeviceSigningKey,
    /// Second device wrap key.
    pub second_wrap: DeviceWrapKey,
}

/// Runs a two-device genesis ceremony.
pub fn genesis_two() -> TwoDevices {
    let principal = signing(3);
    let principal_wrap = wrapping(103);
    let second = signing(4);
    let second_wrap = wrapping(104);
    let plan = KeepGenesis::generate(
        REPOSITORY,
        vault(),
        &principal,
        vec![device(3, 3, 103, 1), device(4, 4, 104, 1)],
    )
    .expect("genesis");
    TwoDevices {
        base: Genesis {
            pin: plan.pin().clone(),
            head: plan.head().clone(),
            epoch_key: epoch_copy(plan.epoch_key()),
            principal,
            principal_wrap,
            device_envelopes: plan.device_envelopes().to_vec(),
            recovery_envelope: plan.recovery_envelope().clone(),
        },
        second,
        second_wrap,
    }
}

/// Builds one exact 1 MiB generic blob reference.
pub fn blob(byte: u8) -> BlobRef {
    let bytes = vec![byte; 1_048_576];
    BlobRef {
        cid: atproto_dasl::compute_raw_cid(&bytes).to_string(),
        mime_type: keytog_core::keep::KEEP_BLOB_MIME.to_string(),
        size: 1_048_576,
    }
}

/// Applies a JSON mutation to a serializable record and parses it back.
pub fn mutate<T>(record: &T, apply: impl FnOnce(&mut Value)) -> T
where
    T: serde::Serialize + serde::de::DeserializeOwned,
{
    let mut value = serde_json::to_value(record).expect("json");
    apply(&mut value);
    serde_json::from_value(value).expect("mutated record")
}

/// Returns a record value for assertions.
pub fn value<T: serde::Serialize>(record: &T) -> Value {
    serde_json::to_value(record).expect("json")
}

/// Re-signs a mutated head with a known fixture seed and the public attestation API.
pub fn resign_head(head: &KeepHead, signing_seed: u8) -> KeepHead {
    use p256::ecdsa::{Signature, SigningKey, signature::Signer};

    let mut value = value(head);
    let key = signing(signing_seed).did_key();
    let metadata = serde_json::json!({
        "$type": keytog_core::keep::KEEP_SIGNATURE_TYPE,
        "key": key,
    });
    let cid = keytog_core::attest::content_cid(&value, &metadata, REPOSITORY)
        .expect("mutated head content CID");
    let signing_key = SigningKey::from_slice(&[signing_seed; 32]).expect("fixture signing key");
    let signature: Signature = signing_key.sign(cid.to_bytes().as_slice());
    let signature = keytog_core::keep::KeepSignature::new(
        key,
        cid.to_string(),
        keytog_core::town::Bytes::new(signature.normalize_s().to_bytes().to_vec()),
    );
    value["signatures"] = serde_json::to_value([signature]).expect("signature JSON");
    serde_json::from_value(value).expect("re-signed head")
}
