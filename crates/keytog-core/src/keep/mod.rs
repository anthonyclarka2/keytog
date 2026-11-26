//! The Keep zone: principal-only records, keys, and verification.
//!
//! Keep is strictly independent of Castle (R2): no Castle key, PUK, or grant
//! wraps a Keep key. Principal devices sign every Keep record; `pk_recovery`,
//! pinned in [`KeepTrustPin`], is the only non-device recipient.
//!
//! No I/O, network, or terminal code lives here. Logical metadata is only ever
//! inside ciphertext.

mod aad;
mod auditor;
mod cadence;
mod envelope;
mod error;
mod genesis;
mod head;
mod id;
mod index;
mod item;
mod keys;
mod payload;
mod record;
mod recovery;
mod rotation;
mod shred;

use serde::Serialize;
use serde_json::Value;

pub use auditor::{
    KeepAuditReport, KeepAuditor, KeepCheckpointStatus, KeepDeviceAudit, KeepHeadCheckpoint,
    KeepIndexCheckpoint, compare_head_checkpoint, compare_index_checkpoint,
};
pub use cadence::{KeepCadence, KeepSessionPlan};
pub use envelope::{KeepEpochLink, Kenvelope, resolve_epoch};
pub use error::{KeepAuditError, KeepError};
pub use genesis::KeepGenesis;
pub use head::{
    DEFAULT_MAX_DEVICES, KeepDevice, KeepHead, KeepHistoryLimits, MAX_HISTORY_DEVICES,
    MAX_SUPERSEDED_RECOVERY_KEYS, SupersededRecoveryKey, VerifiedKeepHead,
};
pub use id::{KEEP_ID_TEXT_LEN, KeepId};
pub use index::{
    KEEP_INDEX_MAGIC, KeepIndex, KeepIndexEntry, KeepIndexPayloadV1, MAX_KEEP_INDEX_ENTRIES,
    MAX_KEEP_INDEX_JSON_LEN,
};
pub use item::{KEEP_BLOB_LEN, KEEP_BLOB_MIME, Kitem, MAX_KITEM_BLOBS};
pub use keys::{KeepKeyring, KeepSignature, KeepTrustPin};
pub use payload::{
    KEEP_PAYLOAD_MAGIC, KeepPayloadHeader, MAX_KEEP_HEADER_LEN, MAX_KEEP_KIND_LEN,
    MAX_KEEP_MEDIA_TYPE_LEN, MAX_KEEP_NAME_LEN,
};
pub use recovery::{ResplitPlan, plan_resplit, recover_all_epochs, recover_latest_epoch};
pub use rotation::{KeepDeviceAdditionPlan, KeepRotation};
pub use shred::{KeepShredPlan, MAX_KEEP_SHRED_RECORDS, MAX_KEEP_SHRED_WRITES};

// Re-exported shared policy so Keep callers need one import path.
pub use crate::castle::{JitterPolicy, MAX_JITTER_MS};

/// NSID of the singleton Keep head record.
pub const KEEP_HEAD_TYPE: &str = "dev.keytog.keepHead";

/// NSID of an embedded Keep signature.
pub const KEEP_SIGNATURE_TYPE: &str = "dev.keytog.keepSignature";

/// NSID of a Keep epoch envelope.
pub const KENVELOPE_TYPE: &str = "dev.keytog.kenvelope";

/// NSID of a principal-signed backward Keep epoch link.
pub const KEEP_EPOCH_LINK_TYPE: &str = "dev.keytog.keepEpochLink";

/// NSID of a Keep object item.
pub const KITEM_TYPE: &str = "dev.keytog.kitem";

/// NSID of the singleton Keep index.
pub const KEEP_INDEX_TYPE: &str = "dev.keytog.keepIndex";

/// The only Keep zone value.
pub const KEEP_ZONE: &str = "keep";

/// Singleton record key for the Keep head and index.
pub const SINGLETON_RKEY: &str = "self";

/// Default recovery threshold used by genesis.
pub const KEEP_DEFAULT_THRESHOLD: u8 = crate::shamir::DEFAULT_THRESHOLD;

/// Default recovery share count used by genesis.
pub const KEEP_DEFAULT_SHARE_COUNT: u8 = crate::shamir::DEFAULT_SHARE_COUNT;

pub(crate) fn record_value<T: Serialize>(record: &T) -> Result<Value, KeepError> {
    serde_json::to_value(record).map_err(|_| KeepError::Encoding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::castle::zone::wrap_secret_with_rng;
    use crate::container::VaultId;
    use crate::keys::EpochKey;
    use rand_chacha::ChaCha20Rng;
    use rand_chacha::rand_core::SeedableRng;

    #[test]
    fn deterministic_keep_dek_wrap_is_frozen() {
        let key = EpochKey::from_bytes(3, [2u8; 32]);
        let aad = aad::keep_dek_aad(VaultId::new([0x11; 16]), 3, KeepId::from_bytes([0x77; 16]));
        let mut rng = ChaCha20Rng::from_seed([9u8; 32]);
        let wrapped = wrap_secret_with_rng(&key, &[7u8; 32], &aad, &mut rng).expect("wrap");
        assert_eq!(
            hex::encode(wrapped),
            "f2a76980dfc7a4924b326a129e9e7c7ee381ff8caa2e4fd1b99287ddde29584bebe36cf846ec287fea5eee5495655442b096f097ea133ec6430c6d959ce4c8fb9ae819e9e3d6d535"
        );
    }
}
