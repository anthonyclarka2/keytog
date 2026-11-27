//! Castle (Ramparts) zone records, keys, and the TAK-signed head.
//!
//! Phase 3 provides the TAK-signed Castle head with bounded member and device
//! history, PUK and device keys, and the shared primitives used by envelopes,
//! epoch links, items, and grants. No I/O, network, or terminal code lives here.

mod aad;
mod audit;
mod cadence;
mod envelope;
mod error;
mod head;
mod id;
mod item;
mod keys;
mod payload;
mod record;
mod rotation;
pub mod zone;

use serde::Serialize;
use serde_json::Value;

pub use audit::{
    CastleAuditReport, CastleAuditor, CastleCheckpointStatus, CastleMemberAudit, compare_checkpoint,
};
pub use cadence::{CastleCadence, JitterPolicy, MAX_JITTER_MS, SessionPlan};
pub use envelope::{
    CastleEpochLink, Cenvelope, DeviceEnvelope, NewMemberDeviceWrap, PukRotation, resolve_epoch,
    resolve_puk,
};
pub use error::{CastleAuditError, CastleError};
pub use head::{
    CastleDevice, CastleHead, CastleHistoryLimits, CastleMember, DEFAULT_MAX_DEVICES,
    DEFAULT_MAX_MEMBERS, VerifiedCastleHead,
};
pub use id::{CASTLE_ID_TEXT_LEN, CastleId};
pub use item::{CASTLE_BLOB_LEN, CASTLE_BLOB_MIME, Citem, Grant, MAX_CITEM_BLOBS};
pub use keys::{
    CastleKeyring, CastleSignature, DevicePublicKey, DeviceSigningKey, DeviceWrapKey, Puk,
};
pub use payload::{
    CASTLE_PAYLOAD_MAGIC, CastlePayloadHeader, MAX_CASTLE_HEADER_LEN, MAX_CASTLE_KIND_LEN,
    MAX_CASTLE_MEDIA_TYPE_LEN, MAX_CASTLE_NAME_LEN,
};
pub use rotation::{
    CastleRotation, CastleRotationParams, DeviceRevocationParams, DeviceRevocationPlan,
    PukRotationParams, PukRotationPlan,
};

pub(crate) fn record_value<T: Serialize>(record: &T) -> Result<Value, CastleError> {
    serde_json::to_value(record).map_err(|_| CastleError::Encoding)
}

/// NSID of the singleton Castle head record.
pub const CASTLE_HEAD_TYPE: &str = "dev.keytog.castleHead";

/// NSID of an embedded Castle signature.
pub const CASTLE_SIGNATURE_TYPE: &str = "dev.keytog.castleSignature";

/// NSID of a Castle epoch envelope.
pub const CENVELOPE_TYPE: &str = "dev.keytog.cenvelope";

/// NSID of a member PUK envelope for one device.
pub const DEVICE_ENVELOPE_TYPE: &str = "dev.keytog.deviceEnvelope";

/// NSID of a TAK-signed PUK rotation link.
pub const PUK_ROTATION_TYPE: &str = "dev.keytog.pukRotation";

/// NSID of a principal-signed backward Castle epoch link.
pub const CASTLE_EPOCH_LINK_TYPE: &str = "dev.keytog.castleEpochLink";

/// NSID of a Castle object item.
pub const CITEM_TYPE: &str = "dev.keytog.citem";

/// NSID of a mousehole object grant.
pub const GRANT_TYPE: &str = "dev.keytog.grant";

/// The only Castle zone value.
pub const CASTLE_ZONE: &str = "castle";

/// Singleton record key for the Castle head.
pub const SINGLETON_RKEY: &str = "self";
