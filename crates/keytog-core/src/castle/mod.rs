//! Castle (Ramparts) zone records, keys, and the TAK-signed head.
//!
//! Phase 3 provides the TAK-signed Castle head with bounded member and device
//! history, PUK and device keys, and the shared primitives used by envelopes,
//! epoch links, items, and grants. No I/O, network, or terminal code lives here.

mod error;
mod head;
mod id;
mod keys;

pub use error::CastleError;
pub use head::{
    CastleDevice, CastleHead, CastleHistoryLimits, CastleMember, DEFAULT_MAX_DEVICES,
    DEFAULT_MAX_MEMBERS,
};
pub use id::{CASTLE_ID_TEXT_LEN, CastleId};
pub use keys::{CastleKeyring, CastleSignature, DevicePublicKey, DeviceSigningKey, Puk};

/// NSID of the singleton Castle head record.
pub const CASTLE_HEAD_TYPE: &str = "dev.keytog.castleHead";

/// NSID of an embedded Castle signature.
pub const CASTLE_SIGNATURE_TYPE: &str = "dev.keytog.castleSignature";

/// The only Castle zone value.
pub const CASTLE_ZONE: &str = "castle";

/// Singleton record key for the Castle head.
pub const SINGLETON_RKEY: &str = "self";
