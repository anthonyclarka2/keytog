//! Town authenticity records, signing, and verification.
//!
//! The Town gate is a pure, incremental verifier for the `dev.keytog.*`
//! records described in `plans/archive/PHASE-2.md`. It has no I/O: callers deserialize
//! untrusted records and feed them to [`TownVerifier`] in sequence order.
//!
//! All CIDs are plain JSON strings. Signature bytes use the [`Bytes`] newtype,
//! which serializes as `{"$bytes": "<standard base64>"}`. Record and content
//! CIDs are computed with [`crate::datamodel`] and [`crate::attest`]; this
//! module adds no cryptographic primitive.
//!
//! # Trust model
//!
//! [`TownTrustPin`] carries the expected repository DID, vault ID, and TAK
//! P-256 `did:key`. It must come from trusted enrollment or caller
//! configuration, never from the PDS. Without a local [`TownAnchor`],
//! verification proves signatures and chain integrity but not rollback
//! resistance.

mod anchor;
mod bytes;
pub(crate) mod didkey;
mod error;
mod head;
mod keys;
mod manifest;
mod model;
mod pin;
pub(crate) mod sign;
mod timestamp;
pub(crate) mod validate;
mod vault;
mod verifier;
mod writer;

pub use crate::container::VaultId;

pub use bytes::Bytes;
pub use error::TownError;
pub use keys::{PublisherPublicKey, PublisherSigningKey, TakPublicKey, TakSigningKey};
pub use model::{
    InlineSignature, PublisherDelegation, TownAnchor, TownEntry, TownHead, TownManifest,
};
pub use pin::TownTrustPin;
pub(crate) use timestamp::parse_timestamp_nanos;
pub use timestamp::{format_timestamp, parse_timestamp};
pub use vault::{vault_id_from_string, vault_id_to_string};
pub use verifier::{TownSummary, TownVerifier};
pub use writer::{TownWriter, TownWriterSigner};

/// NSID of a Town entry record.
pub const ENTRY_TYPE: &str = "dev.keytog.entry";
/// NSID of a Town manifest record.
pub const MANIFEST_TYPE: &str = "dev.keytog.manifest";
/// NSID of the mutable Town head record.
pub const TOWN_HEAD_TYPE: &str = "dev.keytog.townHead";
/// NSID of an embedded Publisher delegation.
pub const DELEGATION_TYPE: &str = "dev.keytog.publisherDelegation";
/// NSID of a local anchor-log record.
pub const ANCHOR_TYPE: &str = "dev.keytog.anchor";
/// NSID of an embedded inline signature.
pub const SIGNATURE_TYPE: &str = "dev.keytog.signature";

/// The only Town zone value.
pub const ZONE: &str = "town";
/// The only Publisher delegation scope.
pub const SCOPE: &str = "town.write";
/// Singleton record key for manifests and Town heads.
pub const SINGLETON_RKEY: &str = "self";

/// Largest Town entry sequence and 12-digit rkey.
pub const MAX_ENTRY_SEQ: u64 = 999_999_999_999;

/// Largest integer the ATProto data model accepts, `2^53 - 1`.
pub(crate) const MAX_SAFE_INTEGER: u64 = (1u64 << 53) - 1;
