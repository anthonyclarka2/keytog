//! Town wire records.
//!
//! Fields are crate-visible so constructors can build records without exposing
//! mutable wire state. External callers deserialize untrusted JSON and inspect
//! records through accessors; every field is validated by the verifier.

use atproto_dasl::CidCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::datamodel;
use crate::town::bytes::Bytes;
use crate::town::sign::signature_content_cid;
use crate::town::validate::{validate_entry_static, validate_head, validate_manifest};
use crate::town::{SIGNATURE_TYPE, TownError, TownTrustPin};

/// An embedded `dev.keytog.signature` attestation.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InlineSignature {
    #[serde(rename = "$type")]
    pub(crate) record_type: String,
    pub(crate) key: String,
    pub(crate) issued_at: String,
    pub(crate) cid: String,
    pub(crate) signature: Bytes,
}

impl InlineSignature {
    /// Builds a signature record from its parts.
    ///
    /// This constructor does not verify anything. The verifier checks the
    /// content CID and signature before accepting a record.
    #[must_use]
    pub fn new(
        key: impl Into<String>,
        issued_at: impl Into<String>,
        cid: impl Into<String>,
        signature: Bytes,
    ) -> Self {
        Self {
            record_type: SIGNATURE_TYPE.to_string(),
            key: key.into(),
            issued_at: issued_at.into(),
            cid: cid.into(),
            signature,
        }
    }

    /// Returns the record `$type`.
    #[must_use]
    pub fn record_type(&self) -> &str {
        &self.record_type
    }

    /// Returns the signer's `did:key`.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Returns the canonical `issuedAt`.
    #[must_use]
    pub fn issued_at(&self) -> &str {
        &self.issued_at
    }

    /// Returns the content CID string this signature covers.
    #[must_use]
    pub fn cid(&self) -> &str {
        &self.cid
    }

    /// Returns the signature bytes.
    #[must_use]
    pub fn signature(&self) -> &Bytes {
        &self.signature
    }

    /// Returns the raw signature bytes.
    #[must_use]
    pub fn signature_bytes(&self) -> &[u8] {
        self.signature.as_slice()
    }
}

/// The TAK entry in a manifest.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ManifestTak {
    pub(crate) key: String,
    pub(crate) public_key: Bytes,
}

/// A `dev.keytog.manifest` record.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TownManifest {
    #[serde(rename = "$type")]
    pub(crate) record_type: String,
    pub(crate) vault_id: String,
    pub(crate) zone: String,
    pub(crate) manifest_seq: u64,
    pub(crate) tak: ManifestTak,
    pub(crate) publisher_delegations: Vec<PublisherDelegation>,
    pub(crate) created_at: String,
    #[serde(default)]
    pub(crate) signatures: Vec<InlineSignature>,
}

impl TownManifest {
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

    /// Returns the manifest revision sequence.
    #[must_use]
    pub fn manifest_seq(&self) -> u64 {
        self.manifest_seq
    }

    /// Returns the pinned TAK `did:key`.
    #[must_use]
    pub fn tak_did_key(&self) -> &str {
        &self.tak.key
    }

    /// Returns the TAK compressed SEC1 public key.
    #[must_use]
    pub fn tak_public_key(&self) -> &Bytes {
        &self.tak.public_key
    }

    /// Returns the delegation history.
    #[must_use]
    pub fn publisher_delegations(&self) -> &[PublisherDelegation] {
        &self.publisher_delegations
    }

    /// Returns the canonical `createdAt`.
    #[must_use]
    pub fn created_at(&self) -> &str {
        &self.created_at
    }

    /// Returns the TAK signatures.
    #[must_use]
    pub fn signatures(&self) -> &[InlineSignature] {
        &self.signatures
    }

    /// Computes the record CID over the complete manifest.
    ///
    /// # Errors
    ///
    /// Returns [`TownError::Encoding`] or [`TownError::DataModel`] if the
    /// record cannot be encoded.
    pub fn record_cid(&self) -> Result<CidCore, TownError> {
        record_cid_of(self)
    }
}

/// A `dev.keytog.publisherDelegation` record embedded in a manifest.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublisherDelegation {
    #[serde(rename = "$type")]
    pub(crate) record_type: String,
    pub(crate) vault_id: String,
    pub(crate) key: String,
    pub(crate) scope: String,
    pub(crate) not_before: u64,
    pub(crate) not_after: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) revoked_at: Option<u64>,
    #[serde(default)]
    pub(crate) signatures: Vec<InlineSignature>,
}

impl PublisherDelegation {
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

    /// Returns the publisher `did:key`.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Returns the delegation scope.
    #[must_use]
    pub fn scope(&self) -> &str {
        &self.scope
    }

    /// Returns the inclusive start time in Unix seconds.
    #[must_use]
    pub fn not_before(&self) -> u64 {
        self.not_before
    }

    /// Returns the inclusive end time in Unix seconds.
    #[must_use]
    pub fn not_after(&self) -> u64 {
        self.not_after
    }

    /// Returns the revocation time in Unix seconds, if revoked.
    #[must_use]
    pub fn revoked_at(&self) -> Option<u64> {
        self.revoked_at
    }

    /// Returns the TAK signatures over this delegation.
    #[must_use]
    pub fn signatures(&self) -> &[InlineSignature] {
        &self.signatures
    }

    /// Returns whether `unix` lies in the inclusive validity interval.
    ///
    /// This ignores revocation; use [`Self::is_active_at`] for write authority.
    #[must_use]
    pub fn covers(&self, unix: u64) -> bool {
        self.not_before <= unix && unix <= self.not_after
    }

    /// Returns whether this delegation authorizes a signature at `unix`.
    ///
    /// A revocation at time `r` blocks signatures at and after `r`.
    #[must_use]
    pub fn is_active_at(&self, unix: u64) -> bool {
        self.covers(unix) && self.revoked_at.is_none_or(|revoked| unix < revoked)
    }

    /// Computes the record CID over the complete delegation.
    ///
    /// # Errors
    ///
    /// Returns [`TownError::Encoding`] or [`TownError::DataModel`] if the
    /// record cannot be encoded.
    pub fn record_cid(&self) -> Result<CidCore, TownError> {
        record_cid_of(self)
    }
}

/// A `dev.keytog.entry` record.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TownEntry {
    #[serde(rename = "$type")]
    pub(crate) record_type: String,
    pub(crate) vault_id: String,
    pub(crate) zone: String,
    pub(crate) rkey: String,
    pub(crate) seq: u64,
    pub(crate) prev: Option<String>,
    pub(crate) payload: Value,
    pub(crate) created_at: String,
    #[serde(default)]
    pub(crate) signatures: Vec<InlineSignature>,
}

impl TownEntry {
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

    /// Returns the in-record record key.
    #[must_use]
    pub fn rkey(&self) -> &str {
        &self.rkey
    }

    /// Returns the entry sequence.
    #[must_use]
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// Returns the previous record CID, or `None` for the genesis entry.
    #[must_use]
    pub fn prev(&self) -> Option<&str> {
        self.prev.as_deref()
    }

    /// Returns the caller-supplied payload.
    #[must_use]
    pub fn payload(&self) -> &Value {
        &self.payload
    }

    /// Returns the canonical `createdAt`.
    #[must_use]
    pub fn created_at(&self) -> &str {
        &self.created_at
    }

    /// Returns the entry signatures.
    #[must_use]
    pub fn signatures(&self) -> &[InlineSignature] {
        &self.signatures
    }

    /// Computes the record CID over the complete entry, signatures included.
    ///
    /// # Errors
    ///
    /// Returns [`TownError::Encoding`] or [`TownError::DataModel`] if the
    /// record cannot be encoded.
    pub fn record_cid(&self) -> Result<CidCore, TownError> {
        record_cid_of(self)
    }

    /// Verifies this entry's signatures and payload against `manifest`.
    ///
    /// The caller still checks the sequence, `prev`, and record key against the
    /// chain; this checks the static record shape and every signature.
    ///
    /// # Errors
    ///
    /// Returns [`TownError`] for an invalid manifest, record type, zone, vault,
    /// payload, timestamp, signer, content CID, or signature.
    pub fn verify(
        &self,
        manifest: &TownManifest,
        trust_pin: &TownTrustPin,
    ) -> Result<(), TownError> {
        let manifest_state = validate_manifest(manifest, trust_pin)?;
        validate_entry_static(
            self,
            &manifest_state,
            trust_pin.repository_did(),
            trust_pin.vault_id_text(),
        )?;
        Ok(())
    }

    /// Computes one signature's content CID with this entry's fields.
    ///
    /// The `signatures` field is excluded and the signature's own `$type`,
    /// `key`, and `issuedAt` are bound as `$sig` together with `repository`.
    ///
    /// # Errors
    ///
    /// Returns [`TownError::Encoding`], [`TownError::DataModel`], or
    /// [`TownError::Attest`] if the content CID cannot be computed.
    pub fn content_cid_for(
        &self,
        signature: &InlineSignature,
        repository: &str,
    ) -> Result<CidCore, TownError> {
        let value = to_value(self)?;
        signature_content_cid(&value, signature, repository)
    }
}

/// A `dev.keytog.townHead` record.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TownHead {
    #[serde(rename = "$type")]
    pub(crate) record_type: String,
    pub(crate) vault_id: String,
    pub(crate) zone: String,
    pub(crate) manifest_cid: String,
    pub(crate) manifest_seq: u64,
    pub(crate) entry_head: Option<String>,
    pub(crate) entry_seq: u64,
    pub(crate) created_at: String,
    #[serde(default)]
    pub(crate) signatures: Vec<InlineSignature>,
}

impl TownHead {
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

    /// Returns the manifest record CID this head binds.
    #[must_use]
    pub fn manifest_cid(&self) -> &str {
        &self.manifest_cid
    }

    /// Returns the manifest revision sequence this head binds.
    #[must_use]
    pub fn manifest_seq(&self) -> u64 {
        self.manifest_seq
    }

    /// Returns the latest entry record CID, or `None` at genesis.
    #[must_use]
    pub fn entry_head(&self) -> Option<&str> {
        self.entry_head.as_deref()
    }

    /// Returns the latest entry sequence, or zero at genesis.
    #[must_use]
    pub fn entry_seq(&self) -> u64 {
        self.entry_seq
    }

    /// Returns the canonical `createdAt`.
    #[must_use]
    pub fn created_at(&self) -> &str {
        &self.created_at
    }

    /// Returns the head signatures.
    #[must_use]
    pub fn signatures(&self) -> &[InlineSignature] {
        &self.signatures
    }

    /// Computes the record CID over the complete head.
    ///
    /// # Errors
    ///
    /// Returns [`TownError::Encoding`] or [`TownError::DataModel`] if the
    /// record cannot be encoded.
    pub fn record_cid(&self) -> Result<CidCore, TownError> {
        record_cid_of(self)
    }

    /// Verifies this head against `manifest` and the trusted pin.
    ///
    /// This checks the head's manifest binding, record key format, and
    /// signatures. The caller still checks that `entryHead` and `entrySeq`
    /// match the verified entry chain.
    ///
    /// # Errors
    ///
    /// Returns [`TownError`] for an invalid manifest, record type, zone, vault,
    /// manifest CID or sequence, entry head, timestamp, signer, content CID, or
    /// signature.
    pub fn verify(
        &self,
        manifest: &TownManifest,
        trust_pin: &TownTrustPin,
    ) -> Result<(), TownError> {
        let manifest_state = validate_manifest(manifest, trust_pin)?;
        validate_head(self, &manifest_state, trust_pin)?;
        Ok(())
    }
}

/// A `dev.keytog.anchor` record kept in a local append-only log.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TownAnchor {
    #[serde(rename = "$type")]
    pub(crate) record_type: String,
    pub(crate) vault_id: String,
    pub(crate) manifest_cid: String,
    pub(crate) manifest_seq: u64,
    pub(crate) entry_head: Option<String>,
    pub(crate) entry_seq: u64,
    pub(crate) anchored_at: u64,
    #[serde(default)]
    pub(crate) signatures: Vec<InlineSignature>,
}

impl TownAnchor {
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

    /// Returns the anchored manifest record CID.
    #[must_use]
    pub fn manifest_cid(&self) -> &str {
        &self.manifest_cid
    }

    /// Returns the anchored manifest revision sequence.
    #[must_use]
    pub fn manifest_seq(&self) -> u64 {
        self.manifest_seq
    }

    /// Returns the anchored entry record CID, or `None` for genesis.
    #[must_use]
    pub fn entry_head(&self) -> Option<&str> {
        self.entry_head.as_deref()
    }

    /// Returns the anchored entry sequence, or zero for genesis.
    #[must_use]
    pub fn entry_seq(&self) -> u64 {
        self.entry_seq
    }

    /// Returns the local checkpoint time in Unix seconds.
    #[must_use]
    pub fn anchored_at(&self) -> u64 {
        self.anchored_at
    }

    /// Returns the TAK signatures over the anchor.
    #[must_use]
    pub fn signatures(&self) -> &[InlineSignature] {
        &self.signatures
    }

    /// Computes the record CID over the complete anchor.
    ///
    /// # Errors
    ///
    /// Returns [`TownError::Encoding`] or [`TownError::DataModel`] if the
    /// record cannot be encoded.
    pub fn record_cid(&self) -> Result<CidCore, TownError> {
        record_cid_of(self)
    }

    /// Checks that `self` does not roll back or equivocate against `previous`.
    ///
    /// Newer anchors cannot decrease the manifest or entry sequence. Equal
    /// sequences require identical CIDs.
    ///
    /// # Errors
    ///
    /// Returns [`TownError::AnchorVaultMismatch`],
    /// [`TownError::AnchorRollback`], [`TownError::AnchorEquivocation`], or
    /// [`TownError::EntryHeadMismatch`].
    pub fn check_monotonic(&self, previous: &Self) -> Result<(), TownError> {
        if self.vault_id != previous.vault_id {
            return Err(TownError::AnchorVaultMismatch);
        }
        if (self.entry_seq == 0) != self.entry_head.is_none()
            || (previous.entry_seq == 0) != previous.entry_head.is_none()
        {
            return Err(TownError::EntryHeadMismatch);
        }
        if self.manifest_seq < previous.manifest_seq {
            return Err(TownError::AnchorRollback);
        }
        if self.manifest_seq == previous.manifest_seq && self.manifest_cid != previous.manifest_cid
        {
            return Err(TownError::AnchorEquivocation);
        }
        if self.entry_seq < previous.entry_seq {
            return Err(TownError::AnchorRollback);
        }
        if self.entry_seq == previous.entry_seq && self.entry_head != previous.entry_head {
            return Err(TownError::AnchorEquivocation);
        }
        Ok(())
    }
}

pub(crate) fn record_cid_of<T: Serialize>(record: &T) -> Result<CidCore, TownError> {
    let value = to_value(record)?;
    datamodel::record_cid(&value).map_err(TownError::from)
}

pub(crate) fn to_value<T: Serialize>(record: &T) -> Result<Value, TownError> {
    serde_json::to_value(record).map_err(|_| TownError::Encoding)
}
