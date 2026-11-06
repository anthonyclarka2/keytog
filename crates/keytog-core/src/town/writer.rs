//! Pure Town writer: appends an entry and its new Town head.

use serde_json::Value;

use crate::datamodel;
use crate::town::keys::{PublisherSigningKey, TakSigningKey};
use crate::town::model::{TownEntry, TownHead, TownManifest, to_value};
use crate::town::sign::{CidSigner, sign_record};
use crate::town::timestamp::{format_timestamp, parse_timestamp};
use crate::town::validate::{
    ManifestState, check_entry_seq, delegation_allows_now, parse_record_cid, validate_manifest,
};
use crate::town::{ENTRY_TYPE, MAX_ENTRY_SEQ, TOWN_HEAD_TYPE, TownError, TownTrustPin, ZONE};

/// The key a [`TownWriter`] uses to sign entries and heads.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum TownWriterSigner<'a> {
    /// The pinned TAK.
    Tak(&'a TakSigningKey),
    /// A publisher listed in the manifest's delegation history.
    Publisher(&'a PublisherSigningKey),
}

impl TownWriterSigner<'_> {
    /// Returns the signer's canonical `did:key`.
    #[must_use]
    pub fn did_key(&self) -> String {
        match self {
            Self::Tak(key) => key.did_key(),
            Self::Publisher(key) => key.did_key(),
        }
    }
}

impl CidSigner for TownWriterSigner<'_> {
    fn signer_did_key(&self) -> String {
        self.did_key()
    }

    fn sign_message(&self, message: &[u8]) -> Result<[u8; 64], TownError> {
        match self {
            Self::Tak(key) => key.sign_message(message),
            Self::Publisher(key) => key.sign_message(message),
        }
    }
}

/// A pure Town writer bound to one verified manifest and one signer.
///
/// The writer performs no I/O and never rewrites the manifest. Publishing the
/// returned entry and head as one atomic batch is the storage layer's job.
pub struct TownWriter<'a> {
    manifest: TownManifest,
    trust_pin: TownTrustPin,
    signer: TownWriterSigner<'a>,
    manifest_state: ManifestState,
}

impl<'a> TownWriter<'a> {
    /// Creates a writer after verifying the manifest against the pin.
    ///
    /// A TAK signer must be the pinned TAK. A Publisher signer must appear in
    /// the manifest's delegation history; its validity is checked at append
    /// time.
    ///
    /// # Errors
    ///
    /// Returns [`TownError`] for an invalid manifest,
    /// [`TownError::TakSignerMismatch`] for the wrong TAK, or
    /// [`TownError::PublisherNotDelegated`] for an unknown publisher.
    pub fn new(
        manifest: TownManifest,
        trust_pin: TownTrustPin,
        signer: TownWriterSigner<'a>,
    ) -> Result<Self, TownError> {
        let manifest_state = validate_manifest(&manifest, &trust_pin)?;
        match signer {
            TownWriterSigner::Tak(key) => {
                if key.did_key() != trust_pin.tak_did_key() {
                    return Err(TownError::TakSignerMismatch);
                }
            }
            TownWriterSigner::Publisher(key) => {
                let did_key = key.did_key();
                if !manifest
                    .publisher_delegations()
                    .iter()
                    .any(|delegation| delegation.key() == did_key)
                {
                    return Err(TownError::PublisherNotDelegated);
                }
            }
        }
        Ok(Self {
            manifest,
            trust_pin,
            signer,
            manifest_state,
        })
    }

    /// Creates a writer signed by the pinned TAK.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::new`].
    pub fn with_tak(
        manifest: TownManifest,
        trust_pin: TownTrustPin,
        signer: &'a TakSigningKey,
    ) -> Result<Self, TownError> {
        Self::new(manifest, trust_pin, TownWriterSigner::Tak(signer))
    }

    /// Creates a writer signed by a delegated Publisher.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::new`].
    pub fn with_publisher(
        manifest: TownManifest,
        trust_pin: TownTrustPin,
        signer: &'a PublisherSigningKey,
    ) -> Result<Self, TownError> {
        Self::new(manifest, trust_pin, TownWriterSigner::Publisher(signer))
    }

    /// Returns the manifest this writer is bound to.
    #[must_use]
    pub fn manifest(&self) -> &TownManifest {
        &self.manifest
    }

    /// Appends one entry after `previous_head` and signs a new Town head.
    ///
    /// The payload must be a JSON object with a non-empty `$type`; nested
    /// ATProto blob objects are rejected. The previous head must bind this
    /// manifest's record CID and sequence. A Publisher must be active at
    /// `now_unix`.
    ///
    /// # Errors
    ///
    /// Returns [`TownError::HeadManifestMismatch`] or
    /// [`TownError::HeadEntryMismatch`] for a stale head,
    /// [`TownError::EntrySequenceOverflow`] past
    /// [`MAX_ENTRY_SEQ`], a delegation error for an unauthorized write, or a
    /// payload/data-model error.
    pub fn append(
        &self,
        previous_head: &TownHead,
        payload: Value,
        now_unix: u64,
    ) -> Result<(TownEntry, TownHead), TownError> {
        self.check_head_binding(previous_head)?;
        if let TownWriterSigner::Publisher(key) = self.signer {
            delegation_allows_now(&self.manifest_state.delegations, &key.did_key(), now_unix)?;
        }

        let seq = previous_head
            .entry_seq()
            .checked_add(1)
            .ok_or(TownError::EntrySequenceOverflow { seq: u64::MAX })?;
        if seq > MAX_ENTRY_SEQ {
            return Err(TownError::EntrySequenceOverflow { seq });
        }
        let payload = validate_payload(payload)?;
        let created_at = format_timestamp(now_unix)?;

        let mut entry = TownEntry {
            record_type: ENTRY_TYPE.to_string(),
            vault_id: self.trust_pin.vault_id_text().to_string(),
            zone: ZONE.to_string(),
            rkey: format!("{seq:012}"),
            seq,
            prev: previous_head.entry_head().map(ToString::to_string),
            payload,
            created_at: created_at.clone(),
            signatures: Vec::new(),
        };
        let entry_value = to_value(&entry)?;
        entry.signatures.push(sign_record(
            &entry_value,
            &self.signer,
            now_unix,
            self.trust_pin.repository_did(),
        )?);
        let entry_cid = datamodel::record_cid(&to_value(&entry)?).map_err(TownError::from)?;

        let mut head = TownHead {
            record_type: TOWN_HEAD_TYPE.to_string(),
            vault_id: self.trust_pin.vault_id_text().to_string(),
            zone: ZONE.to_string(),
            manifest_cid: self.manifest_state.cid.to_string(),
            manifest_seq: self.manifest_state.seq,
            entry_head: Some(entry_cid.to_string()),
            entry_seq: seq,
            created_at,
            signatures: Vec::new(),
        };
        let head_value = to_value(&head)?;
        head.signatures.push(sign_record(
            &head_value,
            &self.signer,
            now_unix,
            self.trust_pin.repository_did(),
        )?);
        Ok((entry, head))
    }

    /// Checks that a previous head binds this writer's manifest.
    fn check_head_binding(&self, head: &TownHead) -> Result<(), TownError> {
        if head.record_type() != TOWN_HEAD_TYPE {
            return Err(TownError::InvalidRecordType {
                expected: TOWN_HEAD_TYPE,
            });
        }
        if head.zone() != ZONE {
            return Err(TownError::InvalidZone);
        }
        if head.vault_id() != self.trust_pin.vault_id_text() {
            return Err(TownError::VaultMismatch);
        }
        let manifest_cid = parse_record_cid(head.manifest_cid())?;
        if manifest_cid != self.manifest_state.cid || head.manifest_seq() != self.manifest_state.seq
        {
            return Err(TownError::HeadManifestMismatch);
        }
        let entry_seq = head.entry_seq();
        check_entry_seq(entry_seq)?;
        let entry_head = match head.entry_head() {
            Some(text) => Some(parse_record_cid(text)?),
            None => None,
        };
        if (entry_seq == 0) != entry_head.is_none() {
            return Err(TownError::EntryHeadMismatch);
        }
        parse_timestamp(head.created_at())?;
        Ok(())
    }
}

/// Validates a caller payload for Town publication.
fn validate_payload(payload: Value) -> Result<Value, TownError> {
    let object = payload.as_object().ok_or(TownError::PayloadNotObject)?;
    if !object
        .get("$type")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.is_empty())
    {
        return Err(TownError::PayloadMissingType);
    }
    if contains_blob(&payload) {
        return Err(TownError::BlobNotAllowed);
    }
    Ok(payload)
}

/// Recursively detects an ATProto blob object.
fn contains_blob(value: &Value) -> bool {
    match value {
        Value::Object(object) => {
            if object.get("$type").and_then(Value::as_str) == Some("blob") {
                return true;
            }
            object.values().any(contains_blob)
        }
        Value::Array(items) => items.iter().any(contains_blob),
        _ => false,
    }
}
