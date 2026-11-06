//! Town head construction.

use crate::town::keys::TakSigningKey;
use crate::town::model::{TownHead, to_value};
use crate::town::sign::sign_record;
use crate::town::timestamp::format_timestamp;
use crate::town::validate::{check_entry_seq, parse_record_cid, validate_manifest};
use crate::town::{TOWN_HEAD_TYPE, TownError, TownManifest, TownTrustPin, ZONE};

impl TownHead {
    /// Creates the genesis head for a verified manifest.
    ///
    /// The genesis head has `entryHead = null` and `entrySeq = 0`. It is signed
    /// by the pinned TAK.
    ///
    /// # Errors
    ///
    /// Returns [`TownError::TakSignerMismatch`] when the signer is not the
    /// pinned TAK, or a manifest/signature/timestamp error.
    pub fn genesis(
        manifest: &TownManifest,
        trust_pin: &TownTrustPin,
        now_unix: u64,
        tak_signer: &TakSigningKey,
    ) -> Result<Self, TownError> {
        if tak_signer.did_key() != trust_pin.tak_did_key() {
            return Err(TownError::TakSignerMismatch);
        }
        let manifest_state = validate_manifest(manifest, trust_pin)?;
        let mut head = Self {
            record_type: TOWN_HEAD_TYPE.to_string(),
            vault_id: trust_pin.vault_id_text().to_string(),
            zone: ZONE.to_string(),
            manifest_cid: manifest_state.cid.to_string(),
            manifest_seq: manifest_state.seq,
            entry_head: None,
            entry_seq: 0,
            created_at: format_timestamp(now_unix)?,
            signatures: Vec::new(),
        };
        let value = to_value(&head)?;
        head.signatures.push(sign_record(
            &value,
            tak_signer,
            now_unix,
            trust_pin.repository_did(),
        )?);
        Ok(head)
    }

    /// Reissues a TAK-signed head that binds a revised manifest while
    /// preserving an already-verified entry head and sequence.
    ///
    /// `entry_head` is the record CID of the current head entry; `entry_seq`
    /// is its sequence. A genesis head uses `entry_head = None` and
    /// `entry_seq = 0`. The constructor does not read or verify the entries;
    /// the caller preserves the head it already verified.
    ///
    /// # Errors
    ///
    /// Returns [`TownError::TakSignerMismatch`] when the signer is not the
    /// pinned TAK, [`TownError::EntryHeadMismatch`] when the CID and sequence
    /// disagree, [`TownError::InvalidCid`] for a malformed CID, or a
    /// manifest/signature/timestamp error.
    pub fn for_manifest(
        manifest: &TownManifest,
        trust_pin: &TownTrustPin,
        entry_head: Option<&str>,
        entry_seq: u64,
        now_unix: u64,
        tak_signer: &TakSigningKey,
    ) -> Result<Self, TownError> {
        if tak_signer.did_key() != trust_pin.tak_did_key() {
            return Err(TownError::TakSignerMismatch);
        }
        let manifest_state = validate_manifest(manifest, trust_pin)?;
        check_entry_seq(entry_seq)?;
        let entry_head = match entry_head {
            Some(text) => Some(parse_record_cid(text)?),
            None => None,
        };
        if (entry_seq == 0) != entry_head.is_none() {
            return Err(TownError::EntryHeadMismatch);
        }

        let mut head = Self {
            record_type: TOWN_HEAD_TYPE.to_string(),
            vault_id: trust_pin.vault_id_text().to_string(),
            zone: ZONE.to_string(),
            manifest_cid: manifest_state.cid.to_string(),
            manifest_seq: manifest_state.seq,
            entry_head: entry_head.map(|cid| cid.to_string()),
            entry_seq,
            created_at: format_timestamp(now_unix)?,
            signatures: Vec::new(),
        };
        let value = to_value(&head)?;
        head.signatures.push(sign_record(
            &value,
            tak_signer,
            now_unix,
            trust_pin.repository_did(),
        )?);
        Ok(head)
    }
}
