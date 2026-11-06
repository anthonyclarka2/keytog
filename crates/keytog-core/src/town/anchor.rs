//! Local anchor construction.

use crate::town::keys::TakSigningKey;
use crate::town::model::{TownAnchor, to_value};
use crate::town::sign::sign_record;
use crate::town::validate::{check_safe_integer, validate_head, validate_manifest};
use crate::town::{ANCHOR_TYPE, TownError, TownHead, TownManifest, TownTrustPin};

impl TownAnchor {
    /// Creates a TAK-signed local anchor for the current manifest and head.
    ///
    /// The manifest and head are verified against the pin before the anchor is
    /// signed. An anchor records the checkpoint seen by this client; it does
    /// not have to equal the latest head forever, and an older anchor remains
    /// valid as an ancestor.
    ///
    /// # Errors
    ///
    /// Returns [`TownError::TakSignerMismatch`] when the signer is not the
    /// pinned TAK, plus manifest, head, signature, and timestamp errors.
    pub fn new(
        manifest: &TownManifest,
        town_head: &TownHead,
        trust_pin: &TownTrustPin,
        anchored_at: u64,
        tak_signer: &TakSigningKey,
    ) -> Result<Self, TownError> {
        if tak_signer.did_key() != trust_pin.tak_did_key() {
            return Err(TownError::TakSignerMismatch);
        }
        let manifest_state = validate_manifest(manifest, trust_pin)?;
        let head_state = validate_head(town_head, &manifest_state, trust_pin)?;
        check_safe_integer(anchored_at, TownError::TimestampOutOfRange)?;

        let mut anchor = Self {
            record_type: ANCHOR_TYPE.to_string(),
            vault_id: trust_pin.vault_id_text().to_string(),
            manifest_cid: manifest_state.cid.to_string(),
            manifest_seq: manifest_state.seq,
            entry_head: head_state.entry_head.map(|cid| cid.to_string()),
            entry_seq: head_state.entry_seq,
            anchored_at,
            signatures: Vec::new(),
        };
        let value = to_value(&anchor)?;
        anchor.signatures.push(sign_record(
            &value,
            tak_signer,
            anchored_at,
            trust_pin.repository_did(),
        )?);
        Ok(anchor)
    }
}
