//! Incremental Town verifier.

use atproto_dasl::CidCore;

use crate::container::VaultId;
use crate::datamodel;
use crate::town::model::{TownAnchor, TownEntry, TownHead, TownManifest};
use crate::town::validate::{
    AnchorState, HeadState, ManifestState, check_entry_seq, parse_record_cid, validate_anchor,
    validate_entry_static, validate_head, validate_manifest,
};
use crate::town::{TownError, TownTrustPin};

/// The result of a completed Town verification.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TownSummary {
    /// The pinned vault identifier.
    pub vault_id: VaultId,
    /// The verified manifest revision.
    pub manifest_seq: u64,
    /// The latest entry sequence.
    pub entry_seq: u64,
    /// The latest entry record CID, or `None` at genesis.
    pub entry_head: Option<String>,
    /// The number of entries verified.
    pub entry_count: u64,
    /// Whether a local anchor was supplied and matched.
    pub rollback_checked: bool,
}

/// A pure, incremental Town verifier.
///
/// [`Self::new`] validates the manifest, the Town head, and an optional local
/// anchor. [`Self::push_entry`] then consumes entries in strictly increasing
/// sequence order without materializing the history. [`Self::finish`] checks
/// that the last entry matches the head and that the anchor is an ancestor.
pub struct TownVerifier {
    repository_did: String,
    vault_id: VaultId,
    vault_id_text: String,
    manifest: ManifestState,
    head: HeadState,
    anchor: Option<AnchorState>,
    anchor_matched: bool,
    expected_seq: u64,
    previous_cid: Option<CidCore>,
    last_seq: u64,
    entry_count: u64,
}

impl TownVerifier {
    /// Starts verification of one Town snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`TownError`] when the manifest, head, or anchor is malformed,
    /// unsigned, signed by the wrong key, bound to another vault or
    /// repository, or fails an anchor monotonicity check.
    pub fn new(
        manifest: &TownManifest,
        town_head: &TownHead,
        anchor: Option<&TownAnchor>,
        trust_pin: &TownTrustPin,
    ) -> Result<Self, TownError> {
        let manifest_state = validate_manifest(manifest, trust_pin)?;
        let head_state = validate_head(town_head, &manifest_state, trust_pin)?;
        let anchor_state = match anchor {
            Some(anchor) => Some(validate_anchor(
                anchor,
                &manifest_state,
                &head_state,
                trust_pin,
            )?),
            None => None,
        };
        let anchor_matched = anchor_state
            .as_ref()
            .is_some_and(|anchor| anchor.entry_seq == 0);
        Ok(Self {
            repository_did: trust_pin.repository_did().to_string(),
            vault_id: trust_pin.vault_id(),
            vault_id_text: trust_pin.vault_id_text().to_string(),
            manifest: manifest_state,
            head: head_state,
            anchor: anchor_state,
            anchor_matched,
            expected_seq: 1,
            previous_cid: None,
            last_seq: 0,
            entry_count: 0,
        })
    }

    /// Verifies and consumes the next entry.
    ///
    /// Entries must arrive in strictly increasing sequence order starting at
    /// one. The verifier keeps only the previous record CID, the last
    /// sequence, and the anchor-match flag.
    ///
    /// # Errors
    ///
    /// Returns [`TownError`] for a sequence gap or duplicate, a bad `rkey` or
    /// `prev`, the wrong record type, zone, or vault, a missing or invalid
    /// signature, an invalid payload, or an anchor mismatch.
    pub fn push_entry(&mut self, entry: &TownEntry) -> Result<(), TownError> {
        let seq = entry.seq();
        if seq == 0 {
            return Err(TownError::InvalidEntrySequence);
        }
        if seq != self.expected_seq {
            return Err(TownError::EntrySequence {
                expected: self.expected_seq,
                found: seq,
            });
        }
        check_entry_seq(seq)?;
        if seq > self.head.entry_seq {
            return Err(TownError::HeadEntryMismatch);
        }
        if entry.rkey() != format!("{seq:012}") {
            return Err(TownError::RkeyMismatch);
        }

        let previous = match entry.prev() {
            Some(text) => Some(parse_record_cid(text)?),
            None => None,
        };
        if seq == 1 {
            if previous.is_some() {
                return Err(TownError::PrevMismatch);
            }
        } else if previous.as_ref() != self.previous_cid.as_ref() {
            return Err(TownError::PrevMismatch);
        }

        let value = validate_entry_static(
            entry,
            &self.manifest,
            &self.repository_did,
            &self.vault_id_text,
        )?;
        let cid = datamodel::record_cid(&value).map_err(TownError::from)?;

        if let Some(anchor) = &self.anchor {
            if seq == anchor.entry_seq {
                if Some(&cid) != anchor.entry_head.as_ref() {
                    return Err(TownError::AnchorEntryMismatch);
                }
                self.anchor_matched = true;
            } else if seq > anchor.entry_seq && !self.anchor_matched {
                return Err(TownError::AnchorEntryMissing);
            }
        }

        self.last_seq = seq;
        self.previous_cid = Some(cid);
        self.expected_seq = seq + 1;
        self.entry_count += 1;
        Ok(())
    }

    /// Finishes verification and returns the summary.
    ///
    /// # Errors
    ///
    /// Returns [`TownError::HeadEntryMismatch`] when the pushed entries do not
    /// match the Town head, or an anchor error when the anchor is ahead of the
    /// head, disagrees at an equal sequence, or its entry never appeared.
    pub fn finish(self) -> Result<TownSummary, TownError> {
        if self.last_seq != self.head.entry_seq {
            return Err(TownError::HeadEntryMismatch);
        }
        if self.previous_cid != self.head.entry_head {
            return Err(TownError::HeadEntryMismatch);
        }
        if let Some(anchor) = &self.anchor {
            if anchor.manifest_seq > self.manifest.seq {
                return Err(TownError::AnchorManifestAhead);
            }
            if anchor.manifest_seq == self.manifest.seq && anchor.manifest_cid != self.manifest.cid
            {
                return Err(TownError::AnchorEquivocation);
            }
            if anchor.entry_seq > self.head.entry_seq {
                return Err(TownError::TruncatedHead);
            }
            if anchor.entry_seq == self.head.entry_seq && anchor.entry_head != self.head.entry_head
            {
                return Err(TownError::AnchorEquivocation);
            }
            if !self.anchor_matched {
                return Err(TownError::AnchorEntryMissing);
            }
        }
        Ok(TownSummary {
            vault_id: self.vault_id,
            manifest_seq: self.manifest.seq,
            entry_seq: self.head.entry_seq,
            entry_head: self.head.entry_head.map(|cid| cid.to_string()),
            entry_count: self.entry_count,
            rollback_checked: self.anchor.is_some(),
        })
    }
}
