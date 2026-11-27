//! I/O-to-pure adapter for loading, writing, and shredding a Keep.
//!
//! [`KeepRepository`] validates AT-URIs, signed rkeys, record CIDs, and
//! configured limits before converting records to core types. The repository
//! DID, vault ID, recovery key, and pinned principal device key come only from
//! the caller-supplied [`KeepTrustPin`].
//!
//! `keepHead` is the vault commit point for device and epoch changes; `kitem`
//! writes are head-pinned store-revision CAS writes, and every session ends with
//! one `keepIndex` CAS write. A crash between `append_item` and `put_index` is
//! recovered by [`KeepRepository::rebuild_index`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use keytog_core::container::{ObjectContext, ZoneId, open_object};
use keytog_core::datamodel;
use keytog_core::keep::{
    KEEP_BLOB_LEN, KEEP_EPOCH_LINK_TYPE, KEEP_HEAD_TYPE, KEEP_INDEX_TYPE, KEEP_ZONE,
    KENVELOPE_TYPE, KITEM_TYPE, KeepAuditReport, KeepAuditor, KeepCheckpointStatus, KeepEpochLink,
    KeepError, KeepHead, KeepHistoryLimits, KeepId, KeepIndex, KeepIndexEntry, KeepIndexPayloadV1,
    KeepPayloadHeader, KeepShredPlan, KeepTrustPin, Kenvelope, Kitem, MAX_KEEP_INDEX_ENTRIES,
    MAX_KEEP_SHRED_RECORDS, MAX_KEEP_SHRED_WRITES, ResplitPlan, SINGLETON_RKEY, VerifiedKeepHead,
    resolve_epoch,
};
use keytog_core::keys::{EpochKey, ObjectDek, XWingPublicKey};
use serde::de::DeserializeOwned;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::keep_checkpoint::{KeepHeadStore, KeepIndexStore, StoredKeepHead, StoredKeepIndex};
use crate::storage::{
    RecordRef, RecordWrite, StorageAdapter, StorageError, StoredRecord, check_record_limits,
    parse_at_uri, validate_limit,
};

/// Maximum records in one atomic Keep head update.
pub const MAX_KEEP_UPDATE_RECORDS: usize = 512;

/// Default maximum retained heads used to replay a non-principal tip.
pub const DEFAULT_MAX_HEAD_CHAIN: usize = 1024;

/// Required bounds for a Keep load.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeepLoadLimits {
    /// Records requested per page, `1..=100`.
    pub page_size: u8,
    /// Maximum serialized head bytes.
    pub max_head_bytes: usize,
    /// Maximum retained device history entries.
    pub max_devices: usize,
    /// Maximum envelope records to scan.
    pub max_envelopes: usize,
    /// Maximum epoch-link records to scan.
    pub max_epoch_links: usize,
    /// Maximum `kitem` records to scan.
    ///
    /// Must be at least [`MAX_KEEP_INDEX_ENTRIES`] so every index this client
    /// can decrypt is also reconstructible by
    /// [`KeepRepository::rebuild_index`].
    pub max_objects: usize,
    /// Maximum JSON bytes in one Keep record.
    pub max_record_bytes: usize,
    /// Maximum total object bytes for one item or index.
    pub max_object_bytes: usize,
    /// Maximum JSON depth of any record.
    pub max_record_depth: usize,
    /// Maximum JSON node count of any record.
    pub max_record_nodes: usize,
    /// Maximum local heads replayed to verify a non-principal tip.
    pub max_head_chain: usize,
}

impl Default for KeepLoadLimits {
    fn default() -> Self {
        Self {
            page_size: 50,
            max_head_bytes: 4 * 1024 * 1024,
            max_devices: 1024,
            max_envelopes: 4096,
            max_epoch_links: 1024,
            max_objects: MAX_KEEP_INDEX_ENTRIES,
            max_record_bytes: 4 * 1024 * 1024,
            max_object_bytes: 64 * 1024 * 1024,
            max_record_depth: 32,
            max_record_nodes: 100_000,
            max_head_chain: DEFAULT_MAX_HEAD_CHAIN,
        }
    }
}

impl KeepLoadLimits {
    /// Checks every cap.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] for a zero cap or an invalid page size.
    pub fn validate(&self) -> Result<(), StorageError> {
        validate_limit(self.page_size)?;
        if self.max_head_bytes == 0
            || self.max_devices == 0
            || self.max_envelopes == 0
            || self.max_epoch_links == 0
            || self.max_objects == 0
            || self.max_record_bytes == 0
            || self.max_object_bytes == 0
            || self.max_record_depth == 0
            || self.max_record_nodes == 0
            || self.max_head_chain == 0
        {
            return Err(StorageError::Config("Keep limits must be positive"));
        }
        if self.max_objects < MAX_KEEP_INDEX_ENTRIES {
            return Err(StorageError::Config(
                "max_objects must cover the maximum KIP1 index capacity",
            ));
        }
        Ok(())
    }

    pub(crate) fn history_limits(&self) -> KeepHistoryLimits {
        KeepHistoryLimits::new(self.max_devices)
    }
}

/// A validated Keep head, index, and the records loaded for them.
#[derive(Clone, Debug)]
pub struct KeepState {
    head: KeepHead,
    head_cid: String,
    head_status: KeepCheckpointStatus,
    index: KeepIndex,
    index_cid: String,
    index_status: KeepCheckpointStatus,
    rollback_checked: bool,
    envelopes: Vec<Kenvelope>,
    epoch_links: Vec<KeepEpochLink>,
    chain: Vec<KeepHead>,
    chain_pins: Vec<KeepTrustPin>,
    limits: KeepLoadLimits,
}

impl KeepState {
    /// Returns the verified head.
    #[must_use]
    pub fn head(&self) -> &KeepHead {
        &self.head
    }

    /// Returns the head's record CID.
    #[must_use]
    pub fn head_cid(&self) -> &str {
        &self.head_cid
    }

    /// Returns the head checkpoint relation.
    #[must_use]
    pub const fn head_status(&self) -> KeepCheckpointStatus {
        self.head_status
    }

    /// Returns the current index.
    #[must_use]
    pub fn index(&self) -> &KeepIndex {
        &self.index
    }

    /// Returns the index's record CID.
    #[must_use]
    pub fn index_cid(&self) -> &str {
        &self.index_cid
    }

    /// Returns the index checkpoint relation.
    #[must_use]
    pub const fn index_status(&self) -> KeepCheckpointStatus {
        self.index_status
    }

    /// Returns whether both head and index continuity back to the local
    /// checkpoints are proven.
    #[must_use]
    pub const fn rollback_checked(&self) -> bool {
        self.rollback_checked
    }

    /// Returns the loaded envelopes.
    #[must_use]
    pub fn envelopes(&self) -> &[Kenvelope] {
        &self.envelopes
    }

    /// Returns the loaded epoch links.
    #[must_use]
    pub fn epoch_links(&self) -> &[KeepEpochLink] {
        &self.epoch_links
    }

    /// Returns a verified view of the head, replaying the validated local chain.
    ///
    /// # Errors
    ///
    /// Returns a Keep verification error if the stored chain no longer verifies.
    pub fn verified_head<'a>(
        &'a self,
        trust_pin: &'a KeepTrustPin,
    ) -> Result<VerifiedKeepHead<'a>, StorageError> {
        verified_chain(
            &self.chain,
            &self.chain_pins,
            trust_pin,
            &self.limits.history_limits(),
        )
    }

    /// Requires proven continuity back to both local checkpoints.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] when the state is unchecked.
    pub fn require_checked(&self) -> Result<CheckedKeepState<'_>, StorageError> {
        if self.rollback_checked {
            Ok(CheckedKeepState { state: self })
        } else {
            Err(StorageError::Config(
                "Keep mutations require a checked state",
            ))
        }
    }

    pub(crate) const fn limits(&self) -> &KeepLoadLimits {
        &self.limits
    }
}

/// A Keep state that proved continuity back to both local checkpoints.
///
/// Mutation APIs take this type instead of a boolean, so an unchecked state
/// cannot reach a head, item, index, session, or shred write.
#[derive(Clone, Copy, Debug)]
pub struct CheckedKeepState<'a> {
    state: &'a KeepState,
}

impl<'a> CheckedKeepState<'a> {
    /// Returns the underlying state.
    #[must_use]
    pub const fn state(&self) -> &'a KeepState {
        self.state
    }

    /// Returns the verified head.
    #[must_use]
    pub fn head(&self) -> &'a KeepHead {
        self.state.head()
    }

    /// Returns the head's record CID.
    #[must_use]
    pub fn head_cid(&self) -> &'a str {
        self.state.head_cid()
    }

    /// Returns the current index.
    #[must_use]
    pub fn index(&self) -> &'a KeepIndex {
        self.state.index()
    }

    /// Returns the index's record CID.
    #[must_use]
    pub fn index_cid(&self) -> &'a str {
        self.state.index_cid()
    }

    /// Returns the loaded envelopes.
    #[must_use]
    pub fn envelopes(&self) -> &'a [Kenvelope] {
        self.state.envelopes()
    }

    /// Returns the loaded epoch links.
    #[must_use]
    pub fn epoch_links(&self) -> &'a [KeepEpochLink] {
        self.state.epoch_links()
    }

    /// Returns a verified view of the head.
    ///
    /// # Errors
    ///
    /// Returns a Keep verification error if the stored chain no longer verifies.
    pub fn verified_head<'b>(
        &'b self,
        trust_pin: &'b KeepTrustPin,
    ) -> Result<VerifiedKeepHead<'b>, StorageError> {
        self.state.verified_head(trust_pin)
    }

    /// Returns the checkpoint relation.
    #[must_use]
    pub const fn head_status(&self) -> KeepCheckpointStatus {
        self.state.head_status()
    }

    /// Returns the index checkpoint relation.
    #[must_use]
    pub const fn index_status(&self) -> KeepCheckpointStatus {
        self.state.index_status()
    }
}

/// Staged successor records for one head update.
#[derive(Clone, Copy, Debug)]
pub struct KeepUpdate<'a> {
    /// The successor head.
    pub head: &'a KeepHead,
    /// New envelopes.
    pub envelopes: &'a [Kenvelope],
    /// New epoch links.
    pub epoch_links: &'a [KeepEpochLink],
}

/// The one epoch key the caller holds for opening Keep objects.
#[derive(Clone, Copy, Debug)]
pub struct KeepKeySource<'a> {
    /// The caller's current Keep epoch key.
    pub epoch_key: &'a EpochKey,
}

/// The object identifiers a caller knows to be live in one Keep.
///
/// Neither the head nor the encrypted index is enough on its own: the head has
/// no object map, and a `kitem` committed before a crashed `put_index` is an
/// orphan the index does not name. A caller that writes items must build this
/// set from the decrypted index *and* a scan of live `kitem` records
/// ([`KeepRepository::live_object_ids`]); [`KeepRepository::append_item`] then
/// refuses a second item for the same object identifier.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveKeepObjects(BTreeSet<KeepId>);

impl LiveKeepObjects {
    /// Builds the set from object identifiers.
    #[must_use]
    pub fn new(object_ids: impl IntoIterator<Item = KeepId>) -> Self {
        Self(object_ids.into_iter().collect())
    }

    /// Builds the set from decrypted index entries.
    #[must_use]
    pub fn from_entries(entries: &[KeepIndexEntry]) -> Self {
        Self(entries.iter().map(KeepIndexEntry::object_id).collect())
    }

    /// Adds one object identifier.
    ///
    /// Returns `false` when the identifier was already present.
    pub fn insert(&mut self, object_id: KeepId) -> bool {
        self.0.insert(object_id)
    }

    /// Returns whether the set already names `object_id`.
    #[must_use]
    pub fn contains(&self, object_id: &KeepId) -> bool {
        self.0.contains(object_id)
    }

    /// Returns the number of live object identifiers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns whether the set is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// A rebuilt index plus the duplicate `kitem`s it left out.
#[derive(Clone, Debug)]
pub struct KeepRebuild {
    index: KeepIndex,
    superseded: Vec<String>,
}

impl KeepRebuild {
    /// Returns the committed index version.
    #[must_use]
    pub fn index(&self) -> &KeepIndex {
        &self.index
    }

    /// Consumes the result and returns the index.
    #[must_use]
    pub fn into_index(self) -> KeepIndex {
        self.index
    }

    /// Returns the record keys of duplicate items the rebuild left out.
    ///
    /// Delete them with [`KeepRepository::delete_item`]; until then they stay
    /// live records outside the index.
    #[must_use]
    pub fn superseded_rkeys(&self) -> &[String] {
        &self.superseded
    }
}

/// An opened Keep object.
pub struct KeepObject {
    item: Kitem,
    header: KeepPayloadHeader,
    content: Zeroizing<Vec<u8>>,
}

impl KeepObject {
    /// Returns the `kitem` that names the object.
    #[must_use]
    pub fn item(&self) -> &Kitem {
        &self.item
    }

    /// Returns the decrypted logical header.
    #[must_use]
    pub fn header(&self) -> &KeepPayloadHeader {
        &self.header
    }

    /// Returns the object content.
    #[must_use]
    pub fn content(&self) -> &[u8] {
        &self.content
    }

    /// Consumes the object and returns the zeroizing content buffer.
    #[must_use]
    pub fn into_content(self) -> Zeroizing<Vec<u8>> {
        self.content
    }
}

impl fmt::Debug for KeepObject {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeepObject")
            .field("item", &self.item)
            .field("header", &"[REDACTED]")
            .field("content", &"[REDACTED]")
            .finish()
    }
}

/// Reads and writes Keep records through a [`StorageAdapter`].
#[derive(Debug)]
pub struct KeepRepository;

impl KeepRepository {
    /// Audits and writes a genesis Keep set.
    ///
    /// Records are created in dependency order: envelopes, `keepHead`, then
    /// `keepIndex`. Both remote singletons exist before either local checkpoint,
    /// so a checkpoint failure is repaired by a verified load. The head is the
    /// vault commit point; a failure before it leaves no visible Keep, and a
    /// failure after it leaves a head whose index already exists.
    ///
    /// Initialization is not idempotent. A retry after partial staging returns
    /// [`StorageError::AlreadyExists`]. The adapter's bound repository DID must
    /// match the pin, and every returned record reference is validated.
    ///
    /// The empty `KIP1` entry list is a caller contract: `initialize` receives a
    /// signed index and no DEK, so it cannot decrypt the contents. Verify the
    /// empty fixture at the sealing seam.
    ///
    /// # Errors
    ///
    /// Returns a Keep verification error, [`StorageError::ResourceLimit`] for a
    /// bad blob, and adapter/checkpoint errors.
    pub async fn initialize<A, H, I>(
        adapter: &A,
        trust_pin: &KeepTrustPin,
        head_store: &H,
        index_store: &I,
        head: &KeepHead,
        envelopes: &[Kenvelope],
        index: &KeepIndex,
    ) -> Result<(), StorageError>
    where
        A: StorageAdapter,
        H: KeepHeadStore + ?Sized,
        I: KeepIndexStore + ?Sized,
    {
        if head.head_seq() != 1 || head.epoch() != 1 || head.prev().is_some() {
            return Err(KeepError::InvalidSequence.into());
        }
        if index.index_seq() != 1 || index.epoch() != 1 {
            return Err(KeepError::IndexSequence.into());
        }
        match adapter.repository_did() {
            Some(did) if did == trust_pin.repository_did() => {}
            Some(_) => {
                return Err(StorageError::Config(
                    "adapter repository does not match the Keep pin",
                ));
            }
            None => {
                return Err(StorageError::Config(
                    "adapter does not expose its repository DID",
                ));
            }
        }
        let verified = head.verified(trust_pin)?;
        if index.epoch() > verified.epoch() {
            return Err(KeepError::EpochMismatch.into());
        }
        for envelope in envelopes {
            envelope.verify(trust_pin, &verified)?;
        }
        index.verify(trust_pin, &verified)?;
        verify_blobs(adapter, index.blobs()).await?;
        KeepAuditor::audit(trust_pin, &verified, None, None, envelopes, &[], index)?
            .require_clean()?;

        // Genesis is one commit point. An existing singleton, or any staged
        // envelope without a head (an interrupted, repeated, or hostilely
        // truncated genesis), must refuse a second set: both sets would be
        // valid epoch-1 envelopes wrapping different epoch keys, and envelope
        // selection would be the untrusted adapter's choice.
        if adapter
            .get_record(KEEP_HEAD_TYPE, SINGLETON_RKEY)
            .await?
            .is_some()
            || adapter
                .get_record(KEEP_INDEX_TYPE, SINGLETON_RKEY)
                .await?
                .is_some()
        {
            return Err(StorageError::AlreadyExists);
        }
        if count_records(adapter, KENVELOPE_TYPE, MAX_KEEP_SHRED_RECORDS).await? > 0 {
            return Err(StorageError::AlreadyExists);
        }

        let head_value = serde_json::to_value(head)?;
        let index_value = serde_json::to_value(index)?;
        let mut writes = Vec::with_capacity(envelopes.len() + 2);
        for envelope in envelopes {
            writes.push(RecordWrite::Create {
                collection: KENVELOPE_TYPE.to_string(),
                rkey: envelope.rkey().to_text(),
                value: serde_json::to_value(envelope)?,
            });
        }
        // Dependency order inside the batch: envelopes, head, then index. The
        // adapter commits the whole batch or nothing.
        writes.push(RecordWrite::Create {
            collection: KEEP_HEAD_TYPE.to_string(),
            rkey: SINGLETON_RKEY.to_string(),
            value: head_value.clone(),
        });
        writes.push(RecordWrite::Create {
            collection: KEEP_INDEX_TYPE.to_string(),
            rkey: SINGLETON_RKEY.to_string(),
            value: index_value.clone(),
        });
        if writes.len() > MAX_KEEP_UPDATE_RECORDS {
            return Err(StorageError::ResourceLimit);
        }
        let revision = adapter.repo_revision().await?.ok_or(StorageError::Config(
            "Keep initialization requires a revision-capable adapter",
        ))?;
        adapter.apply_writes_at(Some(&revision), &writes).await?;

        // The batch returns no references, so verify every write by reading it
        // back: both singletons by record CID and the envelope set by
        // `(rkey, CID)`.
        let head_cid = head.record_cid()?.to_string();
        let live_head = adapter
            .get_record(KEEP_HEAD_TYPE, SINGLETON_RKEY)
            .await?
            .ok_or(StorageError::NotFound)?;
        if live_head.cid != head_cid {
            return Err(StorageError::CidMismatch);
        }
        let index_cid = index.record_cid()?.to_string();
        let live_index = adapter
            .get_record(KEEP_INDEX_TYPE, SINGLETON_RKEY)
            .await?
            .ok_or(StorageError::NotFound)?;
        if live_index.cid != index_cid {
            return Err(StorageError::CidMismatch);
        }
        let stored: Vec<Kenvelope> = load_records(
            adapter,
            trust_pin,
            &KeepLoadLimits::default(),
            KENVELOPE_TYPE,
            MAX_KEEP_SHRED_RECORDS,
        )
        .await?;
        if typed_record_set(&stored)? != typed_record_set(envelopes)? {
            return Err(StorageError::CidMismatch);
        }

        // Both remote singletons exist before either local checkpoint, so a
        // checkpoint failure leaves a verified load able to repair the baseline.
        head_store
            .append(&StoredKeepHead::from_parts(
                head.clone(),
                head_cid,
                trust_pin,
            )?)
            .await?;
        index_store
            .append(
                &StoredKeepIndex::from_parts(index.clone(), index_cid, trust_pin, &verified)?,
                &verified,
            )
            .await?;
        Ok(())
    }

    /// Loads the head, envelopes, epoch links, and index, audits them, and
    /// advances the local checkpoints.
    ///
    /// A clean head exactly one sequence newer than the checkpoint is appended
    /// after a successful full audit. A gap is valid but unchecked and does not
    /// advance the head checkpoint. A missing index is [`StorageError::NotFound`];
    /// it is never an empty Keep.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::NotFound`] when the head or index is missing,
    /// [`StorageError::ResourceLimit`] when a cap is exceeded,
    /// [`StorageError::RkeyMismatch`] for a relocated record, and a Keep
    /// verification error for an invalid record or unclean audit.
    pub async fn load_state<A, H, I>(
        adapter: &A,
        trust_pin: &KeepTrustPin,
        head_store: &H,
        index_store: &I,
        limits: &KeepLoadLimits,
    ) -> Result<KeepState, StorageError>
    where
        A: StorageAdapter,
        H: KeepHeadStore + ?Sized,
        I: KeepIndexStore + ?Sized,
    {
        limits.validate()?;
        let Some((head, head_cid)) = load_head_record(adapter, trust_pin, limits).await? else {
            return Err(StorageError::NotFound);
        };
        let local = head_store.chain(trust_pin.vault_id_text()).await?;
        if local.len() > limits.max_head_chain {
            return Err(StorageError::ResourceLimit);
        }
        let chain = build_chain(&local, &head, &head_cid, trust_pin, limits)?;
        if chain.len() > limits.max_head_chain {
            return Err(StorageError::ResourceLimit);
        }
        let chain_pins = chain_pins(trust_pin, &chain)?;
        let verified = verified_chain(&chain, &chain_pins, trust_pin, &limits.history_limits())?;

        let envelopes: Vec<Kenvelope> = load_records(
            adapter,
            trust_pin,
            limits,
            KENVELOPE_TYPE,
            limits.max_envelopes,
        )
        .await?;
        let epoch_links: Vec<KeepEpochLink> = load_records(
            adapter,
            trust_pin,
            limits,
            KEEP_EPOCH_LINK_TYPE,
            limits.max_epoch_links,
        )
        .await?;
        for envelope in &envelopes {
            envelope.verify(trust_pin, &verified)?;
        }
        for link in &epoch_links {
            link.verify(trust_pin, &verified)?;
        }

        let index_record = adapter
            .get_record(KEEP_INDEX_TYPE, SINGLETON_RKEY)
            .await?
            .ok_or(StorageError::NotFound)?;
        let index: KeepIndex = parse_keep_record(
            &index_record,
            KEEP_INDEX_TYPE,
            Some(SINGLETON_RKEY),
            false,
            trust_pin,
            limits,
        )?;
        let index_cid = index.record_cid()?.to_string();
        if index_cid != index_record.cid {
            return Err(StorageError::CidMismatch);
        }
        index.verify(trust_pin, &verified)?;

        let head_checkpoint = local.last().map(StoredKeepHead::checkpoint);
        let stored_index = index_store
            .latest(trust_pin.vault_id_text(), &verified)
            .await?;
        if let Some(stored) = &stored_index {
            stored.verify(trust_pin, &verified)?;
        }
        let index_checkpoint = stored_index.as_ref().map(StoredKeepIndex::checkpoint);
        let report: KeepAuditReport = KeepAuditor::audit(
            trust_pin,
            &verified,
            head_checkpoint.as_ref(),
            index_checkpoint.as_ref(),
            &envelopes,
            &epoch_links,
            &index,
        )?
        .require_clean()?;

        let mut head_status = report.head_status();
        let mut index_status = report.index_status();

        let stored_head = StoredKeepHead::from_verified(head.clone(), head_cid.clone(), &verified)?;
        match head_status {
            KeepCheckpointStatus::NoCheckpoint | KeepCheckpointStatus::Advanced => {
                match head_store.append(&stored_head).await {
                    Ok(()) => {}
                    // A full checkpoint must not make verified remote data
                    // unreadable. Report the cap, keep the state usable for
                    // reads, and let `rollback_checked` fall false so no
                    // mutation runs without a recorded baseline.
                    Err(StorageError::ResourceLimit) => {
                        head_status = KeepCheckpointStatus::Capacity;
                    }
                    Err(error) => return Err(error),
                }
            }
            KeepCheckpointStatus::Current | KeepCheckpointStatus::Gap => {}
            _ => {}
        }
        match index_status {
            KeepCheckpointStatus::NoCheckpoint | KeepCheckpointStatus::Advanced => {
                let stored = StoredKeepIndex::from_parts(
                    index.clone(),
                    index_cid.clone(),
                    trust_pin,
                    &verified,
                )?;
                match index_store.append(&stored, &verified).await {
                    Ok(()) => {}
                    Err(StorageError::ResourceLimit) => {
                        index_status = KeepCheckpointStatus::Capacity;
                    }
                    Err(error) => return Err(error),
                }
            }
            KeepCheckpointStatus::Current | KeepCheckpointStatus::Gap => {}
            _ => {}
        }
        let rollback_checked = head_status.is_checked() && index_status.is_checked();

        Ok(KeepState {
            head,
            head_cid,
            head_status,
            index,
            index_cid,
            index_status,
            rollback_checked,
            envelopes,
            epoch_links,
            chain,
            chain_pins,
            limits: *limits,
        })
    }

    /// Verifies a successor head, audits the merged record set before writing,
    /// then commits ordered creates plus the `keepHead` `Put` in one revision-CAS
    /// batch.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] for an unchecked state or a
    /// revision-less adapter, [`StorageError::Conflict`] for a stale head or
    /// index, a Keep verification error for an invalid successor or unclean
    /// audit, [`StorageError::ResourceLimit`] for an oversized transition, and
    /// adapter/checkpoint errors.
    pub async fn update_head<A, H>(
        adapter: &A,
        trust_pin: &KeepTrustPin,
        head_store: &H,
        old_state: &CheckedKeepState<'_>,
        update: KeepUpdate<'_>,
    ) -> Result<(), StorageError>
    where
        A: StorageAdapter,
        H: KeepHeadStore + ?Sized,
    {
        let old = old_state.state();
        let old_verified = old.verified_head(trust_pin)?;
        let mut new_verified = update.head.verified_successor(trust_pin, &old_verified)?;
        // A transition that advances the epoch introduced it at its own head
        // sequence; otherwise the window carries over from the base head.
        if update.head.epoch() == old_verified.epoch() {
            if let Some(start) = old_verified.epoch_start_seq() {
                new_verified = new_verified.with_epoch_start(start);
            }
        } else {
            new_verified = new_verified.with_epoch_start(update.head.head_seq());
        }
        for envelope in update.envelopes {
            envelope.verify(trust_pin, &new_verified)?;
        }
        for link in update.epoch_links {
            link.verify(trust_pin, &new_verified)?;
        }

        let mut envelopes = old.envelopes.to_vec();
        for envelope in update.envelopes {
            envelopes.retain(|existing| existing.rkey() != envelope.rkey());
            envelopes.push(envelope.clone());
        }
        let mut epoch_links = old.epoch_links.to_vec();
        for link in update.epoch_links {
            epoch_links.retain(|existing| existing.rkey() != link.rkey());
            epoch_links.push(link.clone());
        }
        KeepAuditor::audit(
            trust_pin,
            &new_verified,
            None,
            None,
            &envelopes,
            &epoch_links,
            &old.index,
        )?
        .require_clean()?;

        let new_cid = update.head.record_cid()?.to_string();
        let local = head_store.chain(trust_pin.vault_id_text()).await?;
        let already_stored = local.last().is_some_and(|stored| stored.cid() == new_cid);
        if !already_stored
            && local.len().saturating_add(1) > old_state.state().limits().max_head_chain
        {
            return Err(StorageError::ResourceLimit);
        }

        let writes = update_writes(update, &new_verified)?;
        let revision = adapter.repo_revision().await?.ok_or(StorageError::Config(
            "Keep mutations require a revision-capable adapter",
        ))?;
        ensure_live_records(adapter, old.head_cid(), old.index_cid()).await?;
        adapter.apply_writes_at(Some(&revision), &writes).await?;

        head_store
            .append(&StoredKeepHead::from_verified(
                update.head.clone(),
                new_cid,
                &new_verified,
            )?)
            .await
    }

    /// Commits one recovery-key re-split: new epoch link, new envelopes,
    /// deletion of every old recovery envelope, and the `keepHead` CAS, then
    /// appends the successor head to the local checkpoint.
    ///
    /// The plan is re-checked against the loaded state: its successor head must
    /// be the direct re-split successor of the state head, every staged record
    /// must verify under the new trust pin, and the deletion set must name
    /// exactly the live recovery envelopes. The post-resplit record set is
    /// audited before the first write. A failing batch leaves the old head and
    /// old recovery envelopes intact. Persist `plan.new_shares` before calling
    /// this: the committed head names a recovery key that those shares are the
    /// only way to reconstruct.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] for a revision-less adapter,
    /// [`StorageError::Conflict`] for a stale head or index, a Keep
    /// verification or audit error for an invalid plan, and adapter or
    /// checkpoint errors.
    pub async fn resplit_recovery<A, H>(
        adapter: &A,
        old_trust_pin: &KeepTrustPin,
        head_store: &H,
        old_state: &CheckedKeepState<'_>,
        plan: &ResplitPlan,
    ) -> Result<(), StorageError>
    where
        A: StorageAdapter,
        H: KeepHeadStore + ?Sized,
    {
        let old = old_state.state();
        let old_verified = old.verified_head(old_trust_pin)?;
        if plan.updated_head.prev() != Some(old.head_cid()) {
            return Err(KeepError::PrevMismatch.into());
        }
        let new_verified = plan
            .updated_head
            .verified_with_limits(&plan.new_trust_pin, &old.limits.history_limits())?;
        new_verified.check_resplit_successor(&old_verified, &plan.new_trust_pin)?;
        // The transition introduces the new epoch at this head sequence. Bind
        // the window so a re-signed envelope that claims the new epoch from an
        // older head cannot pass coverage.
        let new_verified = new_verified.with_epoch_start(plan.updated_head.head_seq());
        for envelope in &plan.envelopes {
            envelope.verify(&plan.new_trust_pin, &new_verified)?;
        }
        plan.epoch_link.verify(&plan.new_trust_pin, &new_verified)?;

        // The deletion set must be exactly the live recovery envelopes; a
        // missing or extra entry would delete a record that is not there (the
        // adapter rejects the batch) or leave an old recovery key live.
        let live_recovery: BTreeSet<KeepId> = old
            .envelopes()
            .iter()
            .filter(|envelope| envelope.is_recovery())
            .map(Kenvelope::rkey)
            .collect();
        let planned_deletes: BTreeSet<KeepId> = plan
            .delete_recovery_envelope_rkeys
            .iter()
            .copied()
            .collect();
        if planned_deletes.len() != plan.delete_recovery_envelope_rkeys.len()
            || planned_deletes != live_recovery
        {
            return Err(KeepError::HeadMismatch.into());
        }

        let mut envelopes: Vec<Kenvelope> = old
            .envelopes()
            .iter()
            .filter(|envelope| !planned_deletes.contains(&envelope.rkey()))
            .cloned()
            .collect();
        envelopes.extend(plan.envelopes.iter().cloned());
        let mut epoch_links = old.epoch_links().to_vec();
        epoch_links.retain(|link| link.rkey() != plan.epoch_link.rkey());
        epoch_links.push(plan.epoch_link.clone());
        KeepAuditor::audit(
            &plan.new_trust_pin,
            &new_verified,
            None,
            None,
            &envelopes,
            &epoch_links,
            old.index(),
        )?
        .require_clean()?;

        let mut writes = Vec::with_capacity(
            plan.envelopes.len() + plan.delete_recovery_envelope_rkeys.len() + 2,
        );
        for envelope in &plan.envelopes {
            writes.push(RecordWrite::Create {
                collection: KENVELOPE_TYPE.to_string(),
                rkey: envelope.rkey().to_text(),
                value: serde_json::to_value(envelope)?,
            });
        }
        writes.push(RecordWrite::Create {
            collection: KEEP_EPOCH_LINK_TYPE.to_string(),
            rkey: plan.epoch_link.rkey().to_text(),
            value: serde_json::to_value(&plan.epoch_link)?,
        });
        for rkey in &plan.delete_recovery_envelope_rkeys {
            writes.push(RecordWrite::Delete {
                collection: KENVELOPE_TYPE.to_string(),
                rkey: rkey.to_text(),
            });
        }
        writes.push(RecordWrite::Put {
            collection: KEEP_HEAD_TYPE.to_string(),
            rkey: SINGLETON_RKEY.to_string(),
            value: serde_json::to_value(&plan.updated_head)?,
        });
        if writes.len() > MAX_KEEP_UPDATE_RECORDS {
            return Err(StorageError::ResourceLimit);
        }

        // Match `update_head`: refuse before writing when the local checkpoint
        // cannot retain the successor. Otherwise every later load fails with
        // ResourceLimit after the remote head is already committed.
        let new_cid = plan.updated_head.record_cid()?.to_string();
        let local = head_store.chain(old_trust_pin.vault_id_text()).await?;
        let already_stored = local.last().is_some_and(|stored| stored.cid() == new_cid);
        if !already_stored && local.len().saturating_add(1) > old.limits.max_head_chain {
            return Err(StorageError::ResourceLimit);
        }

        let revision = adapter.repo_revision().await?.ok_or(StorageError::Config(
            "Keep mutations require a revision-capable adapter",
        ))?;
        ensure_live_records(adapter, old.head_cid(), old.index_cid()).await?;
        adapter.apply_writes_at(Some(&revision), &writes).await?;

        let live_head = adapter
            .get_record(KEEP_HEAD_TYPE, SINGLETON_RKEY)
            .await?
            .ok_or(StorageError::NotFound)?;
        if live_head.cid != new_cid {
            return Err(StorageError::CidMismatch);
        }
        for rkey in &plan.delete_recovery_envelope_rkeys {
            if adapter
                .get_record(KENVELOPE_TYPE, &rkey.to_text())
                .await?
                .is_some()
            {
                return Err(KeepError::DeleteNotApplied.into());
            }
        }

        head_store
            .append(&StoredKeepHead::from_verified(
                plan.updated_head.clone(),
                new_cid,
                &new_verified,
            )?)
            .await
    }

    /// Verifies and creates one `kitem`, re-checking the head and index CIDs and
    /// committing with a store-revision CAS.
    ///
    /// `live` must name every object identifier the repository already holds,
    /// including a `kitem` outside the encrypted index (see
    /// [`Self::live_object_ids`]). A second `kitem` for a live object identifier
    /// would brick [`Self::rebuild_index`] and is refused with
    /// [`KeepError::DuplicateObjectId`].
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] for a revision-less adapter,
    /// [`StorageError::Conflict`] for a stale head or index,
    /// [`KeepError::DuplicateObjectId`] for an occupied object identifier, a
    /// Keep verification error, or an adapter error.
    pub async fn append_item<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &KeepTrustPin,
        state: &CheckedKeepState<'_>,
        item: &Kitem,
        live: &LiveKeepObjects,
    ) -> Result<RecordRef, StorageError> {
        let verified = state.verified_head(trust_pin)?;
        item.verify(trust_pin, &verified)?;
        if item.epoch() != verified.epoch() {
            return Err(KeepError::EpochMismatch.into());
        }
        if live.contains(&item.object_id()) {
            return Err(KeepError::DuplicateObjectId.into());
        }
        verify_blobs(adapter, item.blobs()).await?;
        let revision = adapter.repo_revision().await?.ok_or(StorageError::Config(
            "Keep mutations require a revision-capable adapter",
        ))?;
        ensure_live_records(adapter, state.head_cid(), state.index_cid()).await?;
        let value = serde_json::to_value(item)?;
        let cid = datamodel::record_cid(&value)?.to_string();
        let collector = KITEM_TYPE.to_string();
        let rkey = item.rkey().to_text();
        adapter
            .apply_writes_at(
                Some(&revision),
                &[RecordWrite::Create {
                    collection: collector.clone(),
                    rkey: rkey.clone(),
                    value,
                }],
            )
            .await?;
        Ok(RecordRef {
            uri: at_uri(trust_pin, &collector, &rkey),
            cid,
        })
    }

    /// Verifies every live `kitem` against the state's verified head.
    ///
    /// `load_state` authenticates the head, envelopes, epoch links, and index
    /// but does not read object records. Transfers use this to close that gap
    /// before copying a Keep.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::ResourceLimit`] past `limits.max_objects`, a Keep
    /// verification error for an invalid item, or an adapter error.
    pub(crate) async fn verify_items<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &KeepTrustPin,
        state: &KeepState,
        limits: &KeepLoadLimits,
    ) -> Result<usize, StorageError> {
        limits.validate()?;
        let verified = state.verified_head(trust_pin)?;
        let items = list_verified_items(adapter, trust_pin, &verified, limits).await?;
        Ok(items.len())
    }

    /// Returns every object identifier named by a live `kitem` record.
    ///
    /// This is the record-side half of the duplicate-object gate: it sees an
    /// orphan committed before a crashed `put_index` that the encrypted index
    /// does not name. Records are verified but blobs are not downloaded; blob
    /// liveness is checked when an object is loaded.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::ResourceLimit`] past `limits.max_objects`, a Keep
    /// verification error for an invalid `kitem`, or an adapter error.
    pub async fn live_object_ids<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &KeepTrustPin,
        state: &CheckedKeepState<'_>,
        limits: &KeepLoadLimits,
    ) -> Result<BTreeSet<KeepId>, StorageError> {
        limits.validate()?;
        let verified = state.verified_head(trust_pin)?;
        let items = list_verified_items(adapter, trust_pin, &verified, limits).await?;
        Ok(items.iter().map(|stored| stored.item.object_id()).collect())
    }

    /// Deletes one `kitem` after verifying it, then confirms the deletion.
    ///
    /// This is the in-band remedy for an orphan `kitem` (a write committed
    /// before a crashed `put_index`) and for a superseded duplicate. The delete
    /// is a head-and-index-pinned CAS batch, and the record is re-read so a
    /// reported success that changed nothing is an error.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::NotFound`] for a missing item,
    /// [`StorageError::Conflict`] for a stale head, index, or expected CID,
    /// [`KeepError::DeleteNotApplied`] when the record survives the batch, a
    /// Keep verification error, or an adapter error.
    pub async fn delete_item<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &KeepTrustPin,
        state: &CheckedKeepState<'_>,
        item_rkey: &str,
        expected_cid: &str,
    ) -> Result<(), StorageError> {
        let verified = state.verified_head(trust_pin)?;
        let current = adapter
            .get_record(KITEM_TYPE, item_rkey)
            .await?
            .ok_or(StorageError::NotFound)?;
        if current.cid != expected_cid {
            return Err(StorageError::Conflict);
        }
        let computed = datamodel::record_cid(&current.value)?.to_string();
        if computed != current.cid {
            return Err(StorageError::CidMismatch);
        }
        let item: Kitem = serde_json::from_value(current.value).map_err(StorageError::Json)?;
        item.verify(trust_pin, &verified)?;
        let revision = adapter.repo_revision().await?.ok_or(StorageError::Config(
            "Keep mutations require a revision-capable adapter",
        ))?;
        ensure_live_records(adapter, state.head_cid(), state.index_cid()).await?;
        adapter
            .apply_writes_at(
                Some(&revision),
                &[RecordWrite::Delete {
                    collection: KITEM_TYPE.to_string(),
                    rkey: item_rkey.to_string(),
                }],
            )
            .await?;
        if adapter.get_record(KITEM_TYPE, item_rkey).await?.is_some() {
            return Err(KeepError::DeleteNotApplied.into());
        }
        Ok(())
    }

    /// Verifies and replaces one existing `kitem` (the no-op rewrite path).
    ///
    /// The live record must match `expected_cid` and a recomputed record CID,
    /// and the replacement must retain its record key, object ID, and creation
    /// epoch. The batch is head-and-index pinned by revision.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Conflict`] for a stale head, index, or item,
    /// [`StorageError::NotFound`] for a missing item,
    /// [`KeepError::ReplacementMismatch`] when identity or epoch changes, a
    /// Keep verification error, or an adapter error.
    pub async fn replace_item<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &KeepTrustPin,
        state: &CheckedKeepState<'_>,
        item: &Kitem,
        expected_cid: &str,
    ) -> Result<RecordRef, StorageError> {
        let verified = state.verified_head(trust_pin)?;
        item.verify(trust_pin, &verified)?;
        verify_blobs(adapter, item.blobs()).await?;
        let revision = adapter.repo_revision().await?.ok_or(StorageError::Config(
            "Keep mutations require a revision-capable adapter",
        ))?;
        ensure_live_records(adapter, state.head_cid(), state.index_cid()).await?;
        let current = adapter
            .get_record(KITEM_TYPE, &item.rkey().to_text())
            .await?
            .ok_or(StorageError::NotFound)?;
        if current.cid != expected_cid {
            return Err(StorageError::Conflict);
        }
        let current_cid = datamodel::record_cid(&current.value)?.to_string();
        if current_cid != current.cid {
            return Err(StorageError::CidMismatch);
        }
        let current_item: Kitem =
            serde_json::from_value(current.value).map_err(StorageError::Json)?;
        current_item.verify(trust_pin, &verified)?;
        if current_item.rkey() != item.rkey()
            || current_item.object_id() != item.object_id()
            || current_item.epoch() != item.epoch()
        {
            return Err(KeepError::ReplacementMismatch.into());
        }
        let value = serde_json::to_value(item)?;
        let cid = datamodel::record_cid(&value)?.to_string();
        let rkey = item.rkey().to_text();
        adapter
            .apply_writes_at(
                Some(&revision),
                &[RecordWrite::Put {
                    collection: KITEM_TYPE.to_string(),
                    rkey: rkey.clone(),
                    value,
                }],
            )
            .await?;
        Ok(RecordRef {
            uri: at_uri(trust_pin, KITEM_TYPE, &rkey),
            cid,
        })
    }

    /// Verifies and commits one index version with a head-and-index-pinned
    /// revision CAS, then appends it to the local index checkpoint.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Conflict`] for a stale head or index, a Keep
    /// verification or sequence error, [`StorageError::ResourceLimit`] for a bad
    /// blob, or an adapter/checkpoint error.
    pub async fn put_index<A, I>(
        adapter: &A,
        trust_pin: &KeepTrustPin,
        index_store: &I,
        state: &CheckedKeepState<'_>,
        index: &KeepIndex,
    ) -> Result<RecordRef, StorageError>
    where
        A: StorageAdapter,
        I: KeepIndexStore + ?Sized,
    {
        let verified = state.verified_head(trust_pin)?;
        index.verify(trust_pin, &verified)?;
        let expected = state.index().index_seq().checked_add(1);
        if expected != Some(index.index_seq()) {
            return Err(KeepError::IndexSequence.into());
        }
        if index.epoch() != verified.epoch() {
            return Err(KeepError::EpochMismatch.into());
        }
        verify_blobs(adapter, index.blobs()).await?;
        let revision = adapter.repo_revision().await?.ok_or(StorageError::Config(
            "Keep mutations require a revision-capable adapter",
        ))?;
        ensure_live_records(adapter, state.head_cid(), state.index_cid()).await?;
        let value = serde_json::to_value(index)?;
        let cid = datamodel::record_cid(&value)?.to_string();
        adapter
            .apply_writes_at(
                Some(&revision),
                &[RecordWrite::Put {
                    collection: KEEP_INDEX_TYPE.to_string(),
                    rkey: SINGLETON_RKEY.to_string(),
                    value,
                }],
            )
            .await?;
        index_store
            .append(
                &StoredKeepIndex::from_parts(index.clone(), cid.clone(), trust_pin, &verified)?,
                &verified,
            )
            .await?;
        Ok(RecordRef {
            uri: at_uri(trust_pin, KEEP_INDEX_TYPE, SINGLETON_RKEY),
            cid,
        })
    }

    /// Rebuilds the singleton index from verified `kitem` records.
    ///
    /// The revision is captured before scanning and reused for the final CAS, so
    /// an insertion during the scan fails the commit instead of being silently
    /// omitted.
    ///
    /// # Errors
    ///
    /// Returns a scan, verification, upload, sequence, or CAS error. Unreferenced
    /// blobs from a losing upload may remain on the adapter.
    #[allow(clippy::too_many_arguments)]
    pub async fn rebuild_index<A, I>(
        adapter: &A,
        trust_pin: &KeepTrustPin,
        index_store: &I,
        state: &CheckedKeepState<'_>,
        signer: &keytog_core::castle::DeviceSigningKey,
        current_epoch_key: &EpochKey,
        index_dek: &ObjectDek,
        limits: &KeepLoadLimits,
    ) -> Result<KeepRebuild, StorageError>
    where
        A: StorageAdapter,
        I: KeepIndexStore + ?Sized,
    {
        limits.validate()?;
        let verified = state.verified_head(trust_pin)?;
        if current_epoch_key.epoch() != verified.epoch() {
            return Err(KeepError::EpochMismatch.into());
        }
        if current_epoch_key.is_zero() || index_dek.is_zero() {
            return Err(KeepError::InsecureKeyMaterial.into());
        }
        let revision = adapter.repo_revision().await?.ok_or(StorageError::Config(
            "Keep mutations require a revision-capable adapter",
        ))?;
        ensure_live_records(adapter, state.head_cid(), state.index_cid()).await?;

        let items = list_verified_items(adapter, trust_pin, &verified, limits).await?;
        // The index needs the signed `(objectId, rkey)` pairs only. Each
        // `kitem` signature already binds its blob references, and blob liveness
        // is re-checked at load time, so a withheld or garbage-collected blob
        // must not block crash recovery. Downloading the whole blob set here
        // would let one withholding adapter wedge the recovery path.
        //
        // Duplicate object identifiers from an aborted session are resolved
        // deterministically (highest `senderHeadSeq`, then the greater record
        // CID) instead of aborting, and the superseded rkeys are reported so the
        // caller can delete them with [`Self::delete_item`].
        let mut by_object: BTreeMap<KeepId, (&StoredKitem, String)> = BTreeMap::new();
        let mut superseded = Vec::new();
        for stored in &items {
            let object_id = stored.item.object_id();
            match by_object.get(&object_id) {
                None => {
                    by_object.insert(object_id, (stored, stored.cid.clone()));
                }
                Some((existing, existing_cid)) => {
                    let candidate = (stored.item.sender_head_seq(), stored.cid.as_str());
                    let incumbent = (existing.item.sender_head_seq(), existing_cid.as_str());
                    if candidate > incumbent {
                        superseded.push(existing.item.rkey().to_text());
                        by_object.insert(object_id, (stored, stored.cid.clone()));
                    } else {
                        superseded.push(stored.item.rkey().to_text());
                    }
                }
            }
        }
        let entries: Vec<KeepIndexEntry> = by_object
            .into_iter()
            .map(|(object_id, (stored, _))| KeepIndexEntry::new(object_id, stored.item.rkey()))
            .collect();
        let plaintext = KeepIndexPayloadV1::encode(entries)?;
        let index_seq = state
            .index()
            .index_seq()
            .checked_add(1)
            .ok_or(KeepError::IndexSequence)?;
        let context = ObjectContext {
            vault_id: trust_pin.vault_id(),
            zone_id: ZoneId::Keep,
            epoch: verified.epoch(),
            object_id: KeepIndex::object_id(index_seq),
        };
        let references = upload_plaintext_index(
            adapter,
            &plaintext,
            index_dek,
            &context,
            crate::mime::DEFAULT_MIME_ATTEMPTS,
        )
        .await?;
        let index = KeepIndex::seal(
            trust_pin,
            &verified,
            signer,
            index_seq,
            current_epoch_key,
            index_dek,
            references,
        )?;
        let value = serde_json::to_value(&index)?;
        let cid = datamodel::record_cid(&value)?.to_string();
        adapter
            .apply_writes_at(
                Some(&revision),
                &[RecordWrite::Put {
                    collection: KEEP_INDEX_TYPE.to_string(),
                    rkey: SINGLETON_RKEY.to_string(),
                    value,
                }],
            )
            .await?;
        index_store
            .append(
                &StoredKeepIndex::from_parts(index.clone(), cid, trust_pin, &verified)?,
                &verified,
            )
            .await?;
        Ok(KeepRebuild {
            index,
            superseded: superseded
                .into_iter()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
        })
    }

    /// Decrypts and parses the singleton index entries.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::NotFound`] for a missing or unreachable blob,
    /// [`StorageError::ResourceLimit`] past the byte cap, a Keep verification or
    /// authentication error, or an adapter error.
    pub async fn list_objects<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &KeepTrustPin,
        state: &KeepState,
        key_source: &KeepKeySource<'_>,
        limits: &KeepLoadLimits,
    ) -> Result<Vec<KeepIndexEntry>, StorageError> {
        limits.validate()?;
        ensure_live_records(adapter, state.head_cid(), state.index_cid()).await?;
        let verified = state.verified_head(trust_pin)?;
        open_index(adapter, trust_pin, &verified, state, key_source, limits).await
    }

    /// Loads, verifies, decrypts, and parses one Keep object.
    ///
    /// When the decrypted index lists the item's record key, the indexed object
    /// ID must equal the signed item's object ID.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::NotFound`] for a missing record or blob,
    /// [`StorageError::RkeyMismatch`] for a relocated record,
    /// [`StorageError::CidMismatch`] or [`StorageError::SizeMismatch`] for bad
    /// blob bytes, a Keep verification or authentication error, and container
    /// errors for a bad frame.
    pub async fn load_object<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &KeepTrustPin,
        state: &KeepState,
        item_rkey: &str,
        key_source: &KeepKeySource<'_>,
        limits: &KeepLoadLimits,
    ) -> Result<KeepObject, StorageError> {
        limits.validate()?;
        ensure_live_records(adapter, state.head_cid(), state.index_cid()).await?;
        let verified = state.verified_head(trust_pin)?;
        let item = load_kitem(adapter, trust_pin, &verified, item_rkey, limits).await?;
        let entries = open_index(adapter, trust_pin, &verified, state, key_source, limits).await?;
        if let Some(entry) = entries
            .iter()
            .find(|entry| entry.rkey().to_text() == item_rkey)
            && entry.object_id() != item.object_id()
        {
            return Err(KeepError::IndexMismatch.into());
        }
        let chunks = load_blob_chunks(adapter, item.blobs(), limits).await?;
        let epoch_key = resolve_item_epoch(
            trust_pin,
            &verified,
            state.epoch_links(),
            key_source.epoch_key,
            item.epoch(),
        )?;
        let dek = item.open_verified(trust_pin, &verified, &epoch_key)?;
        let context = ObjectContext {
            vault_id: trust_pin.vault_id(),
            zone_id: ZoneId::Keep,
            epoch: item.epoch(),
            object_id: keytog_core::container::ObjectId::new(*item.object_id().as_bytes()),
        };
        let plaintext = open_object(&chunks, &dek, &context)?;
        let (header, content) = KeepPayloadHeader::decode(&plaintext)?;
        Ok(KeepObject {
            item,
            header,
            content: Zeroizing::new(content.to_vec()),
        })
    }

    /// Deletes every key record and the singleton index under a head-pinned
    /// revision CAS, then zeroizes the supplied keyring.
    ///
    /// The plan must match the complete pin, head CID, and index CID, and both
    /// key-record inventories are compared by record key and record CID under
    /// the captured revision. The `keepHead` record itself remains so a later
    /// read can prove the index is missing rather than empty. Other processes,
    /// replicas, devices, and a history-retaining PDS may keep copies; this
    /// operation destroys only the current vault inventory and the supplied
    /// in-memory keys.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] for an unchecked state or revision-less
    /// adapter, [`KeepError::ShredMismatch`] for inventory drift,
    /// [`StorageError::Conflict`] for a concurrent write,
    /// [`StorageError::ResourceLimit`] for an oversized deletion batch, or an
    /// adapter error.
    pub async fn shred<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &KeepTrustPin,
        state: &CheckedKeepState<'_>,
        plan: &KeepShredPlan,
        keyring: &mut keytog_core::keep::KeepKeyring,
    ) -> Result<(), StorageError> {
        if !plan.matches_pin(trust_pin)
            || plan.head_seq() != state.head().head_seq()
            || plan.head_cid() != state.head_cid()
            || plan.index_cid() != state.index_cid()
        {
            return Err(KeepError::ShredMismatch.into());
        }
        let revision = adapter.repo_revision().await?.ok_or(StorageError::Config(
            "Keep mutations require a revision-capable adapter",
        ))?;
        ensure_live_records(adapter, state.head_cid(), state.index_cid()).await?;
        let envelopes: Vec<Kenvelope> = load_records(
            adapter,
            trust_pin,
            &KeepLoadLimits::default(),
            KENVELOPE_TYPE,
            keytog_core::keep::MAX_KEEP_SHRED_RECORDS,
        )
        .await?;
        let epoch_links: Vec<KeepEpochLink> = load_records(
            adapter,
            trust_pin,
            &KeepLoadLimits::default(),
            KEEP_EPOCH_LINK_TYPE,
            keytog_core::keep::MAX_KEEP_SHRED_RECORDS,
        )
        .await?;

        // Bind both record key and record CID: a same-rkey substitution is a
        // different snapshot even though the key set is unchanged.
        let mut live_envelopes = BTreeSet::new();
        for envelope in &envelopes {
            live_envelopes.insert((envelope.rkey().to_text(), typed_record_cid(envelope)?));
        }
        let mut live_links = BTreeSet::new();
        for link in &epoch_links {
            live_links.insert((link.rkey().to_text(), typed_record_cid(link)?));
        }
        let planned_envelopes: BTreeSet<(String, String)> = plan
            .envelope_rkeys()
            .iter()
            .cloned()
            .zip(plan.envelope_cids().iter().cloned())
            .collect();
        let planned_links: BTreeSet<(String, String)> = plan
            .epoch_link_rkeys()
            .iter()
            .cloned()
            .zip(plan.epoch_link_cids().iter().cloned())
            .collect();
        if live_envelopes != planned_envelopes || live_links != planned_links {
            return Err(KeepError::ShredMismatch.into());
        }

        let mut writes = Vec::with_capacity(envelopes.len() + epoch_links.len() + 1);
        for envelope in &envelopes {
            writes.push(RecordWrite::Delete {
                collection: KENVELOPE_TYPE.to_string(),
                rkey: envelope.rkey().to_text(),
            });
        }
        for link in &epoch_links {
            writes.push(RecordWrite::Delete {
                collection: KEEP_EPOCH_LINK_TYPE.to_string(),
                rkey: link.rkey().to_text(),
            });
        }
        // The checked path always includes the singleton index.
        writes.push(RecordWrite::Delete {
            collection: KEEP_INDEX_TYPE.to_string(),
            rkey: SINGLETON_RKEY.to_string(),
        });
        if writes.len() > MAX_KEEP_SHRED_WRITES {
            return Err(StorageError::ResourceLimit);
        }
        adapter.apply_writes_at(Some(&revision), &writes).await?;

        // Every other Keep write is verified after the batch; a shred must be
        // too. A hostile or buggy adapter that drops the deletes would
        // otherwise leave the vault fully recoverable while the local keyring
        // is already destroyed.
        for envelope in &envelopes {
            if adapter
                .get_record(KENVELOPE_TYPE, &envelope.rkey().to_text())
                .await?
                .is_some()
            {
                return Err(KeepError::DeleteNotApplied.into());
            }
        }
        for link in &epoch_links {
            if adapter
                .get_record(KEEP_EPOCH_LINK_TYPE, &link.rkey().to_text())
                .await?
                .is_some()
            {
                return Err(KeepError::DeleteNotApplied.into());
            }
        }
        if adapter
            .get_record(KEEP_INDEX_TYPE, SINGLETON_RKEY)
            .await?
            .is_some()
        {
            return Err(KeepError::DeleteNotApplied.into());
        }

        keyring.shred();
        Ok(())
    }
}

fn at_uri(trust_pin: &KeepTrustPin, collection: &str, rkey: &str) -> String {
    format!("at://{}/{collection}/{rkey}", trust_pin.repository_did())
}

fn pin_for_head(trust_pin: &KeepTrustPin, head: &KeepHead) -> Result<KeepTrustPin, StorageError> {
    let pk = XWingPublicKey::try_from(head.pk_recovery().as_slice())
        .map_err(|_| KeepError::InvalidPublicKey)?;
    Ok(KeepTrustPin::new(
        trust_pin.repository_did(),
        trust_pin.vault_id(),
        &pk,
        trust_pin.principal_device_did_key(),
    )?)
}

fn chain_pins(
    trust_pin: &KeepTrustPin,
    chain: &[KeepHead],
) -> Result<Vec<KeepTrustPin>, StorageError> {
    chain
        .iter()
        .map(|head| pin_for_head(trust_pin, head))
        .collect()
}

/// Replays a contiguous head chain, accepting one recovery-key re-split
/// transition at a time.
///
/// The returned view borrows `pins`, so callers keep the derived pins alive for
/// as long as the view is used.
fn replay_chain<'a>(
    chain: &'a [KeepHead],
    pins: &'a [KeepTrustPin],
    limits: &KeepHistoryLimits,
) -> Result<VerifiedKeepHead<'a>, StorageError> {
    if chain.len() != pins.len() {
        return Err(StorageError::MalformedArchive);
    }
    let mut previous: Option<VerifiedKeepHead<'a>> = None;
    for (head, pin) in chain.iter().zip(pins) {
        let Some(verified) = &previous else {
            previous = Some(head.verified_with_limits(pin, limits)?);
            continue;
        };
        if head.head_seq() < verified.head_seq() {
            return Err(KeepError::HeadRollback.into());
        }
        if head.head_seq() == verified.head_seq() {
            if head.record_cid()? != verified.head().record_cid()? {
                return Err(KeepError::HeadEquivocation.into());
            }
            continue;
        }
        previous = Some(if head.pk_recovery() == verified.head().pk_recovery() {
            head.verified_successor_with_limits(pin, verified, limits)?
        } else {
            head.verified_resplit_successor_with_limits(pin, verified, limits)?
        });
    }
    previous.ok_or(StorageError::NotFound)
}

fn verified_chain<'a>(
    chain: &'a [KeepHead],
    pins: &'a [KeepTrustPin],
    trust_pin: &'a KeepTrustPin,
    limits: &KeepHistoryLimits,
) -> Result<VerifiedKeepHead<'a>, StorageError> {
    let verified = replay_chain(chain, pins, limits)?;
    // The caller's pin is the current trust root. A local chain may retain
    // older recovery keys, but its tip must name the pin the caller supplied.
    if verified.head().pk_recovery().as_slice() != trust_pin.pk_recovery_bytes() {
        return Err(KeepError::RecoveryKeyMismatch.into());
    }
    Ok(match epoch_start_seq(chain) {
        Some(start) => verified.with_epoch_start(start),
        None => verified,
    })
}

/// Returns the head sequence that introduced the tip's epoch, when the retained
/// chain contains the transition.
///
/// A chain that starts inside the current epoch proves nothing about when it
/// began, so the window stays unknown rather than guessing a permissive one.
fn epoch_start_seq(chain: &[KeepHead]) -> Option<u64> {
    let epoch = chain.last()?.epoch();
    let mut previous_epoch = None;
    for head in chain {
        if head.epoch() == epoch {
            return previous_epoch
                .filter(|previous| *previous < epoch)
                .map(|_| head.head_seq());
        }
        previous_epoch = Some(head.epoch());
    }
    None
}

fn build_chain(
    local: &[StoredKeepHead],
    remote: &KeepHead,
    remote_cid: &str,
    trust_pin: &KeepTrustPin,
    limits: &KeepLoadLimits,
) -> Result<Vec<KeepHead>, StorageError> {
    if local.is_empty() {
        // With no local baseline the remote head must verify statically.
        remote.verified_with_limits(trust_pin, &limits.history_limits())?;
        return Ok(vec![remote.clone()]);
    }
    let local_heads: Vec<KeepHead> = local.iter().map(|stored| stored.head().clone()).collect();
    let tail = local.last().ok_or(StorageError::NotFound)?;
    let remote_seq = remote.head_seq();
    let tail_seq = tail.head().head_seq();
    if remote_seq < tail_seq {
        return Err(KeepError::HeadRollback.into());
    }
    if remote_seq == tail_seq {
        if remote_cid != tail.head().record_cid()?.to_string() {
            return Err(KeepError::HeadEquivocation.into());
        }
        return Ok(local_heads);
    }
    if tail_seq.checked_add(1) == Some(remote_seq) {
        {
            // Bind the successor proof before the chain is moved. A checkpoint
            // that predates a re-split still verifies under its own derived pin.
            let pins = chain_pins(trust_pin, &local_heads)?;
            let tail_verified = replay_chain(&local_heads, &pins, &limits.history_limits())?;
            let next_pin = pin_for_head(trust_pin, remote)?;
            if remote.pk_recovery() == tail_verified.head().pk_recovery() {
                remote.verified_successor_with_limits(
                    &next_pin,
                    &tail_verified,
                    &limits.history_limits(),
                )?;
            } else {
                remote.verified_resplit_successor_with_limits(
                    &next_pin,
                    &tail_verified,
                    &limits.history_limits(),
                )?;
            }
        }
        let mut chain = local_heads;
        chain.push(remote.clone());
        return Ok(chain);
    }
    // A gap is only trustworthy when the pinned principal signed the head; a
    // later-added signer needs a contiguous local chain.
    remote.verified_with_limits(trust_pin, &limits.history_limits())?;
    Ok(vec![remote.clone()])
}

async fn ensure_live_records(
    adapter: &impl StorageAdapter,
    head_cid: &str,
    index_cid: &str,
) -> Result<(), StorageError> {
    let head = adapter
        .get_record(KEEP_HEAD_TYPE, SINGLETON_RKEY)
        .await?
        .ok_or(StorageError::NotFound)?;
    if head.cid != head_cid {
        return Err(StorageError::Conflict);
    }
    let index = adapter
        .get_record(KEEP_INDEX_TYPE, SINGLETON_RKEY)
        .await?
        .ok_or(StorageError::NotFound)?;
    if index.cid != index_cid {
        return Err(StorageError::Conflict);
    }
    Ok(())
}

fn update_writes(
    update: KeepUpdate<'_>,
    verified: &VerifiedKeepHead<'_>,
) -> Result<Vec<RecordWrite>, StorageError> {
    let mut writes = Vec::with_capacity(update.envelopes.len() + update.epoch_links.len() + 1);
    for envelope in update.envelopes {
        envelope.verify(verified.trust_pin(), verified)?;
        writes.push(RecordWrite::Create {
            collection: KENVELOPE_TYPE.to_string(),
            rkey: envelope.rkey().to_text(),
            value: serde_json::to_value(envelope)?,
        });
    }
    for link in update.epoch_links {
        link.verify(verified.trust_pin(), verified)?;
        writes.push(RecordWrite::Create {
            collection: KEEP_EPOCH_LINK_TYPE.to_string(),
            rkey: link.rkey().to_text(),
            value: serde_json::to_value(link)?,
        });
    }
    if writes.len() >= MAX_KEEP_UPDATE_RECORDS {
        return Err(StorageError::ResourceLimit);
    }
    writes.push(RecordWrite::Put {
        collection: KEEP_HEAD_TYPE.to_string(),
        rkey: SINGLETON_RKEY.to_string(),
        value: serde_json::to_value(update.head)?,
    });
    Ok(writes)
}

fn typed_record_cid<T: serde::Serialize>(record: &T) -> Result<String, StorageError> {
    let value = serde_json::to_value(record)?;
    Ok(datamodel::record_cid(&value)?.to_string())
}

/// Collects `(rkey, record CID)` pairs so two inventories compare by identity
/// and content, not by vector order.
fn typed_record_set<T>(records: &[T]) -> Result<BTreeSet<(String, String)>, StorageError>
where
    T: serde::Serialize + KeepRecordKey,
{
    let mut set = BTreeSet::new();
    for record in records {
        set.insert((record.keep_record_rkey(), typed_record_cid(record)?));
    }
    Ok(set)
}

/// A Keep record that carries its own record key.
trait KeepRecordKey {
    fn keep_record_rkey(&self) -> String;
}

impl KeepRecordKey for Kenvelope {
    fn keep_record_rkey(&self) -> String {
        self.rkey().to_text()
    }
}

/// Counts records in one collection, failing closed on a cursor cycle.
async fn count_records(
    adapter: &impl StorageAdapter,
    collection: &str,
    max: usize,
) -> Result<usize, StorageError> {
    let mut count = 0usize;
    let mut cursor: Option<String> = None;
    let mut seen_cursors = BTreeSet::new();
    loop {
        let page = adapter
            .list_records(collection, cursor.as_deref(), 50)
            .await?;
        if page.records.is_empty() {
            if page.cursor.is_some() {
                return Err(StorageError::MalformedArchive);
            }
            break;
        }
        count = count.saturating_add(page.records.len());
        if count > max {
            return Err(StorageError::ResourceLimit);
        }
        match page.cursor {
            Some(next) => {
                if !seen_cursors.insert(next.clone()) {
                    return Err(StorageError::MalformedArchive);
                }
                cursor = Some(next);
            }
            None => break,
        }
    }
    Ok(count)
}

async fn load_head_record(
    adapter: &impl StorageAdapter,
    trust_pin: &KeepTrustPin,
    limits: &KeepLoadLimits,
) -> Result<Option<(KeepHead, String)>, StorageError> {
    let Some(record) = adapter.get_record(KEEP_HEAD_TYPE, SINGLETON_RKEY).await? else {
        return Ok(None);
    };
    let encoded = datamodel::drisl_bytes(&record.value)?;
    if encoded.len() > limits.max_head_bytes {
        return Err(StorageError::ResourceLimit);
    }
    let head: KeepHead = parse_keep_record(
        &record,
        KEEP_HEAD_TYPE,
        Some(SINGLETON_RKEY),
        false,
        trust_pin,
        limits,
    )?;
    if head.devices().len() > limits.max_devices {
        return Err(StorageError::ResourceLimit);
    }
    let computed = head.record_cid()?.to_string();
    if computed != record.cid {
        return Err(StorageError::CidMismatch);
    }
    Ok(Some((head, computed)))
}

async fn load_records<T: DeserializeOwned>(
    adapter: &impl StorageAdapter,
    trust_pin: &KeepTrustPin,
    limits: &KeepLoadLimits,
    collection: &str,
    max: usize,
) -> Result<Vec<T>, StorageError> {
    let mut records = Vec::new();
    let mut cursor: Option<String> = None;
    let mut seen_cursors = BTreeSet::new();
    loop {
        let page = adapter
            .list_records(collection, cursor.as_deref(), limits.page_size)
            .await?;
        if page.records.is_empty() {
            if page.cursor.is_some() {
                return Err(StorageError::MalformedArchive);
            }
            break;
        }
        for record in page.records {
            if records.len() >= max {
                return Err(StorageError::ResourceLimit);
            }
            records.push(parse_keep_record(
                &record, collection, None, true, trust_pin, limits,
            )?);
        }
        match page.cursor {
            Some(next) => {
                if !seen_cursors.insert(next.clone()) {
                    return Err(StorageError::MalformedArchive);
                }
                cursor = Some(next);
            }
            None => break,
        }
    }
    Ok(records)
}

fn parse_keep_record<T: DeserializeOwned>(
    record: &StoredRecord,
    expected_collection: &str,
    expected_rkey: Option<&str>,
    check_value_rkey: bool,
    trust_pin: &KeepTrustPin,
    limits: &KeepLoadLimits,
) -> Result<T, StorageError> {
    let (collection, rkey) = parse_at_uri(&record.uri, trust_pin.repository_did())?;
    if collection != expected_collection {
        return Err(StorageError::InvalidPath);
    }
    if expected_rkey.is_some_and(|expected| rkey.as_str() != expected) {
        return Err(StorageError::InvalidPath);
    }
    if check_value_rkey {
        let value_rkey = record
            .value
            .get("rkey")
            .and_then(Value::as_str)
            .ok_or(StorageError::InvalidRecord)?;
        if value_rkey != rkey.as_str() {
            return Err(StorageError::RkeyMismatch);
        }
    }
    check_record_limits(
        &record.value,
        limits.max_record_depth,
        limits.max_record_nodes,
    )?;
    let encoded = datamodel::drisl_bytes(&record.value)?;
    if encoded.len() > limits.max_record_bytes {
        return Err(StorageError::ResourceLimit);
    }
    let computed = datamodel::record_cid(&record.value)?.to_string();
    if computed != record.cid {
        return Err(StorageError::CidMismatch);
    }
    let zone = record.value.get("zone").and_then(Value::as_str);
    if zone.is_some_and(|zone| zone != KEEP_ZONE) {
        return Err(StorageError::InvalidRecord);
    }
    serde_json::from_value(record.value.clone()).map_err(StorageError::Json)
}

async fn verify_blobs(
    adapter: &impl StorageAdapter,
    blobs: &[keytog_core::wire::BlobRef],
) -> Result<(), StorageError> {
    for blob in blobs {
        let bytes = adapter.get_blob(&blob.cid).await?;
        crate::mime::verify_blob_bytes(blob, &bytes, Some(KEEP_BLOB_LEN))?;
        if blob.mime_type != crate::mime::GENERIC_MIME {
            return Err(StorageError::MimeNotGeneric);
        }
    }
    Ok(())
}

async fn load_blob_chunks(
    adapter: &impl StorageAdapter,
    blobs: &[keytog_core::wire::BlobRef],
    limits: &KeepLoadLimits,
) -> Result<Vec<Vec<u8>>, StorageError> {
    let mut total = 0usize;
    let mut chunks = Vec::with_capacity(blobs.len());
    for blob in blobs {
        let size = usize::try_from(blob.size).map_err(|_| StorageError::ResourceLimit)?;
        total = total.saturating_add(size);
        if total > limits.max_object_bytes {
            return Err(StorageError::ResourceLimit);
        }
        let bytes = adapter.get_blob(&blob.cid).await?;
        crate::mime::verify_blob_bytes(blob, &bytes, Some(KEEP_BLOB_LEN))?;
        chunks.push(bytes);
    }
    Ok(chunks)
}

fn resolve_item_epoch(
    trust_pin: &KeepTrustPin,
    head: &VerifiedKeepHead<'_>,
    epoch_links: &[KeepEpochLink],
    current_key: &EpochKey,
    target_epoch: u64,
) -> Result<EpochKey, StorageError> {
    if target_epoch == head.epoch() {
        if current_key.epoch() != head.epoch() {
            return Err(KeepError::EpochMismatch.into());
        }
        if current_key.is_zero() {
            return Err(KeepError::InsecureKeyMaterial.into());
        }
        return Ok(EpochKey::from_bytes(
            target_epoch,
            *current_key.expose_secret(),
        ));
    }
    resolve_epoch(trust_pin, head, epoch_links, current_key, target_epoch)
        .map_err(StorageError::Keep)
}

async fn load_kitem(
    adapter: &impl StorageAdapter,
    trust_pin: &KeepTrustPin,
    head: &VerifiedKeepHead<'_>,
    item_rkey: &str,
    limits: &KeepLoadLimits,
) -> Result<Kitem, StorageError> {
    let record = adapter
        .get_record(KITEM_TYPE, item_rkey)
        .await?
        .ok_or(StorageError::NotFound)?;
    let item: Kitem = parse_keep_record(
        &record,
        KITEM_TYPE,
        Some(item_rkey),
        true,
        trust_pin,
        limits,
    )?;
    item.verify(trust_pin, head)?;
    Ok(item)
}

async fn list_verified_items(
    adapter: &impl StorageAdapter,
    trust_pin: &KeepTrustPin,
    head: &VerifiedKeepHead<'_>,
    limits: &KeepLoadLimits,
) -> Result<Vec<StoredKitem>, StorageError> {
    let mut items = Vec::new();
    let mut cursor: Option<String> = None;
    let mut seen_cursors = BTreeSet::new();
    loop {
        let page = adapter
            .list_records(KITEM_TYPE, cursor.as_deref(), limits.page_size)
            .await?;
        if page.records.is_empty() {
            if page.cursor.is_some() {
                return Err(StorageError::MalformedArchive);
            }
            break;
        }
        for record in page.records {
            if items.len() >= limits.max_objects {
                return Err(StorageError::ResourceLimit);
            }
            let item: Kitem =
                parse_keep_record(&record, KITEM_TYPE, None, true, trust_pin, limits)?;
            item.verify(trust_pin, head)?;
            items.push(StoredKitem {
                item,
                cid: record.cid,
            });
        }
        match page.cursor {
            Some(next) => {
                if !seen_cursors.insert(next.clone()) {
                    return Err(StorageError::MalformedArchive);
                }
                cursor = Some(next);
            }
            None => break,
        }
    }
    Ok(items)
}

struct StoredKitem {
    item: Kitem,
    #[allow(dead_code)]
    cid: String,
}

async fn open_index(
    adapter: &impl StorageAdapter,
    trust_pin: &KeepTrustPin,
    head: &VerifiedKeepHead<'_>,
    state: &KeepState,
    key_source: &KeepKeySource<'_>,
    limits: &KeepLoadLimits,
) -> Result<Vec<KeepIndexEntry>, StorageError> {
    let index = state.index();
    let epoch_key = resolve_item_epoch(
        trust_pin,
        head,
        state.epoch_links(),
        key_source.epoch_key,
        index.epoch(),
    )?;
    let dek = index.open_verified(trust_pin, head, &epoch_key)?;
    let chunks = load_blob_chunks(adapter, index.blobs(), limits).await?;
    let context = ObjectContext {
        vault_id: trust_pin.vault_id(),
        zone_id: ZoneId::Keep,
        epoch: index.epoch(),
        object_id: KeepIndex::object_id(index.index_seq()),
    };
    let plaintext = open_object(&chunks, &dek, &context)?;
    KeepIndexPayloadV1::decode(plaintext.as_slice()).map_err(|error| error.into())
}

async fn upload_plaintext_index(
    adapter: &impl StorageAdapter,
    plaintext: &[u8],
    dek: &ObjectDek,
    context: &ObjectContext,
    attempts: usize,
) -> Result<Vec<keytog_core::wire::BlobRef>, StorageError> {
    crate::mime::store_object_with_fixed_mime_attempts(
        adapter,
        || {
            let sealed = keytog_core::container::seal_object(plaintext, dek, context)?;
            Ok(sealed.into_chunks())
        },
        attempts,
    )
    .await
}
