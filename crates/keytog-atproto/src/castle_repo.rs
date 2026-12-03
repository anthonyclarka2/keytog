//! I/O-to-pure adapter for loading and updating a Castle.
//!
//! [`CastleRepository`] validates AT-URIs, signed rkeys, record CIDs, and
//! configured limits before converting records to core types. The repository
//! DID, vault ID, and TAK key come only from the caller-supplied
//! [`TownTrustPin`]. Head changes are staged records followed by one
//! compare-and-swap head write; the head is the commit point.

use std::collections::BTreeSet;
use std::fmt;

use async_trait::async_trait;
use keytog_core::castle::{
    CASTLE_BLOB_LEN, CASTLE_EPOCH_LINK_TYPE, CASTLE_HEAD_TYPE, CENVELOPE_TYPE, CITEM_TYPE,
    CastleAuditReport, CastleAuditor, CastleCheckpointStatus, CastleEpochLink, CastleError,
    CastleHead, CastleHistoryLimits, CastleId, CastlePayloadHeader, Cenvelope, Citem,
    DEVICE_ENVELOPE_TYPE, DeviceEnvelope, GRANT_TYPE, Grant, PUK_ROTATION_TYPE, Puk, PukRotation,
    SINGLETON_RKEY, resolve_epoch,
};
use keytog_core::container::{ContainerError, ObjectContext, ObjectId, ZoneId, open_object};
use keytog_core::datamodel;
use keytog_core::keys::{EpochKey, ObjectDek};
use keytog_core::publication::{
    AuthorizationCheckResult, AuthorizationSnapshot, EvidenceItem, PreparedPublication,
};
use keytog_core::town::TownTrustPin;
use serde::de::DeserializeOwned;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::castle_checkpoint::{CastleHeadStore, StoredCastleHead};
use crate::publication_outbox::AuthorizationEvaluator;
use crate::storage::{
    RecordRef, RecordWrite, StorageAdapter, StorageError, StoredRecord, check_record_limits,
    validate_limit,
};

/// Required bounds for a Castle load.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CastleLoadLimits {
    /// Records requested per page, `1..=100`.
    pub page_size: u8,
    /// Maximum serialized head bytes.
    pub max_head_bytes: usize,
    /// Maximum retained member history entries.
    pub max_members: usize,
    /// Maximum retained device history entries.
    pub max_devices: usize,
    /// Maximum cenvelope and device-envelope records to scan.
    pub max_envelopes: usize,
    /// Maximum PUK rotation records.
    pub max_puk_rotations: usize,
    /// Maximum Castle epoch-link records.
    pub max_epoch_links: usize,
    /// Maximum grant records.
    pub max_grants: usize,
    /// Maximum citem records.
    pub max_items: usize,
    /// Maximum JSON bytes in one Castle record.
    pub max_record_bytes: usize,
    /// Maximum total object bytes for one citem.
    pub max_object_bytes: usize,
    /// Maximum JSON depth of any record.
    pub max_record_depth: usize,
    /// Maximum JSON node count of any record.
    pub max_record_nodes: usize,
}

impl Default for CastleLoadLimits {
    fn default() -> Self {
        Self {
            page_size: 50,
            max_head_bytes: 4 * 1024 * 1024,
            max_members: 256,
            max_devices: 1024,
            max_envelopes: 2048,
            max_puk_rotations: 1024,
            max_epoch_links: 256,
            max_grants: 1024,
            max_items: 1024,
            max_record_bytes: 4 * 1024 * 1024,
            max_object_bytes: 64 * 1024 * 1024,
            max_record_depth: 32,
            max_record_nodes: 100_000,
        }
    }
}

impl CastleLoadLimits {
    /// Checks every cap.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] for a zero cap or an invalid page size.
    pub fn validate(&self) -> Result<(), StorageError> {
        validate_limit(self.page_size)?;
        if self.max_head_bytes == 0
            || self.max_members == 0
            || self.max_devices == 0
            || self.max_envelopes == 0
            || self.max_puk_rotations == 0
            || self.max_epoch_links == 0
            || self.max_grants == 0
            || self.max_items == 0
            || self.max_record_bytes == 0
            || self.max_object_bytes == 0
            || self.max_record_depth == 0
            || self.max_record_nodes == 0
        {
            return Err(StorageError::Config("Castle limits must be positive"));
        }
        Ok(())
    }
}

/// A validated Castle head and the records loaded for it.
#[derive(Clone, Debug)]
pub struct CastleState {
    head: CastleHead,
    head_cid: String,
    checkpoint: CastleCheckpointStatus,
    rollback_checked: bool,
    cenvelopes: Vec<Cenvelope>,
    device_envelopes: Vec<DeviceEnvelope>,
    rotations: Vec<PukRotation>,
    epoch_links: Vec<CastleEpochLink>,
    grants: Vec<Grant>,
}

impl CastleState {
    /// Returns the verified head.
    #[must_use]
    pub fn head(&self) -> &CastleHead {
        &self.head
    }

    /// Returns the head's record CID.
    #[must_use]
    pub fn head_cid(&self) -> &str {
        &self.head_cid
    }

    /// Returns the checkpoint relation.
    #[must_use]
    pub const fn checkpoint(&self) -> CastleCheckpointStatus {
        self.checkpoint
    }

    /// Returns whether continuity back to the checkpoint is proven.
    #[must_use]
    pub const fn rollback_checked(&self) -> bool {
        self.rollback_checked
    }

    /// Returns the current-epoch cenvelopes.
    #[must_use]
    pub fn cenvelopes(&self) -> &[Cenvelope] {
        &self.cenvelopes
    }

    /// Returns the loaded device envelopes.
    #[must_use]
    pub fn device_envelopes(&self) -> &[DeviceEnvelope] {
        &self.device_envelopes
    }

    /// Returns the loaded PUK rotations.
    #[must_use]
    pub fn rotations(&self) -> &[PukRotation] {
        &self.rotations
    }

    /// Returns the loaded epoch links.
    #[must_use]
    pub fn epoch_links(&self) -> &[CastleEpochLink] {
        &self.epoch_links
    }

    /// Returns the loaded grants.
    #[must_use]
    pub fn grants(&self) -> &[Grant] {
        &self.grants
    }
}

impl CastleState {
    /// Requires proven continuity back to the local checkpoint.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] when the state is unchecked.
    pub fn require_checked(&self) -> Result<CheckedCastleState<'_>, StorageError> {
        if self.rollback_checked {
            Ok(CheckedCastleState { state: self })
        } else {
            Err(StorageError::Config(
                "Castle mutations require a checked state",
            ))
        }
    }
}

/// A Castle state that proved continuity back to the local checkpoint.
///
/// Mutation APIs take this type instead of a boolean, so an unchecked state
/// cannot reach a head, item, or grant write.
#[derive(Clone, Copy, Debug)]
pub struct CheckedCastleState<'a> {
    state: &'a CastleState,
}

impl<'a> CheckedCastleState<'a> {
    /// Returns the underlying state.
    #[must_use]
    pub const fn state(&self) -> &'a CastleState {
        self.state
    }

    /// Returns the verified head.
    #[must_use]
    pub fn head(&self) -> &'a CastleHead {
        self.state.head()
    }

    /// Returns the head's record CID.
    #[must_use]
    pub fn head_cid(&self) -> &'a str {
        self.state.head_cid()
    }

    /// Returns the checkpoint relation.
    #[must_use]
    pub const fn checkpoint(&self) -> CastleCheckpointStatus {
        self.state.checkpoint()
    }
}

/// Staged successor records for one head update.
#[derive(Clone, Copy, Debug)]
pub struct CastleUpdate<'a> {
    /// The TAK-signed successor head.
    pub head: &'a CastleHead,
    /// New current-epoch envelopes.
    pub cenvelopes: &'a [Cenvelope],
    /// New device envelopes.
    pub device_envelopes: &'a [DeviceEnvelope],
    /// New PUK rotations.
    pub rotations: &'a [PukRotation],
    /// New epoch links.
    pub epoch_links: &'a [CastleEpochLink],
}

/// Keys the caller holds for opening one Castle object.
#[derive(Clone, Copy, Debug)]
pub struct CastleKeySource<'a> {
    /// The current Castle epoch key.
    pub epoch_key: &'a EpochKey,
    /// The caller's Castle member identifier.
    pub member_id: CastleId,
    /// The caller's member PUK.
    pub puk: &'a Puk,
}

/// A loaded citem and its record CID.
#[derive(Clone, Debug)]
pub struct StoredCitem {
    item: Citem,
    cid: String,
}

impl StoredCitem {
    /// Returns the citem.
    #[must_use]
    pub fn item(&self) -> &Citem {
        &self.item
    }

    /// Returns the record CID.
    #[must_use]
    pub fn cid(&self) -> &str {
        &self.cid
    }
}

/// An opened Castle object.
pub struct CastleObject {
    item: Citem,
    header: CastlePayloadHeader,
    content: Zeroizing<Vec<u8>>,
}

impl CastleObject {
    /// Returns the citem that names the object.
    #[must_use]
    pub fn item(&self) -> &Citem {
        &self.item
    }

    /// Returns the decrypted logical header.
    #[must_use]
    pub fn header(&self) -> &CastlePayloadHeader {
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

impl fmt::Debug for CastleObject {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CastleObject")
            .field("item", &self.item)
            .field("header", &self.header)
            .field("content", &"[REDACTED]")
            .finish()
    }
}

/// Reads and writes Castle records through a [`StorageAdapter`].
#[derive(Debug)]
pub struct CastleRepository;

impl CastleRepository {
    /// Writes the initial envelopes and rotations, then creates the head and
    /// appends it to the local checkpoint.
    ///
    /// A failure before head creation leaves no visible Castle. A checkpoint
    /// failure after creation returns an error while the head remains visible;
    /// a later load can establish the baseline.
    ///
    /// Initialization is not idempotent. A partial failure may leave staged
    /// envelopes, and retrying against the same store can return
    /// [`StorageError::AlreadyExists`]. Recover by loading the visible head or
    /// by using a fresh store; the head is the only commit point.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Castle`] for an invalid head or record,
    /// [`StorageError::ResourceLimit`] when a configured cap is exceeded, and
    /// adapter/checkpoint errors.
    pub async fn initialize<A, H>(
        adapter: &A,
        trust_pin: &TownTrustPin,
        head_store: &H,
        head: &CastleHead,
        cenvelopes: &[Cenvelope],
        device_envelopes: &[DeviceEnvelope],
        rotations: &[PukRotation],
    ) -> Result<(), StorageError>
    where
        A: StorageAdapter,
        H: CastleHeadStore + ?Sized,
    {
        let head_verified = head.verified(trust_pin)?;
        for rotation in rotations {
            rotation.verify(trust_pin, &head_verified)?;
        }
        for envelope in device_envelopes {
            envelope.verify(trust_pin, &head_verified)?;
        }
        for envelope in cenvelopes {
            envelope.verify(trust_pin, &head_verified)?;
        }
        CastleAuditor::audit(
            trust_pin,
            &head_verified,
            None,
            cenvelopes,
            device_envelopes,
            rotations,
            &[],
        )?
        .require_clean()?;

        for rotation in rotations {
            create_castle_record(
                adapter,
                PUK_ROTATION_TYPE,
                rotation.rkey().to_text(),
                rotation,
            )
            .await?;
        }
        for envelope in device_envelopes {
            create_castle_record(
                adapter,
                DEVICE_ENVELOPE_TYPE,
                envelope.rkey().to_text(),
                envelope,
            )
            .await?;
        }
        for envelope in cenvelopes {
            create_castle_record(adapter, CENVELOPE_TYPE, envelope.rkey().to_text(), envelope)
                .await?;
        }
        adapter
            .create_record(
                CASTLE_HEAD_TYPE,
                SINGLETON_RKEY,
                &serde_json::to_value(head)?,
            )
            .await?;
        head_store
            .append(&StoredCastleHead::new(head.clone(), trust_pin)?)
            .await
    }

    /// Loads and verifies the singleton head, if present.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::ResourceLimit`] when a cap is exceeded,
    /// [`StorageError::CidMismatch`] or [`StorageError::InvalidPath`] for a
    /// malformed or relocated record, and [`StorageError::Castle`] for a
    /// signature or shape failure.
    pub async fn load_head<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &TownTrustPin,
        limits: &CastleLoadLimits,
    ) -> Result<Option<CastleHead>, StorageError> {
        limits.validate()?;
        let Some(record) = adapter.get_record(CASTLE_HEAD_TYPE, SINGLETON_RKEY).await? else {
            return Ok(None);
        };
        let head: CastleHead = parse_castle_record(
            adapter,
            &record,
            CASTLE_HEAD_TYPE,
            Some(SINGLETON_RKEY),
            false,
            trust_pin,
            limits,
        )?;
        if head.members().len() > limits.max_members || head.devices().len() > limits.max_devices {
            return Err(StorageError::ResourceLimit);
        }
        if datamodel::drisl_bytes(&record.value)?.len() > limits.max_head_bytes {
            return Err(StorageError::ResourceLimit);
        }
        head.verify_with_limits(
            trust_pin,
            &CastleHistoryLimits::new(limits.max_members, limits.max_devices),
        )
        .map_err(StorageError::Castle)?;
        Ok(Some(head))
    }

    /// Loads the head, its current records, and the local checkpoint relation.
    ///
    /// A clean head exactly one sequence newer than the checkpoint is appended
    /// and fsynced before `rollback_checked = true` is returned. A gap is valid
    /// but unchecked and does not advance the checkpoint. A first clean head is
    /// baselined and returned unchecked.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::NotFound`] when no head exists,
    /// [`StorageError::ResourceLimit`] when a cap is exceeded,
    /// [`StorageError::Castle`] for an invalid record, a broken chain, or an
    /// unclean audit, and adapter/checkpoint errors.
    pub async fn load_state<A, H>(
        adapter: &A,
        trust_pin: &TownTrustPin,
        head_store: &H,
        limits: &CastleLoadLimits,
    ) -> Result<CastleState, StorageError>
    where
        A: StorageAdapter,
        H: CastleHeadStore + ?Sized,
    {
        limits.validate()?;
        let head = Self::load_head(adapter, trust_pin, limits)
            .await?
            .ok_or(StorageError::NotFound)?;
        let head_cid = head.record_cid()?.to_string();
        let head_verified = head.verified(trust_pin)?;
        let checkpoint = head_store.latest(trust_pin.vault_id_text()).await?;
        let checkpoint_verified = match &checkpoint {
            Some(stored) => Some(stored.head().verified(trust_pin)?),
            None => None,
        };

        let cenvelopes: Vec<Cenvelope> = Self::load_records(
            adapter,
            trust_pin,
            limits,
            CENVELOPE_TYPE,
            limits.max_envelopes,
        )
        .await?;
        let device_envelopes: Vec<DeviceEnvelope> = Self::load_records(
            adapter,
            trust_pin,
            limits,
            DEVICE_ENVELOPE_TYPE,
            limits.max_envelopes,
        )
        .await?;
        let rotations: Vec<PukRotation> = Self::load_records(
            adapter,
            trust_pin,
            limits,
            PUK_ROTATION_TYPE,
            limits.max_puk_rotations,
        )
        .await?;
        let epoch_links: Vec<CastleEpochLink> = Self::load_records(
            adapter,
            trust_pin,
            limits,
            CASTLE_EPOCH_LINK_TYPE,
            limits.max_epoch_links,
        )
        .await?;
        let grants: Vec<Grant> =
            Self::load_records(adapter, trust_pin, limits, GRANT_TYPE, limits.max_grants).await?;

        for envelope in &cenvelopes {
            envelope.verify(trust_pin, &head_verified)?;
        }
        for envelope in &device_envelopes {
            envelope.verify(trust_pin, &head_verified)?;
        }
        for rotation in &rotations {
            rotation.verify(trust_pin, &head_verified)?;
        }
        for link in &epoch_links {
            link.verify(trust_pin, &head_verified)?;
        }

        let report: CastleAuditReport = CastleAuditor::audit(
            trust_pin,
            &head_verified,
            checkpoint_verified.as_ref(),
            &cenvelopes,
            &device_envelopes,
            &rotations,
            &epoch_links,
        )?
        .require_clean()?;
        let checkpoint_status = report.checkpoint();
        let rollback_checked = report.rollback_checked();
        let stored = StoredCastleHead::new(head.clone(), trust_pin)?;
        match checkpoint_status {
            CastleCheckpointStatus::NoCheckpoint => {
                head_store.append(&stored).await?;
            }
            CastleCheckpointStatus::DirectSuccessor => {
                head_store.append(&stored).await?;
            }
            CastleCheckpointStatus::Current => {}
            CastleCheckpointStatus::Gap => {}
            _ => {}
        }

        Ok(CastleState {
            head,
            head_cid,
            checkpoint: checkpoint_status,
            rollback_checked,
            cenvelopes,
            device_envelopes,
            rotations,
            epoch_links,
            grants,
        })
    }

    /// Writes staged successor records, then compare-and-swap commits the head
    /// and appends it to the checkpoint.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] when `old_state` is unchecked,
    /// [`StorageError::Castle`] for an invalid successor, [`StorageError::Conflict`]
    /// for a stale head CAS, and adapter/checkpoint errors.
    pub async fn update_head<A, H>(
        adapter: &A,
        trust_pin: &TownTrustPin,
        head_store: &H,
        old_state: &CheckedCastleState<'_>,
        update: CastleUpdate<'_>,
    ) -> Result<(), StorageError>
    where
        A: StorageAdapter,
        H: CastleHeadStore + ?Sized,
    {
        let old_head = old_state.head().verified(trust_pin)?;
        let new_verified = update.head.verified(trust_pin)?;
        new_verified.check_successor(&old_head)?;
        for rotation in update.rotations {
            rotation.verify(trust_pin, &new_verified)?;
        }
        for envelope in update.device_envelopes {
            envelope.verify(trust_pin, &new_verified)?;
        }
        for envelope in update.cenvelopes {
            envelope.verify(trust_pin, &new_verified)?;
        }
        for link in update.epoch_links {
            link.verify(trust_pin, &new_verified)?;
        }

        // Audit the post-commit record set before writing anything. Old
        // records remain valid across most transitions; new records replace
        // any same-rkey entry. This catches a staged set that would commit a
        // head without current-epoch coverage.
        let old = old_state.state();
        let mut cenvelopes = old.cenvelopes().to_vec();
        for envelope in update.cenvelopes {
            cenvelopes.retain(|existing| existing.rkey() != envelope.rkey());
            cenvelopes.push(envelope.clone());
        }
        let mut device_envelopes = old.device_envelopes().to_vec();
        for envelope in update.device_envelopes {
            device_envelopes.retain(|existing| existing.rkey() != envelope.rkey());
            device_envelopes.push(envelope.clone());
        }
        let mut rotations = old.rotations().to_vec();
        for rotation in update.rotations {
            rotations.retain(|existing| existing.rkey() != rotation.rkey());
            rotations.push(rotation.clone());
        }
        let mut epoch_links = old.epoch_links().to_vec();
        for link in update.epoch_links {
            epoch_links.retain(|existing| existing.rkey() != link.rkey());
            epoch_links.push(link.clone());
        }
        CastleAuditor::audit(
            trust_pin,
            &new_verified,
            None,
            &cenvelopes,
            &device_envelopes,
            &rotations,
            &epoch_links,
        )?
        .require_clean()?;

        for rotation in update.rotations {
            create_castle_record(
                adapter,
                PUK_ROTATION_TYPE,
                rotation.rkey().to_text(),
                rotation,
            )
            .await?;
        }
        for envelope in update.device_envelopes {
            create_castle_record(
                adapter,
                DEVICE_ENVELOPE_TYPE,
                envelope.rkey().to_text(),
                envelope,
            )
            .await?;
        }
        for link in update.epoch_links {
            create_castle_record(adapter, CASTLE_EPOCH_LINK_TYPE, link.rkey().to_text(), link)
                .await?;
        }
        for envelope in update.cenvelopes {
            create_castle_record(adapter, CENVELOPE_TYPE, envelope.rkey().to_text(), envelope)
                .await?;
        }
        adapter
            .put_record(
                CASTLE_HEAD_TYPE,
                SINGLETON_RKEY,
                &serde_json::to_value(update.head)?,
                Some(old_state.head_cid()),
            )
            .await?;
        head_store
            .append(&StoredCastleHead::new(update.head.clone(), trust_pin)?)
            .await
    }

    /// Verifies and creates a citem.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] for an unchecked state,
    /// [`StorageError::Castle`] for an invalid item, and adapter errors.
    pub async fn append_item<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &TownTrustPin,
        state: &CheckedCastleState<'_>,
        item: &Citem,
    ) -> Result<RecordRef, StorageError> {
        let head = state.head().verified(trust_pin)?;
        if item.epoch() != head.epoch() {
            return Err(StorageError::Castle(CastleError::EpochMismatch));
        }
        item.verify(trust_pin, &head)?;
        verify_item_blobs(adapter, item).await?;
        create_castle_record_at(
            adapter,
            trust_pin,
            state.head_cid(),
            CITEM_TYPE,
            item.rkey().to_text(),
            item,
        )
        .await
    }

    /// Verifies and creates a mousehole grant for `citem`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] for an unchecked state,
    /// [`StorageError::Castle`] for an invalid item or grant, and adapter
    /// errors.
    pub async fn append_grant<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &TownTrustPin,
        state: &CheckedCastleState<'_>,
        citem: &Citem,
        grant: &Grant,
    ) -> Result<RecordRef, StorageError> {
        let head = state.head().verified(trust_pin)?;
        citem.verify(trust_pin, &head)?;
        grant.verify(trust_pin, &head, citem)?;
        create_castle_record_at(
            adapter,
            trust_pin,
            state.head_cid(),
            GRANT_TYPE,
            grant.rkey().to_text(),
            grant,
        )
        .await
    }

    /// Verifies and atomically creates a mousehole item and its grant.
    ///
    /// The item and grant are published in one revision-CAS batch, so a
    /// failure cannot leave a committed item without its grant.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] for an unchecked or revision-less
    /// state, [`StorageError::Castle`] for an invalid item or grant, and
    /// adapter errors.
    pub async fn append_item_with_grant<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &TownTrustPin,
        state: &CheckedCastleState<'_>,
        item: &Citem,
        grant: &Grant,
    ) -> Result<(RecordRef, RecordRef), StorageError> {
        let head = state.head().verified(trust_pin)?;
        if item.epoch() != head.epoch() {
            return Err(StorageError::Castle(CastleError::EpochMismatch));
        }
        item.verify(trust_pin, &head)?;
        verify_item_blobs(adapter, item).await?;
        grant.verify(trust_pin, &head, item)?;

        let revision = adapter.repo_revision().await?.ok_or(StorageError::Config(
            "Castle mutations require a revision-capable adapter",
        ))?;
        let current = adapter
            .get_record(CASTLE_HEAD_TYPE, SINGLETON_RKEY)
            .await?
            .ok_or(StorageError::NotFound)?;
        if current.cid != state.head_cid() {
            return Err(StorageError::Conflict);
        }
        let item_value = serde_json::to_value(item)?;
        let item_cid = datamodel::record_cid(&item_value)?.to_string();
        let grant_value = serde_json::to_value(grant)?;
        let grant_cid = datamodel::record_cid(&grant_value)?.to_string();
        adapter
            .apply_writes_at(
                Some(&revision),
                &[
                    RecordWrite::Create {
                        collection: CITEM_TYPE.to_string(),
                        rkey: item.rkey().to_text(),
                        value: item_value,
                    },
                    RecordWrite::Create {
                        collection: GRANT_TYPE.to_string(),
                        rkey: grant.rkey().to_text(),
                        value: grant_value,
                    },
                ],
            )
            .await?;
        Ok((
            RecordRef {
                uri: format!(
                    "at://{}/{}/{}",
                    trust_pin.repository_did(),
                    CITEM_TYPE,
                    item.rkey().to_text()
                ),
                cid: item_cid,
            },
            RecordRef {
                uri: format!(
                    "at://{}/{}/{}",
                    trust_pin.repository_did(),
                    GRANT_TYPE,
                    grant.rkey().to_text()
                ),
                cid: grant_cid,
            },
        ))
    }

    /// Verifies `citem` and `grant` against `state`, then builds an immutable
    /// [`PreparedPublication`] binding the grant payload, `citem` + blob
    /// evidence, and current Castle head authorization snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Castle`] if `citem` or `grant` fails
    /// verification, or [`StorageError::Publication`] / [`StorageError::Json`]
    /// if encoding fails.
    pub fn prepare_grant_publication(
        trust_pin: &TownTrustPin,
        state: &CheckedCastleState<'_>,
        citem: &Citem,
        grant: &Grant,
    ) -> Result<PreparedPublication, StorageError> {
        let head = state.head().verified(trust_pin)?;
        citem.verify(trust_pin, &head)?;
        grant.verify(trust_pin, &head, citem)?;

        let citem_value = serde_json::to_value(citem)?;
        let citem_cid = datamodel::record_cid(&citem_value)?.to_string();
        let grant_value = serde_json::to_value(grant)?;
        let grant_cid = datamodel::record_cid(&grant_value)?.to_string();

        let mut evidence = Vec::with_capacity(1 + citem.blobs().len());
        evidence.push(EvidenceItem::record(
            CITEM_TYPE,
            citem.rkey().to_text(),
            citem_value,
        )?);
        for blob in citem.blobs() {
            evidence.push(EvidenceItem::blob(
                blob.cid.clone(),
                blob.mime_type.clone(),
                blob.size,
            )?);
        }

        let auth = castle_grant_authorization_snapshot(
            trust_pin,
            state.head_cid(),
            &citem_cid,
            &grant_cid,
            grant,
        )?;

        Ok(PreparedPublication::new(
            trust_pin.repository_did(),
            GRANT_TYPE,
            grant.rkey().to_text(),
            grant_value,
            evidence,
            auth,
        )?)
    }

    /// Lists and verifies every citem under the configured item cap.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::ResourceLimit`] past `max_items`,
    /// [`StorageError::MalformedArchive`] for a cursor loop,
    /// [`StorageError::RkeyMismatch`] for a relocated record, and
    /// [`StorageError::Castle`] for an invalid item.
    pub async fn list_items<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &TownTrustPin,
        state: &CastleState,
        limits: &CastleLoadLimits,
    ) -> Result<Vec<StoredCitem>, StorageError> {
        limits.validate()?;
        let head = state.head.verified(trust_pin)?;
        let mut items = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors = BTreeSet::new();
        loop {
            let page = adapter
                .list_records(CITEM_TYPE, cursor.as_deref(), limits.page_size)
                .await?;
            if page.records.is_empty() {
                if page.cursor.is_some() {
                    return Err(StorageError::MalformedArchive);
                }
                break;
            }
            for record in page.records {
                if items.len() >= limits.max_items {
                    return Err(StorageError::ResourceLimit);
                }
                let item: Citem = parse_castle_record(
                    adapter, &record, CITEM_TYPE, None, true, trust_pin, limits,
                )?;
                item.verify(trust_pin, &head)?;
                items.push(StoredCitem {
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

    /// Loads, verifies, decrypts, and parses one Castle object.
    ///
    /// Whole-Castle items open with the creation-epoch key, following verified
    /// epoch links for historical epochs. Mousehole items require a matching
    /// grant to the caller's member PUK.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::NotFound`] for a missing citem or blob,
    /// [`StorageError::RkeyMismatch`] for a relocated record,
    /// [`StorageError::CidMismatch`] or [`StorageError::SizeMismatch`] for bad
    /// blob bytes, [`StorageError::ResourceLimit`] past the object or grant cap,
    /// [`StorageError::Container`] for a bad frame, and
    /// [`StorageError::Castle`] for a missing grant or a verification failure.
    pub async fn load_object<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &TownTrustPin,
        state: &CastleState,
        item_rkey: &str,
        key_source: &CastleKeySource<'_>,
        limits: &CastleLoadLimits,
    ) -> Result<CastleObject, StorageError> {
        limits.validate()?;
        let head = state.head.verified(trust_pin)?;
        let record = adapter
            .get_record(CITEM_TYPE, item_rkey)
            .await?
            .ok_or(StorageError::NotFound)?;
        let item: Citem = parse_castle_record(
            adapter,
            &record,
            CITEM_TYPE,
            Some(item_rkey),
            true,
            trust_pin,
            limits,
        )?;
        item.verify(trust_pin, &head)?;
        let chunks = load_blob_chunks(adapter, &item, limits).await?;
        let deks = open_item_deks(trust_pin, &head, state, key_source, &item)?;
        let mut last_error = None;
        let mut plaintext = None;
        for dek in deks {
            match open_item_with_dek(trust_pin, &item, &chunks, &dek) {
                Ok(opened) => {
                    plaintext = Some(opened);
                    break;
                }
                Err(error @ StorageError::Container(ContainerError::Authentication)) => {
                    last_error = Some(error);
                }
                Err(error) => return Err(error),
            }
        }
        let plaintext = plaintext.ok_or_else(|| {
            last_error.unwrap_or(StorageError::Container(ContainerError::Authentication))
        })?;
        let (header, content) = CastlePayloadHeader::decode(&plaintext)?;
        Ok(CastleObject {
            item,
            header,
            content: Zeroizing::new(content.to_vec()),
        })
    }

    /// Verifies that a DEK decrypts one item's payload.
    ///
    /// This loads and checks every blob named by the citem, then runs the same
    /// AEAD open path as [`Self::load_object`] with the item's vault ID,
    /// creation epoch, and object ID. It does not need a recipient PUK or grant,
    /// so callers can reject a mismatched DEK before publishing one.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::NotFound`] for a missing blob,
    /// [`StorageError::CidMismatch`] or [`StorageError::SizeMismatch`] for bad
    /// blob bytes, [`StorageError::ResourceLimit`] past the object cap,
    /// [`StorageError::Castle`] for an invalid item, and
    /// [`StorageError::Container`] for a bad frame or an authentication failure.
    pub async fn verify_item_dek<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &TownTrustPin,
        state: &CastleState,
        item: &Citem,
        dek: &ObjectDek,
        limits: &CastleLoadLimits,
    ) -> Result<(), StorageError> {
        limits.validate()?;
        let head = state.head.verified(trust_pin)?;
        item.verify(trust_pin, &head)?;
        let chunks = load_blob_chunks(adapter, item, limits).await?;
        open_item_with_dek(trust_pin, item, &chunks, dek)?;
        Ok(())
    }

    async fn load_records<T: DeserializeOwned>(
        adapter: &impl StorageAdapter,
        trust_pin: &TownTrustPin,
        limits: &CastleLoadLimits,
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
                records.push(parse_castle_record(
                    adapter, &record, collection, None, true, trust_pin, limits,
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
}

async fn verify_item_blobs<A: StorageAdapter>(
    adapter: &A,
    item: &Citem,
) -> Result<(), StorageError> {
    for blob in item.blobs() {
        let bytes = adapter.get_blob(&blob.cid).await?;
        crate::mime::verify_blob_bytes(blob, &bytes, Some(CASTLE_BLOB_LEN))?;
    }
    Ok(())
}

async fn load_blob_chunks<A: StorageAdapter>(
    adapter: &A,
    item: &Citem,
    limits: &CastleLoadLimits,
) -> Result<Vec<Vec<u8>>, StorageError> {
    let mut total = 0usize;
    let mut chunks = Vec::with_capacity(item.blobs().len());
    for blob in item.blobs() {
        let size = usize::try_from(blob.size).map_err(|_| StorageError::ResourceLimit)?;
        total = total.saturating_add(size);
        if total > limits.max_object_bytes {
            return Err(StorageError::ResourceLimit);
        }
        let bytes = adapter.get_blob(&blob.cid).await?;
        crate::mime::verify_blob_bytes(blob, &bytes, Some(CASTLE_BLOB_LEN))?;
        chunks.push(bytes);
    }
    Ok(chunks)
}

fn open_item_deks(
    trust_pin: &TownTrustPin,
    head: &keytog_core::castle::VerifiedCastleHead<'_>,
    state: &CastleState,
    key_source: &CastleKeySource<'_>,
    item: &Citem,
) -> Result<Vec<ObjectDek>, StorageError> {
    if item.wrapped_dek().is_some() {
        let epoch_key = if item.epoch() == state.head().epoch() {
            EpochKey::from_bytes(item.epoch(), *key_source.epoch_key.expose_secret())
        } else {
            resolve_epoch(
                trust_pin,
                head,
                state.epoch_links(),
                key_source.epoch_key,
                item.epoch(),
            )?
        };
        return Ok(vec![item.open_verified(trust_pin, head, &epoch_key)?]);
    }

    let mut grants: Vec<&Grant> = state
        .grants()
        .iter()
        .filter(|grant| {
            grant.object_id() == item.object_id()
                && grant.epoch() == item.epoch()
                && grant.member_id() == key_source.member_id
        })
        .collect();
    // Try candidates in a stable order instead of trusting adapter order.
    grants.sort_by_key(|grant| grant.rkey());
    let mut deks = Vec::new();
    let mut last_error = None;
    for grant in grants {
        // The grant names the recipient PUK generation at grant time. Resolve
        // that historical PUK through the verified rotation chain instead of
        // trying only the member's current PUK.
        let puk = match keytog_core::castle::resolve_puk(
            trust_pin,
            head,
            state.rotations(),
            key_source.member_id,
            key_source.puk,
            grant.puk_id(),
        ) {
            Ok(puk) => puk,
            Err(error) => {
                last_error = Some(error);
                continue;
            }
        };
        match item.open_mousehole_verified(trust_pin, head, grant, &puk) {
            Ok(dek) => deks.push(dek),
            Err(error) => last_error = Some(error),
        }
    }
    if !deks.is_empty() {
        return Ok(deks);
    }
    if let Some(error) = last_error {
        return Err(StorageError::Castle(error));
    }
    Err(StorageError::Castle(
        keytog_core::castle::CastleError::NotGranted,
    ))
}

fn open_item_with_dek(
    trust_pin: &TownTrustPin,
    item: &Citem,
    chunks: &[Vec<u8>],
    dek: &ObjectDek,
) -> Result<Zeroizing<Vec<u8>>, StorageError> {
    let context = ObjectContext {
        vault_id: trust_pin.vault_id(),
        zone_id: ZoneId::Castle,
        epoch: item.epoch(),
        object_id: ObjectId::new(*item.object_id().as_bytes()),
    };
    Ok(open_object(chunks, dek, &context)?)
}

async fn create_castle_record<A, T>(
    adapter: &A,
    collection: &str,
    rkey: String,
    record: &T,
) -> Result<RecordRef, StorageError>
where
    A: StorageAdapter,
    T: serde::Serialize,
{
    adapter
        .create_record(collection, &rkey, &serde_json::to_value(record)?)
        .await
}

async fn create_castle_record_at<A, T>(
    adapter: &A,
    _trust_pin: &TownTrustPin,
    expected_head_cid: &str,
    collection: &str,
    rkey: String,
    record: &T,
) -> Result<RecordRef, StorageError>
where
    A: StorageAdapter,
    T: serde::Serialize,
{
    // Capture the revision before reading the head. A head transition after
    // this point advances the revision and fails the CAS; our own prior item
    // writes are already included in this revision.
    let revision = adapter.repo_revision().await?.ok_or(StorageError::Config(
        "Castle mutations require a revision-capable adapter",
    ))?;
    let current = adapter
        .get_record(CASTLE_HEAD_TYPE, SINGLETON_RKEY)
        .await?
        .ok_or(StorageError::NotFound)?;
    if current.cid != expected_head_cid {
        return Err(StorageError::Conflict);
    }
    let value = serde_json::to_value(record)?;
    let cid = datamodel::record_cid(&value)?.to_string();
    adapter
        .apply_writes_at(
            Some(&revision),
            &[RecordWrite::Create {
                collection: collection.to_string(),
                rkey: rkey.clone(),
                value,
            }],
        )
        .await?;
    Ok(RecordRef {
        uri: adapter.record_uri(collection, &rkey)?,
        cid,
    })
}

fn parse_castle_record<T: DeserializeOwned>(
    adapter: &impl StorageAdapter,
    record: &StoredRecord,
    expected_collection: &str,
    expected_rkey: Option<&str>,
    check_value_rkey: bool,
    _trust_pin: &TownTrustPin,
    limits: &CastleLoadLimits,
) -> Result<T, StorageError> {
    let (collection, rkey) = adapter.parse_record_uri(&record.uri)?;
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
    serde_json::from_value(record.value.clone()).map_err(StorageError::Json)
}

/// Evaluates live Castle head and recipient authorization for a prepared grant
/// publication (`SM-49`).
#[derive(Debug)]
pub struct CastleGrantAuthorizationEvaluator<'a, A> {
    adapter: &'a A,
    trust_pin: &'a TownTrustPin,
    limits: CastleLoadLimits,
}

impl<'a, A: StorageAdapter> CastleGrantAuthorizationEvaluator<'a, A> {
    /// Creates an evaluator backed by `adapter`, `trust_pin`, and `limits`.
    #[must_use]
    pub fn new(adapter: &'a A, trust_pin: &'a TownTrustPin, limits: CastleLoadLimits) -> Self {
        Self {
            adapter,
            trust_pin,
            limits,
        }
    }
}

#[async_trait]
impl<A: StorageAdapter> AuthorizationEvaluator for CastleGrantAuthorizationEvaluator<'_, A> {
    async fn evaluate(
        &self,
        prepared: &PreparedPublication,
    ) -> Result<AuthorizationCheckResult, StorageError> {
        let Some(stored_head) = self
            .adapter
            .get_record(CASTLE_HEAD_TYPE, SINGLETON_RKEY)
            .await?
        else {
            return Ok(AuthorizationCheckResult::MissingEvidence);
        };

        let head: CastleHead = match parse_castle_record(
            self.adapter,
            &stored_head,
            CASTLE_HEAD_TYPE,
            Some(SINGLETON_RKEY),
            false,
            self.trust_pin,
            &self.limits,
        ) {
            Ok(head) => head,
            Err(_) => return Ok(AuthorizationCheckResult::LostAuthority),
        };
        let Ok(verified_head) = head.verified(self.trust_pin) else {
            return Ok(AuthorizationCheckResult::LostAuthority);
        };

        let Ok(grant) = serde_json::from_value::<Grant>(prepared.payload().clone()) else {
            return Ok(AuthorizationCheckResult::LostAuthority);
        };
        let Some((citem_cid, citem_value)) =
            prepared.evidence().iter().find_map(|item| match item {
                EvidenceItem::Record {
                    collection,
                    cid,
                    value,
                    ..
                } if collection == CITEM_TYPE => Some((cid.as_str(), value)),
                _ => None,
            })
        else {
            return Ok(AuthorizationCheckResult::MissingEvidence);
        };
        let Ok(citem) = serde_json::from_value::<Citem>(citem_value.clone()) else {
            return Ok(AuthorizationCheckResult::LostAuthority);
        };

        if citem.verify(self.trust_pin, &verified_head).is_err()
            || grant
                .verify(self.trust_pin, &verified_head, &citem)
                .is_err()
        {
            return Ok(AuthorizationCheckResult::LostAuthority);
        }
        let recipient_active = verified_head
            .member(grant.member_id())
            .is_some_and(|member| member.is_active_at(verified_head.head_seq()));
        if !recipient_active {
            return Ok(AuthorizationCheckResult::LostAuthority);
        }

        let snapshot = castle_grant_authorization_snapshot(
            self.trust_pin,
            &stored_head.cid,
            citem_cid,
            prepared.identity().cid(),
            &grant,
        )?;
        Ok(AuthorizationCheckResult::Ready(snapshot))
    }
}

fn castle_grant_authorization_snapshot(
    trust_pin: &TownTrustPin,
    head_cid: &str,
    citem_cid: &str,
    grant_cid: &str,
    grant: &Grant,
) -> Result<AuthorizationSnapshot, StorageError> {
    let vault_id = data_encoding::HEXLOWER.encode(trust_pin.vault_id().as_bytes());
    let member_id = grant.member_id().to_text();
    let puk_generation = grant.puk_generation().to_string();
    let digest = AuthorizationSnapshot::compute_digest(
        "keytog/castle-grant-auth/v1",
        &[
            &vault_id,
            head_cid,
            citem_cid,
            grant_cid,
            &member_id,
            &puk_generation,
        ],
    );
    Ok(AuthorizationSnapshot::new(vault_id, head_cid, digest)?)
}
