//! Verified backup and restore across storage adapters.
//!
//! A manifest is an inventory, not a trust root. `backup_vault` captures one
//! source view, validates every record and blob, stages blobs before records on
//! the destination (Rule B1), and edits only an empty destination. `restore_vault`
//! re-validates the source against the manifest, refuses a non-empty target,
//! verifies every destination CID, runs the zone verifiers with disposable
//! checkpoint state, and compares independently supplied sample digests.

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use keytog_core::backup::{
    BackupBlobEntry, BackupKeepHead, BackupLimits, BackupManifest, BackupRecordEntry, EvidenceKey,
    RestoreReport, SampleEvidence, referenced_blob_refs, verify_record_entry_with,
};
use keytog_core::castle::{CastleHead, CastleId, Citem, Puk};
use keytog_core::container::ZoneId;
use keytog_core::datamodel;
use keytog_core::keep::{KeepHead, KeepTrustPin, Kitem, VerifiedKeepHead};
use keytog_core::keys::{EpochKey, XWingPublicKey};
use keytog_core::town::{TownAnchor, TownTrustPin};
use serde_json::Value;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use crate::anchor_store::AnchorPublisher;
use crate::castle_checkpoint::{CastleHeadStore, StoredCastleHead};
use crate::castle_repo::{CastleKeySource, CastleLoadLimits, CastleRepository};
use crate::keep_checkpoint::{KeepHeadStore, KeepIndexStore, StoredKeepHead, StoredKeepIndex};
use crate::keep_repo::{KeepKeySource, KeepLoadLimits, KeepRepository};
use crate::storage::{
    BlobRef, Placement, RecordWrite, StorageAdapter, StorageError, StoreRevision,
};
use crate::town_repo::{TownLoadLimits, TownRepository};

const TOWN_HEAD_COLLECTION: &str = "dev.keytog.townHead";
const CASTLE_HEAD_COLLECTION: &str = "dev.keytog.castleHead";
const KEEP_HEAD_COLLECTION: &str = "dev.keytog.keepHead";
const TOWN_DEPENDENT_COLLECTIONS: [&str; 2] = ["dev.keytog.manifest", "dev.keytog.entry"];
const CASTLE_DEPENDENT_COLLECTIONS: [&str; 6] = [
    "dev.keytog.cenvelope",
    "dev.keytog.deviceEnvelope",
    "dev.keytog.pukRotation",
    "dev.keytog.castleEpochLink",
    "dev.keytog.citem",
    "dev.keytog.grant",
];
const KEEP_DEPENDENT_COLLECTIONS: [&str; 4] = [
    "dev.keytog.kenvelope",
    "dev.keytog.keepEpochLink",
    "dev.keytog.kitem",
    "dev.keytog.keepIndex",
];

/// Trusted identity and pins for a transfer.
pub struct TransferVerifyContext<'a> {
    /// Expected vault identifier.
    pub vault_id: &'a str,
    /// Expected repository DID.
    pub repository_did: &'a str,
    /// Expected storage placement. Local and public are route-compatible;
    /// Space requires an explicit Space transfer path.
    pub placement: Placement,
    /// Expected record namespace.
    pub namespace: &'a str,
    /// Town trust pin. Required when the source carries a Town zone; when
    /// present, the source must carry a Town zone.
    pub town_pin: Option<&'a TownTrustPin>,
    /// Castle trust pin. Required when the source carries a Castle zone; when
    /// present, the source must carry a Castle zone.
    pub castle_pin: Option<&'a TownTrustPin>,
    /// Keep trust pin. Required when the source carries a Keep zone; when
    /// present, the source must carry a Keep zone.
    pub keep_pin: Option<&'a KeepTrustPin>,
}

/// Protected keys and independent sample evidence for a Castle restore.
pub struct CastleRestoreVerify<'a> {
    /// Castle trust pin.
    pub trust_pin: &'a TownTrustPin,
    /// Caller's current epoch key.
    pub epoch_key: &'a EpochKey,
    /// Caller's member identifier.
    pub member_id: CastleId,
    /// Caller's member PUK.
    pub puk: &'a Puk,
    /// Independently captured sample fingerprints.
    ///
    /// With [`Self::evidence`] these are generation-bound HMAC-SHA-256 values;
    /// without it they are raw `SHA-256(content)` test values.
    pub samples: &'a [(String, [u8; 32])],
    /// Optional key and vault/manifest binding for HMAC samples.
    pub evidence: Option<EvidenceKey<'a>>,
}

/// Protected keys and independent sample evidence for a Keep restore.
pub struct KeepRestoreVerify<'a> {
    /// Keep trust pin.
    pub trust_pin: &'a KeepTrustPin,
    /// Caller's current Keep epoch key.
    pub epoch_key: &'a EpochKey,
    /// Independently captured sample fingerprints.
    ///
    /// With [`Self::evidence`] these are generation-bound HMAC-SHA-256 values;
    /// without it they are raw `SHA-256(content)` test values.
    pub samples: &'a [(String, [u8; 32])],
    /// Optional key and vault/manifest binding for HMAC samples.
    pub evidence: Option<EvidenceKey<'a>>,
}

/// Restore verification inputs.
pub struct RestoreVerifyContext<'a> {
    /// Identity and pins.
    pub transfer: TransferVerifyContext<'a>,
    /// Castle keys and sample evidence.
    pub castle: Option<CastleRestoreVerify<'a>>,
    /// Keep keys and sample evidence.
    pub keep: Option<KeepRestoreVerify<'a>>,
}

/// A captured source view with exact record bytes and blob sizes.
struct SourceView {
    records: Vec<(String, String, Value)>,
    blobs: BTreeMap<String, u64>,
    manifest: BackupManifest,
    record_bytes: u64,
    blob_bytes: u64,
}

impl SourceView {
    /// Attaches the carried Keep head chain and rechecks the retained-view
    /// budgets, since the chain changes the final encoded manifest.
    fn attach_keep_chain(
        &mut self,
        chain: Vec<BackupKeepHead>,
        limits: &BackupLimits,
    ) -> Result<(), StorageError> {
        let manifest = self.manifest.clone().with_keep_head_chain(chain)?;
        let manifest_bytes = u64::try_from(manifest.to_json_bytes()?.len())
            .map_err(|_| StorageError::ResourceLimit)?;
        limits
            .check_record_bytes_total(
                self.record_bytes
                    .checked_add(manifest_bytes)
                    .ok_or(StorageError::ResourceLimit)?,
            )
            .map_err(|_| StorageError::ResourceLimit)?;
        limits
            .check_total_bytes(
                self.record_bytes
                    .checked_add(self.blob_bytes)
                    .and_then(|total| total.checked_add(manifest_bytes))
                    .ok_or(StorageError::ResourceLimit)?,
            )
            .map_err(|_| StorageError::ResourceLimit)?;
        self.manifest = manifest;
        Ok(())
    }
}

pub(crate) struct PinnedSource<'a, A> {
    adapter: &'a A,
    revision: StoreRevision,
    view: SourceView,
    keep_chain: &'a [StoredKeepHead],
}

/// A verified zone head and the record CID it was loaded under.
#[derive(Clone, Debug)]
pub(crate) struct ZoneHead<H> {
    pub(crate) head: H,
    pub(crate) cid: String,
}

pub(crate) struct ZoneHeads {
    pub(crate) castle: Option<ZoneHead<CastleHead>>,
    pub(crate) keep: Option<ZoneHead<KeepHead>>,
}

pub(crate) struct PreparedSource {
    view: SourceView,
    spool: Option<File>,
    pub(crate) heads: ZoneHeads,
}

impl<'a, A: StorageAdapter> PinnedSource<'a, A> {
    pub(crate) async fn capture(
        adapter: &'a A,
        verify_ctx: &TransferVerifyContext<'_>,
        limits: &BackupLimits,
        keep_chain: &'a [StoredKeepHead],
    ) -> Result<Self, StorageError> {
        let revision = adapter
            .repo_revision()
            .await?
            .ok_or(StorageError::Config("source revision is required"))?;
        let view = capture_view(adapter, verify_ctx, limits).await?;
        require_current_revision(adapter, &revision).await?;
        Ok(Self {
            adapter,
            revision,
            view,
            keep_chain,
        })
    }

    fn check_manifest(&self, expected: &BackupManifest) -> Result<(), StorageError> {
        if self.view.manifest.records != expected.records
            || self.view.manifest.blobs != expected.blobs
        {
            return Err(StorageError::CidMismatch);
        }
        Ok(())
    }

    /// Requires each zone to be either absent from both the caller's pins and
    /// the source, or present in both with its dependencies intact.
    ///
    /// A zone head without its pin cannot be verified, and a pin without its
    /// head would silently back up an incomplete zone. Once any zone is pinned,
    /// the transfer is a trusted-zone transfer: private records from an
    /// unpinned zone are treated as an incomplete zone rather than unverified
    /// extras. A transfer with no pins and no zone heads is an unverified
    /// structural copy and cannot claim zone trust.
    fn require_zone_inventory(
        &self,
        verify_ctx: &TransferVerifyContext<'_>,
    ) -> Result<(), StorageError> {
        let any_pin = verify_ctx.town_pin.is_some()
            || verify_ctx.castle_pin.is_some()
            || verify_ctx.keep_pin.is_some();
        let records = &self.view.records;
        for (collection, rkey, _) in records {
            if is_singleton(collection) && rkey != "self" {
                return Err(StorageError::InvalidRecord);
            }
        }
        require_zone(
            TOWN_HEAD_COLLECTION,
            "Town pin is required when the source contains a Town zone",
            &TOWN_DEPENDENT_COLLECTIONS,
            verify_ctx.town_pin.is_some(),
            any_pin,
            records,
        )?;
        require_zone(
            CASTLE_HEAD_COLLECTION,
            "Castle pin is required when the source contains a Castle zone",
            &CASTLE_DEPENDENT_COLLECTIONS,
            verify_ctx.castle_pin.is_some(),
            any_pin,
            records,
        )?;
        require_zone(
            KEEP_HEAD_COLLECTION,
            "Keep pin is required when the source contains a Keep zone",
            &KEEP_DEPENDENT_COLLECTIONS,
            verify_ctx.keep_pin.is_some(),
            any_pin,
            records,
        )
    }

    async fn verify(
        &self,
        verify_ctx: &TransferVerifyContext<'_>,
        mut spool: Option<&mut File>,
    ) -> Result<ZoneHeads, StorageError> {
        self.require_zone_inventory(verify_ctx)?;
        verify_town(self.adapter, verify_ctx).await?;
        let castle = verify_castle(self.adapter, verify_ctx).await?;
        let keep = verify_keep(self.adapter, verify_ctx, self.keep_chain).await?;
        for (cid, size) in &self.view.blobs {
            let bytes = self.adapter.get_blob(cid).await?;
            check_blob_bytes(&bytes, cid, *size)?;
            if let Some(file) = spool.as_deref_mut() {
                file.write_all(&bytes).await?;
            }
        }
        require_current_revision(self.adapter, &self.revision).await?;
        Ok(ZoneHeads { castle, keep })
    }

    pub(crate) async fn prepare(
        self,
        verify_ctx: &TransferVerifyContext<'_>,
    ) -> Result<PreparedSource, StorageError> {
        // The manifest bounds the total encrypted bytes, but they need not fit
        // in memory. The unnamed temporary file closes with this transfer.
        let mut spool = if self.view.blobs.is_empty() {
            None
        } else {
            let file = tokio::task::spawn_blocking(tempfile::tempfile)
                .await
                .map_err(std::io::Error::other)??;
            Some(File::from_std(file))
        };
        let heads = self.verify(verify_ctx, spool.as_mut()).await?;
        if let Some(file) = &mut spool {
            file.flush().await?;
            file.rewind().await?;
        }
        Ok(PreparedSource {
            view: self.view,
            spool,
            heads,
        })
    }
}

async fn require_current_revision<A: StorageAdapter>(
    adapter: &A,
    expected: &StoreRevision,
) -> Result<(), StorageError> {
    if adapter.repo_revision().await?.as_ref() != Some(expected) {
        return Err(StorageError::Conflict);
    }
    Ok(())
}

/// Checks one zone's pinned head and dependent-record inventory.
fn require_zone(
    head_collection: &str,
    pin_error: &'static str,
    dependent_collections: &[&str],
    pinned: bool,
    any_pin: bool,
    records: &[(String, String, Value)],
) -> Result<(), StorageError> {
    let head_present = records
        .iter()
        .any(|(collection, rkey, _)| collection == head_collection && rkey == "self");
    if head_present {
        if !pinned {
            return Err(StorageError::Config(pin_error));
        }
        return Ok(());
    }
    if pinned {
        return Err(StorageError::NotFound);
    }
    if any_pin
        && records
            .iter()
            .any(|(collection, _, _)| dependent_collections.contains(&collection.as_str()))
    {
        return Err(StorageError::NotFound);
    }
    Ok(())
}

pub(crate) fn check_blob_bytes(bytes: &[u8], cid: &str, size: u64) -> Result<(), StorageError> {
    if u64::try_from(bytes.len()).ok() != Some(size)
        || atproto_dasl::compute_raw_cid(bytes).to_string() != cid
    {
        return Err(StorageError::CidMismatch);
    }
    Ok(())
}

fn check_uploaded_blob(reference: &BlobRef, bytes: &[u8]) -> Result<(), StorageError> {
    crate::mime::verify_blob_reference(reference, bytes)?;
    if reference.mime_type != crate::mime::GENERIC_MIME {
        return Err(StorageError::MimeNotGeneric);
    }
    Ok(())
}

async fn read_spooled_blob(
    spool: &mut Option<File>,
    cid: &str,
    size: u64,
) -> Result<Vec<u8>, StorageError> {
    let file = spool.as_mut().ok_or(StorageError::NotFound)?;
    let size_in_memory = usize::try_from(size).map_err(|_| StorageError::ResourceLimit)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(size_in_memory)
        .map_err(|_| StorageError::ResourceLimit)?;
    bytes.resize(size_in_memory, 0);
    file.read_exact(&mut bytes).await?;
    check_blob_bytes(&bytes, cid, size)?;
    Ok(bytes)
}

/// Pairs a transfer destination with the revision observed before preflight.
pub(crate) struct DestinationFence<'a, A> {
    adapter: &'a A,
    revision: StoreRevision,
}

impl<'a, A: StorageAdapter> DestinationFence<'a, A> {
    pub(crate) async fn pin(adapter: &'a A) -> Result<Self, StorageError> {
        if !adapter.supports_atomic_conditional_batch() {
            return Err(StorageError::Config(
                "destination does not support atomic conditional batches",
            ));
        }
        Self::pin_readback(adapter).await
    }

    /// Pins the current revision for a read-only verification pass.
    ///
    /// Readback does not mutate the destination, so it does not require atomic
    /// batch support. A destination that cannot report a revision still fails
    /// closed.
    pub(crate) async fn pin_readback(adapter: &'a A) -> Result<Self, StorageError> {
        let revision = adapter
            .repo_revision()
            .await?
            .ok_or(StorageError::Config("destination revision is required"))?;
        Ok(Self { adapter, revision })
    }

    pub(crate) async fn check(&self) -> Result<(), StorageError> {
        require_current_revision(self.adapter, &self.revision).await
    }

    async fn publish(&mut self, writes: &[RecordWrite]) -> Result<(), StorageError> {
        self.adapter
            .apply_writes_at(Some(&self.revision), writes)
            .await?;
        self.revision = self
            .adapter
            .repo_revision()
            .await?
            .ok_or(StorageError::Config("destination revision is required"))?;
        Ok(())
    }
}

fn write_batch_ranges<A: StorageAdapter>(
    adapter: &A,
    writes: &[RecordWrite],
    max_records: usize,
) -> Result<Vec<std::ops::Range<usize>>, StorageError> {
    if writes.len() > max_records {
        return Err(StorageError::ResourceLimit);
    }
    if writes.is_empty() {
        return Ok(Vec::new());
    }
    let max_writes = adapter.max_batch_writes().unwrap_or(usize::MAX);
    let max_bytes = adapter.max_batch_bytes().unwrap_or(usize::MAX);
    if max_writes == 0 || max_bytes == 0 {
        return Err(StorageError::ResourceLimit);
    }

    let mut sizes = Vec::with_capacity(writes.len());
    for write in writes {
        let size = serde_json::to_vec(write)?.len();
        if size > max_bytes {
            return Err(StorageError::ResourceLimit);
        }
        sizes.push(size);
    }

    let mut ranges = Vec::new();
    let mut start = 0usize;
    let mut bytes = 0usize;
    let mut count = 0usize;
    for (index, size) in sizes.into_iter().enumerate() {
        if count > 0 && (count == max_writes || bytes.saturating_add(size) > max_bytes) {
            ranges.push(start..index);
            start = index;
            bytes = 0;
            count = 0;
        }
        bytes = bytes.saturating_add(size);
        count += 1;
    }
    ranges.push(start..writes.len());
    Ok(ranges)
}

async fn publish_write_chunks<B: StorageAdapter>(
    destination: &mut DestinationFence<'_, B>,
    writes: &[RecordWrite],
    ranges: &[std::ops::Range<usize>],
) -> Result<(), StorageError> {
    for range in ranges {
        destination.publish(&writes[range.clone()]).await?;
    }
    Ok(())
}

/// Copies one verified source view into an empty destination.
///
/// # Errors
///
/// Returns [`StorageError::Conflict`] for a non-empty, changed, or aliased
/// destination, [`StorageError::Config`] for a pin mismatch or an unsupported
/// destination, [`StorageError::NotFound`] for a missing blob or record, and
/// verification or adapter errors.
pub async fn backup_vault<A, B>(
    source: &A,
    dest: &B,
    verify_ctx: &TransferVerifyContext<'_>,
    limits: &BackupLimits,
) -> Result<BackupManifest, StorageError>
where
    A: StorageAdapter,
    B: StorageAdapter,
{
    backup_vault_with_chain(source, dest, verify_ctx, limits, &[]).await
}

/// Copies one source view with its signed Keep head chain into an empty
/// destination.
///
/// The chain is verified against the Keep pin and carried in the returned
/// manifest. A later-enrolled Keep tip that cannot be authorized from the
/// chain fails closed.
///
/// # Errors
///
/// Returns the errors from [`backup_vault`] plus invalid Keep chain errors.
pub async fn backup_vault_with_chain<A, B>(
    source: &A,
    dest: &B,
    verify_ctx: &TransferVerifyContext<'_>,
    limits: &BackupLimits,
    keep_chain: &[StoredKeepHead],
) -> Result<BackupManifest, StorageError>
where
    A: StorageAdapter,
    B: StorageAdapter,
{
    limits.validate()?;
    check_identity(source, verify_ctx)?;
    check_identity(dest, verify_ctx)?;
    let mut destination = DestinationFence::pin(dest).await?;
    ensure_empty(dest).await?;
    let mut source = PinnedSource::capture(source, verify_ctx, limits, keep_chain).await?;
    source
        .view
        .attach_keep_chain(manifest_keep_chain(keep_chain), limits)?;
    let manifest = source.view.manifest.clone();
    let mut source = source.prepare(verify_ctx).await?;
    import_view(&mut source, &mut destination, limits).await?;
    verify_destination(dest, &manifest, verify_ctx, limits, keep_chain).await?;
    Ok(manifest)
}

/// Plans a backup: validates the source view and returns its manifest without
/// writing to any destination.
///
/// # Errors
///
/// Returns identity, inventory, missing-blob, or verification errors.
pub async fn plan_backup<A: StorageAdapter>(
    source: &A,
    verify_ctx: &TransferVerifyContext<'_>,
    limits: &BackupLimits,
) -> Result<BackupManifest, StorageError> {
    plan_backup_with_chain(source, verify_ctx, limits, &[]).await
}

/// Plans a backup with the source session's verified Keep head chain.
///
/// The chain is carried in the manifest as signed history, replayed against
/// the caller's Keep pin, and must end at the manifest `keepHead` CID. Pass an
/// empty chain only when the Keep tip verifies statically under the pinned
/// principal device or when no Keep zone exists.
///
/// # Errors
///
/// Returns the errors from [`plan_backup`] plus a tampered, truncated, or
/// wrong-tip Keep chain.
pub async fn plan_backup_with_chain<A: StorageAdapter>(
    source: &A,
    verify_ctx: &TransferVerifyContext<'_>,
    limits: &BackupLimits,
    keep_chain: &[StoredKeepHead],
) -> Result<BackupManifest, StorageError> {
    limits.validate()?;
    check_identity(source, verify_ctx)?;
    let mut source = PinnedSource::capture(source, verify_ctx, limits, keep_chain).await?;
    source.verify(verify_ctx, None).await?;
    source
        .view
        .attach_keep_chain(manifest_keep_chain(keep_chain), limits)?;
    Ok(source.view.manifest)
}

/// Verifies one existing replica against a manifest without writing anything.
///
/// # Errors
///
/// Returns [`StorageError::CidMismatch`] for inventory drift, identity config
/// errors, or a missing blob.
pub async fn verify_backup<A: StorageAdapter>(
    adapter: &A,
    manifest: &BackupManifest,
    verify_ctx: &TransferVerifyContext<'_>,
    limits: &BackupLimits,
) -> Result<(), StorageError> {
    limits.validate()?;
    manifest.validate_with(limits)?;
    check_manifest_identity(manifest, verify_ctx)?;
    check_identity(adapter, verify_ctx)?;
    let keep_chain = manifest_keep_head_store(manifest, verify_ctx, limits)?;
    let source = PinnedSource::capture(adapter, verify_ctx, limits, &keep_chain).await?;
    source.check_manifest(manifest)?;
    source.verify(verify_ctx, None).await?;
    Ok(())
}

/// Restores one manifest into an empty destination and verifies the result.
///
/// # Errors
///
/// Returns [`StorageError::Conflict`] for a non-empty or changed destination,
/// [`StorageError::Config`] for an unsupported destination, CID or record
/// verification errors for inventory drift, and
/// [`StorageError::SampleMismatch`] for a bad sample digest.
pub async fn restore_vault<A, B>(
    source: &A,
    dest: &B,
    manifest: &BackupManifest,
    verify_ctx: &RestoreVerifyContext<'_>,
    limits: &BackupLimits,
) -> Result<RestoreReport, StorageError>
where
    A: StorageAdapter,
    B: StorageAdapter,
{
    limits.validate()?;
    manifest.validate_with(limits)?;
    check_manifest_identity(manifest, &verify_ctx.transfer)?;
    check_identity(source, &verify_ctx.transfer)?;
    check_identity(dest, &verify_ctx.transfer)?;
    let keep_chain = manifest_keep_head_store(manifest, &verify_ctx.transfer, limits)?;
    let mut destination = DestinationFence::pin(dest).await?;
    ensure_empty(dest).await?;
    let source = PinnedSource::capture(source, &verify_ctx.transfer, limits, &keep_chain).await?;
    source.check_manifest(manifest)?;
    let mut source = source.prepare(&verify_ctx.transfer).await?;
    require_populated_zone_samples(manifest, verify_ctx)?;
    import_view(&mut source, &mut destination, limits).await?;
    verify_restored_destination(dest, manifest, verify_ctx, limits, &keep_chain).await
}

/// Verifies an already-restored destination against one manifest.
///
/// This is the post-import half of [`restore_vault`]: it re-reads the exact
/// inventory, runs the zone verifiers and generation-equivalence checks, and
/// verifies the configured sample evidence without writing anything. Use it to
/// confirm a generation that an interrupted CLI run already activated.
///
/// # Errors
///
/// Returns the same verification, chain, sample, or adapter errors as
/// [`restore_vault`].
pub async fn verify_restored_vault<B: StorageAdapter>(
    dest: &B,
    manifest: &BackupManifest,
    verify_ctx: &RestoreVerifyContext<'_>,
    limits: &BackupLimits,
) -> Result<RestoreReport, StorageError> {
    limits.validate()?;
    manifest.validate_with(limits)?;
    check_manifest_identity(manifest, &verify_ctx.transfer)?;
    check_identity(dest, &verify_ctx.transfer)?;
    let keep_chain = manifest_keep_head_store(manifest, &verify_ctx.transfer, limits)?;
    verify_restored_destination(dest, manifest, verify_ctx, limits, &keep_chain).await
}

async fn verify_restored_destination<B: StorageAdapter>(
    dest: &B,
    manifest: &BackupManifest,
    verify_ctx: &RestoreVerifyContext<'_>,
    limits: &BackupLimits,
    keep_chain: &[StoredKeepHead],
) -> Result<RestoreReport, StorageError> {
    let verification_fence = DestinationFence::pin_readback(dest).await?;
    require_populated_zone_samples(manifest, verify_ctx)?;
    read_back_manifest(dest, manifest, &verify_ctx.transfer, limits).await?;

    let _ = verify_town(dest, &verify_ctx.transfer).await?;
    let _ = verify_castle(dest, &verify_ctx.transfer).await?;
    let _ = verify_keep(dest, &verify_ctx.transfer, keep_chain).await?;
    // Generation equivalence: the destination reproduces the signed heads and
    // index the manifest inventoried. This proves the named generation was
    // restored; it is not an external freshness witness and does not set the
    // rollback flags.
    if let Some(expected) = manifest_cid(manifest, "dev.keytog.townHead") {
        let (_, head) = TownRepository::read_state(
            dest,
            verify_ctx.transfer.town_pin.ok_or(StorageError::Config(
                "Town pin is required for a Town restore",
            ))?,
            None,
        )
        .await?;
        if head.record_cid()?.to_string() != expected {
            return Err(StorageError::CidMismatch);
        }
    }
    if let Some(expected) = manifest_cid(manifest, "dev.keytog.castleHead") {
        let pin = verify_ctx.transfer.castle_pin.ok_or(StorageError::Config(
            "Castle pin is required for a Castle restore",
        ))?;
        let state =
            CastleRepository::load_state(dest, pin, &NullCastleHead, &CastleLoadLimits::default())
                .await?;
        if state.head_cid() != expected {
            return Err(StorageError::CidMismatch);
        }
    }
    let keep_store = FixedKeepHeadStore::new(keep_chain.to_vec());
    match (
        manifest_cid(manifest, "dev.keytog.keepHead"),
        manifest_cid(manifest, "dev.keytog.keepIndex"),
    ) {
        (Some(expected_head), Some(expected_index)) => {
            let pin = verify_ctx.transfer.keep_pin.ok_or(StorageError::Config(
                "Keep pin is required for a Keep restore",
            ))?;
            let state = KeepRepository::load_state(
                dest,
                pin,
                &keep_store,
                &NullKeepIndex,
                &KeepLoadLimits::default(),
            )
            .await?;
            if state.head_cid() != expected_head || state.index_cid() != expected_index {
                return Err(StorageError::CidMismatch);
            }
        }
        (None, None) => {}
        _ => return Err(StorageError::CidMismatch),
    }
    // No protected independent checkpoint evidence is supplied to this restore
    // path, so freshness remains unchecked.
    let town_rollback_checked = None;
    let castle_rollback_checked = None;
    let keep_rollback_checked = None;

    let mut verified_samples = Vec::new();
    if let Some(castle) = &verify_ctx.castle {
        let state = CastleRepository::load_state(
            dest,
            castle.trust_pin,
            &NullCastleHead,
            &CastleLoadLimits::default(),
        )
        .await?;
        let key_source = CastleKeySource {
            epoch_key: castle.epoch_key,
            member_id: castle.member_id,
            puk: castle.puk,
        };
        for (rkey, expected) in castle.samples {
            let object = CastleRepository::load_object(
                dest,
                castle.trust_pin,
                &state,
                rkey,
                &key_source,
                &CastleLoadLimits::default(),
            )
            .await?;
            let evidence = match castle.evidence {
                Some(evidence) => SampleEvidence::verify_hmac(
                    ZoneId::Castle,
                    rkey.clone(),
                    object.item().object_id().to_text(),
                    object.content(),
                    expected,
                    &evidence,
                )?,
                None => SampleEvidence::verify(
                    ZoneId::Castle,
                    rkey.clone(),
                    object.item().object_id().to_text(),
                    object.content(),
                    expected,
                )?,
            };
            let sample = evidence
                .into_verified_sample()
                .ok_or(StorageError::SampleMismatch)?;
            verified_samples.push(sample);
        }
    }
    if let Some(keep) = &verify_ctx.keep {
        let state = KeepRepository::load_state(
            dest,
            keep.trust_pin,
            &keep_store,
            &NullKeepIndex,
            &KeepLoadLimits::default(),
        )
        .await?;
        let key_source = KeepKeySource {
            epoch_key: keep.epoch_key,
        };
        for (rkey, expected) in keep.samples {
            let object = KeepRepository::load_object(
                dest,
                keep.trust_pin,
                &state,
                rkey,
                &key_source,
                &KeepLoadLimits::default(),
            )
            .await?;
            let evidence = match keep.evidence {
                Some(evidence) => SampleEvidence::verify_hmac(
                    ZoneId::Keep,
                    rkey.clone(),
                    object.item().object_id().to_text(),
                    object.content(),
                    expected,
                    &evidence,
                )?,
                None => SampleEvidence::verify(
                    ZoneId::Keep,
                    rkey.clone(),
                    object.item().object_id().to_text(),
                    object.content(),
                    expected,
                )?,
            };
            let sample = evidence
                .into_verified_sample()
                .ok_or(StorageError::SampleMismatch)?;
            verified_samples.push(sample);
        }
    }

    verification_fence.check().await?;
    Ok(RestoreReport {
        records_restored: manifest.records.len(),
        blobs_restored: manifest.blobs.len(),
        generation_equivalent: true,
        town_rollback_checked,
        castle_rollback_checked,
        keep_rollback_checked,
        verified_samples,
        missing_blobs: Vec::new(),
    })
}

/// Captures one bounded source view and returns its manifest.
async fn capture_view<A: StorageAdapter>(
    adapter: &A,
    verify_ctx: &TransferVerifyContext<'_>,
    limits: &BackupLimits,
) -> Result<SourceView, StorageError> {
    let mut records = Vec::new();
    let mut entries = Vec::new();
    let mut blobs: BTreeMap<String, u64> = BTreeMap::new();
    let mut record_bytes = 0u64;
    let mut blob_bytes = 0u64;
    let mut pages = 0usize;

    for collection in keytog_core::backup::VAULT_COLLECTIONS {
        let mut cursor: Option<String> = None;
        let mut seen = BTreeSet::new();
        loop {
            pages = pages.saturating_add(1);
            limits.check_pages(pages)?;
            let page = adapter
                .list_records(collection, cursor.as_deref(), 100)
                .await?;
            if page.records.is_empty() {
                if page.cursor.is_some() {
                    return Err(StorageError::MalformedArchive);
                }
                break;
            }
            for record in page.records {
                let (parsed_collection, rkey) = adapter.parse_record_uri(&record.uri)?;
                if parsed_collection != collection {
                    return Err(StorageError::InvalidPath);
                }
                let size = u64::try_from(datamodel::drisl_bytes(&record.value)?.len())
                    .map_err(|_| StorageError::ResourceLimit)?;
                limits.check_record_size(collection, &rkey, size)?;
                let next_record_bytes = record_bytes
                    .checked_add(size)
                    .ok_or(StorageError::ResourceLimit)?;
                // Check before retaining the value in `records`. The manifest
                // is added to this memory cap once it is encoded below.
                limits
                    .check_record_bytes_total(next_record_bytes)
                    .map_err(|_| StorageError::ResourceLimit)?;
                limits
                    .check_total_bytes(
                        next_record_bytes
                            .checked_add(blob_bytes)
                            .ok_or(StorageError::ResourceLimit)?,
                    )
                    .map_err(|_| StorageError::ResourceLimit)?;
                let cid = datamodel::record_cid(&record.value)?.to_string();
                if cid != record.cid {
                    return Err(StorageError::CidMismatch);
                }
                let entry = BackupRecordEntry::new(collection, rkey.clone(), cid)?;
                verify_record_entry_with(&entry, &record.value, limits)?;
                for reference in referenced_blob_refs(collection, &record.value)? {
                    match blobs.insert(reference.blob_cid.clone(), reference.size) {
                        Some(previous) if previous != reference.size => {
                            return Err(StorageError::CidMismatch);
                        }
                        Some(_) => {}
                        None => {
                            blob_bytes = blob_bytes
                                .checked_add(reference.size)
                                .ok_or(StorageError::ResourceLimit)?;
                        }
                    }
                }
                limits
                    .check_total_bytes(
                        next_record_bytes
                            .checked_add(blob_bytes)
                            .ok_or(StorageError::ResourceLimit)?,
                    )
                    .map_err(|_| StorageError::ResourceLimit)?;
                entries.push(entry);
                if entries.len() > limits.max_records {
                    return Err(StorageError::ResourceLimit);
                }
                record_bytes = next_record_bytes;
                records.push((collection.to_string(), rkey, record.value));
            }
            match page.cursor {
                Some(next) => {
                    if !seen.insert(next.clone()) {
                        return Err(StorageError::MalformedArchive);
                    }
                    cursor = Some(next);
                }
                None => break,
            }
        }
    }

    let blob_entries: Vec<BackupBlobEntry> = blobs
        .iter()
        .map(|(cid, size)| BackupBlobEntry::new(cid.clone(), *size))
        .collect::<Result<_, _>>()?;
    let manifest = BackupManifest::new_with_limits(
        verify_ctx.vault_id,
        verify_ctx.repository_did,
        verify_ctx.namespace,
        entries,
        blob_entries,
        limits,
    )?;
    let manifest_bytes =
        u64::try_from(manifest.to_json_bytes()?.len()).map_err(|_| StorageError::ResourceLimit)?;
    limits
        .check_record_bytes_total(
            record_bytes
                .checked_add(manifest_bytes)
                .ok_or(StorageError::ResourceLimit)?,
        )
        .map_err(|_| StorageError::ResourceLimit)?;
    limits
        .check_total_bytes(
            record_bytes
                .checked_add(blob_bytes)
                .and_then(|total| total.checked_add(manifest_bytes))
                .ok_or(StorageError::ResourceLimit)?,
        )
        .map_err(|_| StorageError::ResourceLimit)?;
    Ok(SourceView {
        records,
        blobs,
        manifest,
        record_bytes,
        blob_bytes,
    })
}

async fn import_view<B: StorageAdapter>(
    source: &mut PreparedSource,
    destination: &mut DestinationFence<'_, B>,
    limits: &BackupLimits,
) -> Result<(), StorageError> {
    let dest = destination.adapter;
    let view = &source.view;
    destination.check().await?;
    let mut writes = Vec::with_capacity(view.records.len());
    let mut ordered: Vec<&(String, String, Value)> = view.records.iter().collect();
    ordered.sort_by_key(|(collection, rkey, _)| {
        (is_singleton(collection), collection.clone(), rkey.clone())
    });
    for (collection, rkey, value) in ordered {
        writes.push(RecordWrite::Create {
            collection: collection.clone(),
            rkey: rkey.clone(),
            value: value.clone(),
        });
    }
    let ranges = write_batch_ranges(dest, &writes, limits.max_records)?;

    // Rule B1: every blob is copied and verified before any record names it.
    for (cid, size) in &view.blobs {
        let bytes = read_spooled_blob(&mut source.spool, cid, *size).await?;
        match dest.get_blob(cid).await {
            Ok(existing) => {
                if existing != bytes {
                    return Err(StorageError::CidMismatch);
                }
                continue;
            }
            Err(error) if error.is_blob_not_found() => {}
            Err(error) => return Err(error),
        }
        let reference = dest.upload_blob(&bytes, crate::mime::GENERIC_MIME).await?;
        check_uploaded_blob(&reference, &bytes)?;
    }

    publish_write_chunks(destination, &writes, &ranges).await
}

/// Proven head relation for one private zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ZoneContinuity {
    /// At least one side has no zone head.
    Absent,
    /// Source and destination heads have the same record CID.
    Identical,
    /// Source head is the direct verified successor of the destination head.
    Successor,
    /// The heads are unrelated, gapped, or equivocal.
    Independent,
}

/// Replacement authority bound to one pair of verified zone heads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ZonePolicy {
    pub(crate) source_head_cid: Option<String>,
    pub(crate) dest_head_cid: Option<String>,
    pub(crate) continuity: ZoneContinuity,
}

impl ZonePolicy {
    pub(crate) fn absent() -> Self {
        Self {
            source_head_cid: None,
            dest_head_cid: None,
            continuity: ZoneContinuity::Absent,
        }
    }
}

/// Proven replacement authority for the mutable zone records in one sync.
///
/// Each zone policy binds a continuity decision to the exact source and
/// destination head CIDs that were verified. A missing head authorizes no
/// replacement; an identical head authorizes ordered item reseals; only a
/// direct successor authorizes a zone-head advance.
pub(crate) struct ReplacePolicy {
    pub(crate) castle: ZonePolicy,
    pub(crate) keep: ZonePolicy,
}

/// One record written by sync that must be read back byte-for-byte.
pub(crate) struct TransferRecordCheck {
    pub collection: String,
    pub rkey: String,
    pub cid: String,
    pub value: Value,
}

/// Exact records and associated blobs affected by one sync pass.
pub(crate) struct TransferOutcome {
    pub records_synced: usize,
    pub blobs_synced: usize,
    pub records: Vec<TransferRecordCheck>,
    pub blobs: BTreeMap<String, u64>,
}

pub(crate) async fn transfer_missing<B: StorageAdapter>(
    source: &mut PreparedSource,
    destination: &mut DestinationFence<'_, B>,
    limits: &BackupLimits,
    policy: &ReplacePolicy,
) -> Result<TransferOutcome, StorageError> {
    let dest = destination.adapter;
    let view = &source.view;
    let index = capture_record_index(dest, limits).await?;
    let existing: BTreeMap<(&str, &str), &str> = index
        .iter()
        .map(|((collection, rkey), cid)| ((collection.as_str(), rkey.as_str()), cid.as_str()))
        .collect();
    let mut writes = Vec::new();
    let mut records_synced = 0usize;
    let mut readback_records = Vec::new();
    for (collection, rkey, value) in &view.records {
        let cid = datamodel::record_cid(value)?.to_string();
        match existing.get(&(collection.as_str(), rkey.as_str())) {
            Some(current) if *current == cid => continue,
            Some(current) if is_zone_head(collection) => {
                let Some(zone) = zone_policy_for(collection, policy) else {
                    return Err(StorageError::Conflict);
                };
                let Some(dest_record) = dest.get_record(collection, rkey).await? else {
                    return Err(StorageError::Conflict);
                };
                let source_seq = singleton_sequence(collection, value)?;
                let dest_seq = singleton_sequence(collection, &dest_record.value)?;
                if zone.continuity != ZoneContinuity::Successor
                    || zone.source_head_cid.as_deref() != Some(cid.as_str())
                    || zone.dest_head_cid.as_deref() != Some(*current)
                    || source_seq <= dest_seq
                {
                    return Err(StorageError::Conflict);
                }
                writes.push(RecordWrite::Put {
                    collection: collection.clone(),
                    rkey: rkey.clone(),
                    value: value.clone(),
                });
                readback_records.push(TransferRecordCheck {
                    collection: collection.clone(),
                    rkey: rkey.clone(),
                    cid: cid.clone(),
                    value: value.clone(),
                });
                records_synced += 1;
            }
            Some(_) if is_mutable_singleton(collection) => {
                let Some(dest_record) = dest.get_record(collection, rkey).await? else {
                    return Err(StorageError::Conflict);
                };
                let source_seq = singleton_sequence(collection, value)?;
                let dest_seq = singleton_sequence(collection, &dest_record.value)?;
                if source_seq <= dest_seq {
                    return Err(StorageError::Conflict);
                }
                writes.push(RecordWrite::Put {
                    collection: collection.clone(),
                    rkey: rkey.clone(),
                    value: value.clone(),
                });
                readback_records.push(TransferRecordCheck {
                    collection: collection.clone(),
                    rkey: rkey.clone(),
                    cid: cid.clone(),
                    value: value.clone(),
                });
                records_synced += 1;
            }
            Some(_) if is_zone_item(collection) => {
                let Some(zone) = zone_policy_for(collection, policy) else {
                    return Err(StorageError::Conflict);
                };
                let Some(dest_record) = dest.get_record(collection, rkey).await? else {
                    return Err(StorageError::Conflict);
                };
                if !zone_item_replacement_allowed(collection, zone, value, &dest_record.value)? {
                    return Err(StorageError::Conflict);
                }
                writes.push(RecordWrite::Put {
                    collection: collection.clone(),
                    rkey: rkey.clone(),
                    value: value.clone(),
                });
                readback_records.push(TransferRecordCheck {
                    collection: collection.clone(),
                    rkey: rkey.clone(),
                    cid: cid.clone(),
                    value: value.clone(),
                });
                records_synced += 1;
            }
            Some(_) => {
                return Err(StorageError::Conflict);
            }
            None => {
                writes.push(RecordWrite::Create {
                    collection: collection.clone(),
                    rkey: rkey.clone(),
                    value: value.clone(),
                });
                readback_records.push(TransferRecordCheck {
                    collection: collection.clone(),
                    rkey: rkey.clone(),
                    cid: cid.clone(),
                    value: value.clone(),
                });
                records_synced += 1;
            }
        }
    }
    destination.check().await?;
    let ranges = write_batch_ranges(dest, &writes, limits.max_records)?;
    let mut blobs_synced = 0usize;
    let mut readback_blobs = BTreeMap::new();
    for (cid, size) in &view.blobs {
        let bytes = read_spooled_blob(&mut source.spool, cid, *size).await?;
        match dest.get_blob(cid).await {
            Ok(existing) => {
                if existing != bytes {
                    return Err(StorageError::CidMismatch);
                }
            }
            Err(error) if error.is_blob_not_found() => {
                let reference = dest.upload_blob(&bytes, crate::mime::GENERIC_MIME).await?;
                check_uploaded_blob(&reference, &bytes)?;
                blobs_synced += 1;
                readback_blobs.insert(cid.clone(), *size);
            }
            Err(error) => return Err(error),
        }
    }
    // Read back every blob referenced by an affected record, including blobs
    // that already existed and were reused, not only newly uploaded ones.
    for record in &readback_records {
        for reference in referenced_blob_refs(&record.collection, &record.value)? {
            match readback_blobs.insert(reference.blob_cid.clone(), reference.size) {
                Some(previous) if previous != reference.size => {
                    return Err(StorageError::CidMismatch);
                }
                _ => {}
            }
        }
    }

    if writes.is_empty() {
        destination.check().await?;
    } else {
        publish_write_chunks(destination, &writes, &ranges).await?;
    }
    Ok(TransferOutcome {
        records_synced,
        blobs_synced,
        records: readback_records,
        blobs: readback_blobs,
    })
}

/// Lists every vault collection once and returns `(collection, rkey) -> CID`.
///
/// The destination index is built for lookup only; record values are dropped
/// after their CID is validated, so it does not retain a second vault view.
async fn capture_record_index<A: StorageAdapter>(
    adapter: &A,
    limits: &BackupLimits,
) -> Result<BTreeMap<(String, String), String>, StorageError> {
    let mut index = BTreeMap::new();
    let mut pages = 0usize;
    for collection in keytog_core::backup::VAULT_COLLECTIONS {
        let mut cursor: Option<String> = None;
        let mut seen = BTreeSet::new();
        loop {
            pages = pages.saturating_add(1);
            limits.check_pages(pages)?;
            let page = adapter
                .list_records(collection, cursor.as_deref(), 100)
                .await?;
            if page.records.is_empty() {
                if page.cursor.is_some() {
                    return Err(StorageError::MalformedArchive);
                }
                break;
            }
            for record in page.records {
                let (parsed_collection, rkey) = adapter.parse_record_uri(&record.uri)?;
                if parsed_collection != collection {
                    return Err(StorageError::InvalidPath);
                }
                let size = u64::try_from(datamodel::drisl_bytes(&record.value)?.len())
                    .map_err(|_| StorageError::ResourceLimit)?;
                limits.check_record_size(collection, &rkey, size)?;
                let cid = datamodel::record_cid(&record.value)?.to_string();
                if cid != record.cid {
                    return Err(StorageError::CidMismatch);
                }
                index.insert((collection.to_string(), rkey), cid);
                if index.len() > limits.max_records {
                    return Err(StorageError::ResourceLimit);
                }
            }
            match page.cursor {
                Some(next) => {
                    if !seen.insert(next.clone()) {
                        return Err(StorageError::MalformedArchive);
                    }
                    cursor = Some(next);
                }
                None => break,
            }
        }
    }
    Ok(index)
}

/// Reads one destination view back under a pinned revision and verifies the
/// exact manifest inventory, including every referenced blob's bytes.
///
/// Blobs are read one at a time, so memory stays bounded by one blob. The
/// destination revision is re-checked after every read to catch a concurrent
/// writer.
pub(crate) async fn read_back_manifest<B: StorageAdapter>(
    dest: &B,
    manifest: &BackupManifest,
    verify_ctx: &TransferVerifyContext<'_>,
    limits: &BackupLimits,
) -> Result<(), StorageError> {
    let fence = DestinationFence::pin_readback(dest).await?;
    let view = capture_view(dest, verify_ctx, limits).await?;
    if view.manifest.records != manifest.records || view.manifest.blobs != manifest.blobs {
        return Err(StorageError::CidMismatch);
    }
    for blob in &manifest.blobs {
        let bytes = dest.get_blob(&blob.blob_cid).await?;
        check_blob_bytes(&bytes, &blob.blob_cid, blob.size)?;
    }
    fence.check().await
}

async fn verify_destination<B: StorageAdapter>(
    dest: &B,
    manifest: &BackupManifest,
    verify_ctx: &TransferVerifyContext<'_>,
    limits: &BackupLimits,
    keep_chain: &[StoredKeepHead],
) -> Result<(), StorageError> {
    let verification_fence = DestinationFence::pin_readback(dest).await?;
    read_back_manifest(dest, manifest, verify_ctx, limits).await?;
    let _ = verify_town(dest, verify_ctx).await?;
    let _ = verify_castle(dest, verify_ctx).await?;
    let _ = verify_keep(dest, verify_ctx, keep_chain).await?;
    verification_fence.check().await
}

async fn verify_town<A: StorageAdapter>(
    adapter: &A,
    verify_ctx: &TransferVerifyContext<'_>,
) -> Result<Option<bool>, StorageError> {
    let Some(pin) = verify_ctx.town_pin else {
        return Ok(None);
    };
    if adapter
        .get_record(TOWN_HEAD_COLLECTION, "self")
        .await?
        .is_none()
    {
        // Destination probe: an absent Town is not an error.
        return Ok(None);
    }
    let summary = TownRepository::load(
        adapter,
        &NullAnchor,
        pin,
        &TownLoadLimits::new(100, 1_000_000, 256 * 1024 * 1024, 64, 200_000)?,
    )
    .await?;
    Ok(Some(summary.rollback_checked))
}

pub(crate) async fn verify_castle<A: StorageAdapter>(
    adapter: &A,
    verify_ctx: &TransferVerifyContext<'_>,
) -> Result<Option<ZoneHead<CastleHead>>, StorageError> {
    let Some(pin) = verify_ctx.castle_pin else {
        return Ok(None);
    };
    if adapter
        .get_record(CASTLE_HEAD_COLLECTION, "self")
        .await?
        .is_none()
    {
        // Destination probe: an absent Castle is not an error.
        return Ok(None);
    }
    let limits = CastleLoadLimits::default();
    let state = CastleRepository::load_state(adapter, pin, &NullCastleHead, &limits).await?;
    let head = state.head().verified(pin)?;
    let items = CastleRepository::list_items(adapter, pin, &state, &limits).await?;
    // Loading the state authenticates the head and every head-bound record but
    // does not link grants to citems. Verify every grant against a matching
    // item so a withheld item cannot hide a grant from preflight. A grant names
    // its object and epoch, not the citem rkey, so one item per (object, epoch)
    // is enough to check it.
    let mut items_by_object: BTreeMap<CastleId, Vec<&Citem>> = BTreeMap::new();
    for stored in &items {
        items_by_object
            .entry(stored.item().object_id())
            .or_default()
            .push(stored.item());
    }
    for grant in state.grants() {
        let Some(candidates) = items_by_object.get(&grant.object_id()) else {
            return Err(StorageError::NotFound);
        };
        let item = candidates
            .iter()
            .find(|item| item.epoch() == grant.epoch())
            .copied()
            .unwrap_or(candidates[0]);
        grant
            .verify(pin, &head, item)
            .map_err(StorageError::Castle)?;
    }
    Ok(Some(ZoneHead {
        head: state.head().clone(),
        cid: state.head_cid().to_string(),
    }))
}

pub(crate) async fn verify_keep<A: StorageAdapter>(
    adapter: &A,
    verify_ctx: &TransferVerifyContext<'_>,
    keep_chain: &[StoredKeepHead],
) -> Result<Option<ZoneHead<KeepHead>>, StorageError> {
    let Some(pin) = verify_ctx.keep_pin else {
        return Ok(None);
    };
    if adapter
        .get_record(KEEP_HEAD_COLLECTION, "self")
        .await?
        .is_none()
    {
        // Destination probe: an absent Keep is not an error.
        return Ok(None);
    }
    let limits = KeepLoadLimits::default();
    let store = FixedKeepHeadStore::new(keep_chain.to_vec());
    let state = KeepRepository::load_state(adapter, pin, &store, &NullKeepIndex, &limits).await?;
    KeepRepository::verify_items(adapter, pin, &state, &limits).await?;
    Ok(Some(ZoneHead {
        head: state.head().clone(),
        cid: state.head_cid().to_string(),
    }))
}

/// Requires independent sample evidence for every populated private zone.
///
/// A zone is populated when the manifest carries at least one `citem` or
/// `kitem`. A zone with only its signed head and envelopes has no object
/// content to decrypt, so it needs no sample.
fn require_populated_zone_samples(
    manifest: &BackupManifest,
    verify_ctx: &RestoreVerifyContext<'_>,
) -> Result<(), StorageError> {
    let populated = |collection: &str| {
        manifest
            .records
            .iter()
            .any(|entry| entry.collection == collection)
    };
    if populated("dev.keytog.citem")
        && verify_ctx
            .castle
            .as_ref()
            .is_none_or(|castle| castle.samples.is_empty())
    {
        return Err(StorageError::Config(
            "Castle restore requires an independent sample for a populated Castle zone",
        ));
    }
    if populated("dev.keytog.kitem")
        && verify_ctx
            .keep
            .as_ref()
            .is_none_or(|keep| keep.samples.is_empty())
    {
        return Err(StorageError::Config(
            "Keep restore requires an independent sample for a populated Keep zone",
        ));
    }
    Ok(())
}

fn manifest_cid<'a>(manifest: &'a BackupManifest, collection: &str) -> Option<&'a str> {
    manifest
        .records
        .iter()
        .find(|entry| entry.collection == collection && entry.rkey == "self")
        .map(|entry| entry.record_cid.as_str())
}

pub(crate) fn check_identity<A: StorageAdapter>(
    adapter: &A,
    verify_ctx: &TransferVerifyContext<'_>,
) -> Result<(), StorageError> {
    let repository_did = adapter.repository_did().ok_or(StorageError::Config(
        "adapter repository identity is missing",
    ))?;
    if repository_did != verify_ctx.repository_did {
        return Err(StorageError::Config("adapter repository does not match"));
    }
    let vault_id = adapter
        .vault_id()
        .ok_or(StorageError::Config("adapter vault identity is missing"))?;
    if vault_id != verify_ctx.vault_id {
        return Err(StorageError::Config("adapter vault does not match"));
    }
    let placement = adapter.placement();
    if !placement.transfer_compatible(verify_ctx.placement) {
        return Err(StorageError::Config(
            "adapter placement does not match the transfer",
        ));
    }
    if placement == Placement::Space || verify_ctx.placement == Placement::Space {
        return Err(StorageError::Config("Space transfers are not supported"));
    }
    let route = adapter.record_route()?;
    if route.repository_did() != verify_ctx.repository_did {
        return Err(StorageError::Config(
            "adapter record route has the wrong repository",
        ));
    }
    if route.is_space() {
        return Err(StorageError::Config("Space transfers are not supported"));
    }
    Ok(())
}

fn check_manifest_identity(
    manifest: &BackupManifest,
    verify_ctx: &TransferVerifyContext<'_>,
) -> Result<(), StorageError> {
    if manifest.vault_id != verify_ctx.vault_id
        || manifest.repository_did != verify_ctx.repository_did
        || manifest.namespace != verify_ctx.namespace
    {
        return Err(StorageError::Config("backup manifest identity mismatch"));
    }
    Ok(())
}

async fn ensure_empty<A: StorageAdapter>(adapter: &A) -> Result<(), StorageError> {
    for collection in keytog_core::backup::VAULT_COLLECTIONS {
        let page = adapter.list_records(collection, None, 1).await?;
        if !page.records.is_empty() {
            return Err(StorageError::Conflict);
        }
    }
    Ok(())
}

fn is_singleton(collection: &str) -> bool {
    matches!(
        collection,
        "dev.keytog.manifest"
            | "dev.keytog.townHead"
            | "dev.keytog.castleHead"
            | "dev.keytog.keepHead"
            | "dev.keytog.keepIndex"
    )
}

fn is_mutable_singleton(collection: &str) -> bool {
    is_singleton(collection)
}

fn is_zone_head(collection: &str) -> bool {
    matches!(collection, "dev.keytog.castleHead" | "dev.keytog.keepHead")
}

fn zone_policy_for<'a>(collection: &str, policy: &'a ReplacePolicy) -> Option<&'a ZonePolicy> {
    match collection {
        "dev.keytog.castleHead" | "dev.keytog.citem" => Some(&policy.castle),
        "dev.keytog.keepHead" | "dev.keytog.kitem" => Some(&policy.keep),
        _ => None,
    }
}

fn is_zone_item(collection: &str) -> bool {
    matches!(collection, "dev.keytog.citem" | "dev.keytog.kitem")
}

fn zone_item_replacement_allowed(
    collection: &str,
    policy: &ZonePolicy,
    source: &Value,
    dest: &Value,
) -> Result<bool, StorageError> {
    if !matches!(
        policy.continuity,
        ZoneContinuity::Identical | ZoneContinuity::Successor
    ) {
        return Ok(false);
    }
    match collection {
        "dev.keytog.citem" => {
            let source: Citem =
                serde_json::from_value(source.clone()).map_err(StorageError::Json)?;
            let dest: Citem = serde_json::from_value(dest.clone()).map_err(StorageError::Json)?;
            Ok(source.rkey() == dest.rkey()
                && source.object_id() == dest.object_id()
                && source.epoch() == dest.epoch()
                && source.sender_head_seq() >= dest.sender_head_seq())
        }
        "dev.keytog.kitem" => {
            let source: Kitem =
                serde_json::from_value(source.clone()).map_err(StorageError::Json)?;
            let dest: Kitem = serde_json::from_value(dest.clone()).map_err(StorageError::Json)?;
            Ok(source.rkey() == dest.rkey()
                && source.object_id() == dest.object_id()
                && source.epoch() == dest.epoch()
                && source.sender_head_seq() >= dest.sender_head_seq())
        }
        _ => Ok(false),
    }
}

fn singleton_sequence(collection: &str, value: &Value) -> Result<u64, StorageError> {
    let field = match collection {
        "dev.keytog.manifest" => "manifestSeq",
        "dev.keytog.townHead" => "entrySeq",
        "dev.keytog.castleHead" | "dev.keytog.keepHead" => "headSeq",
        "dev.keytog.keepIndex" => "indexSeq",
        _ => return Err(StorageError::Conflict),
    };
    value
        .get(field)
        .and_then(Value::as_u64)
        .ok_or(StorageError::InvalidRecord)
}

/// Disposable checkpoint stores used for read-only verification.
struct NullAnchor;

#[async_trait]
impl AnchorPublisher for NullAnchor {
    async fn append(&self, _anchor: &TownAnchor) -> Result<(), StorageError> {
        Ok(())
    }

    async fn latest(&self, _vault_id: &str) -> Result<Option<TownAnchor>, StorageError> {
        Ok(None)
    }
}

struct NullCastleHead;

#[async_trait]
impl CastleHeadStore for NullCastleHead {
    async fn append(&self, _head: &StoredCastleHead) -> Result<(), StorageError> {
        Ok(())
    }

    async fn latest(&self, _vault_id: &str) -> Result<Option<StoredCastleHead>, StorageError> {
        Ok(None)
    }
}

struct FixedKeepHeadStore {
    heads: Vec<StoredKeepHead>,
}

impl FixedKeepHeadStore {
    fn new(heads: Vec<StoredKeepHead>) -> Self {
        Self { heads }
    }
}

#[async_trait]
impl KeepHeadStore for FixedKeepHeadStore {
    async fn append(&self, head: &StoredKeepHead) -> Result<(), StorageError> {
        if self.heads.is_empty() {
            return Ok(());
        }
        if self.heads.last().is_some_and(|tail| {
            tail.head().head_seq() == head.head().head_seq() && tail.cid() == head.cid()
        }) {
            return Ok(());
        }
        Err(StorageError::Config(
            "Keep head store is fixed to the manifest chain",
        ))
    }

    async fn latest(&self, vault_id: &str) -> Result<Option<StoredKeepHead>, StorageError> {
        Ok(self
            .heads
            .iter()
            .rev()
            .find(|head| head.head().vault_id() == vault_id)
            .cloned())
    }

    async fn chain(&self, vault_id: &str) -> Result<Vec<StoredKeepHead>, StorageError> {
        Ok(self
            .heads
            .iter()
            .filter(|head| head.head().vault_id() == vault_id)
            .cloned()
            .collect())
    }
}

fn manifest_keep_chain(chain: &[StoredKeepHead]) -> Vec<BackupKeepHead> {
    chain
        .iter()
        .map(|stored| BackupKeepHead {
            head: stored.head().clone(),
            cid: stored.cid().to_string(),
        })
        .collect()
}

fn keep_pin_for_head(
    trust_pin: &KeepTrustPin,
    head: &KeepHead,
) -> Result<KeepTrustPin, StorageError> {
    let pk = XWingPublicKey::try_from(head.pk_recovery().as_slice())
        .map_err(|_| keytog_core::keep::KeepError::InvalidPublicKey)?;
    Ok(KeepTrustPin::new(
        trust_pin.repository_did(),
        trust_pin.vault_id(),
        &pk,
        trust_pin.principal_device_did_key(),
    )?)
}

/// Replays a manifest's carried Keep head chain against the caller's pin.
///
/// The returned entries are safe to feed to a Keep head checkpoint store. The
/// chain is optional: an empty chain returns an empty vector and leaves the
/// caller on the static principal-signed baseline.
///
/// # Errors
///
/// Returns [`StorageError::Config`] for a chain without a Keep pin,
/// [`StorageError::CidMismatch`] when the tip does not match the manifest
/// `keepHead`, and a Keep verification error for a tampered, truncated,
/// reordered, forked, or cross-vault chain.
pub fn validate_keep_head_chain(
    manifest: &BackupManifest,
    trust_pin: &KeepTrustPin,
    limits: &BackupLimits,
) -> Result<Vec<StoredKeepHead>, StorageError> {
    manifest.validate_with(limits)?;
    if manifest.keep_head_chain.is_empty() {
        return Ok(Vec::new());
    }
    let expected_tip = manifest
        .records
        .iter()
        .find(|record| record.collection == KEEP_HEAD_COLLECTION && record.rkey == "self")
        .map(|record| record.record_cid.as_str())
        .ok_or(StorageError::CidMismatch)?;
    let heads: Vec<KeepHead> = manifest
        .keep_head_chain
        .iter()
        .map(|entry| entry.head.clone())
        .collect();
    let pins = heads
        .iter()
        .map(|head| keep_pin_for_head(trust_pin, head))
        .collect::<Result<Vec<_>, _>>()?;
    let history = KeepLoadLimits::default().history_limits();
    let mut previous: Option<VerifiedKeepHead<'_>> = None;
    let mut stored = Vec::with_capacity(heads.len());
    for (index, head) in heads.iter().enumerate() {
        let verified = match &previous {
            None => head.verified_with_limits(&pins[index], &history)?,
            Some(previous) if head.pk_recovery() == previous.head().pk_recovery() => {
                head.verified_successor_with_limits(&pins[index], previous, &history)?
            }
            Some(previous) => {
                head.verified_resplit_successor_with_limits(&pins[index], previous, &history)?
            }
        };
        stored.push(StoredKeepHead::from_replayed(
            head.clone(),
            manifest.keep_head_chain[index].cid.clone(),
            trust_pin,
        )?);
        previous = Some(verified);
    }
    if stored.last().map(StoredKeepHead::cid) != Some(expected_tip) {
        return Err(StorageError::CidMismatch);
    }
    Ok(stored)
}

fn manifest_keep_head_store(
    manifest: &BackupManifest,
    verify_ctx: &TransferVerifyContext<'_>,
    limits: &BackupLimits,
) -> Result<Vec<StoredKeepHead>, StorageError> {
    if manifest.keep_head_chain.is_empty() {
        return Ok(Vec::new());
    }
    let pin = verify_ctx.keep_pin.ok_or(StorageError::Config(
        "Keep pin is required for a manifest Keep head chain",
    ))?;
    validate_keep_head_chain(manifest, pin, limits)
}

struct NullKeepIndex;

#[async_trait]
impl KeepIndexStore for NullKeepIndex {
    async fn append(
        &self,
        _index: &StoredKeepIndex,
        _head: &keytog_core::keep::VerifiedKeepHead<'_>,
    ) -> Result<(), StorageError> {
        Ok(())
    }

    async fn latest(
        &self,
        _vault_id: &str,
        _head: &keytog_core::keep::VerifiedKeepHead<'_>,
    ) -> Result<Option<StoredKeepIndex>, StorageError> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{MemoryAdapter, Placement};
    use serde_json::json;

    const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";
    const SPACE_DID: &str = "did:plc:zyxwvutsrqponmlkjihgfedcba";
    const SPACE_TYPE: &str = "dev.keytog.castleSpace";
    const VAULT_ID: &str = "11111111-1111-1111-1111-111111111111";
    const COLLECTION: &str = "dev.keytog.entry";

    fn context(placement: Placement) -> TransferVerifyContext<'static> {
        TransferVerifyContext {
            vault_id: VAULT_ID,
            repository_did: REPOSITORY,
            placement,
            namespace: "dev.keytog",
            town_pin: None,
            castle_pin: None,
            keep_pin: None,
        }
    }

    #[tokio::test]
    async fn capture_view_accepts_public_and_space_qualified_record_uris() {
        let value = json!({"$type": COLLECTION});
        let public = MemoryAdapter::new(REPOSITORY)
            .expect("public adapter")
            .with_vault_id(VAULT_ID)
            .expect("vault");
        public
            .create_record(COLLECTION, "000000000001", &value)
            .await
            .expect("public record");
        let space = MemoryAdapter::new(REPOSITORY)
            .expect("space adapter")
            .with_vault_id(VAULT_ID)
            .expect("vault")
            .with_space_route(SPACE_DID, SPACE_TYPE, "self")
            .expect("space route");
        space
            .create_record(COLLECTION, "000000000001", &value)
            .await
            .expect("space record");

        let limits = BackupLimits::DEFAULT;
        let public_view = capture_view(&public, &context(Placement::Public), &limits)
            .await
            .expect("public capture");
        let space_view = capture_view(&space, &context(Placement::Space), &limits)
            .await
            .expect("space capture");
        let public_record = public_view
            .records
            .iter()
            .find(|(collection, _, _)| collection == COLLECTION)
            .expect("public record view");
        let space_record = space_view
            .records
            .iter()
            .find(|(collection, _, _)| collection == COLLECTION)
            .expect("space record view");
        assert_eq!(public_record.0, space_record.0);
        assert_eq!(public_record.1, space_record.1);
        assert_eq!(public_record.1, "000000000001");
    }

    struct NoIdentity;

    #[async_trait]
    impl StorageAdapter for NoIdentity {
        async fn get_record(
            &self,
            _collection: &str,
            _rkey: &str,
        ) -> Result<Option<crate::storage::StoredRecord>, StorageError> {
            Err(StorageError::Config("unused"))
        }

        async fn list_records(
            &self,
            _collection: &str,
            _cursor: Option<&str>,
            _limit: u8,
        ) -> Result<crate::storage::RecordPage, StorageError> {
            Err(StorageError::Config("unused"))
        }

        async fn create_record(
            &self,
            _collection: &str,
            _rkey: &str,
            _value: &Value,
        ) -> Result<crate::storage::RecordRef, StorageError> {
            Err(StorageError::Config("unused"))
        }

        async fn put_record(
            &self,
            _collection: &str,
            _rkey: &str,
            _value: &Value,
            _swap_cid: Option<&str>,
        ) -> Result<crate::storage::RecordRef, StorageError> {
            Err(StorageError::Config("unused"))
        }

        async fn delete_record(&self, _collection: &str, _rkey: &str) -> Result<(), StorageError> {
            Err(StorageError::Config("unused"))
        }

        async fn upload_blob(
            &self,
            _bytes: &[u8],
            _content_type: &str,
        ) -> Result<crate::storage::BlobRef, StorageError> {
            Err(StorageError::Config("unused"))
        }

        async fn get_blob(&self, _cid: &str) -> Result<Vec<u8>, StorageError> {
            Err(StorageError::Config("unused"))
        }

        async fn apply_writes(&self, _writes: &[RecordWrite]) -> Result<(), StorageError> {
            Err(StorageError::Config("unused"))
        }
    }

    #[test]
    fn transfer_rejects_a_missing_repository_identity() {
        let result = check_identity(&NoIdentity, &context(Placement::Public));
        assert!(
            matches!(result, Err(StorageError::Config(_))),
            "missing repository identity was accepted: {result:?}"
        );
    }

    #[tokio::test]
    async fn transfer_requires_an_explicit_vault_identity_before_reading() {
        let adapter = MemoryAdapter::new(REPOSITORY).expect("adapter without vault");
        let result = plan_backup(
            &adapter,
            &context(Placement::Public),
            &BackupLimits::DEFAULT,
        )
        .await;
        assert!(
            matches!(result, Err(StorageError::Config(_))),
            "missing vault identity was accepted: {result:?}"
        );
    }

    #[tokio::test]
    async fn transfer_refuses_space_sources_and_cross_placement_destinations() {
        let public = MemoryAdapter::new(REPOSITORY)
            .expect("public adapter")
            .with_vault_id(VAULT_ID)
            .expect("vault");
        let space = MemoryAdapter::new(REPOSITORY)
            .expect("space adapter")
            .with_vault_id(VAULT_ID)
            .expect("vault")
            .with_space_route(SPACE_DID, SPACE_TYPE, "self")
            .expect("space route");

        let source = plan_backup(&space, &context(Placement::Space), &BackupLimits::DEFAULT).await;
        assert!(
            matches!(source, Err(StorageError::Config(_))),
            "Space source was accepted: {source:?}"
        );

        let destination = backup_vault(
            &public,
            &space,
            &context(Placement::Public),
            &BackupLimits::DEFAULT,
        )
        .await;
        assert!(
            matches!(destination, Err(StorageError::Config(_))),
            "cross-placement destination was accepted: {destination:?}"
        );
    }
}
