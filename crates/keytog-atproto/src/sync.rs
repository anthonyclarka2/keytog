//! Guarded multi-replica sync.
//!
//! `sync_replica` copies missing blobs and records from a trusted source view
//! into a compatible destination behind one destination revision CAS. It never
//! deletes destination-only records, rejects diverging replacements unless the
//! source zone head is the destination head's direct verified successor (or
//! the heads are identical and the item reseal does not roll back its sender),
//! refuses a terminal post-shred Keep, and never repopulates absent records.

use keytog_core::backup::{BackupLimits, SyncReport};
use keytog_core::castle::CastleHead;
use keytog_core::datamodel;
use keytog_core::keep::KeepHead;

use crate::backup::{
    DestinationFence, PinnedSource, ReplacePolicy, TransferOutcome, TransferVerifyContext,
    ZoneContinuity, ZoneHead, ZonePolicy, check_blob_bytes, plan_backup, transfer_missing,
    verify_castle, verify_keep,
};
use crate::storage::{StorageAdapter, StorageError};

/// Converges `dest` toward one bounded source view.
///
/// # Errors
///
/// Returns [`StorageError::Conflict`] for aliased or diverging identities, an
/// ambiguous destination revision, a terminal Keep destination, or a
/// conflicting replacement; [`StorageError::Config`] for an unbound adapter
/// or an unsupported destination.
pub async fn sync_replica<A, B>(
    source: &A,
    dest: &B,
    verify_ctx: &TransferVerifyContext<'_>,
    limits: &BackupLimits,
) -> Result<SyncReport, StorageError>
where
    A: StorageAdapter,
    B: StorageAdapter,
{
    limits.validate()?;
    check_identity(source, verify_ctx)?;
    check_identity(dest, verify_ctx)?;
    let mut destination = DestinationFence::pin(dest).await?;
    reject_terminal_keep(dest).await?;

    let source = PinnedSource::capture(source, verify_ctx, limits, &[]).await?;
    let mut source = source.prepare(verify_ctx).await?;
    let castle_policy = match source.heads.castle.as_ref() {
        Some(source_head) => {
            let dest_head = verify_castle(dest, verify_ctx).await?;
            zone_policy(
                Some(source_head),
                dest_head.as_ref(),
                |source: &CastleHead, dest: &CastleHead| source.check_successor(dest).is_ok(),
            )
        }
        None => ZonePolicy::absent(),
    };
    let keep_policy = match source.heads.keep.as_ref() {
        Some(source_head) => {
            let dest_head = verify_keep(dest, verify_ctx, &[]).await?;
            let pin = verify_ctx.keep_pin.ok_or(StorageError::Config(
                "Keep pin is required for Keep continuity",
            ))?;
            zone_policy(
                Some(source_head),
                dest_head.as_ref(),
                |source: &KeepHead, dest: &KeepHead| {
                    dest.verified(pin)
                        .ok()
                        .is_some_and(|previous| source.verified_successor(pin, &previous).is_ok())
                },
            )
        }
        None => ZonePolicy::absent(),
    };
    let policy = ReplacePolicy {
        castle: castle_policy,
        keep: keep_policy,
    };
    let outcome = transfer_missing(&mut source, &mut destination, limits, &policy).await?;
    read_back_sync(dest, &outcome, verify_ctx).await?;
    Ok(SyncReport {
        records_synced: outcome.records_synced,
        blobs_synced: outcome.blobs_synced,
    })
}

fn zone_policy<H>(
    source: Option<&ZoneHead<H>>,
    dest: Option<&ZoneHead<H>>,
    is_successor: impl Fn(&H, &H) -> bool,
) -> ZonePolicy {
    let source_head_cid = source.map(|head| head.cid.clone());
    let dest_head_cid = dest.map(|head| head.cid.clone());
    let continuity = match (source, dest) {
        (Some(source), Some(dest)) if source.cid == dest.cid => ZoneContinuity::Identical,
        (Some(source), Some(dest)) if is_successor(&source.head, &dest.head) => {
            ZoneContinuity::Successor
        }
        (Some(_), Some(_)) => ZoneContinuity::Independent,
        _ => ZoneContinuity::Absent,
    };
    ZonePolicy {
        source_head_cid,
        dest_head_cid,
        continuity,
    }
}

/// Reads every affected record and associated blob back from the destination.
async fn read_back_sync<B: StorageAdapter>(
    dest: &B,
    outcome: &TransferOutcome,
    verify_ctx: &TransferVerifyContext<'_>,
) -> Result<(), StorageError> {
    if outcome.records.is_empty() && outcome.blobs.is_empty() {
        return Ok(());
    }
    let fence = DestinationFence::pin_readback(dest).await?;
    for record in &outcome.records {
        let stored = dest
            .get_record(&record.collection, &record.rkey)
            .await?
            .ok_or(StorageError::NotFound)?;
        let expected_uri = format!(
            "at://{}/{}/{}",
            verify_ctx.repository_did, record.collection, record.rkey
        );
        if stored.uri != expected_uri
            || stored.cid != record.cid
            || datamodel::record_cid(&stored.value)?.to_string() != record.cid
            || stored.value != record.value
        {
            return Err(StorageError::CidMismatch);
        }
    }
    for (cid, size) in &outcome.blobs {
        let bytes = dest.get_blob(cid).await?;
        check_blob_bytes(&bytes, cid, *size)?;
    }
    fence.check().await
}

/// Compares two replicas symmetrically without writing to either.
///
/// Both sides are captured through [`plan_backup`], which bounds the inventory
/// with `limits`, verifies record and blob CIDs, and runs the pinned zone
/// verifiers. The replicas match only when every record CID and every
/// referenced blob CID and size is identical in both directions, so a
/// destination-only record is a difference even though [`sync_replica`] would
/// leave it in place.
///
/// # Errors
///
/// Returns identity, inventory, missing-blob, or verification errors from
/// either side.
pub async fn replicas_match<A, B>(
    source: &A,
    dest: &B,
    verify_ctx: &TransferVerifyContext<'_>,
    limits: &BackupLimits,
) -> Result<bool, StorageError>
where
    A: StorageAdapter,
    B: StorageAdapter,
{
    limits.validate()?;
    check_identity(source, verify_ctx)?;
    check_identity(dest, verify_ctx)?;
    let source = plan_backup(source, verify_ctx, limits).await?;
    let dest = plan_backup(dest, verify_ctx, limits).await?;
    Ok(source.records == dest.records && source.blobs == dest.blobs)
}

fn check_identity<A: StorageAdapter>(
    adapter: &A,
    verify_ctx: &TransferVerifyContext<'_>,
) -> Result<(), StorageError> {
    if let Some(did) = adapter.repository_did()
        && did != verify_ctx.repository_did
    {
        return Err(StorageError::Config("adapter repository does not match"));
    }
    if let Some(vault) = adapter.vault_id()
        && vault != verify_ctx.vault_id
    {
        return Err(StorageError::Config("adapter vault does not match"));
    }
    Ok(())
}

async fn reject_terminal_keep<B: StorageAdapter>(dest: &B) -> Result<(), StorageError> {
    let head = dest.get_record("dev.keytog.keepHead", "self").await?;
    let index = dest.get_record("dev.keytog.keepIndex", "self").await?;
    if head.is_some() && index.is_none() {
        return Err(StorageError::Conflict);
    }
    Ok(())
}
