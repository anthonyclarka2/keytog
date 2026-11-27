//! Guarded multi-replica sync.
//!
//! `sync_replica` copies missing blobs and records from a trusted source view
//! into a compatible destination behind one destination revision CAS. It never
//! deletes destination-only records, rejects diverging replacements without
//! signed continuity evidence, refuses a terminal post-shred Keep, and never
//! repopulates absent records.

use keytog_core::backup::{BackupLimits, SyncReport};

use crate::backup::{
    DestinationFence, PinnedSource, ReplacePolicy, TransferVerifyContext, plan_backup,
    transfer_missing, verify_castle, verify_keep,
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
    let destination = DestinationFence::pin(dest).await?;
    reject_terminal_keep(dest).await?;

    let source = PinnedSource::capture(source, verify_ctx, limits, &[]).await?;
    let mut source = source.prepare(verify_ctx).await?;
    let policy = ReplacePolicy {
        castle_newer: match source.heads.castle {
            Some(sequence) => verify_castle(dest, verify_ctx)
                .await?
                .is_none_or(|current| sequence > current),
            None => false,
        },
        keep_newer: match source.heads.keep {
            Some(sequence) => verify_keep(dest, verify_ctx, &[])
                .await?
                .is_none_or(|current| sequence > current),
            None => false,
        },
    };
    let (records_synced, blobs_synced) =
        transfer_missing(&mut source, &destination, limits, &policy).await?;
    Ok(SyncReport {
        records_synced,
        blobs_synced,
    })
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
