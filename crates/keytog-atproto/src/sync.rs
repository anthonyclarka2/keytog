//! Guarded multi-replica sync.
//!
//! `sync_replica` copies missing blobs and records from a trusted source view
//! into a compatible destination behind one destination revision CAS. It never
//! deletes destination-only records, rejects diverging replacements without
//! signed continuity evidence, refuses a terminal post-shred Keep, and never
//! repopulates absent records.

use keytog_core::backup::{BackupLimits, SyncReport};

use crate::backup::{
    DestinationFence, ReplacePolicy, TransferVerifyContext, capture_view, transfer_missing,
};
use crate::castle_repo::{CastleLoadLimits, CastleRepository};
use crate::keep_repo::{KeepLoadLimits, KeepRepository};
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

    let view = capture_view(source, verify_ctx, limits).await?;
    let policy = ReplacePolicy {
        castle_newer: castle_is_newer(source, dest, verify_ctx).await?,
        keep_newer: keep_is_newer(source, dest, verify_ctx).await?,
    };
    let (records_synced, blobs_synced) =
        transfer_missing(source, &destination, &view, limits, &policy).await?;
    Ok(SyncReport {
        records_synced,
        blobs_synced,
    })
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

async fn castle_is_newer<A: StorageAdapter, B: StorageAdapter>(
    source: &A,
    dest: &B,
    verify_ctx: &TransferVerifyContext<'_>,
) -> Result<bool, StorageError> {
    let Some(pin) = verify_ctx.castle_pin else {
        return Ok(false);
    };
    let source_state =
        match CastleRepository::load_state(source, pin, &NullCastle, &CastleLoadLimits::default())
            .await
        {
            Ok(state) => state,
            Err(StorageError::NotFound) => return Ok(false),
            Err(error) => return Err(error),
        };
    let dest_state =
        match CastleRepository::load_state(dest, pin, &NullCastle, &CastleLoadLimits::default())
            .await
        {
            Ok(state) => state,
            Err(StorageError::NotFound) => return Ok(true),
            Err(error) => return Err(error),
        };
    Ok(source_state.head().head_seq() > dest_state.head().head_seq())
}

async fn keep_is_newer<A: StorageAdapter, B: StorageAdapter>(
    source: &A,
    dest: &B,
    verify_ctx: &TransferVerifyContext<'_>,
) -> Result<bool, StorageError> {
    let Some(pin) = verify_ctx.keep_pin else {
        return Ok(false);
    };
    let source_state = match KeepRepository::load_state(
        source,
        pin,
        &NullKeepHead,
        &NullKeepIndex,
        &KeepLoadLimits::default(),
    )
    .await
    {
        Ok(state) => state,
        Err(StorageError::NotFound) => return Ok(false),
        Err(error) => return Err(error),
    };
    let dest_state = match KeepRepository::load_state(
        dest,
        pin,
        &NullKeepHead,
        &NullKeepIndex,
        &KeepLoadLimits::default(),
    )
    .await
    {
        Ok(state) => state,
        Err(StorageError::NotFound) => return Ok(true),
        Err(error) => return Err(error),
    };
    Ok(source_state.head().head_seq() > dest_state.head().head_seq())
}

struct NullCastle;

#[async_trait::async_trait]
impl crate::castle_checkpoint::CastleHeadStore for NullCastle {
    async fn append(
        &self,
        _head: &crate::castle_checkpoint::StoredCastleHead,
    ) -> Result<(), StorageError> {
        Ok(())
    }

    async fn latest(
        &self,
        _vault_id: &str,
    ) -> Result<Option<crate::castle_checkpoint::StoredCastleHead>, StorageError> {
        Ok(None)
    }
}

struct NullKeepHead;

#[async_trait::async_trait]
impl crate::keep_checkpoint::KeepHeadStore for NullKeepHead {
    async fn append(
        &self,
        _head: &crate::keep_checkpoint::StoredKeepHead,
    ) -> Result<(), StorageError> {
        Ok(())
    }

    async fn latest(
        &self,
        _vault_id: &str,
    ) -> Result<Option<crate::keep_checkpoint::StoredKeepHead>, StorageError> {
        Ok(None)
    }

    async fn chain(
        &self,
        _vault_id: &str,
    ) -> Result<Vec<crate::keep_checkpoint::StoredKeepHead>, StorageError> {
        Ok(Vec::new())
    }
}

struct NullKeepIndex;

#[async_trait::async_trait]
impl crate::keep_checkpoint::KeepIndexStore for NullKeepIndex {
    async fn append(
        &self,
        _index: &crate::keep_checkpoint::StoredKeepIndex,
        _head: &keytog_core::keep::VerifiedKeepHead<'_>,
    ) -> Result<(), StorageError> {
        Ok(())
    }

    async fn latest(
        &self,
        _vault_id: &str,
        _head: &keytog_core::keep::VerifiedKeepHead<'_>,
    ) -> Result<Option<crate::keep_checkpoint::StoredKeepIndex>, StorageError> {
        Ok(None)
    }
}
