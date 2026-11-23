//! Replica sync command handler.

use keytog_atproto::{LocalReplicaAdapter, StorageAdapter, TransferVerifyContext};
use keytog_core::backup::BackupLimits;

use crate::cli::SyncArgs;
use crate::commands::print_json;
use crate::error::CliError;
use crate::session::VaultSession;

pub async fn sync(session: &VaultSession, args: &SyncArgs, dry_run: bool) -> Result<(), CliError> {
    if args.source == session.config.replica_path {
        return run(session, &session.adapter, args, dry_run).await;
    }
    let source = LocalReplicaAdapter::open(
        &args.source,
        &session.config.repository_did,
        &session.config.vault_id,
    )
    .await?;
    run(session, &source, args, dry_run).await
}

async fn run<A: StorageAdapter>(
    session: &VaultSession,
    source: &A,
    args: &SyncArgs,
    dry_run: bool,
) -> Result<(), CliError> {
    let transfer = TransferVerifyContext {
        vault_id: &session.config.vault_id,
        repository_did: &session.config.repository_did,
        namespace: &session.config.namespace,
        town_pin: Some(&session.town_pin),
        castle_pin: Some(&session.town_pin),
        keep_pin: Some(&session.keep_pin),
    };
    let limits = BackupLimits::DEFAULT;
    if dry_run {
        let manifest = keytog_atproto::plan_backup(source, &transfer, &limits).await?;
        return print_json(&serde_json::json!({
            "dryRun": true,
            "sourceRecords": manifest.records.len(),
            "sourceBlobs": manifest.blobs.len(),
        }));
    }
    let dest = LocalReplicaAdapter::open(
        &args.dest,
        &session.config.repository_did,
        &session.config.vault_id,
    )
    .await?;
    let report = keytog_atproto::sync_replica(source, &dest, &transfer, &limits).await?;
    if args.noop && (report.records_synced != 0 || report.blobs_synced != 0) {
        return Err(CliError::conflict("replicas differed"));
    }
    print_json(&serde_json::json!({
        "recordsSynced": report.records_synced,
        "blobsSynced": report.blobs_synced,
    }))
}
