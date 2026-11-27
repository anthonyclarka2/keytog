//! Replica sync command handler.

use keytog_atproto::{LocalReplicaAdapter, StorageAdapter, TransferVerifyContext};
use keytog_core::backup::BackupLimits;

use crate::cli::SyncArgs;
use crate::commands::print_json;
use crate::error::{CliError, ExitCode};
use crate::session::VaultSession;

pub async fn sync(session: &VaultSession, args: &SyncArgs, dry_run: bool) -> Result<(), CliError> {
    let read_only = args.noop || dry_run;
    if args.source == session.config.replica_path {
        return run(session, &session.adapter, args, dry_run).await;
    }
    let source = if read_only {
        LocalReplicaAdapter::open_read_only(
            &args.source,
            &session.config.repository_did,
            &session.config.vault_id,
        )
        .await?
    } else {
        LocalReplicaAdapter::open(
            &args.source,
            &session.config.repository_did,
            &session.config.vault_id,
        )
        .await?
    };
    run(session, &source, args, dry_run).await
}

/// Opens an existing sync destination read-only, matching the failures of the
/// writable open without creating, recovering, or locking anything.
///
/// A missing destination, or a directory without replica metadata, is a valid
/// target because the writable open would create it.
async fn open_existing_destination(
    session: &VaultSession,
    dest: &std::path::Path,
) -> Result<Option<LocalReplicaAdapter>, CliError> {
    match tokio::fs::symlink_metadata(dest).await {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(CliError::conflict(
                    "sync destination is not a regular directory",
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(CliError::internal(format!(
                "cannot inspect sync destination: {error}"
            )));
        }
    }
    match tokio::fs::symlink_metadata(dest.join("replica.json")).await {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(CliError::internal(format!(
                "cannot inspect sync destination metadata: {error}"
            )));
        }
    }
    let dest = LocalReplicaAdapter::open_read_only(
        dest,
        &session.config.repository_did,
        &session.config.vault_id,
    )
    .await?;
    Ok(Some(dest))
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
        placement: keytog_atproto::Placement::Local,
        namespace: &session.config.namespace,
        town_pin: Some(&session.town_pin),
        castle_pin: Some(&session.town_pin),
        keep_pin: Some(&session.keep_pin),
    };
    let limits = BackupLimits::DEFAULT;
    if dry_run {
        if args.noop {
            // `--noop` always requires an existing, readable destination, even
            // in dry-run; surface the same open error the real path returns.
            let _ = LocalReplicaAdapter::open_read_only(
                &args.dest,
                &session.config.repository_did,
                &session.config.vault_id,
            )
            .await?;
        }
        let manifest = keytog_atproto::plan_backup(source, &transfer, &limits).await?;
        let source_records = manifest.records.len();
        let source_blobs = manifest.blobs.len();
        let mut destination_records = 0usize;
        let mut destination_blobs = 0usize;
        let mut planned_records = source_records;
        let mut planned_blobs = source_blobs;
        let mut conflicts = 0usize;
        let mut matches = None;
        if let Some(dest) = open_existing_destination(session, &args.dest).await? {
            let dest_manifest = keytog_atproto::plan_backup(&dest, &transfer, &limits).await?;
            destination_records = dest_manifest.records.len();
            destination_blobs = dest_manifest.blobs.len();
            let source_map: std::collections::BTreeMap<_, _> = manifest
                .records
                .iter()
                .map(|record| {
                    (
                        (record.collection.as_str(), record.rkey.as_str()),
                        record.record_cid.as_str(),
                    )
                })
                .collect();
            let dest_map: std::collections::BTreeMap<_, _> = dest_manifest
                .records
                .iter()
                .map(|record| {
                    (
                        (record.collection.as_str(), record.rkey.as_str()),
                        record.record_cid.as_str(),
                    )
                })
                .collect();
            planned_records = source_map
                .iter()
                .filter(|(key, cid)| dest_map.get(*key).is_none_or(|existing| existing != *cid))
                .count();
            conflicts = source_map
                .iter()
                .filter(|(key, cid)| dest_map.get(*key).is_some_and(|existing| existing != *cid))
                .count();
            let dest_blob_set: std::collections::BTreeSet<_> = dest_manifest
                .blobs
                .iter()
                .map(|blob| blob.blob_cid.as_str())
                .collect();
            planned_blobs = manifest
                .blobs
                .iter()
                .filter(|blob| !dest_blob_set.contains(blob.blob_cid.as_str()))
                .count();
            matches = Some(
                manifest.records == dest_manifest.records && manifest.blobs == dest_manifest.blobs,
            );
        }
        print_json(&serde_json::json!({
            "dryRun": true,
            "sourceRecords": source_records,
            "sourceBlobs": source_blobs,
            "destinationRecords": destination_records,
            "destinationBlobs": destination_blobs,
            "plannedRecords": planned_records,
            "plannedBlobs": planned_blobs,
            "conflicts": conflicts,
            "match": matches,
        }))?;
        if conflicts > 0 {
            return Err(CliError::conflict(
                "destination records conflict with the source",
            ));
        }
        if args.noop && matches == Some(false) {
            return Err(CliError::conflict("replicas differed"));
        }
        if args.noop && matches.is_none() {
            return Err(CliError::new(
                ExitCode::NotFound,
                "sync destination is missing",
            ));
        }
        return Ok(());
    }
    if args.noop {
        let dest = LocalReplicaAdapter::open_read_only(
            &args.dest,
            &session.config.repository_did,
            &session.config.vault_id,
        )
        .await?;
        if !keytog_atproto::replicas_match(source, &dest, &transfer, &limits).await? {
            return Err(CliError::conflict("replicas differed"));
        }
        return print_json(&serde_json::json!({
            "recordsSynced": 0,
            "blobsSynced": 0,
        }));
    }
    let dest = LocalReplicaAdapter::open(
        &args.dest,
        &session.config.repository_did,
        &session.config.vault_id,
    )
    .await?;
    let report = keytog_atproto::sync_replica(source, &dest, &transfer, &limits).await?;
    print_json(&serde_json::json!({
        "recordsSynced": report.records_synced,
        "blobsSynced": report.blobs_synced,
    }))
}
