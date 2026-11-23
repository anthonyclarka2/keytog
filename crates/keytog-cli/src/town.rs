//! Town command handlers.

use keytog_atproto::{StorageAdapter, TownLoadLimits, TownRepository};
use serde::Serialize;

use crate::cli::{TownListArgs, TownPublishArgs, TownZoneArgs};
use crate::commands::{
    bounded_payload, consequence, print_json, read_payload_json, require_list_limit,
};
use crate::error::CliError;
use crate::session::VaultSession;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PublishReport {
    entry_seq: u64,
    entry_head: Option<String>,
    dry_run: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VerifyReport {
    manifest_seq: u64,
    entry_seq: u64,
    entry_head: Option<String>,
    entry_count: u64,
    rollback_checked: bool,
    local_checkpoint_warning: &'static str,
}

/// Publishes one Town payload.
pub async fn publish(
    session: &VaultSession,
    args: &TownPublishArgs,
    dry_run: bool,
) -> Result<(), CliError> {
    suite_consequence();
    let payload = read_payload_json(&args.payload_file, bounded_payload(false))?;
    let (mut writer, head) = session.town_writer().await?;
    let (entry, new_head) = writer.append(&head, payload, crate::commands::unix_now())?;
    if !dry_run {
        TownRepository::append(&session.adapter, &session.town_pin, &entry, &new_head).await?;
    }
    print_json(&PublishReport {
        entry_seq: entry.seq(),
        entry_head: new_head.entry_head().map(ToString::to_string),
        dry_run,
    })
}

/// Verifies the complete Town and the local anchor.
pub async fn verify(session: &VaultSession, _args: &TownZoneArgs) -> Result<(), CliError> {
    let limits = town_limits()?;
    let summary = TownRepository::load(
        &session.adapter,
        &session.anchors,
        &session.town_pin,
        &limits,
    )
    .await?;
    print_json(&VerifyReport {
        manifest_seq: summary.manifest_seq,
        entry_seq: summary.entry_seq,
        entry_head: summary.entry_head.clone(),
        entry_count: summary.entry_count,
        rollback_checked: summary.rollback_checked,
        local_checkpoint_warning: "Local checkpoint. Not an external witness.",
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ListedEntry {
    rkey: String,
    cid: String,
    value: serde_json::Value,
}

/// Lists verified Town entries.
pub async fn list(session: &VaultSession, args: &TownListArgs) -> Result<(), CliError> {
    require_list_limit(args.limit)?;
    let limits = town_limits()?;
    let summary = TownRepository::load(
        &session.adapter,
        &session.anchors,
        &session.town_pin,
        &limits,
    )
    .await?;
    let mut entries = Vec::new();
    let mut cursor: Option<String> = None;
    while entries.len() < args.limit {
        let page = session
            .adapter
            .list_records(keytog_core::town::ENTRY_TYPE, cursor.as_deref(), 100)
            .await?;
        if page.records.is_empty() {
            break;
        }
        for record in page.records {
            if entries.len() >= args.limit {
                break;
            }
            entries.push(ListedEntry {
                rkey: record
                    .uri
                    .rsplit('/')
                    .next()
                    .unwrap_or_default()
                    .to_string(),
                cid: record.cid,
                value: record.value,
            });
        }
        match page.cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "entries": entries,
            "rollbackChecked": summary.rollback_checked,
            "localCheckpointWarning": "Local checkpoint. Not an external witness.",
        }))?
    );
    Ok(())
}

fn town_limits() -> Result<TownLoadLimits, CliError> {
    Ok(TownLoadLimits::new(
        100,
        1_000_000,
        256 * 1024 * 1024,
        64,
        200_000,
    )?)
}

fn suite_consequence() {
    consequence("Readable by anyone on the network");
}
