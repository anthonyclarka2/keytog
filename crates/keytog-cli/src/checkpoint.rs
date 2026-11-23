//! Explicit local checkpoint command.

use keytog_atproto::{AnchorPublisher, CastleRepository, KeepRepository};
use keytog_core::town::TownAnchor;
use serde::Serialize;

use crate::cli::ZoneArg;
use crate::commands::{print_json, unix_now};
use crate::error::CliError;
use crate::session::VaultSession;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CheckpointReport {
    zone: &'static str,
    rollback_checked: bool,
    head_cid: String,
    sequence: u64,
    local_checkpoint_warning: &'static str,
}

/// Writes or verifies one explicit local checkpoint.
pub async fn checkpoint(
    session: &VaultSession,
    zone: ZoneArg,
    dry_run: bool,
) -> Result<(), CliError> {
    match zone {
        ZoneArg::Town => {
            let (manifest, head) = keytog_atproto::TownRepository::read_state(
                &session.adapter,
                &session.town_pin,
                None,
            )
            .await?;
            let anchor = TownAnchor::new(
                &manifest,
                &head,
                &session.town_pin,
                unix_now(),
                &session.tak,
            )?;
            let head_cid = head.record_cid()?.to_string();
            if !dry_run {
                session.anchors.append(&anchor).await?;
            }
            print_json(&CheckpointReport {
                zone: "town",
                rollback_checked: true,
                head_cid,
                sequence: head.entry_seq(),
                local_checkpoint_warning: "Local checkpoint. Not an external witness.",
            })
        }
        ZoneArg::Castle => {
            let state = session.castle_state().await?;
            state.require_checked().map_err(|_| {
                CliError::verification(
                    "Castle head has a sequence gap; the checkpoint is not rollback-checked",
                )
            })?;
            if !dry_run {
                // `load_state` advances the checkpoint only through a direct
                // successor; an unchecked state already failed above.
                CastleRepository::load_state(
                    &session.adapter,
                    &session.town_pin,
                    &session.castle_store,
                    &keytog_atproto::CastleLoadLimits::default(),
                )
                .await?;
            }
            print_json(&CheckpointReport {
                zone: "castle",
                rollback_checked: true,
                head_cid: state.head_cid().to_string(),
                sequence: state.head().head_seq(),
                local_checkpoint_warning: "Local checkpoint. Not an external witness.",
            })
        }
        ZoneArg::Keep => {
            let state = session.keep_state().await?;
            state.require_checked().map_err(|_| {
                CliError::verification(
                    "Keep head or index has a sequence gap; the checkpoint is not rollback-checked",
                )
            })?;
            if !dry_run {
                KeepRepository::load_state(
                    &session.adapter,
                    &session.keep_pin,
                    &session.keep_head_store,
                    &session.keep_index_store,
                    &keytog_atproto::KeepLoadLimits::default(),
                )
                .await?;
            }
            print_json(&CheckpointReport {
                zone: "keep",
                rollback_checked: true,
                head_cid: state.head_cid().to_string(),
                sequence: state.head().head_seq(),
                local_checkpoint_warning: "Local checkpoint. Not an external witness.",
            })
        }
    }
}
