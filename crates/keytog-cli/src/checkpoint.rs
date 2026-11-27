//! Explicit local checkpoint command.

use keytog_atproto::{AnchorPublisher, CastleRepository, KeepRepository, TownRepository};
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
            let limits = keytog_atproto::TownLoadLimits::new(
                100,
                1_000_000,
                256 * 1024 * 1024,
                64,
                200_000,
            )?;
            let (manifest, head) =
                TownRepository::read_state(&session.adapter, &session.town_pin, None).await?;
            // Sign only after replaying the complete chain against the durable
            // anchor. `load` errors on a missing entry, a truncated head, or an
            // anchor mismatch; the summary reports whether an anchor matched.
            let summary = TownRepository::load(
                &session.adapter,
                &session.anchors,
                &session.town_pin,
                &limits,
            )
            .await?;
            if summary.entry_seq != head.entry_seq()
                || summary.manifest_seq != manifest.manifest_seq()
            {
                return Err(CliError::conflict(
                    "Town state changed while the checkpoint was verifying",
                ));
            }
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
                rollback_checked: summary.rollback_checked,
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
