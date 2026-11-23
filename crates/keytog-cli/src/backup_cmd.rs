//! Backup and restore command handlers.

use std::path::PathBuf;

use crate::cli::{BackupCommand, RestoreAction};
use crate::error::CliError;
use crate::session::VaultSession;

pub async fn backup(
    _session: &VaultSession,
    _command: BackupCommand,
    _dry_run: bool,
    _yes: bool,
) -> Result<(), CliError> {
    Err(CliError::internal("backup is not wired yet"))
}

pub async fn restore(
    _session: &VaultSession,
    _action: Option<RestoreAction>,
    _manifest: Option<PathBuf>,
    _dest: Option<PathBuf>,
    _evidence: Option<PathBuf>,
    _dry_run: bool,
    _yes: bool,
) -> Result<(), CliError> {
    Err(CliError::internal("restore is not wired yet"))
}
