//! Replica sync command handler.

use crate::cli::SyncArgs;
use crate::error::CliError;
use crate::session::VaultSession;

pub async fn sync(
    _session: &VaultSession,
    _args: &SyncArgs,
    _dry_run: bool,
) -> Result<(), CliError> {
    Err(CliError::internal("sync is not wired yet"))
}
