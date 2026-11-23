//! Space command handlers.

use crate::cli::SpaceCommand;
use crate::error::CliError;
use crate::session::VaultSession;

pub async fn run(
    _session: &VaultSession,
    _command: SpaceCommand,
    _dry_run: bool,
    _yes: bool,
) -> Result<(), CliError> {
    Err(CliError::internal("space commands are not wired yet"))
}
