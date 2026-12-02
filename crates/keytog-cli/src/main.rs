//! Thin command-line adapter for `keytog`.
//!
//! Parses arguments, reads protected inputs, invokes `keytog-core` and
//! `keytog-atproto`, and writes machine data to stdout and diagnostics to
//! stderr. No cryptography or storage policy lives here.

mod authority;
mod backup_cmd;
mod beta_cmd;
mod castle_cmd;
mod checkpoint;
mod cli;
mod commands;
mod doctor;
mod enroll;
mod error;
mod generation;
mod health;
mod keep_cmd;
mod keyring;
mod session;
mod signer;
mod space_cmd;
mod sync_cmd;
mod temp_owned;
mod town;
mod vault;
mod vault_init;

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode as ProcessExitCode;

use clap::{CommandFactory, Parser, error::ErrorKind};

use crate::cli::{Cli, Command, ZoneArg};
use crate::error::{CliError, ExitCode};

fn main() -> ProcessExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let kind = error.kind();
            if matches!(kind, ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) {
                print!("{error}");
                return ProcessExitCode::SUCCESS;
            }
            let code = ExitCode::Usage;
            eprintln!("keytog: {}", error.render().ansi());
            let _ = Cli::command().print_help().ok();
            return ProcessExitCode::from(u8::try_from(code.code()).unwrap_or(1));
        }
    };

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("keytog: cannot start runtime: {error}");
            return ProcessExitCode::from(9);
        }
    };

    match runtime.block_on(run(cli)) {
        Ok(()) => ProcessExitCode::from(ExitCode::Success.code() as u8),
        Err(error) => {
            eprintln!("keytog: {}", error.message());
            ProcessExitCode::from(u8::try_from(error.code().code()).unwrap_or(9))
        }
    }
}

async fn run(cli: Cli) -> Result<(), CliError> {
    if let Command::Beta { command } = &cli.command {
        if cli.vault.is_some() || cli.production || cli.dry_run {
            return Err(CliError::usage(
                "beta enrollment requires fresh local authority state and has no dry-run or production mode",
            ));
        }
        return beta_cmd::run(
            command,
            cli.signer_file.as_deref(),
            cli.ca_file.as_deref(),
            cli.issuer.as_deref(),
            cli.client_id.as_deref(),
        )
        .await;
    }
    let vault_path = resolve_vault_path(cli.vault.as_ref())?;
    let config = match vault::open_vault(&vault_path) {
        Ok(config) => Some(config),
        Err(error) => {
            // `vault init` is the only command allowed to run without an
            // existing vault file.
            if matches!(
                cli.command,
                Command::Vault {
                    command: crate::cli::VaultCommand::Init(_)
                }
            ) {
                None
            } else {
                return Err(error);
            }
        }
    };

    validate_zone(&cli.command)?;
    commands::run(cli, config, vault_path).await
}

fn resolve_vault_path(explicit: Option<&PathBuf>) -> Result<PathBuf, CliError> {
    if let Some(path) = explicit {
        if !path.is_absolute() && !std::io::stdin().is_terminal() {
            return Err(CliError::usage(
                "relative --vault path is ambiguous without a TTY",
            ));
        }
        return absolute(path);
    }
    if !std::io::stdin().is_terminal() {
        return Err(CliError::usage(
            "--vault is required when stdin is not a TTY",
        ));
    }
    let path = PathBuf::from("keytog.vault.json");
    let absolute = absolute(&path)?;
    eprintln!("keytog: using vault {}", absolute.display());
    Ok(absolute)
}

fn absolute(path: &std::path::Path) -> Result<PathBuf, CliError> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    std::env::current_dir()
        .map(|directory| directory.join(path))
        .map_err(|error| CliError::internal(format!("cannot resolve path: {error}")))
}

fn validate_zone(command: &Command) -> Result<(), CliError> {
    let mismatch = match command {
        Command::Town { command: town } => match town {
            cli::TownCommand::Publish(args) => args.zone,
            cli::TownCommand::Verify(args) => args.zone,
            cli::TownCommand::List(args) => args.zone,
        }
        .is_some_and(|zone| zone != ZoneArg::Town),
        Command::Castle { command: castle } => {
            let zone = match castle {
                cli::CastleCommand::Write(args) => args.zone,
                cli::CastleCommand::AddMember(args) => args.zone,
                cli::CastleCommand::AddDevice(args) => args.zone,
                cli::CastleCommand::RevokeMember(args) => args.zone,
                cli::CastleCommand::RevokeDevice(args) => args.zone,
                cli::CastleCommand::Rotate(args) => args.zone,
                cli::CastleCommand::Grant(args) => args.zone,
                cli::CastleCommand::Verify(args) => args.zone,
                cli::CastleCommand::List(args) => args.zone,
                cli::CastleCommand::Read(args) => args.zone,
            };
            zone.is_some_and(|zone| zone != ZoneArg::Castle)
        }
        Command::Keep { command: keep } => {
            let zone = match keep {
                cli::KeepCommand::Write(args) => args.zone,
                cli::KeepCommand::AddDevice(args) => args.zone,
                cli::KeepCommand::RevokeDevice(args) => args.zone,
                cli::KeepCommand::Rotate(args) => args.zone,
                cli::KeepCommand::Verify(args) => args.zone,
                cli::KeepCommand::List(args) => args.zone,
                cli::KeepCommand::Read(args) => args.zone,
                cli::KeepCommand::Recover(args) => args.zone,
                cli::KeepCommand::Resplit(args) => args.zone,
                cli::KeepCommand::RebuildIndex(args) => args.zone,
                cli::KeepCommand::Shred(args) => args.zone,
            };
            zone.is_some_and(|zone| zone != ZoneArg::Keep)
        }
        _ => false,
    };
    if mismatch {
        return Err(CliError::usage(
            "conflicting --zone: the subcommand selects a different zone",
        ));
    }
    Ok(())
}
