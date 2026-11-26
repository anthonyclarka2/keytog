//! Command handlers. They parse protected inputs, call the library seams, and
//! format stdout/stderr. Crypto and storage policy stay in the library crates.

use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Serialize;
use zeroize::Zeroizing;

use crate::cli::{
    BackupCommand, CastleCommand, Cli, Command, KeepCommand, SpaceCommand, TownCommand,
    VaultCommand,
};
use crate::error::CliError;
use crate::session::VaultSession;
use crate::vault::VaultConfig;

/// Public payloads may be larger; private payloads stay within one Castle/Keep
/// chunk bucket.
const PUBLIC_PAYLOAD_LIMIT: usize = 8 * 1024 * 1024;
const PRIVATE_PAYLOAD_LIMIT: usize = 1024 * 1024;
const MAX_LIST_LIMIT: usize = 10_000;

/// Dispatches one parsed command.
pub async fn run(
    cli: Cli,
    config: Option<VaultConfig>,
    vault_path: PathBuf,
) -> Result<(), CliError> {
    let dry_run = cli.dry_run;
    let production = cli.production;
    let allow_placeholder_namespace = cli.allow_placeholder_namespace;
    let mutating = command_is_mutating(&cli.command);
    let signer_file = cli.signer_file.clone();
    let vault = vault_path.clone();
    let oauth = crate::space_cmd::OAuthInputs {
        access_token_file: cli.oauth_access_token_file.clone(),
        refresh_token_file: cli.oauth_refresh_token_file.clone(),
        dpop_key_file: cli.dpop_key_file.clone(),
        token_endpoint: cli.token_endpoint.clone(),
        client_id: cli.client_id.clone(),
    };
    match cli.command {
        Command::Doctor => {
            let config = require_config(config)?;
            crate::doctor::render(&config, &vault_path, production, dry_run, false).await
        }
        Command::Status => {
            let config = require_config(config)?;
            crate::doctor::render(&config, &vault_path, production, dry_run, true).await
        }
        Command::Vault { command } => match command {
            crate::cli::VaultCommand::Init(args) => {
                if dry_run {
                    return Err(CliError::usage("vault init has no dry-run"));
                }
                let signer_path = signer_file.unwrap_or_else(|| default_signer_path(&vault));
                crate::vault_init::init(
                    &vault_path,
                    &signer_path,
                    &args,
                    production,
                    allow_placeholder_namespace,
                )
                .await
            }
            crate::cli::VaultCommand::Checkpoint(args) => {
                let session =
                    open_session(config, signer_file, &vault, production, mutating).await?;
                crate::checkpoint::checkpoint(&session, args.zone, dry_run).await
            }
        },
        Command::Town { command } => {
            let session = open_session(config, signer_file, &vault, production, mutating).await?;
            match command {
                crate::cli::TownCommand::Publish(args) => {
                    crate::town::publish(&session, &args, dry_run).await
                }
                crate::cli::TownCommand::Verify(args) => crate::town::verify(&session, &args).await,
                crate::cli::TownCommand::List(args) => crate::town::list(&session, &args).await,
            }
        }
        Command::Castle { command } => {
            let session = open_session(config, signer_file, &vault, production, mutating).await?;
            crate::castle_cmd::run(&session, command, dry_run).await
        }
        Command::Keep { command } => {
            let session = open_session(config, signer_file, &vault, production, mutating).await?;
            crate::keep_cmd::run(&session, command, dry_run, &vault).await
        }
        Command::Backup { command } => {
            let session = open_session(config, signer_file, &vault, production, mutating).await?;
            crate::backup_cmd::backup(&session, command, dry_run, cli.yes).await
        }
        Command::Restore {
            action,
            manifest,
            source,
            dest,
            evidence,
            confirm,
        } => {
            let session = open_session(config, signer_file, &vault, production, mutating).await?;
            crate::backup_cmd::restore(
                &session, action, manifest, source, dest, evidence, confirm, dry_run, cli.yes,
            )
            .await
        }
        Command::Space { command } => {
            let session = open_session(config, signer_file, &vault, production, mutating).await?;
            crate::space_cmd::run(&session, command, oauth, dry_run, cli.yes).await
        }
        Command::Sync(args) => {
            let session = open_session(config, signer_file, &vault, production, mutating).await?;
            crate::sync_cmd::sync(&session, &args, dry_run).await
        }
    }
}

async fn open_session(
    config: Option<VaultConfig>,
    signer_file: Option<PathBuf>,
    vault_path: &Path,
    production: bool,
    mutating: bool,
) -> Result<VaultSession, CliError> {
    let config = require_config(config)?;
    let signer_path = signer_file.unwrap_or_else(|| default_signer_path(vault_path));
    if mutating {
        VaultSession::open(config, &signer_path, production).await
    } else {
        VaultSession::open_read_only(config, &signer_path, production).await
    }
}

/// Returns whether a command can write to the vault.
///
/// The placeholder warning belongs on these commands only. Read-only reports
/// and decrypt-to-file commands use [`VaultSession::open_read_only`].
fn command_is_mutating(command: &Command) -> bool {
    match command {
        Command::Vault { command } => {
            matches!(command, VaultCommand::Init(_) | VaultCommand::Checkpoint(_))
        }
        Command::Doctor | Command::Status => false,
        Command::Town { command } => matches!(command, TownCommand::Publish(_)),
        Command::Castle { command } => matches!(
            command,
            CastleCommand::Write(_)
                | CastleCommand::AddMember(_)
                | CastleCommand::AddDevice(_)
                | CastleCommand::RevokeMember(_)
                | CastleCommand::RevokeDevice(_)
                | CastleCommand::Rotate(_)
                | CastleCommand::Grant(_)
        ),
        Command::Keep { command } => matches!(
            command,
            KeepCommand::Write(_)
                | KeepCommand::AddDevice(_)
                | KeepCommand::RevokeDevice(_)
                | KeepCommand::Rotate(_)
                | KeepCommand::Resplit(_)
                | KeepCommand::RebuildIndex(_)
                | KeepCommand::Shred(_)
        ),
        Command::Backup { command } => matches!(command, BackupCommand::Create(_)),
        Command::Restore { .. } => true,
        Command::Space { command } => matches!(
            command,
            SpaceCommand::Create(_)
                | SpaceCommand::Policy(_)
                | SpaceCommand::Members(_)
                | SpaceCommand::Delete(_)
        ),
        Command::Sync(_) => true,
    }
}

fn default_signer_path(vault_path: &Path) -> PathBuf {
    vault_path
        .parent()
        .map(|parent| parent.join("keytog.signer.json"))
        .unwrap_or_else(|| PathBuf::from("keytog.signer.json"))
}

fn require_config(config: Option<VaultConfig>) -> Result<VaultConfig, CliError> {
    config.ok_or_else(|| CliError::config("vault file is required"))
}

/// Prints a mutating command's consequence copy on stderr.
pub fn consequence(text: &str) {
    eprintln!("keytog: consequence: {text}");
}

/// Prints machine data on stdout.
pub fn print_json<T: Serialize>(value: &T) -> Result<(), CliError> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// Returns the current Unix time in seconds.
#[must_use]
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

/// Returns the payload byte limit for a zone.
#[must_use]
pub const fn bounded_payload(private: bool) -> usize {
    if private {
        PRIVATE_PAYLOAD_LIMIT
    } else {
        PUBLIC_PAYLOAD_LIMIT
    }
}

/// Reads a bounded, non-symlink payload file.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `config` for an unsafe or oversized
/// file and `internal` for I/O failures.
pub fn read_payload_bytes(path: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|_| CliError::config("cannot read payload file"))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(CliError::config("payload must be a regular file"));
    }
    if metadata.len() > limit as u64 {
        return Err(CliError::new(
            crate::error::ExitCode::ResourceLimit,
            "payload exceeds the zone limit",
        ));
    }
    let mut file =
        std::fs::File::open(path).map_err(|_| CliError::config("cannot read payload file"))?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.read_to_end(bytes.as_mut())
        .map_err(|error| CliError::internal(format!("cannot read payload: {error}")))?;
    if bytes.len() > limit {
        return Err(CliError::new(
            crate::error::ExitCode::ResourceLimit,
            "payload exceeds the zone limit",
        ));
    }
    Ok(bytes)
}

/// Reads a payload file as JSON.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `verification` for malformed JSON.
pub fn read_payload_json(path: &Path, limit: usize) -> Result<serde_json::Value, CliError> {
    let bytes = read_payload_bytes(path, limit)?;
    serde_json::from_slice(bytes.as_slice())
        .map_err(|_| CliError::verification("payload is not valid JSON"))
}

/// Requires an exact typed confirmation phrase even when `--yes` is set.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `usage` when the phrase is absent or
/// wrong. The check never reads stdin, so a non-TTY cannot hang.
pub fn require_typed_confirmation(provided: Option<&str>, expected: &str) -> Result<(), CliError> {
    match provided {
        Some(phrase) if phrase == expected => Ok(()),
        Some(_) => Err(CliError::usage("confirmation phrase does not match")),
        None => Err(CliError::usage(format!(
            "required confirmation phrase: {expected}"
        ))),
    }
}

/// Bounds a list limit.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `usage` for a zero or oversized limit.
pub fn require_list_limit(limit: usize) -> Result<(), CliError> {
    if limit == 0 || limit > MAX_LIST_LIMIT {
        return Err(CliError::usage("list limit is out of range"));
    }
    Ok(())
}

/// Writes private output to a new owner-only file without clobbering.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `conflict` when the path exists,
/// `verification` when the parent is not a directory, and `internal` for I/O.
pub fn write_protected_output(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let parent = path
        .parent()
        .ok_or_else(|| CliError::config("output path has no parent"))?;
    if !parent.is_dir() {
        return Err(CliError::config("output parent directory is missing"));
    }
    crate::vault::write_new_owner_only(path, bytes, "private output")
}
