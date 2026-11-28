//! Command handlers. They parse protected inputs, call the library seams, and
//! format stdout/stderr. Crypto and storage policy stay in the library crates.

use std::path::{Path, PathBuf};

use serde::Serialize;
use zeroize::Zeroizing;

use crate::authority::default_path as default_authority_path;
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
    let authority_file = cli.authority_file.clone();
    let vault = vault_path.clone();
    let ca = cli
        .ca_file
        .as_deref()
        .map(keytog_atproto::CaTrust::from_pem_file)
        .transpose()?;
    let oauth = crate::space_cmd::OAuthInputs {
        ca,
        access_token_file: cli.oauth_access_token_file.clone(),
        refresh_token_file: cli.oauth_refresh_token_file.clone(),
        dpop_key_file: cli.dpop_key_file.clone(),
        token_endpoint: cli.token_endpoint.clone(),
        issuer: cli.issuer.clone(),
        space_authority: cli.space_authority.clone(),
        session_store: cli.session_store.clone(),
        client_id: cli.client_id.clone(),
    };
    match cli.command {
        Command::Beta { .. } => Err(CliError::internal(
            "beta dispatch requires local authority context",
        )),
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
                let authority_path = args
                    .authority_out
                    .clone()
                    .or(authority_file)
                    .unwrap_or_else(|| default_authority_path(&signer_path));
                crate::vault_init::init(
                    &vault_path,
                    &signer_path,
                    &authority_path,
                    &args,
                    production,
                    allow_placeholder_namespace,
                )
                .await
            }
            crate::cli::VaultCommand::Enroll(args) => {
                if dry_run {
                    return Err(CliError::usage("vault enroll has no dry-run"));
                }
                let config = require_config(config)?;
                let signer_path = signer_file.unwrap_or_else(|| default_signer_path(&vault));
                crate::enroll::create(&config, &signer_path, &args)
            }
            crate::cli::VaultCommand::Checkpoint(args) => {
                let session = open_session(
                    config,
                    signer_file,
                    authority_file,
                    &vault,
                    production,
                    mutating,
                    dry_run,
                )
                .await?;
                crate::checkpoint::checkpoint(&session, args.zone, dry_run).await
            }
        },
        Command::Town { command } => {
            let session = open_session(
                config,
                signer_file,
                authority_file,
                &vault,
                production,
                mutating,
                dry_run,
            )
            .await?;
            match command {
                crate::cli::TownCommand::Publish(args) => {
                    crate::town::publish(&session, &args, dry_run).await
                }
                crate::cli::TownCommand::Verify(args) => crate::town::verify(&session, &args).await,
                crate::cli::TownCommand::List(args) => crate::town::list(&session, &args).await,
            }
        }
        Command::Castle { command } => {
            let session = open_session(
                config,
                signer_file,
                authority_file,
                &vault,
                production,
                mutating,
                dry_run,
            )
            .await?;
            crate::castle_cmd::run(&session, command, dry_run).await
        }
        Command::Keep { command } => match command {
            KeepCommand::Recover(args) if args.keyring_out.is_some() => {
                let config = require_config(config)?;
                let session = crate::session::RecoverySession::open(config, production).await?;
                crate::keep_cmd::recover_to_keyring(&session, &args, dry_run).await
            }
            KeepCommand::Read(args) if args.keyring_file.is_some() => {
                let config = require_config(config)?;
                let session = crate::session::RecoverySession::open(config, production).await?;
                crate::keep_cmd::read_with_keyring(&session, &args, dry_run).await
            }
            command => {
                let session = open_session(
                    config,
                    signer_file,
                    authority_file,
                    &vault,
                    production,
                    mutating,
                    dry_run,
                )
                .await?;
                crate::keep_cmd::run(&session, command, dry_run, &vault).await
            }
        },
        Command::Backup { command } => {
            let session = open_session(
                config,
                signer_file,
                authority_file,
                &vault,
                production,
                mutating,
                dry_run,
            )
            .await?;
            crate::backup_cmd::backup(&session, command, &vault, dry_run, cli.yes).await
        }
        Command::Restore {
            action,
            manifest,
            source,
            dest,
            evidence,
            confirm,
        } => {
            let session = if matches!(&action, Some(crate::cli::RestoreAction::Drill(_))) {
                open_drill_session(config, signer_file, authority_file, &vault, production).await?
            } else {
                open_session(
                    config,
                    signer_file,
                    authority_file,
                    &vault,
                    production,
                    mutating,
                    dry_run,
                )
                .await?
            };
            crate::backup_cmd::restore(
                &session, action, manifest, source, dest, evidence, confirm, &vault, dry_run,
                cli.yes,
            )
            .await
        }
        Command::Space { command } => {
            let session = open_session(
                config,
                signer_file,
                authority_file,
                &vault,
                production,
                mutating,
                dry_run,
            )
            .await?;
            crate::space_cmd::run(&session, command, oauth, dry_run, cli.yes).await
        }
        Command::Sync(args) => {
            let session = open_session(
                config,
                signer_file,
                authority_file,
                &vault,
                production,
                mutating,
                dry_run,
            )
            .await?;
            crate::sync_cmd::sync(&session, &args, dry_run).await
        }
    }
}

async fn open_session(
    config: Option<VaultConfig>,
    signer_file: Option<PathBuf>,
    authority_file: Option<PathBuf>,
    vault_path: &Path,
    production: bool,
    mutating: bool,
    dry_run: bool,
) -> Result<VaultSession, CliError> {
    let config = require_config(config)?;
    let signer_path = signer_file.unwrap_or_else(|| default_signer_path(vault_path));
    let authority_path = authority_file.unwrap_or_else(|| default_authority_path(&signer_path));
    if mutating {
        VaultSession::open(config, &signer_path, &authority_path, production, dry_run).await
    } else {
        VaultSession::open_read_only(config, &signer_path, &authority_path, production).await
    }
}

/// Opens the isolated, throwaway store set used by `restore drill`.
async fn open_drill_session(
    config: Option<VaultConfig>,
    signer_file: Option<PathBuf>,
    authority_file: Option<PathBuf>,
    vault_path: &Path,
    production: bool,
) -> Result<VaultSession, CliError> {
    let config = require_config(config)?;
    let signer_path = signer_file.unwrap_or_else(|| default_signer_path(vault_path));
    let authority_path = authority_file.unwrap_or_else(|| default_authority_path(&signer_path));
    VaultSession::open_drill(config, &signer_path, &authority_path, production).await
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
        Command::Beta { .. } | Command::Doctor | Command::Status => false,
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
/// Public payloads keep their regular-file contract: any owner and mode are
/// accepted, but symlinks and non-regular files are refused.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `config` for a symlink or non-regular
/// file, `resource-limit` for oversize input, and `internal` for I/O failures.
pub fn read_payload_bytes(path: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let file = crate::vault::open_regular_no_follow(path, "payload")?;
    crate::vault::read_bounded(file, "payload", limit)
}

/// Reads a bounded private payload file.
///
/// The descriptor must be a regular file owned by the effective user with mode
/// `0600`; a FIFO or device never blocks the read. Public payloads use
/// [`read_payload_bytes`].
///
/// # Errors
///
/// Returns [`CliError`] with exit code `config` for an unsafe file,
/// `resource-limit` for oversize input, and `internal` for I/O failures.
pub fn read_private_payload_bytes(
    path: &Path,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let file = crate::vault::open_owner_only(path, "payload")?;
    crate::vault::read_bounded(file, "payload", limit)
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
/// A bare relative file name is resolved against the current directory.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `conflict` when the path exists,
/// `config` when the parent is not a directory, and `internal` for I/O.
pub fn write_protected_output(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    preflight_protected_output(path)?;
    crate::vault::write_new_owner_only(path, bytes, "private output")
}

/// Validates a protected output destination without creating it.
pub fn preflight_protected_output(path: &Path) -> Result<(), CliError> {
    crate::vault::preflight_new_owner_only(path, "private output")
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "keytog-payload-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).expect("temp dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    fn write_with_mode(path: &Path, bytes: &[u8], mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::write(path, bytes).expect("write payload");
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("payload mode");
    }

    fn read_private_with_timeout(
        path: PathBuf,
        limit: usize,
    ) -> Result<Zeroizing<Vec<u8>>, CliError> {
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(read_private_payload_bytes(&path, limit));
        });
        receiver
            .recv_timeout(Duration::from_secs(2))
            .expect("private payload read blocked")
    }

    #[cfg(unix)]
    #[test]
    fn private_payload_requires_owner_only_mode() {
        let dir = TempDir::new();
        let path = dir.path().join("payload.json");
        write_with_mode(&path, b"{}", 0o644);
        let error = read_private_payload_bytes(&path, 1024).expect_err("group access");
        assert_eq!(error.code(), crate::error::ExitCode::Config);
    }

    #[cfg(unix)]
    #[test]
    fn private_payload_rejects_symlinks_and_non_regular_files() {
        let dir = TempDir::new();
        let target = dir.path().join("target.json");
        write_with_mode(&target, b"{}", 0o600);
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        let error = read_private_payload_bytes(&link, 1024).expect_err("symlink");
        assert_eq!(error.code(), crate::error::ExitCode::Config);

        let error = read_private_payload_bytes(dir.path(), 1024).expect_err("directory");
        assert_eq!(error.code(), crate::error::ExitCode::Config);
    }

    #[cfg(unix)]
    #[test]
    fn private_payload_fifo_is_rejected_without_blocking() {
        let dir = TempDir::new();
        let path = dir.path().join("payload.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .expect("run mkfifo");
        assert!(status.success(), "mkfifo failed");
        let error = read_private_with_timeout(path, 1024).expect_err("fifo");
        assert_eq!(error.code(), crate::error::ExitCode::Config);
    }

    #[cfg(unix)]
    #[test]
    fn private_payload_bounds_the_read() {
        let dir = TempDir::new();
        let path = dir.path().join("payload.bin");
        write_with_mode(&path, &[7u8; 17], 0o600);
        let error = read_private_payload_bytes(&path, 16).expect_err("oversize");
        assert_eq!(error.code(), crate::error::ExitCode::ResourceLimit);
        assert_eq!(
            read_private_payload_bytes(&path, 17)
                .expect("exact limit")
                .len(),
            17
        );
    }

    #[cfg(unix)]
    #[test]
    fn public_payload_keeps_the_regular_file_contract() {
        let dir = TempDir::new();
        let path = dir.path().join("payload.json");
        write_with_mode(&path, b"{}", 0o644);
        assert_eq!(
            read_payload_bytes(&path, 1024)
                .expect("public payload")
                .as_slice(),
            b"{}"
        );
    }
}
