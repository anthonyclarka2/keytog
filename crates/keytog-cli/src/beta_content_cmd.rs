//! Local authority commands for protected items and share ceremonies.

use std::path::{Path, PathBuf};

use clap::{Args, Subcommand, ValueEnum};
use data_encoding::HEXLOWER;
use keytog_atproto::beta_access_store::{AccessStore, PolicyChange};
use keytog_atproto::beta_content::{ContentError, LocalDevice, ProtectedContent};
use keytog_atproto::local::LocalReplicaAdapter;
use keytog_core::beta_access::{Admission, Revocation};
use keytog_core::beta_item::{ItemAudience, ItemContext, ProtectedItem};
use keytog_core::container::{MAX_PLAINTEXT_LEN, ObjectId};
use keytog_core::shamir::{SHARE_ENCODED_LEN, Share};
use keytog_core::town::vault_id_from_string;
use serde_json::json;

use crate::commands::print_json;
use crate::error::{CliError, ExitCode};
use crate::generation::{GenerationLock, StagedGeneration};
use crate::vault::{preflight_new_owner_only, read_owner_only_bounded, write_new_owner_only};

use super::{authority_error, read_signer};

/// Configuration common to local protected operations.
#[derive(Debug, Args)]
pub struct ContentArgs {
    /// Existing private beta authority directory.
    #[arg(long)]
    state_dir: PathBuf,
    /// Separate local ciphertext replica.
    #[arg(long)]
    replica_dir: PathBuf,
    /// Repository DID used when the vault was initialized.
    #[arg(long)]
    owner: String,
    /// Canonical beta vault ID.
    #[arg(long)]
    vault_id: String,
    /// Acting account DID when using a device signer. Defaults to the owner.
    #[arg(long)]
    account: Option<String>,
    /// Owner-only shares to use instead of a device signer.
    #[arg(long = "recovery-share", num_args = 1)]
    recovery_shares: Vec<PathBuf>,
    #[command(subcommand)]
    action: ContentCommand,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ProtectedZone {
    Town,
    Castle,
    Keep,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum AdmissionArg {
    Town,
    Castle,
}

#[derive(Debug, Subcommand)]
enum ContentCommand {
    /// Publish an initial encrypted item revision.
    Publish {
        /// Protected input file.
        #[arg(long)]
        input: PathBuf,
        /// Protected zone.
        #[arg(long)]
        zone: ProtectedZone,
        /// Narrow the Castle audience to these account DIDs.
        #[arg(long)]
        recipient: Vec<String>,
    },
    /// Open the current protected revision to an owner-only file.
    Read {
        /// The item ID reported by publish.
        #[arg(long)]
        item: String,
        /// Fresh protected output file.
        #[arg(long)]
        out: PathBuf,
    },
    /// Issue access to an approved account and rekey its newly accessible items.
    Grant {
        /// Approved recipient account DID.
        #[arg(long)]
        to: String,
        /// Zone admission to issue.
        #[arg(long)]
        admission: AdmissionArg,
    },
    /// Delegate the Town publisher role to an approved account.
    Publisher {
        /// Approved recipient account DID.
        #[arg(long)]
        to: String,
    },
    /// Add a successor principal and rekey the live inventory.
    AppointSuccessor {
        /// Approved successor account DID.
        #[arg(long)]
        to: String,
    },
    /// Fence and cut over protected access for the selected account.
    Revoke {
        /// Account to revoke.
        #[arg(long)]
        to: String,
        /// Keep Town access and revoke only Castle.
        #[arg(long)]
        castle_only: bool,
    },
    /// Stage five new shares and write them to a fresh protected directory.
    RecoveryIssue {
        /// Fresh output directory.
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Confirm one issued file against the pending generation.
    RecoveryConfirm {
        /// Owner-only file to confirm.
        #[arg(long)]
        share: PathBuf,
    },
    /// Drill recovery of the pending generation with three issued files.
    RecoveryDrill {
        /// Owner-only file. Repeat three times.
        #[arg(long, required = true)]
        share: Vec<PathBuf>,
    },
    /// Atomically activate a drilled and confirmed recovery generation.
    RecoveryActivate,
    /// Discard a pending issuance while retaining current recovery authority.
    RecoveryCancel,
}

pub(super) async fn run(args: &ContentArgs, signer_file: Option<&Path>) -> Result<(), CliError> {
    if signer_file.is_some() && !args.recovery_shares.is_empty() {
        return Err(CliError::usage("use a device signer or recovery shares"));
    }
    let vault = vault_id_from_string(&args.vault_id)
        .map_err(|_| CliError::config("invalid beta vault ID"))?;
    let authority = AccessStore::open(&args.state_dir, &args.owner, &args.vault_id)
        .await
        .map_err(authority_error)?;
    let replica = if matches!(args.action, ContentCommand::Read { .. }) {
        LocalReplicaAdapter::open_read_only(&args.replica_dir, &args.owner, &args.vault_id).await?
    } else {
        LocalReplicaAdapter::open(&args.replica_dir, &args.owner, &args.vault_id).await?
    };
    let content = ProtectedContent::new(&authority, &replica).map_err(content_error)?;
    let snapshot = authority.current().await.map_err(authority_error)?;
    let revision = snapshot.revision();
    if let ContentCommand::RecoveryDrill { share } = &args.action {
        let next = content
            .drill_recovery(revision, &read_shares(share)?)
            .await
            .map_err(content_error)?;
        return print_json(&json!({"revision": next}));
    }

    let (device_keys, recovered);
    let device = if args.recovery_shares.is_empty() {
        let signer = read_signer(signer_file)?;
        device_keys = (signer.signing()?, signer.wrapping()?);
        LocalDevice {
            account: args.account.as_deref().unwrap_or(&args.owner),
            signer: &device_keys.0,
            wrapping: &device_keys.1,
        }
    } else {
        recovered = content
            .recover(&read_shares(&args.recovery_shares)?)
            .await
            .map_err(content_error)?;
        recovered.device()
    };

    let next = match &args.action {
        ContentCommand::Publish {
            input,
            zone,
            recipient,
        } => {
            let audience = select_audience(*zone, recipient)?;
            let mut id = [0u8; 16];
            getrandom::fill(&mut id).map_err(|_| CliError::internal("entropy unavailable"))?;
            let context = ItemContext::new(vault, ObjectId::new(id), 1, audience.clone())
                .map_err(|_| CliError::verification("invalid protected item audience"))?;
            let plaintext =
                read_owner_only_bounded(input, "protected plaintext", MAX_PLAINTEXT_LEN as usize)?;
            let recipients = snapshot
                .protected_device_recipients(&audience)
                .map_err(authority_error)?;
            let (manifest, sealed) =
                ProtectedItem::seal(&context, &plaintext, device.signer, &recipients)
                    .map_err(|_| CliError::verification("cannot seal protected item"))?;
            let revision = content
                .publish(revision, &device, &manifest, sealed.chunks())
                .await
                .map_err(content_error)?;
            return print_json(&json!({"item": HEXLOWER.encode(&id), "revision": revision}));
        }
        ContentCommand::Read { item, out } => {
            let id = HEXLOWER
                .decode(item.as_bytes())
                .map_err(|_| CliError::usage("invalid item ID"))?;
            let id = ObjectId::new(
                id.try_into()
                    .map_err(|_| CliError::usage("invalid item ID"))?,
            );
            preflight_new_owner_only(out, "protected output")?;
            let delivery = content.deliver(&device, id).await.map_err(content_error)?;
            let plaintext = delivery.open(&device).map_err(content_error)?;
            write_new_owner_only(out, &plaintext, "protected output")?;
            return print_json(&json!({"item": item, "written": true}));
        }
        ContentCommand::Grant { to, admission } => {
            let admission = match admission {
                AdmissionArg::Town => Admission::Town,
                AdmissionArg::Castle => Admission::Castle,
            };
            content
                .edit_policy(
                    revision,
                    &device,
                    PolicyChange::IssueAdmission {
                        account: to,
                        admission,
                    },
                )
                .await
        }
        ContentCommand::Publisher { to } => {
            content
                .edit_policy(revision, &device, PolicyChange::AppointPublisher(to))
                .await
        }
        ContentCommand::AppointSuccessor { to } => {
            content
                .edit_policy(revision, &device, PolicyChange::AppointSuccessor(to))
                .await
        }
        ContentCommand::Revoke { to, castle_only } => {
            let kind = if *castle_only {
                Revocation::Castle
            } else {
                Revocation::Account
            };
            let fenced = if snapshot.policy().pending_revocation().is_some() {
                revision
            } else {
                content
                    .edit_policy(
                        revision,
                        &device,
                        PolicyChange::BeginRevocation { account: to, kind },
                    )
                    .await
                    .map_err(content_error)?
            };
            content.finish_revocation(fenced, &device, to, kind).await
        }
        ContentCommand::RecoveryIssue { out_dir } => {
            return issue_recovery(&content, &device, revision, &args.vault_id, out_dir).await;
        }
        ContentCommand::RecoveryConfirm { share } => {
            let share = read_share(share)?;
            content.confirm_recovery(revision, &device, &share).await
        }
        ContentCommand::RecoveryActivate => content.activate_recovery(revision, &device).await,
        ContentCommand::RecoveryCancel => content.cancel_recovery(revision, &device).await,
        ContentCommand::RecoveryDrill { .. } => {
            return Err(CliError::internal("unexpected recovery drill dispatch"));
        }
    }
    .map_err(content_error)?;
    print_json(&json!({"revision": next}))
}

async fn issue_recovery(
    content: &ProtectedContent<'_>,
    device: &LocalDevice<'_>,
    revision: u64,
    vault_id: &str,
    out_dir: &Path,
) -> Result<(), CliError> {
    let _lock = GenerationLock::acquire(out_dir)?;
    let staged = StagedGeneration::prepare(out_dir, "beta-recovery-issue", vault_id)?;
    let (revision, issued) = content
        .issue_recovery(revision, device)
        .await
        .map_err(content_error)?;
    let mut files = Vec::with_capacity(issued.len());
    for share in issued {
        let name = format!("share-{}.keytog", share.id());
        write_new_owner_only(
            &staged.path().join(&name),
            share.encode().as_slice(),
            "recovery share",
        )?;
        files.push(out_dir.join(name));
    }
    staged.activate()?;
    print_json(&json!({"revision": revision, "files": files}))
}

fn select_audience(zone: ProtectedZone, recipients: &[String]) -> Result<ItemAudience, CliError> {
    if !recipients.is_empty() {
        if !matches!(zone, ProtectedZone::Castle) {
            return Err(CliError::usage("narrow grants apply only to Castle items"));
        }
        let mut recipients = recipients.to_vec();
        recipients.sort_unstable();
        recipients.dedup();
        return Ok(ItemAudience::CastleAccounts(recipients));
    }
    Ok(match zone {
        ProtectedZone::Town => ItemAudience::RestrictedTown,
        ProtectedZone::Castle => ItemAudience::Castle,
        ProtectedZone::Keep => ItemAudience::Keep,
    })
}

fn read_share(path: &Path) -> Result<Share, CliError> {
    let bytes = read_owner_only_bounded(path, "recovery share", SHARE_ENCODED_LEN)?;
    Share::decode(&bytes).map_err(CliError::from)
}

fn read_shares(paths: &[PathBuf]) -> Result<Vec<Share>, CliError> {
    if paths.len() != 3 {
        return Err(CliError::usage("three recovery shares are required"));
    }
    paths.iter().map(|path| read_share(path)).collect()
}

fn content_error(error: ContentError) -> CliError {
    match error {
        ContentError::Denied => CliError::new(ExitCode::Auth, error.to_string()),
        ContentError::Conflict | ContentError::StaleRestoreState => {
            CliError::conflict(error.to_string())
        }
        ContentError::AlphaVaultUnsupported => CliError::config(error.to_string()),
        ContentError::Binding | ContentError::Crypto(_) | ContentError::Recovery(_) => {
            CliError::verification(error.to_string())
        }
        ContentError::Authority(error) => authority_error(error),
        ContentError::Storage(error) => error.into(),
    }
}
