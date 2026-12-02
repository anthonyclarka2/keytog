//! `clap` command surface for the frozen Phase 5 CLI contract.
//!
//! Every command documents its consequence and the exit-code table. Secret
//! values are never accepted as argv: only protected file paths or stdin are.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

pub const EXIT_HELP: &str = "\
Placement and auth:
  Zone data operations read and write the local replica configured by
  `replicaPath` in the vault file.
  Space management uses the OAuth/DPoP protected inputs (--oauth-access-token-file,
  --oauth-refresh-token-file, --dpop-key-file, --token-endpoint, --issuer,
  --client-id, --session-store) and --space-authority.
  Public PDS app-password auth is not supported by this CLI until a PDS-backed
  zone-data session is wired.
  Isolated lab endpoints use --ca-file with a protected owner-only PEM CA
  bundle; built-in roots remain trusted and hostname/expiry checks stay on.

Exit codes:
  0  success (operation completed and verified)
  1  usage (bad argv, missing flag, conflicting --zone, non-TTY prompt)
  2  config (vault, namespace, format, or identity mismatch)
  3  auth (expected DID, token, session, or HTTP policy)
  4  verification (signature, CID, AAD, audit, rollback, or archive)
  5  conflict (already exists, CAS conflict, stale head, lock held)
  6  resource limit (page, blob, count, depth, or node cap)
  7  not found (record, blob, or backup manifest)
  8  transport (XRPC, HTTP, or timeout)
  9  internal (invariant, canonicalization, or unknown)";

/// Intended ATProto placement metadata requested at `vault init`.
///
/// The CLI records this for `doctor`/`status` and future Space planning. Zone
/// data operations always use the local replica path in this release.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum StorageArg {
    /// Access-controlled ATProto Space metadata. The Space host can still read bytes.
    Space,
    /// Public ATProto repository metadata.
    Public,
}

/// A zone selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ZoneArg {
    /// Public signed broadcast.
    Town,
    /// Family-shared Castle.
    Castle,
    /// Principal-only Keep.
    Keep,
}

/// The `keytog` command line.
#[derive(Debug, Parser)]
#[command(
    name = "keytog",
    version,
    about = "Cryptographic personal data management on ATProto",
    after_help = EXIT_HELP,
    subcommand_required = true,
    arg_required_else_help = true
)]
pub struct Cli {
    /// Owner-only JSON vault file.
    #[arg(long, global = true, value_name = "PATH")]
    pub vault: Option<PathBuf>,
    /// Protected signer-key file used by Town, Castle, and Keep operations.
    #[arg(long, global = true, value_name = "PATH")]
    pub signer_file: Option<PathBuf>,
    /// Protected offline Town authority-key file. Defaults to
    /// `<signer-file>.authority.json` beside the signer file.
    #[arg(long, global = true, value_name = "PATH")]
    pub authority_file: Option<PathBuf>,
    /// Protected owner-only PEM CA bundle for isolated PDS, OAuth, or Space
    /// endpoints. Adds trust anchors; hostname and expiry checks stay enabled.
    #[arg(long, global = true, value_name = "PATH")]
    pub ca_file: Option<PathBuf>,
    /// Protected OAuth access-token file (opaque token, never argv).
    #[arg(long, global = true, value_name = "PATH")]
    pub oauth_access_token_file: Option<PathBuf>,
    /// Protected OAuth refresh-token file.
    #[arg(long, global = true, value_name = "PATH")]
    pub oauth_refresh_token_file: Option<PathBuf>,
    /// Protected DPoP P-256 signing seed (standard base64, 32 bytes).
    #[arg(long, global = true, value_name = "PATH")]
    pub dpop_key_file: Option<PathBuf>,
    /// OAuth token endpoint bound to the authorization-server issuer.
    #[arg(long, global = true, value_name = "URL")]
    pub token_endpoint: Option<String>,
    /// OAuth authorization-server issuer URL pinned for this session.
    #[arg(long, global = true, value_name = "URL")]
    pub issuer: Option<String>,
    /// Explicit Space authority host used for `authorizeSpaceSync`.
    #[arg(long, global = true, value_name = "URL")]
    pub space_authority: Option<String>,
    /// Protected OAuth session store updated after token refresh.
    #[arg(long, global = true, value_name = "PATH")]
    pub session_store: Option<PathBuf>,
    /// OAuth client identifier bound to the Space PDS origin.
    #[arg(long, global = true, value_name = "ID")]
    pub client_id: Option<String>,
    /// Run every preflight check without persistent local or remote changes.
    #[arg(long, global = true)]
    pub dry_run: bool,
    /// Skip ordinary confirmation prompts (verification and typed phrases stay).
    #[arg(long, global = true)]
    pub yes: bool,
    /// Refuse placeholder-namespace writes; currently always refused.
    #[arg(long, global = true)]
    pub production: bool,
    /// Initialize a vault that is allowed to write `dev.keytog.*` placeholder
    /// records. Only meaningful for `vault init`; every later write warns.
    #[arg(long, global = true)]
    pub allow_placeholder_namespace: bool,
    /// The command to run.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Provision a beta authority and enroll a device.
    Beta {
        /// The beta operation.
        #[command(subcommand)]
        command: crate::beta_cmd::BetaCommand,
    },
    /// Create, inspect, or checkpoint the local vault.
    Vault {
        /// The vault operation.
        #[command(subcommand)]
        command: VaultCommand,
    },
    /// Report configuration, freshness, recovery, and explicit zone/backup
    /// health. Prints the report, then exits verification when any zone,
    /// recorded backup generation, or drill record fails.
    Doctor,
    /// Report a compact health summary. Prints the report, then exits
    /// verification when any zone, backup generation, or drill record fails.
    Status,
    /// Publish, verify, or list the public Town.
    Town {
        /// The Town operation.
        #[command(subcommand)]
        command: TownCommand,
    },
    /// Write, verify, read, or administer the Castle.
    Castle {
        /// The Castle operation.
        #[command(subcommand)]
        command: CastleCommand,
    },
    /// Write, verify, read, recover, re-split, or shred the Keep.
    Keep {
        /// The Keep operation.
        #[command(subcommand)]
        command: KeepCommand,
    },
    /// Create or verify a durable backup generation.
    Backup {
        /// The backup operation.
        #[command(subcommand)]
        command: BackupCommand,
    },
    /// Restore into a fresh destination or run an isolated drill.
    Restore {
        /// `drill` runs the isolated source-loss comparison.
        #[command(subcommand)]
        action: Option<RestoreAction>,
        /// Backup manifest to restore.
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Backup replica root to read; defaults to the vault replica.
        #[arg(long)]
        source: Option<PathBuf>,
        /// Fresh destination replica root.
        #[arg(long)]
        dest: Option<PathBuf>,
        /// Protected directory holding independent sample evidence.
        #[arg(long)]
        evidence: Option<PathBuf>,
        /// Operation-specific typed confirmation phrase.
        #[arg(long)]
        confirm: Option<String>,
    },
    /// Create or administer a Space.
    Space {
        /// The Space operation.
        #[command(subcommand)]
        command: SpaceCommand,
    },
    /// Converge two compatible replicas.
    Sync(SyncArgs),
}

/// Vault subcommands.
#[derive(Debug, Subcommand)]
pub enum VaultCommand {
    /// Create pins, key files, recovery shares, and the vault file.
    #[command(after_help = EXIT_HELP)]
    Init(VaultInitArgs),
    /// Generate a new device signer and a public enrollment request.
    #[command(after_help = EXIT_HELP)]
    Enroll(VaultEnrollArgs),
    /// Write an explicit Town anchor, Castle head, or Keep head/index checkpoint.
    #[command(after_help = EXIT_HELP)]
    Checkpoint(VaultCheckpointArgs),
}

/// Arguments for `vault enroll`.
#[derive(Debug, Args)]
pub struct VaultEnrollArgs {
    /// Target zone. Must be `castle` or `keep`.
    #[arg(long, value_enum)]
    pub zone: ZoneArg,
    /// Generate a new Castle member and its first-device self-wrap.
    #[arg(long)]
    pub new_member: bool,
    /// Castle member identifier. Required for Castle; rejected for Keep.
    #[arg(long)]
    pub member: Option<String>,
    /// New device identifier.
    #[arg(long)]
    pub device: String,
    /// Current signed head CID from the enrolling device.
    #[arg(long)]
    pub head_cid: String,
    /// Current signed head sequence from the enrolling device.
    #[arg(long)]
    pub head_seq: u64,
    /// Current Castle epoch. Required with `--new-member`.
    #[arg(long)]
    pub head_epoch: Option<u64>,
    /// Protected public enrollment-request output path.
    #[arg(long)]
    pub request_out: PathBuf,
}

/// Arguments for `vault init`.
#[derive(Debug, Args)]
pub struct VaultInitArgs {
    /// Repository DID; pinned, never read from a PDS response.
    #[arg(long)]
    pub repository_did: String,
    /// PDS base URL.
    #[arg(long)]
    pub pds_url: String,
    /// Optional Space DID recorded for Space management and placement metadata.
    /// Zone data operations still use the local replica in this CLI.
    #[arg(long)]
    pub space_did: Option<String>,
    /// Record intended ATProto placement metadata for `doctor`/`status` and
    /// future Space planning. Zone data operations in this CLI always use
    /// `--replica-path`; this flag does not select a PDS-backed zone session.
    #[arg(long, value_enum)]
    pub storage: Option<StorageArg>,
    /// Record namespace.
    #[arg(long, default_value = crate::vault::PLACEHOLDER_NAMESPACE)]
    pub namespace: String,
    /// Local replica root used by every zone data operation.
    #[arg(long)]
    pub replica_path: PathBuf,
    /// Protected recovery-share output directory.
    #[arg(long)]
    pub share_dir: PathBuf,
    /// Protected offline Town authority-key output. Defaults to
    /// `<signer-file>.authority.json` beside the signer file.
    #[arg(long)]
    pub authority_out: Option<PathBuf>,
    /// Recovery threshold.
    #[arg(long, default_value_t = 3)]
    pub recovery_threshold: u8,
    /// Recovery share count.
    #[arg(long, default_value_t = 5)]
    pub recovery_share_count: u8,
    /// Recovery holder labels, one per share.
    #[arg(long = "holder")]
    pub holders: Vec<String>,
}

/// Arguments for `vault checkpoint`.
#[derive(Debug, Args)]
pub struct VaultCheckpointArgs {
    /// Zone whose checkpoint to write.
    #[arg(long, value_enum)]
    pub zone: ZoneArg,
}

/// Town subcommands.
#[derive(Debug, Subcommand)]
pub enum TownCommand {
    /// Publish a public payload. Readable by anyone on the network.
    #[command(after_help = EXIT_HELP)]
    Publish(TownPublishArgs),
    /// Verify the manifest, head, entries, and local anchor.
    Verify(TownZoneArgs),
    /// List entries with a bounded cursor walk.
    List(TownListArgs),
}

/// Arguments for `town publish`.
#[derive(Debug, Args)]
pub struct TownPublishArgs {
    /// Payload file to publish.
    #[arg(long)]
    pub payload_file: PathBuf,
    /// Emit machine-readable JSON on stdout.
    #[arg(long)]
    pub json: bool,
    /// Explicit zone selector; must be `town`. Required before a public write.
    #[arg(long, value_enum, required = true)]
    pub zone: Option<ZoneArg>,
}

/// Town verification arguments.
#[derive(Debug, Args)]
pub struct TownZoneArgs {
    /// Explicit zone selector; must be `town`.
    #[arg(long, value_enum)]
    pub zone: Option<ZoneArg>,
}

/// Arguments for `town list`.
#[derive(Debug, Args)]
pub struct TownListArgs {
    /// Maximum entries to return.
    #[arg(long, default_value_t = 100)]
    pub limit: usize,
    /// Explicit zone selector; must be `town`.
    #[arg(long, value_enum)]
    pub zone: Option<ZoneArg>,
}

/// Castle subcommands.
#[derive(Debug, Subcommand)]
pub enum CastleCommand {
    /// Write a whole-Castle item or a recipient-only mousehole item.
    #[command(after_help = EXIT_HELP)]
    Write(CastleWriteArgs),
    /// Add an active member.
    #[command(after_help = EXIT_HELP)]
    AddMember(CastleMemberArgs),
    /// Add a device to an active member.
    #[command(after_help = EXIT_HELP)]
    AddDevice(CastleDeviceArgs),
    /// Revoke a member. Stops access to future epochs.
    #[command(after_help = EXIT_HELP)]
    RevokeMember(CastleRevokeArgs),
    /// Revoke a device and rotate its member PUK and the Castle epoch.
    #[command(after_help = EXIT_HELP)]
    RevokeDevice(CastleRevokeArgs),
    /// Rotate the Castle epoch. Stops access to future epochs.
    #[command(after_help = EXIT_HELP)]
    Rotate(CastleRotateArgs),
    /// Publish a grant for a recipient-only item.
    #[command(after_help = EXIT_HELP)]
    Grant(CastleGrantArgs),
    /// Verify the head, envelopes, epoch links, items, blobs, grants, and
    /// authorization. Authorized items are decrypted; items for other recipients
    /// are verified structurally.
    Verify(CastleVerifyArgs),
    /// List items with a bounded cursor walk.
    List(CastleListArgs),
    /// Read and decrypt an item into a protected destination.
    Read(CastleReadArgs),
}

/// Arguments for `castle write`.
#[derive(Debug, Args)]
#[command(group = clap::ArgGroup::new("sharing").required(true).args(["recipient", "whole_castle"]))]
pub struct CastleWriteArgs {
    /// Payload file to encrypt.
    #[arg(long)]
    pub payload_file: PathBuf,
    /// Select a recipient-only mousehole write.
    #[arg(long)]
    pub recipient: Option<String>,
    /// Select a whole-Castle write for every active member.
    #[arg(long)]
    pub whole_castle: bool,
    /// Protected output for a recipient-only object DEK (standard base64).
    #[arg(long)]
    pub dek_out: Option<PathBuf>,
    /// Explicit zone selector; must be `castle`.
    #[arg(long, value_enum)]
    pub zone: Option<ZoneArg>,
}

/// Arguments for adding a Castle member.
#[derive(Debug, Args)]
pub struct CastleMemberArgs {
    /// Member identifier.
    #[arg(long)]
    pub member: String,
    /// Initial device identifier for the new member.
    #[arg(long)]
    pub device: String,
    /// Protected public enrollment request from the new member's first device.
    #[arg(long)]
    pub enrollment_file: PathBuf,
    /// Explicit zone selector; must be `castle`.
    #[arg(long, value_enum)]
    pub zone: Option<ZoneArg>,
}

/// Arguments for adding a Castle device.
#[derive(Debug, Args)]
pub struct CastleDeviceArgs {
    /// Member identifier that owns the device.
    #[arg(long)]
    pub member: String,
    /// New device identifier.
    #[arg(long)]
    pub device: String,
    /// Protected public enrollment request from the new device.
    #[arg(long)]
    pub enrollment_file: PathBuf,
    /// Explicit zone selector; must be `castle`.
    #[arg(long, value_enum)]
    pub zone: Option<ZoneArg>,
}

/// Arguments for revoking a Castle member or device.
#[derive(Debug, Args)]
pub struct CastleRevokeArgs {
    /// Member identifier.
    #[arg(long)]
    pub member: String,
    /// Device identifier for `revoke-device`.
    #[arg(long)]
    pub device: Option<String>,
    /// Operation-specific typed confirmation phrase.
    #[arg(long)]
    pub confirm: Option<String>,
    /// Explicit zone selector; must be `castle`.
    #[arg(long, value_enum)]
    pub zone: Option<ZoneArg>,
}

/// Arguments for Castle epoch rotation.
#[derive(Debug, Args)]
pub struct CastleRotateArgs {
    /// Operation-specific typed confirmation phrase.
    #[arg(long)]
    pub confirm: Option<String>,
    /// Explicit zone selector; must be `castle`.
    #[arg(long, value_enum)]
    pub zone: Option<ZoneArg>,
}

/// Arguments for a Castle grant.
#[derive(Debug, Args)]
pub struct CastleGrantArgs {
    /// Recipient member identifier.
    #[arg(long)]
    pub recipient: String,
    /// Item record key holding the mousehole.
    #[arg(long)]
    pub rkey: String,
    /// Protected object-DEK file saved by the recipient-only write.
    #[arg(long)]
    pub dek_file: PathBuf,
    /// Explicit zone selector; must be `castle`.
    #[arg(long, value_enum)]
    pub zone: Option<ZoneArg>,
}

/// Arguments for `castle verify`.
#[derive(Debug, Args)]
pub struct CastleVerifyArgs {
    /// Explicit zone selector; must be `castle`.
    #[arg(long, value_enum)]
    pub zone: Option<ZoneArg>,
}

/// Arguments for `castle list`.
#[derive(Debug, Args)]
pub struct CastleListArgs {
    /// Maximum items to return.
    #[arg(long, default_value_t = 100)]
    pub limit: usize,
    /// Explicit zone selector; must be `castle`.
    #[arg(long, value_enum)]
    pub zone: Option<ZoneArg>,
}

/// Arguments for `castle read`.
#[derive(Debug, Args)]
pub struct CastleReadArgs {
    /// Item record key.
    #[arg(long)]
    pub rkey: String,
    /// Protected output file.
    #[arg(long)]
    pub output: PathBuf,
    /// Explicit zone selector; must be `castle`.
    #[arg(long, value_enum)]
    pub zone: Option<ZoneArg>,
}

/// Keep subcommands.
#[derive(Debug, Subcommand)]
pub enum KeepCommand {
    /// Write a Keep item, including the mandatory trailing index CAS.
    #[command(after_help = EXIT_HELP)]
    Write(KeepWriteArgs),
    /// Add an authorized device.
    #[command(after_help = EXIT_HELP)]
    AddDevice(KeepDeviceArgs),
    /// Revoke a device and rotate the Keep epoch.
    #[command(after_help = EXIT_HELP)]
    RevokeDevice(KeepRevokeArgs),
    /// Rotate the Keep epoch.
    #[command(after_help = EXIT_HELP)]
    Rotate(KeepRotateArgs),
    /// Verify the head, envelopes, epoch links, index, and objects.
    Verify(KeepVerifyArgs),
    /// List items.
    List(KeepListArgs),
    /// Read and decrypt an item into a protected destination.
    Read(KeepReadArgs),
    /// Recover Keep epochs from an exact threshold share subset.
    Recover(KeepRecoverArgs),
    /// Re-split the recovery key and rotate the Keep epoch.
    ///
    /// Uses the principal device's current epoch key and does not require any
    /// old recovery shares. Requires the typed phrase `resplit keep recovery`.
    #[command(after_help = EXIT_HELP)]
    Resplit(KeepResplitArgs),
    /// Rebuild the `KIP1` index after an interrupted session.
    #[command(after_help = EXIT_HELP)]
    RebuildIndex(KeepZoneArgs),
    /// Remove selected replica key records. Surviving copies may still decrypt.
    #[command(after_help = EXIT_HELP)]
    Shred(KeepShredArgs),
}

/// Arguments for `keep write`.
#[derive(Debug, Args)]
pub struct KeepWriteArgs {
    /// Payload file to encrypt.
    #[arg(long)]
    pub payload_file: PathBuf,
    /// Explicit zone selector; must be `keep`.
    #[arg(long, value_enum)]
    pub zone: Option<ZoneArg>,
}

/// Arguments for `keep add-device`.
#[derive(Debug, Args)]
pub struct KeepDeviceArgs {
    /// Device identifier.
    #[arg(long)]
    pub device: String,
    /// Protected public enrollment request from the new device.
    #[arg(long)]
    pub enrollment_file: PathBuf,
    /// Explicit zone selector; must be `keep`.
    #[arg(long, value_enum)]
    pub zone: Option<ZoneArg>,
}

/// Arguments for `keep revoke-device`.
#[derive(Debug, Args)]
pub struct KeepRevokeArgs {
    /// Device identifier.
    #[arg(long)]
    pub device: String,
    /// Operation-specific typed confirmation phrase.
    #[arg(long)]
    pub confirm: Option<String>,
    /// Explicit zone selector; must be `keep`.
    #[arg(long, value_enum)]
    pub zone: Option<ZoneArg>,
}

/// Arguments for `keep rotate`.
#[derive(Debug, Args)]
pub struct KeepRotateArgs {
    /// Operation-specific typed confirmation phrase.
    #[arg(long)]
    pub confirm: Option<String>,
    /// Explicit zone selector; must be `keep`.
    #[arg(long, value_enum)]
    pub zone: Option<ZoneArg>,
}

/// Arguments for `keep verify`.
#[derive(Debug, Args)]
pub struct KeepVerifyArgs {
    /// Explicit zone selector; must be `keep`.
    #[arg(long, value_enum)]
    pub zone: Option<ZoneArg>,
}

/// Arguments for `keep list`.
#[derive(Debug, Args)]
pub struct KeepListArgs {
    /// Maximum items to return.
    #[arg(long, default_value_t = 100)]
    pub limit: usize,
    /// Explicit zone selector; must be `keep`.
    #[arg(long, value_enum)]
    pub zone: Option<ZoneArg>,
}

/// Arguments for `keep read`.
#[derive(Debug, Args)]
pub struct KeepReadArgs {
    /// Item record key.
    #[arg(long)]
    pub rkey: String,
    /// Protected output file.
    #[arg(long)]
    pub output: PathBuf,
    /// Read with a recovered keyring instead of the device signer (read-only).
    #[arg(long)]
    pub keyring_file: Option<PathBuf>,
    /// Explicit zone selector; must be `keep`.
    #[arg(long, value_enum)]
    pub zone: Option<ZoneArg>,
}

/// Arguments for `keep recover`.
#[derive(Debug, Args)]
pub struct KeepRecoverArgs {
    /// Directory of protected share files.
    #[arg(long)]
    pub share_dir: PathBuf,
    /// Source selected shares produced by a backup of the share set.
    #[arg(long = "share-id", value_name = "ID")]
    pub share_ids: Vec<u8>,
    /// Write the recovered epoch keyring to this protected file without a
    /// signer. Recovered keys can read Keep content but cannot sign head
    /// transitions.
    #[arg(long)]
    pub keyring_out: Option<PathBuf>,
    /// Explicit zone selector; must be `keep`.
    #[arg(long, value_enum)]
    pub zone: Option<ZoneArg>,
}

/// Arguments for `keep rebuild-index`.
#[derive(Debug, Args)]
pub struct KeepZoneArgs {
    /// Explicit zone selector; must be `keep`.
    #[arg(long, value_enum)]
    pub zone: Option<ZoneArg>,
}

/// Arguments for `keep resplit`.
#[derive(Debug, Args)]
pub struct KeepResplitArgs {
    /// Output directory for the new share generation; existing files are ignored.
    #[arg(long)]
    pub share_dir: PathBuf,
    /// New recovery threshold.
    #[arg(long, default_value_t = 3)]
    pub threshold: u8,
    /// New recovery share count.
    #[arg(long, default_value_t = 5)]
    pub count: u8,
    /// Holder labels, one per new share.
    #[arg(long = "holder")]
    pub holders: Vec<String>,
    /// Operation-specific typed confirmation phrase.
    #[arg(long)]
    pub confirm: Option<String>,
    /// Explicit zone selector; must be `keep`.
    #[arg(long, value_enum)]
    pub zone: Option<ZoneArg>,
}

/// Arguments for `keep shred`.
#[derive(Debug, Args)]
pub struct KeepShredArgs {
    /// Operation-specific typed confirmation phrase.
    #[arg(long)]
    pub confirm: Option<String>,
    /// Explicit zone selector; must be `keep`.
    #[arg(long, value_enum)]
    pub zone: Option<ZoneArg>,
}

/// Backup subcommands.
#[derive(Debug, Subcommand)]
pub enum BackupCommand {
    /// Stage and publish a durable backup generation.
    #[command(after_help = EXIT_HELP)]
    Create(BackupCreateArgs),
    /// Recompute every CID and report coverage.
    #[command(after_help = EXIT_HELP)]
    Verify(BackupVerifyArgs),
}

/// Arguments for `backup create`.
#[derive(Debug, Args)]
pub struct BackupCreateArgs {
    /// Owner-only destination directory for the generation.
    #[arg(long)]
    pub dest: PathBuf,
    /// Protected manifest output path.
    #[arg(long)]
    pub manifest: PathBuf,
    /// Protected sample-evidence output path.
    #[arg(long)]
    pub evidence: Option<PathBuf>,
}

/// Arguments for `backup verify`.
#[derive(Debug, Args)]
pub struct BackupVerifyArgs {
    /// Backup replica root to verify independently of the live vault.
    #[arg(long)]
    pub replica: PathBuf,
    /// Backup manifest to verify.
    #[arg(long)]
    pub manifest: PathBuf,
}

/// Restore subcommands.
#[derive(Debug, Subcommand)]
pub enum RestoreAction {
    /// Restore, verify every CID, decrypt samples, and compare digests.
    #[command(after_help = EXIT_HELP)]
    Drill(RestoreDrillArgs),
}

/// Arguments for `restore drill`.
#[derive(Debug, Args)]
pub struct RestoreDrillArgs {
    /// Backup manifest to restore.
    #[arg(long)]
    pub manifest: PathBuf,
    /// Backup replica root to read.
    #[arg(long)]
    pub source: PathBuf,
    /// Fresh destination replica root.
    #[arg(long)]
    pub dest: PathBuf,
    /// Protected directory holding independent sample evidence.
    #[arg(long)]
    pub evidence: PathBuf,
    /// Operation-specific typed confirmation phrase.
    #[arg(long)]
    pub confirm: Option<String>,
}

/// Space subcommands.
#[derive(Debug, Subcommand)]
pub enum SpaceCommand {
    /// Create a personal (Keep) or member (Castle) Space.
    #[command(after_help = EXIT_HELP)]
    Create(SpaceCreateArgs),
    /// Read or replace the Space policy.
    #[command(after_help = EXIT_HELP)]
    Policy(SpacePolicyArgs),
    /// List, put, or remove Space members.
    #[command(after_help = EXIT_HELP)]
    Members(SpaceMembersArgs),
    /// Delete a Space. Destructive and typed-confirmed.
    #[command(after_help = EXIT_HELP)]
    Delete(SpaceDeleteArgs),
}

/// Arguments for `space create`.
#[derive(Debug, Args)]
pub struct SpaceCreateArgs {
    /// Explicit Space reference; otherwise derived from the vault.
    #[arg(long)]
    pub space_ref: Option<String>,
    /// Zone whose policy to use: `castle` (memberspace) or `keep` (personalspace).
    #[arg(long, value_enum)]
    pub zone: ZoneArg,
    /// Space type NSID, e.g. `dev.keytog.keepSpace`.
    #[arg(long)]
    pub space_type: String,
    /// Optional stable space key.
    #[arg(long)]
    pub skey: Option<String>,
    /// Comma-separated member DIDs for a memberspace.
    #[arg(long)]
    pub members: Option<String>,
}

/// Arguments for `space policy`.
#[derive(Debug, Args)]
pub struct SpacePolicyArgs {
    /// Explicit Space reference; otherwise derived from the vault.
    #[arg(long)]
    pub space_ref: Option<String>,
    /// Zone whose policy to manage.
    #[arg(long, value_enum)]
    pub zone: ZoneArg,
    /// Replace the policy with public reads.
    #[arg(long)]
    pub public_read: bool,
    /// Replace the policy with public writes.
    #[arg(long)]
    pub public_write: bool,
}

/// Arguments for `space members`.
#[derive(Debug, Args)]
pub struct SpaceMembersArgs {
    /// Explicit Space reference; otherwise derived from the vault.
    #[arg(long)]
    pub space_ref: Option<String>,
    /// Zone whose members to manage.
    #[arg(long, value_enum)]
    pub zone: ZoneArg,
    /// Replace the member list with these comma-separated DIDs.
    #[arg(long)]
    pub put: Option<String>,
    /// Remove these comma-separated DIDs.
    #[arg(long)]
    pub remove: Option<String>,
}

/// Arguments for `space delete`.
#[derive(Debug, Args)]
pub struct SpaceDeleteArgs {
    /// Explicit Space reference; otherwise derived from the vault.
    #[arg(long)]
    pub space_ref: Option<String>,
    /// Zone whose Space to delete.
    #[arg(long, value_enum)]
    pub zone: ZoneArg,
    /// Operation-specific typed confirmation phrase.
    #[arg(long)]
    pub confirm: Option<String>,
}

/// Arguments for `sync`.
#[derive(Debug, Args)]
pub struct SyncArgs {
    /// Source replica root.
    #[arg(long)]
    pub source: PathBuf,
    /// Destination replica root.
    #[arg(long)]
    pub dest: PathBuf,
    /// Require the source and destination to be identical.
    #[arg(long)]
    pub noop: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn command_tree_builds() {
        Cli::command().debug_assert();
    }

    #[test]
    fn secret_argv_flags_are_rejected() {
        for flag in ["--password", "--app-password", "--share", "--k-root"] {
            let result = Cli::try_parse_from(["keytog", "status", flag, "secret"]);
            assert!(result.is_err(), "{flag} must not parse");
        }
    }

    #[test]
    fn help_documents_exit_codes() {
        let help = Cli::command().render_long_help().to_string();
        assert!(help.contains("verification"));
        assert!(help.contains("resource limit"));
    }

    #[test]
    fn zone_mismatch_is_a_handler_check() {
        let cli = Cli::try_parse_from([
            "keytog",
            "town",
            "publish",
            "--payload-file",
            "/tmp/p",
            "--zone",
            "keep",
        ])
        .expect("parse");
        let Command::Town {
            command: TownCommand::Publish(args),
        } = cli.command
        else {
            panic!("wrong command");
        };
        assert_eq!(args.zone, Some(ZoneArg::Keep));
    }
}
