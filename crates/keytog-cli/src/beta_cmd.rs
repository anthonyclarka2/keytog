//! CLI provisioning and local approval for beta enrollment.

use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Args, Subcommand};
use keytog_api::{AppApiConfig, AppApiServer};
use keytog_app::commands::{PublishAudience, RevocationScope};
use keytog_app::{AppError, AppSession, DenialReason, DeviceKeyProvider, StorageLocationView};
use keytog_atproto::CaTrust;
use keytog_atproto::beta_access_store::{AccessStore, AccessStoreError, PolicyChange};
use keytog_atproto::beta_enrollment_https::EnrollmentHttps;
use keytog_atproto::beta_identity::EnrollmentResolver;
use keytog_core::beta_access::Permission;
use keytog_core::beta_enrollment::BetaDeviceEnrollment;
use keytog_core::castle::{DevicePublicKey, DeviceSigningKey, DeviceWrapKey};
use keytog_core::container::VaultId;
use keytog_core::town::vault_id_to_string;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::{ServerConfig, crypto::ring};
use zeroize::Zeroizing;

use crate::authority::decode_seed;
use crate::commands::print_json;
use crate::error::{CliError, ExitCode};
use crate::vault::{
    encode_base64, open_regular_no_follow, read_bounded, read_owner_only_bounded,
    write_new_owner_only,
};

#[path = "beta_content_cmd.rs"]
mod content;

const KEY_FILE_LIMIT: usize = 4096;
const PEM_LIMIT: usize = 64 * 1024;

#[derive(Debug, Subcommand)]
pub enum BetaCommand {
    /// Generate a fresh owner-only beta device key file.
    Keygen {
        /// New protected output path.
        #[arg(long)]
        out: PathBuf,
    },
    /// Create a fresh local beta authority using the owner device key file.
    Init(InitArgs),
    /// Sign an enrollment request for a specific authority revision.
    Request(RequestArgs),
    /// Serve enrollment and approve one explicit account and device pair.
    Serve(Box<ServeArgs>),
    /// Publish, read, revoke, or recover local beta content.
    Content(Box<content::ContentArgs>),
    /// Print the shared account-level access matrix JSON from `keytog-app`.
    Matrix(MatrixArgs),
    /// Inspect one zone's access, storage location, and denial reason via `keytog-app`.
    Zone(ZoneInspectArgs),
    /// Inspect one item's audience, authorized readers, and denial reason via `keytog-app`.
    Item(ItemInspectArgs),
    /// Preview publish audience, storage location, and warnings via `keytog-app`.
    PreviewPublish(PreviewPublishArgs),
    /// Preview D3 revocation consequences via `keytog-app`.
    PreviewRevoke(PreviewRevokeArgs),
    /// Serve the loopback `keytog-api` HTTP/JSON and SSE TCP boundary.
    AppServe(AppServeArgs),
}

#[derive(Debug, Args)]
pub struct MatrixArgs {
    /// Existing authority directory (omit to model unreachable authority).
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Protected ciphertext replica directory.
    #[arg(long)]
    replica_dir: PathBuf,
    /// Optional public Town replica directory.
    #[arg(long)]
    public_town_dir: Option<PathBuf>,
    /// Owner/repository DID.
    #[arg(long)]
    owner: String,
    /// Vault identifier.
    #[arg(long)]
    vault_id: String,
    /// Selected account DID on this shared device.
    #[arg(long)]
    account: Option<String>,
}

#[derive(Debug, Args)]
pub struct ZoneInspectArgs {
    /// Existing authority directory (omit to model unreachable authority).
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Protected ciphertext replica directory.
    #[arg(long)]
    replica_dir: PathBuf,
    /// Optional public Town replica directory.
    #[arg(long)]
    public_town_dir: Option<PathBuf>,
    /// Owner/repository DID.
    #[arg(long)]
    owner: String,
    /// Vault identifier.
    #[arg(long)]
    vault_id: String,
    /// Target zone (`public-town`, `restricted-town`, `castle`, or `keep`).
    #[arg(long)]
    zone: String,
    /// Selected account DID on this shared device.
    #[arg(long)]
    account: Option<String>,
}

#[derive(Debug, Args)]
pub struct ItemInspectArgs {
    /// Existing authority directory (omit to model unreachable authority).
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Protected ciphertext replica directory.
    #[arg(long)]
    replica_dir: PathBuf,
    /// Optional public Town replica directory.
    #[arg(long)]
    public_town_dir: Option<PathBuf>,
    /// Owner/repository DID.
    #[arg(long)]
    owner: String,
    /// Vault identifier.
    #[arg(long)]
    vault_id: String,
    /// Target zone (`public-town` or protected zone).
    #[arg(long)]
    zone: String,
    /// Item object ID (32-char hex) or Public Town CID.
    #[arg(long)]
    item: String,
    /// Selected account DID on this shared device.
    #[arg(long)]
    account: Option<String>,
}

#[derive(Debug, Args)]
pub struct PreviewPublishArgs {
    /// Existing authority directory (omit to model unreachable authority).
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Protected ciphertext replica directory.
    #[arg(long)]
    replica_dir: PathBuf,
    /// Optional public Town replica directory.
    #[arg(long)]
    public_town_dir: Option<PathBuf>,
    /// Owner/repository DID.
    #[arg(long)]
    owner: String,
    /// Vault identifier.
    #[arg(long)]
    vault_id: String,
    /// Target zone (`public-town`, `restricted-town`, `castle`, or `keep`).
    #[arg(long)]
    zone: String,
    /// Optional narrow Castle recipient account DIDs.
    #[arg(long)]
    recipient: Vec<String>,
    /// Selected account DID on this shared device.
    #[arg(long)]
    account: Option<String>,
}

#[derive(Debug, Args)]
pub struct PreviewRevokeArgs {
    /// Existing authority directory (omit to model unreachable authority).
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Protected ciphertext replica directory.
    #[arg(long)]
    replica_dir: PathBuf,
    /// Owner/repository DID.
    #[arg(long)]
    owner: String,
    /// Vault identifier.
    #[arg(long)]
    vault_id: String,
    /// Target account DID to revoke.
    #[arg(long)]
    to: String,
    /// Revoke Castle access only while keeping Town admission.
    #[arg(long)]
    castle_only: bool,
    /// Selected account DID on this shared device.
    #[arg(long)]
    account: Option<String>,
}

#[derive(Debug, Args)]
pub struct AppServeArgs {
    /// Existing authority directory (omit to model unreachable authority).
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Protected ciphertext replica directory.
    #[arg(long)]
    replica_dir: PathBuf,
    /// Optional public Town replica directory.
    #[arg(long)]
    public_town_dir: Option<PathBuf>,
    /// Owner/repository DID.
    #[arg(long)]
    owner: String,
    /// Vault identifier.
    #[arg(long)]
    vault_id: String,
    /// Loopback socket address to bind (e.g. `127.0.0.1:0`).
    #[arg(long)]
    listen: SocketAddr,
    /// Allowed exact `Origin` header values.
    #[arg(long = "allow-origin")]
    allowed_origins: Vec<String>,
    /// Protected file path to write the per-launch 256-bit bearer token.
    #[arg(long)]
    token_out: PathBuf,
    /// Repeatable `<account>=<keyfile>` mapping for on-demand account switching.
    #[arg(long = "device")]
    devices: Vec<String>,
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// New authority directory.
    #[arg(long)]
    state_dir: PathBuf,
    /// Operator-designated initial owner account DID.
    #[arg(long)]
    owner: String,
}

#[derive(Debug, Args)]
pub struct RequestArgs {
    /// Vault identifier reported by the authority.
    #[arg(long)]
    vault_id: String,
    /// DID that will sign in through AT Protocol OAuth.
    #[arg(long)]
    account: String,
    /// Current authority revision.
    #[arg(long)]
    revision: u64,
    /// New request file.
    #[arg(long)]
    out: PathBuf,
}

#[derive(Debug, Args)]
pub struct ServeArgs {
    /// Existing authority directory.
    #[arg(long)]
    state_dir: PathBuf,
    /// Initial owner account DID, also the authority repository identity.
    #[arg(long)]
    owner: String,
    /// Vault identifier reported by init.
    #[arg(long)]
    vault_id: String,
    /// Socket address to listen on.
    #[arg(long)]
    listen: SocketAddr,
    /// HTTPS authority origin registered in the OAuth callback.
    #[arg(long)]
    origin: String,
    /// TLS certificate chain in PEM format.
    #[arg(long)]
    cert_file: PathBuf,
    /// Owner-only TLS private key in PEM format.
    #[arg(long)]
    tls_key_file: PathBuf,
    /// Trusted PLC directory origin.
    #[arg(long)]
    plc_directory: String,
    /// Origin allowed to serve a hostname-level did:web account.
    #[arg(long = "web-origin")]
    web_origins: Vec<String>,
    /// Approved PDS origin.
    #[arg(long)]
    pds: String,
    /// Exact account DID eligible for local approval.
    #[arg(long)]
    approve_account: String,
    /// Exact device signing DID key eligible for local approval.
    #[arg(long)]
    approve_device: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct KeyFile {
    version: u8,
    signing_seed: Zeroizing<String>,
    wrap_seed: Zeroizing<String>,
}

impl KeyFile {
    fn read(path: &Path) -> Result<Self, CliError> {
        let bytes = read_owner_only_bounded(path, "beta device key file", KEY_FILE_LIMIT)?;
        let file: Self = serde_json::from_slice(&bytes)
            .map_err(|_| CliError::config("malformed beta device key file"))?;
        if file.version != 1 {
            return Err(CliError::config("unsupported beta device key file"));
        }
        Ok(file)
    }

    fn signing(&self) -> Result<DeviceSigningKey, CliError> {
        let seed = decode_seed(&self.signing_seed)?;
        DeviceSigningKey::from_seed(&seed)
            .map_err(|_| CliError::config("invalid beta signing seed"))
    }

    fn wrapping(&self) -> Result<DeviceWrapKey, CliError> {
        let seed = decode_seed(&self.wrap_seed)?;
        Ok(DeviceWrapKey::from_seed(&seed))
    }
}

pub async fn run(
    command: &BetaCommand,
    signer: Option<&Path>,
    ca: Option<&Path>,
    issuer: Option<&str>,
    client_id: Option<&str>,
) -> Result<(), CliError> {
    match command {
        BetaCommand::Keygen { out } => keygen(out),
        BetaCommand::Content(args) => content::run(args, signer).await,
        BetaCommand::Init(args) => init(args, &read_signer(signer)?).await,
        BetaCommand::Request(args) => request(args, &read_signer(signer)?),
        BetaCommand::Serve(args) => {
            let issuer = issuer.ok_or_else(|| CliError::usage("--issuer is required"))?;
            let client_id = client_id.ok_or_else(|| CliError::usage("--client-id is required"))?;
            serve(args, &read_signer(signer)?, ca, issuer, client_id).await
        }
        BetaCommand::Matrix(args) => matrix(args, signer).await,
        BetaCommand::Zone(args) => zone_inspect(args, signer).await,
        BetaCommand::Item(args) => item_inspect(args, signer).await,
        BetaCommand::PreviewPublish(args) => preview_publish(args, signer).await,
        BetaCommand::PreviewRevoke(args) => preview_revoke(args, signer).await,
        BetaCommand::AppServe(args) => app_serve(args, signer).await,
    }
}

fn read_signer(path: Option<&Path>) -> Result<KeyFile, CliError> {
    KeyFile::read(path.ok_or_else(|| CliError::usage("--signer-file is required"))?)
}

struct AppSessionSpec<'a> {
    state_dir: Option<&'a Path>,
    replica_dir: &'a Path,
    public_town_dir: Option<&'a Path>,
    owner: &'a str,
    vault_id: &'a str,
    account: Option<&'a str>,
    signer: Option<&'a Path>,
    writable: bool,
}

async fn build_app_session(spec: AppSessionSpec<'_>) -> Result<AppSession, CliError> {
    let authority = match spec.state_dir {
        Some(dir) => Some(std::sync::Arc::new(
            AccessStore::open(dir, spec.owner, spec.vault_id)
                .await
                .map_err(authority_error)?,
        )),
        None => None,
    };
    let protected = if spec.writable {
        std::sync::Arc::new(
            keytog_atproto::LocalReplicaAdapter::open(spec.replica_dir, spec.owner, spec.vault_id)
                .await?,
        )
    } else {
        std::sync::Arc::new(
            keytog_atproto::LocalReplicaAdapter::open_read_only(
                spec.replica_dir,
                spec.owner,
                spec.vault_id,
            )
            .await?,
        )
    };
    let public_town = match spec.public_town_dir {
        Some(dir) => Some(std::sync::Arc::new(
            keytog_atproto::LocalReplicaAdapter::open_read_only(dir, spec.owner, spec.vault_id)
                .await?,
        )
            as std::sync::Arc<dyn keytog_atproto::StorageAdapter + Send + Sync>),
        None => None,
    };
    let mut session = AppSession::new(
        spec.vault_id,
        spec.owner,
        authority,
        protected,
        public_town,
        StorageLocationView::LocalReplica {
            path: spec.replica_dir.display().to_string(),
        },
    );
    if let Some(signer_path) = spec.signer {
        let key_file = KeyFile::read(signer_path)?;
        let acct = spec.account.unwrap_or(spec.owner);
        session
            .select_account(acct, key_file.signing()?, key_file.wrapping()?)
            .await
            .map_err(app_error)?;
    }
    Ok(session)
}

async fn matrix(args: &MatrixArgs, signer: Option<&Path>) -> Result<(), CliError> {
    let session = build_app_session(AppSessionSpec {
        state_dir: args.state_dir.as_deref(),
        replica_dir: &args.replica_dir,
        public_town_dir: args.public_town_dir.as_deref(),
        owner: &args.owner,
        vault_id: &args.vault_id,
        account: args.account.as_deref(),
        signer,
        writable: false,
    })
    .await?;
    let view = session.account_matrix().await.map_err(app_error)?;
    print_json(&view)
}

async fn zone_inspect(args: &ZoneInspectArgs, signer: Option<&Path>) -> Result<(), CliError> {
    let target = match args.zone.as_str() {
        "public-town" => keytog_core::beta_access::Zone::PublicTown,
        "restricted-town" => keytog_core::beta_access::Zone::RestrictedTown,
        "castle" => keytog_core::beta_access::Zone::Castle,
        "keep" => keytog_core::beta_access::Zone::Keep,
        _ => return Err(CliError::usage("unknown zone")),
    };
    let session = build_app_session(AppSessionSpec {
        state_dir: args.state_dir.as_deref(),
        replica_dir: &args.replica_dir,
        public_town_dir: args.public_town_dir.as_deref(),
        owner: &args.owner,
        vault_id: &args.vault_id,
        account: args.account.as_deref(),
        signer,
        writable: false,
    })
    .await?;
    let view = session.inspect_zone(target).await.map_err(app_error)?;
    print_json(&view)
}

async fn item_inspect(args: &ItemInspectArgs, signer: Option<&Path>) -> Result<(), CliError> {
    let mut session = build_app_session(AppSessionSpec {
        state_dir: args.state_dir.as_deref(),
        replica_dir: &args.replica_dir,
        public_town_dir: args.public_town_dir.as_deref(),
        owner: &args.owner,
        vault_id: &args.vault_id,
        account: args.account.as_deref(),
        signer,
        writable: false,
    })
    .await?;
    let detail = if args.zone == "public-town" {
        session
            .open_public_town_item(&args.item)
            .await
            .map_err(app_error)?
            .0
    } else {
        let raw = data_encoding::HEXLOWER
            .decode(args.item.as_bytes())
            .map_err(|_| CliError::usage("invalid item ID"))?;
        let bytes: [u8; 16] = raw
            .try_into()
            .map_err(|_| CliError::usage("invalid item ID"))?;
        session
            .open_item(keytog_core::container::ObjectId::new(bytes))
            .await
            .map_err(app_error)?
            .0
    };
    print_json(&detail)
}

async fn preview_publish(args: &PreviewPublishArgs, signer: Option<&Path>) -> Result<(), CliError> {
    let audience = match args.zone.as_str() {
        "public-town" if args.recipient.is_empty() => PublishAudience::PublicTown,
        "restricted-town" if args.recipient.is_empty() => PublishAudience::RestrictedTown,
        "castle" if args.recipient.is_empty() => PublishAudience::Castle,
        "castle" => PublishAudience::CastleAccounts {
            accounts: args.recipient.clone(),
        },
        "keep" if args.recipient.is_empty() => PublishAudience::Keep,
        "public-town" | "restricted-town" | "keep" => {
            return Err(CliError::usage(
                "narrow recipients apply only to castle zone",
            ));
        }
        _ => return Err(CliError::usage("unknown zone")),
    };
    let session = build_app_session(AppSessionSpec {
        state_dir: args.state_dir.as_deref(),
        replica_dir: &args.replica_dir,
        public_town_dir: args.public_town_dir.as_deref(),
        owner: &args.owner,
        vault_id: &args.vault_id,
        account: args.account.as_deref(),
        signer,
        writable: false,
    })
    .await?;
    let view = session
        .preview_publish(&audience)
        .await
        .map_err(app_error)?;
    print_json(&view)
}

async fn preview_revoke(args: &PreviewRevokeArgs, signer: Option<&Path>) -> Result<(), CliError> {
    let scope = if args.castle_only {
        RevocationScope::CastleOnly
    } else {
        RevocationScope::Account
    };
    let session = build_app_session(AppSessionSpec {
        state_dir: args.state_dir.as_deref(),
        replica_dir: &args.replica_dir,
        public_town_dir: None,
        owner: &args.owner,
        vault_id: &args.vault_id,
        account: args.account.as_deref(),
        signer,
        writable: false,
    })
    .await?;
    let view = session
        .preview_revocation(&args.to, scope)
        .await
        .map_err(app_error)?;
    print_json(&view)
}

struct FileDeviceProvider {
    entries: std::collections::BTreeMap<String, PathBuf>,
}

impl FileDeviceProvider {
    fn parse(specs: &[String]) -> Result<Self, CliError> {
        let mut entries = std::collections::BTreeMap::new();
        for spec in specs {
            let Some((acct, path)) = spec.split_once('=') else {
                return Err(CliError::usage("--device must be <account>=<keyfile>"));
            };
            entries.insert(acct.to_owned(), PathBuf::from(path));
        }
        Ok(Self { entries })
    }
}

impl DeviceKeyProvider for FileDeviceProvider {
    fn load_device_keys(
        &self,
        account: &str,
    ) -> Result<Option<(DeviceSigningKey, DeviceWrapKey)>, AppError> {
        let Some(path) = self.entries.get(account) else {
            return Ok(None);
        };
        let key_file =
            KeyFile::read(path).map_err(|_| AppError::Denied(DenialReason::UnverifiedAccount))?;
        let signing = key_file
            .signing()
            .map_err(|_| AppError::Denied(DenialReason::UnverifiedAccount))?;
        let wrapping = key_file
            .wrapping()
            .map_err(|_| AppError::Denied(DenialReason::UnverifiedAccount))?;
        Ok(Some((signing, wrapping)))
    }
}

async fn app_serve(args: &AppServeArgs, signer: Option<&Path>) -> Result<(), CliError> {
    if !args.listen.ip().is_loopback() {
        return Err(CliError::config(format!(
            "non-loopback bind address refused: {}",
            args.listen
        )));
    }
    let provider = std::sync::Arc::new(FileDeviceProvider::parse(&args.devices)?);
    let session = build_app_session(AppSessionSpec {
        state_dir: args.state_dir.as_deref(),
        replica_dir: &args.replica_dir,
        public_town_dir: args.public_town_dir.as_deref(),
        owner: &args.owner,
        vault_id: &args.vault_id,
        account: None,
        signer,
        writable: true,
    })
    .await?
    .with_device_provider(provider);
    let listener = TcpListener::bind(args.listen)
        .await
        .map_err(|error| CliError::config(error.to_string()))?;
    let local_addr = listener
        .local_addr()
        .map_err(|error| CliError::internal(error.to_string()))?;
    let server = std::sync::Arc::new(
        AppApiServer::new(
            AppApiConfig {
                bind_addr: args.listen,
                allowed_origins: args.allowed_origins.clone(),
            },
            local_addr.port(),
            std::sync::Arc::new(tokio::sync::Mutex::new(session)),
        )
        .map_err(|error| CliError::config(error.to_string()))?,
    );
    write_new_owner_only(
        &args.token_out,
        server.bearer_token().as_bytes(),
        "bearer token file",
    )?;
    print_json(&json!({
        "listen": local_addr.to_string(),
        "tokenFile": args.token_out,
    }))?;
    server
        .serve(listener)
        .await
        .map_err(|error| CliError::internal(error.to_string()))
}

fn app_error(error: keytog_app::AppError) -> CliError {
    match error {
        keytog_app::AppError::Denied(reason) => CliError::new(
            ExitCode::Auth,
            serde_json::to_string(&reason).unwrap_or_else(|_| "denied".to_owned()),
        ),
        keytog_app::AppError::Precondition(msg) => CliError::usage(msg),
        keytog_app::AppError::StalePreview(msg) => CliError::new(ExitCode::Conflict, msg),
        keytog_app::AppError::Authority(err) => authority_error(err),
        keytog_app::AppError::Storage(err) => err.into(),
        keytog_app::AppError::Content(err) => CliError::verification(err.to_string()),
    }
}

fn keygen(out: &Path) -> Result<(), CliError> {
    let mut signing = Zeroizing::new([0u8; 32]);
    let mut wrapping = Zeroizing::new([0u8; 32]);
    getrandom::fill(signing.as_mut()).map_err(|_| CliError::internal("entropy unavailable"))?;
    getrandom::fill(wrapping.as_mut()).map_err(|_| CliError::internal("entropy unavailable"))?;
    let file = KeyFile {
        version: 1,
        signing_seed: Zeroizing::new(encode_base64(signing.as_slice())),
        wrap_seed: Zeroizing::new(encode_base64(wrapping.as_slice())),
    };
    let device = file.signing()?.did_key();
    let bytes = Zeroizing::new(serde_json::to_vec(&file)?);
    write_new_owner_only(out, &bytes, "beta device key file")?;
    print_json(&json!({"device": device}))
}

async fn init(args: &InitArgs, signer: &KeyFile) -> Result<(), CliError> {
    let signing = signer.signing()?;
    let device = signing.did_key();
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|_| CliError::internal("entropy unavailable"))?;
    let vault_id = vault_id_to_string(VaultId::new(random));
    let owner = BetaDeviceEnrollment::sign(
        &vault_id,
        &args.owner,
        1,
        &signing,
        &signer.wrapping()?.public_key(),
    )
    .map_err(|_| CliError::verification("invalid initial owner binding"))?;
    let store = AccessStore::initialize_with_owner_keys(&args.state_dir, &owner)
        .await
        .map_err(authority_error)?;
    let revision = store.current().await.map_err(authority_error)?.revision();
    print_json(
        &json!({"vaultId": vault_id, "account": args.owner, "device": device, "revision": revision}),
    )
}

fn request(args: &RequestArgs, signer: &KeyFile) -> Result<(), CliError> {
    let request = BetaDeviceEnrollment::sign(
        &args.vault_id,
        &args.account,
        args.revision,
        &signer.signing()?,
        &signer.wrapping()?.public_key(),
    )
    .map_err(|_| CliError::verification("invalid beta enrollment binding"))?;
    write_new_owner_only(
        &args.out,
        &serde_json::to_vec(&request)?,
        "beta enrollment request",
    )?;
    print_json(
        &json!({"device": request.signing_key(), "account": request.account(), "revision": args.revision}),
    )
}

async fn serve(
    args: &ServeArgs,
    signer: &KeyFile,
    ca: Option<&Path>,
    issuer: &str,
    client_id: &str,
) -> Result<(), CliError> {
    keytog_atproto::storage::validate_repository_did(&args.approve_account)?;
    DevicePublicKey::from_did_key(&args.approve_device)?;
    let device = signer.signing()?.did_key();
    let store = Arc::new(
        AccessStore::open(&args.state_dir, &args.owner, &args.vault_id)
            .await
            .map_err(authority_error)?,
    );
    let current = store.current().await.map_err(authority_error)?;
    if !current
        .policy()
        .allows(&args.owner, &device, Permission::Administer)
    {
        return Err(CliError::new(
            ExitCode::Auth,
            "signer is not an active principal",
        ));
    }
    let web: Vec<&str> = args.web_origins.iter().map(String::as_str).collect();
    let mut resolver = EnrollmentResolver::new(&args.plc_directory, &web)?;
    if let Some(ca) = ca {
        resolver = resolver.with_ca_trust(CaTrust::from_pem_file(ca)?);
    }
    let tls = tls_acceptor(&args.cert_file, &args.tls_key_file)?;
    let (candidates, mut approvals) = mpsc::channel(8);
    let server = Arc::new(EnrollmentHttps::new(
        &args.origin,
        &args.pds,
        issuer,
        client_id,
        resolver,
        Arc::clone(&store),
        candidates,
    )?);
    let listener = TcpListener::bind(args.listen)
        .await
        .map_err(|_| CliError::new(ExitCode::Transport, "cannot bind authority listener"))?;
    write_event(&json!({
        "status": "ready",
        "vaultId": args.vault_id,
        "revision": current.revision(),
        "enrollmentUrl": format!("{}/enrollment", args.origin.trim_end_matches('/'))
    }))?;
    let mut server = Box::pin(server.serve(listener, tls));
    let mut approved = false;
    loop {
        tokio::select! {
            result = &mut server => {
                return result.map_err(|_| CliError::new(ExitCode::Transport, "authority listener stopped"));
            }
            candidate = approvals.recv() => {
                let Some(candidate) = candidate else {
                    return Err(CliError::internal("authority approval queue closed"));
                };
                if approved || candidate.account() != args.approve_account
                    || candidate.request().signing_key() != args.approve_device {
                    eprintln!("keytog: enrollment skipped because it was not the selected approval");
                    continue;
                }
                let revision = candidate.request().revision()
                    .map_err(|_| CliError::verification("invalid enrollment revision"))?;
                let approved_account = candidate.account().to_owned();
                let approved_device = candidate.request().signing_key().to_owned();
                match store.edit(revision, &args.owner, &device, PolicyChange::ApproveVerifiedDevice(candidate)).await {
                    Ok(current) => {
                        approved = true;
                        write_event(&json!({
                            "status": "approved",
                            "account": approved_account,
                            "device": approved_device,
                            "revision": current.revision()
                        }))?;
                    }
                    Err(AccessStoreError::Conflict | AccessStoreError::EnrollmentBinding) => {
                        eprintln!("keytog: enrollment is stale, issue a request for the current revision");
                    }
                    Err(error) => return Err(authority_error(error)),
                }
            }
        }
    }
}

fn write_event(event: &serde_json::Value) -> Result<(), CliError> {
    writeln!(
        std::io::stdout().lock(),
        "{}",
        serde_json::to_string(event)?
    )?;
    Ok(())
}

fn tls_acceptor(cert_file: &Path, key_file: &Path) -> Result<TlsAcceptor, CliError> {
    let certs = read_bounded(
        open_regular_no_follow(cert_file, "TLS certificate")?,
        "TLS certificate",
        PEM_LIMIT,
    )?;
    let key = read_owner_only_bounded(key_file, "TLS private key", PEM_LIMIT)?;
    let certs = rustls_pemfile::certs(&mut certs.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| CliError::config("invalid TLS certificate chain"))?;
    let key = rustls_pemfile::private_key(&mut key.as_slice())
        .map_err(|_| CliError::config("invalid TLS private key"))?
        .ok_or_else(|| CliError::config("missing TLS private key"))?;
    let config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| CliError::config("invalid TLS protocol configuration"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| CliError::config("TLS certificate and key do not match"))?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

fn authority_error(error: AccessStoreError) -> CliError {
    match error {
        AccessStoreError::Conflict | AccessStoreError::EnrollmentBinding => {
            CliError::conflict(error.to_string())
        }
        AccessStoreError::UnsupportedFormat => CliError::config(error.to_string()),
        AccessStoreError::RevisionExhausted => CliError::internal(error.to_string()),
        AccessStoreError::Policy(_) => CliError::new(ExitCode::Auth, error.to_string()),
        AccessStoreError::Storage(error) => error.into(),
    }
}
