//! Binary entry point for `keytog-tui`.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use crossterm::event::{self, Event, KeyEvent, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use data_encoding::BASE64;
use keytog_app::{AppError, AppSession, DenialReason, DeviceKeyProvider, StorageLocationView};
use keytog_atproto::LocalReplicaAdapter;
use keytog_atproto::beta_access_store::AccessStore;
use keytog_core::castle::{DeviceSigningKey, DeviceWrapKey};
use keytog_tui::{ApiBackend, InProcessBackend, TuiApp, TuiBackend, render};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use serde::Deserialize;
use tokio::sync::{Mutex, mpsc};
use zeroize::Zeroizing;

const TOKEN_FILE_LIMIT: usize = 4096;
const KEY_FILE_LIMIT: usize = 4096;

#[derive(Debug, Parser)]
#[command(
    name = "keytog-tui",
    version,
    about = "Terminal user interface for keytog beta vaults"
)]
struct Cli {
    /// Authority state directory (omit to run in offline Public-Town-only mode).
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Protected ciphertext replica directory.
    #[arg(long)]
    replica_dir: Option<PathBuf>,
    /// Public Town replica directory.
    #[arg(long)]
    public_town_dir: Option<PathBuf>,
    /// Vault owner DID.
    #[arg(long)]
    owner: Option<String>,
    /// Vault UUID.
    #[arg(long)]
    vault_id: Option<String>,
    /// Initial active account DID.
    #[arg(long)]
    account: Option<String>,
    /// Path to initial device key file.
    #[arg(long)]
    signer_file: Option<PathBuf>,
    /// Registered shared-device key mapping (`<account>=<keyfile>`).
    #[arg(long = "device", value_name = "ACCOUNT=KEYFILE")]
    devices: Vec<String>,
    /// Loopback `keytog-api` base URL (e.g. `http://127.0.0.1:41234`).
    #[arg(long)]
    api_url: Option<String>,
    /// Path to owner-only bearer token file for `--api-url`.
    #[arg(long)]
    token_file: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct KeyFile {
    version: u8,
    signing_seed: Zeroizing<String>,
    wrap_seed: Zeroizing<String>,
}

impl KeyFile {
    fn read(path: &Path) -> Result<Self, String> {
        let bytes = read_owner_only_bounded(path, "device key file", KEY_FILE_LIMIT)?;
        let parsed: Self =
            serde_json::from_slice(&bytes).map_err(|_| "malformed device key file".to_owned())?;
        if parsed.version != 1 {
            return Err("unsupported device key file version".to_owned());
        }
        Ok(parsed)
    }

    fn signing(&self) -> Result<DeviceSigningKey, String> {
        let seed = decode_seed(&self.signing_seed)?;
        DeviceSigningKey::from_seed(&seed).map_err(|_| "invalid signing seed".to_owned())
    }

    fn wrapping(&self) -> Result<DeviceWrapKey, String> {
        let seed = decode_seed(&self.wrap_seed)?;
        Ok(DeviceWrapKey::from_seed(&seed))
    }
}

fn decode_seed(encoded: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let raw = Zeroizing::new(
        BASE64
            .decode(encoded.as_bytes())
            .map_err(|_| "invalid base64 seed".to_owned())?,
    );
    let arr: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| "seed must be 32 bytes".to_owned())?;
    Ok(Zeroizing::new(arr))
}

struct FileDeviceProvider {
    entries: BTreeMap<String, PathBuf>,
}

impl FileDeviceProvider {
    fn parse(specs: &[String]) -> Result<Self, String> {
        let mut entries = BTreeMap::new();
        for spec in specs {
            let Some((acct, path)) = spec.split_once('=') else {
                return Err("--device must be <account>=<keyfile>".to_owned());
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

fn read_owner_only_bounded(
    path: &Path,
    label: &str,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let link_meta =
        fs::symlink_metadata(path).map_err(|e| format!("cannot inspect {label}: {e}"))?;
    if link_meta.file_type().is_symlink() {
        return Err(format!("{label} must not be a symlink"));
    }
    let file = OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|e| format!("cannot open {label}: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot inspect {label}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{label} is not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o077 != 0 {
            return Err(format!("{label} must be owner-only (0600)"));
        }
    }
    let cap = u64::try_from(limit.saturating_add(1))
        .map_err(|_| format!("{label} read limit is invalid"))?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(cap)
        .read_to_end(bytes.as_mut())
        .map_err(|e| format!("cannot read {label}: {e}"))?;
    if bytes.len() > limit {
        return Err(format!("{label} exceeds maximum size ({limit} bytes)"));
    }
    Ok(bytes)
}

fn read_token_file(path: &Path) -> Result<Zeroizing<String>, String> {
    let bytes = read_owner_only_bounded(path, "token file", TOKEN_FILE_LIMIT)?;
    let raw = String::from_utf8(bytes.to_vec())
        .map_err(|_| "token file must be valid UTF-8".to_owned())?;
    let trimmed = Zeroizing::new(raw.trim().to_owned());
    if trimmed.is_empty() {
        return Err("token file is empty".to_owned());
    }
    Ok(trimmed)
}

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        execute!(io::stdout(), EnterAlternateScreen)?;
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

async fn build_backend(cli: &Cli) -> Result<Arc<dyn TuiBackend>, String> {
    if let Some(api_url) = &cli.api_url {
        let token_path = cli
            .token_file
            .as_deref()
            .ok_or_else(|| "--token-file is required with --api-url".to_owned())?;
        let token = read_token_file(token_path)?;
        let backend = ApiBackend::new(api_url, token).map_err(|e| e.to_string())?;
        return Ok(Arc::new(backend));
    }

    let replica_dir = cli
        .replica_dir
        .as_deref()
        .ok_or_else(|| "either --api-url or --replica-dir is required".to_owned())?;
    let owner = cli
        .owner
        .as_deref()
        .ok_or_else(|| "--owner is required for local mode".to_owned())?;
    let vault_id = cli
        .vault_id
        .as_deref()
        .ok_or_else(|| "--vault-id is required for local mode".to_owned())?;

    let authority = match &cli.state_dir {
        Some(dir) => Some(Arc::new(
            AccessStore::open(dir, owner, vault_id)
                .await
                .map_err(|e| e.to_string())?,
        )),
        None => None,
    };
    let protected = Arc::new(
        LocalReplicaAdapter::open_read_only(replica_dir, owner, vault_id)
            .await
            .map_err(|e| e.to_string())?,
    );
    let public_town = match &cli.public_town_dir {
        Some(dir) => Some(Arc::new(
            LocalReplicaAdapter::open_read_only(dir, owner, vault_id)
                .await
                .map_err(|e| e.to_string())?,
        )
            as Arc<dyn keytog_atproto::StorageAdapter + Send + Sync>),
        None => None,
    };

    let provider = Arc::new(FileDeviceProvider::parse(&cli.devices)?);
    let mut session = AppSession::new(
        vault_id,
        owner,
        authority,
        protected,
        public_town,
        StorageLocationView::LocalReplica {
            path: replica_dir.display().to_string(),
        },
    )
    .with_device_provider(provider);

    if let Some(signer_path) = &cli.signer_file {
        let key_file = KeyFile::read(signer_path)?;
        let acct = cli.account.as_deref().unwrap_or(owner);
        session
            .select_account(acct, key_file.signing()?, key_file.wrapping()?)
            .await
            .map_err(|e| e.to_string())?;
    } else if let Some(acct) = &cli.account {
        session
            .select_registered_account(acct)
            .await
            .map_err(|e| e.to_string())?;
    }

    Ok(Arc::new(InProcessBackend::new(Arc::new(Mutex::new(
        session,
    )))))
}

async fn run_tui(backend: Arc<dyn TuiBackend>) -> Result<(), String> {
    let mut app = TuiApp::new(Arc::clone(&backend));
    let _ = app.refresh().await;
    let mut events = backend
        .subscribe_events()
        .await
        .map_err(|e| e.to_string())?;

    let _guard = TerminalGuard::enter().map_err(|e| e.to_string())?;
    let backend_term = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend_term).map_err(|e| e.to_string())?;

    let (key_tx, mut key_rx) = mpsc::channel::<KeyEvent>(32);
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        while stop_rx.try_recv().is_err() {
            if event::poll(Duration::from_millis(50)).unwrap_or(false)
                && let Ok(Event::Key(key)) = event::read()
                && key.kind == KeyEventKind::Press
                && key_tx.blocking_send(key).is_err()
            {
                break;
            }
        }
    });

    while !app.should_quit() {
        terminal
            .draw(|frame| render(frame, &app))
            .map_err(|e| e.to_string())?;
        tokio::select! {
            maybe_key = key_rx.recv() => {
                let Some(key) = maybe_key else {
                    break;
                };
                app.handle_key(key).await;
            }
            evt = events.recv() => {
                match evt {
                    Ok(app_event) => app.handle_event(app_event).await,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        app.handle_event_stream_lagged_or_closed(false).await;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        app.handle_event_stream_lagged_or_closed(true).await;
                    }
                }
            }
        }
    }

    let _ = stop_tx.send(());
    Ok(())
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let backend = match build_backend(&cli).await {
        Ok(backend) => backend,
        Err(err) => {
            eprintln!("keytog-tui: {err}");
            std::process::exit(1);
        }
    };
    if let Err(err) = run_tui(backend).await {
        eprintln!("keytog-tui: {err}");
        std::process::exit(1);
    }
}
