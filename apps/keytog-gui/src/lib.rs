use std::fmt;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tauri::{Manager, RunEvent};
use zeroize::Zeroizing;

const ALLOWED_ORIGINS: [&str; 3] = [
    "tauri://localhost",
    "http://tauri.localhost",
    "http://127.0.0.1:5173",
];

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AppServeStartup {
    pub listen: String,
    pub token_file: PathBuf,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiBootstrapDto {
    pub api_base_url: String,
    pub bearer_token: String,
}

impl fmt::Debug for ApiBootstrapDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiBootstrapDto")
            .field("api_base_url", &self.api_base_url)
            .field("bearer_token", &"[redacted]")
            .finish()
    }
}

pub struct ApiBootstrap {
    pub api_base_url: String,
    pub bearer_token: Zeroizing<String>,
}

impl fmt::Debug for ApiBootstrap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiBootstrap")
            .field("api_base_url", &self.api_base_url)
            .field("bearer_token", &"[redacted]")
            .finish()
    }
}

pub struct ManagedAppServe {
    bootstrap: Option<ApiBootstrap>,
    child: Mutex<Option<Child>>,
}

impl ManagedAppServe {
    #[must_use]
    pub fn with_bootstrap(bootstrap: ApiBootstrap, child: Option<Child>) -> Self {
        Self {
            bootstrap: Some(bootstrap),
            child: Mutex::new(child),
        }
    }

    pub fn kill_child(&self) {
        if let Ok(mut guard) = self.child.lock()
            && let Some(mut child) = guard.take()
        {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ManagedAppServe {
    fn drop(&mut self) {
        self.kill_child();
    }
}

/// Validates that `listen` is a loopback `SocketAddr` and returns `http://<addr>`.
///
/// # Errors
///
/// Returns an error if `listen` cannot be parsed as a socket address or is not loopback.
pub fn validate_loopback_listen(listen: &str) -> Result<String, String> {
    let addr: SocketAddr = listen
        .trim()
        .parse()
        .map_err(|e| format!("invalid listen address: {e}"))?;
    if !addr.ip().is_loopback() {
        return Err(format!("refusing non-loopback address: {}", addr.ip()));
    }
    Ok(format!("http://{addr}"))
}

/// Parses a single JSON line emitted by `keytog beta app-serve`.
///
/// # Errors
///
/// Returns an error if the JSON payload does not match [`AppServeStartup`].
pub fn parse_startup_json(line: &str) -> Result<AppServeStartup, String> {
    serde_json::from_str::<AppServeStartup>(line.trim())
        .map_err(|e| format!("invalid app-serve startup JSON: {e}"))
}

/// Builds CLI arguments for spawning `keytog beta app-serve`.
#[must_use]
pub fn build_app_serve_args(token_out: &Path, extra_args: &[String]) -> Vec<String> {
    let mut args = vec![
        "beta".to_owned(),
        "app-serve".to_owned(),
        "--listen".to_owned(),
        "127.0.0.1:0".to_owned(),
    ];
    for origin in ALLOWED_ORIGINS {
        args.push("--allow-origin".to_owned());
        args.push(origin.to_owned());
    }
    args.push("--token-out".to_owned());
    args.push(token_out.to_string_lossy().into_owned());
    args.extend(extra_args.iter().cloned());
    args
}

/// Reads the bearer token from `token_path` into a [`Zeroizing<String>`] and immediately unlinks it.
///
/// # Errors
///
/// Returns an error if reading or unlinking fails, or if the token file is empty.
pub fn read_and_unlink_token(token_path: &Path) -> Result<Zeroizing<String>, String> {
    let raw =
        fs::read_to_string(token_path).map_err(|e| format!("failed to read token file: {e}"))?;
    let unlink_res = fs::remove_file(token_path);
    let trimmed = Zeroizing::new(raw.trim().to_owned());
    if let Err(err) = unlink_res {
        return Err(format!("failed to unlink token file: {err}"));
    }
    if trimmed.is_empty() {
        return Err("bearer token file was empty".to_owned());
    }
    Ok(trimmed)
}

fn create_owner_only_token_path() -> Result<PathBuf, String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("keytog-gui-{pid}-{nanos}"));
    fs::create_dir_all(&dir).map_err(|e| format!("failed to create token dir: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed to set token dir permissions: {e}"))?;
    }
    Ok(dir.join("api.token"))
}

fn spawn_app_serve() -> Result<(ApiBootstrap, Child), String> {
    let keytog_bin = std::env::var("KEYTOG_BIN").unwrap_or_else(|_| "keytog".to_owned());
    let extra_args: Vec<String> = std::env::args().skip(1).collect();
    let token_path = create_owner_only_token_path()?;
    let args = build_app_serve_args(&token_path, &extra_args);

    let mut child = Command::new(&keytog_bin)
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("failed to spawn {keytog_bin}: {e}"))?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "missing stdout pipe from keytog beta app-serve".to_owned())?;
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let bytes = reader
        .read_line(&mut line)
        .map_err(|e| format!("failed reading app-serve startup JSON: {e}"))?;
    if bytes == 0 {
        let _ = child.kill();
        let _ = child.wait();
        return Err("keytog beta app-serve exited before emitting startup JSON".to_owned());
    }

    let startup = match parse_startup_json(&line) {
        Ok(parsed) => parsed,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
    };

    let api_base_url = match validate_loopback_listen(&startup.listen) {
        Ok(url) => url,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
    };

    let bearer_token = match read_and_unlink_token(&startup.token_file) {
        Ok(tok) => tok,
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
    };
    if let Some(parent) = token_path.parent() {
        let _ = fs::remove_dir(parent);
    }

    Ok((
        ApiBootstrap {
            api_base_url,
            bearer_token,
        },
        child,
    ))
}

#[tauri::command]
fn get_api_bootstrap(state: tauri::State<'_, ManagedAppServe>) -> Result<ApiBootstrapDto, String> {
    let bootstrap = state
        .bootstrap
        .as_ref()
        .ok_or_else(|| "API bootstrap unavailable; connect manually.".to_owned())?;
    Ok(ApiBootstrapDto {
        api_base_url: bootstrap.api_base_url.clone(),
        bearer_token: (*bootstrap.bearer_token).clone(),
    })
}

pub fn run() {
    let managed = match spawn_app_serve() {
        Ok((bootstrap, child)) => ManagedAppServe::with_bootstrap(bootstrap, Some(child)),
        Err(err) => {
            eprintln!("keytog-gui: starting without managed app-serve ({err})");
            ManagedAppServe {
                bootstrap: None,
                child: Mutex::new(None),
            }
        }
    };

    let app = tauri::Builder::default()
        .manage(managed)
        .invoke_handler(tauri::generate_handler![get_api_bootstrap])
        .build(tauri::generate_context!());

    let Ok(app) = app else {
        eprintln!("keytog-gui: failed to build Tauri application");
        return;
    };

    app.run(|app_handle, event| {
        if let RunEvent::Exit = event {
            let state = app_handle.state::<ManagedAppServe>();
            state.kill_child();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_loopback_addresses_only() {
        assert_eq!(
            validate_loopback_listen("127.0.0.1:43123"),
            Ok("http://127.0.0.1:43123".to_owned())
        );
        assert_eq!(
            validate_loopback_listen("[::1]:43123"),
            Ok("http://[::1]:43123".to_owned())
        );
        assert!(validate_loopback_listen("0.0.0.0:43123").is_err());
        assert!(validate_loopback_listen("192.168.1.50:43123").is_err());
        assert!(validate_loopback_listen("not-an-addr").is_err());
    }

    #[test]
    fn parses_startup_json() {
        let parsed =
            parse_startup_json(r#"{"listen":"127.0.0.1:50001","tokenFile":"/tmp/keytog-tok"}"#);
        assert_eq!(
            parsed,
            Ok(AppServeStartup {
                listen: "127.0.0.1:50001".to_owned(),
                token_file: PathBuf::from("/tmp/keytog-tok"),
            })
        );
    }

    #[test]
    fn redacts_bearer_token_in_debug() {
        let secret = "super-secret-256-bit-token";
        let bootstrap = ApiBootstrap {
            api_base_url: "http://127.0.0.1:43123".to_owned(),
            bearer_token: Zeroizing::new(secret.to_owned()),
        };
        let dto = ApiBootstrapDto {
            api_base_url: bootstrap.api_base_url.clone(),
            bearer_token: (*bootstrap.bearer_token).clone(),
        };
        assert!(!format!("{bootstrap:?}").contains(secret));
        assert!(!format!("{dto:?}").contains(secret));
    }

    #[test]
    fn builds_expected_app_serve_args() {
        let token_path = Path::new("/tmp/keytog-test/api.token");
        let extra = vec!["--owner".to_owned(), "did:plc:river".to_owned()];
        let args = build_app_serve_args(token_path, &extra);
        assert_eq!(
            args,
            vec![
                "beta",
                "app-serve",
                "--listen",
                "127.0.0.1:0",
                "--allow-origin",
                "tauri://localhost",
                "--allow-origin",
                "http://tauri.localhost",
                "--allow-origin",
                "http://127.0.0.1:5173",
                "--token-out",
                "/tmp/keytog-test/api.token",
                "--owner",
                "did:plc:river",
            ]
        );
    }

    #[test]
    fn reads_and_unlinks_token_file() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!("keytog-gui-unit-{nanos}.token"));
        fs::write(&path, "deadbeefcafebabe\n").expect("write temp token");
        let tok = read_and_unlink_token(&path);
        assert_eq!(tok.as_deref().map(String::as_str), Ok("deadbeefcafebabe"));
        assert!(!path.exists());
    }
}
