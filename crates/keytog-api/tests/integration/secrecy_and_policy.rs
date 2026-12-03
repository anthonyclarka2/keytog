//! Executable secrecy-canary and source-policy guardrail tests.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use data_encoding::BASE64;
use keytog_api::{ApiError, ApiItemResponse, AppApiConfig, AppApiServer};
use keytog_app::commands::{RedactedBytes, RedactedShare};
use keytog_app::{AppError, AppSession, DenialReason, DeviceKeyProvider, StorageLocationView};
use keytog_atproto::MemoryAdapter;
use keytog_atproto::beta_access_store::AccessStore;
use keytog_atproto::beta_access_store::content::ProtectedContent;
use keytog_core::beta_enrollment::BetaDeviceEnrollment;
use keytog_core::beta_item::{ItemAudience, ItemContext, ProtectedItem};
use keytog_core::castle::{DeviceSigningKey, DeviceWrapKey};
use keytog_core::container::ObjectId;
use keytog_core::town::vault_id_from_string;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const OWNER_DID: &str = "did:plc:canaryowneraaaaaaaaaaaa";
const VAULT_ID: &str = "22222222-2222-2222-2222-222222222222";
const PLAINTEXT_CANARY: &[u8] = b"PLANTED_CANARY_PLAINTEXT_7c41e9";

struct CanaryDeviceProvider;

impl DeviceKeyProvider for CanaryDeviceProvider {
    fn load_device_keys(
        &self,
        account: &str,
    ) -> Result<Option<(DeviceSigningKey, DeviceWrapKey)>, AppError> {
        if account == OWNER_DID {
            let signer = DeviceSigningKey::from_seed(&[0x31; 32]).expect("owner");
            let wrap = DeviceWrapKey::from_seed(&[0x32; 32]);
            return Ok(Some((signer, wrap)));
        }
        Ok(None)
    }
}

#[tokio::test]
async fn planted_canaries_never_leak_into_debug_errors_or_sse() {
    let temp = TempDir::new().expect("temp");
    let auth_dir = temp.path().join("authority");
    let owner_signer = DeviceSigningKey::from_seed(&[0x31; 32]).expect("owner");
    let owner_wrap = DeviceWrapKey::from_seed(&[0x32; 32]);
    let owner_req = BetaDeviceEnrollment::sign(
        VAULT_ID,
        OWNER_DID,
        1,
        &owner_signer,
        &owner_wrap.public_key(),
    )
    .expect("owner req");
    let authority = Arc::new(
        AccessStore::initialize_with_owner_keys(&auth_dir, &owner_req)
            .await
            .expect("init"),
    );
    let replica = Arc::new(
        MemoryAdapter::new(OWNER_DID)
            .expect("mem")
            .with_vault_id(VAULT_ID)
            .expect("vault"),
    );
    let content = ProtectedContent::new(&authority, replica.as_ref()).expect("content");
    let owner_local = keytog_atproto::beta_access_store::content::LocalDevice {
        account: OWNER_DID,
        signer: &owner_signer,
        wrapping: &owner_wrap,
    };
    let obj_id = ObjectId::new([0x88; 16]);
    let ctx = ItemContext::new(
        vault_id_from_string(VAULT_ID).expect("vid"),
        obj_id,
        1,
        ItemAudience::Castle,
    )
    .expect("ctx");
    let recipients = authority
        .current()
        .await
        .expect("cur")
        .protected_device_recipients(ctx.audience())
        .expect("recips");
    let (manifest, sealed) =
        ProtectedItem::seal(&ctx, PLAINTEXT_CANARY, &owner_signer, &recipients).expect("seal");
    let _rev = content
        .publish(1, &owner_local, &manifest, sealed.chunks())
        .await
        .expect("publish");

    let mut session = AppSession::new(
        VAULT_ID,
        OWNER_DID,
        Some(Arc::clone(&authority)),
        replica,
        None,
        StorageLocationView::LocalReplica {
            path: "/tmp/canary-replica".to_owned(),
        },
    )
    .with_device_provider(Arc::new(CanaryDeviceProvider));
    let wrong_signer = DeviceSigningKey::from_seed(&[0x41; 32]).expect("wrong");
    let wrong_wrap = DeviceWrapKey::from_seed(&[0x42; 32]);
    let app_err = session
        .select_account(OWNER_DID, wrong_signer, wrong_wrap)
        .await
        .expect_err("unverified");
    session
        .select_registered_account(OWNER_DID)
        .await
        .expect("select owner");

    let session = Arc::new(Mutex::new(session));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let api = Arc::new(
        AppApiServer::new(
            AppApiConfig {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                allowed_origins: vec![],
            },
            port,
            Arc::clone(&session),
        )
        .expect("api"),
    );
    let bearer_canary = api.bearer_token().to_owned();
    let plaintext_str = std::str::from_utf8(PLAINTEXT_CANARY).expect("utf8");
    let base64_canary = BASE64.encode(PLAINTEXT_CANARY);

    let api_err = AppApiServer::new(
        AppApiConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 0),
            allowed_origins: vec![],
        },
        0,
        Arc::clone(&session),
    )
    .expect_err("non-loopback");

    let base = format!("http://127.0.0.1:{port}");
    let task = tokio::spawn(Arc::clone(&api).serve(listener));
    let http = reqwest::Client::new();

    let item_resp: ApiItemResponse = http
        .get(format!("{base}/v1/items/{}", hex_id(obj_id)))
        .bearer_auth(&bearer_canary)
        .send()
        .await
        .expect("open")
        .json()
        .await
        .expect("json");
    assert_eq!(item_resp.content_base64.as_str(), base64_canary);

    let mut sse_resp = http
        .get(format!("{base}/v1/events"))
        .bearer_auth(&bearer_canary)
        .send()
        .await
        .expect("sse");
    let _greeting = sse_resp.chunk().await.expect("chunk").expect("greeting");

    let unauth_body = http
        .get(format!("{base}/v1/matrix"))
        .send()
        .await
        .expect("401")
        .text()
        .await
        .expect("text");
    let forbidden_body = http
        .get(format!("{base}/v1/matrix"))
        .bearer_auth(&bearer_canary)
        .header("Origin", "https://evil.example")
        .send()
        .await
        .expect("403")
        .text()
        .await
        .expect("text");
    let not_found_body = http
        .get(format!("{base}/v1/unknown"))
        .bearer_auth(&bearer_canary)
        .send()
        .await
        .expect("404")
        .text()
        .await
        .expect("text");

    // Trigger session clear (SessionSwitched).
    let _ = http
        .post(format!("{base}/v1/session/clear"))
        .bearer_auth(&bearer_canary)
        .send()
        .await
        .expect("clear");
    let switched_chunk = sse_resp.chunk().await.expect("switched").expect("bytes");
    let switched_text = std::str::from_utf8(&switched_chunk).expect("utf8");
    assert!(switched_text.contains("sessionSwitched"));

    let share_canary = RedactedShare::new(base64_canary.clone());
    let bytes_canary = RedactedBytes::new(PLAINTEXT_CANARY.to_vec());
    let revoked_event = keytog_app::AppEvent::SessionRevoked {
        reason: DenialReason::RevocationFenceActive,
    };
    let revoked_json = serde_json::to_string(&revoked_event).expect("revoked json");
    assert!(revoked_json.contains("sessionRevoked"));

    let session_guard = session.lock().await;
    let surfaces = [
        ("RedactedShare Debug", format!("{share_canary:?}")),
        ("RedactedBytes Debug", format!("{bytes_canary:?}")),
        ("ApiItemResponse Debug", format!("{item_resp:?}")),
        (
            "RedactedPlaintextBase64 Debug",
            format!("{:?}", item_resp.content_base64),
        ),
        ("AppApiServer Debug", format!("{api:?}")),
        ("AppSession Debug", format!("{session_guard:?}")),
        ("AppError Debug", format!("{app_err:?}")),
        ("AppError Display", format!("{app_err}")),
        ("ApiError Debug", format!("{api_err:?}")),
        ("ApiError Display", format!("{api_err}")),
        ("401 body", unauth_body),
        ("403 body", forbidden_body),
        ("404 body", not_found_body),
        ("SSE switched", switched_text.to_owned()),
        (
            "AppEvent::SessionRevoked Debug",
            format!("{revoked_event:?}"),
        ),
        ("AppEvent::SessionRevoked JSON", revoked_json),
    ];
    let canaries = [
        plaintext_str,
        base64_canary.as_str(),
        bearer_canary.as_str(),
    ];
    for (surface, text) in &surfaces {
        for canary in canaries {
            assert!(
                !text.contains(canary),
                "{surface} leaked planted canary `{canary}`: {text}"
            );
        }
    }
    drop(session_guard);
    let _ = AppError::Denied(DenialReason::UnverifiedAccount);
    let _ = ApiError::Entropy;
    task.abort();
}

#[test]
fn workspace_source_policy_invariants() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let crates_dir = workspace_root.join("crates");

    let mut violations = Vec::new();
    for entry in fs::read_dir(&crates_dir).expect("read crates") {
        let crate_dir = entry.expect("entry").path();
        if !crate_dir.is_dir() {
            continue;
        }
        let cargo_toml = fs::read_to_string(crate_dir.join("Cargo.toml")).expect("Cargo.toml");
        if !cargo_toml.contains("[lints]") || !cargo_toml.contains("workspace = true") {
            violations.push(format!(
                "{}: missing `[lints] workspace = true`",
                crate_dir.display()
            ));
        }

        let mut rs_files = Vec::new();
        collect_rs_files(&crate_dir.join("src"), &mut rs_files);
        scan_rs_files_for_policy(workspace_root, &rs_files, &mut violations);
    }

    let gui_src = workspace_root.join("apps/keytog-gui/src");
    let mut gui_files = Vec::new();
    collect_rs_files(&gui_src, &mut gui_files);
    assert!(
        !gui_files.is_empty(),
        "expected apps/keytog-gui/src to contain Rust files"
    );
    scan_rs_files_for_policy(workspace_root, &gui_files, &mut violations);

    let api_lib = fs::read_to_string(crates_dir.join("keytog-api/src/lib.rs")).expect("api lib");
    let api_lines: Vec<&str> = api_lib.lines().collect();
    if let Some(pos) = api_lines
        .iter()
        .position(|line| line.contains("pub struct AppApiServer"))
    {
        let start = pos.saturating_sub(3);
        let preceding = api_lines[start..pos].join("\n");
        if preceding.contains("derive(") && preceding.contains("Debug") {
            violations.push(
                "crates/keytog-api/src/lib.rs: AppApiServer must not derive Debug".to_owned(),
            );
        }
    }
    assert!(
        api_lib.contains("pub content_base64: RedactedPlaintextBase64"),
        "ApiItemResponse::content_base64 must use RedactedPlaintextBase64"
    );
    assert!(
        !api_lib.contains("ProtectedContent"),
        "crates/keytog-api/src/lib.rs must dispatch mutations via AppSession::execute, never ProtectedContent directly"
    );
    assert!(
        api_lib.contains(".execute("),
        "crates/keytog-api/src/lib.rs must dispatch mutations via AppSession::execute"
    );

    assert!(
        violations.is_empty(),
        "workspace source policy violations:\n{}",
        violations.join("\n")
    );
}

fn scan_rs_files_for_policy(
    workspace_root: &Path,
    rs_files: &[PathBuf],
    violations: &mut Vec<String>,
) {
    for file in rs_files {
        let source = fs::read_to_string(file).expect("read rs");
        let prod = strip_cfg_test(&source);
        let rel = file.strip_prefix(workspace_root).unwrap_or(file);
        for (idx, line) in prod.lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") {
                continue;
            }
            let line_no = idx + 1;
            if trimmed.contains(".unwrap(") {
                violations.push(format!(
                    "{}:{line_no}: `.unwrap(` in production code",
                    rel.display()
                ));
            }
            if trimmed.contains(".expect(\"") {
                violations.push(format!(
                    "{}:{line_no}: `.expect(\"` in production code",
                    rel.display()
                ));
            }
            if trimmed.contains("unsafe {") || trimmed.contains("#[allow(unsafe_code)]") {
                violations.push(format!(
                    "{}:{line_no}: unsafe bypass in production code",
                    rel.display()
                ));
            }
        }
    }
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    if !dir.is_dir() {
        return;
    }
    for entry in fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn strip_cfg_test(source: &str) -> &str {
    source
        .split_once("#[cfg(test)]")
        .map_or(source, |(prod, _)| prod)
}

fn hex_id(id: ObjectId) -> String {
    let mut out = String::with_capacity(32);
    for b in id.as_bytes() {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
