//! Subprocess tests for the frozen CLI contract.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "keytog-cli-test-{}-{}",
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

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn keytog() -> Command {
    Command::new(env!("CARGO_BIN_EXE_keytog"))
}

fn init_command(dir: &TestDir, pds_url: &str) -> (PathBuf, PathBuf, Command) {
    let vault = dir.path().join("vault.json");
    let signer = dir.path().join("signer.json");
    let mut command = keytog();
    command
        .arg("--vault")
        .arg(&vault)
        .arg("--signer-file")
        .arg(&signer)
        .args([
            "vault",
            "init",
            "--repository-did",
            "did:plc:abcdefghijklmnopqrstuvwx",
            "--pds-url",
            pds_url,
            "--replica-path",
        ])
        .arg(dir.path().join("replica"))
        .arg("--share-dir")
        .arg(dir.path().join("shares"))
        .arg("--holder")
        .arg("a")
        .arg("--holder")
        .arg("b")
        .arg("--holder")
        .arg("c")
        .arg("--holder")
        .arg("d")
        .arg("--holder")
        .arg("e");
    (vault, signer, command)
}

fn init(dir: &TestDir) -> (PathBuf, PathBuf) {
    let (vault, signer, mut command) = init_command(dir, "https://example.invalid");
    let output = command
        .args(["--allow-placeholder-namespace", "--storage", "public"])
        .output()
        .expect("run init");
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    (vault, signer)
}

fn run(vault: &Path, signer: &Path, args: &[&str]) -> Output {
    keytog()
        .arg("--vault")
        .arg(vault)
        .arg("--signer-file")
        .arg(signer)
        .args(args)
        .output()
        .expect("run keytog")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn code(output: &Output) -> i32 {
    output.status.code().expect("process exit code")
}

fn snapshot(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    walk(root, &mut files);
    files
}

fn walk(root: &Path, files: &mut BTreeMap<PathBuf, Vec<u8>>) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk(&path, files);
        } else if path.is_file() {
            let bytes = fs::read(&path).unwrap_or_default();
            files.insert(path, bytes);
        }
    }
}

#[test]
fn unknown_and_secret_flags_exit_usage() {
    for flag in ["--password", "--app-password", "--share", "--k-root"] {
        let output = keytog()
            .args(["status", flag, "secret"])
            .output()
            .expect("run");
        assert_eq!(code(&output), 1, "{flag}");
    }
    let output = keytog()
        .args(["status", "--unknown-flag"])
        .output()
        .expect("run");
    assert_eq!(code(&output), 1);
}

#[test]
fn missing_vault_is_config() {
    let dir = TestDir::new();
    let output = keytog()
        .args(["status", "--vault"])
        .arg(dir.path().join("missing.json"))
        .output()
        .expect("run");
    assert_eq!(code(&output), 2);
    assert!(!stderr(&output).contains("secret"));
}

#[test]
fn vault_init_status_and_town_round_trip() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);

    let status = run(&vault, &signer, &["status"]);
    assert_eq!(code(&status), 0, "{}", stderr(&status));
    let report = stdout(&status);
    assert!(report.contains("namespacePlaceholder"));
    assert!(report.contains("Local checkpoint. Not an external witness."));
    assert!(!report.contains("seed"));

    let payload = dir.path().join("payload.json");
    fs::write(&payload, br#"{"$type":"dev.keytog.note","text":"hello"}"#).expect("payload");
    let publish = run(
        &vault,
        &signer,
        &[
            "town",
            "publish",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&publish), 0, "{}", stderr(&publish));
    assert!(stderr(&publish).contains("Readable by anyone on the network"));
    assert!(stdout(&publish).contains("entrySeq"));

    let verify = run(&vault, &signer, &["town", "verify"]);
    assert_eq!(code(&verify), 0, "{}", stderr(&verify));
    assert!(stdout(&verify).contains("entryCount"));

    let list = run(&vault, &signer, &["town", "list"]);
    assert_eq!(code(&list), 0, "{}", stderr(&list));
    assert!(stdout(&list).contains("000000000001"));
}

#[test]
fn production_placeholder_is_blocked() {
    let dir = TestDir::new();
    let output = keytog()
        .arg("--production")
        .arg("--vault")
        .arg(dir.path().join("vault.json"))
        .args([
            "vault",
            "init",
            "--repository-did",
            "did:plc:abcdefghijklmnopqrstuvwx",
            "--pds-url",
            "https://example.invalid",
            "--replica-path",
        ])
        .arg(dir.path().join("replica"))
        .arg("--signer-file")
        .arg(dir.path().join("signer.json"))
        .arg("--share-dir")
        .arg(dir.path().join("shares"))
        .args(["--allow-placeholder-namespace", "--storage", "public"])
        .output()
        .expect("run");
    assert_eq!(code(&output), 2);
}

#[test]
fn production_flag_is_refused_for_read_only_reports() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let output = keytog()
        .arg("--production")
        .arg("--vault")
        .arg(&vault)
        .arg("--signer-file")
        .arg(&signer)
        .arg("status")
        .output()
        .expect("run");
    assert_eq!(code(&output), 2);
}

#[test]
fn vault_init_requires_the_placeholder_namespace_flag() {
    let dir = TestDir::new();
    let (_, _, mut command) = init_command(&dir, "https://example.invalid");
    let output = command
        .args(["--storage", "public"])
        .output()
        .expect("run init");
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(stderr(&output).contains("--allow-placeholder-namespace"));
    assert!(!dir.path().join("vault.json").exists());
}

#[test]
fn vault_init_defaults_to_public_with_a_recorded_fallback() {
    let dir = TestDir::new();
    let (vault, signer, mut command) = init_command(&dir, "https://example.invalid");
    let output = command
        .arg("--allow-placeholder-namespace")
        .output()
        .expect("run init");
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let warnings = stderr(&output);
    assert!(warnings.contains("placeholder"));
    assert!(warnings.contains("public storage"));

    let config: serde_json::Value =
        serde_json::from_slice(&fs::read(&vault).expect("vault file")).expect("json");
    assert_eq!(config["storage"], "public");
    assert!(
        config["storageFallbackReason"]
            .as_str()
            .is_some_and(|reason| reason.contains("public"))
    );

    let doctor = run(&vault, &signer, &["doctor"]);
    assert_eq!(code(&doctor), 0, "{}", stderr(&doctor));
    let report = stdout(&doctor);
    assert!(report.contains("\"branchCommit\": \"9ded2074\""));
    assert!(report.contains("\"checkedDate\": \"2026-11-26\""));
    assert!(report.contains("\"storage\": \"public\""));
    assert!(report.contains("storageFallbackReason"));
    assert!(report.contains("unsupportedReason"));
    assert!(report.contains("Access control only. The Space host can still read the bytes."));

    let status = run(&vault, &signer, &["status"]);
    assert_eq!(code(&status), 0, "{}", stderr(&status));
    let report = stdout(&status);
    assert!(report.contains("\"spaceCompatStatus\": \"unsupportedHost\""));
    assert!(report.contains("\"storage\": \"public\""));
    assert!(!report.contains("branchCommit"));
    assert!(!report.contains("checkedDate"));

    let payload = dir.path().join("payload.json");
    fs::write(&payload, br#"{"$type":"dev.keytog.note","text":"warning"}"#).expect("payload");
    let publish = run(
        &vault,
        &signer,
        &[
            "town",
            "publish",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&publish), 0, "{}", stderr(&publish));
    assert!(stderr(&publish).contains("WARNING: writing dev.keytog.* placeholder records"));
}

#[test]
fn vault_init_explicit_space_fails_closed_on_an_unsupported_host() {
    let dir = TestDir::new();
    let (_, _, mut command) = init_command(&dir, "https://example.invalid");
    let output = command
        .args(["--allow-placeholder-namespace", "--storage", "space"])
        .output()
        .expect("run init");
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    let stderr = stderr(&output);
    assert!(stderr.contains("not supported"));
    assert!(stderr.contains("--storage public"));
    assert!(!dir.path().join("vault.json").exists());
}

#[test]
fn vault_init_space_selection_requires_a_space_did() {
    let dir = TestDir::new();
    let (_, _, mut command) = init_command(&dir, "https://bsky.social");
    let output = command
        .arg("--allow-placeholder-namespace")
        .output()
        .expect("run init");
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(stderr(&output).contains("--space-did"));
}

#[test]
fn vault_init_space_selection_on_a_supported_host_prints_the_caveat() {
    let dir = TestDir::new();
    let (vault, signer, mut command) = init_command(&dir, "https://bsky.social");
    let output = command
        .args([
            "--allow-placeholder-namespace",
            "--space-did",
            "did:plc:abcdefghijklmnopqrstuvwx",
        ])
        .output()
        .expect("run init");
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("Access control only. The Space host can still read the bytes.")
    );
    let config: serde_json::Value =
        serde_json::from_slice(&fs::read(&vault).expect("vault file")).expect("json");
    assert_eq!(config["storage"], "space");
    assert_eq!(config["spaceDid"], "did:plc:abcdefghijklmnopqrstuvwx");
    assert!(config["storageFallbackReason"].is_null());

    let status = run(&vault, &signer, &["status"]);
    assert_eq!(code(&status), 0, "{}", stderr(&status));
    assert!(stdout(&status).contains("\"spaceCompatStatus\": \"supported\""));
}

#[test]
fn writes_fail_closed_when_the_vault_did_not_allow_the_placeholder_namespace() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let mut config: serde_json::Value =
        serde_json::from_slice(&fs::read(&vault).expect("vault file")).expect("json");
    config["allowPlaceholderNamespace"] = serde_json::json!(false);
    fs::write(&vault, serde_json::to_vec_pretty(&config).expect("json")).expect("rewrite");

    let status = run(&vault, &signer, &["status"]);
    assert_eq!(code(&status), 0, "{}", stderr(&status));
    assert!(stdout(&status).contains("\"placeholderWritesAllowed\": false"));

    let payload = dir.path().join("payload.json");
    fs::write(&payload, br#"{"$type":"dev.keytog.note","text":"blocked"}"#).expect("payload");
    let publish = run(
        &vault,
        &signer,
        &[
            "town",
            "publish",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&publish), 2, "{}", stderr(&publish));
    assert!(stderr(&publish).contains("--allow-placeholder-namespace"));

    // The global flag only grants permission at `vault init`; passing it to a
    // later write must not upgrade the vault.
    let publish = keytog()
        .arg("--allow-placeholder-namespace")
        .arg("--vault")
        .arg(&vault)
        .arg("--signer-file")
        .arg(&signer)
        .args([
            "town",
            "publish",
            "--payload-file",
            payload.to_str().expect("path"),
        ])
        .output()
        .expect("run");
    assert_eq!(code(&publish), 2, "{}", stderr(&publish));
}

#[test]
fn group_accessible_and_symlinked_vaults_are_rejected() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    fs::set_permissions(&vault, fs::Permissions::from_mode(0o644)).expect("chmod");
    let output = run(&vault, &signer, &["status"]);
    assert_eq!(code(&output), 2);
    fs::set_permissions(&vault, fs::Permissions::from_mode(0o600)).expect("chmod");
    let link = dir.path().join("link.json");
    std::os::unix::fs::symlink(&vault, &link).expect("symlink");
    let output = keytog()
        .arg("--vault")
        .arg(&link)
        .arg("--signer-file")
        .arg(&signer)
        .args(["status"])
        .output()
        .expect("run");
    assert_eq!(code(&output), 2);
}

#[test]
fn dry_run_leaves_the_replica_byte_identical() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let payload = dir.path().join("payload.json");
    fs::write(&payload, br#"{"$type":"dev.keytog.note","text":"one"}"#).expect("payload");
    let before = snapshot(&dir.path().join("replica"));
    let output = keytog()
        .arg("--dry-run")
        .arg("--vault")
        .arg(&vault)
        .arg("--signer-file")
        .arg(&signer)
        .args([
            "town",
            "publish",
            "--payload-file",
            payload.to_str().expect("path"),
        ])
        .output()
        .expect("run");
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let after = snapshot(&dir.path().join("replica"));
    assert_eq!(before, after);
}

#[test]
fn lock_contention_is_conflict() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let lock_path = dir.path().join("replica").join(".keytog-lock");
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .expect("lock file");
    lock.try_lock().expect("acquire lock");
    let output = run(&vault, &signer, &["town", "verify"]);
    assert_eq!(code(&output), 5, "{}", stderr(&output));
    drop(lock);
    let output = run(&vault, &signer, &["town", "verify"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

#[test]
fn missing_records_are_not_found_and_tampering_is_verification() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let output = run(
        &vault,
        &signer,
        &[
            "keep",
            "read",
            "--rkey",
            "aaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--output",
            dir.path().join("out").to_str().expect("path"),
        ],
    );
    assert_eq!(code(&output), 7, "{}", stderr(&output));

    let payload = dir.path().join("payload.json");
    fs::write(&payload, br#"{"$type":"dev.keytog.note","text":"one"}"#).expect("payload");
    let publish = run(
        &vault,
        &signer,
        &[
            "town",
            "publish",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&publish), 0);
    let entry = dir
        .path()
        .join("replica/records/dev.keytog.entry/000000000001.json");
    let mut value: serde_json::Value =
        serde_json::from_slice(&fs::read(&entry).expect("entry")).expect("json");
    value["value"]["payload"]["text"] = serde_json::json!("tampered");
    fs::write(&entry, serde_json::to_vec(&value).expect("json")).expect("write");
    let verify = run(&vault, &signer, &["town", "verify"]);
    assert_eq!(code(&verify), 4, "{}", stderr(&verify));
}

#[test]
fn destructive_commands_require_the_typed_phrase_without_hanging() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let shred = run(&vault, &signer, &["keep", "shred"]);
    assert_eq!(code(&shred), 1, "{}", stderr(&shred));
    let drill = run(
        &vault,
        &signer,
        &[
            "restore",
            "drill",
            "--manifest",
            dir.path().join("manifest.json").to_str().expect("path"),
            "--source",
            dir.path().join("backup").to_str().expect("path"),
            "--dest",
            dir.path().join("restore").to_str().expect("path"),
            "--evidence",
            dir.path().join("evidence.json").to_str().expect("path"),
        ],
    );
    assert_eq!(code(&drill), 1, "{}", stderr(&drill));
}

#[test]
fn isolated_restore_drill_reproduces_cids_and_samples() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let payload = dir.path().join("payload.json");
    fs::write(&payload, br#"{"$type":"dev.keytog.note","text":"drill"}"#).expect("payload");
    let castle = run(
        &vault,
        &signer,
        &[
            "castle",
            "write",
            "--whole-castle",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&castle), 0, "{}", stderr(&castle));
    let keep = run(
        &vault,
        &signer,
        &[
            "keep",
            "write",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&keep), 0, "{}", stderr(&keep));

    let backup = dir.path().join("backup");
    let manifest = dir.path().join("manifest.json");
    let evidence = dir.path().join("evidence.json");
    let created = run(
        &vault,
        &signer,
        &[
            "backup",
            "create",
            "--dest",
            backup.to_str().expect("path"),
            "--manifest",
            manifest.to_str().expect("path"),
            "--evidence",
            evidence.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&created), 0, "{}", stderr(&created));

    let restored = dir.path().join("restored");
    let drill = run(
        &vault,
        &signer,
        &[
            "restore",
            "drill",
            "--manifest",
            manifest.to_str().expect("path"),
            "--source",
            backup.to_str().expect("path"),
            "--dest",
            restored.to_str().expect("path"),
            "--evidence",
            evidence.to_str().expect("path"),
            "--confirm",
            &format!("drill {}", manifest.display()),
        ],
    );
    assert_eq!(code(&drill), 0, "{}", stderr(&drill));
    let report = stdout(&drill);
    assert!(report.contains("recordsRestored"));
    assert!(report.contains("\"zone\": \"castle\""));
    assert!(report.contains("\"zone\": \"keep\""));
    assert!(
        report.contains("\"rollbackChecked\": true")
            || report.contains("\"castleRollbackChecked\": true")
    );
    assert!(!report.contains("plaintext"));
}

#[test]
fn recipient_only_write_and_grant_round_trip() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let signer_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&signer).expect("signer")).expect("json");
    let member = signer_json["castleMemberId"]
        .as_str()
        .expect("member")
        .to_string();
    let payload = dir.path().join("payload.json");
    fs::write(
        &payload,
        br#"{"$type":"dev.keytog.note","text":"recipient"}"#,
    )
    .expect("payload");
    let dek = dir.path().join("dek");
    let write = run(
        &vault,
        &signer,
        &[
            "castle",
            "write",
            "--recipient",
            &member,
            "--payload-file",
            payload.to_str().expect("path"),
            "--dek-out",
            dek.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&write), 0, "{}", stderr(&write));
    let list = run(&vault, &signer, &["castle", "list"]);
    assert_eq!(code(&list), 0);
    let listed: serde_json::Value = serde_json::from_str(&stdout(&list)).expect("json");
    let rkey = listed["items"][0]["rkey"]
        .as_str()
        .expect("rkey")
        .to_string();

    let output = dir.path().join("out.json");
    let read = run(
        &vault,
        &signer,
        &[
            "castle",
            "read",
            "--rkey",
            &rkey,
            "--output",
            output.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&read), 0, "{}", stderr(&read));
    assert_eq!(
        fs::read(&output).expect("output"),
        fs::read(&payload).expect("payload")
    );

    let grant = run(
        &vault,
        &signer,
        &[
            "castle",
            "grant",
            "--recipient",
            &member,
            "--rkey",
            &rkey,
            "--dek-file",
            dek.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&grant), 0, "{}", stderr(&grant));
    assert!(stdout(&grant).contains("grantRkey"));
}

#[test]
fn space_commands_require_protected_oauth_inputs() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let create = run(
        &vault,
        &signer,
        &[
            "space",
            "create",
            "--zone",
            "keep",
            "--space-type",
            "dev.keytog.keepSpace",
        ],
    );
    assert_eq!(code(&create), 1, "{}", stderr(&create));
    assert!(!stderr(&create).contains("access_token"));
    let policy = run(
        &vault,
        &signer,
        &[
            "space",
            "policy",
            "--zone",
            "keep",
            "--space-ref",
            "at://did:plc:abcdefghijklmnopqrstuvwx/space/dev.keytog.keepSpace/self",
        ],
    );
    assert_eq!(code(&policy), 2, "{}", stderr(&policy));
}
