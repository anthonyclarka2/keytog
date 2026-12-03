//! Task-based usability suite for the USER-MISTAKES top 15 (6.C4).
//!
//! Each test drives the real binary through the same subprocess seam as
//! `tests/cli.rs` and asserts observable output, exit codes, file modes, and
//! state transitions. The suite is deliberately seven tasks, one per guardrail
//! cluster.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static COUNTER: AtomicU64 = AtomicU64::new(0);

const REPOSITORY_DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const PLACEHOLDER_WARNING: &str =
    "WARNING: writing dev.keytog.* placeholder records; this namespace is not production-safe";
const SPACE_CAVEAT: &str = "Access control only. The Space host can still read the bytes.";

/// Returns whether the pinned Spaces matrix has aged out at the wall clock.
///
/// The matrix is intentionally time-bounded (#101); the T2 task must assert the
/// documented fail-closed path once it ages out instead of failing CI on a
/// calendar date.
fn space_matrix_is_stale() -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after the Unix epoch");
    let now = i64::try_from(now.as_secs()).expect("unix seconds fit i64");
    keytog_atproto::space_compat_for("https://bsky.social", now).is_stale()
}

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "keytog-usability-{}-{}",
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
            REPOSITORY_DID,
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
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    (vault, signer)
}

fn run(vault: &Path, signer: &Path, args: &[&str]) -> Output {
    keytog()
        .arg("--vault")
        .arg(vault)
        .arg("--signer-file")
        .arg(signer)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run keytog")
}

fn code(output: &Output) -> i32 {
    output.status.code().expect("process exit code")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn json(output: &Output) -> serde_json::Value {
    serde_json::from_str(&stdout(output)).expect("stdout json")
}

fn write_payload(dir: &TestDir, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.path().join(name);
    fs::write(&path, bytes).expect("payload");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("payload mode");
    path
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

fn assert_placeholder_warning(output: &Output) {
    assert!(
        stderr(output).contains(PLACEHOLDER_WARNING),
        "missing placeholder warning: {}",
        stderr(output)
    );
}

#[test]
fn t1_town_publish_discloses_public_reads_and_requires_an_explicit_zone() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let payload = write_payload(
        &dir,
        "town.json",
        br#"{"$type":"dev.keytog.note","text":"public"}"#,
    );
    let path = payload.to_str().expect("path");

    let missing_zone = run(
        &vault,
        &signer,
        &["town", "publish", "--payload-file", path],
    );
    assert_eq!(code(&missing_zone), 1, "{}", stderr(&missing_zone));
    assert!(stderr(&missing_zone).contains("--zone"));

    let wrong_zone = run(
        &vault,
        &signer,
        &["town", "publish", "--zone", "keep", "--payload-file", path],
    );
    assert_eq!(code(&wrong_zone), 1, "{}", stderr(&wrong_zone));
    assert!(stderr(&wrong_zone).contains("conflicting --zone"));

    let published = run(
        &vault,
        &signer,
        &["town", "publish", "--zone", "town", "--payload-file", path],
    );
    assert_eq!(code(&published), 0, "{}", stderr(&published));
    assert!(stderr(&published).contains("Readable by anyone on the network"));

    let unsafe_payload = write_payload(
        &dir,
        "town-blob.json",
        br#"{"$type":"dev.keytog.note","media":{"$type":"blob","ref":"bafk"}}"#,
    );
    let refused = run(
        &vault,
        &signer,
        &[
            "town",
            "publish",
            "--zone",
            "town",
            "--payload-file",
            unsafe_payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&refused), 4, "{}", stderr(&refused));
    assert!(stderr(&refused).contains("payload contains an ATProto blob"));
}

#[test]
fn t2_space_choice_is_explicit_and_the_caveat_is_exact() {
    let dir = TestDir::new();
    let (vault, _, mut command) = init_command(&dir, "https://bsky.social");
    let output = command
        .args([
            "--allow-placeholder-namespace",
            "--storage",
            "space",
            "--space-did",
            REPOSITORY_DID,
        ])
        .output()
        .expect("run init");
    // The matrix deliberately ages out after its pinned maximum age (#101).
    // Both documented outcomes are explicit; neither silently falls back.
    if space_matrix_is_stale() {
        assert_eq!(code(&output), 2, "{}", stderr(&output));
        assert!(stderr(&output).contains("compatibility matrix is stale"));
        assert!(!vault.exists());
    } else {
        assert_eq!(code(&output), 0, "{}", stderr(&output));
        assert!(stderr(&output).contains(SPACE_CAVEAT));
        assert!(stdout(&output).contains("\"storage\": \"space\""));
        let config: serde_json::Value =
            serde_json::from_slice(&fs::read(&vault).expect("vault")).expect("vault json");
        assert_eq!(config["storage"], "space");
        assert_eq!(config["spaceDid"], REPOSITORY_DID);
    }

    let other = TestDir::new();
    let (_, _, mut command) = init_command(&other, "https://example.invalid");
    let refused = command
        .args(["--allow-placeholder-namespace", "--storage", "space"])
        .output()
        .expect("run init");
    assert_eq!(code(&refused), 2, "{}", stderr(&refused));
    assert!(stderr(&refused).contains("not supported"));
    assert!(!other.path().join("vault.json").exists());
}

#[test]
fn t3_placeholder_gate_requires_the_flag_and_warns_on_every_write() {
    let blocked = TestDir::new();
    let (_, _, mut command) = init_command(&blocked, "https://example.invalid");
    let refused = command
        .args(["--storage", "public"])
        .output()
        .expect("run init");
    assert_eq!(code(&refused), 2, "{}", stderr(&refused));
    assert!(stderr(&refused).contains("--allow-placeholder-namespace"));
    assert!(!blocked.path().join("vault.json").exists());

    let dir = TestDir::new();
    let (vault, signer, mut command) = init_command(&dir, "https://example.invalid");
    let output = command
        .args(["--allow-placeholder-namespace", "--storage", "public"])
        .output()
        .expect("run init");
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert_placeholder_warning(&output);

    let payload = write_payload(
        &dir,
        "payload.json",
        br#"{"$type":"dev.keytog.note","text":"warning"}"#,
    );
    let path = payload.to_str().expect("path");

    let town = run(
        &vault,
        &signer,
        &["town", "publish", "--zone", "town", "--payload-file", path],
    );
    assert_eq!(code(&town), 0, "{}", stderr(&town));
    assert_placeholder_warning(&town);

    let castle = run(
        &vault,
        &signer,
        &["castle", "write", "--whole-castle", "--payload-file", path],
    );
    assert_eq!(code(&castle), 0, "{}", stderr(&castle));
    assert_placeholder_warning(&castle);

    let keep = run(&vault, &signer, &["keep", "write", "--payload-file", path]);
    assert_eq!(code(&keep), 0, "{}", stderr(&keep));
    assert_placeholder_warning(&keep);

    let rotate = run(
        &vault,
        &signer,
        &["keep", "rotate", "--confirm", "rotate keep epoch"],
    );
    assert_eq!(code(&rotate), 0, "{}", stderr(&rotate));
    assert_placeholder_warning(&rotate);

    let checkpoint = run(&vault, &signer, &["vault", "checkpoint", "--zone", "town"]);
    assert_eq!(code(&checkpoint), 0, "{}", stderr(&checkpoint));
    assert_placeholder_warning(&checkpoint);

    let backup = run(
        &vault,
        &signer,
        &[
            "backup",
            "create",
            "--dest",
            dir.path().join("backup").to_str().expect("path"),
            "--manifest",
            dir.path().join("manifest.json").to_str().expect("path"),
        ],
    );
    assert_eq!(code(&backup), 0, "{}", stderr(&backup));
    assert_placeholder_warning(&backup);
}

#[test]
fn t4_typed_confirmation_fails_fast_without_a_tty_then_succeeds_exactly() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);

    let started = Instant::now();
    let missing = run(&vault, &signer, &["keep", "rotate"]);
    let elapsed = started.elapsed();
    assert_eq!(code(&missing), 1, "{}", stderr(&missing));
    assert!(
        elapsed < Duration::from_secs(10),
        "non-TTY confirmation took {elapsed:?}"
    );
    let text = stderr(&missing);
    assert!(text.contains("rotate keep epoch"));
    assert!(!text.contains("[y/N]"));
    assert!(!text.to_lowercase().contains("proceed?"));

    let accepted = run(
        &vault,
        &signer,
        &["keep", "rotate", "--confirm", "rotate keep epoch"],
    );
    assert_eq!(code(&accepted), 0, "{}", stderr(&accepted));
    assert_eq!(json(&accepted)["epoch"], 2);
}

#[test]
fn t5_recovery_shares_are_owner_only_and_never_printed() {
    let dir = TestDir::new();
    let (vault, signer, mut command) = init_command(&dir, "https://example.invalid");
    let output = command
        .args(["--allow-placeholder-namespace", "--storage", "public"])
        .output()
        .expect("run init");
    assert_eq!(code(&output), 0, "{}", stderr(&output));

    let shares = dir.path().join("shares");
    assert_eq!(mode(&shares), 0o700);
    for id in 1..=5 {
        let file = shares.join(format!("share-{id}.json"));
        assert_eq!(mode(&file), 0o600, "share {id} mode");
    }

    let first: serde_json::Value =
        serde_json::from_slice(&fs::read(shares.join("share-1.json")).expect("share"))
            .expect("json");
    let secret = first["share"].as_str().expect("share payload").to_string();
    assert!(!stdout(&output).contains(&secret));
    assert!(!stdout(&output).contains("\"share\":"));
    assert!(!stdout(&output).contains("\"rootSeed\":"));
    assert!(!stderr(&output).contains(&secret));

    let recover = run(
        &vault,
        &signer,
        &[
            "keep",
            "recover",
            "--share-dir",
            shares.to_str().expect("path"),
            "--share-id",
            "1",
            "--share-id",
            "2",
            "--share-id",
            "3",
        ],
    );
    assert_eq!(code(&recover), 0, "{}", stderr(&recover));
    assert_eq!(json(&recover)["epochsRecovered"], 1);
}

#[test]
fn t6_lost_every_share_then_resplit_and_recover_from_the_new_generation() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let old_shares = dir.path().join("shares");
    let vault_before: serde_json::Value =
        serde_json::from_slice(&fs::read(&vault).expect("vault")).expect("json");
    let old_pk = vault_before["pkRecovery"]
        .as_str()
        .expect("old pk")
        .to_string();

    for entry in fs::read_dir(&old_shares).expect("shares") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|extension| extension.to_str()) == Some("json") {
            fs::remove_file(path).expect("remove share");
        }
    }

    let new_shares = dir.path().join("new-shares");
    let resplit = run(
        &vault,
        &signer,
        &[
            "keep",
            "resplit",
            "--share-dir",
            new_shares.to_str().expect("path"),
            "--threshold",
            "2",
            "--count",
            "3",
            "--holder",
            "alice",
            "--holder",
            "bob",
            "--holder",
            "carol",
            "--confirm",
            "resplit keep recovery",
        ],
    );
    assert_eq!(code(&resplit), 0, "{}", stderr(&resplit));
    assert!(stderr(&resplit).contains("Old shares are not needed"));
    let report = json(&resplit);
    assert_eq!(report["epoch"], 2);
    assert_eq!(report["headSeq"], 2);
    assert_eq!(report["threshold"], 2);
    assert_eq!(report["count"], 3);
    let generation = PathBuf::from(report["shareDirectory"].as_str().expect("generation"));
    assert!(generation.starts_with(&new_shares));
    assert_eq!(mode(&new_shares), 0o700);
    assert_eq!(mode(&generation), 0o700);
    for id in 1..=3 {
        assert_eq!(mode(&generation.join(format!("share-{id}.json"))), 0o600);
    }

    let vault_after: serde_json::Value =
        serde_json::from_slice(&fs::read(&vault).expect("vault")).expect("json");
    assert_ne!(vault_after["pkRecovery"], old_pk);
    assert_eq!(vault_after["recoveryThreshold"], 2);
    assert_eq!(vault_after["recoveryShareCount"], 3);

    let verify = run(&vault, &signer, &["keep", "verify"]);
    assert_eq!(code(&verify), 0, "{}", stderr(&verify));
    let verified = json(&verify);
    assert_eq!(verified["epoch"], 2);
    assert_eq!(verified["rollbackChecked"], true);

    let recover = run(
        &vault,
        &signer,
        &[
            "keep",
            "recover",
            "--share-dir",
            generation.to_str().expect("path"),
            "--share-id",
            "1",
            "--share-id",
            "2",
        ],
    );
    assert_eq!(code(&recover), 0, "{}", stderr(&recover));
    assert_eq!(json(&recover)["epochsRecovered"], 2);
}

#[test]
fn t7_backup_inventory_is_complete_and_the_consequence_is_truthful() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let payload = write_payload(
        &dir,
        "backup-payload.json",
        br#"{"$type":"dev.keytog.note","text":"backup"}"#,
    );
    let path = payload.to_str().expect("path");
    for args in [
        &["castle", "write", "--whole-castle", "--payload-file", path][..],
        &["keep", "write", "--payload-file", path][..],
    ] {
        let output = run(&vault, &signer, args);
        assert_eq!(code(&output), 0, "{}", stderr(&output));
    }

    let backup = dir.path().join("backup");
    let manifest = dir.path().join("manifest.json");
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
        ],
    );
    assert_eq!(code(&created), 0, "{}", stderr(&created));
    let consequence = stderr(&created);
    assert!(consequence.contains("content-addressed blobs"));
    assert!(consequence.contains("CID-verified"));
    assert!(consequence.contains("Keep the backup manifest"));
    assert!(!consequence.contains("Records only"));
    assert!(!consequence.to_lowercase().contains("separate backup pass"));

    let report = json(&created);
    assert!(report["records"].as_u64().expect("records") > 0);
    assert!(report["blobs"].as_u64().expect("blobs") > 0);
    assert_eq!(mode(&manifest), 0o600);
    let inventory: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest).expect("manifest")).expect("manifest json");
    assert!(!inventory["records"].as_array().expect("records").is_empty());
    assert!(!inventory["blobs"].as_array().expect("blobs").is_empty());

    let verified = run(
        &vault,
        &signer,
        &[
            "backup",
            "verify",
            "--replica",
            backup.to_str().expect("path"),
            "--manifest",
            manifest.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&verified), 0, "{}", stderr(&verified));
    assert_eq!(json(&verified)["verified"], true);
}
