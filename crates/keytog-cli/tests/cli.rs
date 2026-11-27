//! Subprocess tests for the frozen CLI contract.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use keytog_core::enrollment::{DeviceEnrollment, EnrollmentRequest, EnrollmentZone};
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Returns whether the pinned Spaces matrix has aged out at the wall clock.
///
/// The matrix is intentionally time-bounded (#101); callers assert the
/// documented fail-closed path once it ages out instead of failing on a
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

fn run_with_authority(vault: &Path, signer: &Path, authority: &Path, args: &[&str]) -> Output {
    keytog()
        .arg("--vault")
        .arg(vault)
        .arg("--signer-file")
        .arg(signer)
        .arg("--authority-file")
        .arg(authority)
        .args(args)
        .output()
        .expect("run keytog")
}

fn run_drill(
    vault: &Path,
    signer: &Path,
    authority: &Path,
    manifest: &Path,
    source: &Path,
    dest: &Path,
    evidence: &Path,
) -> Output {
    keytog()
        .arg("--vault")
        .arg(vault)
        .arg("--signer-file")
        .arg(signer)
        .arg("--authority-file")
        .arg(authority)
        .args([
            "restore",
            "drill",
            "--manifest",
            manifest.to_str().expect("manifest path"),
            "--source",
            source.to_str().expect("source path"),
            "--dest",
            dest.to_str().expect("dest path"),
            "--evidence",
            evidence.to_str().expect("evidence path"),
            "--confirm",
            &format!("drill {}", manifest.display()),
        ])
        .output()
        .expect("run keytog drill")
}

fn authority_path(signer: &Path) -> PathBuf {
    let name = signer
        .file_name()
        .expect("signer file name")
        .to_string_lossy();
    signer.with_file_name(format!("{name}.authority.json"))
}

fn health_path(vault: &Path) -> PathBuf {
    let name = vault
        .file_name()
        .expect("vault file name")
        .to_string_lossy();
    vault.with_file_name(format!("{name}.health.json"))
}

fn head_binding(vault: &Path, signer: &Path, zone: &str) -> (String, u64) {
    let output = run(vault, signer, &[zone, "verify"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("head report");
    (
        report["headCid"].as_str().expect("head cid").to_string(),
        report["headSeq"].as_u64().expect("head seq"),
    )
}

#[derive(Clone, Copy)]
struct EnrollmentSpec<'a> {
    name: &'a str,
    zone: EnrollmentZone,
    member: Option<&'a str>,
    device: &'a str,
    head_cid: &'a str,
    head_seq: u64,
    signing_seed: u8,
    wrap_seed: u8,
}

fn write_enrollment_request(dir: &TestDir, vault: &Path, spec: EnrollmentSpec<'_>) -> PathBuf {
    let config: serde_json::Value =
        serde_json::from_slice(&fs::read(vault).expect("vault")).expect("vault json");
    let vault_id = config["vaultId"].as_str().expect("vault id");
    let signing = keytog_core::castle::DeviceSigningKey::from_seed(&[spec.signing_seed; 32])
        .expect("signing key");
    let wrap = keytog_core::castle::DeviceWrapKey::from_seed(&[spec.wrap_seed; 32]).public_key();
    let enrollment = DeviceEnrollment::sign(
        EnrollmentRequest {
            vault_id,
            zone: spec.zone,
            member_id: spec.member,
            device_id: spec.device,
            wrap_key: &wrap,
            head_cid: spec.head_cid,
            head_seq: spec.head_seq,
        },
        &signing,
    )
    .expect("enrollment");
    let path = dir.path().join(spec.name);
    write_private_json(
        &path,
        &serde_json::to_value(enrollment).expect("enrollment json"),
    );
    path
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

fn backup_create(vault: &Path, signer: &Path, dest: &Path, manifest: &Path) {
    let output = run(
        vault,
        signer,
        &[
            "backup",
            "create",
            "--dest",
            dest.to_str().expect("dest path"),
            "--manifest",
            manifest.to_str().expect("manifest path"),
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

fn backup_create_with_evidence(
    vault: &Path,
    signer: &Path,
    dest: &Path,
    manifest: &Path,
    evidence: &Path,
) {
    let output = run(
        vault,
        signer,
        &[
            "backup",
            "create",
            "--dest",
            dest.to_str().expect("dest path"),
            "--manifest",
            manifest.to_str().expect("manifest path"),
            "--evidence",
            evidence.to_str().expect("evidence path"),
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

struct DrillIsolation {
    recovery_root: PathBuf,
    recovery_vault: PathBuf,
    recovery_signer: PathBuf,
    recovery_authority: PathBuf,
    backup: PathBuf,
    manifest: PathBuf,
    evidence: PathBuf,
    original_paths: Vec<PathBuf>,
    original_before: BTreeMap<PathBuf, Vec<u8>>,
    moved: Vec<(PathBuf, PathBuf)>,
}

impl DrillIsolation {
    fn destination(&self, name: &str) -> PathBuf {
        self.recovery_root.join(name)
    }

    fn recovery_health(&self) -> PathBuf {
        health_path(&self.recovery_vault)
    }

    /// Fails when the drill recreated or modified any original local path.
    fn assert_original_untouched(&self) {
        for path in &self.original_paths {
            assert!(
                !path.exists(),
                "drill wrote or recreated the original path {}",
                path.display()
            );
        }
    }

    /// Moves the original files back and proves they are byte-identical.
    fn restore_and_assert_intact(&mut self) {
        for (original, moved) in &self.moved {
            assert!(
                moved.exists(),
                "moved original is missing: {}",
                moved.display()
            );
            fs::rename(moved, original).expect("restore original path");
        }
        assert_eq!(
            snapshot_paths(&self.original_paths),
            self.original_before,
            "the drill modified the original vault state"
        );
    }
}

fn copy_private(from: &Path, to: &Path) {
    fs::copy(from, to).expect("copy protected file");
    fs::set_permissions(to, fs::Permissions::from_mode(0o600)).expect("chmod protected copy");
}

/// Builds a recovery workspace whose config pins still name the original local
/// paths, then moves every original local file offline. The drill must use only
/// the copied signer/authority, pinned config, backup, manifest, and evidence.
fn isolate_drill(dir: &TestDir) -> DrillIsolation {
    let (vault, signer) = init(dir);
    let payload = dir.path().join("isolation-payload.json");
    write_private_payload(
        &payload,
        br#"{"$type":"dev.keytog.note","text":"isolated recovery sentinel"}"#,
    );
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

    let backup = dir.path().join("isolation-backup");
    let manifest = dir.path().join("isolation.manifest.json");
    let evidence = dir.path().join("isolation.evidence.json");
    backup_create_with_evidence(&vault, &signer, &backup, &manifest, &evidence);

    let config: serde_json::Value =
        serde_json::from_slice(&fs::read(&vault).expect("vault")).expect("vault json");
    let authority = authority_path(&signer);
    let health = health_path(&vault);

    let recovery_root = dir.path().join("recovery-host");
    fs::create_dir_all(&recovery_root).expect("recovery root");
    let recovery_vault = recovery_root.join("vault.json");
    let recovery_signer = recovery_root.join("signer.json");
    let recovery_authority = recovery_root.join("authority.json");
    copy_private(&signer, &recovery_signer);
    copy_private(&authority, &recovery_authority);
    write_private_json(&recovery_vault, &config);
    let recovery_backup = recovery_root.join("backup");
    let recovery_manifest = recovery_root.join("manifest.json");
    let recovery_evidence = recovery_root.join("evidence.json");
    fs::rename(&backup, &recovery_backup).expect("move backup");
    fs::rename(&manifest, &recovery_manifest).expect("move manifest");
    fs::rename(&evidence, &recovery_evidence).expect("move evidence");

    let mut original_paths = vec![vault, signer, authority, health];
    for key in [
        "replicaPath",
        "anchorPath",
        "castleCheckpointPath",
        "keepCheckpointPath",
        "keepIndexPath",
    ] {
        original_paths.push(PathBuf::from(
            config[key].as_str().expect("configured local path"),
        ));
    }
    let original_before = snapshot_paths(&original_paths);

    let offline = dir.path().join("original-offline");
    fs::create_dir_all(&offline).expect("offline root");
    let mut moved = Vec::new();
    for (index, path) in original_paths.iter().enumerate() {
        if !path.exists() {
            continue;
        }
        let name = path.file_name().expect("original file name");
        let destination = offline.join(format!("{index}-{}", name.to_string_lossy()));
        fs::rename(path, &destination).expect("move original offline");
        moved.push((path.clone(), destination));
    }

    DrillIsolation {
        recovery_root,
        recovery_vault,
        recovery_signer,
        recovery_authority,
        backup: recovery_backup,
        manifest: recovery_manifest,
        evidence: recovery_evidence,
        original_paths,
        original_before,
        moved,
    }
}

#[test]
fn restore_drill_recovers_with_the_original_vault_inaccessible() {
    let dir = TestDir::new();
    let mut isolation = isolate_drill(&dir);
    let dest = isolation.destination("restored");
    let drill = run_drill(
        &isolation.recovery_vault,
        &isolation.recovery_signer,
        &isolation.recovery_authority,
        &isolation.manifest,
        &isolation.backup,
        &dest,
        &isolation.evidence,
    );
    assert_eq!(code(&drill), 0, "{}", stderr(&drill));

    let report: serde_json::Value = serde_json::from_slice(&drill.stdout).expect("drill report");
    assert_eq!(report["generationEquivalent"], true);
    assert_eq!(report["missingBlobs"], json!([]));
    let samples = report["verifiedSamples"]
        .as_array()
        .expect("verified samples");
    assert!(
        samples.iter().any(|sample| sample["zone"] == "castle"),
        "no Castle sample: {report}"
    );
    assert!(
        samples.iter().any(|sample| sample["zone"] == "keep"),
        "no Keep sample: {report}"
    );
    let combined = format!("{}{}", stdout(&drill), stderr(&drill));
    assert!(
        !combined.contains("isolated recovery sentinel"),
        "the drill printed plaintext"
    );

    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(&isolation.manifest).expect("manifest"))
            .expect("manifest json");
    for record in manifest["records"].as_array().expect("manifest records") {
        let collection = record["collection"].as_str().expect("collection");
        let rkey = record["rkey"].as_str().expect("rkey");
        let expected_cid = record["recordCid"].as_str().expect("record cid");
        let relative = Path::new("records")
            .join(collection)
            .join(format!("{rkey}.json"));
        let restored: serde_json::Value =
            serde_json::from_slice(&fs::read(dest.join(&relative)).expect("restored record"))
                .expect("restored record json");
        assert_eq!(restored["cid"], expected_cid, "{collection}/{rkey}");
        let source: serde_json::Value = serde_json::from_slice(
            &fs::read(isolation.backup.join(&relative)).expect("backup record"),
        )
        .expect("backup record json");
        assert_eq!(restored["value"], source["value"], "{collection}/{rkey}");
    }
    for blob in manifest["blobs"].as_array().expect("manifest blobs") {
        let cid = blob["blobCid"].as_str().expect("blob cid");
        assert_eq!(
            fs::read(dest.join("blobs").join(cid)).expect("restored blob"),
            fs::read(isolation.backup.join("blobs").join(cid)).expect("backup blob")
        );
    }

    let health_path = isolation.recovery_health();
    let health: serde_json::Value =
        serde_json::from_slice(&fs::read(&health_path).expect("recovery health"))
            .expect("recovery health json");
    let manifest_cid =
        atproto_dasl::compute_raw_cid(&fs::read(&isolation.manifest).expect("manifest"))
            .to_string();
    assert_eq!(health["restoreDrill"]["manifestCid"], manifest_cid);

    assert!(staging_entries(&isolation.recovery_root).is_empty());
    isolation.assert_original_untouched();
    isolation.restore_and_assert_intact();
}

#[test]
fn restore_drill_isolation_rejects_bad_inputs_without_touching_original() {
    let dir = TestDir::new();
    let mut isolation = isolate_drill(&dir);
    let other_dir = TestDir::new();
    let (_, other_signer) = init(&other_dir);
    let other_authority = authority_path(&other_signer);

    let wrong_manifest = isolation.recovery_root.join("wrong-manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(&isolation.manifest).expect("manifest"))
            .expect("manifest json");
    manifest["records"][0]["recordCid"] =
        json!(atproto_dasl::compute_raw_cid(b"wrong record").to_string());
    write_private_json(&wrong_manifest, &manifest);

    let tampered_evidence = isolation.recovery_root.join("tampered-evidence.json");
    let mut evidence: serde_json::Value =
        serde_json::from_slice(&fs::read(&isolation.evidence).expect("evidence"))
            .expect("evidence json");
    let hmac = evidence["keep"][0]["hmacSha256"]
        .as_str()
        .expect("keep hmac")
        .to_string();
    let mut bytes = data_encoding::BASE64
        .decode(hmac.as_bytes())
        .expect("hmac base64");
    bytes[0] ^= 0x01;
    evidence["keep"][0]["hmacSha256"] = json!(data_encoding::BASE64.encode(&bytes));
    write_private_json(&tampered_evidence, &evidence);

    let missing_signer = isolation.recovery_root.join("missing-signer.json");
    let missing_authority = isolation.recovery_root.join("missing-authority.json");
    let missing_manifest = isolation.recovery_root.join("missing-manifest.json");
    let missing_evidence = isolation.recovery_root.join("missing-evidence.json");

    let cases = [
        (
            "missing-signer",
            &missing_signer,
            &isolation.recovery_authority,
            &isolation.manifest,
            &isolation.evidence,
        ),
        (
            "wrong-signer",
            &other_signer,
            &isolation.recovery_authority,
            &isolation.manifest,
            &isolation.evidence,
        ),
        (
            "missing-authority",
            &isolation.recovery_signer,
            &missing_authority,
            &isolation.manifest,
            &isolation.evidence,
        ),
        (
            "wrong-authority",
            &isolation.recovery_signer,
            &other_authority,
            &isolation.manifest,
            &isolation.evidence,
        ),
        (
            "missing-manifest",
            &isolation.recovery_signer,
            &isolation.recovery_authority,
            &missing_manifest,
            &isolation.evidence,
        ),
        (
            "wrong-manifest",
            &isolation.recovery_signer,
            &isolation.recovery_authority,
            &wrong_manifest,
            &isolation.evidence,
        ),
        (
            "missing-evidence",
            &isolation.recovery_signer,
            &isolation.recovery_authority,
            &isolation.manifest,
            &missing_evidence,
        ),
        (
            "tampered-evidence",
            &isolation.recovery_signer,
            &isolation.recovery_authority,
            &isolation.manifest,
            &tampered_evidence,
        ),
    ];
    for (name, signer, authority, manifest, evidence) in cases {
        let dest = isolation.destination(name);
        let output = run_drill(
            &isolation.recovery_vault,
            signer,
            authority,
            manifest,
            &isolation.backup,
            &dest,
            evidence,
        );
        assert_ne!(code(&output), 0, "{name} unexpectedly succeeded");
        assert!(!dest.exists(), "{name} left a destination generation");
        assert!(
            !isolation.recovery_health().exists(),
            "{name} wrote drill health"
        );
        assert!(
            staging_entries(&isolation.recovery_root).is_empty(),
            "{name} left a staging directory"
        );
        isolation.assert_original_untouched();
    }
    isolation.restore_and_assert_intact();
}

/// Runs a command and fails the test instead of waiting forever for a blocked
/// protected read.
fn output_with_timeout(command: &mut Command, timeout: Duration) -> Output {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn keytog");
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("poll keytog") {
            return collect_output(child, status);
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let status = child.wait().expect("wait killed keytog");
            let output = collect_output(child, status);
            panic!(
                "keytog blocked for {timeout:?}: status {:?}, stderr {}",
                output.status.code(),
                stderr(&output)
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn collect_output(mut child: std::process::Child, status: std::process::ExitStatus) -> Output {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    if let Some(mut pipe) = child.stdout.take() {
        pipe.read_to_end(&mut stdout).expect("read stdout");
    }
    if let Some(mut pipe) = child.stderr.take() {
        pipe.read_to_end(&mut stderr).expect("read stderr");
    }
    Output {
        status,
        stdout,
        stderr,
    }
}

fn mkfifo(path: &Path) {
    let status = Command::new("mkfifo")
        .arg(path)
        .status()
        .expect("run mkfifo");
    assert!(status.success(), "mkfifo failed");
}

fn write_private_payload(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("private payload");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .expect("owner-only private payload");
}

fn write_private_json(path: &Path, value: &serde_json::Value) {
    write_private_payload(path, &serde_json::to_vec_pretty(value).expect("json"));
}

fn staged_leftovers(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .expect("read directory")
        .filter_map(|entry| {
            let name = entry.expect("entry").file_name();
            let name = name.to_string_lossy().into_owned();
            name.starts_with(".keytog-staged-").then_some(name)
        })
        .collect()
}

fn snapshot(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    walk(root, &mut files);
    files
}

/// Snapshots a mixed list of files and directories keyed by their full paths.
fn snapshot_paths(paths: &[PathBuf]) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    for path in paths {
        match fs::metadata(path) {
            Ok(metadata) if metadata.is_dir() => walk(path, &mut files),
            Ok(metadata) if metadata.is_file() => {
                files.insert(path.clone(), fs::read(path).unwrap_or_default());
            }
            _ => {}
        }
    }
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
fn app_password_file_flag_is_rejected_as_unknown() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let app_password = dir.path().join("app-password");
    write_private_payload(&app_password, b"unused-app-password");
    let output = keytog()
        .arg("--app-password-file")
        .arg(&app_password)
        .arg("--vault")
        .arg(&vault)
        .arg("--signer-file")
        .arg(&signer)
        .arg("status")
        .output()
        .expect("run");
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("unexpected argument")
            && stderr(&output).contains("--app-password-file"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn help_documents_local_zone_data_and_oauth_space_management() {
    let output = keytog().arg("--help").output().expect("run help");
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let help = stdout(&output);
    assert!(
        !help.contains("--app-password-file"),
        "help still advertises the unwired app-password flag"
    );
    assert!(
        !help.contains("Protected app-password file"),
        "help still advertises an app-password credential file"
    );
    assert!(
        help.contains("app-password auth is not supported"),
        "help must state that app-password auth is unsupported: {help}"
    );
    assert!(
        help.contains("Zone data operations read and write the local replica"),
        "help must document local zone data placement: {help}"
    );
    assert!(
        help.contains("Space management uses the OAuth/DPoP"),
        "help must document the Space OAuth inputs: {help}"
    );
    assert!(
        help.contains("--space-authority"),
        "help must document the Space authority: {help}"
    );
}

#[test]
fn ca_file_is_advertised_and_validated_before_commands() {
    let output = keytog().arg("--help").output().expect("run help");
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let help = stdout(&output);
    assert!(help.contains("--ca-file"), "{help}");
    assert!(help.contains("Adds trust anchors"), "{help}");

    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let ca = dir.path().join("malformed-ca.pem");
    write_private_payload(&ca, b"not a certificate");
    let output = keytog()
        .arg("--vault")
        .arg(&vault)
        .arg("--signer-file")
        .arg(&signer)
        .arg("--ca-file")
        .arg(&ca)
        .arg("status")
        .output()
        .expect("run");
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(
        stderr(&output).contains("malformed CA certificate file"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn storage_choice_is_metadata_while_zone_data_stays_local() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let config: serde_json::Value =
        serde_json::from_slice(&fs::read(&vault).expect("vault")).expect("vault json");
    assert_eq!(config["storage"], "public");

    let payload = dir.path().join("metadata-placement-payload.json");
    write_private_payload(
        &payload,
        br#"{"$type":"dev.keytog.note","text":"local zone data"}"#,
    );
    let write = run(
        &vault,
        &signer,
        &[
            "keep",
            "write",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&write), 0, "{}", stderr(&write));
    let report: serde_json::Value = serde_json::from_slice(&write.stdout).expect("write report");
    let rkey = report["itemRkey"].as_str().expect("item rkey");
    assert!(
        dir.path()
            .join("replica/records/dev.keytog.kitem")
            .join(format!("{rkey}.json"))
            .is_file(),
        "zone data did not land in the configured local replica"
    );
    assert!(
        !dir.path().join("replica/space.lock").exists(),
        "local zone data unexpectedly opened a Space adapter"
    );

    let status = run(&vault, &signer, &["status"]);
    assert_eq!(code(&status), 0, "{}", stderr(&status));
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).expect("status json");
    assert_eq!(status["storage"], "public");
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
            "--zone",
            "town",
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
            "--zone",
            "town",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&publish), 0, "{}", stderr(&publish));
    assert!(stderr(&publish).contains("WARNING: writing dev.keytog.* placeholder records"));
}

#[test]
fn doctor_and_status_report_zone_verification_failures() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    fs::write(
        dir.path().join("replica/castle.head.jsonl"),
        b"{not-json}\n",
    )
    .expect("corrupt castle head");
    let doctor = run(&vault, &signer, &["doctor"]);
    assert_eq!(code(&doctor), 4, "{}", stderr(&doctor));
    let report: serde_json::Value = serde_json::from_slice(&doctor.stdout).expect("doctor report");
    assert_eq!(report["health"]["castle"]["status"], "failed");
    assert!(
        report["health"]["castle"]["error"]
            .as_str()
            .is_some_and(|error| !error.is_empty())
    );
    assert_eq!(report["castleHead"]["status"], "failed");
    assert!(!stderr(&doctor).is_empty());

    let status = run(&vault, &signer, &["status"]);
    assert_eq!(code(&status), 4, "{}", stderr(&status));
    let report: serde_json::Value = serde_json::from_slice(&status.stdout).expect("status report");
    assert_eq!(report["health"]["castle"]["status"], "failed");

    let keep_dir = TestDir::new();
    let (vault, signer) = init(&keep_dir);
    fs::write(
        keep_dir.path().join("replica/keep.head.jsonl"),
        b"{not-json}\n",
    )
    .expect("corrupt keep head");
    let doctor = run(&vault, &signer, &["doctor"]);
    assert_eq!(code(&doctor), 4, "{}", stderr(&doctor));
    let report: serde_json::Value = serde_json::from_slice(&doctor.stdout).expect("doctor report");
    assert_eq!(report["health"]["keep"]["status"], "failed");
    assert_eq!(report["keepHead"]["status"], "failed");
    assert_eq!(report["keepIndex"]["status"], "failed");
}

#[test]
fn backup_create_records_health_and_stale_manifest_fails() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let backup = dir.path().join("health-backup");
    let manifest = dir.path().join("health-manifest.json");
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

    let health = health_path(&vault);
    assert!(health.is_file(), "backup create must record health");
    let mode = fs::metadata(&health)
        .expect("health metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let record: serde_json::Value =
        serde_json::from_slice(&fs::read(&health).expect("health")).expect("health json");
    let manifest_value: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest).expect("manifest")).expect("manifest json");
    let manifest_cid =
        atproto_dasl::compute_raw_cid(&fs::read(&manifest).expect("manifest")).to_string();
    let config: serde_json::Value =
        serde_json::from_slice(&fs::read(&vault).expect("vault")).expect("vault json");
    assert_eq!(record["vaultId"], config["vaultId"]);
    assert_eq!(record["backup"]["manifestCid"], manifest_cid);
    assert_eq!(
        record["backup"]["manifestPath"],
        manifest.to_str().expect("manifest path")
    );
    assert_eq!(
        record["backup"]["records"],
        manifest_value["records"].as_array().expect("records").len()
    );
    assert_eq!(
        record["backup"]["blobs"],
        manifest_value["blobs"].as_array().expect("blobs").len()
    );
    assert_eq!(record["backup"]["missingBlobs"], json!([]));

    let doctor = run(&vault, &signer, &["doctor"]);
    assert_eq!(code(&doctor), 0, "{}", stderr(&doctor));
    let report: serde_json::Value = serde_json::from_slice(&doctor.stdout).expect("doctor report");
    assert_eq!(report["health"]["backup"]["status"], "ok");
    assert_eq!(report["health"]["backup"]["manifestCid"], manifest_cid);
    assert_eq!(
        report["lastBackupManifestPath"],
        manifest.to_str().expect("path")
    );
    assert!(report["lastBackupVerifiedAt"].is_string());

    let mut bytes = fs::read(&manifest).expect("manifest");
    bytes.push(b' ');
    fs::write(&manifest, bytes).expect("mutate manifest");
    fs::set_permissions(&manifest, fs::Permissions::from_mode(0o600)).expect("chmod");
    let stale = run(&vault, &signer, &["doctor"]);
    assert_eq!(code(&stale), 4, "{}", stderr(&stale));
    let report: serde_json::Value = serde_json::from_slice(&stale.stdout).expect("doctor report");
    assert_eq!(report["health"]["backup"]["status"], "failed");
    assert!(
        report["health"]["backup"]["error"]
            .as_str()
            .is_some_and(|error| error.contains("CID"))
    );
    let status = run(&vault, &signer, &["status"]);
    assert_eq!(code(&status), 4, "{}", stderr(&status));
    let report: serde_json::Value = serde_json::from_slice(&status.stdout).expect("status report");
    assert_eq!(report["health"]["backup"]["status"], "failed");
}

#[test]
fn doctor_reports_missing_recorded_backup_blobs() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let payload = dir.path().join("health-blob.json");
    write_private_payload(
        &payload,
        br#"{"$type":"dev.keytog.note","text":"health blob"}"#,
    );
    let write = run(
        &vault,
        &signer,
        &[
            "keep",
            "write",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&write), 0, "{}", stderr(&write));
    let backup = dir.path().join("health-blob-backup");
    let manifest = dir.path().join("health-blob.manifest.json");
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
    let inventory: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest).expect("manifest")).expect("manifest json");
    let blob_cid = inventory["blobs"][0]["blobCid"]
        .as_str()
        .expect("blob cid")
        .to_string();
    fs::remove_file(dir.path().join("replica/blobs").join(&blob_cid)).expect("remove blob");

    let doctor = run(&vault, &signer, &["doctor"]);
    assert_eq!(code(&doctor), 4, "{}", stderr(&doctor));
    let report: serde_json::Value = serde_json::from_slice(&doctor.stdout).expect("doctor report");
    assert_eq!(report["health"]["backup"]["status"], "failed");
    assert_eq!(
        report["health"]["backup"]["missingBlobs"],
        json!([blob_cid])
    );
}

#[test]
fn backup_verify_updates_health_only_after_success() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let backup = dir.path().join("verify-health-backup");
    let manifest = dir.path().join("verify-health.manifest.json");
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
    let health = health_path(&vault);
    let manifest_cid =
        atproto_dasl::compute_raw_cid(&fs::read(&manifest).expect("manifest")).to_string();
    let mut record: serde_json::Value =
        serde_json::from_slice(&fs::read(&health).expect("health")).expect("health json");
    let wrong_cid = atproto_dasl::compute_raw_cid(b"wrong-generation").to_string();
    record["backup"]["manifestCid"] = json!(wrong_cid);
    write_private_json(&health, &record);
    let before = fs::read(&health).expect("health bytes");

    let missing_replica = dir.path().join("missing-replica");
    let failed = run(
        &vault,
        &signer,
        &[
            "backup",
            "verify",
            "--replica",
            missing_replica.to_str().expect("path"),
            "--manifest",
            manifest.to_str().expect("path"),
        ],
    );
    assert_ne!(code(&failed), 0);
    assert_eq!(fs::read(&health).expect("health bytes"), before);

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
    let record: serde_json::Value =
        serde_json::from_slice(&fs::read(&health).expect("health")).expect("health json");
    assert_eq!(record["backup"]["manifestCid"], manifest_cid);
}

#[test]
fn restore_drill_records_health_only_on_success() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let backup = dir.path().join("drill-health-backup");
    let manifest = dir.path().join("drill-health.manifest.json");
    let evidence = dir.path().join("drill-health.evidence.json");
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
    let restored = dir.path().join("drill-health-restored");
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
    let health = health_path(&vault);
    let record: serde_json::Value =
        serde_json::from_slice(&fs::read(&health).expect("health")).expect("health json");
    let manifest_cid =
        atproto_dasl::compute_raw_cid(&fs::read(&manifest).expect("manifest")).to_string();
    assert_eq!(record["restoreDrill"]["manifestCid"], manifest_cid);
    assert!(record["restoreDrill"]["drilledAtUnix"].is_number());
    let doctor = run(&vault, &signer, &["doctor"]);
    assert_eq!(code(&doctor), 0, "{}", stderr(&doctor));
    let report: serde_json::Value = serde_json::from_slice(&doctor.stdout).expect("doctor report");
    assert_eq!(report["health"]["restoreDrill"]["status"], "ok");

    let before = fs::read(&health).expect("health bytes");
    let failed = run(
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
            dir.path()
                .join("drill-health-failed")
                .to_str()
                .expect("path"),
            "--evidence",
            evidence.to_str().expect("path"),
            "--confirm",
            "wrong phrase",
        ],
    );
    assert_ne!(code(&failed), 0);
    assert_eq!(fs::read(&health).expect("health bytes"), before);
}

#[test]
fn unsafe_or_mismatched_health_records_fail_closed() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let backup = dir.path().join("unsafe-health-backup");
    let manifest = dir.path().join("unsafe-health.manifest.json");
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
    let health = health_path(&vault);
    let original: serde_json::Value =
        serde_json::from_slice(&fs::read(&health).expect("health")).expect("health json");

    fs::set_permissions(&health, fs::Permissions::from_mode(0o644)).expect("chmod");
    let doctor = run(&vault, &signer, &["doctor"]);
    assert_eq!(code(&doctor), 4, "{}", stderr(&doctor));
    let report: serde_json::Value = serde_json::from_slice(&doctor.stdout).expect("doctor report");
    assert_eq!(report["health"]["backup"]["status"], "failed");

    fs::write(&health, b"{not-json").expect("malformed health");
    fs::set_permissions(&health, fs::Permissions::from_mode(0o600)).expect("chmod");
    let doctor = run(&vault, &signer, &["doctor"]);
    assert_eq!(code(&doctor), 4, "{}", stderr(&doctor));

    let mut wrong_vault = original.clone();
    wrong_vault["vaultId"] = json!("22222222-2222-2222-2222-222222222222");
    write_private_json(&health, &wrong_vault);
    let doctor = run(&vault, &signer, &["doctor"]);
    assert_eq!(code(&doctor), 4, "{}", stderr(&doctor));

    let mut wrong_cid = original.clone();
    wrong_cid["backup"]["manifestCid"] =
        json!(atproto_dasl::compute_raw_cid(b"other-manifest").to_string());
    write_private_json(&health, &wrong_cid);
    let doctor = run(&vault, &signer, &["doctor"]);
    assert_eq!(code(&doctor), 4, "{}", stderr(&doctor));
    let report: serde_json::Value = serde_json::from_slice(&doctor.stdout).expect("doctor report");
    assert_eq!(report["health"]["backup"]["status"], "failed");

    write_private_json(&health, &original);
    fs::remove_file(&manifest).expect("remove manifest");
    let doctor = run(&vault, &signer, &["doctor"]);
    assert_eq!(code(&doctor), 4, "{}", stderr(&doctor));

    let target = dir.path().join("health-target.json");
    write_private_json(&target, &original);
    fs::remove_file(&health).expect("remove health");
    std::os::unix::fs::symlink(&target, &health).expect("health symlink");
    let doctor = run(&vault, &signer, &["doctor"]);
    assert_eq!(code(&doctor), 4, "{}", stderr(&doctor));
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
    if space_matrix_is_stale() {
        assert_eq!(code(&output), 2, "{}", stderr(&output));
        assert!(stderr(&output).contains("compatibility matrix is stale"));
        assert!(!vault.exists());
        return;
    }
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
            "--zone",
            "town",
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
            "--zone",
            "town",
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
fn fifo_vault_and_signer_are_rejected_without_blocking() {
    let fifo_dir = TestDir::new();
    let vault = fifo_dir.path().join("vault-fifo.json");
    mkfifo(&vault);
    let signer = fifo_dir.path().join("signer.json");
    let mut command = keytog();
    command
        .arg("--vault")
        .arg(&vault)
        .arg("--signer-file")
        .arg(&signer)
        .arg("status");
    let output = output_with_timeout(&mut command, Duration::from_secs(5));
    assert_eq!(code(&output), 2, "{}", stderr(&output));

    let dir = TestDir::new();
    let (vault, _signer) = init(&dir);
    let signer = dir.path().join("signer-fifo.json");
    mkfifo(&signer);
    let mut command = keytog();
    command
        .arg("--vault")
        .arg(&vault)
        .arg("--signer-file")
        .arg(&signer)
        .arg("town")
        .arg("verify");
    let output = output_with_timeout(&mut command, Duration::from_secs(5));
    assert_eq!(code(&output), 2, "{}", stderr(&output));
}

#[test]
fn oversize_vault_and_signer_are_resource_limits() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let mut bytes = fs::read(&vault).expect("vault bytes");
    bytes.extend(std::iter::repeat_n(b' ', 70 * 1024));
    fs::write(&vault, bytes).expect("oversize vault");
    let output = run(&vault, &signer, &["status"]);
    assert_eq!(code(&output), 6, "{}", stderr(&output));

    let other = TestDir::new();
    let (vault, signer) = init(&other);
    let mut bytes = fs::read(&signer).expect("signer bytes");
    bytes.extend(std::iter::repeat_n(b' ', 20 * 1024));
    fs::write(&signer, bytes).expect("oversize signer");
    let output = run(&vault, &signer, &["town", "verify"]);
    assert_eq!(code(&output), 6, "{}", stderr(&output));
}

#[test]
fn oversize_private_payload_is_a_resource_limit() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let payload = dir.path().join("payload.bin");
    let bytes = vec![7u8; 1024 * 1024 + 1];
    write_private_payload(&payload, &bytes);
    let output = run(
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
    assert_eq!(code(&output), 6, "{}", stderr(&output));
}

#[test]
fn private_payloads_require_owner_only_files() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let payload = dir.path().join("payload.json");
    fs::write(&payload, br#"{"$type":"dev.keytog.note","text":"private"}"#).expect("payload");
    fs::set_permissions(&payload, fs::Permissions::from_mode(0o644)).expect("group access");
    let output = run(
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
    assert_eq!(code(&output), 2, "{}", stderr(&output));

    fs::set_permissions(&payload, fs::Permissions::from_mode(0o600)).expect("chmod");
    let output = run(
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
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

#[test]
fn bare_relative_protected_outputs_work_and_conflicts_preserve_bytes() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let payload = dir.path().join("payload.json");
    let payload_bytes = br#"{"$type":"dev.keytog.note","text":"bare-output"}"#;
    write_private_payload(&payload, payload_bytes);
    let write = run(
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
    assert_eq!(code(&write), 0, "{}", stderr(&write));
    let report: serde_json::Value =
        serde_json::from_str(&stdout(&write)).expect("Castle write report");
    let rkey = report["itemRkey"].as_str().expect("item rkey");

    let bare = dir.path().join("bare-output.json");
    let mut read = keytog();
    read.current_dir(dir.path())
        .arg("--vault")
        .arg(&vault)
        .arg("--signer-file")
        .arg(&signer)
        .args([
            "castle",
            "read",
            "--rkey",
            rkey,
            "--output",
            "bare-output.json",
        ]);
    let output = read.output().expect("run bare output");
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert_eq!(fs::read(&bare).expect("bare output"), payload_bytes);
    assert!(staged_leftovers(dir.path()).is_empty());

    let existing = dir.path().join("existing-output.json");
    fs::write(&existing, b"original").expect("existing output");
    let mut conflict = keytog();
    conflict
        .current_dir(dir.path())
        .arg("--vault")
        .arg(&vault)
        .arg("--signer-file")
        .arg(&signer)
        .args([
            "castle",
            "read",
            "--rkey",
            rkey,
            "--output",
            "existing-output.json",
        ]);
    let output = conflict.output().expect("run conflicting output");
    assert_eq!(code(&output), 5, "{}", stderr(&output));
    assert_eq!(fs::read(&existing).expect("existing output"), b"original");
    assert!(staged_leftovers(dir.path()).is_empty());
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
            "--zone",
            "town",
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
    let output = run(&vault, &signer, &["vault", "checkpoint", "--zone", "town"]);
    assert_eq!(code(&output), 5, "{}", stderr(&output));
    drop(lock);
    let output = run(&vault, &signer, &["vault", "checkpoint", "--zone", "town"]);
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
            "--zone",
            "town",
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

fn staging_entries(parent: &Path) -> Vec<String> {
    fs::read_dir(parent)
        .expect("read parent")
        .filter_map(|entry| {
            let name = entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned();
            name.starts_with(".keytog-staging-").then_some(name)
        })
        .collect()
}

fn write_staging_marker(staging: &Path, vault_id: &str, target: &Path, nonce: &str) {
    let canonical_parent = fs::canonicalize(target.parent().expect("parent")).expect("canonical");
    let canonical_target = canonical_parent
        .join(target.file_name().expect("name"))
        .to_string_lossy()
        .into_owned();
    write_private_json(
        &staging.join(".keytog-staging.json"),
        &serde_json::json!({
            "version": 1,
            "operation": "backup",
            "vaultId": vault_id,
            "target": canonical_target,
            "nonce": nonce,
        }),
    );
}

#[test]
fn backup_activation_cleans_marked_staging_and_rejects_unclaimed_paths() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let vault_config: serde_json::Value =
        serde_json::from_slice(&fs::read(&vault).expect("vault")).expect("vault json");
    let vault_id = vault_config["vaultId"].as_str().expect("vault id");
    let dest = dir.path().join("backup");
    let nonce = "deadbeefcafebabe";
    let stale = dir.path().join(format!(".keytog-staging-{nonce}"));
    fs::create_dir_all(&stale).expect("stale staging");
    fs::set_permissions(&stale, fs::Permissions::from_mode(0o700)).expect("chmod");
    write_staging_marker(&stale, vault_id, &dest, nonce);

    backup_create(
        &vault,
        &signer,
        &dest,
        &dir.path().join("stale-cleanup.manifest.json"),
    );
    assert!(dest.is_dir());
    assert!(!dest.join(".keytog-staging.json").exists());
    assert!(!stale.exists(), "marked stale staging was not cleaned");
    assert!(staging_entries(dir.path()).is_empty());

    let unclaimed = dir.path().join(".keytog-staging-unclaimed");
    fs::create_dir_all(&unclaimed).expect("unclaimed staging");
    fs::set_permissions(&unclaimed, fs::Permissions::from_mode(0o700)).expect("chmod");
    let blocked_dest = dir.path().join("blocked-backup");
    let output = run(
        &vault,
        &signer,
        &[
            "backup",
            "create",
            "--dest",
            blocked_dest.to_str().expect("path"),
            "--manifest",
            dir.path()
                .join("blocked.manifest.json")
                .to_str()
                .expect("path"),
        ],
    );
    assert_eq!(code(&output), 5, "{}", stderr(&output));
    assert!(unclaimed.is_dir(), "unclaimed staging was removed");
    assert!(!blocked_dest.exists());

    let foreign = dir.path().join("foreign-destination");
    fs::create_dir_all(&foreign).expect("foreign destination");
    fs::write(foreign.join("keep.txt"), b"not a generation").expect("foreign file");
    let output = run(
        &vault,
        &signer,
        &[
            "backup",
            "create",
            "--dest",
            foreign.to_str().expect("path"),
            "--manifest",
            dir.path()
                .join("foreign.manifest.json")
                .to_str()
                .expect("path"),
        ],
    );
    assert_eq!(code(&output), 5, "{}", stderr(&output));
    assert_eq!(
        fs::read(foreign.join("keep.txt")).expect("foreign file"),
        b"not a generation"
    );
    assert!(!foreign.join("replica.json").exists());
}

#[test]
fn backup_failure_after_staging_leaves_no_partial_generation() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);

    // Metadata parent read-only: records are staged, then manifest staging fails.
    let manifest_parent = dir.path().join("readonly-manifest");
    fs::create_dir_all(&manifest_parent).expect("manifest parent");
    fs::set_permissions(&manifest_parent, fs::Permissions::from_mode(0o500)).expect("chmod");
    let manifest = manifest_parent.join("manifest.json");
    let dest = dir.path().join("backup-before-manifest");
    let output = run(
        &vault,
        &signer,
        &[
            "backup",
            "create",
            "--dest",
            dest.to_str().expect("path"),
            "--manifest",
            manifest.to_str().expect("path"),
        ],
    );
    fs::set_permissions(&manifest_parent, fs::Permissions::from_mode(0o700)).expect("chmod");
    assert_ne!(code(&output), 0, "{}", stderr(&output));
    assert!(!dest.exists(), "partial destination survived");
    assert!(!manifest.exists());
    assert!(staging_entries(dir.path()).is_empty());
    assert!(staged_leftovers(dir.path()).is_empty());
    let retry = run(
        &vault,
        &signer,
        &[
            "backup",
            "create",
            "--dest",
            dest.to_str().expect("path"),
            "--manifest",
            manifest.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&retry), 0, "{}", stderr(&retry));

    // Evidence parent read-only: records and manifest are staged, then evidence
    // staging fails before activation.
    let evidence_parent = dir.path().join("readonly-evidence");
    fs::create_dir_all(&evidence_parent).expect("evidence parent");
    fs::set_permissions(&evidence_parent, fs::Permissions::from_mode(0o500)).expect("chmod");
    let evidence = evidence_parent.join("evidence.json");
    let dest = dir.path().join("backup-before-evidence");
    let manifest = dir.path().join("before-evidence.manifest.json");
    let output = run(
        &vault,
        &signer,
        &[
            "backup",
            "create",
            "--dest",
            dest.to_str().expect("path"),
            "--manifest",
            manifest.to_str().expect("path"),
            "--evidence",
            evidence.to_str().expect("path"),
        ],
    );
    fs::set_permissions(&evidence_parent, fs::Permissions::from_mode(0o700)).expect("chmod");
    assert_ne!(code(&output), 0, "{}", stderr(&output));
    assert!(!dest.exists(), "partial destination survived");
    assert!(!evidence.exists());
    assert!(staging_entries(dir.path()).is_empty());
    assert!(staged_leftovers(dir.path()).is_empty());
    let retry = run(
        &vault,
        &signer,
        &[
            "backup",
            "create",
            "--dest",
            dest.to_str().expect("path"),
            "--manifest",
            manifest.to_str().expect("path"),
            "--evidence",
            evidence.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&retry), 0, "{}", stderr(&retry));
    assert!(evidence.is_file());
}

#[test]
fn backup_retry_republishes_missing_metadata_without_rewriting_records() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let payload = dir.path().join("payload.json");
    write_private_payload(
        &payload,
        br#"{"$type":"dev.keytog.note","text":"metadata"}"#,
    );
    let write = run(
        &vault,
        &signer,
        &[
            "keep",
            "write",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&write), 0, "{}", stderr(&write));

    let dest = dir.path().join("backup");
    let manifest = dir.path().join("manifest.json");
    let evidence = dir.path().join("evidence.json");
    backup_create_with_evidence(&vault, &signer, &dest, &manifest, &evidence);
    let manifest_before = fs::read(&manifest).expect("manifest");
    let dest_before = snapshot(&dest);
    fs::remove_file(&evidence).expect("remove evidence");

    backup_create_with_evidence(&vault, &signer, &dest, &manifest, &evidence);
    assert_eq!(snapshot(&dest), dest_before, "records were rewritten");
    assert_eq!(fs::read(&manifest).expect("manifest"), manifest_before);
    assert!(evidence.is_file());

    let verify = run(
        &vault,
        &signer,
        &[
            "backup",
            "verify",
            "--manifest",
            manifest.to_str().expect("path"),
            "--replica",
            dest.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&verify), 0, "{}", stderr(&verify));
}

#[test]
fn dry_run_mutations_leave_the_vault_byte_identical() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let payload = dir.path().join("dry-mutation-payload.json");
    write_private_payload(
        &payload,
        br#"{"$type":"dev.keytog.note","text":"dry mutation"}"#,
    );
    let before = snapshot(dir.path());
    for args in [
        &[
            "--dry-run",
            "town",
            "publish",
            "--zone",
            "town",
            "--payload-file",
            payload.to_str().expect("path"),
        ][..],
        &[
            "--dry-run",
            "castle",
            "write",
            "--whole-castle",
            "--payload-file",
            payload.to_str().expect("path"),
        ][..],
        &[
            "--dry-run",
            "keep",
            "write",
            "--payload-file",
            payload.to_str().expect("path"),
        ][..],
        &["--dry-run", "vault", "checkpoint", "--zone", "town"][..],
        &["--dry-run", "vault", "checkpoint", "--zone", "castle"][..],
        &["--dry-run", "vault", "checkpoint", "--zone", "keep"][..],
        &[
            "--dry-run",
            "castle",
            "rotate",
            "--confirm",
            "rotate castle epoch",
        ][..],
        &[
            "--dry-run",
            "keep",
            "rotate",
            "--confirm",
            "rotate keep epoch",
        ][..],
    ] {
        let output = run(&vault, &signer, args);
        assert_eq!(code(&output), 0, "{:?}: {}", args, stderr(&output));
    }
    assert_eq!(snapshot(dir.path()), before);
    assert!(staging_entries(dir.path()).is_empty());
}

#[test]
fn dry_run_device_add_and_revoke_leave_the_vault_byte_identical() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let signer_value: serde_json::Value =
        serde_json::from_slice(&fs::read(&signer).expect("signer")).expect("signer json");
    let member = signer_value["castleMemberId"]
        .as_str()
        .expect("castle member")
        .to_string();
    let (castle_cid, castle_seq) = head_binding(&vault, &signer, "castle");
    let (keep_cid, keep_seq) = head_binding(&vault, &signer, "keep");
    let castle_device = keytog_core::castle::CastleId::generate()
        .expect("castle device")
        .to_text();
    let keep_device = keytog_core::keep::KeepId::generate()
        .expect("keep device")
        .to_text();
    let castle_request = write_enrollment_request(
        &dir,
        &vault,
        EnrollmentSpec {
            name: "dry-castle-add.json",
            zone: keytog_core::enrollment::EnrollmentZone::Castle,
            member: Some(&member),
            device: &castle_device,
            head_cid: &castle_cid,
            head_seq: castle_seq,
            signing_seed: 41,
            wrap_seed: 42,
        },
    );
    let keep_request = write_enrollment_request(
        &dir,
        &vault,
        EnrollmentSpec {
            name: "dry-keep-add.json",
            zone: keytog_core::enrollment::EnrollmentZone::Keep,
            member: None,
            device: &keep_device,
            head_cid: &keep_cid,
            head_seq: keep_seq,
            signing_seed: 43,
            wrap_seed: 44,
        },
    );

    let before = snapshot(dir.path());
    for args in [
        &[
            "--dry-run",
            "castle",
            "add-device",
            "--member",
            &member,
            "--device",
            &castle_device,
            "--enrollment-file",
            castle_request.to_str().expect("path"),
        ][..],
        &[
            "--dry-run",
            "keep",
            "add-device",
            "--device",
            &keep_device,
            "--enrollment-file",
            keep_request.to_str().expect("path"),
        ][..],
    ] {
        let output = run(&vault, &signer, args);
        assert_eq!(code(&output), 0, "{:?}: {}", args, stderr(&output));
    }
    assert_eq!(snapshot(dir.path()), before);

    for args in [
        &[
            "castle",
            "add-device",
            "--member",
            &member,
            "--device",
            &castle_device,
            "--enrollment-file",
            castle_request.to_str().expect("path"),
        ][..],
        &[
            "keep",
            "add-device",
            "--device",
            &keep_device,
            "--enrollment-file",
            keep_request.to_str().expect("path"),
        ][..],
    ] {
        let output = run(&vault, &signer, args);
        assert_eq!(code(&output), 0, "{:?}: {}", args, stderr(&output));
    }
    let before = snapshot(dir.path());
    for args in [
        &[
            "--dry-run",
            "castle",
            "revoke-device",
            "--member",
            &member,
            "--device",
            &castle_device,
            "--confirm",
            &format!("revoke castle device {castle_device}"),
        ][..],
        &[
            "--dry-run",
            "keep",
            "revoke-device",
            "--device",
            &keep_device,
            "--confirm",
            &format!("revoke keep device {keep_device}"),
        ][..],
    ] {
        let output = run(&vault, &signer, args);
        assert_eq!(code(&output), 0, "{:?}: {}", args, stderr(&output));
    }
    assert_eq!(snapshot(dir.path()), before);
}

#[test]
fn dry_run_reads_validate_without_writing_output_or_plaintext() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let sentinel = "dry-run-private-sentinel";
    let payload = dir.path().join("dry-read-payload.json");
    write_private_payload(
        &payload,
        format!(r#"{{"$type":"dev.keytog.note","text":"{sentinel}"}}"#).as_bytes(),
    );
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
    let castle_report: serde_json::Value =
        serde_json::from_slice(&castle.stdout).expect("castle report");
    let castle_rkey = castle_report["itemRkey"].as_str().expect("castle rkey");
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
    let keep_report: serde_json::Value = serde_json::from_slice(&keep.stdout).expect("keep report");
    let keep_rkey = keep_report["itemRkey"].as_str().expect("keep rkey");
    let castle_output = dir.path().join("dry-castle-output.json");
    let keep_output = dir.path().join("dry-keep-output.json");
    let before = snapshot(dir.path());

    for args in [
        &[
            "--dry-run",
            "castle",
            "read",
            "--rkey",
            castle_rkey,
            "--output",
            castle_output.to_str().expect("path"),
        ][..],
        &[
            "--dry-run",
            "keep",
            "read",
            "--rkey",
            keep_rkey,
            "--output",
            keep_output.to_str().expect("path"),
        ][..],
    ] {
        let output = run(&vault, &signer, args);
        assert_eq!(code(&output), 0, "{:?}: {}", args, stderr(&output));
        let report: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("read report");
        assert_eq!(report["dryRun"], true);
        let combined = format!("{}{}", stdout(&output), stderr(&output));
        assert!(!combined.contains(sentinel), "dry-run printed plaintext");
    }
    assert!(!castle_output.exists());
    assert!(!keep_output.exists());
    assert_eq!(snapshot(dir.path()), before);

    fs::write(&castle_output, b"existing").expect("existing output");
    fs::set_permissions(&castle_output, fs::Permissions::from_mode(0o600)).expect("chmod");
    let conflict = run(
        &vault,
        &signer,
        &[
            "--dry-run",
            "castle",
            "read",
            "--rkey",
            castle_rkey,
            "--output",
            castle_output.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&conflict), 5, "{}", stderr(&conflict));
    assert_eq!(fs::read(&castle_output).expect("output"), b"existing");
}

#[test]
fn transfer_dry_runs_preflight_conflicts_without_writing() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let manifest = dir.path().join("conflicting.manifest.json");
    write_private_payload(&manifest, b"different manifest");
    let dest = dir.path().join("dry-conflict-backup");
    let before = snapshot(dir.path());
    let output = run(
        &vault,
        &signer,
        &[
            "--dry-run",
            "backup",
            "create",
            "--dest",
            dest.to_str().expect("path"),
            "--manifest",
            manifest.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&output), 5, "{}", stderr(&output));
    assert_eq!(snapshot(dir.path()), before);
    assert!(!dest.exists());

    let source = dir.path().join("replica");
    let dest = dir.path().join("dry-sync-dest");
    backup_create(
        &vault,
        &signer,
        &dest,
        &dir.path().join("sync.manifest.json"),
    );
    let source_before = snapshot(&source);
    let dest_before = snapshot(&dest);
    let output = run(
        &vault,
        &signer,
        &[
            "--dry-run",
            "sync",
            "--source",
            source.to_str().expect("path"),
            "--dest",
            dest.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("sync report");
    assert_eq!(report["dryRun"], true);
    assert_eq!(report["plannedRecords"], 0);
    assert_eq!(report["plannedBlobs"], 0);
    assert_eq!(report["match"], true);
    assert_eq!(snapshot(&source), source_before);
    assert_eq!(snapshot(&dest), dest_before);

    let empty_dest = dir.path().join("dry-sync-empty");
    fs::create_dir(&empty_dest).expect("empty destination");
    let empty_before = snapshot(&empty_dest);
    let output = run(
        &vault,
        &signer,
        &[
            "--dry-run",
            "sync",
            "--source",
            source.to_str().expect("path"),
            "--dest",
            empty_dest.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("sync report");
    assert_eq!(report["dryRun"], true);
    assert!(report["plannedRecords"].as_u64().expect("count") > 0);
    assert_eq!(report["destinationRecords"], 0);
    assert_eq!(report["match"], serde_json::Value::Null);
    assert_eq!(
        snapshot(&empty_dest),
        empty_before,
        "destination must not change"
    );
    assert_eq!(snapshot(&source), source_before, "source must not change");

    let missing = dir.path().join("dry-sync-missing");
    let output = run(
        &vault,
        &signer,
        &[
            "--dry-run",
            "sync",
            "--source",
            source.to_str().expect("path"),
            "--dest",
            missing.to_str().expect("path"),
            "--noop",
        ],
    );
    assert_eq!(code(&output), 7, "{}", stderr(&output));
    assert!(!missing.exists());
}

#[test]
fn backup_and_restore_dry_run_write_nothing() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let before = snapshot(dir.path());
    let dest = dir.path().join("dry-backup");
    let manifest = dir.path().join("dry.manifest.json");
    let evidence = dir.path().join("dry.evidence.json");
    let output = run(
        &vault,
        &signer,
        &[
            "--dry-run",
            "backup",
            "create",
            "--dest",
            dest.to_str().expect("path"),
            "--manifest",
            manifest.to_str().expect("path"),
            "--evidence",
            evidence.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert_eq!(snapshot(dir.path()), before);

    backup_create_with_evidence(&vault, &signer, &dest, &manifest, &evidence);
    let before = snapshot(dir.path());
    let restored = dir.path().join("dry-restore");
    let drill = run(
        &vault,
        &signer,
        &[
            "--dry-run",
            "restore",
            "drill",
            "--manifest",
            manifest.to_str().expect("path"),
            "--source",
            dest.to_str().expect("path"),
            "--dest",
            restored.to_str().expect("path"),
            "--evidence",
            evidence.to_str().expect("path"),
            "--confirm",
            &format!("drill {}", manifest.display()),
        ],
    );
    assert_eq!(code(&drill), 0, "{}", stderr(&drill));
    assert_eq!(snapshot(dir.path()), before);
}

#[test]
fn backup_create_reports_records_and_blobs_with_a_truthful_consequence() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let payload = dir.path().join("payload.json");
    write_private_payload(&payload, br#"{"$type":"dev.keytog.note","text":"backup"}"#);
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

    let manifest = dir.path().join("manifest.json");
    let backup = dir.path().join("backup");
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
    assert!(
        consequence.contains("Records and content-addressed blobs are copied and CID-verified.")
    );
    assert!(consequence.contains("Keep the backup manifest, signer file, trust pins, checkpoints, and recovery shares separately."));
    assert!(!consequence.contains("Records only"));
    assert!(!consequence.to_lowercase().contains("separate backup pass"));

    let report: serde_json::Value = serde_json::from_str(&stdout(&created)).expect("report");
    assert!(report["records"].as_u64().expect("records") > 0);
    assert!(report["blobs"].as_u64().expect("blobs") > 0);
    let inventory: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest).expect("manifest")).expect("manifest");
    assert_eq!(
        inventory["records"].as_array().expect("records").len() as u64,
        report["records"].as_u64().expect("records")
    );
    assert_eq!(
        inventory["blobs"].as_array().expect("blobs").len() as u64,
        report["blobs"].as_u64().expect("blobs")
    );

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
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&stdout(&verified)).expect("verify")["verified"],
        true
    );
}

#[test]
fn backup_verify_checks_the_named_replica_not_the_live_vault() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let backup = dir.path().join("backup");
    let manifest = dir.path().join("manifest.json");
    backup_create(&vault, &signer, &backup, &manifest);

    // A live write after the backup must not make the intact backup fail.
    let payload = dir.path().join("payload.json");
    write_private_payload(&payload, br#"{"$type":"dev.keytog.note","text":"later"}"#);
    let later = run(
        &vault,
        &signer,
        &[
            "keep",
            "write",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&later), 0, "{}", stderr(&later));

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

    // A healthy live vault must not hide a damaged backup.
    let inventory: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest).expect("manifest")).expect("manifest");
    let cid = inventory["blobs"][0]["blobCid"].as_str().expect("blob cid");
    fs::remove_file(backup.join("blobs").join(cid)).expect("remove backed-up blob");
    let tampered = run(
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
    assert_eq!(code(&tampered), 7, "{}", stderr(&tampered));
    let live = run(&vault, &signer, &["keep", "verify"]);
    assert_eq!(code(&live), 0, "{}", stderr(&live));
}

#[test]
fn backup_verify_requires_an_explicit_replica() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let output = run(
        &vault,
        &signer,
        &[
            "backup",
            "verify",
            "--manifest",
            dir.path().join("manifest.json").to_str().expect("path"),
        ],
    );
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(stderr(&output).contains("--replica"), "{}", stderr(&output));
}

#[test]
fn sync_noop_leaves_identical_replicas_unchanged() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let source = dir.path().join("replica");
    let dest = dir.path().join("backup-identical");
    backup_create(
        &vault,
        &signer,
        &dest,
        &dir.path().join("identical.manifest.json"),
    );

    let source_before = snapshot(&source);
    let dest_before = snapshot(&dest);
    let output = run(
        &vault,
        &signer,
        &[
            "sync",
            "--source",
            source.to_str().expect("path"),
            "--dest",
            dest.to_str().expect("path"),
            "--noop",
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report: serde_json::Value = serde_json::from_str(&stdout(&output)).expect("sync report");
    assert_eq!(report["recordsSynced"], 0);
    assert_eq!(report["blobsSynced"], 0);
    assert_eq!(snapshot(&source), source_before, "source must not change");
    assert_eq!(snapshot(&dest), dest_before, "destination must not change");
}

#[test]
fn sync_noop_rejects_a_destination_only_record_without_writing() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let old = dir.path().join("backup-old");
    let new = dir.path().join("backup-new");
    backup_create(&vault, &signer, &old, &dir.path().join("old.manifest.json"));

    let payload = dir.path().join("payload.json");
    write_private_payload(&payload, br#"{"$type":"dev.keytog.note","text":"castle"}"#);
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
    backup_create(&vault, &signer, &new, &dir.path().join("new.manifest.json"));

    let dest_before = snapshot(&new);
    let output = run(
        &vault,
        &signer,
        &[
            "sync",
            "--source",
            old.to_str().expect("path"),
            "--dest",
            new.to_str().expect("path"),
            "--noop",
        ],
    );
    assert_eq!(code(&output), 5, "{}", stderr(&output));
    assert!(stderr(&output).contains("replicas differed"));
    assert_eq!(snapshot(&new), dest_before, "destination must not change");
}

#[test]
fn sync_noop_rejects_a_differing_record_cid_without_writing() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let old = dir.path().join("backup-old");
    let new = dir.path().join("backup-new");
    backup_create(&vault, &signer, &old, &dir.path().join("old.manifest.json"));

    let payload = dir.path().join("payload.json");
    write_private_payload(&payload, br#"{"$type":"dev.keytog.note","text":"keep"}"#);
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
    backup_create(&vault, &signer, &new, &dir.path().join("new.manifest.json"));

    let dest_before = snapshot(&old);
    let output = run(
        &vault,
        &signer,
        &[
            "sync",
            "--source",
            new.to_str().expect("path"),
            "--dest",
            old.to_str().expect("path"),
            "--noop",
        ],
    );
    assert_eq!(code(&output), 5, "{}", stderr(&output));
    assert!(stderr(&output).contains("replicas differed"));
    assert_eq!(snapshot(&old), dest_before, "destination must not change");
}

fn castle_add_other_member(dir: &TestDir, vault: &Path, signer: &Path) -> String {
    let member = keytog_core::castle::CastleId::from_bytes([7u8; 16]).to_text();
    let device = keytog_core::castle::CastleId::from_bytes([8u8; 16]).to_text();
    let verify = run(vault, signer, &["castle", "verify"]);
    assert_eq!(code(&verify), 0, "{}", stderr(&verify));
    let head: serde_json::Value = serde_json::from_slice(&verify.stdout).expect("head report");
    let head_cid = head["headCid"].as_str().expect("head cid");
    let head_seq = head["headSeq"].as_u64().expect("head seq").to_string();
    let epoch = head["epoch"].as_u64().expect("epoch").to_string();
    let second_signer = dir.path().join("other-member-signer.json");
    let request = dir.path().join("other-member-enrollment.json");
    let output = keytog()
        .arg("--vault")
        .arg(vault)
        .arg("--signer-file")
        .arg(&second_signer)
        .args(["vault", "enroll", "--zone", "castle", "--new-member"])
        .args(["--member", &member, "--device", &device])
        .args(["--head-cid", head_cid, "--head-seq", &head_seq])
        .args(["--head-epoch", &epoch, "--request-out"])
        .arg(&request)
        .output()
        .expect("new member enroll");
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let output = run(
        vault,
        signer,
        &[
            "castle",
            "add-member",
            "--member",
            &member,
            "--device",
            &device,
            "--enrollment-file",
            request.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    member
}

#[test]
fn castle_verify_checks_other_member_items_without_decrypting() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let member = castle_add_other_member(&dir, &vault, &signer);
    let payload = dir.path().join("payload.json");
    write_private_payload(&payload, br#"{"$type":"dev.keytog.note","text":"other"}"#);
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
        ],
    );
    assert_eq!(code(&write), 0, "{}", stderr(&write));
    let write_report: serde_json::Value =
        serde_json::from_str(&stdout(&write)).expect("write report");
    let item_rkey = write_report["itemRkey"]
        .as_str()
        .expect("item rkey")
        .to_string();

    let verify = run(&vault, &signer, &["castle", "verify"]);
    assert_eq!(code(&verify), 0, "{}", stderr(&verify));
    let report: serde_json::Value = serde_json::from_str(&stdout(&verify)).expect("report");
    assert_eq!(report["items"], 1);
    assert_eq!(report["grants"], 1);
    assert_eq!(report["objectsVerified"], 1);
    assert_eq!(report["objectsOpened"], 0);

    let citem = dir
        .path()
        .join("replica/records/dev.keytog.citem")
        .join(format!("{item_rkey}.json"));
    let citem_value: serde_json::Value =
        serde_json::from_slice(&fs::read(&citem).expect("citem")).expect("citem json");
    let blob_cid = citem_value["value"]["blobs"][0]["ref"]["$link"]
        .as_str()
        .expect("blob cid")
        .to_string();
    fs::remove_file(dir.path().join("replica/blobs").join(&blob_cid)).expect("remove blob");
    let verify = run(&vault, &signer, &["castle", "verify"]);
    assert_ne!(code(&verify), 0, "{}", stderr(&verify));

    let grants = dir.path().join("replica/records/dev.keytog.grant");
    let grant = fs::read_dir(&grants)
        .expect("grants")
        .next()
        .expect("grant")
        .expect("entry")
        .path();
    fs::remove_file(grant).expect("remove grant");
    let verify = run(&vault, &signer, &["castle", "verify"]);
    assert_ne!(code(&verify), 0, "{}", stderr(&verify));
    assert!(
        stderr(&verify).contains("no grant") || stderr(&verify).contains("missing"),
        "{}",
        stderr(&verify)
    );
}

#[test]
fn keep_verify_checks_every_referenced_object() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let payload = dir.path().join("payload.json");
    write_private_payload(&payload, br#"{"$type":"dev.keytog.note","text":"keep"}"#);
    let write = run(
        &vault,
        &signer,
        &[
            "keep",
            "write",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&write), 0, "{}", stderr(&write));
    let write_report: serde_json::Value =
        serde_json::from_str(&stdout(&write)).expect("write report");
    let item_rkey = write_report["itemRkey"]
        .as_str()
        .expect("item rkey")
        .to_string();

    let verify = run(&vault, &signer, &["keep", "verify"]);
    assert_eq!(code(&verify), 0, "{}", stderr(&verify));
    let report: serde_json::Value = serde_json::from_str(&stdout(&verify)).expect("report");
    assert_eq!(report["objects"], 1);

    let kitem = dir
        .path()
        .join("replica/records/dev.keytog.kitem")
        .join(format!("{item_rkey}.json"));
    fs::remove_file(&kitem).expect("remove kitem");
    let verify = run(&vault, &signer, &["keep", "verify"]);
    assert_ne!(code(&verify), 0, "{}", stderr(&verify));

    let blobs = TestDir::new();
    let (vault, signer) = init(&blobs);
    let payload = blobs.path().join("payload.json");
    write_private_payload(&payload, br#"{"$type":"dev.keytog.note","text":"blob"}"#);
    let write = run(
        &vault,
        &signer,
        &[
            "keep",
            "write",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&write), 0, "{}", stderr(&write));
    for entry in fs::read_dir(blobs.path().join("replica/blobs")).expect("blobs") {
        fs::remove_file(entry.expect("entry").path()).expect("remove blob");
    }
    let verify = run(&vault, &signer, &["keep", "verify"]);
    assert_ne!(code(&verify), 0, "{}", stderr(&verify));

    let mismatched = TestDir::new();
    let (vault, signer) = init(&mismatched);
    let payload = mismatched.path().join("payload.json");
    write_private_payload(&payload, br#"{"$type":"dev.keytog.note","text":"index"}"#);
    let write = run(
        &vault,
        &signer,
        &[
            "keep",
            "write",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&write), 0, "{}", stderr(&write));
    let write_report: serde_json::Value =
        serde_json::from_str(&stdout(&write)).expect("write report");
    let item_rkey = write_report["itemRkey"]
        .as_str()
        .expect("item rkey")
        .to_string();
    let path = mismatched
        .path()
        .join("replica/records/dev.keytog.kitem")
        .join(format!("{item_rkey}.json"));
    let mut record: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).expect("kitem")).expect("kitem json");
    record["value"]["objectId"] =
        serde_json::json!(keytog_core::keep::KeepId::from_bytes([9u8; 16]).to_text());
    let cid = keytog_core::datamodel::record_cid(&record["value"]).expect("record cid");
    record["cid"] = serde_json::json!(cid.to_string());
    fs::write(&path, serde_json::to_vec(&record).expect("json")).expect("tamper kitem");
    let verify = run(&vault, &signer, &["keep", "verify"]);
    assert_ne!(code(&verify), 0, "{}", stderr(&verify));
}

#[test]
fn castle_verify_counts_and_opens_whole_items_and_rejects_orphan_grants() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let payload = dir.path().join("payload.json");
    write_private_payload(&payload, br#"{"$type":"dev.keytog.note","text":"castle"}"#);

    let whole = run(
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
    assert_eq!(code(&whole), 0, "{}", stderr(&whole));
    let verify = run(&vault, &signer, &["castle", "verify"]);
    assert_eq!(code(&verify), 0, "{}", stderr(&verify));
    let report: serde_json::Value = serde_json::from_str(&stdout(&verify)).expect("report");
    assert_eq!(report["grants"], 0);
    assert_eq!(report["items"], 1);
    assert_eq!(report["objectsVerified"], 1);
    assert_eq!(report["objectsOpened"], 1);

    let other = TestDir::new();
    let (vault, signer) = init(&other);
    let signer_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&signer).expect("signer")).expect("json");
    let member = signer_json["castleMemberId"]
        .as_str()
        .expect("member")
        .to_string();
    let payload = other.path().join("payload.json");
    write_private_payload(&payload, br#"{"$type":"dev.keytog.note","text":"grant"}"#);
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
        ],
    );
    assert_eq!(code(&write), 0, "{}", stderr(&write));
    let write_report: serde_json::Value =
        serde_json::from_str(&stdout(&write)).expect("write report");
    let item_rkey = write_report["itemRkey"].as_str().expect("item rkey");
    let verify = run(&vault, &signer, &["castle", "verify"]);
    assert_eq!(code(&verify), 0, "{}", stderr(&verify));
    let report: serde_json::Value = serde_json::from_str(&stdout(&verify)).expect("report");
    assert_eq!(report["grants"], 1);
    assert_eq!(report["items"], 1);
    assert_eq!(report["objectsOpened"], 1);

    fs::remove_file(
        other
            .path()
            .join("replica/records/dev.keytog.citem")
            .join(format!("{item_rkey}.json")),
    )
    .expect("remove citem");
    let verify = run(&vault, &signer, &["castle", "verify"]);
    assert_ne!(code(&verify), 0, "{}", stderr(&verify));
    assert!(
        stderr(&verify).contains("missing item"),
        "{}",
        stderr(&verify)
    );
}

#[test]
fn read_only_commands_do_not_print_the_placeholder_warning() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    for args in [
        &["town", "list"][..],
        &["castle", "list"][..],
        &["keep", "list"][..],
        &["keep", "verify"][..],
        &["doctor"][..],
    ] {
        let output = run(&vault, &signer, args);
        assert_eq!(code(&output), 0, "{args:?}: {}", stderr(&output));
        assert!(
            !stderr(&output).contains("WARNING: writing dev.keytog.* placeholder records"),
            "{args:?} printed the write warning: {}",
            stderr(&output)
        );
    }
}

#[test]
fn read_only_commands_open_a_vault_with_placeholder_writes_blocked() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let mut config: serde_json::Value =
        serde_json::from_slice(&fs::read(&vault).expect("vault")).expect("json");
    config["allowPlaceholderNamespace"] = serde_json::json!(false);
    fs::write(&vault, serde_json::to_vec_pretty(&config).expect("json")).expect("rewrite");

    let list = run(&vault, &signer, &["town", "list"]);
    assert_eq!(code(&list), 0, "{}", stderr(&list));

    let payload = dir.path().join("payload.json");
    fs::write(&payload, br#"{"$type":"dev.keytog.note","text":"blocked"}"#).expect("payload");
    let publish = run(
        &vault,
        &signer,
        &[
            "town",
            "publish",
            "--zone",
            "town",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&publish), 2, "{}", stderr(&publish));
    assert!(stderr(&publish).contains("--allow-placeholder-namespace"));
}

#[test]
fn isolated_restore_drill_reproduces_cids_and_samples() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let payload = dir.path().join("payload.json");
    write_private_payload(&payload, br#"{"$type":"dev.keytog.note","text":"drill"}"#);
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
    assert!(report.contains("\"generationEquivalent\": true"));
    assert!(report.contains("\"townRollbackChecked\": null"));
    assert!(report.contains("\"castleRollbackChecked\": null"));
    assert!(report.contains("\"keepRollbackChecked\": null"));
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
    write_private_payload(
        &payload,
        br#"{"$type":"dev.keytog.note","text":"recipient"}"#,
    );
    let dek = dir.path().join("dek");
    let blobs_dir = dir.path().join("replica/blobs");
    let before_blobs = fs::read_dir(&blobs_dir).expect("blob dir").count();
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
    let write_report: serde_json::Value =
        serde_json::from_str(&stdout(&write)).expect("write report");
    assert_eq!(write_report["uploads"], 2);
    assert_eq!(write_report["records"], 2);
    assert_eq!(
        fs::read_dir(&blobs_dir).expect("blob dir").count(),
        before_blobs + 2,
        "one chunk is uploaded once per fixed MIME attempt"
    );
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
fn castle_grant_verifies_the_dek_belongs_to_the_item() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let signer_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&signer).expect("signer")).expect("json");
    let member = signer_json["castleMemberId"]
        .as_str()
        .expect("member")
        .to_string();

    let payload_a = dir.path().join("payload-a.json");
    let payload_b = dir.path().join("payload-b.json");
    write_private_payload(
        &payload_a,
        br#"{"$type":"dev.keytog.note","text":"item-a"}"#,
    );
    write_private_payload(
        &payload_b,
        br#"{"$type":"dev.keytog.note","text":"item-b"}"#,
    );
    let dek_a = dir.path().join("dek-a");
    let dek_b = dir.path().join("dek-b");
    let write_a = run(
        &vault,
        &signer,
        &[
            "castle",
            "write",
            "--recipient",
            &member,
            "--payload-file",
            payload_a.to_str().expect("path"),
            "--dek-out",
            dek_a.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&write_a), 0, "{}", stderr(&write_a));
    let write_b = run(
        &vault,
        &signer,
        &[
            "castle",
            "write",
            "--recipient",
            &member,
            "--payload-file",
            payload_b.to_str().expect("path"),
            "--dek-out",
            dek_b.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&write_b), 0, "{}", stderr(&write_b));
    let report_a: serde_json::Value = serde_json::from_str(&stdout(&write_a)).expect("write a");
    let item_a = report_a["itemRkey"].as_str().expect("item a").to_string();
    let original_grant_a = report_a["grantRkey"].as_str().expect("grant a").to_string();
    let report_b: serde_json::Value = serde_json::from_str(&stdout(&write_b)).expect("write b");
    let item_b = report_b["itemRkey"].as_str().expect("item b").to_string();
    assert_ne!(item_a, item_b);

    let grant_dir = dir.path().join("replica/records/dev.keytog.grant");
    let grant_count = || fs::read_dir(&grant_dir).expect("grant dir").count();
    let before = grant_count();

    let wrong = run(
        &vault,
        &signer,
        &[
            "castle",
            "grant",
            "--recipient",
            &member,
            "--rkey",
            &item_a,
            "--dek-file",
            dek_b.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&wrong), 4, "{}", stderr(&wrong));
    assert_eq!(grant_count(), before, "wrong DEK published a grant");

    let wrong_dry_run = run(
        &vault,
        &signer,
        &[
            "--dry-run",
            "castle",
            "grant",
            "--recipient",
            &member,
            "--rkey",
            &item_a,
            "--dek-file",
            dek_b.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&wrong_dry_run), 4, "{}", stderr(&wrong_dry_run));
    assert_eq!(grant_count(), before, "dry run published a grant");

    let correct = run(
        &vault,
        &signer,
        &[
            "castle",
            "grant",
            "--recipient",
            &member,
            "--rkey",
            &item_a,
            "--dek-file",
            dek_a.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&correct), 0, "{}", stderr(&correct));
    assert!(stdout(&correct).contains("grantRkey"));
    assert_eq!(grant_count(), before + 1);

    fs::remove_file(grant_dir.join(format!("{original_grant_a}.json")))
        .expect("remove original grant");
    let output = dir.path().join("item-a-out.json");
    let read = run(
        &vault,
        &signer,
        &[
            "castle",
            "read",
            "--rkey",
            &item_a,
            "--output",
            output.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&read), 0, "{}", stderr(&read));
    assert_eq!(
        fs::read(&output).expect("output"),
        fs::read(&payload_a).expect("payload a")
    );
}

#[test]
fn recipient_only_write_reports_multi_chunk_uploads_and_dry_run_uploads_nothing() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let signer_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&signer).expect("signer")).expect("json");
    let member = signer_json["castleMemberId"]
        .as_str()
        .expect("member")
        .to_string();
    let payload = dir.path().join("large-payload.bin");
    write_private_payload(&payload, &vec![0x42; 1_048_550]);

    let blobs_dir = dir.path().join("replica/blobs");
    let citems_dir = dir.path().join("replica/records/dev.keytog.citem");
    let grants_dir = dir.path().join("replica/records/dev.keytog.grant");
    let entry_count = |path: &std::path::Path| -> usize {
        match fs::read_dir(path) {
            Ok(entries) => entries.count(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
            Err(error) => panic!("read {}: {error}", path.display()),
        }
    };
    let before_blobs = entry_count(&blobs_dir);
    let before_citems = entry_count(&citems_dir);
    let before_grants = entry_count(&grants_dir);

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
        ],
    );
    assert_eq!(code(&write), 0, "{}", stderr(&write));
    let report: serde_json::Value = serde_json::from_str(&stdout(&write)).expect("write report");
    assert_eq!(report["uploads"], 4);
    assert_eq!(report["records"], 2);
    assert_eq!(
        entry_count(&blobs_dir),
        before_blobs + 4,
        "two chunks are uploaded once per fixed MIME attempt"
    );
    assert_eq!(entry_count(&citems_dir), before_citems + 1);
    assert_eq!(entry_count(&grants_dir), before_grants + 1);
}

#[test]
fn recipient_only_dry_run_uploads_nothing() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let signer_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&signer).expect("signer")).expect("json");
    let member = signer_json["castleMemberId"]
        .as_str()
        .expect("member")
        .to_string();
    let payload = dir.path().join("large-payload.bin");
    write_private_payload(&payload, &vec![0x42; 1_048_550]);

    let blobs_dir = dir.path().join("replica/blobs");
    let citems_dir = dir.path().join("replica/records/dev.keytog.citem");
    let grants_dir = dir.path().join("replica/records/dev.keytog.grant");
    let entry_count = |path: &std::path::Path| -> usize {
        match fs::read_dir(path) {
            Ok(entries) => entries.count(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
            Err(error) => panic!("read {}: {error}", path.display()),
        }
    };
    let before_blobs = entry_count(&blobs_dir);
    let before_citems = entry_count(&citems_dir);
    let before_grants = entry_count(&grants_dir);

    let dry_run = run(
        &vault,
        &signer,
        &[
            "--dry-run",
            "castle",
            "write",
            "--recipient",
            &member,
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&dry_run), 0, "{}", stderr(&dry_run));
    let report: serde_json::Value =
        serde_json::from_str(&stdout(&dry_run)).expect("dry-run report");
    assert_eq!(report["uploads"], 0);
    assert_eq!(report["records"], 0);
    assert_eq!(
        entry_count(&blobs_dir),
        before_blobs,
        "dry run uploaded a blob"
    );
    assert_eq!(entry_count(&citems_dir), before_citems);
    assert_eq!(entry_count(&grants_dir), before_grants);
}

#[test]
fn private_reads_emit_only_the_public_rkey_and_preserve_content() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let payload = dir.path().join("private-name-sentinel.json");
    let payload_bytes = br#"{"$type":"dev.keytog.note","text":"private-content-sentinel"}"#;
    write_private_payload(&payload, payload_bytes);

    let castle_write = run(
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
    assert_eq!(code(&castle_write), 0, "{}", stderr(&castle_write));
    let castle_write_report: serde_json::Value =
        serde_json::from_str(&stdout(&castle_write)).expect("Castle write report");
    let castle_rkey = castle_write_report["itemRkey"]
        .as_str()
        .expect("Castle rkey");
    let castle_output = dir.path().join("castle-output.json");
    let castle_read = run(
        &vault,
        &signer,
        &[
            "castle",
            "read",
            "--rkey",
            castle_rkey,
            "--output",
            castle_output.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&castle_read), 0, "{}", stderr(&castle_read));
    assert_eq!(
        fs::read(&castle_output).expect("Castle output"),
        payload_bytes
    );
    let castle_result: serde_json::Value =
        serde_json::from_str(&stdout(&castle_read)).expect("Castle read result");
    assert_eq!(castle_result, serde_json::json!({ "rkey": castle_rkey }));
    assert!(!stdout(&castle_read).contains("private-name-sentinel"));
    assert!(!stdout(&castle_read).contains("private-content-sentinel"));

    let keep_write = run(
        &vault,
        &signer,
        &[
            "keep",
            "write",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&keep_write), 0, "{}", stderr(&keep_write));
    let keep_write_report: serde_json::Value =
        serde_json::from_str(&stdout(&keep_write)).expect("Keep write report");
    let keep_rkey = keep_write_report["itemRkey"].as_str().expect("Keep rkey");
    let keep_output = dir.path().join("keep-output.json");
    let keep_read = run(
        &vault,
        &signer,
        &[
            "keep",
            "read",
            "--rkey",
            keep_rkey,
            "--output",
            keep_output.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&keep_read), 0, "{}", stderr(&keep_read));
    assert_eq!(fs::read(&keep_output).expect("Keep output"), payload_bytes);
    let keep_result: serde_json::Value =
        serde_json::from_str(&stdout(&keep_read)).expect("Keep read result");
    assert_eq!(keep_result, serde_json::json!({ "rkey": keep_rkey }));
    assert!(!stdout(&keep_read).contains("private-name-sentinel"));
    assert!(!stdout(&keep_read).contains("private-content-sentinel"));
}

#[test]
fn keep_init_labels_each_share_for_its_one_based_holder() {
    let dir = TestDir::new();
    let _ = init(&dir);
    let shares = dir.path().join("shares");
    for (id, holder) in [(1u8, "a"), (2, "b"), (3, "c"), (4, "d"), (5, "e")] {
        let value: serde_json::Value = serde_json::from_slice(
            &fs::read(shares.join(format!("share-{id}.json"))).expect("share file"),
        )
        .expect("share json");
        assert_eq!(value["id"], serde_json::json!(id), "share {id} file id");
        assert_eq!(value["holder"], holder, "share {id} holder label");
    }
}

struct LostSignerFixture {
    vault: PathBuf,
    share_dir: PathBuf,
    payloads: Vec<(String, PathBuf)>,
    missing_signer: PathBuf,
}

fn prepare_lost_signer(dir: &TestDir, resplit: bool) -> LostSignerFixture {
    let (vault, signer) = init(dir);
    let mut payloads = Vec::new();
    let first = dir.path().join("keep-payload-1.json");
    write_private_payload(&first, br#"{"$type":"dev.keytog.note","text":"epoch one"}"#);
    let write = run(
        &vault,
        &signer,
        &[
            "keep",
            "write",
            "--payload-file",
            first.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&write), 0, "{}", stderr(&write));
    let report: serde_json::Value = serde_json::from_str(&stdout(&write)).expect("write report");
    payloads.push((
        report["itemRkey"].as_str().expect("item rkey").to_string(),
        first,
    ));

    let mut share_dir = dir.path().join("shares");
    if resplit {
        let resplit = run(
            &vault,
            &signer,
            &[
                "keep",
                "resplit",
                "--share-dir",
                share_dir.to_str().expect("path"),
                "--confirm",
                "resplit keep recovery",
            ],
        );
        assert_eq!(code(&resplit), 0, "{}", stderr(&resplit));
        let report: serde_json::Value =
            serde_json::from_str(&stdout(&resplit)).expect("resplit report");
        share_dir = PathBuf::from(report["shareDirectory"].as_str().expect("share generation"));

        let second = dir.path().join("keep-payload-2.json");
        write_private_payload(
            &second,
            br#"{"$type":"dev.keytog.note","text":"epoch two"}"#,
        );
        let write = run(
            &vault,
            &signer,
            &[
                "keep",
                "write",
                "--payload-file",
                second.to_str().expect("path"),
            ],
        );
        assert_eq!(code(&write), 0, "{}", stderr(&write));
        let report: serde_json::Value =
            serde_json::from_str(&stdout(&write)).expect("write report");
        payloads.push((
            report["itemRkey"].as_str().expect("item rkey").to_string(),
            second,
        ));
    }

    fs::rename(&signer, dir.path().join("signer.removed.json")).expect("remove signer");
    LostSignerFixture {
        vault,
        share_dir,
        payloads,
        missing_signer: dir.path().join("missing-signer.json"),
    }
}

fn recover_to_keyring(fixture: &LostSignerFixture, keyring: &Path) -> Output {
    run(
        &fixture.vault,
        &fixture.missing_signer,
        &[
            "keep",
            "recover",
            "--share-dir",
            fixture.share_dir.to_str().expect("share dir"),
            "--share-id",
            "1",
            "--share-id",
            "2",
            "--share-id",
            "3",
            "--keyring-out",
            keyring.to_str().expect("keyring path"),
        ],
    )
}

#[test]
fn recovery_keyring_reads_history_without_the_signer() {
    let dir = TestDir::new();
    let fixture = prepare_lost_signer(&dir, true);
    let keyring = dir.path().join("recovery.keyring.json");

    let dry = run(
        &fixture.vault,
        &fixture.missing_signer,
        &[
            "keep",
            "recover",
            "--dry-run",
            "--share-dir",
            fixture.share_dir.to_str().expect("share dir"),
            "--share-id",
            "1",
            "--share-id",
            "2",
            "--share-id",
            "3",
            "--keyring-out",
            keyring.to_str().expect("keyring path"),
        ],
    );
    assert_eq!(code(&dry), 0, "{}", stderr(&dry));
    assert!(!keyring.exists(), "dry run wrote the keyring");

    let recovered = recover_to_keyring(&fixture, &keyring);
    assert_eq!(code(&recovered), 0, "{}", stderr(&recovered));
    let report: serde_json::Value =
        serde_json::from_str(&stdout(&recovered)).expect("recover report");
    assert_eq!(report["epochsRecovered"], 2);
    assert_eq!(report["dryRun"], false);
    assert_eq!(
        fs::metadata(&keyring)
            .expect("keyring metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let value: serde_json::Value =
        serde_json::from_slice(&fs::read(&keyring).expect("keyring")).expect("keyring json");
    assert_eq!(value["version"], 1);
    assert_eq!(value["vaultId"], fixture_vault_id(&fixture.vault));
    assert_eq!(
        value["epochs"]
            .as_array()
            .expect("epochs")
            .iter()
            .map(|epoch| epoch["epoch"].clone())
            .collect::<Vec<_>>(),
        vec![serde_json::json!(1), serde_json::json!(2)]
    );

    for (rkey, payload) in &fixture.payloads {
        let output = dir.path().join(format!("read-{rkey}.bin"));
        let read = run(
            &fixture.vault,
            &fixture.missing_signer,
            &[
                "keep",
                "read",
                "--rkey",
                rkey,
                "--output",
                output.to_str().expect("path"),
                "--keyring-file",
                keyring.to_str().expect("path"),
            ],
        );
        assert_eq!(code(&read), 0, "{}", stderr(&read));
        assert_eq!(
            fs::read(&output).expect("decrypted output"),
            fs::read(payload).expect("payload")
        );
    }

    let dry_output = dir.path().join("dry-keyring-read.bin");
    let (rkey, payload) = &fixture.payloads[0];
    let dry_read = run(
        &fixture.vault,
        &fixture.missing_signer,
        &[
            "keep",
            "read",
            "--dry-run",
            "--rkey",
            rkey,
            "--output",
            dry_output.to_str().expect("path"),
            "--keyring-file",
            keyring.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&dry_read), 0, "{}", stderr(&dry_read));
    let report: serde_json::Value =
        serde_json::from_slice(&dry_read.stdout).expect("dry read report");
    assert_eq!(report["dryRun"], true);
    assert!(!dry_output.exists(), "dry run wrote decrypted output");
    let plaintext = String::from_utf8_lossy(&fs::read(payload).expect("payload")).to_string();
    let combined = format!("{}{}", stdout(&dry_read), stderr(&dry_read));
    assert!(
        !combined.contains(plaintext.trim()),
        "dry run printed plaintext"
    );

    let mutation = run(
        &fixture.vault,
        &fixture.missing_signer,
        &[
            "keep",
            "write",
            "--payload-file",
            fixture.payloads[0].1.to_str().expect("path"),
            "--keyring-file",
            keyring.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&mutation), 1, "{}", stderr(&mutation));

    let repeat = recover_to_keyring(&fixture, &keyring);
    assert_eq!(code(&repeat), 5, "{}", stderr(&repeat));
}

fn fixture_vault_id(vault: &Path) -> serde_json::Value {
    let value: serde_json::Value =
        serde_json::from_slice(&fs::read(vault).expect("vault")).expect("vault json");
    value["vaultId"].clone()
}

#[test]
fn recovery_keyring_failures_and_tampered_history_fail_closed() {
    let dir = TestDir::new();
    let fixture = prepare_lost_signer(&dir, false);
    let keyring = dir.path().join("recovery.keyring.json");
    let recovered = recover_to_keyring(&fixture, &keyring);
    assert_eq!(code(&recovered), 0, "{}", stderr(&recovered));
    let value: serde_json::Value =
        serde_json::from_slice(&fs::read(&keyring).expect("keyring")).expect("keyring json");
    let rkey = fixture.payloads[0].0.clone();

    let read_with = |path: &Path, output: &str| {
        run(
            &fixture.vault,
            &fixture.missing_signer,
            &[
                "keep",
                "read",
                "--rkey",
                &rkey,
                "--output",
                dir.path().join(output).to_str().expect("path"),
                "--keyring-file",
                path.to_str().expect("path"),
            ],
        )
    };

    let mut wrong_vault = value.clone();
    wrong_vault["vaultId"] = serde_json::json!("22222222-2222-2222-2222-222222222222");
    let wrong_vault_path = dir.path().join("wrong-vault.keyring.json");
    write_private_json(&wrong_vault_path, &wrong_vault);
    let output = read_with(&wrong_vault_path, "wrong-vault.bin");
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(stderr(&output).contains("different vault"));

    let mut truncated = value.clone();
    truncated["epochs"] = serde_json::json!([]);
    let truncated_path = dir.path().join("truncated.keyring.json");
    write_private_json(&truncated_path, &truncated);
    let output = read_with(&truncated_path, "truncated.bin");
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(stderr(&output).contains("full epoch history"));

    let mut incomplete = value.clone();
    incomplete["epochs"][0]["epoch"] = serde_json::json!(2);
    let incomplete_path = dir.path().join("incomplete.keyring.json");
    write_private_json(&incomplete_path, &incomplete);
    let output = read_with(&incomplete_path, "incomplete.bin");
    assert_eq!(code(&output), 2, "{}", stderr(&output));

    let mut tampered = value;
    let encoded = tampered["epochs"][0]["key"]
        .as_str()
        .expect("epoch key")
        .to_string();
    let mut bytes = data_encoding::BASE64
        .decode(encoded.as_bytes())
        .expect("key base64");
    bytes[0] ^= 0x01;
    tampered["epochs"][0]["key"] = serde_json::json!(data_encoding::BASE64.encode(&bytes));
    let tampered_path = dir.path().join("tampered.keyring.json");
    write_private_json(&tampered_path, &tampered);
    let output = read_with(&tampered_path, "tampered.bin");
    assert_eq!(code(&output), 4, "{}", stderr(&output));

    let duplicate = run(
        &fixture.vault,
        &fixture.missing_signer,
        &[
            "keep",
            "recover",
            "--share-dir",
            fixture.share_dir.to_str().expect("share dir"),
            "--share-id",
            "1",
            "--share-id",
            "1",
            "--share-id",
            "2",
            "--keyring-out",
            dir.path()
                .join("duplicate.keyring.json")
                .to_str()
                .expect("path"),
        ],
    );
    assert_eq!(code(&duplicate), 2, "{}", stderr(&duplicate));

    let other = TestDir::new();
    let _ = init(&other);
    let wrong_shares = run(
        &fixture.vault,
        &fixture.missing_signer,
        &[
            "keep",
            "recover",
            "--share-dir",
            other.path().join("shares").to_str().expect("share dir"),
            "--share-id",
            "1",
            "--share-id",
            "2",
            "--share-id",
            "3",
            "--keyring-out",
            dir.path()
                .join("wrong-shares.keyring.json")
                .to_str()
                .expect("path"),
        ],
    );
    assert_eq!(code(&wrong_shares), 2, "{}", stderr(&wrong_shares));
    assert!(!dir.path().join("wrong-shares.keyring.json").exists());

    // A missing epoch link is tampered history, not a recoverable gap.
    let gap = TestDir::new();
    let gap_fixture = prepare_lost_signer(&gap, true);
    let links = gap.path().join("replica/records/dev.keytog.keepEpochLink");
    let link = fs::read_dir(&links)
        .expect("links")
        .next()
        .expect("link")
        .expect("entry")
        .path();
    fs::remove_file(link).expect("remove epoch link");
    let gap_keyring = gap.path().join("gap.keyring.json");
    let output = recover_to_keyring(&gap_fixture, &gap_keyring);
    assert_ne!(code(&output), 0, "{}", stderr(&output));
    assert!(!gap_keyring.exists());
}

#[test]
fn keep_recovery_rejects_duplicate_share_ids_in_the_directory() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let shares = dir.path().join("shares");
    let duplicate = shares.join("duplicate-share.json");
    fs::copy(shares.join("share-1.json"), &duplicate).expect("copy share");
    let mut permissions = fs::metadata(&duplicate)
        .expect("duplicate metadata")
        .permissions();
    permissions.set_mode(0o600);
    fs::set_permissions(&duplicate, permissions).expect("protect duplicate");

    let output = run(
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
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(stderr(&output).contains("duplicate recovery share ID"));
}

#[test]
fn keep_recovery_rejects_duplicate_selected_share_ids() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let shares = dir.path().join("shares");
    let output = run(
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
            "1",
            "--share-id",
            "2",
        ],
    );
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(stderr(&output).contains("duplicate --share-id"));
}

#[test]
fn keep_recovery_rejects_shares_from_a_different_set() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let other = TestDir::new();
    let _ = init(&other);
    let shares = dir.path().join("shares");
    let foreign = other.path().join("shares/share-3.json");
    let own: serde_json::Value =
        serde_json::from_slice(&fs::read(shares.join("share-3.json")).expect("own share"))
            .expect("own share json");
    let foreign_value: serde_json::Value =
        serde_json::from_slice(&fs::read(&foreign).expect("foreign share"))
            .expect("foreign share json");
    assert_ne!(own["setId"], foreign_value["setId"], "distinct splits");

    let replaced = shares.join("share-3.json");
    fs::copy(&foreign, &replaced).expect("replace share");
    let mut permissions = fs::metadata(&replaced)
        .expect("replaced metadata")
        .permissions();
    permissions.set_mode(0o600);
    fs::set_permissions(&replaced, permissions).expect("protect replaced share");

    let output = run(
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
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(stderr(&output).contains("recovery shares do not match the configured share set"));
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

#[test]
fn space_commands_bind_zone_type_and_authority_before_network() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let repository = "did:plc:abcdefghijklmnopqrstuvwx";
    let keep_ref = format!("at://{repository}/space/dev.keytog.keepSpace/self");
    let foreign_ref = "at://did:plc:otherrepository00000000/space/dev.keytog.keepSpace/self";

    let wrong_zone = run(
        &vault,
        &signer,
        &[
            "space",
            "delete",
            "--zone",
            "castle",
            "--space-ref",
            keep_ref.as_str(),
        ],
    );
    assert_eq!(code(&wrong_zone), 2, "{}", stderr(&wrong_zone));
    assert!(
        stderr(&wrong_zone).contains("space type does not match the selected zone"),
        "{}",
        stderr(&wrong_zone)
    );

    let wrong_authority = run(
        &vault,
        &signer,
        &[
            "space",
            "delete",
            "--zone",
            "keep",
            "--space-ref",
            foreign_ref,
        ],
    );
    assert_eq!(code(&wrong_authority), 2, "{}", stderr(&wrong_authority));
    assert!(
        stderr(&wrong_authority).contains("space authority does not match the vault"),
        "{}",
        stderr(&wrong_authority)
    );

    let policy_wrong_type = run(
        &vault,
        &signer,
        &[
            "space",
            "policy",
            "--zone",
            "castle",
            "--space-ref",
            keep_ref.as_str(),
            "--public-read",
        ],
    );
    assert_eq!(
        code(&policy_wrong_type),
        2,
        "{}",
        stderr(&policy_wrong_type)
    );
    assert!(
        stderr(&policy_wrong_type).contains("space type does not match the selected zone"),
        "{}",
        stderr(&policy_wrong_type)
    );

    let keep_members = run(
        &vault,
        &signer,
        &[
            "space",
            "create",
            "--zone",
            "keep",
            "--space-type",
            "dev.keytog.keepSpace",
            "--members",
            "did:plc:memberdid0000000000000",
        ],
    );
    assert_eq!(code(&keep_members), 2, "{}", stderr(&keep_members));
    assert!(
        stderr(&keep_members).contains("personalspace has no member list"),
        "{}",
        stderr(&keep_members)
    );

    let invalid_member = run(
        &vault,
        &signer,
        &[
            "space",
            "create",
            "--zone",
            "castle",
            "--space-type",
            "dev.keytog.castleSpace",
            "--members",
            "not-a-did",
        ],
    );
    assert_eq!(code(&invalid_member), 2, "{}", stderr(&invalid_member));
    assert!(
        !stderr(&invalid_member).contains("access token"),
        "{}",
        stderr(&invalid_member)
    );

    let create_wrong_type = run(
        &vault,
        &signer,
        &[
            "space",
            "create",
            "--zone",
            "keep",
            "--space-type",
            "dev.keytog.keepSpace",
            "--space-ref",
            &format!("at://{repository}/space/dev.keytog.castleSpace/self"),
        ],
    );
    assert_eq!(
        code(&create_wrong_type),
        2,
        "{}",
        stderr(&create_wrong_type)
    );
    assert!(
        stderr(&create_wrong_type).contains("space type does not match the selected zone"),
        "{}",
        stderr(&create_wrong_type)
    );

    let valid_ref = run(
        &vault,
        &signer,
        &[
            "space",
            "create",
            "--zone",
            "keep",
            "--space-type",
            "dev.keytog.keepSpace",
            "--space-ref",
            keep_ref.as_str(),
        ],
    );
    assert_eq!(code(&valid_ref), 1, "{}", stderr(&valid_ref));
    assert!(
        stderr(&valid_ref).contains("access token"),
        "{}",
        stderr(&valid_ref)
    );
}

#[test]
fn keep_resplit_rotates_recovery_and_writes_a_new_generation() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let shares = dir.path().join("shares");
    let vault_before: serde_json::Value =
        serde_json::from_slice(&fs::read(&vault).expect("vault")).expect("json");
    let old_pk = vault_before["pkRecovery"]
        .as_str()
        .expect("old pk")
        .to_string();

    // A lost-share re-split needs only a threshold subset of the old set.
    for id in [4, 5] {
        fs::remove_file(shares.join(format!("share-{id}.json"))).expect("remove share");
    }

    let resplit = run(
        &vault,
        &signer,
        &[
            "keep",
            "resplit",
            "--share-dir",
            shares.to_str().expect("path"),
            "--holder",
            "alice",
            "--holder",
            "bob",
            "--holder",
            "carol",
            "--holder",
            "dave",
            "--holder",
            "erin",
            "--confirm",
            "resplit keep recovery",
        ],
    );
    assert_eq!(code(&resplit), 0, "{}", stderr(&resplit));
    assert!(!stdout(&resplit).contains("\"share\":"));
    let report: serde_json::Value = serde_json::from_str(&stdout(&resplit)).expect("report json");
    assert_eq!(report["epoch"], 2);
    assert_eq!(report["headSeq"], 2);
    assert_eq!(report["threshold"], 3);
    assert_eq!(report["count"], 5);
    assert_eq!(report["holders"][0]["holder"], "alice");
    assert_eq!(report["holders"][4]["holder"], "erin");
    let new_pk = report["pkRecoveryCid"]
        .as_str()
        .expect("fingerprint")
        .to_string();
    assert!(report.get("pkRecovery").is_none());
    assert!(
        report["pkRecoveryCid"]
            .as_str()
            .is_some_and(|cid| !cid.is_empty())
    );
    let generation = PathBuf::from(report["shareDirectory"].as_str().expect("share generation"));
    assert!(generation.is_dir());
    for id in 1..=5 {
        let file = generation.join(format!("share-{id}.json"));
        assert!(file.is_file(), "share {id}");
        let mode = fs::metadata(&file)
            .expect("share metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "share {id} must be owner-only");
    }
    let generation_mode = fs::metadata(&generation)
        .expect("generation metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(generation_mode, 0o700);
    for id in 1..=3 {
        // The original generation is never overwritten.
        assert!(shares.join(format!("share-{id}.json")).is_file());
    }
    let vault_mode = fs::metadata(&vault)
        .expect("vault metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(vault_mode, 0o600);

    let vault_after: serde_json::Value =
        serde_json::from_slice(&fs::read(&vault).expect("vault")).expect("json");
    assert_ne!(vault_after["pkRecovery"], old_pk);
    let stored_pk = vault_after["pkRecovery"].as_str().expect("stored pk");
    let stored_bytes = data_encoding::BASE64
        .decode(stored_pk.as_bytes())
        .expect("pk base64");
    assert_eq!(
        atproto_dasl::compute_raw_cid(&stored_bytes).to_string(),
        new_pk
    );
    assert_eq!(vault_after["recoveryThreshold"], 3);
    assert_eq!(vault_after["recoveryShareCount"], 5);
    assert_eq!(vault_after["recoveryHolders"][0], "alice");

    let verify = run(&vault, &signer, &["keep", "verify"]);
    assert_eq!(code(&verify), 0, "{}", stderr(&verify));
    let verify_report: serde_json::Value =
        serde_json::from_str(&stdout(&verify)).expect("verify json");
    assert_eq!(verify_report["epoch"], 2);
    assert_eq!(verify_report["rollbackChecked"], true);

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
            "--share-id",
            "3",
        ],
    );
    assert_eq!(code(&recover), 0, "{}", stderr(&recover));
    assert!(stdout(&recover).contains("\"epochsRecovered\": 2"));

    // The superseded share set is rejected before key combination.
    let old_recover = run(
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
    assert_eq!(code(&old_recover), 2, "{}", stderr(&old_recover));
    assert!(stderr(&old_recover).contains("recovery shares do not match the configured share set"));
}

#[test]
fn keep_resplit_refuses_unchecked_state() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let shares = dir.path().join("shares");
    // An unchecked head cannot be re-split.
    fs::remove_file(dir.path().join("replica/keep.head.jsonl")).expect("remove head log");
    let resplit = run(
        &vault,
        &signer,
        &[
            "keep",
            "resplit",
            "--share-dir",
            shares.to_str().expect("path"),
            "--confirm",
            "resplit keep recovery",
        ],
    );
    assert_eq!(code(&resplit), 2, "{}", stderr(&resplit));
    let verify = run(&vault, &signer, &["keep", "verify"]);
    assert_eq!(code(&verify), 0, "{}", stderr(&verify));
    assert!(stdout(&verify).contains("\"epoch\": 1"));
}

#[test]
fn keep_resplit_requires_the_typed_phrase() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let shares = dir.path().join("shares");
    let before = snapshot(dir.path());

    let missing = run(
        &vault,
        &signer,
        &[
            "keep",
            "resplit",
            "--share-dir",
            shares.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&missing), 1, "{}", stderr(&missing));
    assert!(stderr(&missing).contains("resplit keep recovery"));

    let wrong = run(
        &vault,
        &signer,
        &[
            "keep",
            "resplit",
            "--share-dir",
            shares.to_str().expect("path"),
            "--confirm",
            "rotate keep epoch",
        ],
    );
    assert_eq!(code(&wrong), 1, "{}", stderr(&wrong));
    assert_eq!(snapshot(dir.path()), before, "refusal must change nothing");

    let accepted = run(
        &vault,
        &signer,
        &[
            "keep",
            "resplit",
            "--share-dir",
            shares.to_str().expect("path"),
            "--confirm",
            "resplit keep recovery",
        ],
    );
    assert_eq!(code(&accepted), 0, "{}", stderr(&accepted));
    assert!(snapshot(dir.path()) != before);
}

#[test]
fn keep_resplit_works_when_every_old_share_is_lost() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let shares = dir.path().join("shares");
    let vault_before: serde_json::Value =
        serde_json::from_slice(&fs::read(&vault).expect("vault")).expect("json");
    let old_pk = vault_before["pkRecovery"]
        .as_str()
        .expect("old pk")
        .to_string();

    // The lost-share runbook: no old shares survive. The directory only holds
    // an unrelated file, and the principal device still holds the epoch key.
    for entry in fs::read_dir(&shares).expect("shares") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|extension| extension.to_str()) == Some("json") {
            fs::remove_file(path).expect("remove share");
        }
    }
    fs::write(shares.join("README.txt"), b"old shares lost").expect("note");

    let resplit = run(
        &vault,
        &signer,
        &[
            "keep",
            "resplit",
            "--share-dir",
            shares.to_str().expect("path"),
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
    let report: serde_json::Value = serde_json::from_str(&stdout(&resplit)).expect("report json");
    assert_eq!(report["epoch"], 2);
    assert_eq!(report["threshold"], 2);
    assert_eq!(report["count"], 3);
    let generation = PathBuf::from(report["shareDirectory"].as_str().expect("share generation"));
    for id in 1..=3 {
        let file = generation.join(format!("share-{id}.json"));
        assert!(file.is_file(), "share {id}");
        let mode = fs::metadata(&file)
            .expect("share metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    // The unrelated file is left alone.
    assert_eq!(
        fs::read(shares.join("README.txt")).expect("note"),
        b"old shares lost"
    );

    let vault_after: serde_json::Value =
        serde_json::from_slice(&fs::read(&vault).expect("vault")).expect("json");
    assert_ne!(vault_after["pkRecovery"], old_pk);
    assert_eq!(vault_after["recoveryThreshold"], 2);
    assert_eq!(vault_after["recoveryShareCount"], 3);

    let verify = run(&vault, &signer, &["keep", "verify"]);
    assert_eq!(code(&verify), 0, "{}", stderr(&verify));
    let verify_report: serde_json::Value =
        serde_json::from_str(&stdout(&verify)).expect("verify json");
    assert_eq!(verify_report["epoch"], 2);
    assert_eq!(verify_report["rollbackChecked"], true);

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
    assert!(stdout(&recover).contains("\"epochsRecovered\": 2"));
}

#[test]
fn keep_resplit_dry_run_writes_nothing() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let shares = dir.path().join("shares");
    let before = snapshot(dir.path());
    let output = keytog()
        .arg("--dry-run")
        .arg("--vault")
        .arg(&vault)
        .arg("--signer-file")
        .arg(&signer)
        .args(["keep", "resplit", "--share-dir"])
        .arg(&shares)
        .args(["--confirm", "resplit keep recovery"])
        .output()
        .expect("run");
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stdout(&output).contains("\"dryRun\": true"));
    assert!(stdout(&output).contains("\"shareDirectory\": null"));
    let after = snapshot(dir.path());
    assert_eq!(before, after);
}

#[test]
fn town_checkpoint_verifies_history_and_reports_baseline() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);

    let first = run(&vault, &signer, &["vault", "checkpoint", "--zone", "town"]);
    assert_eq!(code(&first), 0, "{}", stderr(&first));
    let first_report: serde_json::Value =
        serde_json::from_str(&stdout(&first)).expect("checkpoint report");
    assert_eq!(first_report["rollbackChecked"], false);

    let payload = dir.path().join("payload.json");
    fs::write(
        &payload,
        br#"{"$type":"dev.keytog.note","text":"checkpoint"}"#,
    )
    .expect("payload");
    let publish = run(
        &vault,
        &signer,
        &[
            "town",
            "publish",
            "--zone",
            "town",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&publish), 0, "{}", stderr(&publish));

    let second = run(&vault, &signer, &["vault", "checkpoint", "--zone", "town"]);
    assert_eq!(code(&second), 0, "{}", stderr(&second));
    let second_report: serde_json::Value =
        serde_json::from_str(&stdout(&second)).expect("checkpoint report");
    assert_eq!(second_report["rollbackChecked"], true);

    // A missing history entry must fail preflight; `read_state` alone would
    // happily sign this truncated head.
    let entries = dir
        .path()
        .join("replica")
        .join("records")
        .join("dev.keytog.entry");
    let newest = fs::read_dir(&entries)
        .expect("entries")
        .map(|entry| entry.expect("entry").path())
        .max()
        .expect("entry");
    fs::remove_file(newest).expect("remove newest entry");
    let anchors = dir.path().join("replica").join("anchors.jsonl");
    let before = fs::read(&anchors).expect("anchors");
    let broken = run(&vault, &signer, &["vault", "checkpoint", "--zone", "town"]);
    assert_ne!(code(&broken), 0, "{}", stderr(&broken));
    assert_eq!(fs::read(&anchors).expect("anchors"), before);
}

#[test]
fn backup_evidence_includes_a_sample_for_a_populated_keep_zone() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let payload = dir.path().join("payload.json");
    write_private_payload(
        &payload,
        br#"{"$type":"dev.keytog.note","text":"evidence"}"#,
    );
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

    let evidence = dir.path().join("evidence.json");
    let created = run(
        &vault,
        &signer,
        &[
            "backup",
            "create",
            "--dest",
            dir.path().join("backup").to_str().expect("path"),
            "--manifest",
            dir.path().join("manifest.json").to_str().expect("path"),
            "--evidence",
            evidence.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&created), 0, "{}", stderr(&created));
    let evidence: serde_json::Value =
        serde_json::from_slice(&fs::read(&evidence).expect("evidence")).expect("evidence json");
    assert!(
        !evidence["keep"]
            .as_array()
            .expect("keep samples")
            .is_empty()
    );
}

#[test]
fn backup_evidence_is_generation_bound_hmac_without_content_digests() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let payload = dir.path().join("payload.json");
    write_private_payload(
        &payload,
        br#"{"$type":"dev.keytog.note","text":"bound evidence"}"#,
    );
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

    let manifest = dir.path().join("manifest.json");
    let evidence = dir.path().join("evidence.json");
    backup_create_with_evidence(
        &vault,
        &signer,
        &dir.path().join("backup"),
        &manifest,
        &evidence,
    );

    let text = fs::read_to_string(&evidence).expect("evidence text");
    assert!(!text.contains("sha256"), "{text}");
    let value: serde_json::Value = serde_json::from_str(&text).expect("evidence json");
    let vault_config: serde_json::Value =
        serde_json::from_slice(&fs::read(&vault).expect("vault")).expect("vault json");
    assert_eq!(value["version"], 2);
    assert_eq!(value["vaultId"], vault_config["vaultId"]);
    let manifest_cid =
        atproto_dasl::compute_raw_cid(&fs::read(&manifest).expect("manifest")).to_string();
    assert_eq!(value["manifestCid"], manifest_cid);
    let samples = value["keep"].as_array().expect("keep samples");
    assert!(!samples.is_empty());
    for sample in samples {
        assert!(sample.get("sha256").is_none());
        let hmac = sample["hmacSha256"].as_str().expect("sample hmac");
        assert_eq!(
            data_encoding::BASE64
                .decode(hmac.as_bytes())
                .expect("hmac base64")
                .len(),
            32
        );
    }
}

#[test]
fn restore_rejects_stale_unbound_or_tampered_evidence() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let payload = dir.path().join("payload.json");
    write_private_payload(
        &payload,
        br#"{"$type":"dev.keytog.note","text":"bound restore"}"#,
    );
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

    let manifest = dir.path().join("manifest.json");
    let evidence = dir.path().join("evidence.json");
    backup_create_with_evidence(
        &vault,
        &signer,
        &dir.path().join("backup"),
        &manifest,
        &evidence,
    );
    let value: serde_json::Value =
        serde_json::from_slice(&fs::read(&evidence).expect("evidence")).expect("evidence json");

    let v1 = dir.path().join("v1-evidence.json");
    write_private_json(
        &v1,
        &serde_json::json!({"version": 1, "castle": [], "keep": []}),
    );

    let mut wrong_vault = value.clone();
    wrong_vault["vaultId"] = serde_json::json!("22222222-2222-2222-2222-222222222222");
    let wrong_vault_path = dir.path().join("wrong-vault-evidence.json");
    write_private_json(&wrong_vault_path, &wrong_vault);

    let mut wrong_generation = value.clone();
    wrong_generation["manifestCid"] =
        serde_json::json!(atproto_dasl::compute_raw_cid(b"another generation").to_string());
    let wrong_generation_path = dir.path().join("wrong-generation-evidence.json");
    write_private_json(&wrong_generation_path, &wrong_generation);

    let mut tampered = value;
    let hmac = tampered["keep"][0]["hmacSha256"]
        .as_str()
        .expect("sample hmac")
        .to_string();
    let mut bytes = data_encoding::BASE64
        .decode(hmac.as_bytes())
        .expect("hmac base64");
    bytes[0] ^= 0x01;
    tampered["keep"][0]["hmacSha256"] = serde_json::json!(data_encoding::BASE64.encode(&bytes));
    let tampered_path = dir.path().join("tampered-evidence.json");
    write_private_json(&tampered_path, &tampered);

    let cases = [
        (v1, "restore-v1", 2, "unsupported sample evidence version 1"),
        (
            wrong_vault_path,
            "restore-wrong-vault",
            2,
            "bound to a different vault",
        ),
        (
            wrong_generation_path,
            "restore-wrong-generation",
            2,
            "bound to a different backup generation",
        ),
        (
            tampered_path,
            "restore-tampered",
            4,
            "sample digest mismatch",
        ),
    ];
    for (evidence, dest, expected_code, expected_error) in cases {
        let output = run(
            &vault,
            &signer,
            &[
                "restore",
                "drill",
                "--manifest",
                manifest.to_str().expect("path"),
                "--source",
                dir.path().join("backup").to_str().expect("path"),
                "--dest",
                dir.path().join(dest).to_str().expect("path"),
                "--evidence",
                evidence.to_str().expect("path"),
                "--confirm",
                &format!("drill {}", manifest.display()),
            ],
        );
        assert_eq!(code(&output), expected_code, "{dest}: {}", stderr(&output));
        assert!(
            stderr(&output).contains(expected_error),
            "{dest}: {}",
            stderr(&output)
        );
    }
    assert!(
        !dir.path().join("restore-tampered").exists(),
        "late sample failure left a partial generation"
    );
    assert!(staging_entries(dir.path()).is_empty());
    let retry = run(
        &vault,
        &signer,
        &[
            "restore",
            "drill",
            "--manifest",
            manifest.to_str().expect("path"),
            "--source",
            dir.path().join("backup").to_str().expect("path"),
            "--dest",
            dir.path().join("restore-tampered").to_str().expect("path"),
            "--evidence",
            evidence.to_str().expect("path"),
            "--confirm",
            &format!("drill {}", manifest.display()),
        ],
    );
    assert_eq!(code(&retry), 0, "{}", stderr(&retry));
}

#[test]
fn restore_requires_sample_evidence_for_a_populated_keep_zone() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let payload = dir.path().join("payload.json");
    write_private_payload(&payload, br#"{"$type":"dev.keytog.note","text":"restore"}"#);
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

    let manifest = dir.path().join("manifest.json");
    backup_create(&vault, &signer, &dir.path().join("backup"), &manifest);

    let vault_config: serde_json::Value =
        serde_json::from_slice(&fs::read(&vault).expect("vault")).expect("vault json");
    let manifest_cid =
        atproto_dasl::compute_raw_cid(&fs::read(&manifest).expect("manifest")).to_string();
    let empty_evidence = dir.path().join("empty-evidence.json");
    write_private_json(
        &empty_evidence,
        &serde_json::json!({
            "version": 2,
            "vaultId": vault_config["vaultId"],
            "manifestCid": manifest_cid,
            "castle": [],
            "keep": [],
        }),
    );
    let dest = dir.path().join("restore");
    let restored = run(
        &vault,
        &signer,
        &[
            "restore",
            "--manifest",
            manifest.to_str().expect("path"),
            "--dest",
            dest.to_str().expect("path"),
            "--evidence",
            empty_evidence.to_str().expect("path"),
            "--confirm",
            &format!("restore {}", manifest.display()),
        ],
    );
    assert_eq!(code(&restored), 2, "{}", stderr(&restored));
    assert!(
        stderr(&restored).contains("Keep restore requires an independent sample"),
        "{}",
        stderr(&restored)
    );
}

#[test]
fn vault_init_publishes_secrets_before_replica_records() {
    let dir = TestDir::new();
    let vault = dir.path().join("vault.json");
    let signer = dir.path().join("signer.json");
    let shares = dir.path().join("shares");
    let blocker = dir.path().join("replica-file");
    fs::write(&blocker, b"not a directory").expect("replica blocker");

    let output = keytog()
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
            "https://example.invalid",
            "--replica-path",
        ])
        .arg(&blocker)
        .arg("--share-dir")
        .arg(&shares)
        .args([
            "--holder",
            "a",
            "--holder",
            "b",
            "--holder",
            "c",
            "--holder",
            "d",
            "--holder",
            "e",
            "--allow-placeholder-namespace",
            "--storage",
            "public",
        ])
        .output()
        .expect("run init");

    assert_ne!(code(&output), 0, "{}", stderr(&output));
    assert!(
        !vault.exists(),
        "an interrupted init must publish no config"
    );
    assert!(
        signer.is_file(),
        "signer must be durable before replica records"
    );
    let signer_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&signer).expect("signer")).expect("signer json");
    assert_eq!(signer_json["version"], 2);
    assert!(
        signer_json.get("takSeed").is_none(),
        "v2 signer must not carry the Town authority seed"
    );
    let authority = authority_path(&signer);
    assert!(
        authority.is_file(),
        "authority file must be durable before replica records"
    );
    let authority_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&authority).expect("authority")).expect("authority json");
    assert_eq!(authority_json["version"], 1);
    assert!(
        authority_json["takSeed"]
            .as_str()
            .is_some_and(|seed| !seed.is_empty())
    );
    let mode = fs::metadata(&authority)
        .expect("authority metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "authority file must be owner-only");
    assert!(
        stderr(&output).contains("offline"),
        "init must warn that the authority file belongs offline"
    );
    let share_count = fs::read_dir(&shares)
        .expect("shares")
        .filter_map(Result::ok)
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
        .count();
    assert_eq!(share_count, 5);
}

#[test]
fn vault_init_publishes_config_last() {
    let dir = TestDir::new();
    let vault = dir.path().join("missing").join("vault.json");
    let signer = dir.path().join("signer.json");
    let shares = dir.path().join("shares");
    let replica = dir.path().join("replica");

    let output = keytog()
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
            "https://example.invalid",
            "--replica-path",
        ])
        .arg(&replica)
        .arg("--share-dir")
        .arg(&shares)
        .args([
            "--holder",
            "a",
            "--holder",
            "b",
            "--holder",
            "c",
            "--holder",
            "d",
            "--holder",
            "e",
            "--allow-placeholder-namespace",
            "--storage",
            "public",
        ])
        .output()
        .expect("run init");

    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert!(!vault.exists());
    assert!(signer.is_file());
    assert!(shares.is_dir());
    assert!(replica.join("replica.json").is_file());
}

#[test]
fn vault_init_reports_the_default_authority_path() {
    let dir = TestDir::new();
    let (_, signer, mut command) = init_command(&dir, "https://example.invalid");
    let output = command
        .args(["--allow-placeholder-namespace", "--storage", "public"])
        .output()
        .expect("run init");
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("init report");
    let authority = authority_path(&signer);
    assert_eq!(
        report["authorityFile"].as_str(),
        Some(authority.to_str().expect("authority path"))
    );
    assert!(authority.is_file());
    assert!(stderr(&output).contains("offline"));
}

#[test]
fn routine_operations_do_not_need_the_authority_file() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let authority = authority_path(&signer);
    fs::remove_file(&authority).expect("remove authority file");

    let payload = dir.path().join("routine-payload.json");
    write_private_payload(&payload, br#"{"$type":"dev.keytog.note","text":"routine"}"#);

    let keep_write = run(
        &vault,
        &signer,
        &[
            "keep",
            "write",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&keep_write), 0, "{}", stderr(&keep_write));
    let keep_report: serde_json::Value =
        serde_json::from_str(&stdout(&keep_write)).expect("keep report");
    let keep_rkey = keep_report["itemRkey"].as_str().expect("keep rkey");
    let keep_output = dir.path().join("routine-keep-output.json");
    let keep_read = run(
        &vault,
        &signer,
        &[
            "keep",
            "read",
            "--rkey",
            keep_rkey,
            "--output",
            keep_output.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&keep_read), 0, "{}", stderr(&keep_read));
    assert_eq!(
        fs::read(&keep_output).expect("keep output"),
        fs::read(&payload).expect("payload")
    );

    let castle_write = run(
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
    assert_eq!(code(&castle_write), 0, "{}", stderr(&castle_write));
    let castle_report: serde_json::Value =
        serde_json::from_str(&stdout(&castle_write)).expect("castle report");
    let castle_rkey = castle_report["itemRkey"].as_str().expect("castle rkey");
    let castle_output = dir.path().join("routine-castle-output.json");
    let castle_read = run(
        &vault,
        &signer,
        &[
            "castle",
            "read",
            "--rkey",
            castle_rkey,
            "--output",
            castle_output.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&castle_read), 0, "{}", stderr(&castle_read));
    assert_eq!(
        fs::read(&castle_output).expect("castle output"),
        fs::read(&payload).expect("payload")
    );

    for args in [
        &["keep", "verify"][..],
        &["castle", "verify"][..],
        &["vault", "checkpoint", "--zone", "keep"][..],
        &["vault", "checkpoint", "--zone", "castle"][..],
        &["doctor"][..],
        &["status"][..],
    ] {
        let output = run(&vault, &signer, args);
        assert_eq!(code(&output), 0, "{}: {}", args[0], stderr(&output));
    }

    let town = run(
        &vault,
        &signer,
        &[
            "town",
            "publish",
            "--zone",
            "town",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&town), 0, "{}", stderr(&town));

    let backup = dir.path().join("routine-backup");
    let manifest = dir.path().join("routine-manifest.json");
    let backup_output = run(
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
    assert_eq!(code(&backup_output), 0, "{}", stderr(&backup_output));
    assert!(!authority.exists());
}

#[test]
fn tak_operations_require_the_authority_file() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let authority = authority_path(&signer);
    let authority_bytes = fs::read(&authority).expect("authority bytes");
    fs::remove_file(&authority).expect("remove authority file");

    let missing = run(
        &vault,
        &signer,
        &["castle", "rotate", "--confirm", "rotate castle epoch"],
    );
    assert_eq!(code(&missing), 2, "{}", stderr(&missing));
    assert!(
        stderr(&missing).contains("authority"),
        "missing authority must be a config error: {}",
        stderr(&missing)
    );
    let missing_checkpoint = run(&vault, &signer, &["vault", "checkpoint", "--zone", "town"]);
    assert_eq!(
        code(&missing_checkpoint),
        2,
        "{}",
        stderr(&missing_checkpoint)
    );
    let missing_backup = run(
        &vault,
        &signer,
        &[
            "backup",
            "create",
            "--dest",
            dir.path()
                .join("missing-authority-backup")
                .to_str()
                .expect("path"),
            "--manifest",
            dir.path()
                .join("missing-authority-manifest.json")
                .to_str()
                .expect("path"),
            "--evidence",
            dir.path()
                .join("missing-authority-evidence.json")
                .to_str()
                .expect("path"),
        ],
    );
    assert_eq!(code(&missing_backup), 2, "{}", stderr(&missing_backup));

    let mut restored = fs::File::create(&authority).expect("restore authority");
    use std::io::Write;
    restored
        .write_all(&authority_bytes)
        .expect("write authority");
    drop(restored);
    fs::set_permissions(&authority, fs::Permissions::from_mode(0o600)).expect("chmod");
    let rotate = run(
        &vault,
        &signer,
        &["castle", "rotate", "--confirm", "rotate castle epoch"],
    );
    assert_eq!(code(&rotate), 0, "{}", stderr(&rotate));

    let checkpoint = run(&vault, &signer, &["vault", "checkpoint", "--zone", "town"]);
    assert_eq!(code(&checkpoint), 0, "{}", stderr(&checkpoint));

    let backup = dir.path().join("authority-backup");
    let manifest = dir.path().join("authority-manifest.json");
    let evidence = dir.path().join("authority-evidence.json");
    let backup_output = run(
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
    assert_eq!(code(&backup_output), 0, "{}", stderr(&backup_output));
}

#[test]
fn mismatched_unsafe_and_malformed_authority_files_fail_closed() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let authority = authority_path(&signer);
    let original = fs::read(&authority).expect("authority");
    let original_value: serde_json::Value =
        serde_json::from_slice(&original).expect("authority json");
    let original_seed = original_value["takSeed"]
        .as_str()
        .expect("seed")
        .to_string();

    let wrong_seed = data_encoding::BASE64.encode(&[0x5A; 32]);
    write_private_json(&authority, &json!({"version": 1, "takSeed": wrong_seed}));
    let mismatch = run(
        &vault,
        &signer,
        &["castle", "rotate", "--confirm", "rotate castle epoch"],
    );
    assert_eq!(code(&mismatch), 2, "{}", stderr(&mismatch));
    assert!(
        stderr(&mismatch).contains("authority"),
        "{}",
        stderr(&mismatch)
    );
    assert!(!stderr(&mismatch).contains(&wrong_seed));
    assert!(!stderr(&mismatch).contains(&original_seed));

    fs::write(&authority, b"{not-json").expect("malformed authority");
    fs::set_permissions(&authority, fs::Permissions::from_mode(0o600)).expect("chmod");
    let malformed = run(
        &vault,
        &signer,
        &["castle", "rotate", "--confirm", "rotate castle epoch"],
    );
    assert_eq!(code(&malformed), 2, "{}", stderr(&malformed));

    fs::write(&authority, &original).expect("restore authority");
    fs::set_permissions(&authority, fs::Permissions::from_mode(0o644)).expect("chmod");
    let insecure = run(
        &vault,
        &signer,
        &["castle", "rotate", "--confirm", "rotate castle epoch"],
    );
    assert_eq!(code(&insecure), 2, "{}", stderr(&insecure));

    let target = dir.path().join("authority-target.json");
    fs::write(&target, &original).expect("target authority");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).expect("chmod target");
    fs::remove_file(&authority).expect("remove authority");
    std::os::unix::fs::symlink(&target, &authority).expect("authority symlink");
    let linked = run(
        &vault,
        &signer,
        &["castle", "rotate", "--confirm", "rotate castle epoch"],
    );
    assert_eq!(code(&linked), 2, "{}", stderr(&linked));

    fs::remove_file(&authority).expect("remove symlink");
    fs::write(&authority, &original).expect("restore authority");
    fs::set_permissions(&authority, fs::Permissions::from_mode(0o600)).expect("chmod");
    let restored = run(
        &vault,
        &signer,
        &["castle", "rotate", "--confirm", "rotate castle epoch"],
    );
    assert_eq!(code(&restored), 0, "{}", stderr(&restored));
}

#[test]
fn v1_signer_tak_seed_is_a_legacy_fallback_only() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let authority = authority_path(&signer);
    let authority_value: serde_json::Value =
        serde_json::from_slice(&fs::read(&authority).expect("authority")).expect("authority json");
    let tak_seed = authority_value["takSeed"].as_str().expect("tak seed");

    let mut signer_value: serde_json::Value =
        serde_json::from_slice(&fs::read(&signer).expect("signer")).expect("signer json");
    signer_value["version"] = json!(1);
    signer_value["takSeed"] = json!(tak_seed);
    write_private_json(&signer, &signer_value);
    fs::remove_file(&authority).expect("remove authority file");

    let rotate = run(
        &vault,
        &signer,
        &["castle", "rotate", "--confirm", "rotate castle epoch"],
    );
    assert_eq!(code(&rotate), 0, "{}", stderr(&rotate));
    assert!(
        stderr(&rotate).contains("legacy"),
        "v1 fallback must warn: {}",
        stderr(&rotate)
    );

    let backup = dir.path().join("legacy-backup");
    let manifest = dir.path().join("legacy-manifest.json");
    let evidence = dir.path().join("legacy-evidence.json");
    let backup_output = run(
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
    assert_eq!(code(&backup_output), 0, "{}", stderr(&backup_output));
    assert!(stderr(&backup_output).contains("legacy"));
}

#[test]
fn v2_signer_with_a_colocated_tak_seed_is_rejected() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let authority = authority_path(&signer);
    let authority_value: serde_json::Value =
        serde_json::from_slice(&fs::read(&authority).expect("authority")).expect("authority json");
    let tak_seed = authority_value["takSeed"].as_str().expect("tak seed");
    let mut signer_value: serde_json::Value =
        serde_json::from_slice(&fs::read(&signer).expect("signer")).expect("signer json");
    signer_value["takSeed"] = json!(tak_seed);
    write_private_json(&signer, &signer_value);
    fs::remove_file(&authority).expect("remove authority");

    let rotate = run(
        &vault,
        &signer,
        &["castle", "rotate", "--confirm", "rotate castle epoch"],
    );
    assert_eq!(code(&rotate), 2, "{}", stderr(&rotate));
    assert!(
        stderr(&rotate).contains("must not contain a TAK seed"),
        "{}",
        stderr(&rotate)
    );
}

#[test]
fn authority_out_and_authority_file_override_the_default_path() {
    let dir = TestDir::new();
    let custom = dir.path().join("offline-authority.json");
    let (vault, signer, mut command) = init_command(&dir, "https://example.invalid");
    command.arg("--authority-out").arg(&custom).args([
        "--allow-placeholder-namespace",
        "--storage",
        "public",
    ]);
    let output = command.output().expect("run init");
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("init report");
    assert_eq!(
        report["authorityFile"].as_str(),
        Some(custom.to_str().expect("custom authority"))
    );
    assert!(custom.is_file());
    assert!(!authority_path(&signer).exists());

    let missing_default = run(
        &vault,
        &signer,
        &["castle", "rotate", "--confirm", "rotate castle epoch"],
    );
    assert_eq!(code(&missing_default), 2, "{}", stderr(&missing_default));

    let rotate = run_with_authority(
        &vault,
        &signer,
        &custom,
        &["castle", "rotate", "--confirm", "rotate castle epoch"],
    );
    assert_eq!(code(&rotate), 0, "{}", stderr(&rotate));

    let checkpoint = run_with_authority(
        &vault,
        &signer,
        &custom,
        &["vault", "checkpoint", "--zone", "town"],
    );
    assert_eq!(code(&checkpoint), 0, "{}", stderr(&checkpoint));

    let backup = dir.path().join("override-backup");
    let manifest = dir.path().join("override-manifest.json");
    let evidence = dir.path().join("override-evidence.json");
    let backup_output = run_with_authority(
        &vault,
        &signer,
        &custom,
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
    assert_eq!(code(&backup_output), 0, "{}", stderr(&backup_output));

    let payload = dir.path().join("override-payload.json");
    write_private_payload(
        &payload,
        br#"{"$type":"dev.keytog.note","text":"override"}"#,
    );
    let routine = run(
        &vault,
        &signer,
        &[
            "keep",
            "write",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&routine), 0, "{}", stderr(&routine));
}

#[test]
fn town_checkpoint_dry_run_does_not_require_the_authority_file() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let authority = authority_path(&signer);
    let authority_bytes = fs::read(&authority).expect("authority bytes");
    fs::remove_file(&authority).expect("remove authority");

    let dry_run = keytog()
        .arg("--dry-run")
        .arg("--vault")
        .arg(&vault)
        .arg("--signer-file")
        .arg(&signer)
        .args(["vault", "checkpoint", "--zone", "town"])
        .output()
        .expect("dry-run checkpoint");
    assert_eq!(code(&dry_run), 0, "{}", stderr(&dry_run));

    let real = run(&vault, &signer, &["vault", "checkpoint", "--zone", "town"]);
    assert_eq!(code(&real), 2, "{}", stderr(&real));

    fs::write(&authority, authority_bytes).expect("restore authority");
    fs::set_permissions(&authority, fs::Permissions::from_mode(0o600)).expect("chmod");
    let real = run(&vault, &signer, &["vault", "checkpoint", "--zone", "town"]);
    assert_eq!(code(&real), 0, "{}", stderr(&real));
}

#[test]
fn recipient_only_write_preflights_dek_output_before_committing() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let signer_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&signer).expect("signer")).expect("json");
    let member = signer_json["castleMemberId"]
        .as_str()
        .expect("member")
        .to_string();
    let payload = dir.path().join("payload.json");
    write_private_payload(
        &payload,
        br#"{"$type":"dev.keytog.note","text":"recipient"}"#,
    );
    let dek = dir.path().join("dek");
    fs::write(&dek, b"existing").expect("existing dek");
    fs::set_permissions(&dek, fs::Permissions::from_mode(0o600)).expect("chmod");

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
    assert_eq!(code(&write), 5, "{}", stderr(&write));
    assert_eq!(fs::read(&dek).expect("dek"), b"existing");

    let list = run(&vault, &signer, &["castle", "list"]);
    let listed: serde_json::Value = serde_json::from_str(&stdout(&list)).expect("json");
    assert!(
        listed["items"].as_array().expect("items").is_empty(),
        "a preflight failure must not commit the item"
    );
}

#[test]
fn vault_enroll_generates_a_public_device_request() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let signer_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&signer).expect("signer")).expect("signer json");
    let member = signer_json["castleMemberId"]
        .as_str()
        .expect("castle member")
        .to_string();
    let verify = run(&vault, &signer, &["castle", "verify"]);
    assert_eq!(code(&verify), 0, "{}", stderr(&verify));
    let head: serde_json::Value = serde_json::from_slice(&verify.stdout).expect("head report");
    let head_cid = head["headCid"].as_str().expect("head cid").to_string();
    let head_seq = head["headSeq"].as_u64().expect("head seq").to_string();
    let device = keytog_core::castle::CastleId::generate()
        .expect("device id")
        .to_text();
    let second_signer = dir.path().join("second-signer.json");
    let request = dir.path().join("castle-enroll.json");

    let output = keytog()
        .arg("--vault")
        .arg(&vault)
        .arg("--signer-file")
        .arg(&second_signer)
        .args(["vault", "enroll", "--zone", "castle", "--member", &member])
        .args(["--device", &device, "--head-cid", &head_cid])
        .args(["--head-seq", &head_seq, "--request-out"])
        .arg(&request)
        .output()
        .expect("run enroll");
    assert_eq!(code(&output), 0, "{}", stderr(&output));

    let new_signer: serde_json::Value =
        serde_json::from_slice(&fs::read(&second_signer).expect("second signer"))
            .expect("second signer json");
    assert_eq!(new_signer["version"], 2);
    assert!(new_signer.get("takSeed").is_none());
    let mode = fs::metadata(&second_signer)
        .expect("signer metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let request_value: serde_json::Value =
        serde_json::from_slice(&fs::read(&request).expect("request")).expect("request json");
    assert_eq!(request_value["version"], 1);
    assert_eq!(request_value["zone"], "castle");
    assert_eq!(request_value["memberId"], member);
    assert_eq!(request_value["deviceId"], device);
    assert_eq!(request_value["headCid"], head_cid);
    assert_eq!(
        request_value["headSeq"],
        head_seq.parse::<u64>().expect("seq")
    );
    let signing_key = request_value["signingKey"].as_str().expect("signing key");
    let seed = data_encoding::BASE64
        .decode(
            new_signer["deviceSigningSeed"]
                .as_str()
                .expect("device signing seed")
                .as_bytes(),
        )
        .expect("seed base64");
    let seed: [u8; 32] = seed.try_into().expect("seed length");
    let expected_key = keytog_core::castle::DeviceSigningKey::from_seed(&seed)
        .expect("device signing key")
        .did_key();
    assert_eq!(signing_key, expected_key);
    assert!(request_value["signature"].is_object());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("report");
    assert_eq!(report["deviceId"], device);
    assert_eq!(
        report["requestFile"],
        request.to_str().expect("request path")
    );
    let combined = format!("{}{}", stdout(&output), stderr(&output));
    for secret_field in [
        "deviceSigningSeed",
        "deviceWrapSeed",
        "publisherSeed",
        "takSeed",
    ] {
        assert!(
            !combined.contains(secret_field),
            "report leaked {secret_field}"
        );
    }
}

#[test]
fn second_device_enrolls_operates_and_revokes_the_original() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let signer_value: serde_json::Value =
        serde_json::from_slice(&fs::read(&signer).expect("signer")).expect("signer json");
    let member = signer_value["castleMemberId"]
        .as_str()
        .expect("castle member")
        .to_string();
    let original_castle = signer_value["castleDeviceId"]
        .as_str()
        .expect("castle device")
        .to_string();
    let original_keep = signer_value["keepDeviceId"]
        .as_str()
        .expect("keep device")
        .to_string();
    let (castle_cid, castle_seq) = head_binding(&vault, &signer, "castle");
    let (keep_cid, keep_seq) = head_binding(&vault, &signer, "keep");

    let second_signer = dir.path().join("second-signer.json");
    let castle_device = keytog_core::castle::CastleId::generate()
        .expect("castle device")
        .to_text();
    let castle_request = dir.path().join("castle-enroll.json");
    let output = keytog()
        .arg("--vault")
        .arg(&vault)
        .arg("--signer-file")
        .arg(&second_signer)
        .args(["vault", "enroll", "--zone", "castle", "--member", &member])
        .args(["--device", &castle_device, "--head-cid", &castle_cid])
        .args(["--head-seq", &castle_seq.to_string(), "--request-out"])
        .arg(&castle_request)
        .output()
        .expect("castle enroll");
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let enroll_report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("enroll report");
    let keep_device = enroll_report["keepDeviceId"]
        .as_str()
        .expect("keep device")
        .to_string();

    let keep_request = dir.path().join("keep-enroll.json");
    let output = keytog()
        .arg("--vault")
        .arg(&vault)
        .arg("--signer-file")
        .arg(&second_signer)
        .args(["vault", "enroll", "--zone", "keep"])
        .args(["--device", &keep_device, "--head-cid", &keep_cid])
        .args(["--head-seq", &keep_seq.to_string(), "--request-out"])
        .arg(&keep_request)
        .output()
        .expect("keep enroll");
    assert_eq!(code(&output), 0, "{}", stderr(&output));

    let added = run(
        &vault,
        &signer,
        &[
            "castle",
            "add-device",
            "--member",
            &member,
            "--device",
            &castle_device,
            "--enrollment-file",
            castle_request.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&added), 0, "{}", stderr(&added));
    let added = run(
        &vault,
        &signer,
        &[
            "keep",
            "add-device",
            "--device",
            &keep_device,
            "--enrollment-file",
            keep_request.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&added), 0, "{}", stderr(&added));

    let payload = dir.path().join("second-device-payload.json");
    write_private_payload(
        &payload,
        br#"{"$type":"dev.keytog.note","text":"second-device"}"#,
    );
    let castle_write = run(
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
    assert_eq!(code(&castle_write), 0, "{}", stderr(&castle_write));
    let castle_report: serde_json::Value =
        serde_json::from_slice(&castle_write.stdout).expect("castle report");
    let castle_rkey = castle_report["itemRkey"].as_str().expect("castle rkey");

    let keep_write = run(
        &vault,
        &second_signer,
        &[
            "keep",
            "write",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&keep_write), 0, "{}", stderr(&keep_write));
    let keep_report: serde_json::Value =
        serde_json::from_slice(&keep_write.stdout).expect("keep report");
    let keep_rkey = keep_report["itemRkey"].as_str().expect("keep rkey");
    let keep_output = dir.path().join("second-device-keep.json");
    let keep_read = run(
        &vault,
        &second_signer,
        &[
            "keep",
            "read",
            "--rkey",
            keep_rkey,
            "--output",
            keep_output.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&keep_read), 0, "{}", stderr(&keep_read));
    assert_eq!(
        fs::read(&keep_output).expect("keep output"),
        fs::read(&payload).expect("payload")
    );

    let castle_output = dir.path().join("second-device-castle.json");
    let castle_read = run(
        &vault,
        &second_signer,
        &[
            "castle",
            "read",
            "--rkey",
            castle_rkey,
            "--output",
            castle_output.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&castle_read), 0, "{}", stderr(&castle_read));
    assert_eq!(
        fs::read(&castle_output).expect("castle output"),
        fs::read(&payload).expect("payload")
    );

    let revoked = run(
        &vault,
        &second_signer,
        &[
            "keep",
            "revoke-device",
            "--device",
            &original_keep,
            "--confirm",
            &format!("revoke keep device {original_keep}"),
        ],
    );
    assert_eq!(code(&revoked), 0, "{}", stderr(&revoked));

    let keep_after = run(
        &vault,
        &second_signer,
        &[
            "keep",
            "write",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&keep_after), 0, "{}", stderr(&keep_after));

    let authority = authority_path(&signer);
    let revoked = run_with_authority(
        &vault,
        &second_signer,
        &authority,
        &[
            "castle",
            "revoke-device",
            "--member",
            &member,
            "--device",
            &original_castle,
            "--confirm",
            &format!("revoke castle device {original_castle}"),
        ],
    );
    assert_eq!(code(&revoked), 0, "{}", stderr(&revoked));

    let castle_after = run(
        &vault,
        &second_signer,
        &[
            "castle",
            "write",
            "--whole-castle",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&castle_after), 0, "{}", stderr(&castle_after));

    let original_keep = run(
        &vault,
        &signer,
        &[
            "keep",
            "write",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_ne!(
        code(&original_keep),
        0,
        "the original Keep device must be revoked"
    );
    let original_castle = run(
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
    assert_ne!(
        code(&original_castle),
        0,
        "the original Castle device must be revoked"
    );
}

#[test]
fn unauthorized_signer_fails_zone_mutations_but_unsigned_reads_work() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let signer_value: serde_json::Value =
        serde_json::from_slice(&fs::read(&signer).expect("signer")).expect("signer json");
    let member = signer_value["castleMemberId"]
        .as_str()
        .expect("castle member")
        .to_string();
    let (castle_cid, castle_seq) = head_binding(&vault, &signer, "castle");
    let random_signer = dir.path().join("random-signer.json");
    let request = dir.path().join("random-enroll.json");
    let random_device = keytog_core::castle::CastleId::generate()
        .expect("device")
        .to_text();
    let output = keytog()
        .arg("--vault")
        .arg(&vault)
        .arg("--signer-file")
        .arg(&random_signer)
        .args(["vault", "enroll", "--zone", "castle", "--member", &member])
        .args(["--device", &random_device, "--head-cid", &castle_cid])
        .args(["--head-seq", &castle_seq.to_string(), "--request-out"])
        .arg(&request)
        .output()
        .expect("enroll");
    assert_eq!(code(&output), 0, "{}", stderr(&output));

    let payload = dir.path().join("unauthorized-payload.json");
    write_private_payload(
        &payload,
        br#"{"$type":"dev.keytog.note","text":"unauthorized"}"#,
    );
    let keep_write = run(
        &vault,
        &random_signer,
        &[
            "keep",
            "write",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_ne!(code(&keep_write), 0, "{}", stderr(&keep_write));
    let castle_write = run(
        &vault,
        &random_signer,
        &[
            "castle",
            "write",
            "--whole-castle",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_ne!(code(&castle_write), 0, "{}", stderr(&castle_write));

    let list = run(&vault, &random_signer, &["castle", "list"]);
    assert_eq!(code(&list), 0, "{}", stderr(&list));
}

#[test]
fn enrollment_bundle_tampering_fails_before_castle_mutation() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let signer_value: serde_json::Value =
        serde_json::from_slice(&fs::read(&signer).expect("signer")).expect("signer json");
    let member = signer_value["castleMemberId"]
        .as_str()
        .expect("castle member")
        .to_string();
    let (head_cid, head_seq) = head_binding(&vault, &signer, "castle");
    let device = keytog_core::castle::CastleId::generate()
        .expect("device")
        .to_text();
    let request = write_enrollment_request(
        &dir,
        &vault,
        EnrollmentSpec {
            name: "tamper-enrollment.json",
            zone: EnrollmentZone::Castle,
            member: Some(&member),
            device: &device,
            head_cid: &head_cid,
            head_seq,
            signing_seed: 21,
            wrap_seed: 22,
        },
    );
    let valid: serde_json::Value =
        serde_json::from_slice(&fs::read(&request).expect("request")).expect("request json");

    for (field, mutated) in [
        (
            "headCid",
            json!("bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        ),
        ("headSeq", json!(head_seq + 1)),
        (
            "memberId",
            json!(keytog_core::castle::CastleId::from_bytes([9u8; 16]).to_text()),
        ),
        (
            "deviceId",
            json!(keytog_core::castle::CastleId::from_bytes([10u8; 16]).to_text()),
        ),
    ] {
        let mut bundle = valid.clone();
        bundle[field] = mutated;
        write_private_json(&request, &bundle);
        let output = run(
            &vault,
            &signer,
            &[
                "castle",
                "add-device",
                "--member",
                &member,
                "--device",
                &device,
                "--enrollment-file",
                request.to_str().expect("path"),
            ],
        );
        assert_ne!(code(&output), 0, "{field} mutation was accepted");
        let verify = run(&vault, &signer, &["castle", "verify"]);
        assert_eq!(code(&verify), 0, "{}", stderr(&verify));
        let report: serde_json::Value =
            serde_json::from_slice(&verify.stdout).expect("verify report");
        assert_eq!(
            report["headCid"], head_cid,
            "mutation {field} changed the head"
        );
    }

    write_private_json(&request, &valid);
    fs::set_permissions(&request, fs::Permissions::from_mode(0o644)).expect("chmod request");
    let insecure = run(
        &vault,
        &signer,
        &[
            "castle",
            "add-device",
            "--member",
            &member,
            "--device",
            &device,
            "--enrollment-file",
            request.to_str().expect("path"),
        ],
    );
    assert_ne!(code(&insecure), 0, "a group-readable request was accepted");
    fs::set_permissions(&request, fs::Permissions::from_mode(0o600)).expect("chmod request");

    let output = run(
        &vault,
        &signer,
        &[
            "castle",
            "add-device",
            "--member",
            &member,
            "--device",
            &device,
            "--device-signing-key-file",
            request.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&output), 1, "private seed flags must be rejected");
}

#[test]
fn new_member_enrollment_tampering_and_replay_fail_before_mutation() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let verify = run(&vault, &signer, &["castle", "verify"]);
    assert_eq!(code(&verify), 0, "{}", stderr(&verify));
    let head: serde_json::Value = serde_json::from_slice(&verify.stdout).expect("head report");
    let head_cid = head["headCid"].as_str().expect("head cid").to_string();
    let head_seq = head["headSeq"].as_u64().expect("head seq");
    let epoch = head["epoch"].as_u64().expect("epoch");
    let member = keytog_core::castle::CastleId::generate()
        .expect("member")
        .to_text();
    let device = keytog_core::castle::CastleId::generate()
        .expect("device")
        .to_text();
    let new_signer = dir.path().join("tamper-new-member-signer.json");
    let request = dir.path().join("tamper-new-member-enroll.json");
    let output = keytog()
        .arg("--vault")
        .arg(&vault)
        .arg("--signer-file")
        .arg(&new_signer)
        .args(["vault", "enroll", "--zone", "castle", "--new-member"])
        .args(["--member", &member, "--device", &device])
        .args(["--head-cid", &head_cid, "--head-seq", &head_seq.to_string()])
        .args(["--head-epoch", &epoch.to_string(), "--request-out"])
        .arg(&request)
        .output()
        .expect("enroll");
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let valid: serde_json::Value =
        serde_json::from_slice(&fs::read(&request).expect("request")).expect("request json");
    let wrong_puk = data_encoding::BASE64.encode(
        &keytog_core::castle::DeviceWrapKey::from_seed(&[21u8; 32])
            .public_key()
            .to_bytes(),
    );
    let wrong_device = keytog_core::castle::CastleId::from_bytes([22u8; 16]).to_text();
    let mut cases = Vec::new();
    let mut changed = valid.clone();
    changed["newMember"]["pukKey"] = json!({"$bytes": wrong_puk});
    cases.push(("pukKey", changed));
    let mut changed = valid.clone();
    changed["newMember"]["pukId"] =
        json!(keytog_core::castle::CastleId::from_bytes([23u8; 16]).to_text());
    cases.push(("pukId", changed));
    let mut changed = valid.clone();
    changed["newMember"]["pukGeneration"] = json!(2);
    cases.push(("pukGeneration", changed));
    let mut changed = valid.clone();
    changed["newMember"]["epoch"] = json!(epoch + 1);
    cases.push(("epoch", changed));
    let mut changed = valid.clone();
    changed["newMember"]["successorHeadSeq"] = json!(head_seq + 2);
    cases.push(("successorHeadSeq", changed));
    let mut changed = valid.clone();
    changed["newMember"]["selfWrap"]["senderDeviceId"] = json!(wrong_device);
    cases.push(("senderDeviceId", changed));
    let mut changed = valid.clone();
    changed["newMember"]["selfWrap"]["signatures"][0]["signature"] =
        json!({"$bytes": data_encoding::BASE64.encode(&[0u8; 64])});
    cases.push(("selfWrap signature", changed));
    let mut changed = valid.clone();
    changed["signature"] = json!({"$bytes": data_encoding::BASE64.encode(&[0u8; 64])});
    cases.push(("request signature", changed));
    let mut changed = valid.clone();
    changed["memberId"] = json!(keytog_core::castle::CastleId::from_bytes([24u8; 16]).to_text());
    cases.push(("memberId", changed));
    let mut changed = valid.clone();
    changed["deviceId"] = json!(keytog_core::castle::CastleId::from_bytes([25u8; 16]).to_text());
    cases.push(("deviceId", changed));

    for (label, bundle) in cases {
        write_private_json(&request, &bundle);
        let output = run(
            &vault,
            &signer,
            &[
                "castle",
                "add-member",
                "--member",
                &member,
                "--device",
                &device,
                "--enrollment-file",
                request.to_str().expect("path"),
            ],
        );
        assert_ne!(code(&output), 0, "tampered {label} was accepted");
        let verify = run(&vault, &signer, &["castle", "verify"]);
        assert_eq!(code(&verify), 0, "{}", stderr(&verify));
        let report: serde_json::Value =
            serde_json::from_slice(&verify.stdout).expect("verify report");
        assert_eq!(report["headCid"], head_cid, "{label} changed the head");
    }

    write_private_json(&request, &valid);
    let rotate = run(
        &vault,
        &signer,
        &["castle", "rotate", "--confirm", "rotate castle epoch"],
    );
    assert_eq!(code(&rotate), 0, "{}", stderr(&rotate));
    let rotated = run(&vault, &signer, &["castle", "verify"]);
    assert_eq!(code(&rotated), 0, "{}", stderr(&rotated));
    let rotated_head: serde_json::Value =
        serde_json::from_slice(&rotated.stdout).expect("rotated report");
    let rotated_cid = rotated_head["headCid"]
        .as_str()
        .expect("rotated cid")
        .to_string();
    let replay = run(
        &vault,
        &signer,
        &[
            "castle",
            "add-member",
            "--member",
            &member,
            "--device",
            &device,
            "--enrollment-file",
            request.to_str().expect("path"),
        ],
    );
    assert_ne!(code(&replay), 0, "a stale request was replayed");
    let after = run(&vault, &signer, &["castle", "verify"]);
    assert_eq!(code(&after), 0, "{}", stderr(&after));
    let after_report: serde_json::Value =
        serde_json::from_slice(&after.stdout).expect("after report");
    assert_eq!(after_report["headCid"], rotated_cid);

    let seed_flag = run(
        &vault,
        &signer,
        &[
            "castle",
            "add-member",
            "--member",
            &member,
            "--device",
            &device,
            "--device-signing-key-file",
            request.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&seed_flag), 1, "private seed flags must be rejected");
}

#[test]
fn new_member_enrollment_self_wraps_and_opens_castle_items() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let verify = run(&vault, &signer, &["castle", "verify"]);
    assert_eq!(code(&verify), 0, "{}", stderr(&verify));
    let head: serde_json::Value = serde_json::from_slice(&verify.stdout).expect("head report");
    let head_cid = head["headCid"].as_str().expect("head cid").to_string();
    let head_seq = head["headSeq"].as_u64().expect("head seq");
    let epoch = head["epoch"].as_u64().expect("epoch");
    let member = keytog_core::castle::CastleId::generate()
        .expect("member")
        .to_text();
    let device = keytog_core::castle::CastleId::generate()
        .expect("device")
        .to_text();
    let new_signer = dir.path().join("new-member-signer.json");
    let request = dir.path().join("new-member-enroll.json");
    let output = keytog()
        .arg("--vault")
        .arg(&vault)
        .arg("--signer-file")
        .arg(&new_signer)
        .args([
            "vault",
            "enroll",
            "--zone",
            "castle",
            "--new-member",
            "--member",
            &member,
            "--device",
            &device,
            "--head-cid",
            &head_cid,
            "--head-seq",
            &head_seq.to_string(),
            "--head-epoch",
            &epoch.to_string(),
            "--request-out",
        ])
        .arg(&request)
        .output()
        .expect("new member enroll");
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let request_value: serde_json::Value =
        serde_json::from_slice(&fs::read(&request).expect("request")).expect("request json");
    assert_eq!(request_value["newMember"]["pukGeneration"], 1);
    assert_eq!(request_value["newMember"]["epoch"], epoch);
    assert_eq!(request_value["newMember"]["successorHeadSeq"], head_seq + 1);
    assert!(request_value["newMember"]["pukKey"].is_object());
    assert!(request_value["newMember"]["selfWrap"].is_object());

    let added = run(
        &vault,
        &signer,
        &[
            "castle",
            "add-member",
            "--member",
            &member,
            "--device",
            &device,
            "--enrollment-file",
            request.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&added), 0, "{}", stderr(&added));

    let payload = dir.path().join("new-member-payload.json");
    write_private_payload(
        &payload,
        br#"{"$type":"dev.keytog.note","text":"new-member"}"#,
    );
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
        ],
    );
    assert_eq!(code(&write), 0, "{}", stderr(&write));
    let report: serde_json::Value = serde_json::from_slice(&write.stdout).expect("write report");
    let rkey = report["itemRkey"].as_str().expect("rkey");
    let output_path = dir.path().join("new-member-output.json");
    let read = run(
        &vault,
        &new_signer,
        &[
            "castle",
            "read",
            "--rkey",
            rkey,
            "--output",
            output_path.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&read), 0, "{}", stderr(&read));
    assert_eq!(
        fs::read(&output_path).expect("output"),
        fs::read(&payload).expect("payload")
    );
}

#[test]
fn recipient_only_item_survives_member_puk_rotation() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let signer_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&signer).expect("signer")).expect("json");
    let member = signer_json["castleMemberId"]
        .as_str()
        .expect("member")
        .to_string();

    let device = keytog_core::castle::CastleId::generate()
        .expect("device id")
        .to_text();
    let (head_cid, head_seq) = head_binding(&vault, &signer, "castle");
    let request = write_enrollment_request(
        &dir,
        &vault,
        EnrollmentSpec {
            name: "castle-add-device.enrollment.json",
            zone: EnrollmentZone::Castle,
            member: Some(&member),
            device: &device,
            head_cid: &head_cid,
            head_seq,
            signing_seed: 9,
            wrap_seed: 10,
        },
    );
    let added = run(
        &vault,
        &signer,
        &[
            "castle",
            "add-device",
            "--member",
            &member,
            "--device",
            &device,
            "--enrollment-file",
            request.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&added), 0, "{}", stderr(&added));

    let payload = dir.path().join("payload.json");
    write_private_payload(
        &payload,
        br#"{"$type":"dev.keytog.note","text":"historical-recipient"}"#,
    );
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
        ],
    );
    assert_eq!(code(&write), 0, "{}", stderr(&write));
    let list = run(&vault, &signer, &["castle", "list"]);
    let listed: serde_json::Value = serde_json::from_str(&stdout(&list)).expect("json");
    let rkey = listed["items"][0]["rkey"]
        .as_str()
        .expect("rkey")
        .to_string();

    let revoked = run(
        &vault,
        &signer,
        &[
            "castle",
            "revoke-device",
            "--member",
            &member,
            "--device",
            &device,
            "--confirm",
            &format!("revoke castle device {device}"),
        ],
    );
    assert_eq!(code(&revoked), 0, "{}", stderr(&revoked));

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
}

#[tokio::test]
async fn space_oauth_session_store_rotates_across_two_invocations() {
    let server = MockServer::start().await;
    let issuer = server.uri();
    let token_endpoint = format!("{issuer}/oauth/token");
    let space_ref = "at://did:plc:abcdefghijklmnopqrstuvwx/space/dev.keytog.castleSpace/self";

    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-authorization-server"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": issuer,
            "token_endpoint": token_endpoint,
            "authorization_endpoint": format!("{issuer}/oauth/authorize"),
            "pushed_authorization_request_endpoint": format!("{issuer}/oauth/par"),
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.space.getSpace"))
        .and(wiremock::matchers::header(
            "authorization",
            "DPoP old-access-token",
        ))
        .respond_with(
            ResponseTemplate::new(401)
                .insert_header("DPoP-Nonce", "pds-1")
                .set_body_json(json!({"error": "AuthMissing"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let new_access_hits = Arc::new(AtomicUsize::new(0));
    let new_access_counter = Arc::clone(&new_access_hits);
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.space.getSpace"))
        .and(wiremock::matchers::header(
            "authorization",
            "DPoP new-access-token",
        ))
        .respond_with(move |_request: &wiremock::Request| {
            if new_access_counter.fetch_add(1, Ordering::SeqCst) == 0 {
                ResponseTemplate::new(200)
                    .insert_header("DPoP-Nonce", "pds-1")
                    .set_body_json(json!({
                        "space": space_ref,
                        "policy": {
                            "$type": "com.atproto.memberspace.policy",
                            "publicRead": false,
                            "publicWrite": false,
                            "publishPolicy": false,
                            "publishMembers": false,
                        },
                    }))
            } else {
                ResponseTemplate::new(401)
                    .insert_header("DPoP-Nonce", "pds-2")
                    .set_body_json(json!({"error": "AuthMissing"}))
            }
        })
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.space.getSpace"))
        .and(wiremock::matchers::header(
            "authorization",
            "DPoP third-access-token",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("DPoP-Nonce", "pds-2")
                .set_body_json(json!({
                    "space": space_ref,
                    "policy": {
                        "$type": "com.atproto.memberspace.policy",
                        "publicRead": false,
                        "publicWrite": false,
                        "publishPolicy": false,
                        "publishMembers": false,
                    },
                })),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with({
            let issuer = issuer.clone();
            move |request: &wiremock::Request| {
                let body = String::from_utf8_lossy(&request.body);
                if body.contains("refresh_token=old-refresh-token") {
                    ResponseTemplate::new(200)
                        .insert_header("DPoP-Nonce", "as-2")
                        .set_body_json(json!({
                            "access_token": "new-access-token",
                            "refresh_token": "new-refresh-token",
                            "token_type": "DPoP",
                            "sub": "did:plc:abcdefghijklmnopqrstuvwx",
                            "iss": issuer,
                        }))
                } else if body.contains("refresh_token=new-refresh-token") {
                    ResponseTemplate::new(200)
                        .insert_header("DPoP-Nonce", "as-3")
                        .set_body_json(json!({
                            "access_token": "third-access-token",
                            "refresh_token": "third-refresh-token",
                            "token_type": "DPoP",
                            "sub": "did:plc:abcdefghijklmnopqrstuvwx",
                            "iss": issuer,
                        }))
                } else {
                    ResponseTemplate::new(400)
                        .insert_header("DPoP-Nonce", "as-err")
                        .set_body_json(json!({"error": "invalid_grant"}))
                }
            }
        })
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.space.updateSpace"))
        .respond_with(ResponseTemplate::new(200).insert_header("DPoP-Nonce", "pds-3"))
        .expect(2)
        .mount(&server)
        .await;

    let dir = TestDir::new();
    let (vault, signer, mut init) = init_command(&dir, &issuer);
    let init = init
        .args(["--allow-placeholder-namespace", "--storage", "public"])
        .output()
        .expect("run init");
    assert_eq!(code(&init), 0, "{}", stderr(&init));

    let access = dir.path().join("access-token");
    let refresh = dir.path().join("refresh-token");
    let dpop = dir.path().join("dpop-key");
    let store = dir.path().join("oauth-session.json");
    write_private_payload(&access, b"old-access-token");
    write_private_payload(&refresh, b"old-refresh-token");
    let seed = data_encoding::BASE64.encode(&[7u8; 32]);
    write_private_payload(&dpop, seed.as_bytes());

    for expected in [0, 0] {
        let output = keytog()
            .arg("--vault")
            .arg(&vault)
            .arg("--signer-file")
            .arg(&signer)
            .arg("--oauth-access-token-file")
            .arg(&access)
            .arg("--oauth-refresh-token-file")
            .arg(&refresh)
            .arg("--dpop-key-file")
            .arg(&dpop)
            .arg("--issuer")
            .arg(&issuer)
            .arg("--token-endpoint")
            .arg(&token_endpoint)
            .arg("--client-id")
            .arg("cli-client")
            .arg("--space-authority")
            .arg(&issuer)
            .arg("--session-store")
            .arg(&store)
            .args([
                "space",
                "policy",
                "--zone",
                "castle",
                "--space-ref",
                space_ref,
            ])
            .current_dir(dir.path())
            .output()
            .expect("run space policy");
        assert_eq!(code(&output), expected, "{}", stderr(&output));
    }

    let stored: Value = serde_json::from_slice(&fs::read(&store).expect("session store"))
        .expect("session store json");
    assert_eq!(stored["accessToken"], "third-access-token");
    assert_eq!(stored["refreshToken"], "third-refresh-token");
    assert_eq!(stored["clientId"], "cli-client");
    assert_eq!(stored["issuer"], issuer);
    assert_eq!(stored["tokenEndpoint"], token_endpoint);
    assert_eq!(
        fs::metadata(&store)
            .expect("store metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let token_requests: Vec<_> = server
        .received_requests()
        .await
        .expect("requests")
        .into_iter()
        .filter(|request| request.url.path() == "/oauth/token")
        .collect();
    assert_eq!(token_requests.len(), 2);
    let first = String::from_utf8_lossy(&token_requests[0].body);
    let second = String::from_utf8_lossy(&token_requests[1].body);
    assert!(first.contains("refresh_token=old-refresh-token"));
    assert!(first.contains("client_id=cli-client"));
    assert!(second.contains("refresh_token=new-refresh-token"));
    assert!(second.contains("client_id=cli-client"));
}

#[tokio::test]
async fn space_dry_run_does_not_write_the_session_store() {
    let server = MockServer::start().await;
    let issuer = server.uri();
    let token_endpoint = format!("{issuer}/oauth/token");
    let space_ref = "at://did:plc:abcdefghijklmnopqrstuvwx/space/dev.keytog.castleSpace/self";
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-authorization-server"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": issuer,
            "token_endpoint": token_endpoint,
            "authorization_endpoint": format!("{issuer}/oauth/authorize"),
            "pushed_authorization_request_endpoint": format!("{issuer}/oauth/par"),
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.space.getSpace"))
        .and(wiremock::matchers::header(
            "authorization",
            "DPoP old-access-token",
        ))
        .respond_with(
            ResponseTemplate::new(401)
                .insert_header("DPoP-Nonce", "pds-1")
                .set_body_json(json!({"error": "AuthMissing"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.space.getSpace"))
        .and(wiremock::matchers::header(
            "authorization",
            "DPoP new-access-token",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("DPoP-Nonce", "pds-1")
                .set_body_json(json!({
                    "space": space_ref,
                    "policy": {
                        "$type": "com.atproto.memberspace.policy",
                        "publicRead": false,
                        "publicWrite": false,
                        "publishPolicy": false,
                        "publishMembers": false,
                    },
                })),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("DPoP-Nonce", "as-2")
                .set_body_json(json!({
                    "access_token": "new-access-token",
                    "refresh_token": "new-refresh-token",
                    "token_type": "DPoP",
                    "sub": "did:plc:abcdefghijklmnopqrstuvwx",
                    "iss": issuer,
                })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let dir = TestDir::new();
    let (vault, signer, mut init) = init_command(&dir, &issuer);
    let init = init
        .args(["--allow-placeholder-namespace", "--storage", "public"])
        .output()
        .expect("run init");
    assert_eq!(code(&init), 0, "{}", stderr(&init));
    let access = dir.path().join("dry-space-access");
    let refresh = dir.path().join("dry-space-refresh");
    let dpop = dir.path().join("dry-space-dpop");
    let store = dir.path().join("dry-space-session.json");
    write_private_payload(&access, b"old-access-token");
    write_private_payload(&refresh, b"old-refresh-token");
    let seed = data_encoding::BASE64.encode(&[7u8; 32]);
    write_private_payload(&dpop, seed.as_bytes());

    let output = keytog()
        .arg("--vault")
        .arg(&vault)
        .arg("--signer-file")
        .arg(&signer)
        .arg("--oauth-access-token-file")
        .arg(&access)
        .arg("--oauth-refresh-token-file")
        .arg(&refresh)
        .arg("--dpop-key-file")
        .arg(&dpop)
        .arg("--issuer")
        .arg(&issuer)
        .arg("--token-endpoint")
        .arg(&token_endpoint)
        .arg("--client-id")
        .arg("cli-client")
        .arg("--space-authority")
        .arg(&issuer)
        .arg("--session-store")
        .arg(&store)
        .arg("--dry-run")
        .args([
            "space",
            "policy",
            "--zone",
            "castle",
            "--space-ref",
            space_ref,
        ])
        .current_dir(dir.path())
        .output()
        .expect("run space policy");
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(!store.exists(), "dry-run wrote the OAuth session store");
}

#[test]
fn space_session_store_corruption_fails_closed() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let store = dir.path().join("oauth-session.json");
    let dpop = dir.path().join("dpop-key");
    write_private_payload(&store, b"{not json");
    let seed = data_encoding::BASE64.encode(&[7u8; 32]);
    write_private_payload(&dpop, seed.as_bytes());
    let output = keytog()
        .arg("--vault")
        .arg(&vault)
        .arg("--signer-file")
        .arg(&signer)
        .arg("--dpop-key-file")
        .arg(&dpop)
        .arg("--session-store")
        .arg(&store)
        .args([
            "space",
            "policy",
            "--zone",
            "castle",
            "--space-ref",
            "at://did:plc:abcdefghijklmnopqrstuvwx/space/dev.keytog.castleSpace/self",
        ])
        .output()
        .expect("run space policy");
    assert_eq!(code(&output), 2, "{}", stderr(&output));
    assert_eq!(fs::read(&store).expect("store"), b"{not json");
}

#[test]
fn restore_seeds_a_fresh_keep_head_checkpoint() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let payload = dir.path().join("keep-history-payload.json");
    write_private_payload(
        &payload,
        br#"{"$type":"dev.keytog.note","text":"restored history"}"#,
    );
    let write = run(
        &vault,
        &signer,
        &[
            "keep",
            "write",
            "--payload-file",
            payload.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&write), 0, "{}", stderr(&write));
    let write_report: serde_json::Value =
        serde_json::from_str(&stdout(&write)).expect("write report");
    let rkey = write_report["itemRkey"]
        .as_str()
        .expect("item rkey")
        .to_string();

    let backup = dir.path().join("history-backup");
    let manifest = dir.path().join("history-manifest.json");
    let evidence = dir.path().join("history-evidence.json");
    backup_create_with_evidence(&vault, &signer, &backup, &manifest, &evidence);

    let fresh = dir.path().join("fresh-machine");
    fs::create_dir_all(&fresh).expect("fresh machine dir");
    let checkpoint = fresh.join("keep.head.jsonl");
    let mut config: serde_json::Value =
        serde_json::from_slice(&fs::read(&vault).expect("vault")).expect("vault json");
    config["anchorPath"] = serde_json::json!(fresh.join("anchors.jsonl"));
    config["castleCheckpointPath"] = serde_json::json!(fresh.join("castle.jsonl"));
    config["keepCheckpointPath"] = serde_json::json!(checkpoint);
    config["keepIndexPath"] = serde_json::json!(fresh.join("keep.index.jsonl"));
    write_private_json(&vault, &config);

    let restored = dir.path().join("restored-replica");
    let restore = run(
        &vault,
        &signer,
        &[
            "restore",
            "--manifest",
            manifest.to_str().expect("path"),
            "--source",
            backup.to_str().expect("path"),
            "--dest",
            restored.to_str().expect("path"),
            "--evidence",
            evidence.to_str().expect("path"),
            "--confirm",
            &format!("restore {}", manifest.display()),
        ],
    );
    assert_eq!(code(&restore), 0, "{}", stderr(&restore));
    assert!(!restored.join(".keytog-staging.json").exists());
    let seeded = fs::read_to_string(&checkpoint).expect("seeded checkpoint");
    assert_eq!(seeded.lines().count(), 1, "{seeded}");

    config["replicaPath"] = serde_json::json!(restored);
    write_private_json(&vault, &config);
    let output = dir.path().join("restored-output.bin");
    let read = run(
        &vault,
        &signer,
        &[
            "keep",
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
}

#[test]
fn space_oauth_requires_an_explicit_authority_endpoint() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let access = dir.path().join("access-token");
    let refresh = dir.path().join("refresh-token");
    let dpop = dir.path().join("dpop-key");
    write_private_payload(&access, b"old-access-token");
    write_private_payload(&refresh, b"old-refresh-token");
    let seed = data_encoding::BASE64.encode(&[7u8; 32]);
    write_private_payload(&dpop, seed.as_bytes());
    let output = keytog()
        .arg("--vault")
        .arg(&vault)
        .arg("--signer-file")
        .arg(&signer)
        .arg("--oauth-access-token-file")
        .arg(&access)
        .arg("--oauth-refresh-token-file")
        .arg(&refresh)
        .arg("--dpop-key-file")
        .arg(&dpop)
        .arg("--issuer")
        .arg("https://example.invalid")
        .arg("--token-endpoint")
        .arg("https://example.invalid/oauth/token")
        .arg("--client-id")
        .arg("cli-client")
        .arg("--dry-run")
        .args([
            "space",
            "policy",
            "--zone",
            "castle",
            "--space-ref",
            "at://did:plc:abcdefghijklmnopqrstuvwx/space/dev.keytog.castleSpace/self",
        ])
        .output()
        .expect("run space policy");
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    assert!(stderr(&output).contains("--space-authority"));
}

#[test]
fn backup_dry_run_matches_the_real_destination_preflight() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let empty = dir.path().join("empty-destination");
    fs::create_dir_all(&empty).expect("empty destination");
    let manifest = dir.path().join("empty.manifest.json");
    let before = snapshot(dir.path());

    let dry = run(
        &vault,
        &signer,
        &[
            "--dry-run",
            "backup",
            "create",
            "--dest",
            empty.to_str().expect("path"),
            "--manifest",
            manifest.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&dry), 5, "{}", stderr(&dry));
    assert!(stderr(&dry).contains("not a completed generation for this backup"));
    assert_eq!(snapshot(dir.path()), before);
    assert_eq!(fs::read_dir(&empty).expect("empty dir").count(), 0);
    assert!(!dir.path().join(".keytog-generation.lock").exists());
    assert!(staging_entries(dir.path()).is_empty());

    let real = run(
        &vault,
        &signer,
        &[
            "backup",
            "create",
            "--dest",
            empty.to_str().expect("path"),
            "--manifest",
            manifest.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&real), 5, "{}", stderr(&real));
    assert!(stderr(&real).contains("not a completed generation for this backup"));
    assert_eq!(fs::read_dir(&empty).expect("empty dir").count(), 0);
    assert!(!manifest.exists());

    let completed = dir.path().join("completed");
    let completed_manifest = dir.path().join("completed.manifest.json");
    backup_create(&vault, &signer, &completed, &completed_manifest);
    let before = snapshot(dir.path());
    let dry = run(
        &vault,
        &signer,
        &[
            "--dry-run",
            "backup",
            "create",
            "--dest",
            completed.to_str().expect("path"),
            "--manifest",
            completed_manifest.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&dry), 0, "{}", stderr(&dry));
    assert_eq!(snapshot(dir.path()), before);
}

#[cfg(unix)]
#[test]
fn restore_does_not_delete_another_operations_predictable_checkpoint() {
    use std::io::Write;
    use std::time::Duration;

    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let payload = dir.path().join("payload.json");
    write_private_payload(&payload, br#"{"$type":"dev.keytog.note","text":"temp"}"#);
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
    backup_create_with_evidence(&vault, &signer, &backup, &manifest, &evidence);

    let script = dir.path().join("gate.sh");
    fs::write(
        &script,
        b"#!/bin/sh\npidfile=$1\ngofile=$2\nshift 2\necho $$ > \"$pidfile\"\nwhile [ ! -e \"$gofile\" ]; do sleep 0.01; done\nexec \"$@\"\n",
    )
    .expect("gate script");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).expect("gate mode");
    let pidfile = dir.path().join("child.pid");
    let gofile = dir.path().join("go");
    let dest = dir.path().join("restored");
    let child = Command::new("/bin/sh")
        .arg(&script)
        .arg(&pidfile)
        .arg(&gofile)
        .arg(env!("CARGO_BIN_EXE_keytog"))
        .arg("--vault")
        .arg(&vault)
        .arg("--signer-file")
        .arg(&signer)
        .args([
            "restore",
            "drill",
            "--manifest",
            manifest.to_str().expect("path"),
            "--source",
            backup.to_str().expect("path"),
            "--dest",
            dest.to_str().expect("path"),
            "--evidence",
            evidence.to_str().expect("path"),
            "--confirm",
            &format!("drill {}", manifest.display()),
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn gated keytog");

    let mut pid_text = String::new();
    // Parallel CLI suites spawn many short-lived processes; the shell creates
    // the file before writing the PID, so ignore the empty intermediate state.
    for _ in 0..3000 {
        if let Ok(text) = fs::read_to_string(&pidfile)
            && !text.trim().is_empty()
        {
            pid_text = text;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let pid: u32 = pid_text.trim().parse().expect("child pid");
    let old = std::env::temp_dir().join(format!("keytog-castle-{pid}-0.jsonl"));
    let old_lock = PathBuf::from(format!("{}.lock", old.display()));
    fs::write(&old, b"foreign checkpoint").expect("old checkpoint");
    fs::write(&old_lock, b"").expect("old lock");
    fs::set_permissions(&old, fs::Permissions::from_mode(0o600)).expect("old mode");
    fs::set_permissions(&old_lock, fs::Permissions::from_mode(0o600)).expect("old lock mode");
    fs::File::create(&gofile)
        .expect("go file")
        .write_all(b"go")
        .expect("trigger");

    let output = child.wait_with_output().expect("gated output");
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read(&old).expect("old checkpoint"),
        b"foreign checkpoint"
    );
    assert!(old_lock.is_file());
    let _ = fs::remove_file(&old);
    let _ = fs::remove_file(&old_lock);
}

#[test]
fn transfer_input_files_are_bounded_before_parsing() {
    let dir = TestDir::new();
    let (vault, signer) = init(&dir);
    let payload = dir.path().join("payload.json");
    write_private_payload(&payload, br#"{"$type":"dev.keytog.note","text":"bounded"}"#);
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
    backup_create_with_evidence(&vault, &signer, &backup, &manifest, &evidence);

    let oversized = fs::File::create(&evidence).expect("evidence");
    oversized.set_len(1024 * 1024 + 1).expect("sparse evidence");
    fs::set_permissions(&evidence, fs::Permissions::from_mode(0o600)).expect("chmod");
    let output = run(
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
            dir.path()
                .join("oversized-evidence")
                .to_str()
                .expect("path"),
            "--evidence",
            evidence.to_str().expect("path"),
            "--confirm",
            &format!("drill {}", manifest.display()),
        ],
    );
    assert_eq!(code(&output), 6, "{}", stderr(&output));

    let oversized = fs::File::create(&manifest).expect("manifest");
    oversized
        .set_len(64 * 1024 * 1024 + 1)
        .expect("sparse manifest");
    fs::set_permissions(&manifest, fs::Permissions::from_mode(0o600)).expect("chmod");
    let output = run(
        &vault,
        &signer,
        &[
            "backup",
            "verify",
            "--manifest",
            manifest.to_str().expect("path"),
            "--replica",
            backup.to_str().expect("path"),
        ],
    );
    assert_eq!(code(&output), 6, "{}", stderr(&output));
}
