# Phase 5 Parallel Split

**Status:** Planned 2026-11-09; revised 2026-11-18 after adversarial review.
**Execution base:** `dev` containing this revised plan; both worktrees start there.
**Plan:** `plans/PHASE-5.md` and `plans/REVIEW-2026-11-18-PHASE-5-PLAN.md`.

## Tracks

| Track | Branch | Worktree | Owns |
| --- | --- | --- | --- |
| CAR verifier, backup inventory & CLI | `phase-5-cli-backup` | `.worktrees/phase-5-cli-backup` | `keytog-core` CAR verifier (`car.rs`) + backup manifest/report types (`backup.rs`), `keytog-cli` (`clap`, `VaultConfig`, exit codes, zone CRUD), root `Cargo.toml`/`Cargo.lock` (`clap`) |
| Locks, Space & multi-replica sync | `phase-5-space-sync` | `.worktrees/phase-5-space-sync` | `keytog-atproto` safe `FileLock` (`lock.rs`), `SpacePdsAdapter` (`space.rs`), `backup_vault`/`restore_vault` (`backup.rs`), `sync_replica` (`sync.rs`), `export_repo_verified`, restore-drill harness |

Track A lands the `keytog-core` CAR verifier and backup manifest/report types
plus the CLI foundation first. Track B starts the Spaces Q2 verification log,
safe `FileLock` interprocess locks, and `SpacePdsAdapter` in parallel, then
rebases on Track A's `keytog-core::{car,backup}` types to land `backup_vault`,
`restore_vault`, `sync_replica`, `export_repo_verified`, and the restore-drill
harness before Track A wires the final CLI commands and integration tests.

## Track A — CAR verifier, backup inventory & CLI

Owns:

- `Cargo.toml` and `Cargo.lock` (add `clap 4.6.7` with `derive` and
  `keytog-atproto` workspace dependency for `keytog-cli` only)
- `crates/keytog-core/src/car.rs` (new: `RepoVerifyingKey`, `CarLimits`,
  `VerifiedRepoCar`, `CarError`, `verify_repo_car`)
- `crates/keytog-core/src/backup.rs` (new: `VAULT_COLLECTIONS`, `BackupLimits`,
  `BackupManifest`, `BackupRecordEntry`, `BackupBlobEntry`, `VerifiedSample`,
  `RestoreReport`, `SyncReport`, sample-hash helpers)
- `crates/keytog-core/src/lib.rs` (module declarations and re-exports)
- `crates/keytog-core/tests/repo_car.rs`, `backup_inventory.rs` (new)
- `crates/keytog-cli/Cargo.toml` (`clap`, `keytog-core`, `keytog-atproto`,
  `tokio`, `serde`, `serde_json`, `zeroize`, `thiserror`, `libc`)
- `crates/keytog-cli/src/main.rs`, `cli.rs`, `vault.rs`, `doctor.rs`,
  `town.rs`, `castle.rs`, `keep.rs`, `backup.rs`, `space.rs`, `error.rs` (new)
- `crates/keytog-cli/tests/` (new integration tests: exit codes `0`..`9`,
  non-TTY, `--dry-run`, typed confirmation, lock contention, redaction)
- `plans/PHASE-5.md` core/CLI sections if the design changes

Implements slices 5.A1–5.A6:

1. CLI foundation (`clap` parse, frozen exit codes `0`..`9`, stdout/stderr
   split, non-TTY guard, `--dry-run`, typed-phrase confirmation, redacted
   errors).
2. Vault config (owner-only JSON `VaultConfig` with `principalDeviceDidKey`,
   canonical base64 `pkRecovery`, recovery/backup metadata, `doctor`, `status`,
   secret-from-file/stdin).
3. Backup inventory types in `keytog-core::backup` (`VAULT_COLLECTIONS`,
   `BackupManifest` v1, referenced-blob extraction, `VerifiedSample`,
   `RestoreReport`, `SyncReport`).
4. CAR commit & MST verifier in `keytog-core::car` (`RepoVerifyingKey`,
   `verify_repo_car` preserving `"prev": null` and enforcing strict global MST
   key order).
5. Full zone CRUD CLI wiring (`TownRepository`, `CastleRepository`,
   `KeepRepository`, `CastleSessionExecutor`, `KeepSessionExecutor`,
   `backup_vault`, `restore_vault`, `sync_replica`, `SpacePdsAdapter`).
6. CLI integration tests pinning the exit-code table and zeroize/non-TTY
   contracts.

No new cryptographic primitive. `keytog-cli` contains no crypto or storage
implementation; it parses args, reads inputs, invokes `keytog-core` +
`keytog-atproto`, and formats output/exit codes.

## Track B — Locks, Space & multi-replica sync

Owns:

- `crates/keytog-atproto/src/lock.rs` (new: safe `FileLock` via
  `std::fs::File::try_lock()`, `O_NOFOLLOW`, `0600`)
- `crates/keytog-atproto/src/space.rs` (new: `SpacePdsAdapter`, `SpaceConfig`,
  `SpacePolicy`, `SpaceInfo`, `SpaceMember`)
- `crates/keytog-atproto/src/backup.rs` (new: `backup_vault`, `restore_vault`,
  `RestoreVerifyContext`, `CastleRestoreVerify`, `KeepRestoreVerify`)
- `crates/keytog-atproto/src/sync.rs` (new: `sync_replica`)
- `crates/keytog-atproto/src/local.rs`, `anchor_store.rs`,
  `castle_checkpoint.rs`, `keep_checkpoint.rs` (`FileLock` integration in
  `open()` before `recover_journal()` / `repair_partial_line()`; no format
  change)
- `crates/keytog-atproto/src/pds.rs`, `storage.rs` (`StorageAdapter::{repository_did, vault_id}`,
  `export_repo_verified`, `extract_atproto_repo_key`, `StorageError::RollbackUnchecked`,
  `StorageError::FormatVersionMismatch`)
- `crates/keytog-atproto/src/lib.rs` (module declarations and re-exports)
- `crates/keytog-atproto/tests/restore_drill.rs` (new)
- `crates/keytog-atproto/tests/live_pds.rs` (ignored Public + Space drills)
- `plans/PHASE-5.md` storage sections if the design changes

Implements slices 5.B1–5.B6:

1. Spaces Q2 verification log (reference PDS `permissioned-data` branch,
   methods, defaults, credential shape, `repo.uploadBlob` staging, blob
   isolation).
2. Safe interprocess locks (`FileLock` via `std::fs::File::try_lock()`) closing
   SM-7/SM-8/SM-22/SM-25 (`<root>/.keytog-lock` for `LocalReplicaAdapter`,
   `<path>.lock` for each checkpoint store) + `StorageAdapter::{repository_did, vault_id}`.
3. `SpacePdsAdapter` full lifecycle (`login`, `create`, `get_policy`,
   `put_policy`, `list_members`, `add_member`, `remove_member`, `delete`,
   `export_repo`, `export_repo_verified`, `SM-28`/`SM-42` credential refresh).
4. `backup_vault`, `restore_vault` (with `RestoreVerifyContext` and Rule B1
   blob-before-record destination writes), and `sync_replica` (with CAS
   divergence detection).
5. Verified repo export (`export_repo_verified` → `VerifiedRepoCar` and
   `extract_atproto_repo_key`).
6. Restore-drill harness (seed → backup → wipe → restore into clean Public,
   Space, and Local adapters → CID reproduction → verifier/auditor → sample
   plaintext SHA-256 match) + ignored live Public/Space drills.

No new dependency in `keytog-atproto`.

## Agreed interfaces

These are the cross-track contracts. Change a contract in the same commit as
its implementation and tests.

```rust
// keytog-core::car
pub enum RepoVerifyingKey {
    P256(p256::ecdsa::VerifyingKey),
}

impl RepoVerifyingKey {
    pub fn from_did_key(did_key: &str) -> Result<Self, CarError>;
}

pub struct CarLimits {
    pub max_car_bytes: usize,
    pub max_blocks: usize,
    pub max_mst_depth: usize,
    pub max_records: usize,
    pub max_record_bytes: usize,
    pub max_record_depth: usize,
    pub max_record_nodes: usize,
}

pub struct VerifiedRepoCar<'a> { /* repository_did, rev, prev, mst_root, records */ }

pub fn verify_repo_car<'a>(
    bytes: &'a [u8],
    repository_did: &str,
    repo_signing_key: &RepoVerifyingKey,
    limits: &CarLimits,
) -> Result<VerifiedRepoCar<'a>, CarError>;

// keytog-core::backup
pub const VAULT_COLLECTIONS: [&str; 15] = [ /* all 15 Town/Castle/Keep NSIDs */ ];

pub struct BackupLimits { /* page_size, max_records, max_blobs, max_record_bytes,
                             max_blob_bytes, max_record_depth, max_record_nodes */ }
pub struct BackupRecordEntry { pub collection: String, pub rkey: String, pub record_cid: String }
pub struct BackupBlobEntry { pub blob_cid: String, pub size: u64 }
pub struct BackupManifest {
    pub version: u32,
    pub vault_id: String,
    pub repository_did: String,
    pub namespace: String,
    pub records: Vec<BackupRecordEntry>,
    pub blobs: Vec<BackupBlobEntry>,
}
pub struct VerifiedSample {
    pub zone: ZoneId,
    pub rkey: String,
    pub object_id: String,
    pub plaintext_sha256: [u8; 32],
}
pub struct RestoreReport {
    pub records_restored: usize,
    pub blobs_restored: usize,
    pub town_rollback_checked: Option<bool>,
    pub castle_rollback_checked: Option<bool>,
    pub keep_rollback_checked: Option<bool>,
    pub verified_samples: Vec<VerifiedSample>,
    pub missing_blobs: Vec<String>,
}
pub struct SyncReport { pub records_synced: usize, pub blobs_synced: usize }

// keytog-atproto::storage (extended)
#[async_trait]
pub trait StorageAdapter: Send + Sync {
    fn repository_did(&self) -> &str;
    fn vault_id(&self) -> Option<&str> { None }
    /* existing get_record, list_records, create_record, put_record,
       delete_record, upload_blob, get_blob, apply_writes, repo_revision,
       apply_writes_at */
}

// keytog-atproto::backup / sync
pub struct CastleRestoreVerify<'a> {
    pub head_store: &'a dyn CastleHeadStore,
    pub key_source: &'a CastleKeySource<'a>,
    pub expected_samples: &'a [(CastleId, [u8; 32])],
    pub load_limits: &'a CastleLoadLimits,
}

pub struct KeepRestoreVerify<'a> {
    pub trust_pin: &'a KeepTrustPin,
    pub head_store: &'a dyn KeepHeadStore,
    pub index_store: &'a dyn KeepIndexStore,
    pub key_source: &'a KeepKeySource<'a>,
    pub expected_samples: &'a [(KeepId, [u8; 32])],
    pub load_limits: &'a KeepLoadLimits,
}

pub struct RestoreVerifyContext<'a> {
    pub town_pin: &'a TownTrustPin,
    pub anchor_store: Option<&'a dyn AnchorPublisher>,
    pub castle: Option<CastleRestoreVerify<'a>>,
    pub keep: Option<KeepRestoreVerify<'a>>,
}

pub async fn backup_vault<A: StorageAdapter, B: StorageAdapter>(
    source: &A,
    dest: &B,
    limits: &BackupLimits,
) -> Result<BackupManifest, StorageError>;

pub async fn restore_vault<A: StorageAdapter, B: StorageAdapter>(
    source: &A,
    dest: &B,
    manifest: &BackupManifest,
    verify_ctx: &RestoreVerifyContext<'_>,
    limits: &BackupLimits,
) -> Result<RestoreReport, StorageError>;

pub async fn sync_replica<A: StorageAdapter, B: StorageAdapter>(
    source: &A,
    dest: &B,
    limits: &BackupLimits,
) -> Result<SyncReport, StorageError>;

// keytog-atproto::space
pub struct SpaceConfig { /* pds_url, expected_did, space_did, app_password,
                            credential_path, limits, timeouts */ }
pub struct SpacePolicy { pub public_read: bool, pub publish_members: bool }
pub struct SpacePdsAdapter { /* private */ }

impl SpacePdsAdapter {
    pub async fn login(config: SpaceConfig) -> Result<Self, StorageError>;
    pub fn repository_did(&self) -> &str;
    pub fn space_did(&self) -> &str;
    pub async fn create(&self, policy: SpacePolicy) -> Result<SpaceInfo, StorageError>;
    pub async fn get_policy(&self) -> Result<SpacePolicy, StorageError>;
    pub async fn put_policy(&self, policy: SpacePolicy) -> Result<(), StorageError>;
    pub async fn list_members(&self) -> Result<Vec<SpaceMember>, StorageError>;
    pub async fn add_member(&self, member: SpaceMember) -> Result<(), StorageError>;
    pub async fn remove_member(&self, member_did: &str) -> Result<(), StorageError>;
    pub async fn delete(&self) -> Result<(), StorageError>;
    pub async fn export_repo(&self) -> Result<Vec<u8>, StorageError>;
    pub async fn export_repo_verified<'a>(
        &self,
        bytes: &'a [u8],
        repo_signing_key: &RepoVerifyingKey,
        limits: &CarLimits,
    ) -> Result<VerifiedRepoCar<'a>, StorageError>;
}

// keytog-cli::vault
pub struct VaultConfig { /* version, vaultId, repositoryDid, pdsUrl, spaceDid,
                            namespace, takDidKey, principalDeviceDidKey,
                            pkRecovery (base64), replica/anchor/checkpoint paths,
                            recoverySetId, recoveryThreshold, recoveryShareCount,
                            recoveryHolders, lastRestoreDrillAt,
                            lastBackupVerifiedAt, lastBackupManifestPath */ }
```

`VaultConfig` is owner-only JSON with `O_NOFOLLOW`. Pin values come from
enrollment/`vault init`, never from PDS responses. Secrets are never in the
vault file or in argv/env; they are read from a protected file path or stdin.

The exit-code contract is frozen (`0`..`9` in `plans/PHASE-5.md`). `--dry-run`
exits `0` only when the real operation would pass preflight (including
signature/CID checks) and never writes. `--yes` skips confirmation prompts
only. Data goes to stdout, diagnostics to stderr. No prompt when stdin is not a
TTY.

`backup_vault`, `restore_vault`, and `sync_replica` verify `repository_did` and
`vault_id` (`G4`), enumerate and verify source records, upload and verify all
referenced **blobs to `dest` first** (Rule B1), and write non-singleton records
before singleton heads/manifests/indexes. A records-only backup missing a
referenced blob fails with `StorageError::NotFound`.

`restore_vault` refuses a non-empty destination (`StorageError::Conflict`),
re-reads and verifies every record and blob CID from `dest`, runs the
Town/Castle/Keep verifiers and auditors through `RestoreVerifyContext`, and
decrypts a sample per populated private zone to compare plaintext SHA-256
hashes.

`SpacePdsAdapter` stages blobs via `com.atproto.repo.uploadBlob` and executes
record CRUD, `getBlob`/`listBlobs`, and Space administration via
`com.atproto.space.*`. The CLI prints `"Access control only. The Space host can
still read the bytes."` at the public-vs-Space choice. Encryption happens
before any Space upload.

Per-resource lock files (`<root>/.keytog-lock` for `LocalReplicaAdapter`,
`<path>.lock` for each checkpoint log) are acquired in `open()` via safe
`std::fs::File::try_lock()` before `recover_journal()` or
`repair_partial_line()`. A second holder fails with `StorageError::Conflict`
(exit `5`). Plain `export_repo` stays low-level and documented as unverified;
only `export_repo_verified` → `VerifiedRepoCar` supports a verified-CAR claim.

## Shared files and merge order

Both tracks may touch `plans/PHASE-5.md`. Commit narrative-only plan edits
separately; commit a wire or interface change with its plan contract and tests.
The only `Cargo.lock` addition is `clap 4.6.7` (`clap_derive`, `heck`) in
`keytog-cli`; `keytog-core` and `keytog-atproto` gain no external dependency.

1. Track A merges 5.A1–5.A4: CLI foundation, `VaultConfig` + `doctor`/`status`,
   `keytog-core::backup` inventory types, and `keytog-core::car::verify_repo_car`.
2. Track B rebases and merges 5.B1 (Q2 verification log), 5.B2 (safe `FileLock`
   interprocess locks + `StorageAdapter` metadata), and 5.B3 (`SpacePdsAdapter`).
3. Track B merges 5.B4–5.B6: `backup_vault`, `restore_vault`, `sync_replica`,
   `export_repo_verified`, restore-drill harness, and ignored live drills.
4. Track A rebases and merges 5.A5–5.A6: full zone CRUD and backup/restore/space
   CLI wiring + CLI integration tests.
5. Both tracks re-run the full gates on `dev` before the phase is declared
   complete.

Run after every merge:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo check --workspace --all-targets --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo deny check
cargo +1.90.0 check --workspace --all-targets --locked
```

## Coordination rules

- Never run two agents in one worktree.
- Do not sync `target/`; each worktree builds locally.
- Track B waits for 5.B1 (Q2 log) before Space XRPC implementation and for
  Track A's 5.A3–5.A4 (`keytog-core::{backup,car}`) before merging 5.B4–5.B6.
  Track A waits for Track B's 5.B2–5.B5 before merging 5.A5–5.A6.
- Live Public/Space drills are `#[ignore]`; they never run in CI and never read
  the app password from argv, environment, or shell history. The environment
  supplies a path to a protected password file.
- If a Space wire method or CLI exit code changes, update `plans/PHASE-5.md`,
  this split contract, and the affected tests in the same commit.
- Update `CONTEXT.md` and `plans/ROADMAP.md` when settled behavior changes,
  and `plans/STATE-MACHINES.md` for SM-25–SM-30 in the same commit as the
  implementation.
