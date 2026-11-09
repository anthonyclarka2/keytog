# Phase 5 Parallel Split

**Status:** Planned 2026-11-09.
**Execution base:** the `main` commit containing the plan; both worktrees start there.
**Plan:** `plans/PHASE-5.md`.

## Tracks

| Track | Branch | Worktree | Owns |
| --- | --- | --- | --- |
| CLI & backup core | `phase-5-cli-backup` | `.worktrees/phase-5-cli-backup` | `keytog-core` CAR verifier + inventory, `keytog-cli` (clap, vault config, exit codes, zone CRUD), backup/restore engine core |
| Space & sync | `phase-5-space-sync` | `.worktrees/phase-5-space-sync` | `keytog-atproto` `SpacePdsAdapter`, `sync_replica`, verified export, interprocess locks, restore-drill harness |

Track A lands the CLI foundation and CAR verifier first. Track B may start the
Spaces Q2 verification and Space XRPC scaffolding in parallel, then rebases
for the verified-export and restore-drill integration once Track A's core
contracts merge.

## Track A — CLI & backup/restore core

Owns:

- `crates/keytog-core/src/car.rs` (new: `VerifiedRepoCar`, `verify_repo_car`)
- `crates/keytog-core/src/backup.rs` (new: `BackupManifest`, CID inventory, sample-hash helpers)
- `crates/keytog-core/src/lib.rs` (module declarations and re-exports)
- `crates/keytog-core/tests/repo_car.rs`, `backup_inventory.rs` (new)
- `crates/keytog-cli/src/main.rs`, `cli.rs`, `vault.rs`, `doctor.rs`, `backup.rs`, `restore.rs` (new command modules)
- `crates/keytog-cli/Cargo.toml` (`clap` derive — CLI only)
- `crates/keytog-cli/tests/` (new integration tests: exit codes, non-TTY, dry-run, redaction)
- `plans/PHASE-5.md` core sections if the design changes

Implements slices 5.A1–5.A6:

1. CLI foundation (clap parse, frozen exit codes, stdout/stderr split, non-TTY
   guard, `--dry-run`, typed-phrase confirmation, redacted errors).
2. Vault config (owner-only JSON vault file, `doctor`, `status`,
   secret-from-file/stdin).
3. Backup engine (`backup_vault`, `sync_replica` record + blob passes, CID
   inventory, `BackupManifest` versioning).
4. Restore + CAR verification (`verify_repo_car`, `restore_vault`,
   `RestoreReport`, sample-decrypt hash compare).
5. Full zone CRUD (Town/Castle/Keep wiring to repositories, recovery, shred).
6. CLI integration tests pinning the exit-code table and zeroize/non-TTY
   contracts.

No new cryptographic primitive. `keytog-cli` contains no crypto or storage
implementation; it parses args, reads inputs, invokes core + `StorageAdapter`,
and formats output/exit codes.

## Track B — Space & multi-replica sync

Owns:

- `crates/keytog-atproto/src/space.rs` (new: `SpacePdsAdapter`, `SpaceConfig`)
- `crates/keytog-atproto/src/sync.rs` (new: `sync_replica`, `SyncReport`)
- `crates/keytog-atproto/src/backup.rs` (new: backup/restore engine)
- `crates/keytog-atproto/src/lock.rs` (new: interprocess lock domain)
- `crates/keytog-atproto/src/local.rs`, `anchor_store.rs`, `castle_checkpoint.rs`,
  `keep_checkpoint.rs` (lock-domain integration only; no format change)
- `crates/keytog-atproto/src/pds.rs`, `storage.rs` (verified-export helpers, space XRPC shared utilities)
- `crates/keytog-atproto/tests/restore_drill.rs` (new)
- `crates/keytog-atproto/tests/live_pds.rs` (ignored Public + Space drills)
- `plans/PHASE-5.md` storage sections if the design changes

Implements slices 5.B1–5.B6:

1. Spaces Q2 verification log (reference PDS `permissioned-data` branch,
   methods, defaults, credential shape, blob isolation).
2. `SpacePdsAdapter` full lifecycle (create/policy/members/credentials,
   `com.atproto.space.*`, HTTPS/redirect/timeout rules).
3. Multi-replica `sync_replica` (R-1/R-2/R-3 via adapter pairing, CAS
   conflicts, cursor completeness).
4. Verified repo export (`export_repo_verified` → `VerifiedRepoCar`).
5. Interprocess locks closing SM-7/SM-8 (single lock domain, `conflict` on
   second holder).
6. Restore-drill harness (wipe → restore → CID reproduction → sample-hash
   match) + ignored live Public/Space drills.

No new dependency beyond Track A's `clap` (B does not need it). No new XRPC
beyond the Space methods verified in 5.B1.

## Agreed interfaces

These are the cross-track contracts. Change a contract in the same commit as
its implementation and tests.

```rust
// keytog-core::car
pub struct VerifiedRepoCar<'a> { /* parsed CAR, commit, MST root, records */ }
pub fn verify_repo_car<'a>(
    bytes: &'a [u8],
    repository_did: &str,
    limits: &CarLimits,
) -> Result<VerifiedRepoCar<'a>, CarError>;

// keytog-core::backup
pub struct BackupManifest { /* version, vaultId, repositoryDid, namespace,
                               records[{collection, rkey, recordCid}],
                               blobs[{blobCid, size}] */ }
pub struct RestoreReport { /* counts, sample hashes, rollback_checked,
                              missing */ }

// keytog-atproto::backup / sync
pub async fn backup_vault<A: StorageAdapter, B: StorageAdapter>(
    source: &A, dest: &B, limits: &BackupLimits,
) -> Result<BackupManifest, StorageError>;

pub async fn restore_vault<A: StorageAdapter, B: StorageAdapter>(
    source: &A, dest: &B, manifest: &BackupManifest,
    limits: &BackupLimits,
) -> Result<RestoreReport, StorageError>;

pub async fn sync_replica<A: StorageAdapter, B: StorageAdapter>(
    source: &A, dest: &B, limits: &BackupLimits,
) -> Result<SyncReport, StorageError>;

// keytog-atproto::space
pub struct SpaceConfig { /* pdsUrl, expectedDid, spaceDid,
                            credentialPath, limits */ }
pub struct SpacePolicy { pub public_read: bool, pub publish_members: bool }
pub struct SpacePdsAdapter; // implements StorageAdapter

impl SpacePdsAdapter {
    pub async fn create(&self, policy: SpacePolicy) -> Result<SpaceInfo, StorageError>;
    pub async fn get_policy(&self) -> Result<SpacePolicy, StorageError>;
    pub async fn put_policy(&self, policy: SpacePolicy) -> Result<(), StorageError>;
    pub async fn list_members(&self) -> Result<Vec<SpaceMember>, StorageError>;
    pub async fn add_member(&self, member: SpaceMember) -> Result<(), StorageError>;
    pub async fn remove_member(&self, memberDid: &str) -> Result<(), StorageError>;
}

// keytog-cli::vault
pub struct VaultConfig { /* version, vaultId, repositoryDid, pdsUrl, namespace,
                            takDidKey, pkRecovery, replica/anchor/checkpoint paths */ }
```

`VaultConfig` is owner-only JSON with `O_NOFOLLOW`. Pin values come from
enrollment/`vault init`, never from PDS responses. Secrets are never in the
vault file or in argv/env; they are read from a protected file path or stdin.

The exit-code contract is frozen:

```text
0 success (verified)        5 conflict (CAS/already-exists)
1 usage                     6 resource limit
2 config                    7 not found
3 auth                      8 transport
4 verification              9 internal
```

`--dry-run` exits 0 only when the real operation would pass preflight
(including signature/CID checks) and never writes. `--yes` skips confirmation
prompts only. Data goes to stdout, diagnostics to stderr. No prompt when
stdin is not a TTY.

Backup is two passes: records pass first (enumerate, verify CIDs, journaled
`apply_writes`), then a separate blob pass (enumerate referenced `BlobRef`s,
verify raw CIDs). A records-only backup is incomplete and fails.

Restore refuses a non-empty destination (`conflict`), imports records then
blobs into a fresh destination, verifies every CID, runs Town/Castle/Keep
verifiers, verifies the CAR commit/MST when `export_repo` bytes are involved,
then decrypts a random sample per zone and compares plaintext hashes.

`SpacePdsAdapter` uses `com.atproto.space.*`. The CLI prints "Access control,
not confidentiality. The Space host can still read the bytes." at the
public-vs-Space choice. Encryption happens before any Space upload.

The single lock domain (`.keytog-lock` in the replica root) guards the
replica journal and all four checkpoint logs. A second holder fails with
`conflict`. The plain `export_repo` stays low-level and documented as
unverified; only `export_repo_verified` → `VerifiedRepoCar` supports a
verified-restore claim.

## Shared files and merge order

Both tracks may touch `plans/PHASE-5.md`. Commit narrative-only plan edits
separately; commit a wire or interface change with its plan contract and tests.
The only `Cargo.lock` addition is `clap` (+ derive deps) in `keytog-cli`;
`keytog-core` and `keytog-atproto` gain no dependency.

1. Track A merges 5.A1–5.A2: CLI foundation, vault config, `doctor`/`status`.
2. Track B rebases and merges 5.B1 (Q2 verification log), 5.B2 (Space adapter),
   and 5.B5 (locks).
3. Track A merges 5.A3–5.A4: backup engine, CAR verifier, restore core.
4. Track B rebases and merges 5.B3–5.B4 and 5.B6: `sync_replica`, verified
   export, restore-drill harness, ignored live drills.
5. Track A merges 5.A5–5.A6: full zone CRUD wiring, CLI integration tests.
6. Both tracks re-run the full gates on `main` before the phase is declared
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
- Track B waits for the Q2 log (5.B1) before Space XRPC implementation; track
  A waits for `VerifiedRepoCar` before restore claims.
- Live Public/Space drills are `#[ignore]`; they never run in CI and never read
  the app password from argv, environment, or shell history. The environment
  supplies a path to a protected password file.
- If a Space wire method or CLI exit code changes, update `plans/PHASE-5.md`,
  this split contract, and the affected tests in the same commit.
- Update `CONTEXT.md` and `plans/ROADMAP.md` when settled behavior changes,
  and `plans/STATE-MACHINES.md` for SM-25–SM-30 in the same commit as the
  implementation.
