# Phase 5 Parallel Split

**Status:** Planned 2026-11-09; revised 2026-11-22 after the file integrity and security review. Track A 5.A1–5.A6 and Track B 5.B2/5.B4/5.B5 (CAR path)/5.B6 (local drill) are in `opencode-phase-5` as of 2026-11-23; 5.B2b/5.B3 are under review.
**Execution base:** `dev` containing this revised plan; both worktrees start there.
**Plan:** `plans/archive/PHASE-5.md` and [the integrity review](REVIEW-2026-11-22-PHASE-5-INTEGRITY.md).

## Tracks

| Track | Branch | Worktree | Owns |
| --- | --- | --- | --- |
| CAR/STAR verifiers, backup inventory & CLI | `phase-5-cli-backup` | `.worktrees/phase-5-cli-backup` | `keytog-core` CAR verifier (`car.rs`), STAR/LtHash/HPKE-MAC/RFC 9421 verifier (`star.rs`, `5.A4b`, `SM-47`), backup manifest/report types (`backup.rs`), Space Type Lexicons (`lexicons/dev/keytog/{castle_space,keep_space}.json`), `keytog-cli` (`clap`, `VaultConfig`, exit codes, zone CRUD), root `Cargo.toml`/`Cargo.lock` (`clap`, `blake3`, `hmac`) |
| Locks, OAuth/DPoP, Space & multi-replica sync | `phase-5-space-sync` | `.worktrees/phase-5-space-sync` | `keytog-atproto` safe `FileLock` (`lock.rs`), OAuth 2.1 + RFC 9449 DPoP (`pds.rs`, `5.B2b`, `SM-33`, moved from Phase 6 per OD-1), `SpacePdsAdapter` (`space.rs`, `SM-28`, OD-2/OD-3/OD-5), `backup_vault`/`restore_vault` (`backup.rs`), `sync_replica` (`sync.rs`), `export_repo_verified` (CAR + STAR), restore-drill harness |

Track A lands the `keytog-core` CAR verifier and backup manifest/report types
plus the CLI foundation first. Track B starts the Spaces Q2 verification log,
safe `FileLock` interprocess locks, and validated Space capability fixtures in parallel, then
rebases on Track A's `keytog-core::{car,backup}` types to land `backup_vault`,
`restore_vault`, `sync_replica`, `export_repo_verified`, and the restore-drill
harness before Track A wires the final CLI commands and integration tests.

## Track A — CAR verifier, backup inventory & CLI

Owns:

- `Cargo.toml` and `Cargo.lock` (add `clap 4.6.7` with `derive` for `keytog-cli`,
  and vetted `blake3` + `hmac` for `keytog-core::star` per OD-4)
- `crates/keytog-core/src/car.rs` (new: `RepoVerifyingKey`, `CarLimits`,
  `VerifiedRepoCar`, `CarError`, `verify_repo_car` with `atproto#5975` pruned-tree
  and canonical-prefix invariants)
- `crates/keytog-core/src/star.rs` (new, `5.A4b`, `SM-47`: `KemVerifyingKey`,
  `StarLimits`, `VerifiedSpaceStar`, `SpaceCommitMacHeaders`, `StarError`,
  `derive_space_mac_secret`, `verify_space_repo_star`, RFC 9421 helpers)
- `lexicons/dev/keytog/castle_space.json`, `keep_space.json` (new Space Type Lexicons)
- `crates/keytog-core/src/backup.rs` (new: `VAULT_COLLECTIONS`, `BackupLimits`,
  `BackupManifest`, `BackupRecordEntry`, `BackupBlobEntry`, `VerifiedSample`,
  `RestoreReport`, `SyncReport`, private sample verification helpers)
- `crates/keytog-core/src/lib.rs` (module declarations and re-exports)
- `crates/keytog-core/tests/repo_car.rs`, `space_star.rs`, `backup_inventory.rs`,
  `vectors/spaces_vectors.json` (new)
- `crates/keytog-cli/Cargo.toml` (`clap`, `keytog-core`, `keytog-atproto`,
  `tokio`, `serde`, `serde_json`, `zeroize`, `thiserror`, `libc`)
- `crates/keytog-cli/src/main.rs`, `cli.rs`, `vault.rs`, `doctor.rs`,
  `town.rs`, `castle.rs`, `keep.rs`, `backup.rs`, `space.rs`, `error.rs` (new)
- `crates/keytog-cli/tests/` (new integration tests: exit codes `0`..`9`,
  non-TTY, `--dry-run`, typed confirmation, lock contention, redaction)
- `plans/archive/PHASE-5.md` core/CLI sections if the design changes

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
  `castle_checkpoint.rs`, `keep_checkpoint.rs` (`FileLock` integration before recovery/repair, read-only inspection, and durable local recovery)
- `crates/keytog-atproto/src/pds.rs`, `storage.rs` (`StorageAdapter::{repository_did, vault_id}`,
  `export_repo_verified`, `extract_atproto_repo_key`, `StorageError::RollbackUnchecked`,
  `StorageError::FormatVersionMismatch`)
- `crates/keytog-atproto/src/lib.rs` (module declarations and re-exports)
- `crates/keytog-atproto/tests/restore_drill.rs` (new)
- `crates/keytog-atproto/tests/live_pds.rs` (ignored Public + Space drills)
- `plans/archive/PHASE-5.md` storage sections if the design changes

Implements slices 5.B1–5.B6 (including `5.B2b` OAuth/DPoP moved from Phase 6 per OD-1):

1. Spaces Q2 verification log and reference fixtures (recorded in `PHASE-5.md`
   from Proposal 0016 `b54ec685` and `permissioned-data` `9ded2074`; re-verify
   on 2026-12-01 Public Beta).
2. Safe interprocess locks (`FileLock` via `std::fs::File::try_lock()`) closing
   SM-7/SM-8/SM-22/SM-25 (`<root>/.keytog-lock` for `LocalReplicaAdapter`,
   `<path>.lock` for each checkpoint store) + `StorageAdapter::{repository_did, vault_id}`.
2b. OAuth 2.1 + RFC 9449 DPoP (`DpopKey`, `PdsAuth::OAuthDpop`, `SessionV2`, `SM-33`,
   `space:` + standalone `blob:` scopes, `4xx` `use_dpop_nonce` retry, mandatory
   `DPoP-Nonce` header check, opaque access tokens).
3. `SpacePdsAdapter` (`SM-28`, OD-1–OD-5) over 2026-11-12 `com.atproto.space.*`
   / `com.atproto.memberspace.*` / `com.atproto.personalspace.policy` Lexicons
   (`connect`, `create_space`, `get_space`, `update_space`, `put_members`,
   `list_members`, `remove_members`, `delete_space`, `authorize_space_sync` +
   RFC 9421, non-CAS singleton lock/verify, `export_repo` STAR, `export_repo_verified`).
4. `backup_vault`, `restore_vault` (with `RestoreVerifyContext` and Rule B1
   blob-before-record destination writes), and `sync_replica` (with CAS
   divergence detection).
5. Verified repo export (`PublicPdsAdapter::export_repo_verified` → `VerifiedRepoCar`,
   `SpacePdsAdapter::export_repo_verified` → `VerifiedSpaceStar`, plus
   `extract_atproto_repo_key` and `extract_atproto_kem_key`).
6. Restore-drill harness (seed → verify durable backup → isolate original source → restore into clean Public,
   Space, and Local adapters → CID reproduction → verifier/auditor → sample
   plaintext SHA-256 match) + ignored live Public/Space drills.

No new dependency in `keytog-atproto`.

## Agreed interfaces

These are the cross-track contracts. Change a contract in the same commit as
its implementation and tests.

The [Phase 5 plan](PHASE-5.md) owns the core and adapter interfaces. Before
Track A commits the backup types and Track B starts transfer implementation,
agree on the following boundaries in those interfaces.

- Track A owns bounded inventory validation, repository CAR verification
  (`keytog-core::car`, `SM-29`), Space STAR/LtHash/HPKE-MAC/RFC 9421
  verification (`keytog-core::star`, `5.A4b`, `SM-47`, OD-4), Space Type
  Lexicons (`castle_space.json`, `keep_space.json`), and the CLI contracts for
  protected output, private sample evidence and redacted reports. Only
  validated input may cross into plan construction.
- Track B owns OAuth 2.1 + RFC 9449 DPoP (`5.B2b`, `SM-33`, OD-1), source
  revision capture, typed adapter capabilities, trust context construction,
  record authorization, destination CAS (and Space singleton local `FileLock`
  + pre-write `getLatestCommit` + post-write CID read-back per OD-2), recovery,
  and publication. A revision token protects a destination transition and
  supplies no rollback assurance. Use the existing optional
  `StorageAdapter::repository_did` contract and reject missing identity where
  a verified transfer requires it.
- Track A and Track B pin the interface for non-mutating checkpoint reads,
  protected signed-history recovery evidence, and transfer results that
  distinguish inventory verification from verified drill success. Test the
  CLI against the same trust and failure gates exercised by Track B.
- Track B owns the recipient-only Castle session seam if session logic
  changes. Track A wires the explicit sharing mode and tests decryption
  with the recipient and an excluded active member.
- Track B completes Q2 auth, export format, placement and isolation checks
  before Space implementation (pinned to Proposal 0016 `b54ec685` /
  `permissioned-data` `9ded2074`, re-verified on 2026-12-01 Public Beta). Use
  actual reference fixtures for the tested profile. Track A only exposes
  capabilities supported by that profile.
- Track B records each adapter’s snapshot semantics, durable commit point,
  interrupted-operation recovery and supported batch limits before 5.B4.
  Merge the non-destructive drill and two-replica terminal-state tests
  before wiring destructive commands.

## Shared files and merge order

Both tracks may touch `plans/archive/PHASE-5.md`. Commit narrative-only plan edits
separately; commit a wire or interface change with its plan contract and tests.
The `Cargo.lock` additions are `clap 4.6.7` (`clap_derive`, `heck`) in
`keytog-cli`, and vetted `blake3` + `hmac` in `keytog-core` (for `keytog-core::star`,
OD-4); `keytog-atproto` gains no external dependency.

1. Track A merges 5.A1–5.A4b: CLI foundation, `VaultConfig` + `doctor`/`status`,
   `keytog-core::backup` inventory types, `keytog-core::car::verify_repo_car`,
   and `keytog-core::star` + Space Type Lexicons.
2. Track B rebases and merges 5.B1 (Q2 verification log), 5.B2 (safe `FileLock`
   interprocess locks + `StorageAdapter` metadata), 5.B2b (OAuth 2.1 + DPoP,
   `SM-33`, OD-1), and 5.B3 (`SpacePdsAdapter`).
3. Track B lands 5.B5 verified export before enabling remote source paths in
   5.B4. Land the isolated local transfer gates before remote paths, then
   5.B6 with the restore-drill harness and ignored live drills.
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
- Track B waits for 5.B1 (Q2 compatibility gate) before Space XRPC implementation and for
  Track A's 5.A3–5.A4 (`keytog-core::{backup,car}`) before merging 5.B4–5.B6.
  Track A waits for Track B's 5.B2–5.B5 before merging 5.A5–5.A6.
- Live Public/Space drills are `#[ignore]`; they never run in CI and never read
  credentials from argv, environment, or shell history. The environment
  supplies paths to protected files for the supported profile.
- If a Space wire method or CLI exit code changes, update `plans/archive/PHASE-5.md`,
  this split contract, and the affected tests in the same commit.
- Update `CONTEXT.md` and `plans/archive/ROADMAP.md` when settled behavior changes,
  and `plans/STATE-MACHINES.md` for SM-25–SM-30 and SM-48 in the same commit as the
  implementation.
