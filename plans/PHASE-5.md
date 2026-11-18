# Phase 5: Multi-Replica Sync, Spaces, Restore Drill, and CLI

**Status:** Planned 2026-11-09. Pending execution.
**Execution base:** the `dev` commit containing this plan; both worktrees start there.
**Seams under test:** Seam 1 (`keytog-core` CAR verifier, backup inventory, CID/hash helpers), Seam 2 (`keytog-atproto` `SpacePdsAdapter`, `sync_replica`, locks, restore-drill harness), and the `keytog-cli` thin adapter (command surface, exit codes, config).

## Goal

Close the ROADMAP Phase 5 criterion: full account deletion + restore drill from `LocalReplicaAdapter` reproduces all record/blob CIDs and decrypts a sample to matching hashes; CLI passes non-TTY/stdout/stderr/zeroize tests.

- Multi-replica sync (R-1/R-2/R-3) via `sync_replica(source, dest)`: records pass plus a separate blob pass. The PDS (R-1) stays the least trusted replica; a second `PublicPdsAdapter`/`SpacePdsAdapter` is R-2; `LocalReplicaAdapter` is the R-3 principal mirror.
- `SpacePdsAdapter` with full Space lifecycle.
- CAR commit/MST verification of `sync.getRepo` before any "verified restore" claim.
- Interprocess locks closing SM-7/SM-8.
- A shippable `keytog` CLI with full zone CRUD and a frozen exit-code contract.

No new cryptographic primitive. One new dependency family: `clap` (CLI only).

## Confirmed Phase 5 choices (2026-11-09)

| Choice | Decision |
| --- | --- |
| CLI surface | **Full zone CRUD**, not MVP. `vault init`, Town publish/verify, Castle member/device/grant/revoke, Keep write/recover/shred, backup/restore, `doctor`/`status`. |
| Spaces | **Full lifecycle** in `SpacePdsAdapter`: create, policy (`publicRead:false`, `publishMembers:false`), member add/remove, credential minting, space blob access. Existence of a Space never implies confidentiality. |
| Anchoring | **Local only.** Local anchor/head/index checkpoints stay the freshness source. Rekor/RFC 3161/witness repos are deferred; CLI must surface `rollback_checked` and the phrase "local checkpoint, not an external witness". |
| Tracks | **Two tracks** like Phases 2–4. Track A = CLI/config/backup-restore core; Track B = Space/sync/CAR verification. See `plans/PHASE-5-SPLIT.md`. |
| Parser/config | **`clap` derive + JSON vault file**, owner-only. Secrets only via protected file or stdin, never argv/env. |
| Restore gate | Restore refuses to overwrite a live replica. It restores into a fresh directory, verifies every record CID and blob raw CID, runs Town/Castle/Keep verifiers, verifies the CAR commit/MST, then decrypts a random sample per zone and compares plaintext hashes. Only then does it report success. |
| Backup manifest | The backup carries a CID inventory (records + blobs) plus the existing encrypted indexes as the catalog. The manifest file is owner-only locally and is **never** uploaded to a PDS as a record. No new backup passphrase KDF. |

## Scope

### In scope

- **CLI foundation** (before the first user-facing flow): explicit `--zone` on every zone command, `--dry-run` that runs all preflight (including signature/CID checks), typed-phrase confirmation for revoke/rotate/shred/restore (not `[y/N]`), stdout=data / stderr=diagnostics, no prompt when stdin is not a TTY, documented exit codes (below), error redaction (tokens redacted, control characters stripped, length-bounded), no secret in argv/env/logs/stdout.
- **Vault config**: owner-only JSON vault file (`O_NOFOLLOW`, 0600 on Unix); `doctor` and `status` (expected DID, PDS URL, namespace placeholder block, vault ID, anchor age + `rollback_checked`, recovery set ID + holder list + last drill, backup last-verified + missing blobs, binary/format version, PDS-in-`rotationKeys` warning stub when a PLC query is available).
- **`keytog-core`**: `VerifiedRepoCar` CAR verifier (header → commit signature → MST root → record CIDs, fail closed), backup inventory types, CID inventory + plaintext-hash sample helpers.
- **`keytog-atproto`**: `SpacePdsAdapter` (full lifecycle), `sync_replica`, backup/restore engine, interprocess locks for replica + anchor/head/index stores, restore-drill harness.
- **`keytog-cli`**: full CRUD wiring Town/Castle/Keep repositories, recovery ceremony, shred command, Space-vs-public choice prompt with the confidentiality caveat.

### Out of scope

- S3/object-store R-2 backend (a second `PublicPdsAdapter` or `SpacePdsAdapter` is R-2 in Phase 5; S3 stays a follow-up).
- Background backup scheduler. Cadence stays caller-controlled.
- Rekor/RFC 3161/witness repos, OAuth/DPoP (app-password Bearer only).
- `pk_recovery` rotation/re-split, second vault per repository, `createSignedCommit`/`importRepo` migration promises (document as blocked; never claim client-signed migration on a hosted PDS).
- Production `dev.keytog.*` replacement. Production writes stay blocked by convention until the namespace is replaced.

## New dependencies and boundaries

- Add `clap` 4 with `derive` to `keytog-cli` only. No `clap` in `keytog-core` or `keytog-atproto`.
- No new cryptographic primitive and no new crypto crate. CAR verification stays on `atproto-dasl` (CAR/CID) + `p256` (low-S commit verification). Backup inventory reuses `tck-frame/v1`, `datamodel::record_cid`, `atproto_dasl::compute_raw_cid`, and existing epoch-wrap code.
- `keytog-core` never imports `keytog-atproto` or `keytog-cli`. `keytog-cli` never implements crypto or storage itself; it parses args, reads inputs, invokes core + `StorageAdapter`, and formats output/exit codes.
- `LocalReplicaAdapter` stores format version, vault ID, and repository DID; backup/restore must check them (`G4`) before any import and refuse on mismatch.

## Core types and contracts

### Vault file

Owner-only JSON (versioned). Pinned values come from `vault init`/enrollment, never from PDS responses:

```json
{
  "version": 1,
  "vaultId": "0192f03a-7c8b-7000-8000-112233445566",
  "repositoryDid": "did:plc:…",
  "pdsUrl": "https://bsky.social",
  "namespace": "dev.keytog",
  "takDidKey": "did:key:…",
  "principalDeviceDidKey": "did:key:…",
  "pkRecovery": "<hex-or-base64 XWing public key>",
  "replicaPath": "/abs/path/to/replica",
  "anchorPath": "/abs/path/to/anchors.jsonl",
  "castleCheckpointPath": "/abs/path/to/castle.head.jsonl",
  "keepCheckpointPath": "/abs/path/to/keep.head.jsonl",
  "keepIndexPath": "/abs/path/to/keep.index.jsonl"
}
```

Secrets (`appPassword`, `K_root`, shares, private keys) are never in the vault file. They are read from a protected file (0600, `O_NOFOLLOW`) or stdin into `Zeroizing` buffers. App passwords are never accepted via argv or environment variables.

### Exit-code contract (frozen)

```text
0  success (operation completed and verified)
1  usage (bad argv, unknown flag, missing required flag)
2  config (missing/invalid vault file, namespace placeholder that blocks production writes, format-version mismatch)
3  auth (wrong expected DID, bad token, dead session, redirect/HTTP violation)
4  verification (bad signature/CID/AAD, attacker mutation rejected, rollback unchecked where checked is required)
5  conflict (already-exists, swap_cid/CAS conflict, stale head)
6  resource limit (page/blob/count/depth/node cap exceeded)
7  not found (record/blob missing, backup manifest missing a blob)
8  transport (XRPC/HTTP/timeout, PDS refused service)
9  internal (invariant/canonicalization failure, unknown)
```

Rules: data on stdout, diagnostics on stderr; no prompt when stdin is not a TTY (fail with `usage`); `--yes` skips confirmation prompts only, never verification; `--dry-run` exits 0 only when the real operation would pass preflight (including signature/CID checks) and never writes. Every command documents its codes in `--help`; tests pin the mapping.

### Backup / restore engine (`keytog-atproto`)

```rust
pub struct BackupLimits { /* record, blob, byte, depth, node caps */ }
pub struct BackupManifest { /* version, vaultId, repositoryDid, namespace,
                               records[{collection, rkey, recordCid, epoch?,
                                        objectId?}], blobs[{blobCid, size}] */ }
pub struct RestoreReport { /* counts, verified sample hashes, rollback_checked,
                              missing: Vec<MissingBlob> */ }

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
```

Backup is two passes, mirroring SPEC §13.3: (1) records pass (enumerate `list_records` per collection, verify each record CID, stream into dest journals), then (2) blob pass (enumerate referenced `BlobRef`s from every record, fetch each blob once, verify raw CID, upload to dest). A records-only backup is incomplete and must fail the manifest's blob check (`G2`). The CAR contains no blobs; the blob pass is mandatory and tested separately.

Restore is the mirror: fresh-dest only (refuses non-empty dest with `conflict`), import records, import blobs, recompute every CID, run the Town/Castle/Keep verifiers, verify the CAR commit/MST when `export_repo` bytes are involved, then decrypt a random sample per zone and compare plaintext hashes. `RestoreReport` names every verified sample so a reviewer can see the drill ran.

Encrypted-manifest note: the per-zone indexes (`CKP1` headers, `KIP1` index, Castle `citem` headers) are the encrypted catalog. The backup manifest is a local owner-only file and is never published as a record; it carries CIDs only (no filenames, no plaintext metadata), satisfying SPEC §13.3 step 3 without a new KDF.

### SpacePdsAdapter

```rust
pub struct SpaceConfig { /* pdsUrl, expectedDid, spaceDid, credentialPath, limits */ }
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
```

Uses `com.atproto.space.*` for `getBlob`/`listBlobs` and space record XRPC; creation/policy/members use the Space Authority's online `#atproto` key endpoints. Credentials are short-lived JWTs read from a protected file or minted per session; they are never logged. The CLI prints "Access control, not confidentiality. The Space host can still read the bytes." at the public-vs-Space choice and for every Space status output.

Blocking precondition 5.B1 (Spaces Q2 verification): against the reference PDS `permissioned-data` branch, confirm the method list, `publicRead`/`publishMembers` semantics, credential mint/response shape, and that `sync.getBlob`/`listBlobs` exclude space-only blobs. Record the branch commit and date in `PHASE-5.md`; if a capability is absent on the target operator, the adapter must return `NotFound`/`Auth` rather than falling back to the public repo.

### CAR verifier (`keytog-core`)

```rust
pub struct VerifiedRepoCar<'a> { /* parsed CAR, commit, root, records */ }
pub fn verify_repo_car<'a>(
    bytes: &'a [u8],
    repository_did: &str,
    limits: &CarLimits,
) -> Result<VerifiedRepoCar<'a>, CarError>;
```

Parses the CAR, recomputes the signed commit root, verifies the commit signature (low-S) against the DID's `#atproto` public key, walks the MST root, and checks every record CID. The raw bytes from `PublicPdsAdapter::export_repo` / `SpacePdsAdapter::export_repo` are **untrusted** until `verify_repo_car` passes. Adapter inherent `export_repo_verified()` returns `VerifiedRepoCar`; plain `export_repo` stays for low-level access and its docs must say "unverified — do not claim a verified restore from these bytes".

### Interprocess locks (closing SM-7/SM-8)

One lock domain (`.keytog-lock` file in the replica root, `flock`-style via `libc::flock`, or the platform equivalent with the same semantics) guards: `LocalReplicaAdapter` journals, the Town anchor log, Castle head store, Keep head store, and Keep index store. A second process opening the same root fails with `conflict` before any write; it never corrupts a journal. Same-instance `RwLock` behavior stays for intra-process threads. Crash recovery (journal rollback, partial-line repair) is unchanged; the lock is the acquisition point, not a journal rewrite.

## CLI command surface (full CRUD)

All commands accept `--vault <path>` (default: `./keytog.vault.json` with an absolute-path sign-off prompt is forbidden on non-TTY; on non-TTY, require `--vault`), `--dry-run`, and `--yes`. Secrets come only from `--app-password-file`, `--share-dir`, `--signer-file`, or stdin. Zone is an explicit required flag (`--zone town|castle|keep`); there is no implicit default zone and no `remove` verb that means "delete record" and "crypto-shred" interchangeably (`G9`/`I9`).

| Group | Commands (each documents exit codes + consequence) |
| --- | --- |
| Vault | `vault init` (creates pins, TAK/Publisher keys, vault file), `doctor`, `status`, `vault checkpoint` (explicit anchor/head/index checkpoint; caller-chosen cadence) |
| Town | `town publish --payload-file`, `town verify`, `town list` (cursor-capped) |
| Castle | `castle add-member`, `castle add-device`, `castle revoke-member`, `castle revoke-device`, `castle grant`, `castle verify`, `castle list`, `castle read` |
| Keep | `keep write`, `keep list`, `keep read`, `keep recover` (exact-`k` subset picker), `keep shred` (typed phrase), `keep rotate` |
| Sync/backup | `backup create`, `backup verify`, `restore` (fresh dest only), `restore drill` (wipe + restore + sample-hash compare), `space create`, `space policy`, `space members`, `sync` |

Consequence copy is required on every mutating command (USER-MISTAKES §2): "Readable by anyone on the network" (Town), "Encrypted, readable by Castle members" (Castle), "Encrypted, readable only by your devices" (Keep), "Stops future access. Objects this member already decrypted stay readable.", "Destroys the key material permanently, including backups.", "Access control only. The Space host can still read the bytes.", "Records only. Blobs need a separate backup pass.", "Local checkpoint. Not an external witness."

## New state machines (registry additions)

| ID | Machine / commit point | State tuple | Legal transitions | Status target |
| --- | --- | --- | --- | --- |
| SM-25 | Interprocess lock domain (`local.rs`, `anchor_store.rs`, `castle_checkpoint.rs`, `keep_checkpoint.rs`) | lock file + holder PID | acquire (fail on hold) → hold → release; crash → OS releases; no journal edit under a held lock by a second holder | **Before Phase 5 CLI use** |
| SM-26 | Backup (`backup_vault`) | (manifest version, record cursor set, blob set, journal) | enumerate → verify record CIDs → write manifest → blob pass → fsync manifest (commit) | **Planned** |
| SM-27 | Restore (`restore_vault`) | (dest vault/DID, record cursor, blob cursor, verified sample hashes) | fresh dest → import records → import blobs → verify CIDs → verify verifiers → sample-decrypt (commit = verified report) | **Planned** |
| SM-28 | Space credential (`SpacePdsAdapter`) | (minted JWT, expiry, space DID, member set) | mint → use (HTTPS, expected DID) → expire/revoke; member change → new credential epoch | **Planned** |
| SM-29 | Repo CAR verification | (CAR bytes, commit root, MST root, record CIDs) | parse → commit-sig verify → MST walk → record CID checks (fail closed at each step) | **Planned** |
| SM-30 | Vault config + CLI session | (vault file version, lock holder, rollback_checked, backup report) | init → checkpoint → verify → backup → restore → drill; each transition names its commit point | **Planned** |

## Track A — CLI & backup/restore core (`keytog-core` + `keytog-cli`, Seam 1 + CLI seam)

### Slice 5.A1 — CLI foundation

**Test (Red):**

- `clap` parse: every command rejects an unknown flag (`usage` exit 1); secret flags (`--password`, `--share`, `--k-root`) are rejected on parse; help text lists exit codes and consequences.
- stdout carries only machine data; diagnostics go to stderr (captured separately in tests).
- Non-TTY stdin never prompts: a destructive command without `--yes`/typed phrase fails `usage` instead of hanging.
- `--dry-run` on a preflight failure exits non-zero; on success exits 0 without writing.
- Error text redacts tokens/passwords, strips control chars, caps length (reuse Phase 2 redaction).

**Implementation (Green):**

- `keytog-cli` with `clap` derive, `ExitCode` mapping to the frozen table, `XKeytogError` redaction, `--dry-run`/`--yes` + typed-phrase helpers.

### Slice 5.A2 — Vault config, `doctor`, `status`

**Test (Red):**

- Vault JSON round-trip; v1 version pin; 0600 + `O_NOFOLLOW` enforced; symlink vault file rejected; relative-path ambiguity rejected or sign-off printed.
- `doctor` reports DID/handle/PDS, namespace placeholder block, vault ID, anchor/head/index age + `rollback_checked`, recovery set ID/held count/last drill, backup last-verified + missing blobs, binary/format version.
- Secret-file inputs require 0600 on Unix and are read into zeroizing buffers; missing file is `config` exit 2.
- No secret bytes in `Debug`, logs, or error text.

**Implementation (Green):**

- `vault.rs` (`VaultConfig` serde, preflight), `doctor`/`status` renderers, secret-file helpers.

### Slice 5.A3 — Backup engine

**Test (Red):**

- Backup of a Town+Castle+Keep fixture copies every record and every referenced blob exactly once (blob pass is separate; a records-only backup fails the manifest blob check).
- Blob byte corruption in the source is caught by raw-CID recomputation; missing blob is `NotFound` with the `objectId` named.
- Backup into a vault/DID-mismatched dest is refused before any write.
- Two sequential backups are idempotent (same manifest CIDs).

**Implementation (Green):**

- `backup_vault`/`sync_replica` over `StorageAdapter` with journaled `apply_writes`; `BackupManifest` versioning.

### Slice 5.A4 — Restore + CAR verification

**Test (Red):**

- `verify_repo_car` accepts a genuine `export_repo` CAR; rejects flipped payload, forged commit sig, wrong MST root, swapped record, CIDv0 `$link`, and over-limit depths.
- Restore into a non-empty dest fails `conflict`.
- Restore into a fresh dest reproduces every record/blob CID; random sample per zone decrypts to the stored plaintext hash.
- `RestoreReport` carries sample hashes and `rollback_checked`; partial restore never reports success.

**Implementation (Green):**

- `keytog-core::car::verify_repo_car`, `restore_vault`, `RestoreReport`.

### Slice 5.A5 — Full zone CRUD

**Test (Red):**

- Town publish/verify, Castle add/revoke/grant, Keep write/recover/shred paths exercised end-to-end on `LocalReplicaAdapter` + `MemoryAdapter`.
- `keep recover` requires exactly `k` shares (`WrongShareCount` otherwise); CLI names the subset picker.
- `keep shred` requires the typed phrase; without it, no record is deleted.
- Every mutating command prints its consequence line (asserted in stdout/stderr capture).

**Implementation (Green):**

- Command handlers wiring `TownRepository`/`CastleRepository`/`KeepRepository`, `CastleSessionExecutor`/`KeepSessionExecutor`, checkpoints.

### Slice 5.A6 — CLI integration tests

**Test (Red):**

- Argv-secret rejection, exit-code pinning per failure class, non-TTY no-hang, dry-run codes, lock contention (`conflict`), redaction.

**Implementation (Green):**

- `keytog-cli/tests/` with `assert_cmd`-free subprocess harness (std-only; `wiremock` stays dev-only).

## Track B — Space & multi-replica sync (`keytog-atproto`, Seam 2)

### Slice 5.B1 — Spaces Q2 verification

**Test (Red):**

- A written Q2 log in `PHASE-5.md` naming the `permissioned-data` branch commit, the `com.atproto.space.*` methods, `publicRead`/`publishMembers` defaults, credential mint shape, and `getBlob`/`listBlobs` space-isolation behavior on the reference PDS.
- An ignored probe test that lists/create-checks (or safely skips when unconfigured) a test Space under the dedicated test account; it performs no network I/O in CI.

**Implementation (Green):** Documentation + probe; no adapter code yet.

### Slice 5.B2 — `SpacePdsAdapter`

**Test (Red):**

- CRUD parity with `PublicPdsAdapter` tests (records, `applyWrites`, blob upload CID check, XRPC error mapping) through `com.atproto.space.*`.
- Credential expiry forces refresh; wrong space DID is `auth`; HTTP outside loopback rejected; redirects on credential-bearing requests refused.
- Empty-policy and member-list edge cases; full lifecycle create → policy → add/remove member → delete.

**Implementation (Green):**

- `space.rs` with Space XRPC client, `SpaceConfig`, per-session credential holder.

### Slice 5.B3 — Multi-replica sync

**Test (Red):**

- `sync_replica` from LocalReplica → Public, LocalReplica → Space, and Public → fresh Local all converge to identical record/blob CID sets.
- Cursor pagination reaches the full collection; repeated cursors and limit overflows rejected.
- Interleaved writes on both sides fail with `conflict` (CAS), never silent overwrite.

**Implementation (Green):**

- `sync_replica` + `SyncReport`; R-2/R-3 modeling via adapter pairing only.

### Slice 5.B4 — Verified repo export

**Test (Red):**

- `export_repo_verified` returns a `VerifiedRepoCar` for genuine bytes and fails closed for every hostile mutation (flipped byte, forged commit, swapped MST root, truncated CAR).
- Docs/lint: no caller may pattern-match an unverified `export_repo` as proof of a verified restore (type-level).

**Implementation (Green):**

- Adapter inherent verified helpers; plain `export_repo` docs updated.

### Slice 5.B5 — Interprocess locks

**Test (Red):**

- A second adapter/process opening the same replica root while the first holds the lock fails `conflict`; same-instance threads still serialize via `RwLock`.
- Lock file create is owner-only + `O_NOFOLLOW`; crash releases the OS lock and recovery rolls back the journal cleanly.
- Lock contention tests for all four checkpoint logs under one domain.

**Implementation (Green):**

- Lock-domain module shared by `local`, anchor, Castle, and Keep stores.

### Slice 5.B6 — Restore-drill harness + live tests

**Test (Red):**

- Harness: seed Town+Castle+Keep fixture → backup → wipe source → restore into clean Public and Space adapters → assert every CID + sample hashes.
- Ignored live tests (Public + Space) run the same drill against a dedicated test account with a protected password-file path; CI runs none of them.

**Implementation (Green):**

- `tests/restore_drill.rs`, `tests/live_pds.rs` extension, `RestoreReport` sample-hash assertions.

## Completion criterion

All of the following pass:

1. Restore drill from `LocalReplicaAdapter` into a clean `PublicPdsAdapter` and `SpacePdsAdapter` reproduces every record CID and blob CID and decrypts the random sample per zone to matching plaintext hashes. A backup that has never been restored is never reported valid.
2. `verify_repo_car` rejects flipped payload bytes, forged commit signatures, MST-root swaps, and truncated CARs; no restore is called verified from unverified `export_repo` bytes.
3. The CLI passes the non-TTY/stdout/stderr/zeroize suite: no secret in argv/env/logs/stdout, no prompt on non-TTY, `--dry-run` codes correct, exit codes match the frozen table, `--yes` never skips verification.
4. `SpacePdsAdapter` full lifecycle works on the reference PDS (ignored live test); the Space-vs-public CLI choice prints "Access control, not confidentiality." and encryption-before-upload is mandatory.
5. Second-process opens of a locked replica/checkpoint fail with `conflict` (SM-25 closed).
6. No default test performs network I/O; live Public/Space tests are `#[ignore]` and read the app password from a protected file path in the environment.
7. Docs reflect the Phase 5 behavior: `SECURITY.md` drops the "CAR verification deferred" limit for the verified path; `CONTEXT.md`/`ROADMAP.md` mark Phase 5 planned/complete as appropriate.

## Risks and follow-ups

- Spaces alpha churn: the Q2 branch may move during implementation; every Space wire change updates `PHASE-5.md`, the Q2 log, and the fixture in the same commit.
- `sync.getRepo` commit keys rotate on DID-document updates; the verifier must resolve the current `#atproto` key from the DID document at verification time, not a cached key.
- Full zone CRUD is the largest CLI slice; if it slips, the fallback is verify + backup/restore + recovery/shred first, but the plan's exit criterion still names full CRUD — shrink the plan explicitly, don't silently drop commands.
- S3 R-2, external anchoring, and multi-writer CAS beyond `swap_cid`/`swapCommit` remain follow-ups, not Phase 5 deliverables.
