# Phase 5: Multi-Replica Sync, Spaces, Restore Drill, and CLI

**Status:** Planned 2026-11-09; revised 2026-11-18 after adversarial review. Pending execution.
**Execution base:** `dev` containing this revised plan; both worktrees start there.
**Seams under test:** Seam 1 (`keytog-core` CAR verifier, backup inventory, CID/hash helpers), Seam 2 (`keytog-atproto` `SpacePdsAdapter`, `backup_vault`, `restore_vault`, `sync_replica`, safe interprocess locks, restore-drill harness), and the `keytog-cli` thin adapter (command surface, exit codes, config).
**State machines:** SM-25–SM-30 in `plans/STATE-MACHINES.md` (interprocess locks, backup, restore, Space credentials, CAR verification, and vault CLI session), incorporating the findings in `plans/REVIEW-2026-11-18-PHASE-5-PLAN.md`.

## Goal

Close the ROADMAP Phase 5 criterion: full account deletion + restore drill from `LocalReplicaAdapter` reproduces all record/blob CIDs and decrypts a sample to matching hashes; CLI passes non-TTY/stdout/stderr/zeroize tests.

- Multi-replica sync (R-1/R-2/R-3) via `sync_replica(source, dest, limits)`: source record enumeration and CID verification, followed by a **blob-before-record** transfer pass on `dest` (satisfying SPEC Rule B1 on PDS targets) and CAS record commits. The PDS (R-1) stays the least trusted replica; a second `PublicPdsAdapter`/`SpacePdsAdapter` is R-2; `LocalReplicaAdapter` is the R-3 principal mirror.
- `SpacePdsAdapter` with full Space lifecycle (`login`, `create`, `get_policy`, `put_policy`, `list_members`, `add_member`, `remove_member`, `delete`, `export_repo`, `export_repo_verified`).
- CAR commit/MST verification of `sync.getRepo` (`verify_repo_car`) against a caller-supplied/resolved `#atproto` `RepoVerifyingKey` before any "verified restore" claim.
- Safe interprocess locks (`std::fs::File::try_lock()` under `unsafe_code = "forbid"`) closing SM-7/SM-8/SM-22.
- A shippable `keytog` CLI with full zone CRUD and a frozen exit-code contract.

No new cryptographic primitive. One new dependency family: `clap` (CLI only).

## Confirmed Phase 5 choices (2026-11-09, revised 2026-11-18)

| Choice | Decision |
| --- | --- |
| CLI surface | **Full zone CRUD**, not MVP. `vault init`, `vault checkpoint`, Town publish/verify/list, Castle write/add-member/add-device/revoke-member/revoke-device/rotate/grant/verify/list/read, Keep write/add-device/revoke-device/rotate/verify/list/read/recover/rebuild-index/shred, backup/restore/restore-drill, Space create/policy/members, `sync`, `doctor`, and `status`. |
| Spaces | **Full lifecycle** in `SpacePdsAdapter`: `login`, `create`, `get_policy`/`put_policy` (`publicRead:false`, `publishMembers:false`), `list_members`/`add_member`/`remove_member`, `delete`, credential minting/refresh (`SM-28`/`SM-42`), `com.atproto.repo.uploadBlob` staging + `com.atproto.space.*` record and `getBlob` access. Existence of a Space never implies confidentiality. |
| Anchoring | **Local only.** Local anchor/head/index checkpoints stay the freshness source. Rekor/RFC 3161/witness repos are deferred; CLI must surface `rollback_checked` and the phrase `"Local checkpoint. Not an external witness."` |
| Tracks | **Two tracks** cleanly separated by crate boundaries: Track A = `keytog-core` (`car`, `backup`) + `keytog-cli`; Track B = `keytog-atproto` (`lock`, `space`, `backup`, `sync`, `restore_drill`). See `plans/PHASE-5-SPLIT.md`. |
| Parser/config | **`clap` 4.6.7 derive + JSON vault file**, owner-only (`0600`, `O_NOFOLLOW`). Secrets only via protected file or stdin, never argv/env. |
| Restore gate & Rule B1 | Restore refuses to overwrite a non-empty replica (`conflict`). It restores into a fresh destination by uploading and raw-CID-verifying all referenced **blobs first** (Rule B1), then importing records in dependency order (staged records before singleton heads/manifests/indexes), re-reading and recomputing every record CID and blob raw CID from `dest`, running Town/Castle/Keep verifiers and auditors via `RestoreVerifyContext`, verifying the CAR commit/MST when `export_repo` bytes are involved, and decrypting a sample per populated private zone to compare plaintext SHA-256 hashes. Only then does it report success. |
| Backup manifest | The backup carries a CID inventory (records `{collection, rkey, recordCid}` + blobs `{blobCid, size}`) plus the existing encrypted indexes (`CKP1`, `KBP1`, `KIP1`) as the catalog. The manifest file is owner-only locally, is **never** uploaded to a PDS as a record, and never contains plaintext hashes or filenames. No new backup passphrase KDF. |
| Interprocess locks | Per-resource safe lock files acquired via `std::fs::File::try_lock()` (`O_CREAT \| O_RDWR \| O_NOFOLLOW`, `0600` on Unix; zero `unsafe` code): `<replica_root>/.keytog-lock` acquired in `LocalReplicaAdapter::open` **before** reading metadata or running `recover_journal()`, and `<checkpoint_path>.lock` acquired in `open()` by `FileAnchorPublisher`, `FileCastleHeadStore`, `FileKeepHeadStore`, and `FileKeepIndexStore`. |

## Scope

### In scope

- **CLI foundation** (before the first user-facing flow): explicit zone routing (`town`/`castle`/`keep` subcommands with `--zone` validation; `--zone` required on cross-zone commands like `vault checkpoint`), `--dry-run` that runs all preflight (including signature/CID checks), typed-phrase confirmation for revoke/rotate/shred/restore (not `[y/N]`), stdout=data / stderr=diagnostics, no prompt when stdin is not a TTY, documented exit codes (below), error redaction (tokens redacted, control characters stripped, length-bounded), no secret in argv/env/logs/stdout.
- **Vault config**: owner-only JSON vault file (`O_NOFOLLOW`, `0600` on Unix); `doctor` and `status` (expected DID, PDS URL, namespace placeholder warning/block, vault ID, anchor/head/index age + `rollback_checked`, recovery set ID + threshold/count + holder list + last drill, backup last-verified + missing blobs, binary/format version, PDS-in-`rotationKeys` warning stub when a PLC query is available).
- **`keytog-core`**: `VerifiedRepoCar` and `verify_repo_car` with `RepoVerifyingKey` (header → v3 commit map signature without mutating `"prev": null` → cycle-free, strictly ordered MST walk → record CIDs, fail closed), `BackupLimits`, `BackupManifest`, `RestoreReport`, `SyncReport`, and sample-hash helpers.
- **`keytog-atproto`**: `StorageAdapter::{repository_did, vault_id}`, `SpacePdsAdapter` (full lifecycle), `backup_vault`, `restore_vault` (with `RestoreVerifyContext`), `sync_replica`, `export_repo_verified`, safe `FileLock` interprocess locks for replica + anchor/head/index stores, and the restore-drill harness.
- **`keytog-cli`**: full CRUD wiring Town/Castle/Keep repositories and session executors (`CastleSessionExecutor`, `KeepSessionExecutor`), recovery ceremony, shred command, Space-vs-public choice prompt with the confidentiality caveat.

### Out of scope

- S3/object-store R-2 backend (a second `PublicPdsAdapter` or `SpacePdsAdapter` is R-2 in Phase 5; `S3ReplicaAdapter` is Phase 6).
- Background backup scheduler. Cadence stays caller-controlled.
- Rekor/RFC 3161/witness repos, OAuth/DPoP (app-password Bearer only in Phase 5; OAuth/DPoP is Phase 6).
- `pk_recovery` rotation/re-split (Phase 6), second vault per repository, `createSignedCommit`/`importRepo` migration promises (document as blocked; never claim client-signed migration on a hosted PDS).
- Production `dev.keytog.*` replacement. Pre-alpha vaults use `"namespace": "dev.keytog"` with a prominent warning; `--production` (or a non-`dev.keytog` namespace while the placeholder is compiled in) fails closed with exit code `2` (`config`).

## New dependencies and boundaries

- Add `clap = { version = "4.6.7", features = ["derive"] }` and `keytog-atproto = { path = "crates/keytog-atproto" }` to `[workspace.dependencies]` in root `Cargo.toml` and wire them in `crates/keytog-cli/Cargo.toml` only. No `clap` in `keytog-core` or `keytog-atproto`.
- No new cryptographic primitive and no new crypto crate. CAR verification stays on `atproto-dasl` (CAR/CID/DRISL) + `p256` (low-S commit verification for `0x1200` `p256-pub` repo keys; `0xe7` `secp256k1-pub` repo keys return `CarError::UnsupportedRepoKeyCurve` while `k256 0.13` remains blocked by `RUSTSEC-2026-0387`). Backup inventory reuses `tck-frame/v1`, `datamodel::record_cid`, `atproto_dasl::compute_raw_cid`, and existing epoch-wrap code.
- `keytog-core` never imports `keytog-atproto` or `keytog-cli`. `keytog-cli` never implements crypto or storage itself; it parses args, reads inputs, invokes core + `StorageAdapter`, and formats output/exit codes.
- `StorageAdapter` exposes `repository_did(&self) -> &str` and `vault_id(&self) -> Option<&str>`. `LocalReplicaAdapter` stores format version, vault ID, and repository DID; `backup_vault`, `restore_vault`, and `sync_replica` must check them (`G4`) before any write and refuse on mismatch.

## Core types and contracts

### Vault file

Owner-only JSON (versioned, `0600` on Unix, opened with `O_NOFOLLOW`). Pinned values come from `vault init`/enrollment, never from PDS responses:

```json
{
  "version": 1,
  "vaultId": "0192f03a-7c8b-7000-8000-112233445566",
  "repositoryDid": "did:plc:…",
  "pdsUrl": "https://bsky.social",
  "spaceDid": null,
  "namespace": "dev.keytog",
  "takDidKey": "did:key:…",
  "principalDeviceDidKey": "did:key:…",
  "pkRecovery": "<standard base64 1216-byte XWing public key>",
  "replicaPath": "/abs/path/to/replica",
  "anchorPath": "/abs/path/to/anchors.jsonl",
  "castleCheckpointPath": "/abs/path/to/castle.head.jsonl",
  "keepCheckpointPath": "/abs/path/to/keep.head.jsonl",
  "keepIndexPath": "/abs/path/to/keep.index.jsonl",
  "recoverySetId": "a1b2c3d4",
  "recoveryThreshold": 3,
  "recoveryShareCount": 5,
  "recoveryHolders": ["offline-card-1", "offline-card-2", "offline-card-3", "offline-card-4", "offline-card-5"],
  "lastRestoreDrillAt": null,
  "lastBackupVerifiedAt": null,
  "lastBackupManifestPath": null
}
```

`pkRecovery` is canonically encoded as standard base64 (matching the `{"$bytes": "..."}` representation in `KeepHead`). Secrets (`appPassword`, `K_root`, shares, private keys) are never stored in the vault file. They are read from a protected file (`0600`, `O_NOFOLLOW`) or stdin into `Zeroizing` buffers. App passwords and keys are never accepted via argv or environment variables.

### Exit-code contract (frozen)

```text
0  success (operation completed and verified)
1  usage (bad argv, unknown flag, missing required flag, conflicting --zone, non-TTY without required flags)
2  config (missing/invalid vault file, --production block on dev.keytog.* placeholder, format-version mismatch, vault/DID mismatch)
3  auth (wrong expected DID, bad token, dead session, redirect/HTTP policy violation)
4  verification (bad signature/CID/AAD, attacker mutation rejected, rollback unchecked where checked is required, malformed archive/CAR)
5  conflict (already-exists, swap_cid/CAS conflict, stale head, active interprocess lock held)
6  resource limit (page/blob/count/depth/node cap exceeded)
7  not found (record/blob missing, backup manifest missing a blob)
8  transport (XRPC/HTTP/timeout, PDS refused service)
9  internal (invariant/canonicalization failure, unknown)
```

`StorageError` to `ExitCode` mapping rules:
- `StorageError::RollbackUnchecked` (or unchecked-state rejection from `CastleState::require_checked` / `KeepState::require_checked`), `StorageError::CidMismatch`, `StorageError::SizeMismatch`, `StorageError::MimeNotGeneric`, `StorageError::MalformedArchive`, `StorageError::InvalidRecord`, and core signature/audit/AAD verification errors map to exit `4` (`verification`).
- `StorageError::FormatVersionMismatch`, `StorageError::InvalidPath`, and vault/DID configuration mismatches map to exit `2` (`config`).
- `StorageError::Auth` and non-loopback HTTP / redirect policy rejections map to exit `3` (`auth`).
- `StorageError::AlreadyExists` and `StorageError::Conflict` (including `FileLock` contention) map to exit `5` (`conflict`).
- `StorageError::ResourceLimit` maps to exit `6` (`resource limit`).
- `StorageError::NotFound` maps to exit `7` (`not found`).
- `StorageError::Http` and `StorageError::Xrpc` map to exit `8` (`transport`) except `status: 401 | 403` auth failures (`3`) and `status: 409 | 412` CAS conflicts (`5`).

Rules: data on stdout, diagnostics on stderr; no prompt when stdin is not a TTY (fail with `usage` exit `1`); `--yes` skips confirmation prompts only, never verification; `--dry-run` exits `0` only when the real operation would pass preflight (including signature/CID checks) and never writes. Every command documents its codes in `--help`; tests pin the mapping.

### Backup / restore / sync engine (`keytog-core::backup` + `keytog-atproto::{backup,sync}`)

```rust
// keytog-core::backup
pub const VAULT_COLLECTIONS: [&str; 15] = [
    "dev.keytog.manifest",
    "dev.keytog.townHead",
    "dev.keytog.entry",
    "dev.keytog.castleHead",
    "dev.keytog.cenvelope",
    "dev.keytog.deviceEnvelope",
    "dev.keytog.pukRotation",
    "dev.keytog.castleEpochLink",
    "dev.keytog.citem",
    "dev.keytog.grant",
    "dev.keytog.keepHead",
    "dev.keytog.kenvelope",
    "dev.keytog.keepEpochLink",
    "dev.keytog.kitem",
    "dev.keytog.keepIndex",
];

pub struct BackupLimits { /* record, blob, byte, depth, node caps */ }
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

// keytog-atproto::backup / sync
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
```

**Two-pass ordering (Rule B1 compliance across `backup_vault`, `restore_vault`, and `sync_replica`):**
1. **Preflight & source enumeration:** Verify `source.repository_did() == dest.repository_did()` and `source.vault_id()` / `dest.vault_id()` agreement (`G4`). Enumerate `VAULT_COLLECTIONS` on `source` with cursor loop/limit guards, recompute and verify every `datamodel::record_cid`, verify every record's `"vaultId"`, and extract all referenced `BlobRef`s from `citem`, `kitem`, and `keepIndex` records. A records-only store missing any referenced blob fails with `StorageError::NotFound` naming the `objectId` (`G2`).
2. **Pass 1 — Blob transfer to `dest` (before records):** For each unique referenced `BlobRef`, fetch the blob bytes from `source`, verify exact 1 MiB size and raw CID (`verify_blob_bytes`), upload to `dest.upload_blob`, and verify the returned `BlobRef` (`verify_blob_reference`). Uploading blobs before creating referencing records is mandatory on ATProto PDS targets (`Rule B1` / `F6`).
3. **Pass 2 — Record writes to `dest`:** Write non-singleton records (`entry`, envelopes, rotations, links, items, grants) first, then singleton pointers (`manifest`, `townHead`, `castleHead`, `keepHead`, `keepIndex`) last so `dest` never exposes a head/index whose dependencies are not yet written.

**Restore verification:** `restore_vault` requires `dest` to be empty across all `VAULT_COLLECTIONS` (refusing a non-empty `dest` with `StorageError::Conflict`). After the blob and record passes, it re-reads every record and blob from `dest` to verify CIDs, runs the Town, Castle, and Keep verifiers/auditors using `verify_ctx`, and decrypts at least one sample object per populated private zone (comparing `SHA-256(decrypted_content)` against `verify_ctx`'s expected sample hashes when provided, and recording every `VerifiedSample` and `rollback_checked` status in `RestoreReport`).

**`sync_replica` CAS conflict rules:** `sync_replica` snapshots `dest.repo_revision()`, verifies that `source`'s singletons (`manifest`, `townHead`, `castleHead`, `keepHead`, `keepIndex`) are equal to or valid higher-sequence descendants of `dest`'s singletons (rejecting divergent or lower-sequence singletons, or any immutable rkey with a differing CID on `dest`, with `StorageError::Conflict`), uploads any blobs missing on `dest`, and commits record updates with `put_record(..., swap_cid)` / `apply_writes_at(Some(&dest_revision), ...)`.

Encrypted-manifest note: the per-zone indexes (`CKP1` headers, `KBP1` headers, `KIP1` index) are the encrypted catalog. `BackupManifest` is a local owner-only file and is never published as a record; it carries CIDs and sizes only (no filenames, no plaintext metadata, no plaintext SHA-256 hashes), satisfying SPEC §13.3 step 3 without a new KDF.

### `SpacePdsAdapter` (`keytog-atproto::space`)

```rust
pub struct SpaceConfig { /* pds_url, expected_did, space_did, app_password,
                            credential_path: Option<PathBuf>, limits, timeouts */ }
pub struct SpacePolicy { pub public_read: bool, pub publish_members: bool }
pub struct SpacePdsAdapter { /* client, config, session, space_credential */ }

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
```

Uses `com.atproto.repo.uploadBlob` to stage ciphertext chunks (verifying raw CID and size) and `com.atproto.space.*` for space record CRUD (`getRecord`, `listRecords`, `createRecord`, `putRecord`, `deleteRecord`, `applyWrites`), `getBlob`/`listBlobs`, and Space lifecycle (`create`, `policy`, `members`, `delete`, `getSpaceCredential`). Short-lived space credentials are held in `Zeroizing<String>`, refreshed on 401 following `SM-42` (400/401/403 refresh failure marks `Dead` → `StorageError::Auth`; 429/5xx stays `Active` and retryable), and redacted from `Debug` and error strings. The CLI prints `"Access control only. The Space host can still read the bytes."` at the public-vs-Space choice and in every Space status output.

Blocking precondition 5.B1 (Spaces Q2 verification): record in `PHASE-5.md` the reference PDS `permissioned-data` branch commit and date, the exact `com.atproto.space.*` method names, `publicRead`/`publishMembers` defaults, credential mint/response shape, and `sync.getBlob`/`listBlobs` isolation of `space_record_blob`. If a Space endpoint is absent on a target operator, `SpacePdsAdapter` returns `NotFound`/`Auth` and never falls back to the public repo.

### CAR verifier (`keytog-core::car`)

```rust
pub enum RepoVerifyingKey {
    P256(p256::ecdsa::VerifyingKey),
}

impl RepoVerifyingKey {
    pub fn from_did_key(did_key: &str) -> Result<Self, CarError>;
}

pub struct VerifiedRepoCar<'a> { /* repository_did, rev, prev, mst_root, records */ }

pub fn verify_repo_car<'a>(
    bytes: &'a [u8],
    repository_did: &str,
    repo_signing_key: &RepoVerifyingKey,
    limits: &CarLimits,
) -> Result<VerifiedRepoCar<'a>, CarError>;
```

1. Parses the CAR v1 header and blocks within `limits` (`max_car_bytes`, `max_blocks`, `max_mst_depth`, `max_records`, `max_record_bytes`, `max_record_depth`, `max_record_nodes`), rejecting trailing bytes, duplicate block CIDs, or non-DAG-CBOR/CIDv1 blocks.
2. Decodes the single root v3 commit block as `Ipld::Map`, checks `did == repository_did`, `version == 3`, `data` (MST root CID), non-empty `rev`, optional/null `prev`, and 64-byte `sig`. Clones the map without `"sig"` (preserving whether `"prev"` was `Ipld::Null` or absent so re-encoded bytes match `@atproto/repo`), encodes with `atproto_dasl::to_vec`, and verifies the low-S ECDSA signature under `repo_signing_key`.
3. `RepoVerifyingKey::from_did_key` decodes multibase `base58btc` (`z`) and checks the varint multicodec: `0x1200` (`p256-pub`, 33-byte compressed SEC1) constructs `RepoVerifyingKey::P256`; `0xe7` (`secp256k1-pub`, 33-byte compressed SEC1) returns `CarError::UnsupportedRepoKeyCurve` (documented in `SECURITY.md` while `k256 0.13` is blocked by `RUSTSEC-2026-0387`).
4. Walks the MST in-order from `commit.data` with a `visited` set (rejecting cycles/DAG diamond reuse) and depth bound `limits.max_mst_depth`, verifying `entry[0].p == 0` in every node, valid `<collection>/<rkey>` syntax, strict global ascending key order across the entire tree (`left_subtree < key_i < right_subtree < key_{i+1}`), and `datamodel::record_cid(&record_value) == entry.v` for every referenced record block.
5. The raw bytes from `PublicPdsAdapter::export_repo` / `SpacePdsAdapter::export_repo` are **untrusted** until `verify_repo_car` passes. Plain `export_repo` docs state `"unverified — do not claim a verified restore from these bytes"`.

### Interprocess locks (`keytog-atproto::lock`, closing SM-7/SM-8/SM-22/SM-25)

`FileLock` in `crates/keytog-atproto/src/lock.rs` opens a lock file with `OpenOptions` (`read(true).write(true).create(true)`, mode `0o600` and `libc::O_NOFOLLOW` on Unix, rejecting symlinks) and calls safe `std::fs::File::try_lock()` (stabilized in Rust 1.89, compliant with `unsafe_code = "forbid"` on MSRV 1.90). `TryLockError::WouldBlock` maps to `StorageError::Conflict`.

Because OS file locks (`flock`) are per open file description rather than per PID, and checkpoint files in `VaultConfig` may live outside `replicaPath`, each local store acquires and holds its own `FileLock` for the lifetime of the struct:
- `LocalReplicaAdapter::open(root, ...)` acquires `<root>/.keytog-lock` **before** reading/writing `replica.json` or running `recover_journal()`.
- `FileAnchorPublisher::open(path)`, `FileCastleHeadStore::open(path, ...)`, `FileKeepHeadStore::open(path, ...)`, and `FileKeepIndexStore::open(path, ...)` each acquire `<path>.lock` in `open()` **before** any read, `repair_partial_line`, or append.

A second process (or second instance in the same process) opening an already-locked replica or checkpoint store fails immediately with `StorageError::Conflict` before touching any journal or log file. Same-instance concurrent async tasks continue to serialize through the store's internal `tokio::sync::Mutex`.

## CLI command surface (full CRUD)

All commands accept `--vault <path>` (required when stdin is not a TTY; interactive TTY defaults to `./keytog.vault.json` only after printing the resolved absolute path), `--dry-run`, and `--yes`. Secrets come only from `--app-password-file`, `--share-dir`, `--signer-file`, `--key-file`, or stdin. `--zone town|castle|keep` is required on cross-zone commands (`vault checkpoint`) and accepted on all `town`/`castle`/`keep` subcommands (where a mismatch between the subcommand and `--zone` fails immediately with `usage` exit `1`). There is no implicit default zone and no generic `remove`/`delete` verb (`G9`/`I9`).

| Group | Commands (each documents exit codes + consequence) |
| --- | --- |
| Vault | `vault init` (creates pins, TAK/Publisher/device keys, recovery shares, vault file), `doctor`, `status`, `vault checkpoint --zone town\|castle\|keep` (explicit anchor/head/index checkpoint; caller-chosen cadence) |
| Town | `town publish --payload-file`, `town verify`, `town list` (cursor-capped) |
| Castle | `castle write` (requires `--recipient <member_id>` for default mousehole or `--whole-castle`), `castle add-member`, `castle add-device`, `castle revoke-member`, `castle revoke-device`, `castle rotate`, `castle grant`, `castle verify`, `castle list`, `castle read` |
| Keep | `keep write` (via `KeepSessionExecutor` / `put_index`), `keep add-device`, `keep revoke-device`, `keep rotate`, `keep verify`, `keep list`, `keep read`, `keep recover` (exact-`k` subset picker), `keep rebuild-index`, `keep shred` (typed phrase) |
| Sync/backup | `backup create`, `backup verify`, `restore` (fresh dest only), `restore drill` (wipe + restore + verifier + sample-hash compare), `space create`, `space policy`, `space members`, `space delete`, `sync` |

Consequence copy is required on every mutating command (USER-MISTAKES §2):
- `"Readable by anyone on the network"` (Town)
- `"Encrypted, readable by Castle members"` (Castle)
- `"Encrypted, readable only by your devices"` (Keep)
- `"Stops future access. Objects this member already decrypted stay readable."` (Revoke)
- `"Destroys the key material permanently, including backups."` (Shred)
- `"Access control only. The Space host can still read the bytes."` (Space)
- `"Records only. Blobs need a separate backup pass."` (Raw CAR export note)
- `"Local checkpoint. Not an external witness."` (Checkpoint / status)

## New state machines (registry additions)

| ID | Machine / commit point | State tuple | Legal transitions | Status target |
| --- | --- | --- | --- | --- |
| SM-25 | Interprocess lock domain (`lock.rs`, `local.rs`, `anchor_store.rs`, `castle_checkpoint.rs`, `keep_checkpoint.rs`) | per-resource lock file (`<root>/.keytog-lock`, `<path>.lock`) + open `FileLock` handle | open (`O_NOFOLLOW`, `0600`) → `std::fs::File::try_lock()` (`WouldBlock` → `StorageError::Conflict`) → hold before `recover_journal()` / `repair_partial_line()` → drop releases lock | **Before Phase 5 CLI use** |
| SM-26 | Backup (`backup_vault`) | `(manifest version, source/dest DID+vaultId, record set, blob set)` | check DID/vault (`G4`) → enumerate & verify source record CIDs → upload & verify all referenced blobs to `dest` (Rule B1) → write non-singleton then singleton records to `dest` → write & fsync owner-only `BackupManifest` (commit) | **Planned (Phase 5)** |
| SM-27 | Restore (`restore_vault`) | `(empty dest, manifest, RestoreVerifyContext, verified sample hashes)` | verify empty `dest` + DID/vault (`G4`) → upload & verify blobs to `dest` (Rule B1) → write records in dependency order → re-read & recompute all CIDs from `dest` → run Town/Castle/Keep verifiers & auditors → sample-decrypt & compare SHA-256 (commit = `RestoreReport`) | **Planned (Phase 5)** |
| SM-28 | Space credential (`SpacePdsAdapter`) | `(Active/Dead session, zeroizing space JWT, space DID, member set)` | login/mint (`HTTPS`, expected DID) → use (`repo.uploadBlob` + `space.*`) → refresh on 401 (`400/401/403` → `Dead`; `429/5xx` → stay `Active`); member/policy change → new credential | **Planned (Phase 5)** |
| SM-29 | Repo CAR verification (`verify_repo_car`) | `(CAR bytes, RepoVerifyingKey, v3 commit map, MST root, ordered record CIDs)` | parse CAR → verify v3 commit low-S signature over unsigned `Ipld::Map` (preserving `"prev"`) → cycle-free in-order MST walk with strict global key order → verify every `datamodel::record_cid` (fail closed at each step) | **Planned (Phase 5)** |
| SM-30 | Vault config + CLI session (`keytog-cli`) | `(VaultConfig v1, FileLock, rollback_checked, ExitCode)` | load owner-only config → preflight (`--dry-run` / zone / TTY check) → execute repo/session transition → verify post-write CIDs → exit with frozen code `0`..`9` | **Planned (Phase 5)** |

## Track A — CAR verifier, backup inventory & CLI (`keytog-core` + `keytog-cli`, Seam 1 + CLI seam)

### Slice 5.A1 — CLI foundation

**Test (Red):**

- `clap` parse: every command rejects an unknown flag (`usage` exit `1`); secret flags (`--password`, `--app-password`, `--share`, `--k-root`) are rejected on parse; conflicting `--zone` (e.g. `town publish --zone keep`) fails with exit `1`; help text lists exit codes and consequences.
- stdout carries only machine data; diagnostics go to stderr (captured separately in tests).
- Non-TTY stdin never prompts: a destructive command without `--yes`/typed phrase or without `--vault` fails `usage` (exit `1`) instead of hanging.
- `--dry-run` on a preflight failure exits non-zero; on success exits `0` without writing.
- Error text redacts tokens/passwords, strips control chars, caps length; `StorageError` variants map to the exact frozen exit codes `0`..`9`.

**Implementation (Green):**

- `keytog-cli` with `clap` derive, `ExitCode` mapping to the frozen table, error redaction, `--dry-run`/`--yes` + typed-phrase helpers.

### Slice 5.A2 — Vault config, `doctor`, `status`

**Test (Red):**

- `VaultConfig` JSON round-trip (including `principalDeviceDidKey`, canonical base64 `pkRecovery`, and recovery/backup metadata); v1 version pin; `0600` + `O_NOFOLLOW` enforced; symlink vault file rejected; relative-path ambiguity rejected on non-TTY.
- `doctor` and `status` report DID/handle/PDS, namespace placeholder warning (and exit `2` block under `--production`), vault ID, anchor/head/index age + `rollback_checked`, recovery set ID/threshold/count/holders/last drill, backup last-verified + missing blobs, binary/format version.
- Secret-file inputs require `0600` on Unix and are read into `Zeroizing` buffers; missing file is `config` exit `2`.
- No secret bytes in `Debug`, logs, or error text.

**Implementation (Green):**

- `vault.rs` (`VaultConfig` serde, preflight), `doctor.rs` (`doctor`/`status` renderers), secret-file helpers.

### Slice 5.A3 — Backup inventory & manifest types (`keytog-core::backup`)

**Test (Red):**

- `BackupManifest` v1 round-trip, `VAULT_COLLECTIONS` completeness (all 15 Town/Castle/Keep collections), record/blob CID deduplication, referenced-blob extraction from `citem`/`kitem`/`keepIndex`, missing-blob detection naming the `objectId`, and `VerifiedSample` SHA-256 computation.
- `BackupManifest` contains no filenames, no plaintext timestamps, and no plaintext hashes.

**Implementation (Green):**

- `crates/keytog-core/src/backup.rs` (`VAULT_COLLECTIONS`, `BackupLimits`, `BackupManifest`, `BackupRecordEntry`, `BackupBlobEntry`, `VerifiedSample`, `RestoreReport`, `SyncReport`).

### Slice 5.A4 — CAR commit & MST verifier (`keytog-core::car`)

**Test (Red):**

- `verify_repo_car` accepts a genuine P-256-signed v3 repository CAR (both with `"prev": null` and with `"prev"` omitted or set to a CID link).
- Rejects flipped payload bytes, forged or high-S commit signatures, wrong `did`, wrong `version`, wrong MST root, out-of-order MST keys, non-zero first-entry prefix `p`, cyclic/diamond MST node links, swapped record block, CIDv0 `$link`, float values, and over-limit block/depth/byte counts.
- `RepoVerifyingKey::from_did_key` parses `0x1200` (`p256-pub`) and returns `CarError::UnsupportedRepoKeyCurve` for `0xe7` (`secp256k1-pub`).

**Implementation (Green):**

- `crates/keytog-core/src/car.rs` (`RepoVerifyingKey`, `CarLimits`, `VerifiedRepoCar`, `CarError`, `verify_repo_car`).

### Slice 5.A5 — Full zone CRUD CLI wiring

**Test (Red):**

- Town publish/verify/list, Castle write (mousehole default vs `--whole-castle`)/add-member/add-device/revoke-member/revoke-device/rotate/grant/verify/list/read, Keep write (updating `keepIndex` via `KeepSessionExecutor`)/add-device/revoke-device/rotate/verify/list/read/recover/rebuild-index/shred, and backup/restore/restore-drill/sync/space commands exercised end-to-end on `LocalReplicaAdapter` + `MemoryAdapter` + mock PDS.
- `keep recover` requires exactly `k` shares (`WrongShareCount` otherwise); CLI provides an explicit `k`-share subset selector and displays `Share::{set_id, threshold, count, id}`.
- `keep shred` requires the typed confirmation phrase; without it, no record is deleted.
- Every mutating command prints its required consequence line (asserted in stdout/stderr capture).

**Implementation (Green):**

- Command handlers wiring `TownRepository`/`CastleRepository`/`KeepRepository`, `CastleSessionExecutor`/`KeepSessionExecutor`, `backup_vault`/`restore_vault`/`sync_replica`, `SpacePdsAdapter`, and checkpoints.

### Slice 5.A6 — CLI integration tests

**Test (Red):**

- Argv-secret rejection, exit-code pinning for every code `0`..`9`, non-TTY no-hang, `--dry-run` preflight pass/fail codes, interprocess lock contention (`conflict` exit `5`), token/password redaction.

**Implementation (Green):**

- `crates/keytog-cli/tests/` subprocess harness (`std::process::Command`; no new test dependency).

## Track B — Locks, Space, backup/restore/sync & drills (`keytog-atproto`, Seam 2)

### Slice 5.B1 — Spaces Q2 verification

**Test (Red):**

- A written Q2 log in `PHASE-5.md` naming the `permissioned-data` branch commit and date, the `com.atproto.space.*` methods, `publicRead`/`publishMembers` defaults, credential mint shape, `com.atproto.repo.uploadBlob` staging behavior, and `getBlob`/`listBlobs` space-isolation behavior on the reference PDS.
- An ignored probe test that checks (or safely skips when unconfigured) a test Space under the dedicated test account; performs no network I/O in CI.

**Implementation (Green):** Documentation + probe; no adapter code yet.

### Slice 5.B2 — Interprocess locks (`SM-25`) & `StorageAdapter` metadata

**Test (Red):**

- Opening a second `LocalReplicaAdapter` on the same replica root while the first is open fails immediately with `StorageError::Conflict` before `recover_journal()` runs.
- Opening a second `FileAnchorPublisher`, `FileCastleHeadStore`, `FileKeepHeadStore`, or `FileKeepIndexStore` on the same path while the first is open fails with `StorageError::Conflict`.
- Opening `LocalReplicaAdapter` and all four checkpoint stores inside the same directory in the same process succeeds (distinct `.keytog-lock` and `<path>.lock` files; no self-deadlock).
- Lock files are created owner-only (`0600`) with `O_NOFOLLOW`; dropping the adapter/store releases the OS lock cleanly.
- `StorageAdapter::repository_did()` and `vault_id()` return the bound identifiers across all adapters.

**Implementation (Green):**

- `crates/keytog-atproto/src/lock.rs` (`FileLock` via safe `std::fs::File::try_lock()`), integrated into `local.rs`, `anchor_store.rs`, `castle_checkpoint.rs`, and `keep_checkpoint.rs`; `repository_did` and `vault_id` on `StorageAdapter`.

### Slice 5.B3 — `SpacePdsAdapter`

**Test (Red):**

- CRUD parity with `PublicPdsAdapter` tests (records, `applyWrites`, `applyWrites` with `swapCommit`, `repo.uploadBlob` raw-CID check, `space.getBlob`, XRPC error mapping and redaction) against offline `wiremock` servers.
- Credential expiry forces refresh; `400/401/403` refresh marks session `Dead` (`StorageError::Auth`) while `429/5xx` stays `Active` and retryable (`SM-42`); wrong space DID or repository DID is `StorageError::Auth`; HTTP outside loopback rejected; redirects on credential-bearing requests refused.
- Full lifecycle `login` → `create` → `get_policy`/`put_policy` → `add_member`/`list_members`/`remove_member` → `delete`.

**Implementation (Green):**

- `crates/keytog-atproto/src/space.rs` (`SpaceConfig`, `SpacePolicy`, `SpaceInfo`, `SpaceMember`, `SpacePdsAdapter`).

### Slice 5.B4 — Backup, restore, and multi-replica sync (`SM-26`, `SM-27`)

**Test (Red):**

- `backup_vault` of a Town+Castle+Keep fixture copies every record and every referenced blob in blob-before-record order on `dest`; a records-only source missing a blob fails with `StorageError::NotFound` naming the `objectId`.
- `restore_vault` into a non-empty `dest` fails with `StorageError::Conflict`; into a vault/DID-mismatched `dest` fails with `StorageError::Config` before any write.
- `restore_vault` into a fresh `PublicPdsAdapter` (`wiremock` enforcing Rule B1 that blobs must be uploaded before referencing records!) or `LocalReplicaAdapter` uploads blobs first, writes records in dependency order, recomputes every CID, runs Town/Castle/Keep verifiers and auditors, decrypts sample objects per zone, verifies plaintext SHA-256 digests, and populates `RestoreReport`.
- `sync_replica` from `LocalReplica` → `Public`, `LocalReplica` → `Space`, and `Public` → fresh `Local` converges to identical record/blob CID sets; interleaved conflicting writes on both sides fail with `StorageError::Conflict` (CAS), never silent overwrite.

**Implementation (Green):**

- `crates/keytog-atproto/src/backup.rs` (`backup_vault`, `restore_vault`, `RestoreVerifyContext`) and `crates/keytog-atproto/src/sync.rs` (`sync_replica`).

### Slice 5.B5 — Verified repo export (`SM-29`)

**Test (Red):**

- `PublicPdsAdapter::export_repo_verified` and `SpacePdsAdapter::export_repo_verified` return `VerifiedRepoCar` for genuine P-256-signed CAR bytes, verify `#atproto` key extraction from a DID document JSON fixture, and fail closed for every hostile mutation (flipped byte, forged commit, swapped MST root, out-of-order MST key, truncated CAR, or `UnsupportedRepoKeyCurve`).
- Plain `export_repo` docs state that its raw bytes are unverified.

**Implementation (Green):**

- `export_repo_verified` and `extract_atproto_repo_key` in `pds.rs` and `space.rs`.

### Slice 5.B6 — Restore-drill harness + live tests

**Test (Red):**

- Harness (`tests/restore_drill.rs`): seed Town+Castle+Keep fixture → record pre-wipe sample plaintext SHA-256 hashes → `backup_vault` to `LocalReplicaAdapter` → wipe source → `restore_vault` into clean `PublicPdsAdapter` (`wiremock`), `SpacePdsAdapter` (`wiremock`), and `LocalReplicaAdapter` → assert every record/blob CID + verified sample SHA-256 hashes + `rollback_checked`.
- Ignored live tests (Public + Space) in `tests/live_pds.rs` run the drill against a dedicated test account with a protected password-file path (handling `CarError::UnsupportedRepoKeyCurve` explicitly if the live PDS uses a `K-256` `#atproto` key); CI runs none of them.

**Implementation (Green):**

- `crates/keytog-atproto/tests/restore_drill.rs`, `crates/keytog-atproto/tests/live_pds.rs` extension.

## Completion criterion

All of the following pass:

1. Restore drill from `LocalReplicaAdapter` into a clean `PublicPdsAdapter`, `SpacePdsAdapter`, and `LocalReplicaAdapter` uploads blobs before records (Rule B1), reproduces every record CID and blob raw CID, runs Town/Castle/Keep verifiers and auditors, and decrypts the sample per populated zone to matching plaintext SHA-256 hashes. A backup that has never been restored is never reported valid.
2. `verify_repo_car` verifies the v3 commit signature against `RepoVerifyingKey` (preserving `"prev": null`), enforces a cycle-free strictly ordered MST walk, and rejects flipped payload bytes, forged commit signatures, MST-root swaps, and truncated CARs; no restore is called verified from unverified `export_repo` bytes.
3. The CLI passes the non-TTY/stdout/stderr/zeroize suite: no secret in argv/env/logs/stdout, no prompt on non-TTY, `--dry-run` codes correct, exit codes match the frozen `0`..`9` table, `--yes` never skips verification, and all mutating commands print their consequence copy.
4. `SpacePdsAdapter` full lifecycle works against offline `wiremock` suites and the ignored live test; the Space-vs-public CLI choice prints `"Access control only. The Space host can still read the bytes."` and encryption-before-upload is mandatory.
5. Second-instance opens of a locked replica (`.keytog-lock`) or checkpoint log (`<path>.lock`) fail with `StorageError::Conflict` before journal recovery or log repair (`SM-25` closed using safe `std::fs::File::try_lock()`).
6. No default test performs network I/O; live Public/Space tests are `#[ignore]` and read the app password from a protected file path in the environment.
7. Docs reflect the Phase 5 behavior: `SECURITY.md` documents `verify_repo_car` (and the `K-256` `#atproto` repo-key limitation while `k256 0.13` is blocked by `RUSTSEC-2026-0387`); `CONTEXT.md`/`ROADMAP.md`/`STATE-MACHINES.md` mark Phase 5 complete when shipped.

## Risks and follow-ups

- Spaces alpha churn: the Q2 branch may move during implementation; every Space wire change updates `PHASE-5.md`, the Q2 log, and the fixture in the same commit.
- `sync.getRepo` commit keys on hosted PDS instances often use `K-256` (`secp256k1`, `0xe7`); until `k256 >= 0.14` (`crypto-bigint 0.7`) ships on crates.io, `RepoVerifyingKey::from_did_key` returns `CarError::UnsupportedRepoKeyCurve` for `0xe7` keys rather than pulling vulnerable `crypto-bigint 0.5` (`RUSTSEC-2026-0387`).
- Full zone CRUD is the largest CLI slice; every command in the table above is part of the exit criterion.
- S3 R-2 (`S3ReplicaAdapter`), OAuth/DPoP (`SessionV2`), `pk_recovery` re-split, and the SPEC §17 adversarial harness are Phase 6 deliverables.
