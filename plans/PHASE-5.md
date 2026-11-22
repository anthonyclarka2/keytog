# Phase 5: Multi-Replica Sync, Spaces, Restore Drill, and CLI

**Status:** Planned 2026-11-09; revised 2026-11-22 after the file integrity and security review. Pending execution.
**Execution base:** `dev` containing this revised plan; both worktrees start there.
**Seams under test:** Seam 1 (`keytog-core` CAR verifier, backup inventory, CID/hash helpers), Seam 2 (`keytog-atproto` `SpacePdsAdapter`, `backup_vault`, `restore_vault`, `sync_replica`, safe interprocess locks, restore-drill harness), and the `keytog-cli` thin adapter (command surface, exit codes, config).
**State machines:** SM-25–SM-30 in `plans/STATE-MACHINES.md` (interprocess locks, backup, restore, Space credentials, CAR verification, and vault CLI session), plus replication publication (SM-48). See the [2026-11-22 review](REVIEW-2026-11-22-PHASE-5-INTEGRITY.md) and the [previous review](REVIEW-2026-11-18-PHASE-5-PLAN.md).

## Goal

Close the ROADMAP Phase 5 criterion: isolated source-loss drill from `LocalReplicaAdapter` reproduces all record/blob CIDs and decrypts a sample to matching hashes; CLI passes non-TTY/stdout/stderr/zeroize tests.

- Multi-replica sync (R-1/R-2/R-3) via `sync_replica`: trusted, revision-consistent source snapshot verification, followed by a **blob-before-record** transfer pass on `dest` (satisfying SPEC Rule B1 on PDS targets) and CAS record commits. The PDS (R-1) stays the least trusted replica; a second `PublicPdsAdapter`/`SpacePdsAdapter` is R-2; `LocalReplicaAdapter` is the R-3 principal mirror.
- `SpacePdsAdapter` lifecycle and verified export for the profiles established by Q2.
- CAR commit/MST verification of `sync.getRepo` (`verify_repo_car`) against a caller-supplied/resolved `#atproto` `RepoVerifyingKey` before any "verified restore" claim.
- Safe interprocess locks (`std::fs::File::try_lock()` under `unsafe_code = "forbid"`) closing SM-7/SM-8/SM-22.
- A shippable `keytog` CLI with full zone CRUD and a frozen exit-code contract.

No new cryptographic primitive. One new dependency family: `clap` (CLI only).

## Confirmed Phase 5 choices (2026-11-09, revised 2026-11-18)

| Choice | Decision |
| --- | --- |
| CLI surface | **Full zone CRUD**, not MVP. `vault init`, `vault checkpoint`, Town publish/verify/list, Castle write/add-member/add-device/revoke-member/revoke-device/rotate/grant/verify/list/read, Keep write/add-device/revoke-device/rotate/verify/list/read/recover/rebuild-index/shred, backup/restore/restore-drill, Space create/policy/members, `sync`, `doctor`, and `status`. |
| Spaces | Full lifecycle is the target for a Q2-validated profile. Enable operations only when the tested profile proves their auth, policy and isolation contract. Encrypt private payloads before upload. |
| Anchoring | **Local only.** Local anchor/head/index checkpoints stay the freshness source. Rekor/RFC 3161/witness repos are deferred; CLI must surface `rollback_checked` and the phrase `"Local checkpoint. Not an external witness."` |
| Tracks | **Two tracks** cleanly separated by crate boundaries: Track A = `keytog-core` (`car`, `backup`) + `keytog-cli`; Track B = `keytog-atproto` (`lock`, `space`, `backup`, `sync`, `restore_drill`). See `plans/PHASE-5-SPLIT.md`. |
| Parser/config | **`clap` 4.6.7 derive + JSON vault file**, owner-only (`0600`, `O_NOFOLLOW`). Secrets only via protected file or stdin, never argv/env. |
| Restore gate & Rule B1 | Restore refuses to overwrite a non-empty replica (`conflict`). It restores into a fresh destination by uploading and raw-CID-verifying all referenced **blobs first** (Rule B1), then importing records in dependency order (staged records before singleton heads/manifests/indexes), re-reading and recomputing every record CID and blob raw CID from `dest`, running Town/Castle/Keep verifiers and auditors via `RestoreVerifyContext`, verifying the CAR commit/MST when `export_repo` bytes are involved, and decrypting a sample per populated private zone to compare plaintext SHA-256 hashes. Only then does it report success. |
| Backup manifest | The backup carries a CID inventory (records `{collection, rkey, recordCid}` + blobs `{blobCid, size}`) plus the existing encrypted indexes (`CKP1`, `KBP1`, `KIP1`) as the catalog. The manifest file is owner-only locally, is **never** uploaded to a PDS as a record, and never contains plaintext hashes or filenames. No new backup passphrase KDF. Recovery also requires separately protected trust pins, freshness checkpoints, and usable key material. |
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
- `StorageAdapter` retains `repository_did(&self) -> Option<&str>` and adds `vault_id(&self) -> Option<&str>`. `LocalReplicaAdapter` stores format version, vault ID, and repository DID; `backup_vault`, `restore_vault`, and `sync_replica` must check them (`G4`) before any write and refuse on mismatch.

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

`pkRecovery` is canonically encoded as standard base64 (matching the `{"$bytes": "..."}` representation in `KeepHead`). Trust and key inputs must come from independent enrollment or recovery material. Secrets (`appPassword`, `K_root`, shares, private keys) are never stored in the vault file. They are read from a protected file (`0600`, `O_NOFOLLOW`) or stdin into `Zeroizing` buffers. App passwords and keys are never accepted via argv or environment variables.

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

Rules: data on stdout, diagnostics on stderr; no prompt when stdin is not a TTY (fail with `usage` exit `1`); `--yes` skips ordinary confirmation prompts. Typed confirmation and verification remain mandatory where required; `--dry-run` exits `0` only when the real operation would pass preflight (including signature/CID checks) and makes no local or remote persistent changes, including store initialization, repair, checkpoint advances, credential-cache writes and lock-file creation. Every command documents its codes in `--help`; tests pin the mapping.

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

pub struct BackupLimits { /* per-entry and cumulative work, size and count limits */ }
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
    // Hash comparisons are private to the verifier.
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
// Conceptual inputs. Settle adapter and checkpoint APIs at the design gate.
pub struct TransferVerifyContext<'a> { /* enrolled zones and placement,
    independent trust pins, read-only freshness baselines */ }
pub struct RestoreVerifyContext<'a> { /* transfer verification context,
    protected key and sample evidence for each populated private zone */ }

pub async fn backup_vault<A: StorageAdapter, B: StorageAdapter>(
    source: &A,
    dest: &B,
    verify_ctx: &TransferVerifyContext<'_>,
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
    verify_ctx: &TransferVerifyContext<'_>,
    limits: &BackupLimits,
) -> Result<SyncReport, StorageError>;
```

### Transfer safety contract (5.B4)

1. **Identify endpoints.** Bind the vault ID, original repository DID,
   namespace and configured placement from trusted enrollment. Check each
   adapter against these pins, distinguish an unbound adapter from a match,
   and resolve endpoint identity down to the account, Space or local replica.
   Refuse aliasing between source and destination. Ordinary transfers preserve
   identity and placement. A Space-to-public publication requires a separate,
   explicit decision; generic sync and restore refuse it.
2. **Capture one source view.** Use a pinned immutable view (a verified full
   export or locked local snapshot), or bracket the complete enumeration and
   blob inventory with the same supported source revision. Retain the exact
   validated values; drift, missing revision support, incomplete pages, or
   cursor loops fail before destination mutation. Revision fencing detects
   concurrent writes on conforming adapters. PDS revision tokens and its
   repo signature supply no independent freshness guarantee.
3. **Validate the transfer plan.** Treat the manifest as an inventory, not
   proof of completeness or a trust root. Validate version, identity, unique
   paths, collection and record type, signed record key and vault binding,
   and CID syntax before path access or network requests. Check exact coverage
   against the pinned source view, including the signed heads, index and
   dependencies of every expected zone. Derive the blob set independently
   from records (including historical dependencies) and require exact agreement
   with inventory CIDs, sizes and allowed metadata. Run zone verifiers and
   auditors against the read-only source view using independent pins and
   checkpoints. Verify authorization, signed path and referenced-object
   bindings for every private item/grant, including historical and unsampled
   objects. A head audit or a matching CID alone does not do this. Where
   signed zone state does not enumerate all objects, require independent
   retained object evidence for a completeness claim. A signed PDS export
   may omit objects known to the client. Without a trusted expected set,
   report verified coverage only for the records actually supplied. Missing
   previously enrolled zones or unverifiable freshness block verified acceptance. Apply cumulative byte, page, record, blob and
   work limits, including input decoding and retries. Abort on any gap.
4. **Stage verified blobs.** Check declared size, generic MIME and raw CID
   against the retained snapshot, then upload before referencing records
   (Rule B1). Use bounded processing and test the backend's upload retention
   and association behaviour. An upload acknowledgement alone proves no
   durability. Verify referenced blobs by reading back after record association.
5. **Publish behind one commit boundary.** Fence the destination revision
   before checking emptiness or planning updates. A fresh restore uses an
   operation-owned isolated destination. On a live replica only new,
   unreachable immutable dependencies may be staged separately. If staging
   changes the revision, carry forward the exact result of the operation's
   guarded batch and reconcile uncertain acknowledgements before continuing.
   Publish mutable replacements and the related pointers (including Keep
   head/index) in one guarded commit, or verify an isolated generation and
   durably activate it. Refuse targets or sizes that cannot provide the
   necessary isolation/atomicity. Record interrupted or ambiguous outcomes
   and reconcile using the verified operation identity, destination revision
   and exact operation inventory. Resume safely or use a newly provisioned
   isolated target. Preserve unrelated data and keep partial data inactive.
6. **Verify before claiming success.** Verify staged data before activation
   wherever isolation permits. Verify the exact post-commit inventory and
   CIDs at a stable destination revision and run zone verifiers with
   read-only checkpoint views. Do not advance production checkpoints
   during staging, verification, failure or drill. A restore drill must match
   independently captured expected sample hashes for each enrolled private
   zone containing objects. Missing keys, samples, zone verification or
   checkpoint evidence cannot silently downgrade a verified operation.
   Sample results expose only coverage and match status. Keep fingerprints
   in protected memory or an approved encrypted evidence store. Report
   inventory verification and successful restore-drill evidence separately,
   bound to the exact backup generation. Sample success says which objects
   were decrypted and leaves other ciphertext untested for decryptability.

**Backup publication (SM-26).** Keep the previous verified generation intact
until a new one is complete and durable. Stage records, blobs and the
inventory as one generation. Flush files and required directories, atomically
publish the generation, and propagate durability errors. A returned report is
evidence of the transition. Recovery after interruption must find either the
previous verified generation or the fully published one. The inventory remains
owner-only locally and carries no filenames or plaintext fingerprints. Retain
the original trust and recovery inputs independently of the source host.
Keep enough signed predecessor evidence to authorize later-enrolled writers
and validate historical epochs on a replacement machine. That evidence and
the independent freshness baseline serve distinct purposes. Exercise quorum
recovery with a later-enrolled Keep signer, old-epoch data, and fresh local
state without cached epoch keys.

**Restore (SM-27).** A fresh target must be empty across all vault collections.
Apply the above gates and enforce the original DID. A new account with a
different DID, or a host that cannot provision the original DID, is outside
Phase 5. A local restore with the original identity must work offline. A
same-DID remote drill demonstrates only the provisioning path actually tested.

**Sync (SM-48).** Validate signed ancestry using the actual per-collection
rules, with no sequence-only or server-CID shortcuts. Equal sequences require
equal CIDs. Use the zone's guarded replacement rules for mutable records
(including Castle and Keep items); require identical CIDs for reused immutable paths.
Require a
trusted common base or explicit per-record continuity evidence for
replacements; a higher Keep index sequence alone is insufficient.
Reject divergence, older state, unsupported revisions or atomicity, and
known terminal Keep destinations. Do not infer deletion from absence or
automatically repopulate a partial or shredded live Keep. Verified sync
reports only what was checked; historical backup recovery is a separate
explicit operation.

**Pre-implementation design gates.** Record the supported snapshot,
publication, recovery and lifecycle semantics per adapter before implementing
5.B4. Prove that the backend can satisfy them at its actual batch/blob limits.
Keep nonconforming adapter paths disabled. Before exposing `keep shred`,
settle how a durable terminal state fences normal replication and interrupted
shred across supported destinations. Until then the CLI must refuse the
operation and transfer verification must reject the known post-shred shape.

### `SpacePdsAdapter` (`keytog-atproto::space`)

Slice 5.B1 owns the wire contract. Record the reference build and commit,
protocol date, exact endpoints and auth profile for policy, membership,
records, blob staging/access and export. Verify supported issuer/audience,
subject, proof-of-possession and Space/repo bindings. Stage encrypted blobs
before referencing records and verify destination readback. Document the
separation of upload and public/Space serving for that build. Implement
versioned fixtures for the effective private policy and the signed export.
Use a Space-specific verifier when the format differs from repository CAR.
Keep credentials in zeroizing, redacted carriers and apply refresh rules only
where the reference profile defines them. Scope changes involving OAuth or
HTTP Message Signatures require a decision before enabling affected paths.
An absent or incompatible Space endpoint must fail closed.

The [November public-beta announcement](https://atproto.com/blog/getting-ready-for-the-spaces-public-beta)
reports breaking alpha changes and a new archive format. It schedules the beta
for 1 December 2026 and advises against putting production data on alpha hosts.
Treat the endpoints above as candidates until 5.B1 has reference fixtures.
Bind auth to the configured origin, subject, repository and Space, prevent
credentials from crossing origins, and validate effective private policy before
the first private write. Test wrong-scope credentials, policy drift, and public
metadata exposure on compliant target hosts. Space access control cannot
guarantee metadata privacy from its operator.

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

1. Recomputes the permitted CID from exact block bytes for every consumed commit, MST and record block before following links. Parses the CAR v1 header and blocks within `limits` (`max_car_bytes`, `max_blocks`, `max_mst_depth`, `max_records`, `max_record_bytes`, `max_record_depth`, `max_record_nodes`), enforcing the repository CID rules and strict framing. Handle valid duplicate and extra blocks within the limits, bounding work and rejecting conflicting bytes for a CID.
2. Decodes the single root v3 commit block as `Ipld::Map`, checks `did == repository_did`, `version == 3`, `data` (MST root CID), non-empty `rev`, optional/null `prev`, and 64-byte `sig`. Clones the map without `"sig"` (preserving whether `"prev"` was `Ipld::Null` or absent so re-encoded bytes match `@atproto/repo`), encodes with `atproto_dasl::to_vec`, and verifies the low-S ECDSA signature under `repo_signing_key`.
3. `RepoVerifyingKey::from_did_key` decodes multibase `base58btc` (`z`) and checks the varint multicodec: `0x1200` (`p256-pub`, 33-byte compressed SEC1) constructs `RepoVerifyingKey::P256`; `0xe7` (`secp256k1-pub`, 33-byte compressed SEC1) returns `CarError::UnsupportedRepoKeyCurve` (documented in `SECURITY.md` while `k256 0.13` is blocked by `RUSTSEC-2026-0387`).
4. Walks the MST in-order from `commit.data` with a `visited` set (rejecting cycles/DAG diamond reuse) and depth bound `limits.max_mst_depth`, verifying `entry[0].p == 0` in every node, valid `<collection>/<rkey>` syntax, canonical prefix compression and hash-derived MST layers, and strict global ascending key order across the entire tree (`left_subtree < key_i < right_subtree < key_{i+1}`), and `datamodel::record_cid(&record_value) == entry.v` for every referenced record block.
5. The raw bytes from `PublicPdsAdapter::export_repo` are **untrusted** until `verify_repo_car` passes. Resolve or pin the key independently of the export host and bind it to the expected DID. This certifies repository bytes for that signed commit; verify Keytog signatures and independent freshness before trusting vault state. Plain `export_repo` docs state `"unverified — do not claim a verified restore from these bytes"`.

### Interprocess locks (`keytog-atproto::lock`, closing SM-7/SM-8/SM-22/SM-25)

`FileLock` in `crates/keytog-atproto/src/lock.rs` opens a lock file with `OpenOptions` (`read(true).write(true).create(true)`, mode `0o600` and `libc::O_NOFOLLOW` on Unix, rejecting symlinks) and calls safe `std::fs::File::try_lock()` (stabilized in Rust 1.89, compliant with `unsafe_code = "forbid"` on MSRV 1.90). `TryLockError::WouldBlock` maps to `StorageError::Conflict`.

Because OS file locks (`flock`) are per open file description rather than per PID, and checkpoint files in `VaultConfig` may live outside `replicaPath`, each local store acquires and holds its own `FileLock` for the lifetime of the struct:
- `LocalReplicaAdapter::open(root, ...)` acquires `<root>/.keytog-lock` **before** reading/writing `replica.json` or running `recover_journal()`.
- `FileAnchorPublisher::open(path)`, `FileCastleHeadStore::open(path, ...)`, `FileKeepHeadStore::open(path, ...)`, and `FileKeepIndexStore::open(path, ...)` each acquire `<path>.lock` in `open()` **before** any read, `repair_partial_line`, or append.

Use a stable lock inode in a trusted, owner-controlled directory. Validate
the opened descriptor for regular-file type, ownership and permissions, and
reject aliased resource paths and unsupported filesystems. Never unlink or
replace a lock file during normal operation. Acquire the lock before mutable
initialization or recovery. Prove durability on supported filesystems,
including directory flushes for newly created directories and record
deletions. After a commit or rollback I/O error, block further writes until
recovery resolves the journal. Failure injection must cover every durable
step. Read-only verification uses a stable view or fails when obtaining one
would require mutation.

A second process (or second instance in the same process) opening an already-locked replica or checkpoint store fails immediately with `StorageError::Conflict` before touching any journal or log file. Same-instance concurrent async tasks continue to serialize through the store's internal `tokio::sync::Mutex`.

## CLI command surface (full CRUD)

All commands accept `--vault <path>` (required when stdin is not a TTY; interactive TTY defaults to `./keytog.vault.json` only after printing the resolved absolute path), `--dry-run`, and `--yes`. Secrets come only from `--app-password-file`, `--share-dir`, `--signer-file`, `--key-file`, or stdin. `--zone town|castle|keep` is required on cross-zone commands (`vault checkpoint`) and accepted on all `town`/`castle`/`keep` subcommands (where a mismatch between the subcommand and `--zone` fails immediately with `usage` exit `1`). There is no implicit default zone and no generic `remove`/`delete` verb (`G9`/`I9`).

| Group | Commands (each documents exit codes + consequence) |
| --- | --- |
| Vault | `vault init` (creates pins, TAK/Publisher/device keys, recovery shares, vault file), `doctor`, `status`, `vault checkpoint --zone town\|castle\|keep` (explicit anchor/head/index checkpoint; caller-chosen cadence) |
| Town | `town publish --payload-file`, `town verify`, `town list` (cursor-capped) |
| Castle | `castle write` (requires `--recipient <member_id>` for default mousehole or `--whole-castle`), `castle add-member`, `castle add-device`, `castle revoke-member`, `castle revoke-device`, `castle rotate`, `castle grant`, `castle verify`, `castle list`, `castle read` |
| Keep | `keep write` (via `KeepSessionExecutor` / `put_index`), `keep add-device`, `keep revoke-device`, `keep rotate`, `keep verify`, `keep list`, `keep read`, `keep recover` (exact-`k` subset picker), `keep rebuild-index`, `keep shred` (typed phrase) |
| Sync/backup | `backup create`, `backup verify`, `restore` (fresh dest only), `restore drill` (isolated source-loss simulation + restore + verifier + sample-hash compare), `space create`, `space policy`, `space members`, `space delete`, `sync` |

Before writing decrypted private content or secret material, require an explicit protected destination
and validate the opened descriptor and directory. Write privately from creation,
verify complete contents before atomic no-clobber publication, and prevent
partial final files on failure. Never emit decrypted private content, shares,
private keys, or sample fingerprints via normal stdout, stderr, or JSON reports.
`vault init` durably stages keys and shares before publishing config; interruption
must leave a recoverable set or no active config. Dry runs, reads and failed
verification must leave production freshness state unchanged.

For `castle write --recipient`, use authenticated recipient-only sealing and
publish the corresponding grant. Test with two current members: the recipient
can open the object, while a second member holding the epoch key cannot.
The existing whole-Castle session path is only for `--whole-castle`.
Recipient-only failure must abort without a broader wrap and preserve the
applicable session cadence constraints.

Require the operation-specific typed phrase for revoke, rotate, shred and
restore even with `--yes`. For noninteractive use, require the phrase as an
explicit nonsecret argument and fail usage when it is absent or wrong. Bind
confirmation to the displayed vault, destination and operation before mutation.
`space delete` is destructive and follows the same typed confirmation rule
after the Q2 gate verifies its real scope.

Consequence copy is required on every mutating command (USER-MISTAKES §2):
- `"Readable by anyone on the network"` (Town)
- `"Encrypted for active Castle members"` (whole-Castle write) or an explicit selected-recipient consequence (recipient-only write)
- `"Encrypted for your authorized devices and recovery quorum"` (Keep)
- `"Stops access to future epochs. Earlier content may remain readable with retained keys or copies."` (Revoke)
- `"Removes selected replica key records. Surviving copies of keys, shares or plaintext may still allow recovery."` (Shred)
- `"Access control only. The Space host can still read the bytes."` (Space)
- `"Records only. Blobs need a separate backup pass."` (Raw CAR export note)
- `"Local checkpoint. Not an external witness."` (Checkpoint / status)

## New state machines (registry additions)

See [the state-machine registry](STATE-MACHINES.md) for SM-25–SM-30 and
SM-48. The storage transitions are specified under the transfer safety
contract. CLI verification consumes read-only storage and checkpoint views.

## Track A — CAR verifier, backup inventory & CLI (`keytog-core` + `keytog-cli`, Seam 1 + CLI seam)

### Slice 5.A1 — CLI foundation

**Test (Red):**

- `clap` parse: every command rejects an unknown flag (`usage` exit `1`); secret flags (`--password`, `--app-password`, `--share`, `--k-root`) are rejected on parse; conflicting `--zone` (e.g. `town publish --zone keep`) fails with exit `1`; help text lists exit codes and consequences.
- stdout carries only machine data; diagnostics go to stderr (captured separately in tests).
- Non-TTY stdin never prompts: a destructive command without the required typed phrase, even with `--yes`, or without `--vault` fails `usage` (exit `1`) instead of hanging.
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
- `keep shred` requires the typed confirmation phrase; without it, no record is deleted. Test scope text, terminal replication fencing and failure recovery before enabling the command.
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

- A written Q2 log and reference fixtures demonstrate the exact auth, endpoint, export and isolation profile required above.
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

- Exercise each Q2-supported CRUD and transfer operation against offline reference-profile fixtures, including proven CAS semantics and blob CID readback. Unsupported operations fail closed.
- Check expiry, transient and terminal refresh behavior for the supported profile. Wrong Space or repo binding fails authentication. Reject HTTP outside loopback and redirects on credential-bearing requests.
- Full lifecycle `login` → `create` → `get_policy`/`put_policy` → `add_member`/`list_members`/`remove_member` → `delete`.

**Implementation (Green):**

- `crates/keytog-atproto/src/space.rs` (`SpaceConfig`, `SpacePolicy`, `SpaceInfo`, `SpaceMember`, `SpacePdsAdapter`).

### Slice 5.B4 — Backup, restore, and multi-replica sync (`SM-26`, `SM-27`)

**Test (Red):**

- `backup_vault` of a Town+Castle+Keep fixture copies every record and every referenced blob in blob-before-record order on `dest`; a records-only source missing a blob fails with `StorageError::NotFound` naming the `objectId`.
- `restore_vault` into a non-empty `dest` fails with `StorageError::Conflict`; into a vault/DID-mismatched `dest` fails with `StorageError::Config` before any write.
- `restore_vault` into a provisioned same-DID `PublicPdsAdapter` (`wiremock` enforcing Rule B1 that blobs must be uploaded before referencing records!) or `LocalReplicaAdapter` uploads blobs first, writes records in dependency order, recomputes every CID, runs Town/Castle/Keep verifiers and auditors, decrypts sample objects per zone, verifies plaintext SHA-256 digests, and populates a redacted `RestoreReport` only after full verification.
- `sync_replica` from `LocalReplica` → `Public`, `LocalReplica` → `Space`, and `Public` → fresh `Local` on compatible same-identity fixtures converge to identical record/blob CID sets; interleaved conflicting writes on both sides fail with `StorageError::Conflict` (CAS), never silent overwrite.

**Implementation (Green):**

- `crates/keytog-atproto/src/backup.rs` (`backup_vault`, `restore_vault`, `RestoreVerifyContext`) and `crates/keytog-atproto/src/sync.rs` (`sync_replica`).

### Slice 5.B5 — Verified repo export (`SM-29`)

**Test (Red):**

- `PublicPdsAdapter::export_repo_verified` returns `VerifiedRepoCar` for a genuine P-256-signed repository CAR. Verify `#atproto` key extraction from a DID document JSON fixture, and fail closed for every hostile mutation (flipped byte, forged commit, swapped MST root, out-of-order MST key, truncated CAR, or `UnsupportedRepoKeyCurve`).
- Plain `export_repo` docs state that its raw bytes are unverified.

**Implementation (Green):**

- `export_repo_verified` and `extract_atproto_repo_key` in `pds.rs`. Implement Space export verification only for the format and trust profile proven in 5.B1.

### Slice 5.B6 — Restore-drill harness + live tests

**Test (Red):**

- Harness (`tests/restore_drill.rs`): seed Town+Castle+Keep fixture → capture expected sample SHA-256 hashes in protected memory → `backup_vault` to `LocalReplicaAdapter` → take source offline with original intact → `restore_vault` into clean `PublicPdsAdapter` (`wiremock`), `SpacePdsAdapter` (`wiremock`), and `LocalReplicaAdapter` on compatible same-identity fixtures → assert every record/blob CID + verified sample SHA-256 hashes + `rollback_checked`.
- Ignored live tests (Public + Space) in `tests/live_pds.rs` run the non-destructive drill against an isolated fixture account and fresh destination with protected credential-file paths (handling `CarError::UnsupportedRepoKeyCurve` explicitly if the live PDS uses a `K-256` `#atproto` key); CI runs none of them.

**Implementation (Green):**

- `crates/keytog-atproto/tests/restore_drill.rs`, `crates/keytog-atproto/tests/live_pds.rs` extension.

## Completion criterion

All of the following pass:

1. Restore drill from `LocalReplicaAdapter` into fresh same-identity local and conforming remote targets uploads blobs before records (Rule B1), reproduces every record CID and blob raw CID, runs Town/Castle/Keep verifiers and auditors, and decrypts the sample per populated private zone to matching plaintext SHA-256 hashes. A successful drill attests to one exact backup generation. Separate integrity-only status from drill success.
2. `verify_repo_car` verifies the v3 commit signature against `RepoVerifyingKey` (preserving `"prev": null`), enforces a cycle-free strictly ordered MST walk, and rejects flipped payload bytes, forged commit signatures, MST-root swaps, and truncated CARs; no restore is called verified from unverified `export_repo` bytes.
3. The CLI passes the non-TTY/stdout/stderr/zeroize suite: no secret in argv/env/logs/stdout, no prompt on non-TTY, `--dry-run` codes correct, exit codes match the frozen `0`..`9` table, `--yes` never skips verification, and all mutating commands print their consequence copy.
4. `SpacePdsAdapter` full lifecycle works against offline `wiremock` suites and the ignored live test for the Q2-supported profile; when available, the Space-vs-public CLI choice prints `"Access control only. The Space host can still read the bytes."` and encryption-before-upload is mandatory.
5. Second-instance opens of a locked replica (`.keytog-lock`) or checkpoint log (`<path>.lock`) fail with `StorageError::Conflict` before journal recovery or log repair (`SM-25` closed using safe `std::fs::File::try_lock()`).
6. No default test performs network I/O; live Public/Space tests are `#[ignore]` and read the credentials for the supported auth profile from protected files.
7. The adversarial tests in the [review](REVIEW-2026-11-22-PHASE-5-INTEGRITY.md) pass, including interrupted transfer and verified-generation recovery, incomplete snapshots, rollback, dry-run, interrupted output, and post-shred replication. Feature paths blocked by an unresolved design gate cannot count as passing.
8. Docs reflect the Phase 5 behavior: `SECURITY.md` documents `verify_repo_car` (and the `K-256` `#atproto` repo-key limitation while `k256 0.13` is blocked by `RUSTSEC-2026-0387`); `CONTEXT.md`/`ROADMAP.md`/`STATE-MACHINES.md` mark Phase 5 complete when shipped.

## Risks and follow-ups

- Spaces alpha churn: the Q2 branch may move during implementation; every Space wire change updates `PHASE-5.md`, the Q2 log, and the fixture in the same commit.
- `sync.getRepo` commit keys on hosted PDS instances often use `K-256` (`secp256k1`, `0xe7`); until a compatible, policy-approved dependency is verified, `RepoVerifyingKey::from_did_key` returns `CarError::UnsupportedRepoKeyCurve` for `0xe7` keys rather than pulling vulnerable `crypto-bigint 0.5` (`RUSTSEC-2026-0387`).
- Full zone CRUD is the largest CLI slice; every command in the table above is part of the exit criterion.
- S3 R-2 (`S3ReplicaAdapter`), OAuth/DPoP (`SessionV2`), `pk_recovery` re-split, and the SPEC §17 adversarial harness are Phase 6 deliverables.
