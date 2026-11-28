# Phase 5: Multi-Replica Sync, Spaces, Restore Drill, and CLI

**Status:** Planned 2026-11-09; revised 2026-11-22 after the file integrity and security review. Implementation 2026-11-23: 5.A1–5.A6, 5.B2, 5.B2b, 5.B3, 5.B4, 5.B5 (CAR + STAR paths), and the 5.B6 local drill are in `opencode-phase-5`; live Public/Space drills and the remaining hardening gates await credentials and the 2026-12-01 Public Beta profile.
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
| CLI surface | **Full zone CRUD**, not MVP. `vault init`, `vault enroll`, `vault checkpoint`, Town publish/verify/list, Castle write/add-member/add-device/revoke-member/revoke-device/rotate/grant/verify/list/read, Keep write/add-device/revoke-device/rotate/verify/list/read/recover/rebuild-index/shred, backup/restore/restore-drill, Space create/policy/members, `sync`, `doctor`, and `status`. |
| Spaces | Full lifecycle is the target for a Q2-validated profile. Enable operations only when the tested profile proves their auth, policy and isolation contract. Encrypt private payloads before upload. |
| Anchoring | **Local only.** Local anchor/head/index checkpoints stay the freshness source. Rekor/RFC 3161/witness repos are deferred; CLI must surface `rollback_checked` and the phrase `"Local checkpoint. Not an external witness."` A Town checkpoint replays the complete entry chain against the durable anchor before signing; the first baseline reports `rollbackChecked: false`. |
| Tracks | **Two tracks** cleanly separated by crate boundaries: Track A = `keytog-core` (`car`, `backup`) + `keytog-cli`; Track B = `keytog-atproto` (`lock`, `space`, `backup`, `sync`, `restore_drill`). See `plans/archive/PHASE-5-SPLIT.md`. |
| Parser/config | **`clap` 4.6.7 derive + JSON vault file**, owner-only (`0600`, `O_NOFOLLOW`). Secrets only via protected file or stdin, never argv/env. |
| Restore gate & Rule B1 | Restore refuses to overwrite a non-empty replica (`conflict`). It restores into a fresh destination by uploading and raw-CID-verifying all referenced **blobs first** (Rule B1), then importing records in dependency order (staged records before singleton heads/manifests/indexes), re-reading and recomputing every record CID and blob raw CID from `dest`, running Town/Castle/Keep verifiers and auditors via `RestoreVerifyContext`, verifying the CAR commit/MST when `export_repo` bytes are involved, and decrypting a sample per populated private zone to compare generation-bound HMAC-SHA-256 evidence. The evidence key is derived from the offline authority-file TAK with HKDF-SHA-256 and `keytog/evidence/v1`; each HMAC binds the domain, vault ID, manifest CID, zone, rkey, and SHA-256(content). Raw SHA-256 comparison remains only for unit tests. Every populated Castle (`citem`) and Keep (`kitem`) zone must supply at least one independent sample; evidence capture fails closed instead of skipping a populated zone. Only then does it report success. `generationEquivalent` records manifest/generation equivalence; the rollback flags stay `None` unless protected independent checkpoint evidence exists. |
| Backup manifest | The backup carries a CID inventory (records `{collection, rkey, recordCid}` + blobs `{blobCid, size}`) plus the existing encrypted indexes (`CKP1`, `KBP1`, `KIP1`) as the catalog. The manifest file is owner-only locally, is **never** uploaded to a PDS as a record, and never contains plaintext hashes or filenames. No new backup passphrase KDF. Recovery also requires separately protected trust pins, freshness checkpoints, and usable key material. `backup verify --replica <path> --manifest <path>` verifies the named local generation through a read-only adapter and never reads the live vault. |
| Interprocess locks | Per-resource safe lock files acquired via `std::fs::File::try_lock()` (`O_CREAT \| O_RDWR \| O_NOFOLLOW`, `0600` on Unix; zero `unsafe` code): `<replica_root>/.keytog-lock` acquired in `LocalReplicaAdapter::open` **before** reading metadata or running `recover_journal()`, and `<checkpoint_path>.lock` acquired in `open()` by `FileAnchorPublisher`, `FileCastleHeadStore`, `FileKeepHeadStore`, and `FileKeepIndexStore`. |

## Scope

### In scope

- **CLI foundation** (before the first user-facing flow): explicit zone routing (`town`/`castle`/`keep` subcommands with `--zone` validation; `--zone` required on cross-zone commands like `vault checkpoint`), `--dry-run` that runs all preflight (including signature/CID checks), typed-phrase confirmation for revoke/rotate/shred/restore (not `[y/N]`), stdout=data / stderr=diagnostics, no prompt when stdin is not a TTY, documented exit codes (below), error redaction (tokens redacted, control characters stripped, length-bounded), no secret in argv/env/logs/stdout.
- **Protected reads**: `castle read` and `keep read` write raw decrypted content bytes to the protected `--output` path and emit only `{"rkey":"…"}` JSON on stdout. Do not emit decrypted headers, object IDs, or plaintext byte counts there; no metadata sidecar or bundle format is defined. Explicitly named Castle/Keep payload files are private inputs: descriptor-validated owner-only (`0600`) regular files read under the zone cap.
- **Vault config**: owner-only JSON vault file (`O_NOFOLLOW | O_NONBLOCK`, `0600` on Unix, descriptor-validated, 64 KiB read cap); `doctor` and `status` (expected DID, PDS URL, namespace placeholder warning/block, vault ID, anchor/head/index age + explicit `ok`/`failed`/`absent` health and `rollback_checked`, recovery set ID + threshold/count + holder list + last drill, recorded backup manifest CID/path/counts/missing blobs, binary/format version, PDS-in-`rotationKeys` warning stub when a PLC query is available). A failed zone, recorded generation, or drill exits `verification` (4) after printing the report.
- **Generation health sidecar**: `<vault>.health.json` is owner-only, vault-bound, and atomically replaced. It records only successful `backup create`, `backup verify`, and real `restore drill` results: manifest CID/path, verified-at timestamp, record/blob counts, missing-blob result, and drill timestamp/CID. Doctor re-reads the manifest and fails it when the bytes no longer match the recorded CID or referenced blobs are missing. Dry runs and plain restores never write the sidecar. The record is local evidence, not an external freshness witness.
- **`keytog-core`**: `VerifiedRepoCar` and `verify_repo_car` with `RepoVerifyingKey` (header → v3 commit map signature without mutating `"prev": null` → cycle-free, strictly ordered MST walk → record CIDs, fail closed), `BackupLimits`, `BackupManifest`, `RestoreReport`, `SyncReport`, and generation-bound HMAC sample-evidence helpers.
- **`keytog-atproto`**: `StorageAdapter::{repository_did, vault_id}`, `SpacePdsAdapter` (full lifecycle), `backup_vault`, `restore_vault` (with `RestoreVerifyContext`), `sync_replica`, `export_repo_verified`, safe `FileLock` interprocess locks for replica + anchor/head/index stores, and the restore-drill harness.
- **`keytog-cli`**: full CRUD wiring Town/Castle/Keep repositories and session executors (`CastleSessionExecutor`, `KeepSessionExecutor`), recovery ceremony, shred command, Space-vs-public choice prompt with the confidentiality caveat.

### Out of scope

- S3/object-store R-2 backend (a second `PublicPdsAdapter` or `SpacePdsAdapter` is R-2 in Phase 5; `S3ReplicaAdapter` is Phase 6).
- Background backup scheduler. Cadence stays caller-controlled.
- Rekor/RFC 3161/witness repos.
- PDS-backed zone-data sessions and public PDS app-password CLI authentication. Zone data operations use the local replica in this release; Space management uses OAuth/DPoP. The library retains `PublicPdsAdapter` and `PdsAuth::AppPassword` for tests and future wiring.
- `pk_recovery` rotation/re-split (Phase 6), second vault per repository, `createSignedCommit`/`importRepo` migration promises (document as blocked; never claim client-signed migration on a hosted PDS).
- Production `dev.keytog.*` replacement. Pre-alpha vaults use `"namespace": "dev.keytog"` with a prominent warning; `--production` (or a non-`dev.keytog` namespace while the placeholder is compiled in) fails closed with exit code `2` (`config`).

## New dependencies and boundaries

- Add `clap = { version = "4.6.7", features = ["derive"] }` and `keytog-atproto = { path = "crates/keytog-atproto" }` to `[workspace.dependencies]` in root `Cargo.toml` and wire them in `crates/keytog-cli/Cargo.toml` only. No `clap` in `keytog-core` or `keytog-atproto`.
- Test-only TLS harness dependencies in `crates/keytog-atproto`: `rcgen`, `rustls-pemfile`, and `tokio-rustls` generate and serve ephemeral private-CA certificates for #109. They are dev-dependencies only; production TLS remains reqwest with rustls/WebPKI roots plus optional `CaTrust` anchors.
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

**Protected-file reads (#78).** On Unix, owner-only files open with
`O_NOFOLLOW | O_NONBLOCK`, then the descriptor is validated as a regular file
owned by the effective user with no group/world mode bits before any read.
Reads use `Read::take(limit + 1)` so a file that grows after validation cannot
exhaust memory. Oversize input is exit `6` (`resource-limit`); a symlink,
FIFO, device, foreign owner, or group/world mode is exit `2` (`config`).
Format caps are 64 KiB for the vault, 16 KiB for the signer and offline
authority file, 4 KiB for secret
text and recovery shares, and 64 MiB for backup manifests and 1 MiB for sample
evidence. Private Castle/Keep payload files receive the same descriptor and cap
checks; public Town payloads keep the regular-file-only contract. The owner
check uses the safe `rustix::process::geteuid` because the workspace forbids
`unsafe`.

**Protected-file publication (#65).** Every protected output stages its bytes
in a new owner-only temporary file in the destination directory, writes and
`fsync`s the complete file, then publishes with `hard_link`. An existing final
name is never replaced: it returns exit `5` (`conflict`) with its original
bytes untouched. A `StagedFile` guard removes the temporary file on drop or any
failed publish. Bare relative output names resolve an empty parent to the
current directory. `StagedVault` continues to use the staged writer for its
temporary generation and its explicit rename for vault replacement.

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
pub struct BackupKeepHead { pub head: KeepHead, pub cid: String }
pub struct BackupManifest {
    pub version: u32,
    pub vault_id: String,
    pub repository_did: String,
    pub namespace: String,
    pub records: Vec<BackupRecordEntry>,
    pub blobs: Vec<BackupBlobEntry>,
    // Optional signed history ending at the keepHead record CID.
    pub keep_head_chain: Vec<BackupKeepHead>,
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
    pub generation_equivalent: bool,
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

pub async fn plan_backup_with_chain<A: StorageAdapter>(
    source: &A,
    verify_ctx: &TransferVerifyContext<'_>,
    limits: &BackupLimits,
    keep_chain: &[StoredKeepHead],
) -> Result<BackupManifest, StorageError>;

pub fn validate_keep_head_chain(
    manifest: &BackupManifest,
    trust_pin: &KeepTrustPin,
    limits: &BackupLimits,
) -> Result<Vec<StoredKeepHead>, StorageError>;

pub async fn sync_replica<A: StorageAdapter, B: StorageAdapter>(
    source: &A,
    dest: &B,
    verify_ctx: &TransferVerifyContext<'_>,
    limits: &BackupLimits,
) -> Result<SyncReport, StorageError>;

pub async fn replicas_match<A: StorageAdapter, B: StorageAdapter>(
    source: &A,
    dest: &B,
    verify_ctx: &TransferVerifyContext<'_>,
    limits: &BackupLimits,
) -> Result<bool, StorageError>;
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
   repo signature supply no independent freshness guarantee. The source
   revision is read before paging, checked after inventory, and checked again
   after the zone verifiers and every CID- and size-checked blob read.
   Transfer retains exact captured records and spools the verified ciphertext
   to one unnamed scratch file under the manifest byte budget. It performs no
   source reads after preparation. Read-only backup planning and verification
   check blob contents without retaining a scratch file.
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
   previously enrolled zones or unverifiable freshness block verified acceptance.
   Match each zone head to its pin in both directions: a head without a pin is
   a configuration error, and a pin without its head is a missing zone. Once any
   pin is supplied, dependent records without their zone head are missing-zone
   errors; a pinless, headless transfer is an unverified structural copy.
   Castle preflight verifies every `citem` and links every `grant` to a
   `citem`; Keep preflight verifies every `kitem`. Apply cumulative byte, page,
   record, blob and work limits, including input decoding and retries. Count
   retained record-value bytes plus the encoded manifest against
   `maxRecordBytesTotal` (default 256 MiB) before retaining a record and after
   encoding the manifest. Separately count records, manifest, and distinct blob
   sizes against `maxTotalBytes` as the full-backup cap. Build inventory indexes
   with one list pass per collection and read each distinct blob at most once
   per readback pass. Abort on any gap.
4. **Stage verified blobs.** Check declared size, generic MIME and raw CID
   against the retained snapshot, then upload before referencing records
   (Rule B1). After upload, verify only the returned blob reference's raw CID,
   exact size, and generic MIME; do not fetch the blob while the PDS still has
   it in temporary storage. Publish the records that reference it, then use the
   post-publish readback as the first download point. Treat `NotFound`,
   `BlobNotFound`, and documented PDS `BlobNotFound`/`RepoNotFound`/`NotFound`
   responses as a missing blob that needs upload; an existing blob with wrong
   bytes is still a CID mismatch, and unrelated XRPC errors still fail. Use
   bounded processing and test the backend's upload retention and association
   behaviour. An upload acknowledgement alone proves no durability. Verify
   referenced blobs by reading back after record association. Residual:
   association visibility can lag on a remote PDS, and provider-specific
   not-found codes outside the normalized set still fail closed.
5. **Publish behind one commit boundary.** Fence the destination revision
   before checking emptiness or planning updates. A fresh restore uses an
   operation-owned isolated destination. Before staging blobs, preflight the
   exact write set against optional adapter batch limits and `BackupLimits`;
   refuse a single oversized write. Publish bounded chunks with the destination
   fence advancing after each atomic chunk, so large S3 transfers do not exceed
   the journal/write caps. Chunk publication is not one whole-vault CAS: sync is
   idempotently resumable and restore relies on #58 staging to discard an
   incomplete generation. On a live replica only new,
   unreachable immutable dependencies may be staged separately. If staging
   changes the revision, carry forward the exact result of the operation's
   guarded batch and reconcile uncertain acknowledgements before continuing.
   Publish mutable replacements and the related pointers (including Keep
   head/index) in one guarded commit, or verify an isolated generation and
   durably activate it. Refuse targets or sizes that cannot provide the
   necessary isolation/atomicity. Generic transfers require an adapter
   that advertises atomic conditional batches and returns a revision before
   preflight. Memory and local replicas compare under their write locks.
   Public PDS uses `swapCommit`. S3 uses a per-prefix `lease.json` plus a
   journal claim and metadata ETag: an active lease blocks recovery, a takeover
   persists a strictly higher fencing token in `replica.json`, and a stale
   writer cannot commit or roll back. Space provides a separate check and write,
   so generic transfers refuse Space destinations before staging. Record
   interrupted or ambiguous outcomes
   and reconcile using the verified operation identity, destination revision
   and exact operation inventory. Resume safely or use a newly provisioned
   isolated target. Preserve unrelated data and keep partial data inactive.
6. **Verify before claiming success.** Read every restored or synced record and
   every associated blob back from the destination under a pinned revision.
   Require the exact manifest inventory, check each blob's size and recomputed
   raw CID one at a time, and re-check the revision after all reads. Sync must
   also read back blobs that already existed and were reused. Verify staged data
   before activation wherever isolation permits. Verify the exact post-commit inventory and
   CIDs at a stable destination revision and run zone verifiers with
   read-only checkpoint views. Do not advance production checkpoints
   during staging, verification, failure or drill. A restore drill must match
   independently captured HMAC-SHA-256 sample evidence for each enrolled
   private zone containing objects. The CLI evidence file binds its vault ID
   and manifest CID and stores no plaintext content digest. Missing keys,
   samples, zone verification or checkpoint evidence cannot silently downgrade
   a verified operation. Sample results expose only coverage and match status.
   Keep the evidence key in protected memory. Report
   inventory verification and successful restore-drill evidence separately,
   bound to the exact backup generation. Sample success says which objects
   were decrypted and leaves other ciphertext untested for decryptability.
7. **Compare no-op syncs before mutation.** `sync --noop` captures both
   replicas through `plan_backup` before opening the destination for writes,
   compares record CIDs and referenced blob CIDs/sizes symmetrically, and
   returns `conflict` (exit `5`) on any source-only, destination-only, or
   differing-CID inventory. Local replicas are read through
   `LocalReplicaAdapter::open_read_only`, which creates, repairs, and locks
   nothing and refuses mutating calls. Its revision is a constant sentinel, so
   the comparison is a point-in-time read; a concurrent writer is outside its
   fence.
8. **Keep every dry run read-only.** Dry-run dispatch opens the local replica,
   anchor log, Castle head, Keep head, and Keep index through read-only
   constructors that never create, repair, chmod, lock, or append. A missing
   log reads as empty; an existing symlink or non-file fails. Read-only loads
   may observe a newer verified head but do not advance the checkpoint.
   Castle/Keep reads run full object and destination validation but write no
   plaintext or output and report `dryRun: true`; `--dek-out` and keyring
   destinations are preflighted without writing. `backup create --dry-run`
   verifies the destination, manifest, and evidence targets. Restore and drill
   dry runs verify the source inventory, Keep chain, evidence binding, decrypted
   samples, and empty destination. `sync --dry-run` compares both replicas and
   reports planned record/blob counts plus conflicts without opening a writable
   destination. Space member syntax and policy validation run before the
   dry-run return, and no OAuth session store is written. Dry-run exits `0` only
   when the corresponding real preflight would pass; failures keep their exit
   codes. Residual: Space dry runs still make read-only PDS requests and OAuth
   may rotate server-side tokens; read-only loads do not fence concurrent local
   writers, so they observe a point-in-time view.
9. **Make record routes placement-aware.** `StorageAdapter` exposes
   `Placement::{Local,Public,Space}` plus a validated `RecordRoute`. Public,
   local, memory, and S3 adapters use `at://{repoDid}/{collection}/{rkey}`;
   the Space adapter uses
   `at://{spaceDid}/space/{spaceType}/{skey}/{repoDid}/{collection}/{rkey}`.
   Default trait methods build and parse URIs through the route, and
   `capture_view`, destination record indexing, Town/Castle/Keep loaders, the
   local archive importer, and the public PDS response parser use the adapter's
   route instead of a repository-prefix check. Transfers require a non-missing
   repository DID, vault ID, and placement before any read or write; the route
   repository must match the pin, and local/public placements may interoperate
   while any Space endpoint is refused with `config` before staging because a
   fully supported generic Space transfer path is not implemented. The public
   `parse_at_uri(uri, repoDid)` helper remains for tests and adapters that
   genuinely have no route. Residual: enabling Space as a generic transfer
   source or destination requires route-aware zone capture plus destination
   commit semantics and is deliberately disabled; `PublicPdsAdapter` callers
   must bind a vault ID explicitly before using it as a transfer endpoint.

**Backup publication (SM-26).** Keep the previous verified generation intact
until a new one is complete and durable. Stage records, blobs and the
inventory as one generation under an owner-only random `.keytog-staging-<nonce>`
sibling with an owner-only marker binding the operation, vault, canonical
target, and nonce. Validate the staged replica and evidence, flush every staged
directory bottom-up (children before parents, root last) and the required
files, then activate with one atomic directory rename and
publish the manifest/evidence by no-clobber hard links. Flush required
directories and propagate durability errors. A returned report is evidence of
the transition. Failure removes only marker-matched staging; an unclaimed
staging path is a `conflict`. A retry may finish external metadata publication
only when the active destination verifies against the intended manifest, and
must not rewrite records. Recovery after interruption must find either the
previous verified generation or the fully published one. The inventory remains
owner-only locally and carries no filenames or plaintext fingerprints. Retain
the original trust and recovery inputs independently of the source host.
Keep enough signed predecessor evidence to authorize later-enrolled writers
and validate historical epochs on a replacement machine. A manifest carries an
optional, bounded `keepHeadChain` of complete signed heads ending at its
`keepHead` CID. Every head replays from a principal-signed baseline under the
caller's Keep pin; the chain is signed authorization evidence, not a new trust
root. That evidence and the independent freshness baseline serve distinct
purposes: a chain cannot prove its manifest is the newest generation. Exercise
quorum recovery with a later-enrolled Keep signer, old-epoch data, and fresh
local state without cached epoch keys.

**Restore (SM-27).** A fresh target must be empty across all vault collections.
Apply the above gates and enforce the original DID. A new account with a
different DID, or a host that cannot provision the original DID, is outside
Phase 5. A local restore with the original identity must work offline. Restore
also builds into a marked owner-only sibling staging directory, runs the full
source/destination, chain, sample, and evidence verification there, and only
then atomically renames it to `--dest`. A late sample or evidence failure leaves
no final destination and no staging directory, so the same command retries
cleanly. Restore sample and checkpoint-seeding stores use an owner-only random
temporary directory under the system temporary directory, with an owner-only
marker binding the operation, vault ID, and nonce. Checkpoint and lock files
stay inside it and are removed only after the stores close. Cleanup removes
only a marker-matched directory, never follows symlinks, and leaves unmarked or
foreign paths untouched; predictable legacy paths are never deleted. An already-active destination is accepted only when it verifies
against the manifest; that retry path seeds missing checkpoints but reports
reduced sample evidence. The carried `keepHeadChain` replaces the empty local
checkpoint for Keep state and sample verification; the restored chain is then
seeded into the new machine's head (and index) checkpoint after activation. An
empty checkpoint accepts the carried chain; a non-empty checkpoint must be an
exact prefix, and divergence fails closed without rewriting existing history. A same-DID remote drill demonstrates only
the provisioning path actually tested.

**Restore-drill isolation (#60).** A `restore drill` subprocess must prove
recovery with the original machine state unavailable. `VaultSession::open_drill`
therefore consumes only the recovery config's pinned identity and the protected
signer/authority files; it never opens, creates, or advances the configured
replica, anchor, Castle head, Keep head, or Keep index paths. The shared
restore/verifier code still needs store-shaped handles, so the drill session
owns an owner-only marked temporary directory for a fresh replica and
checkpoint logs and removes it on drop. The production drill continues to
write only the isolated destination and, on success, the health sidecar beside
the supplied recovery config. The isolation test moves the original vault,
replica, checkpoints, and health sidecar offline, then runs the drill against a
recovery workspace containing copied signer/authority files, the backup
generation, manifest, and evidence while the recovery config still names the
original local paths. It asserts successful generation-equivalent restore,
Castle and Keep sampled decryptions, every manifest record/blob in the
destination, no recreation of any original path, and byte-identical originals
after they are moved back. Bad signer, authority, manifest, evidence, and sample
cases fail without creating a destination or health record. Residual: drill
temporary stores still touch the system temporary directory, the test is
same-host/same-user rather than a separate machine, and the backup replica,
manifest, and evidence remain independent inputs that must be reachable.

**Sync (SM-48).** Validate signed ancestry using the actual per-collection
rules, with no sequence-only or server-CID shortcuts. Equal sequences require
equal CIDs. Load and verify both Castle and Keep heads, bind the replacement
policy to their CIDs, and allow zone-head advancement only when the source head
is the direct verified successor of the destination head. An identical head
allows a same-rkey citem/kitem reseal only when the item retains the same object
ID and creation epoch and its sender sequence is not older than the destination
item; every configured attempt is otherwise rejected. Equivocal same-sequence
heads, sequence gaps, and independent branches conflict for replacements.
Missing records remain additive. Use the zone's guarded replacement rules for
mutable records (including Castle and Keep items); require identical CIDs for
reused immutable paths. Require a trusted common base or explicit per-record
continuity evidence for replacements; a higher Keep index sequence alone is
insufficient. Keep re-splits that change the recovery pin are not authorized
because sync carries one pin and no head chain. Reject divergence, older state,
unsupported revisions or atomicity, and known terminal Keep destinations. Do
not infer deletion from absence or automatically repopulate a partial or
shredded live Keep. After publication,
read back every written record and every blob associated with those records
(including reused blobs), verify record CIDs, blob sizes/raw CIDs, and the
destination revision before reporting counts. Verified sync reports only what
was checked; historical backup recovery is a separate explicit operation.

**Pre-implementation design gates.** Record the supported snapshot,
publication, recovery and lifecycle semantics per adapter before implementing
5.B4. Prove that the backend can satisfy them at its actual batch/blob limits.
Keep nonconforming adapter paths disabled. Before exposing `keep shred`,
settle how a durable terminal state fences normal replication and interrupted
shred across supported destinations. Until then the CLI must refuse the
operation and transfer verification must reject the known post-shred shape.

### OAuth 2.1 / RFC 9449 DPoP session (`keytog-atproto::pds`, `SM-33`, moved from Phase 6 per OD-1)

Because `com.atproto.space.*` enforces `ACCESS_FULL` (`[AuthScope.Access]`) and rejects app passwords (`packages/pds/src/auth-scope.ts`), `OAuth 2.1 + DPoP` moves into Phase 5 (`5.B2b`) ahead of `SpacePdsAdapter`:

```rust
pub struct DpopKey { /* zeroizing P-256 signing key + public ES256 JWK */ }

pub enum PdsAuth {
    AppPassword {
        identifier: String,
        app_password: Zeroizing<String>,
    },
    OAuthDpop {
        issuer: String,
        client_id: String,
        token_endpoint: String,
        dpop_key: DpopKey,
        initial_access_token: Zeroizing<String>,
        initial_refresh_token: Zeroizing<String>,
        as_nonce: Option<String>,
        pds_nonce: Option<String>,
    },
}

pub enum SessionV2 {
    ActiveBearer {
        access_jwt: Zeroizing<String>,
        refresh_jwt: Zeroizing<String>,
        server_generation: u64,
    },
    ActiveDpop {
        access_token: Zeroizing<String>,
        refresh_token: Zeroizing<String>,
        client_id: String,
        issuer: String,
        token_endpoint: String,
        dpop_key: DpopKey,
        as_nonce: Option<String>,
        pds_nonce: Option<String>,
        server_generation: u64,
    },
    Dead,
}
```

- **Authorization-server binding (`#93`, `#102`):** The PDS origin and AS issuer are separately trusted. `OAuthLoginConfig` takes the issuer and fetches `https://{issuer}/.well-known/oauth-authorization-server` once; `DpopSession::open` does the same before constructing a session. The metadata must include an `issuer` equal to the pinned issuer, a `token_endpoint` equal to the configured endpoint, and every advertised `authorization_endpoint`/`pushed_authorization_request_endpoint` must be same-origin with the issuer. The begin transition requires both authorization and PAR endpoints and derives the token endpoint from metadata. The pinned issuer is stored in `SessionV2::ActiveDpop`; refresh re-checks the token endpoint origin and rejects a token response whose optional `iss` differs from the pin. The CLI requires `--issuer` alongside `--token-endpoint`.
- **PAR begin/callback transitions (`#83`):** `oauth_login_begin` generates a fresh PKCE `S256` verifier and random `state`, sends PAR with `atproto` + the configured Space scope + standalone blob scope (deduplicated), `login_hint=<expected_did>`, and returns an authorization URL carrying `client_id` and `request_uri` plus an opaque pending value. `oauth_login_complete` rejects duplicate/error/missing callback parameters, compares state in constant time, requires RFC 9207 `iss` equal to the pinned issuer, and exchanges the code with the original verifier. It requires a DPoP token for `expected_did`, an optional matching `iss`, and a returned scope that is a requested subset still containing `atproto`, the Space scope, and the blob scope; an omitted `scope` means the requested set. Verifier, state, scope, and nonce are zeroizing and redacted from `Debug`.
- Access tokens are treated as **opaque** (never parsed as JWTs, `atproto-website#606`). Requests request `space:<spaceType>?authority=...&manage=...` plus standalone `blob:application/octet-stream` (`blob:` is disallowed inside permission sets, `5a64fdd`).
- `ActiveDpop` sends `Authorization: DPoP <access_token>` and `DPoP: <proof_jwt>` (`typ: "dpop+jwt"`, `alg: "ES256"`, public `jwk` with `kty`/`crv`/`x`/`y` only, random `jti`, `htm`, normalized `htu` stripped of query/fragment, `iat`, `ath = base64url_no_pad(SHA-256(access_token))`, and cached per-origin `nonce`).
- **Mandatory `DPoP-Nonce` & `use_dpop_nonce` retry (`e09d0a89`):** Reject any DPoP response missing a `DPoP-Nonce` header (case-insensitive). On HTTP `4xx` with `DPoP-Nonce` and either a PDS `WWW-Authenticate` DPoP challenge or an AS JSON error whose code is `use_dpop_nonce`, update that origin's cached nonce (`as_nonce` or `pds_nonce`), mint a fresh DPoP proof, and retry **at most once** (including POST writes and token refresh) without incrementing `server_generation` or marking `Dead`.
- **Token refresh (`SM-42`):** On a non-nonce `401` on idempotent reads, acquire `refresh_lock` and, when a protected session store is configured, its cross-process `<store>.lock`. Reload the store while holding the lock; if another process already rotated the access token, adopt the stored tokens and retry without refreshing. Otherwise re-check that `token_endpoint` is same-origin with the pinned issuer, refresh once at `token_endpoint` (`grant_type=refresh_token` with `client_id`), verify `sub == expected_did` and an optional `iss == issuer`, persist the new access/refresh tokens and nonces, increment `server_generation`, and retry. `400/401/403` refresh failure marks `Dead`; `429/5xx` stays `ActiveDpop`. No automatic downgrade from `OAuthDpop` to `AppPassword`/Bearer is permitted.
- **Rotating session store (`#84`):** `OAuthSessionStore` is owner-only (`0600`) JSON with version, DID, issuer, client ID, token endpoint, access/refresh tokens, and nonces. Tokens are zeroizing and never rendered by `Debug`. Save stages a temporary file, `fsync`s it, renames over the destination, and `fsync`s the parent. The CLI `--session-store` takes precedence over token files; a missing store falls back to them, while corrupt or issuer/client/endpoint/DID-mismatched stores fail closed. The store is written before the request that triggered the refresh returns.

### `SpacePdsAdapter` (`keytog-atproto::space`, `SM-28`, revised 2026-11-22 per OD-1–OD-5)

```rust
pub struct SpaceConfig { /* pds_url, space_authority_url, expected_did, space_ref,
                            auth: PdsAuth::OAuthDpop,
                            session_store: Option<OAuthSessionStore>,
                            local_lock_path: PathBuf, limits, timeouts */ }
pub enum SpacePolicy {
    Personal, // com.atproto.personalspace.policy (Keep, dev.keytog.keepSpace)
    Member {
        public_read: bool,
        public_write: bool,
        allowed_apps: Option<Vec<String>>,
        publish_policy: bool,
        publish_members: bool,
    }, // com.atproto.memberspace.policy (Castle, dev.keytog.castleSpace; all bools default false)
}
pub struct SpacePdsAdapter { /* client, config, session: SessionV2, space_credential,
                                ephemeral_cred_key, local_lock: FileLock */ }

impl SpacePdsAdapter {
    pub async fn connect(config: SpaceConfig) -> Result<Self, StorageError>;
    pub fn repository_did(&self) -> &str;
    pub fn space_ref(&self) -> &str;
    pub async fn create_space(&self, space_type: &str, skey: Option<&str>, policy: &SpacePolicy) -> Result<SpaceInfo, StorageError>;
    pub async fn get_space(&self) -> Result<SpaceInfo, StorageError>;
    pub async fn update_space(&self, policy: &SpacePolicy) -> Result<(), StorageError>;
    pub async fn list_members(&self) -> Result<Vec<SpaceMember>, StorageError>;
    pub async fn put_members(&self, members: &[SpaceMember]) -> Result<(), StorageError>;
    pub async fn remove_members(&self, member_dids: &[String]) -> Result<(), StorageError>;
    pub async fn delete_space(&self) -> Result<(), StorageError>;
    pub async fn authorize_space_sync(&self) -> Result<SpaceCredential, StorageError>;
    pub async fn export_repo(&self, author_kem: &KemVerifyingKey) -> Result<(Vec<u8>, SpaceCommitMacHeaders, SpaceMacContext), StorageError>;
    pub fn export_repo_verified<'a>(
        &self,
        bytes: &'a [u8],
        mac_headers: &SpaceCommitMacHeaders,
        context: &SpaceMacContext,
        limits: &StarLimits,
    ) -> Result<VerifiedSpaceStar<'a>, StorageError>;
    pub async fn export_space_meta(&self) -> Result<Vec<u8>, StorageError>;
}
```

- **Auth & credential presentation (OD-1, OD-5):** Uses `PdsAuth::OAuthDpop` (`space:` + standalone `blob:` scopes) for owner CRUD/management, and `com.atproto.space.getDelegationToken` → `POST com.atproto.space.authorizeSpaceSync` (with a fresh ephemeral P-256 `credentialKey`, zeroized on drop/expiry) → `Authorization: Atproto-Space-Credential <jwt>` + `Atproto-Space-Audience: <did>` + RFC 9421 `ecdsa-p256-sha256` signature for credential-authenticated reads/sync. The authorization scheme is matched case-insensitively and must carry exactly one `token68` credential; the covered components are exactly `("authorization" "atproto-space-audience")` in order, and an optional signature `keyid` is bound to the caller-supplied expected `cnf.kid`. Signature parameters the profile does not interpret (`created`, `expires`, `nonce`, vendor extensions) are covered but ignored. Phase 5 targets single-repo Space storage + reader-side `authorizeSpaceSync`; multi-PDS `listWriters` fan-in is deferred (OD-5). The authority URL is an explicit operator trust input, and credential JWT signature verification remains a residual risk; `iss`/`sub`/`cnf.kid`/`exp` claims are checked.
- **Owner/authority routing (#94):** `SpaceConfig` requires an explicit validated `space_authority_url` in addition to the owner PDS. `authorizeSpaceSync` is a plain JSON POST to the pinned authority and never carries the owner PDS access token. `getDelegationToken`, `getRecord`, `listRecords`, `getBlob`, `getRepo`, and `exportSpaceMeta` remain owner-PDS calls per their pinned Lexicons. Reads use an installed credential when present, fall back to DPoP otherwise, preserve `BlobNotFound` → `NotFound`, and still verify record CIDs and blob raw CIDs. Credential `iss == space_did`, `sub == space_ref`, `cnf.kid == credentialKey`, and future `exp` are mandatory.
- **Exact 2026-11-12 Lexicons:** Stages blobs via `com.atproto.repo.uploadBlob` (verifying raw CID & MIME), reads/lists Space blobs via `com.atproto.space.{getBlob,listBlobs}`, manages records via `com.atproto.space.{createRecord,putRecord,deleteRecord,applyWrites,getRecord,listRecords,clearRecords}` (mapping `listRecords`'s `{ collection, rkey, cid, value? }` into `RecordEntry`), manages lifecycle via `com.atproto.space.{createSpace,getSpace,updateSpace,deleteSpace,listSpaces,exportSpaceMeta,importSpaceMeta,importRepo}`, and manages `memberspace` membership via `com.atproto.memberspace.{putMembers,removeMembers,listMembers}`.
- **Zone policy mapping (OD-3):** Keep → `com.atproto.personalspace.policy` (`dev.keytog.keepSpace`, `literal:self`); Castle → `com.atproto.memberspace.policy` (`publicRead/publicWrite/publishPolicy/publishMembers = false`, `dev.keytog.castleSpace`, `any`).
- **Spaces CAS contract (OD-2):** Because `com.atproto.space.{putRecord,deleteRecord,applyWrites}` omit `swapCommit` and `swapRecord`, per-object records rely on `createRecord` (`RecordAlreadyExists`), while Space singletons (`castleHead`, `keepHead`, `keepIndex`) enforce single-writer discipline via local `FileLock` (`SM-25`) + pre-write `getLatestCommit` check + post-write read-back CID verification (limitation documented in `SECURITY.md` and `SM-28`).
- **Error mapping, origin binding, & caveats:** Bind auth to the configured origin, subject, repository, and Space; prevent credentials from crossing origins; validate the effective private policy before every private write. `createSpace` is not trusted to echo the request: creation reads back `getSpace` and validates the applied profile, and each mutation re-reads the effective policy so a host-side change invalidates the next write. Test wrong-scope credentials, policy drift, and public metadata exposure. Maps `SpaceDeleted`, `RepoTakendown`, `RepoSuspended`, `RepoDeactivated`, `InvalidSpaceMac`, `UnsupportedPolicy`, `RecordAlreadyExists`, `SpaceAlreadyExists`; an absent or incompatible Space endpoint fails closed and never falls back to the public repo; CLI prints `"Access control only. The Space host can still read the bytes."` (Space access control cannot guarantee metadata privacy from its operator).

#### Spaces Q2 Verification Log (`5.B1`, Verified 2026-11-22)

- **Specs & branch pinned:** Proposal `0016-permissioned-data` rev `b54ec685` (2026-11-12, `proposals#143`), `bluesky-social/atproto` `permissioned-data` rev `9ded2074` (2026-11-20, `atproto#5187`), Public Beta scheduled **2026-12-01** (`atproto-website#825`, advising against production data on alpha hosts). Full audit and confirmed decisions `OD-1`–`OD-5` (OAuth 2.1 + DPoP, RFC 9421 HTTP Message Signatures, STAR verifier) live in `plans/archive/RESEARCH-atproto-spaces-updates.md`.
- **Verified behaviors:** `ACCESS_FULL` rejects app passwords (`packages/pds/src/auth-scope.ts`); `com.atproto.repo.uploadBlob` stages Space blobs and `sync.getBlob`/`listBlobs` isolate `space_record_blob` (`space/getBlob.ts` vs `sync/getBlob.ts`); `memberspace` booleans default `false`; `authorizeSpaceSync` replaces `getSpaceCredential`; `getRepo` returns DASL STAR + LtHash + HPKE Secret Export + RFC 9421 Commit MAC; `space:` scope parameter remains `authority` (`proposals#145` closed unmerged). Re-verify against the 2026-12-01 Public Beta tag and versioned reference fixtures before shipping live tests.

### STAR, LtHash, HPKE Secret Export & RFC 9421 verifier (`keytog-core::star`, `SM-47`, OD-4)

```rust
pub struct KemVerifyingKey(p256::PublicKey); // parsed from #atproto_kem P-256 Multikey
pub struct StarLimits { /* max_star_bytes, max_metadata_bytes (64 KiB),
                           max_key_bytes (4 KiB), max_value_bytes (1 MiB), max_records */ }
pub struct VerifiedSpaceStar<'a> { /* repo, space, rev, data, records */ }

pub fn derive_space_mac_secret(
    author_kem: &KemVerifyingKey,
) -> Result<(String /* did:key */, Zeroizing<[u8; 32]>), StarError>;

pub fn verify_space_repo_star<'a>(
    bytes: &'a [u8],
    expected_repo: &str,
    expected_space: &str,
    commit_mac_headers: &SpaceCommitMacHeaders,
    shared_secret: &Zeroizing<[u8; 32]>,
    limits: &StarLimits,
) -> Result<VerifiedSpaceStar<'a>, StarError>;
```

- Parses DASL STAR (`0x2A 0x6C 0x01 0x00`, unsigned varints, `0x01` K/V prefix, `0x00` EOF, size limits), validates canonical DRISL metadata (`atproto-space-repo` / `atproto-space-meta`), verifies RFC 9421 `hmac-sha256` Commit/Record MACs (using HPKE Secret Export `DHKEM(P-256, HKDF-SHA256)`, `info = "atproto-mac"`, `exporter_context = ""`, `L = 32`), signs/verifies RFC 9421 `ecdsa-p256-sha256` Space Credential signatures (accepting both low-S and high-S), streams records in strict lexicographic key order into a 2048-byte BLAKE3-XOF LtHash (`[u16; 1024]` LE wrapping add), and requires `SHA-256(state) == commit.data`. A populated upstream KAT pins the upstream `one`+`two` digest and a complete nonempty repo STAR archive whose digest and MAC were derived independently of the Rust verifier. Adds vetted `blake3` and `hmac` crates to `keytog-core`.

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

1. Recomputes the permitted CID from exact block bytes for every consumed commit, MST, and record block before following links. Parses the CAR v1 header and blocks within `limits` (`max_car_bytes`, `max_blocks`, `max_mst_depth`, `max_records`, `max_record_bytes`, `max_record_depth`, `max_record_nodes`), tolerating arbitrary CAR block ordering while enforcing repository CIDv1/DRISL rules and strict framing; handles valid duplicate and extra blocks within limits while rejecting conflicting bytes for a CID.
2. Decodes the single root v3 commit block as `Ipld::Map`, checks `did == repository_did`, `version == 3`, `data` (MST root CID), TID-formatted `rev` and required nullable `prev` ([ATProto v3 commit schema](https://atproto.com/specs/repository#commit-objects)), and 64-byte `sig`. Clones the map without `"sig"` (preserving `"prev": null` so re-encoded bytes match `@atproto/repo`), encodes with `atproto_dasl::to_vec`, and verifies the low-S ECDSA signature under `repo_signing_key` (`atproto.com/specs/cryptography` `b389b84e`).
3. `RepoVerifyingKey::from_did_key` decodes multibase `base58btc` (`z`) and checks the varint multicodec: `0x1200` (`p256-pub`, 33-byte compressed SEC1) constructs `RepoVerifyingKey::P256`; `0xe7` (`secp256k1-pub`, 33-byte compressed SEC1) returns `CarError::UnsupportedRepoKeyCurve` (documented in `SECURITY.md` while `k256 0.13` is blocked by `RUSTSEC-2026-0387`).
4. Walks the MST in-order from `commit.data` with a `visited` set (rejecting cycles/DAG diamond reuse) and depth bound `limits.max_mst_depth`, enforcing `atproto#5975` invariants: height `>= 0`, pruned tree (empty non-root nodes are allowed only as intermediates with a left child link; empty non-root leaves and an empty root with a child are rejected; an empty root leaf is the empty repository), canonical prefix compression (`entry[0].p == 0`, maximal shared prefix with prior key), hash-derived MST layers, valid `<collection>/<rkey>` syntax, strict global ascending key order across the entire tree (`left_subtree < key_i < right_subtree < key_{i+1}`), and `datamodel::record_cid(&record_value) == entry.v` for every referenced record block.
5. The raw bytes from `PublicPdsAdapter::export_repo` are **untrusted** until `verify_repo_car` passes; raw bytes from `SpacePdsAdapter::export_repo` are **untrusted** until `verify_space_repo_star` passes. Resolve or pin `#atproto` and `#atproto_kem` independently of the export host and bind them to the expected DID. This certifies repository bytes for that signed/MACed commit; verify Keytog signatures and independent freshness before trusting vault state. Plain `export_repo` docs state `"unverified — do not claim a verified restore from these bytes"`.

### Interprocess locks (`keytog-atproto::lock`, closing SM-7/SM-8/SM-22/SM-25)

`FileLock` in `crates/keytog-atproto/src/lock.rs` opens a lock file with `OpenOptions` (`read(true).write(true).create(true)`, mode `0o600` and `libc::O_NOFOLLOW` on Unix, rejecting symlinks) and calls safe `std::fs::File::try_lock()` (stabilized in Rust 1.89, compliant with `unsafe_code = "forbid"` on MSRV 1.90). `TryLockError::WouldBlock` maps to `StorageError::Conflict`.

Because OS file locks (`flock`) are per open file description rather than per PID, and checkpoint files in `VaultConfig` may live outside `replicaPath`, each local store acquires and holds its own `FileLock` for the lifetime of the struct:
- `LocalReplicaAdapter::open(root, ...)` acquires `<root>/.keytog-lock` **before** reading/writing `replica.json` or running `recover_journal()`.
- `FileAnchorPublisher::open(path)`, `FileCastleHeadStore::open(path, ...)`, `FileKeepHeadStore::open(path, ...)`, and `FileKeepIndexStore::open(path, ...)` each acquire the canonical resource's `<path>.lock` in `open()` **before** any read, `repair_partial_line`, or append. The resource is canonicalized first: symlinked names and symlinked parents share one lock identity, while a symlinked or hard-linked resource alias is rejected with `InvalidPath`.

Use a stable lock inode in a trusted, owner-controlled directory. Validate
the opened descriptor for regular-file type, ownership and permissions, and
reject aliased resource paths and unsupported filesystems. Never unlink or
replace a lock file during normal operation. Acquire the lock before mutable
initialization or recovery. Prove durability on supported filesystems,
including directory flushes for newly created directories and record
deletions. A local replica batch fsyncs every affected collection directory
once before retiring its rollback journal; recovery repeats the same flushes
before journal removal. Directory flush errors are never suppressed. A failed
flush propagates and keeps the journal, so recovery can retry and a crash
cannot expose an unrecorded deletion. After a commit or rollback I/O error,
block further writes until recovery resolves the journal. Failure injection
must cover every durable step. Read-only verification uses a stable view or
fails when obtaining one would require mutation.

A second process (or second instance in the same process) opening an already-locked replica or checkpoint store fails immediately with `StorageError::Conflict` before touching any journal or log file. Same-instance concurrent async tasks continue to serialize through the store's internal `tokio::sync::Mutex`.

## CLI command surface (full CRUD)

All commands accept `--vault <path>` (required when stdin is not a TTY; interactive TTY defaults to `./keytog.vault.json` only after printing the resolved absolute path), `--dry-run`, and `--yes`. Secrets come only from `--share-dir`, `--signer-file`, `--authority-file`, `--key-file`, the protected OAuth/DPoP inputs (`--oauth-access-token-file`, `--oauth-refresh-token-file`, `--dpop-key-file`, `--session-store`), or stdin. `--zone town|castle|keep` is required on cross-zone commands (`vault checkpoint`) and accepted on all `town`/`castle`/`keep` subcommands (where a mismatch between the subcommand and `--zone` fails immediately with `usage` exit `1`). There is no implicit default zone and no generic `remove`/`delete` verb (`G9`/`I9`).

**Placement and auth contract (#96).** Zone data operations — Town, Castle, Keep, backup/restore/sync, and checkpoints — read and write the local `replicaPath` recorded in the vault config. `vault init --storage public|space` records the intended ATProto placement as metadata for `doctor`/`status` and Space planning; it does not select a PDS-backed zone-data backend. Space management (`space create|policy|members|delete`) is the only PDS-backed CLI path: it requires the OAuth/DPoP protected inputs plus an explicit `--space-authority` and uses a local `space.lock` under the replica path for singleton fencing. The CLI does not accept `--app-password-file`; `PublicPdsAdapter` and `PdsAuth::AppPassword` remain library/test seams until a live zone-data session is wired. Missing or unsupported placement/auth combinations fail with `config`/`usage` before any store is opened. Residual: `storage: "space"` may describe intended placement while zone data still lives in the local replica, and Space management itself does not move zone records into the Space.

**Private lab CA trust (#109).** The global `--ca-file <path>` names a
protected PEM bundle with one or more private CA certificates. On Unix the file
must be regular, non-symlink, effective-user owned, owner-only, and at most
1 MiB; malformed or unsafe files fail with `config` before command dispatch.
`CaTrust` adds the certificates to reqwest's root store while retaining the
built-in WebPKI roots. The same trust configuration is applied to
`PdsConfig`/`PublicPdsAdapter`, `OAuthLoginConfig` metadata/PAR/token clients,
`DpopSession` metadata/resource/refresh clients, and the `SpacePdsAdapter`
owner-PDS, authority, and credential clients. Hostname, expiry, and chain
verification remain enabled; there is no insecure mode, process-global trust
override, or revocation check. The MN-108 lab must serve a CA-signed endpoint
certificate and mount only that public CA bundle. Real-TLS tests generate
in-memory certificates with `rcgen` and serve them through `tokio-rustls`;
`rustls-pemfile` loads test keys. These three are dev-only dependencies and do
not enter the production graph. Residual: a CA file broadens trust for every
endpoint reached by that client instance, and the bundle must be delivered
through the same protected-file channel as other lab credentials.

The global `--authority-file` names the protected offline Town authority key. It defaults to `<signer-file>.authority.json` and is read only on demand by TAK-authored operations. `vault init --authority-out <path>` overrides where the authority file is written; when omitted, the same sibling default is used. Routine Town publication, Keep/Castle object operations, verification, sync, and backups without `--evidence` neither load nor require the authority file. A version-1 signer with a legacy `takSeed` is a one-line-warning fallback only when the authority file is absent; version-2 signers never fall back. Missing, unsafe, malformed, or TAK-DID-mismatched authority files are `config` (exit `2`).

`vault enroll --zone castle|keep --device <id> --head-cid <cid> --head-seq <n> --request-out <path>` runs on the new device. It generates a v2 signer (or reuses the existing one when enrolling the second zone) and writes an owner-only, public `DeviceEnrollment` v1 bundle. The bundle binds vault ID, zone, Castle member (Castle only), device ID, P-256 signing `did:key`, XWing wrap public key, and the current signed head CID/sequence, with a domain-separated low-S self-signature. For Castle `--new-member --head-epoch <n>`, the request additionally carries a locally generated PUK public key/ID/generation, expected successor sequence, and a new-device-signed device envelope self-wrap. `castle add-member` verifies the base request, builds the successor head, verifies the carried self-wrap against that head, then publishes the TAK-signed head, cenvelope, and self-wrap. `castle add-device` and `keep add-device` accept only `--enrollment-file` plus the expected member/device; they verify the current-head binding and self-signature before using the public keys and never read the new device's seeds. Sessions store the signer device ID and authorize zone operations from the current verified head, so a second device can write/read Keep, read authorized Castle items, and revoke the original device. Castle revocation still requires the TAK authority file. Residual risks: bundle replay while its head is current, bundle self-signature not proving human identity, new-member requests depending on the current head/epoch supplied by the enrolling device, fresh enrollment signers not inheriting the Town Publisher delegation, and forward-only revocation.

| Group | Commands (each documents exit codes + consequence) |
| --- | --- |
| Vault | `vault init` (creates pins, separate offline TAK authority file, Publisher/device keys, recovery shares, vault file), `vault enroll` (new-device signer + public Castle/Keep enrollment request), `doctor`, `status`, `vault checkpoint --zone town\|castle\|keep` (explicit anchor/head/index checkpoint; caller-chosen cadence) |
| Town | `town publish --payload-file`, `town verify`, `town list` (cursor-capped) |
| Castle | `castle write` (requires `--recipient <member_id>` for default mousehole or `--whole-castle`), `castle add-member` (`--enrollment-file` new-member request with a device self-wrap), `castle add-device` (`--enrollment-file` public request), `castle revoke-member`, `castle revoke-device`, `castle rotate`, `castle grant`, `castle verify`, `castle list`, `castle read`. `castle verify` enumerates every citem, verifies grants and blobs, decrypts authorized items, and structurally verifies recipient-only items for other members. `castle grant` verifies the supplied DEK against the citem payload before sealing or publishing, including in dry-run. `castle read` resolves each grant's historical PUK generation through the verified rotation chain, then tries every matching grant until one payload authentication succeeds. |
| Keep | `keep write` (via `KeepSessionExecutor` / `put_index`), `keep add-device` (`--enrollment-file` public request), `keep revoke-device`, `keep rotate`, `keep verify`, `keep list`, `keep read` (`--keyring-file` for signer-free recovery reads), `keep recover` (exact-`k` subset picker; `--keyring-out` exports a protected signer-free keyring), `keep rebuild-index`, `keep shred` (typed phrase). `keep verify` decrypts every object named by the index. |
| Sync/backup | `backup create`, `backup verify`, `restore` (fresh dest only), `restore drill` (isolated source-loss simulation + restore + verifier + generation-bound HMAC sample compare), `space create`, `space policy`, `space members`, `space delete`, `sync` |

Before writing decrypted private content or secret material, require an explicit protected destination
and validate the opened descriptor and directory. Write privately from creation,
verify complete contents before atomic no-clobber publication, and prevent
partial final files on failure. Never emit decrypted private content, shares,
private keys, or sample fingerprints via normal stdout, stderr, or JSON reports.
Keep signer seeds, Castle object DEKs, DPoP seeds, and recovery-share
serialization in zeroizing buffers across generation, decoding, and error exits.
`vault init` publishes the signer file, offline authority file, and recovery
shares before any replica
record is committed, then writes the vault config last; interruption must leave
a recoverable key set or no active config, never records without keys. Dry runs,
reads and failed verification must leave production freshness state unchanged.

For `castle write --recipient`, use authenticated recipient-only sealing and
publish the corresponding grant. Test with two current members: the recipient
can open the object, while a second member holding the epoch key cannot.
The existing whole-Castle session path is only for `--whole-castle`.
The item and grant publish in one revision-CAS batch, so a failure cannot leave
a committed item without its grant. The optional `--dek-out` path is preflighted
before any upload and written before the batch; if the batch then fails, the
error names the written DEK file so the operator can remove or retain it.
Recipient-only uploads use the fixed-attempt MIME gate with the same per-chunk
`JitterPacing` over `JitterPolicy` and the same delay seam as the whole-Castle
session. Every configured attempt seals and uploads every chunk with fresh
nonces, the write report uses the observed `upload_blob` count
(`paddedChunks * MIME_ATTEMPTS`), and dry-run performs the chunk/count planning
without uploading or writing records. `castle grant` re-opens the target citem
with the supplied DEK before sealing:
every referenced blob is read and checked, and the chunk AAD binds the item's
vault ID, creation epoch, and object ID. A wrong or foreign DEK, a missing,
altered, or truncated blob, or a context mismatch fails before any grant is
published, and dry-run performs the same validation. `castle read` sorts the
caller's matching grants by rkey, unwraps each recipient DEK, and tries payload
authentication in that order; it returns only an authenticated payload and
reports the last authentication failure when every candidate fails. Candidate
work stays bounded by `CastleLoadLimits.max_grants`; DEK and plaintext buffers
are zeroizing, and errors carry no key or plaintext material.
Recipient-only failure must abort without a broader wrap and preserve the
applicable session cadence constraints.

Require the operation-specific typed phrase for revoke, rotate, shred and
restore even with `--yes`. For noninteractive use, require the phrase as an
explicit nonsecret argument and fail usage when it is absent or wrong. Bind
confirmation to the displayed vault, destination and operation before mutation.
`space delete` is destructive and follows the same typed confirmation rule
after the Q2 gate verifies its real scope. Every Space command binds an explicit
`--space-ref` to the selected zone's Space type and the vault's Space authority
before any network call. `space create` validates the reference, zone, type,
key, and initial members before creating the Space; if member publication fails
after creation, the error names the created reference and the delete command.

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

See [the state-machine registry](../STATE-MACHINES.md) for SM-25–SM-30, SM-33
(moved from Phase 6 per OD-1), SM-47 (`keytog-core::star`, OD-4), and SM-48.
The storage transitions are specified under the transfer safety contract. CLI
verification consumes read-only storage and checkpoint views.

## Track A — CAR verifier, backup inventory & CLI (`keytog-core` + `keytog-cli`, Seam 1 + CLI seam)

### Slice 5.A1 — CLI foundation

**Test (Red):**

- `clap` parse: every command rejects an unknown flag (`usage` exit `1`); secret flags (`--password`, `--app-password`, `--share`, `--k-root`) are rejected on parse; conflicting `--zone` (e.g. `town publish --zone keep`) fails with exit `1`; help text lists exit codes and consequences.
- `--app-password-file` is rejected as an unknown argument (`usage` exit `1`); global help documents local-replica zone data, OAuth/DPoP Space management, and no app-password CLI auth; `vault init --storage` is pinned as placement metadata only, with zone data still landing in `replicaPath`.
- stdout carries only machine data; diagnostics go to stderr (captured separately in tests).
- Non-TTY stdin never prompts: a destructive command without the required typed phrase, even with `--yes`, or without `--vault` fails `usage` (exit `1`) instead of hanging.
- `--dry-run` on a preflight failure exits non-zero; on success exits `0` without writing.
- Error text redacts tokens/passwords, strips control chars, caps length; `StorageError` variants map to the exact frozen exit codes `0`..`9`.

**Implementation (Green):**

- `keytog-cli` with `clap` derive, `ExitCode` mapping to the frozen table, error redaction, `--dry-run`/`--yes` + typed-phrase helpers.

### Slice 5.A2 — Vault config, `doctor`, `status`

**Test (Red):**

- `VaultConfig` JSON round-trip (including `principalDeviceDidKey`, canonical base64 `pkRecovery`, and recovery/backup metadata); v1 version pin; `0600` + `O_NOFOLLOW` enforced; symlink vault file rejected; relative-path ambiguity rejected on non-TTY.
- `doctor` and `status` report DID/handle/PDS, namespace placeholder warning (and exit `2` block under `--production`), vault ID, anchor/head/index age + explicit `ok`/`failed`/`absent` health and `rollback_checked`, recovery set ID/threshold/count/holders/last drill, recorded backup generation CID/path/counts/missing blobs, binary/format version. They print the JSON report and then exit `verification` (4) on any zone, generation, or drill failure. Backup and drill health writes are owner-only, vault-bound, atomic, and skipped by dry runs and plain restores.
- Secret-file inputs require `0600` on Unix and are read into `Zeroizing` buffers; missing file is `config` exit `2`.
- No secret bytes in `Debug`, logs, or error text.

**Implementation (Green):**

- `vault.rs` (`VaultConfig` serde, preflight, atomic owner-only replacement), `health.rs` (vault-bound generation health sidecar), `doctor.rs` (`doctor`/`status` renderers and verification exit), `backup_cmd.rs` (post-verification health updates), secret-file helpers.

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

- `crates/keytog-core/src/car.rs` (`RepoVerifyingKey`, `CarLimits`, `VerifiedRepoCar`, `CarError`, `verify_repo_car`, including `atproto#5975` pruned-tree and canonical-prefix checks).

### Slice 5.A4b — STAR, LtHash, HPKE Secret Export & RFC 9421 verifier (`keytog-core::star`, `SM-47`, OD-4) + Space Type Lexicons

**Test (Red):**

- `crates/keytog-core/tests/vectors/spaces_vectors.json`: RFC 9180 P-256 export-only HPKE vector, empty LtHash digest (`e5a00aa9991ac8a5ee3109844d84a55583bd20572ad3ffcd42792f3c36b183ad`) and multi-record commutativity, STAR v1 (`atproto-space-repo` & `atproto-space-meta`) fixtures, RFC 9421 `ecdsa-p256-sha256` (accepting both low-S and high-S) and `hmac-sha256` (`;sf` normalized) vectors.
- `crates/keytog-core/tests/vectors/space_repo_upstream_9ded2074.json`: pinned upstream `one`+`two` LtHash KAT (`ae05cb6d…`), plus a fixed nonempty `atproto-space-repo` STAR archive derived from upstream `CID_A`/`CID_B` record values with expected records, commit data, canonical DRISL metadata, fixed test MAC key, and Commit MAC. The test decodes the pinned bytes; it does not rebuild the positive fixture. Mutated record, digest, frame, header, and MAC cases are rejected.
- Rejects bad STAR magic, missing `0x01`/`0x00` control bytes, out-of-order or duplicate keys, over-limit metadata/key/value sizes, mismatched Commit/Record MAC, and mismatched LtHash digest.
- Validates unpublished Space Type Lexicons (`lexicons/dev/keytog/castle_space.json` and `keep_space.json`).

**Implementation (Green):**

- `crates/keytog-core/src/star.rs` (`KemVerifyingKey`, `StarLimits`, `VerifiedSpaceStar`, `SpaceCommitMacHeaders`, `StarError`, `derive_space_mac_secret`, `verify_space_repo_star`, RFC 9421 helpers; adds `blake3` and `hmac` crates) and `lexicons/dev/keytog/{castle_space,keep_space}.json`.

### Slice 5.A5 — Full zone CRUD CLI wiring

**Test (Red):**

- Town publish/verify/list, Castle write (mousehole default vs `--whole-castle`)/add-member/add-device/revoke-member/revoke-device/rotate/grant/verify/list/read, Keep write (updating `keepIndex` via `KeepSessionExecutor`)/add-device/revoke-device/rotate/verify/list/read/recover/rebuild-index/shred, and backup/restore/restore-drill/sync/space commands exercised end-to-end on `LocalReplicaAdapter` + `MemoryAdapter` + mock PDS.
- `keep recover` requires exactly `k` shares (`WrongShareCount` otherwise); CLI provides an explicit `k`-share subset selector and displays `Share::{set_id, threshold, count, id}`. It rejects duplicate share IDs in the share directory, duplicate `--share-id` values, mixed set IDs, and a set ID that differs from the vault's `recoverySetId` with a `config` (exit `2`) error before combining.
- Recovery-only Keep access (`#71`): with `--keyring-out`, `keep recover` uses a signer-free session that opens the vault pins, local replica, and Keep head/index checkpoints but no signer or genesis device keys. The full retained head chain, index, envelopes, epoch links, and audit still verify. Quorum shares and the current recovery envelope reconstruct all epochs; the keyring is written owner-only without clobbering and is bound to `vaultId`, `headSeq`, and `headCid`. `keep read --keyring-file` validates that binding and contiguous coverage of `1..=head.epoch` before decrypting with the head-epoch key and signed links. Recovered keyrings are read-only: mutating Keep commands do not accept the flag and never sign head transitions with recovered keys.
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

### Slice 5.B2b — OAuth 2.1 / RFC 9449 DPoP session (`SM-33`, moved from Phase 6 per OD-1)

**Test (Red):**

- `PdsAuth::OAuthDpop` (`SessionV2::ActiveDpop`) completes `/oauth/par` (PKCE `S256`) + `/oauth/token` (`sub == expected_did`) + XRPC calls with `Authorization: DPoP` and ES256 `DPoP` proof (`ath`, query-stripped `htu`, `jti`, `iat`, `nonce`) against offline `wiremock` AS/PDS servers, requesting `atproto`, `space:`, and standalone `blob:` scopes.
- PAR begin/complete: begin sends the required scopes and state, returns an authorization URL with `client_id` and `request_uri`, and complete uses the original verifier. State mismatch, callback error/missing code, missing or mismatched `iss`, duplicate parameters, missing required scopes, unrequested scopes, and missing metadata authorization/PAR endpoints all fail before a token request where applicable. An omitted granted scope is treated as the requested set.
- AS metadata binding: valid metadata is fetched before PAR; missing `issuer`, a mismatched metadata issuer, a cross-origin token/authorization/PAR endpoint, a configured token endpoint that differs from metadata, and a token response `iss` that differs from the pin all fail before refresh credentials are sent. `DpopSession::open` rejects the same metadata mismatches before constructing a session, and refresh re-checks the token endpoint origin.
- Rotating session store: refresh includes `client_id`, persists rotated tokens/nonces through an owner-only atomic replace before the request returns, reloads the store for the next session, and two concurrent sessions sharing a store perform one refresh while the other adopts the update. Corrupt, foreign-mode, and identity-mismatched stores fail closed.
- Rejects any DPoP response missing a `DPoP-Nonce` header (`e09d0a89`); retries structured `use_dpop_nonce` challenges at most once on HTTP `4xx` (reads, POST writes, and `/oauth/token` refresh); treats access tokens as opaque; `400/401/403` refresh failure marks `Dead`, `429/5xx` stays `ActiveDpop`; never downgrades to Bearer; `PdsAuth::AppPassword` continues to pass.

**Implementation (Green):**

- `DpopKey`, `PdsAuth`, `SessionV2` in `crates/keytog-atproto/src/pds.rs`.

### Slice 5.B3 — `SpacePdsAdapter` (`SM-28`, OD-1–OD-5)

**Test (Red):**

- CRUD parity against offline `wiremock` servers using exact 2026-11-12 Lexicons: `com.atproto.space.{createRecord,putRecord,deleteRecord,applyWrites,getRecord,listRecords,clearRecords}` (`listRecords` `{ collection, rkey, cid, value? }` mapping), `com.atproto.repo.uploadBlob` raw-CID/MIME check, `com.atproto.space.{getBlob,listBlobs}`, and XRPC error mapping (`SpaceDeleted`, `InvalidSpaceMac`, `UnsupportedPolicy`, `RecordAlreadyExists`, `RepoTakendown`/`RepoDeactivated`) + redaction.
- Auth & credential flow: rejects app-password auth; `getDelegationToken` → `POST authorizeSpaceSync` (fresh ephemeral P-256 `credentialKey`, zeroized on drop) → `Authorization: Atproto-Space-Credential` + `Atproto-Space-Audience` + RFC 9421 `ecdsa-p256-sha256` signature; Commit/Record MAC verification via `#atproto_kem` HPKE Secret Export with single DID-doc refresh retry on mismatch; 401 refresh follows `SM-42`; HTTPS outside loopback and no redirects enforced.
- Endpoint routing and credential reads: two mock servers prove `authorizeSpaceSync` reaches only the pinned Space authority and `getDelegationToken`/record/blob/list/export calls stay on the owner PDS. Installed credentials are used for `getRecord`, `listRecords`, and `getBlob`; DPoP remains the fallback. Missing or invalid authority origins, and wrong `iss`/`sub`/`cnf.kid`/`exp` credentials, fail closed.
- Full lifecycle: `connect` → `create_space` (`personalspace` for Keep, `memberspace` for Castle) → `get_space`/`update_space` → `put_members`/`list_members`/`remove_members` (`com.atproto.memberspace.*`) → `delete_space`, plus local `FileLock` + pre-write `getLatestCommit` + post-write CID read-back for Space singletons (OD-2).

**Implementation (Green):**

- `crates/keytog-atproto/src/space.rs` (`SpaceConfig`, `SpacePolicy`, `SpaceInfo`, `SpaceMember`, `SpaceCredential`, `SpacePdsAdapter`).

Space record gets and lists check each value against its reported DRISL CID.
Creates and puts compute the expected record CID before writing and check the
acknowledgement against it. Singleton and swap-guarded puts also compare their
verified readback against the expected CID.

### Slice 5.B4 — Backup, restore, and multi-replica sync (`SM-26`, `SM-27`)

**Test (Red):**

- `backup_vault` of a Town+Castle+Keep fixture copies every record and every referenced blob in blob-before-record order on `dest`; a records-only source missing a blob fails with `StorageError::NotFound` naming the `objectId`.
- `restore_vault` into a non-empty `dest` fails with `StorageError::Conflict`; into a vault/DID-mismatched `dest` fails with `StorageError::Config` before any write.
- `restore_vault` into a provisioned same-DID `PublicPdsAdapter` (`wiremock` enforcing Rule B1 that blobs must be uploaded before referencing records!) or `LocalReplicaAdapter` uploads blobs first, writes records in dependency order, recomputes every CID, runs Town/Castle/Keep verifiers and auditors, decrypts sample objects per zone, verifies generation-bound HMAC-SHA-256 evidence, and populates a redacted `RestoreReport` only after full verification.
- `sync_replica` from `LocalReplica` → `Public`, `LocalReplica` → `Space`, and `Public` → fresh `Local` on compatible same-identity fixtures converge to identical record/blob CID sets; interleaved conflicting writes on both sides fail with `StorageError::Conflict` (CAS), never silent overwrite.

**Implementation (Green):**

- `crates/keytog-atproto/src/backup.rs` (`backup_vault`, `restore_vault`, `RestoreVerifyContext`) and `crates/keytog-atproto/src/sync.rs` (`sync_replica`).

### Slice 5.B5 — Verified repo export (`SM-29`, `SM-47`)

**Test (Red):**

- `PublicPdsAdapter::export_repo_verified` returns `VerifiedRepoCar` for genuine P-256-signed CAR bytes, uses `extract_atproto_repo_key(did_document, expected_did)` to bind the independently resolved repository DID to the DID document ID and verification method controller, accepts relative and matching fully-qualified method IDs, and fails closed for every hostile mutation (flipped byte, forged/high-S commit, swapped MST root, non-pruned MST, non-canonical prefix, out-of-order MST key, truncated CAR, or `UnsupportedRepoKeyCurve`).
- `SpacePdsAdapter::export_repo` takes the independently resolved author `#atproto_kem` key, derives a fresh `SpaceMacContext` (ephemeral P-256 key share plus zeroizing HPKE-exported 32-byte secret), and sends `Accept-Signature: mac=("atproto-space-commit";sf);keyid="did:key:...";tag="atproto-space-commit"` on the existing credential/DPoP `getRepo` path. The context binds the repository DID, Space ref, and commit profile, and redacts its secret from `Debug`.
- `SpacePdsAdapter::export_repo_verified` returns `VerifiedSpaceStar` for genuine `atproto-space-repo` STAR bytes with valid Commit MAC and LtHash digest, takes the `SpaceMacContext` instead of a caller-supplied secret or unused author key, accepts a missing optional response `keyid`, and maps a present-but-different `keyid` to `InvalidSpaceMac`. Commit and record MAC verification accepts pinned optional parameters such as `created` and extension parameters while still rejecting wrong components, tags, algorithms, and `keyid` mismatches. `extract_atproto_kem_key(did_document, expected_author_did)` requires the independently authenticated author DID to match the DID document ID and the method controller, and the verifier fails closed on bad STAR framing, MAC mismatch, context/path mismatch, out-of-order keys, or LtHash mismatch.
- Plain `export_repo` docs state that its raw bytes are unverified.
- Residual risks: the author KEM key is trusted only as far as its independent DID resolution; the response `keyid` is optional in the reference implementation, so a host that omits it is accepted; and the owner PDS/Space host remains trusted for the bytes it serves.

**Implementation (Green):**

- `export_repo_verified`, `SpaceMacContext`, `extract_atproto_repo_key`, and `extract_atproto_kem_key` in `pds.rs` and `space.rs` (for the CAR and Q2-verified STAR/LtHash/HPKE-MAC profiles), plus core `format_space_mac_request`, `verify_hmac_sha256_with_key_id`, and `verify_space_repo_star_with_key_id` seams in `star.rs`; the unkeyed core functions delegate with no expected key id. Core MAC verification interprets `tag`, `alg`, and `keyid` and ignores uninterpreted parameters, while `verify_space_credential` parses the scheme case-insensitively, requires exactly one `token68` credential, ignores uninterpreted parameters, and binds a present optional `keyid` to the caller's expected `cnf.kid`.

### Slice 5.B6 — Restore-drill harness + live tests

**Test (Red):**

- Harness (`tests/restore_drill.rs`): seed Town+Castle+Keep fixture → capture expected sample HMACs under a TAK-derived evidence key → `backup_vault` to `LocalReplicaAdapter` → take source offline with original intact → `restore_vault` into clean `PublicPdsAdapter` (`wiremock`), `SpacePdsAdapter` (`wiremock`), and `LocalReplicaAdapter` on compatible same-identity fixtures → assert every record/blob CID + verified HMAC samples + `generation_equivalent`, with rollback fields `None` because the disposable baselines are not independent checkpoints.
- Ignored live tests (Public + Space) in `tests/live_pds.rs` run the non-destructive drill against an isolated fixture account and fresh destination with protected credential-file paths (handling `CarError::UnsupportedRepoKeyCurve` explicitly if the live PDS uses a `K-256` `#atproto` key); CI runs none of them.

**Implementation (Green):**

- `crates/keytog-atproto/tests/restore_drill.rs`, `crates/keytog-atproto/tests/live_pds.rs` extension.

## Completion criterion

All of the following pass:

1. Restore drill from `LocalReplicaAdapter` into fresh same-identity local and conforming remote targets uploads blobs before records (Rule B1), reproduces every record CID and blob raw CID, runs Town/Castle/Keep verifiers and auditors, and decrypts the sample per populated private zone to matching generation-bound HMAC-SHA-256 evidence. A successful drill attests to one exact backup generation. Separate integrity-only status from drill success.
2. `verify_repo_car` verifies the v3 commit signature against `RepoVerifyingKey` (preserving `"prev": null`), enforces a cycle-free strictly ordered MST walk, and rejects flipped payload bytes, forged commit signatures, MST-root swaps, and truncated CARs; no restore is called verified from unverified `export_repo` bytes.
3. The CLI passes the non-TTY/stdout/stderr/zeroize suite: no secret in argv/env/logs/stdout, private reads emit only their public `rkey` on stdout while preserving raw protected output bytes, no prompt on non-TTY, `--dry-run` codes correct, exit codes match the frozen `0`..`9` table, `--yes` never skips verification, and all mutating commands print their consequence copy.
4. `SpacePdsAdapter` full lifecycle works against offline `wiremock` suites and the ignored live test for the Q2-supported profile; when available, the Space-vs-public CLI choice prints `"Access control only. The Space host can still read the bytes."` and encryption-before-upload is mandatory.
5. Second-instance opens of a locked replica (`.keytog-lock`) or checkpoint log (`<path>.lock`) fail with `StorageError::Conflict` before journal recovery or log repair (`SM-25` closed using safe `std::fs::File::try_lock()`).
6. No default test performs network I/O; live Public/Space tests are `#[ignore]` and read the credentials for the supported auth profile from protected files.
7. The adversarial tests in the [review](REVIEW-2026-11-22-PHASE-5-INTEGRITY.md) pass, including interrupted transfer and verified-generation recovery, incomplete snapshots, rollback, dry-run, interrupted output, and post-shred replication. Feature paths blocked by an unresolved design gate cannot count as passing.
8. Docs reflect the Phase 5 behavior: `SECURITY.md` documents `verify_repo_car` (and the `K-256` `#atproto` repo-key limitation while `k256 0.13` is blocked by `RUSTSEC-2026-0387`); `CONTEXT.md`/`ROADMAP.md`/`STATE-MACHINES.md` mark Phase 5 complete when shipped.

## Risks and follow-ups

- Spaces alpha churn: the Q2 branch may move during implementation; every Space wire change updates `PHASE-5.md`, the Q2 log, and the fixture in the same commit.
- `sync.getRepo` commit keys on hosted PDS instances often use `K-256` (`secp256k1`, `0xe7`); until a compatible, policy-approved dependency is verified, `RepoVerifyingKey::from_did_key` returns `CarError::UnsupportedRepoKeyCurve` for `0xe7` keys rather than pulling vulnerable `crypto-bigint 0.5` (`RUSTSEC-2026-0387`).
- Full zone CRUD is the largest CLI slice; every command in the table above is part of the exit criterion.
- S3 R-2 (`S3ReplicaAdapter`), `SpaceCompatStatus` Public Beta matrix (`SM-36`), `pk_recovery` re-split, and the SPEC §17 adversarial harness are Phase 6 deliverables (OAuth/DPoP `SessionV2` moved to Phase 5 `5.B2b` per OD-1).
