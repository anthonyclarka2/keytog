# Phase 6: Adversarial Harness, Production Hardening, and Documentation

**Status:** Implemented 2026-11-26. All Phase 6 slices 6.A1–6.C5 are merged; the workspace suite is 927 passed plus 3 ignored live-profile tests. The remaining work is live re-verification and the follow-up issues below, not an open code slice.
**Execution base:** `e8c6834` (`dev` after Phase 5). Six track branches merged in this order: `opencode-phase-6-harness` (6.A1–6.A2), `opencode-phase-6-space` (6.B1, 6.B2, 6.B5), `opencode-phase-6-resplit` (6.B4), `opencode-phase-6-fuzz` (6.A3–6.A4), `opencode-phase-6-s3` (6.B3), `opencode-phase-6-docs` (6.C1–6.C3, 6.C5). The integration branch adds 6.C4, issues #99/#100, and the final reconciliation.
**Seams under test:** Seam 1 (`keytog-core` adversarial snapshot analyzer + corpus replay), Seam 2 (`keytog-atproto` full deployment simulation, countermeasure ablations, chaos + §17.4 resilience, OAuth/DPoP, `S3ReplicaAdapter`, `KeepRepository::resplit_recovery`), and the `keytog-cli` + docs seam (usability tasks, runbooks, release gate).
**State machines:** SM-31–SM-36 in `plans/STATE-MACHINES.md` (adversarial harness, fuzz/corpus frame, OAuth/DPoP session with `use_dpop_nonce`, S3 conditional-write journal, `pk_recovery` re-split with mandatory epoch rotation, and Space-preferred default with matrix-staleness check), incorporating the findings in `plans/archive/REVIEW-2026-11-18-PHASE-6-PLAN.md`.

**Execution deviations and remaining limits (2026-11-26):**

- The harness `AttackerView::repo_car_bytes` is a `LocalRecordArchiveV1`
  record CAR, not a full PDS MST/commit CAR. Firehose commit times are a
  simulated transcript. Exact-size and MIME metrics are analyzer-sensitivity
  axes, not deployment claims (issue #105).
- S3 retains `max_batch_writes = 16_384` and a 64 MiB journal bound. A
  full-vault sync above that bound can fail after blobs are staged; there is no
  chunked or resumable path (issue #104). Mutating writers now use a leased,
  fenced journal; a non-cooperating process can still race a check-then-write
  window because S3 has no cross-object transaction (see `SECURITY.md`).
- The Space allowlist is `bsky.social` on the default HTTPS port, and the
  matrix is pinned to `permissioned-data` commit `9ded2074` checked 2026-11-26
  rather than a published 2026-12-01 release tag (issue #101).
- OAuth does not yet bind the authorization-server `issuer` metadata to the
  token/PAR origins (issue #102). A bounded production token-response parser
  now feeds both the OAuth login/refresh paths and the `space_oauth_json`
  fuzz/corpus replay target (issue #106). The S3 adapter has only mock-provider
  coverage (issue #103).

Carry forward the [Phase 5 transfer safety contract](PHASE-5.md#transfer-safety-contract-5b4).
The S3 adapter must preserve its snapshot, publication and recovery
guarantees. Account-loss drills use synthetic isolated fixtures. Scope any
public fallback to a newly initialized vault with no existing placement.
Existing vaults retain their pinned disclosure scope when a Space profile
changes or becomes unavailable.

## Goal

Close SPEC §16 Phase 6 + Phase 7 plus the deferred hardening backlog in one phase:

- **Adversarial test harness** (SPEC §17 in CI), cleanly split across Seam 1 (`keytog-core::adversary::analyze_view`) and Seam 2 (`keytog-atproto::chaos::simulate_deployment`): builds a realistic Town/Castle/Keep deployment against a local mock PDS and R-2/R-3 replicas, assumes the attacker has downloaded everything (full CAR, firehose commit times, `listBlobs`+`getBlob`, DID document, local anchors), runs countermeasure ablations (encryption, bucket padding, jitter, MIME gate, audit/signatures), and produces one `AdversaryReport` — `plaintext_bytes_recovered` (target 0 for Castle/Keep), `exact_sizes_recovered` (target 0), `equality_classes_found` (target 0), `mime_sniff_matches`, `mime_label_leaks` (target 0), `distinct_count_buckets`, `non_power_of_two_object_counts` (target 0), `plaintext_private_timestamps` (target 0), `timestamps_jittered` (target `true`), `signature_failures_detected`, and `audit_failures_detected`. Every SPEC claim has a passing test or an explicit "not guaranteed" statement.
- **Fuzz/chaos hardening** for all untrusted-input parsers (`verify_repo_car`, record decoders, `CKP1`/`KBP1`/`KIP1` headers, `LocalRecordArchiveV1` import, `BackupManifest` import, Space/OAuth JSON), isolated in `fuzz/` (`exclude = ["fuzz"]` in root `Cargo.toml`) with deterministic seed/regression corpus replay inside `cargo test --workspace --locked`.
- **Production hardening**: ATProto OAuth 2.1 + RFC 9449 DPoP session flow (`SessionV2` with per-origin `DPoP-Nonce` challenge retry), S3-compatible R-2 backend (`S3ReplicaAdapter` over existing `reqwest` + AWS SigV4 with conditional-PUT journal + CAS), `pk_recovery` re-split ceremony (fresh `RootSeed` + mandatory Keep epoch rotation to `e + 1` + `supersededPkRecovery` history), and Space-preferred default with `SpaceCompatStatus` staleness enforcement.
- **Documentation + usability validation**: zone-reference docs, leak-assumption statements, incident runbooks (lost device, lost share, compromised Publisher, compromised TAK via vault supersession, PDS-in-`rotationKeys`), task-based usability tests, and a hard-block release gate for the `dev.keytog.*` placeholder namespace.

No new cryptographic primitive.

## Confirmed Phase 6 choices (2026-11-09, revised 2026-11-18)

| Choice | Decision |
| --- | --- |
| Scope | **Harness + full hardening**. Adversarial harness (§17.1–17.4 in CI), fuzz/chaos suites with stable-CI corpus replay, usability tasks, runbooks, production-readiness gate, plus ATProto OAuth 2.1/DPoP, S3 R-2, `pk_recovery` re-split ceremony, and a backup-keys research review. |
| Production namespace gate | **Keep `dev.keytog.*` constant; enforce hard-block by default (`6.C5`).** CLI writes to `dev.keytog.*` are refused by default with exit code `2` (`config`) unless the vault is explicitly initialized with `--allow-placeholder-namespace` (`allowPlaceholderNamespace: true` in `VaultConfig`), which prints a prominent stderr warning on every write. `.github/workflows/release.yml` blocks release tags (`v*`) while `DEFAULT_NAMESPACE` is `"dev.keytog"`. |
| Spaces default & matrix staleness | **Space-preferred default with `SpaceCompatStatus`.** `space_compat_for(pds_url, now_unix)` returns `Supported(SpaceCompat)`, `StaleMatrix(SpaceCompat)`, or `UnsupportedHost`. When `--storage` is omitted on `vault init`, `Supported` selects `space`, **`StaleMatrix` fails closed with exit code `2` (`config`)**, and `UnsupportedHost` falls back to `public` with a warning recorded for `doctor`. Explicit `--storage space` fails closed on both `StaleMatrix` and `UnsupportedHost`. |
| `pk_recovery` re-split (`SM-35`) | **Fresh `RootSeed` + mandatory Keep epoch rotation (`e -> e + 1`).** `plan_resplit` requires an active principal device holding `K_keep_e` (never requiring the old `RootSeed`, so re-splitting works when $\ge 3$ shares are lost), generates a fresh non-zero `new_root_seed` (`new_pk_recovery != old_pk_recovery`), rotates the Keep epoch to `e + 1` (`K_keep_{e+1}`), emits one `KeepEpochLink` (`e -> e + 1`), wraps `K_keep_{e+1}` to active devices and to `new_pk_recovery`, deletes old `deviceId == None` recovery `kenvelope`s, and appends the old key to `keepHead.supersededPkRecovery`. |
| OAuth / DPoP (`SM-33`) | **ATProto OAuth 2.1 + RFC 9449 DPoP (`PdsAuth::OAuthDpop`) alongside `PdsAuth::AppPassword`.** No automatic downgrade from DPoP to Bearer. `SessionV2` maintains separate `as_nonce` and `pds_nonce` values and retries `400/401 use_dpop_nonce` challenges once with a freshly minted DPoP proof before treating an auth error as a token refresh or `Dead` transition. |
| S3 R-2 (`SM-34`) | **`S3ReplicaAdapter` over `reqwest` + AWS SigV4 (no `aws-sdk-s3` bloat).** Uses S3 conditional writes (`If-None-Match: "*"` on `journal.json` and `create_record`; `If-Match: "<etag>"` on `replica.json` and `put_record`) to match `LocalReplicaAdapter`'s journaled CAS semantics. |
| Tracks | **Three tracks**: A = adversarial harness + fuzz/chaos, B = hardening (OAuth/DPoP, S3, re-split, backup-keys research, Space default), C = docs/usability/release gate. See `plans/archive/PHASE-6-SPLIT.md`. |
| Backup manifest + keys | **Implement a robust backup; preserve a user-own-backup path; research and review key-backup methods** across multiple services/devices in `plans/archive/BACKUP-KEYS-RESEARCH.md`. No new backup passphrase KDF is decided without the research. |

## Scope

### In scope

- **Adversarial harness (§17.1–17.4)**: Seam 1 pure snapshot/transcript analyzer (`keytog-core::adversary::{AttackerView, Countermeasures, AdversaryReport, analyze_view}`) + Seam 2 deployment builder and countermeasure-ablation runner (`keytog-atproto::chaos::{TestDeployment, simulate_deployment}`); full 8-row §17.2 truth table; §17.3 crypto negative tests; §17.4 resilience drills (delete record → restore R-2; delete account → restore R-2; corrupt R-2 blob via `HostileMutation::CorruptBlob` → R-3 fallback; PDS offline → airplane-seat Keep decrypt on `LocalReplicaAdapter`).
- **Fuzz/chaos**: `cargo-fuzz` targets in `fuzz/` (`exclude = ["fuzz"]` in root `Cargo.toml`) + checked-in seed/regression corpora replayed deterministically by `cargo test --workspace --locked` for `verify_repo_car`, record decoders, `CKP1`/`KBP1`/`KIP1` header parsers, `LocalRecordArchiveV1` import, `BackupManifest` import, and Space/OAuth JSON. Bounded observation logs in `HostilePdsAdapter` (`SM-15`) and `HostileMutation::CorruptBlob`.
- **OAuth/DPoP (`SM-33`)**: `PdsAuth::AppPassword` (legacy `createSession`/`refreshSession` Bearer) remains; adds `PdsAuth::OAuthDpop` (`/oauth/par` with PKCE `S256`, `/oauth/token` code exchange & refresh, `Authorization: DPoP <access_token>`, `DPoP` ES256 proof with `jti`, `htm`, query-stripped `htu`, `iat`, `ath`, `nonce`, and per-origin `as_nonce`/`pds_nonce` `use_dpop_nonce` single retry).
- **S3-compatible R-2 backend (`SM-34`)**: `S3ReplicaAdapter` behind `StorageAdapter` (records + content-addressed 1 MiB blobs in S3/B2/R2/MinIO) using `reqwest` + AWS SigV4 (verified by official AWS SigV4 KAT vectors) and conditional-PUT journal + ETag CAS.
- **`pk_recovery` re-split ceremony (`SM-35`)**: `plan_resplit` in `keytog-core::keep::recovery`, `supersededPkRecovery` on `KeepHead`, `VerifiedKeepHead::check_resplit_successor`, `KeepRepository::resplit_recovery` head-pinned CAS commit + old recovery-envelope deletion, and `keep resplit` CLI command with holder roster output.
- **Backup-keys research + review**: `plans/archive/BACKUP-KEYS-RESEARCH.md` comparing Shamir 3-of-5 distribution, encrypted-container keys, hardware-backed keys, and network-synced key vaults across threat models, UX cost, and ATProto portability.
- **Space-preferred default (`SM-36`)**: `vault init` uses `space_compat_for(pds_url, now_unix)` (`Supported`, `StaleMatrix`, `UnsupportedHost`) to default to Space on supported hosts, fail closed on a stale matrix, and fall back to public with a warning on unsupported hosts.
- **Docs + usability + release gate**: zone-reference docs, leak-assumption statements, incident runbooks (lost device, lost share, compromised Publisher, compromised TAK via vault supersession, PDS-in-`rotationKeys`), the 7 USER-MISTAKES task-based usability tests, `--allow-placeholder-namespace` CLI guard, and `.github/workflows/release.yml`.

### Out of scope

- Production `dev.keytog.*` domain replacement (deferred; blocked by default via `--allow-placeholder-namespace` and `release.yml`).
- Rekor/RFC 3161/witness repos (local anchoring remains; CLI surfaces `rollback_checked`).
- Second vault per repository, `tck-frame` format version changes, Saltpack interop.
- Cover traffic / constant-rate upload privacy (accepted leak; documented not solved).
- Automated fixes for SM-11/12/13 (trusted time / append-only log); docs + telemetry only.

## New dependencies and boundaries

- `keytog-atproto` reuses existing workspace dependencies (`reqwest` with `rustls-tls`, `p256`, `sha2`, `hex`, `data-encoding`, `time`, `serde_json`, `zeroize`) for both OAuth 2.1/DPoP and `S3ReplicaAdapter` (REST + AWS SigV4 with official AWS SigV4 KAT vectors), avoiding the 100+ crate `aws-sdk-s3` dependency tree and keeping `deny.toml` and MSRV 1.90 clean.
- `fuzz/` is a standalone crate listed in `[workspace] exclude = ["fuzz"]` in root `Cargo.toml` so `libfuzzer-sys` never enters the main workspace `Cargo.lock`, `cargo deny check`, or MSRV 1.90 gates. Deterministic corpus-replay tests in `keytog-core` and `keytog-atproto` run all checked-in `fuzz/corpus/` and `fuzz/regressions/` inputs under `cargo test --workspace --locked`.
- No new cryptographic primitive and no new KDF.
- `keytog-core` never imports `keytog-atproto` or `keytog-cli`. Pure snapshot analysis lives in `keytog-core::adversary`; full deployment simulation, countermeasure ablations, chaos, and §17.4 resilience drills live in `keytog-atproto::chaos` and `crates/keytog-atproto/tests/`.
- Backups stay owner-only by default, and user-own backups (copying `vault.json` + replica/checkpoint directory into an external encrypted container) remain documented and supported.

## Core types and contracts

### Adversarial harness (`keytog-core::adversary` + `keytog-atproto::chaos`, `SM-31`)

```rust
// keytog-core::adversary (Seam 1 — pure snapshot & transcript analyzer)
pub struct AttackerView<'a> {
    pub blobs: Vec<BlobInput<'a>>,
    pub records: Vec<serde_json::Value>,
    pub firehose_commit_times_ms: Vec<u64>,
    pub repo_car_bytes: Option<&'a [u8]>,
    pub did_document: Option<serde_json::Value>,
    pub local_anchors_present: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Countermeasures {
    pub encryption: bool,
    pub bucket_padding: bool,
    pub jitter: bool,
    pub mime_gate: bool,
    pub audit_and_signatures: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AdversaryReport {
    pub plaintext_bytes_recovered: u64,
    pub exact_sizes_recovered: u64,
    pub equality_classes_found: u64,
    pub mime_sniff_matches: u64,
    pub mime_label_leaks: u64,
    pub distinct_count_buckets: u64,
    pub non_power_of_two_object_counts: u64,
    pub plaintext_private_timestamps: u64,
    pub timestamps_jittered: bool,
    pub signature_failures_detected: u64,
    pub audit_failures_detected: u64,
}

pub fn analyze_view(
    view: &AttackerView<'_>,
    known_plaintexts: &[&[u8]],
) -> Result<AdversaryReport, AdversaryError>;

// keytog-atproto::chaos (Seam 2 — deployment simulation, ablations, chaos & §17.4 resilience)
pub struct TestDeployment { /* seeded Town + Castle + Keep across R-1/R-2/R-3 adapters */ }
pub struct ChaosPlan { /* sequence of HostileMutation + resilience faults */ }
pub struct ChaosStepReport {
    pub step: ChaosStep,
    pub detected: bool,
    pub honest_copy_readable: bool,
    pub backup_restored: bool,
}
pub struct ChaosReport { /* per-step detection, honest-read, and restore outcomes */ }

impl TestDeployment {
    pub fn with_full_repo_car(self, archive: RepoArchive) -> Result<Self, StorageError>;
    pub async fn inject_private_orphan_blob(&mut self, bytes: Vec<u8>) -> Result<String, StorageError>;
}

pub async fn simulate_deployment(
    seed: u64,
    countermeasures: Countermeasures,
) -> Result<AdversaryReport, StorageError>;

pub async fn run_chaos<A: StorageAdapter>(
    adapter: &A,
    plan: ChaosPlan,
) -> Result<ChaosReport, StorageError>;
```

`simulate_deployment` runs with all countermeasures enabled (asserting `0` plaintext bytes, `0` exact sizes, `0` equality classes, `0` MIME label leaks, `0` non-power-of-two object chunk counts, `0` plaintext private timestamps, and `timestamps_jittered == true` for Castle/Keep) and with each countermeasure toggled off individually (encryption off, bucket padding off, jitter off, MIME gate off, audit/signatures off) to prove each countermeasure changes its corresponding metric in `AdversaryReport`.

The default `MemoryAdapter` deployment has no full-repository export, so `TestDeployment` normally supplies a record-only CAR. `with_full_repo_car` accepts a `RepoArchive` from a real `PublicPdsAdapter::export_repo` (or another full export); the chaos test verifies it with `verify_repo_car`, injects it, asserts the attacker view contains the full bytes, and detects a marker present only in the signed commit block. The default record-only archive remains a pinned non-full baseline.

`BlobInput::private` labels Castle/Keep blobs, including blobs with no referencing record. `plaintext_private_timestamps` scans every private-labeled blob, so `inject_private_orphan_blob` proves an orphaned blob with an RFC 3339 string is not missed. Town blobs stay public and unlabelled.

`ChaosStepReport::honest_copy_readable` describes only whether the unwrapped adapter still served the expected record, blob, or MIME label. `run_chaos` never restores a backup, so `backup_restored` is always `false` there. After a real `restore_vault` (and its verification) succeeds, a caller may call `ChaosReport::mark_backup_restored`; `all_honest_copies_readable` and `all_backups_restored` never stand in for one another.

### Space compatibility matrix (`keytog-atproto::space`, `SM-36`)

```rust
pub struct SpaceCompat {
    pub branch_commit: &'static str,
    pub checked_date: &'static str,
    pub checked_unix: i64,
    pub max_age_seconds: i64,
    pub methods: &'static [&'static str],
    pub public_read_default: bool,
    pub publish_members_default: bool,
    pub blob_isolation_verified: bool,
    pub token_lifetime_seconds: u64,
}

pub enum SpaceCompatStatus {
    Supported(SpaceCompat),
    StaleMatrix(SpaceCompat),
    UnsupportedHost,
}

pub fn space_compat_for(pds_url: &str, now_unix: i64) -> SpaceCompatStatus;
```

Pinned in `PHASE-6.md` to the **2026-12-01 Spaces Public Beta** reference PDS release (replacing the retired `spaces-alpha.host.bsky.network` target; optionally probing `/xrpc/_health` `spacesMigration` from `atproto#5981`) and checked against `now_unix`:
- Explicit `vault init --storage space`: requires `Supported`; fails closed with exit code `2` (`config`) on `StaleMatrix` or `UnsupportedHost`.
- Default `vault init` (`--storage` omitted): selects `space` on `Supported` (printing `"Access control only. The Space host can still read the bytes."`); **fails closed with exit code `2` (`config`) on `StaleMatrix`**; falls back to `public` with a stderr warning on `UnsupportedHost` and records the fallback reason in `VaultConfig` for `doctor`.

### OAuth 2.1 / RFC 9449 DPoP session (`keytog-atproto::pds`, `SM-33`)

> **Moved to Phase 5 (`5.B2b`, 2026-11-22, OD-1):** Because `com.atproto.space.*` enforces `ACCESS_FULL` and rejects app passwords, `DpopKey`, `PdsAuth::OAuthDpop`, and `SessionV2` (including `space:` + standalone `blob:` scopes, `4xx` `use_dpop_nonce` retry, and mandatory `DPoP-Nonce` header validation) moved into Phase 5 (`plans/archive/PHASE-5.md`). Phase 6 slice `6.B2` retains live Public Beta AS/PDS OAuth hardening and adversarial replay/downgrade tests.

### S3 replica (`keytog-atproto::s3`, `SM-34`)

```rust
pub struct S3ReplicaConfig { /* endpoint, bucket, prefix, credentials_file, region,
                                repository_did, vault_id, limits, timeouts */ }
pub struct S3ReplicaAdapter { /* reqwest client, config, SigV4 signer, lock */ }
```

- Object layout under `s3://<bucket>/<prefix>/`:
  - `replica.json`: `{"formatVersion": 1, "vaultId": "…", "repositoryDid": "…", "revision": 7}`
  - `journal.json`: `{"version": 1, "baseRevision": 7, "operations": [{"collection": "…", "rkey": "…", "old": …}]}`
  - `records/<collection>/<rkey>.json`: `{"cid": "…", "value": {…}}`
  - `blobs/<cid>`: raw 1 MiB ciphertext bytes
- **Conditional-write journal and CAS protocol (`SM-34`):**
  1. `S3ReplicaAdapter::open`: reads `replica.json` (or creates it with `If-None-Match: "*"`), validates `formatVersion == 1`, `vaultId`, and `repositoryDid` (`G4`), and if `journal.json` exists, rolls back each entry in `operations` and deletes `journal.json` before serving reads or writes.
  2. `create_record`: `PUT records/<collection>/<rkey>.json` with `If-None-Match: "*"` (`412 Precondition Failed` → `StorageError::AlreadyExists`), then updates `replica.json` with `If-Match: "<replica_etag>"`.
  3. `put_record`: fetches current record and ETag, checks `swap_cid` (`StorageError::Conflict` on mismatch), `PUT`s with `If-Match: "<record_etag>"` (`412` → `StorageError::Conflict`), then updates `replica.json` with `If-Match: "<replica_etag>"`.
  4. `apply_writes` / `apply_writes_at`: reads `replica.json` + ETag (`StoreRevision` encodes `<revision>:<replica_etag>`), validates `expected` revision and all batch preconditions, writes `journal.json` with `If-None-Match: "*"` (`412` → `StorageError::Conflict`), applies each record `PUT`/`DELETE` (rolling back on error), commits by updating `replica.json` (`revision + 1`) with `If-Match: "<old_replica_etag>"`, and deletes `journal.json`.
- Credentials are read from an owner-only (`0600`, `O_NOFOLLOW`) file into `Zeroizing` strings, redacted from `Debug` and error messages; HTTPS is required outside loopback (`127.0.0.1` / `::1` / `localhost` allowed for local MinIO/mock tests) with redirects disabled.

### `pk_recovery` re-split (`keytog-core::keep` + `keytog-atproto::keep_repo`, `SM-35`)

The [next roadmap](../UI-AND-TESTING-ROADMAP-PLANNING.md) adds a prerequisite
to retiring a recovery set: issue its replacement, verify recovery with three issued
shares, and obtain confirmation for all five. The Phase 6 behavior below describes the existing ceremony.


`dev.keytog.keepHead` adds an optional history array (omitted when empty so Phase 4 vectors remain byte-identical):

```json
"supersededPkRecovery": [{
  "pkRecovery": { "$bytes": "<1216-byte XWing public key>" },
  "supersededAtSeq": 8,
  "supersededAtEpoch": 4
}]
```

```rust
pub struct SupersededRecoveryKey {
    pub pk_recovery: XWingPublicKey,
    pub superseded_at_seq: u64,
    pub superseded_at_epoch: u64,
}

pub struct ResplitPlan {
    pub new_trust_pin: KeepTrustPin,
    pub new_shares: Vec<Share>,
    pub next_epoch_key: EpochKey,
    pub updated_head: KeepHead,
    pub envelopes: Vec<Kenvelope>,
    pub epoch_link: KeepEpochLink,
    pub delete_recovery_envelope_rkeys: Vec<KeepId>,
}

#[allow(clippy::too_many_arguments)]
pub fn plan_resplit(
    old_head: &VerifiedKeepHead<'_>,
    old_trust_pin: &KeepTrustPin,
    signer: &DeviceSigningKey,
    previous_head_cid: &CidCore,
    current_epoch_key: &EpochKey,
    next_epoch_key: EpochKey,
    new_root_seed: &RootSeed,
    old_envelopes: &[Kenvelope],
    new_threshold: u8,
    new_count: u8,
) -> Result<ResplitPlan, KeepError>;
```

- `plan_resplit` requires an active principal device signer from `old_head` and `current_epoch_key` (`epoch == old_head.epoch()`), validates that `new_root_seed` is non-zero and derives `new_pk_recovery != old_head.pk_recovery()` (and not in `old_head.superseded_pk_recovery()`), splits `new_root_seed` into `new_threshold`-of-`new_count` shares, rotates the Keep epoch to `e + 1` (`next_epoch_key.epoch() == old_head.epoch() + 1`, non-zero), creates one signed `KeepEpochLink` (`e -> e + 1`), wraps `next_epoch_key` to every active device (`deviceId = Some(id)`) and to `new_pk_recovery` (`deviceId = None`), collects all existing `deviceId == None` recovery envelope `rkey`s for deletion, and signs `updated_head` (`headSeq + 1`, `epoch + 1`, `pkRecovery = new_pk_recovery`, with `old_head.pk_recovery()` appended to `supersededPkRecovery`).
- `VerifiedKeepHead::check_resplit_successor(&self, previous: &VerifiedKeepHead<'_>, new_trust_pin: &KeepTrustPin)` enforces `head_seq == previous.head_seq() + 1`, `prev == Some(previous_cid)`, **`epoch == previous.epoch() + 1`** (a `pkRecovery` change without an epoch rotation is rejected), identical `devices`, an active signer from `previous`, and exact `supersededPkRecovery` append without key reuse.
- `KeepRepository::resplit_recovery` audits the post-resplit set under `plan.new_trust_pin`, re-checks `keepHead` CID == `state.head_cid()`, commits the new link, new envelopes, deletion of old recovery envelopes, and `keepHead` CAS in one `apply_writes_at(Some(&revision), ...)` batch, and appends the new head to `FileKeepHeadStore`.

### Backup-keys research deliverable (`6.B5`)

`plans/archive/BACKUP-KEYS-RESEARCH.md` — structured review comparing Shamir 3-of-5 on offline media / non-Castle trustees, encrypted-container keys (`age`/passphrase/hardware-wrapped), hardware-backed keys (TPM/Secure Enclave/YubiKey), and network-synced vaults across a common matrix: key material, quorum model, holder set, loss modes, compromise modes, UX cost, and ATProto portability. Closes with the Phase 6 recommendation before any backup-key code change.

## New state machines (registry additions)

| ID | Machine / commit point | State tuple | Legal transitions |
| --- | --- | --- | --- |
| SM-31 | Adversarial harness (`adversary::analyze_view` + `chaos::simulate_deployment`) | `(seed, Countermeasures, TestDeployment, AttackerView, AdversaryReport)` | build deterministic deployment → run countermeasure-enabled baseline + single-countermeasure ablations + §17.2/17.3/17.4 drills → emit `AdversaryReport` (fail CI if Castle/Keep baseline leaks > 0) |
| SM-32 | Fuzz/corpus frame (`fuzz/` + workspace corpus-replay tests) | `(target, seed corpus, regression corpus)` | nightly `cargo-fuzz` exploration → crash triage → check crash into `fuzz/regressions/<target>/` → deterministic replay in `cargo test --workspace --locked` on every PR |
| SM-33 | OAuth 2.1 / DPoP session (`pds::SessionV2`) | `(ActiveBearer \| ActiveDpop \| Dead, tokens, DpopKey, as_nonce, pds_nonce, server_generation)` | login/exchange (`sub == expected_did`) → XRPC with `Authorization: DPoP` + `DPoP` proof → on `400/401 use_dpop_nonce`, update origin nonce and retry once (budget = 1, incl. writes/refresh) → on token `401` (reads), refresh once via `/oauth/token` and increment `server_generation` → `400/401/403` refresh failure marks `Dead`, `429/5xx` stays `ActiveDpop` |
| SM-34 | S3 conditional-write journal (`S3ReplicaAdapter`) | `(replica.json + ETag, journal.json, records, blobs)` | validate batch & `StoreRevision` → `PUT journal.json` (`If-None-Match: "*"`) → apply record `PUT`/`DELETE`s → commit `PUT replica.json` (`revision + 1`, `If-Match: "<old_etag>"`) → `DELETE journal.json`; `open()` rolls back any surviving `journal.json` |
| SM-35 | `pk_recovery` re-split (`plan_resplit`, `KeepRepository::resplit_recovery`) | `(CheckedKeepState, old/new KeepTrustPin, new RootSeed, next EpochKey, supersededPkRecovery)` | active device generates fresh `RootSeed` (`pk_recovery' != pk_recovery`) & `K_keep_{e+1}` → split shares → build `KeepEpochLink` (`e -> e+1`), device/recovery `Kenvelope`s, and `keepHead` (`headSeq+1`, `epoch+1`, `supersededPkRecovery` appended) → pre-commit audit → head-pinned CAS batch (creating new records, deleting old recovery envelopes, updating `keepHead`) → checkpoint & `VaultConfig` update |
| SM-36 | Space-preferred default (`space_compat_for`, `vault init`) | `(pds_url, now_unix, SpaceCompatStatus, --storage flag)` | evaluate `space_compat_for` → `Supported` selects `space` (with confidentiality caveat); `StaleMatrix` fails closed (exit `2` `config`); `UnsupportedHost` fails exit `2` on explicit `--storage space` or falls back to `public` with warning when `--storage` was omitted |

## Three-track work breakdown

Detailed per-track owns and merge order are in `plans/archive/PHASE-6-SPLIT.md`.

### Track A — Adversarial harness + fuzz/chaos

- **6.A1 Harness core**: `AttackerView`, `Countermeasures`, `AdversaryReport`, and `analyze_view` in `keytog-core::adversary`; `HostileMutation::CorruptBlob`, bounded `HostilePdsAdapter` logs (`SM-15`), `TestDeployment`, `simulate_deployment`, `ChaosPlan`, and `run_chaos` in `keytog-atproto`. `TestDeployment` accepts a verified full PDS CAR, labels private-zone blobs (including orphan injection), and `ChaosStepReport` separates honest-copy readability from `backup_restored`.
- **6.A2 §17.1–17.4 test matrix**: countermeasure-ablation suite, full 8-row §17.2 truth table, §17.3 crypto negative tests, and all four §17.4 resilience drills as `cargo test` suites, including a mock-PDS full-CAR scan, an orphaned private timestamp, and a real R-2 restore marked separately from honest-copy readability.
- **6.A3 Fuzz targets & corpus replay**: `fuzz/` (`exclude = ["fuzz"]` in root `Cargo.toml`) for `verify_repo_car`, `verify_space_repo_star` / RFC 9421 headers, record decoders, `CKP1`/`KBP1`/`KIP1`, `LocalRecordArchiveV1`, `BackupManifest`, and Space/OAuth JSON, plus deterministic corpus-replay tests in `keytog-core` and `keytog-atproto`.
- **6.A4 CI wiring**: `.github/workflows/harness.yml` runs the harness and corpus replay on every merge and runs `cargo-fuzz` smoke nightly.

### Track B — Production hardening

- **6.B1 Spaces Public Beta matrix + Space-preferred default (`SM-36`)**: pin 2026-12-01 Public Beta PDS release/commit in `SpaceCompat` (with optional `/xrpc/_health` `spacesMigration` check), implement `space_compat_for` (`Supported`, `StaleMatrix`, `UnsupportedHost`), and wire `vault init` + `doctor`.
- **6.B2 OAuth 2.1 / DPoP live & adversarial hardening (`SM-33`)**: core `DpopKey`/`PdsAuth`/`SessionV2` landed in Phase 5 (`5.B2b`, OD-1); Phase 6 adds ignored live Public Beta OAuth/DPoP probes and adversarial replay/missing-nonce/downgrade tests.
  Use the [isolated lab plan](../ATPROTO-TEST-LAB.md) for private TLS, PLC,
  OAuth fixtures and live PDS coverage. The preview capability probe and
  authenticated Public Beta acceptance have separate evidence.
- **6.B3 S3 R-2 backend (`SM-34`)**: `S3ReplicaAdapter` over `reqwest` + AWS SigV4 (with official AWS SigV4 KAT vectors), conditional-PUT journal + ETag CAS, mock S3/MinIO tests, and `sync_replica` convergence (`Local` ↔ `S3` ↔ `Public`).
- **6.B4 `pk_recovery` re-split ceremony (`SM-35`)**: `SupersededRecoveryKey`, `ResplitPlan`, `plan_resplit`, `VerifiedKeepHead::check_resplit_successor`, `KeepRepository::resplit_recovery`, and `keep resplit` CLI command with holder roster output.
- **6.B5 Backup-keys research**: `plans/archive/BACKUP-KEYS-RESEARCH.md` and, only if the research mandates it, a follow-up code change; otherwise documented recommendation.

### Track C — Docs/usability/production readiness

- **6.C1 Zone-reference docs**: `docs/` reference for Town/Castle/Keep answering "who can read this?" from the doc alone.
- **6.C2 Leak-assumption & posture docs**: timing leak, forward-only revocation (including re-split forward-only semantics), crypto-shred irreversibility, computational recovery, and `README.md`/`SECURITY.md` production-readiness section.
- **6.C3 Incident runbooks**: lost device, lost share (using active-device `keep resplit`), compromised Publisher (in-band `manifestSeq + 1` revocation), compromised TAK (vault supersession to a new `vaultId'`; Keep unaffected under R2), and PDS-in-`rotationKeys` detection/remediation.
- **6.C4 Task-based usability suite**: the 7 USER-MISTAKES tasks (`crates/keytog-cli/tests/usability.rs` + observation log in `plans/USER-MISTAKES.md`).
- **6.C5 Release gate**: `--allow-placeholder-namespace` CLI hard-block on `dev.keytog.*` writes by default, `.github/workflows/release.yml` tag gate, `cargo deny`, MSRV 1.90, reproducible-build note, and version-tag policy.

## Completion criterion

All of the following pass:

1. `cargo test --workspace --locked` runs the full §17.1–17.4 suite and deterministic fuzz-corpus replay in CI; `AdversaryReport` with countermeasures enabled shows `0` plaintext bytes, `0` exact sizes, `0` equality classes, `0` MIME label leaks, `0` non-power-of-two object chunk counts, `0` plaintext private timestamps, and `timestamps_jittered == true` for Castle/Keep, and each single-countermeasure ablation flips its corresponding report metric.
2. Fuzz smoke passes on all named targets; every seed and regression corpus file replays under `cargo test --workspace --locked`.
3. OAuth 2.1 / DPoP sessions (`SessionV2::ActiveDpop`) complete a full Town/Castle/Keep write/read cycle including `use_dpop_nonce` challenges on reads, writes, and token refresh against a mock AS/PDS (and ignored live probes); `PdsAuth::AppPassword` sessions continue to pass.
4. `S3ReplicaAdapter` passes AWS SigV4 KAT vectors, round-trips records + 1 MiB blobs through a local S3/MinIO mock with conditional-PUT journal rollback and ETag CAS conflict tests, and converges `Local` ↔ `S3` ↔ `Public` via `sync_replica`.
5. `pk_recovery` re-split (`plan_resplit` + `KeepRepository::resplit_recovery`) rotates the Keep epoch to `e + 1`, deletes old recovery `kenvelope`s, appends the old key to `supersededPkRecovery`, recovers all epochs `1..=e+1` from 3-of-5 of the new share set via the backward `keepEpochLink` chain, rejects the old `pk_recovery` after the head commit, and rejects any `pkRecovery` change that does not rotate the epoch.
6. `vault init` defaults to `space` when `space_compat_for` returns `Supported`, fails closed (exit `2`) on `StaleMatrix`, and falls back to `public` with a warning on `UnsupportedHost`; `doctor` shows the matrix commit/date and the confidentiality caveat.
7. CLI writes to `dev.keytog.*` fail closed with exit `2` (`config`) unless `--allow-placeholder-namespace` was set on the vault, and `release.yml` blocks release tags while `DEFAULT_NAMESPACE` is `"dev.keytog"`.
8. Docs answer "who can read this?" and "what happens if a phone is stolen?" without code; runbooks exist for every incident in USER-MISTAKES §L; `plans/archive/BACKUP-KEYS-RESEARCH.md` is checked in.
9. Full gates pass on `dev`: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, `cargo check --workspace --all-targets --locked`, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`, `cargo deny check`, and `cargo +1.90.0 check --workspace --all-targets --locked`.

## Risks and follow-ups

- Spaces alpha churn: `SpaceCompatStatus::StaleMatrix` ensures an aged-out matrix fails closed rather than silently degrading to public storage.
- OAuth/DPoP requires operator AS support; operators without OAuth 2.1 use explicit `PdsAuth::AppPassword` (never an automatic downgrade from `OAuthDpop`).
- S3 conditional writes (`If-Match` / `If-None-Match`), a per-prefix lease, and a persisted fencing token provide optimistic concurrency and crash rollback via `journal.json`; an active lease, stale token, or concurrent claim returns `StorageError::Conflict`, and a non-cooperating client can still race a check-then-write window.
- Compromised old recovery shares remain able to decrypt historical epochs $\le e$ if the attacker also captured the pre-resplit repository ciphertexts; `plan_resplit` rotates to `K_keep_{e+1}` so epochs $\ge e + 1$ are protected (forward-only, documented in `6.C2`/`6.C3`).
