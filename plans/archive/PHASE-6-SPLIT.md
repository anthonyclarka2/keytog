# Phase 6 Parallel Split

**Status:** Executed 2026-11-26. All six branches merged; Phase 6 is implemented.
**Execution base:** `e8c6834` (`dev` after Phase 5).
**Plan:** `plans/archive/PHASE-6.md` and `plans/archive/REVIEW-2026-11-18-PHASE-6-PLAN.md`.

## Execution record (2026-11-26)

The three-track split ran as six branches and merged into `opencode-phase-6-integration`
in this order:

| Order | Branch | Slices | Merge |
| --- | --- | --- | --- |
| 1 | `opencode-phase-6-harness` | 6.A1–6.A2 | `b41ad8f` |
| 2 | `opencode-phase-6-space` | 6.B1, 6.B2, 6.B5 | `3604059` |
| 3 | `opencode-phase-6-resplit` | 6.B4 | `7e465b4` |
| 4 | `opencode-phase-6-fuzz` | 6.A3–6.A4 | `6c861af` |
| 5 | `opencode-phase-6-s3` | 6.B3 | `0f45bce` |
| 6 | `opencode-phase-6-docs` | 6.C1–6.C3, 6.C5 | `d98dd87` |

The integration branch adds 6.C4 (`crates/keytog-cli/tests/usability.rs`),
issues #99 and #100, the read-only placeholder-session split, the workspace
metadata warning cleanup, and the documentation/status reconciliation. The full
gate set passes on the integration branch: 927 passed, 3 ignored.

## Tracks

| Track | Branch | Worktree | Owns |
| --- | --- | --- | --- |
| Adversarial harness + fuzz/chaos | `phase-6-harness` | `.worktrees/phase-6-harness` | `keytog-core::adversary` snapshot analyzer, `keytog-atproto::chaos` deployment simulator & chaos runner, `HostileMutation::CorruptBlob`, `fuzz/` targets & corpora, `.github/workflows/harness.yml` |
| Production hardening | `phase-6-hardening` | `.worktrees/phase-6-hardening` | OAuth 2.1/DPoP (`SessionV2`), `S3ReplicaAdapter` (SigV4 + leased conditional-PUT journal + fencing token), `pk_recovery` re-split (`SM-35`), `BACKUP-KEYS-RESEARCH.md`, `SpaceCompatStatus` & `--allow-placeholder-namespace` CLI guards |
| Docs / usability / readiness | `phase-6-docs` | `.worktrees/phase-6-docs` | Zone-reference docs, leak-assumption docs, incident runbooks, 7 USER-MISTAKES usability task tests, `.github/workflows/release.yml` |

Track A lands the Seam 1 and Seam 2 adversarial harness and `fuzz/` scaffolding
first. Track B starts the Spaces compat matrix (`6.B1`) and backup-keys
research doc (`6.B5`) in parallel, then lands OAuth/DPoP (`6.B2`), S3 R-2
(`6.B3`), and `pk_recovery` re-split (`6.B4`). Track C lands the zone-reference
and leak-assumption docs (`6.C1`–`6.C2`) in parallel, then lands runbooks,
usability tests, and `.github/workflows/release.yml` (`6.C3`–`6.C5`) after
Track B's CLI flags merge.

## Track A — Adversarial harness + fuzz/chaos

Owns:

- `Cargo.toml` (`exclude = ["fuzz"]` only; no workspace dependency additions)
- `crates/keytog-core/src/adversary.rs` (extend: `AttackerView`,
  `Countermeasures`, `AdversaryReport`, `analyze_view`)
- `crates/keytog-core/src/lib.rs` (adversary re-exports)
- `crates/keytog-core/tests/adversary_suite.rs`, `fuzz_corpus.rs` (new: Seam 1
  ablations, §17.2 truth table, §17.3 crypto negative tests, and deterministic
  Seam 1 corpus replay)
- `crates/keytog-atproto/src/hostile.rs` (add `HostileMutation::CorruptBlob`
  and cap observation logs to close `SM-15`)
- `crates/keytog-atproto/src/chaos.rs` (new: `TestDeployment`,
  `simulate_deployment`, `ChaosPlan`, `ChaosReport`, `run_chaos`)
- `crates/keytog-atproto/src/lib.rs` (`pub mod chaos`)
- `crates/keytog-atproto/tests/chaos.rs`, `tests/support/car.rs`,
  `fuzz_corpus.rs` (new: Seam 2 deployment ablations, mock-PDS full-CAR scan,
  orphaned private blobs, chaos runs, §17.4 resilience drills, and deterministic
  Seam 2 corpus replay)
- `fuzz/` (new standalone crate: `fuzz/Cargo.toml`, `fuzz/fuzz_targets/*.rs`,
  `fuzz/corpus/*`, `fuzz/regressions/*`)
- `.github/workflows/harness.yml` (new: harness on merge, fuzz smoke nightly)
- `plans/archive/PHASE-6.md` harness sections if the design changes

Implements slices 6.A1–6.A4:

1. Seam 1 `analyze_view` + Seam 2 `TestDeployment`, `simulate_deployment`,
   `HostileMutation::CorruptBlob`, bounded `HostilePdsAdapter` logs (`SM-15`),
   and countermeasure-ablation runs.
2. Full 8-row §17.2 truth table + §17.3 negative tests + §17.4 resilience drills
   as `cargo test` suites asserting `AdversaryReport`.
3. `fuzz/` targets for `verify_repo_car`, record decoders, `CKP1`/`KBP1`/
   `KIP1`, `LocalRecordArchiveV1` import, `BackupManifest` import, and
   Space/OAuth JSON, plus deterministic corpus-replay tests in `keytog-core`
   and `keytog-atproto`.
4. CI wiring: harness + corpus replay on every merge, `cargo-fuzz` smoke
   nightly.

No new runtime dependency. `fuzz/Cargo.toml` is excluded from the workspace
lockfile.

## Track B — Production hardening

Owns:

- `crates/keytog-core/src/keep/head.rs`, `recovery.rs`, `auditor.rs`,
  `error.rs`, `mod.rs` (`SupersededRecoveryKey`, `supersededPkRecovery` on
  `KeepHead`, `VerifiedKeepHead::check_resplit_successor`, `ResplitPlan`,
  `plan_resplit`)
- `crates/keytog-atproto/src/pds.rs` (OAuth 2.1 + RFC 9449 DPoP: `DpopKey`,
  `PdsAuth`, `SessionV2` with per-origin `as_nonce`/`pds_nonce` and
  `use_dpop_nonce` retry)
- `crates/keytog-atproto/src/space.rs` (`SpaceCompat`, `SpaceCompatStatus`,
  `space_compat_for`)
- `crates/keytog-atproto/src/s3.rs` (new: `S3ReplicaAdapter`,
  `S3ReplicaConfig`, `S3LeasePolicy`, AWS SigV4 signer + KATs, leased
  conditional-PUT journal + fencing token + ETag
  CAS)
- `crates/keytog-atproto/src/keep_repo.rs`, `keep_checkpoint.rs`
  (`KeepRepository::resplit_recovery`, resplit checkpoint continuity)
- `crates/keytog-atproto/src/lib.rs` (`pub mod s3` and re-exports)
- `crates/keytog-atproto/tests/s3_replica.rs`, `oauth_dpop.rs`, `live_pds.rs`
  (new offline mock suites + ignored live probes)
- `crates/keytog-cli/src/vault.rs`, `doctor.rs`, `keep.rs`, `cli.rs`
  (Space-preferred default with `SpaceCompatStatus`, `keep resplit`,
  `--allow-placeholder-namespace` config guard)
- `plans/archive/BACKUP-KEYS-RESEARCH.md` (new: key-backup methods review)
- `plans/archive/PHASE-6.md` hardening sections if the design changes

Implements slices 6.B1–6.B5:

1. Spaces Q2 refresh: pin branch commit/date in `SpaceCompat`, implement
   `space_compat_for` (`Supported`, `StaleMatrix`, `UnsupportedHost`), and wire
   `vault init --storage space|public` + `doctor`.
2. OAuth 2.1 / DPoP (`SM-33`): `DpopKey`, `PdsAuth`, `SessionV2`, ES256 DPoP
   proofs (`ath`, query-stripped `htu`, `jti`, `iat`, `nonce`), `use_dpop_nonce`
   single retry on reads/writes/refresh, mock AS/PDS full write/read cycle,
   and `PdsAuth::AppPassword` compatibility.
3. S3 R-2 (`SM-34`): `S3ReplicaAdapter` over `reqwest` + AWS SigV4 (with
   official AWS SigV4 KAT vectors), per-prefix lease + fencing token,
   conditional-PUT `journal.json` + ETag CAS
   on `replica.json` and records, mock S3/MinIO tests, and `sync_replica`
   convergence (`Local` ↔ `S3` ↔ `Public`).
4. `pk_recovery` re-split (`SM-35`): `SupersededRecoveryKey`, `ResplitPlan`,
   `plan_resplit` (fresh `RootSeed` + mandatory epoch rotation to `e + 1`),
   `check_resplit_successor`, `KeepRepository::resplit_recovery` (head-pinned
   CAS + old recovery-envelope deletion), and `keep resplit` CLI command.
5. Backup-keys research: `plans/archive/BACKUP-KEYS-RESEARCH.md` comparing Shamir,
   encrypted-container, hardware, and network-synced methods.

No new cryptographic primitive and no new external crate required (`reqwest`,
`p256`, `sha2`, `hex`, `data-encoding`, and `time` are already in the
workspace). `keytog-core` stays free of HTTP/S3/CLI code.

## Track C — Docs / usability / production readiness

Owns:

- `docs/` (zone-reference docs, leak-assumption docs, incident runbooks)
- `README.md`, `SECURITY.md` (production-readiness section, posture, re-split
  forward-only note)
- `ONTOLOGY.md` (lifecycle entries for OAuth/DPoP session, re-split, S3
  replica)
- `plans/USER-MISTAKES.md` (usability task suite results, Q&A log)
- `crates/keytog-cli/tests/usability.rs` (new: 7 USER-MISTAKES task harness)
- `.github/workflows/release.yml` (new: `DEFAULT_NAMESPACE` tag gate,
  `cargo deny`, MSRV 1.90, reproducible-build check)
- `plans/archive/PHASE-6.md` docs sections if the description changes

Implements slices 6.C1–6.C5:

1. Zone-reference docs (Town/Castle/Keep), each answering "who can read this?"
   from the doc alone.
2. Leak-assumption statements (timing leak, forward-only revocation including
   re-split, crypto-shred irreversibility, computational recovery) and
   production posture docs.
3. Incident runbooks: lost device, lost share (via active-device
   `keep resplit`), compromised Publisher (in-band `manifestSeq + 1`
   revocation), compromised TAK (vault supersession to a new `vaultId'`; Keep
   unaffected under R2), and PDS-in-`rotationKeys` detection/remediation.
4. Task-based usability suite: the 7 USER-MISTAKES tasks in
   `crates/keytog-cli/tests/usability.rs` and observed findings in
   `plans/USER-MISTAKES.md`.
5. Release gate: `.github/workflows/release.yml` enforcing the
   `dev.keytog.*` tag block, `cargo deny check`, MSRV 1.90, and reproducible
   build notes.

## Agreed interfaces

These are the cross-track contracts. Change a contract in the same commit as
its implementation and tests.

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

// keytog-atproto::space (extended, SM-36)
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

// keytog-atproto::pds (extended for OAuth 2.1 + RFC 9449 DPoP, SM-33)
pub struct DpopKey { /* zeroizing P-256 signing key + public ES256 JWK */ }

pub enum PdsAuth {
    AppPassword {
        identifier: String,
        app_password: Zeroizing<String>,
    },
    OAuthDpop {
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
        token_endpoint: String,
        dpop_key: DpopKey,
        as_nonce: Option<String>,
        pds_nonce: Option<String>,
        server_generation: u64,
    },
    Dead,
}

// keytog-atproto::s3 (new, SM-34)
pub struct S3ReplicaConfig { /* endpoint, bucket, prefix, credentials_file, region,
                                repository_did, vault_id, limits, timeouts, lease */ }
pub struct S3LeasePolicy { /* ttl, max_skew, clock */ }
pub struct S3ReplicaAdapter { /* private */ } // implements StorageAdapter

// keytog-core::keep (extended for pk_recovery re-split, SM-35)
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

`AdversaryReport` is the CI summary artifact; tests fail if any Castle/Keep
leak metric (`plaintext_bytes_recovered`, `exact_sizes_recovered`,
`equality_classes_found`, `mime_label_leaks`, `non_power_of_two_object_counts`,
`plaintext_private_timestamps`) is non-zero with countermeasures enabled, and
each single-countermeasure ablation asserts that disabling the countermeasure
raises its corresponding metric.

`space_compat_for` returns `SpaceCompatStatus` pinned to the 2026-12-01 Spaces
Public Beta PDS release (replacing the retired alpha PDS; optional
`/xrpc/_health` `spacesMigration` probe). When `--storage` is omitted on
`vault init`, `Supported` selects `space`, `StaleMatrix` fails closed with exit
code `2` (`config`), and `UnsupportedHost` falls back to `public` with a warning
recorded for `doctor`.

`SessionV2` (`SM-33`, moved to Phase 5 `5.B2b` per OD-1) extends `SM-6`/`SM-42`
with `ActiveDpop`, `space:` + standalone `blob:` scopes, mandatory `DPoP-Nonce`
header validation, and per-origin `4xx` `use_dpop_nonce` single-retry
transitions. Phase 6 `6.B2` adds live Public Beta and adversarial OAuth/DPoP
hardening tests. No automatic downgrade from `OAuthDpop` to Bearer is permitted.

`S3ReplicaAdapter` implements `StorageAdapter` over `reqwest` + AWS SigV4 using
a per-prefix lease and fencing token plus conditional writes (`If-None-Match:
"*"` on `journal.json` and `create_record`; `If-Match: "<etag>"` on
`replica.json`, `put_record`, and journal deletes).

`plan_resplit` requires an active principal device and `current_epoch_key`,
takes a fresh `new_root_seed`, rotates the Keep epoch to `e + 1`, and appends
the old key to `keepHead.supersededPkRecovery`. `KeepRepository::resplit_recovery`
commits the new records, old recovery-envelope deletions, and `keepHead` CAS in
one head-pinned store-revision batch.

## Shared files and merge order

All three tracks may touch `plans/archive/PHASE-6.md`. Commit narrative-only plan edits
separately; commit a wire or interface change with its plan contract and tests.

1. Track A merges 6.A1: Seam 1 `analyze_view` + Seam 2 `TestDeployment`,
   `simulate_deployment`, `HostileMutation::CorruptBlob`, and `SM-15` log caps.
2. Track B rebases and merges 6.B1 (`SpaceCompatStatus` + `vault init`
   defaulting + `--allow-placeholder-namespace` CLI guard) and 6.B5
   (`plans/archive/BACKUP-KEYS-RESEARCH.md`).
3. Track C rebases and merges 6.C1–6.C2: zone-reference docs + leak-assumption
   docs.
4. Track A rebases and merges 6.A2–6.A4: §17.2/17.3/17.4 matrix, `fuzz/`
   targets + deterministic corpus replay, `.github/workflows/harness.yml`.
5. Track B rebases and merges 6.B2–6.B4: OAuth 2.1/DPoP session,
   `S3ReplicaAdapter`, and `pk_recovery` re-split ceremony.
6. Track C rebases and merges 6.C3–6.C5: incident runbooks, 7 USER-MISTAKES
   usability task tests, and `.github/workflows/release.yml`.
7. All tracks re-run the full gates on `dev` before the phase is declared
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
- Track B lands `crates/keytog-atproto/src/lib.rs` (`pub mod s3`) after Track A
  lands 6.A1 (`pub mod chaos`), and Track C lands `crates/keytog-cli/tests/usability.rs`
  after Track B lands 6.B1–6.B4 CLI flags.
- Live OAuth/Space/S3 tests are `#[ignore]`; they never run in CI and never
  read credentials from argv, environment, or shell history. The environment
  supplies a path to a protected credential file.
- Fuzz crashes are checked into `fuzz/regressions/<target>/` and replayed by
  `cargo test --workspace --locked` before the fix lands.
- If a Space wire method, OAuth token binding, or exit code changes, update
  `plans/archive/PHASE-6.md`, this split contract, and the affected tests in the same
  commit.
- Update `CONTEXT.md` and `plans/archive/ROADMAP.md` when settled behavior changes,
  and `plans/STATE-MACHINES.md` for SM-31–SM-36 in the same commit as the
  implementation.
