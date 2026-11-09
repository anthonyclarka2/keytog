# Phase 6: Adversarial Harness, Production Hardening, and Documentation

**Status:** Planned 2026-11-09. Pending execution.
**Execution base:** the `main` commit containing this plan; both worktrees start there.
**Seams under test:** Seam 1 (`keytog-core` adversarial simulation + fuzz targets), Seam 2 (`keytog-atproto` chaos + sync hardening), and the `keytog-cli` + docs seam (usability tasks, runbooks).

## Goal

Close SPEC §16 Phase 6 + Phase 7 plus the deferred hardening backlog in one phase:

- **Adversarial test harness** (SPEC §17 in CI): a single simulation suite that builds a realistic Town/Castle/Keep deployment against a local mock PDS, assumes the attacker has downloaded everything (full CAR, firehose, `listBlobs`+`getBlob`, DID document, local anchors), and reports one summary — plaintext bytes recovered (target 0 for Castle/Keep), exact sizes recovered (target 0), equality classes (target 0), count buckets (bucket granularity only), timestamp windows (jittered), and signature failures. Every SPEC claim has a passing test or an explicit "not guaranteed" statement.
- **Fuzz/chaos hardening** for all untrusted-input parsers (CAR/MST, records, `CKP1`/`KBP1`/`KIP1` headers, backup import, space XRPC).
- **Production hardening**: OAuth/DPoP session flow, S3-compatible R-2 backend, `pk_recovery` re-split ceremony, Space-preferred-default with a pinned compatibility matrix.
- **Documentation + usability validation**: zone-reference docs, leak-assumption statements, incident runbooks, and task-based tests with technical non-experts.

No new cryptographic primitive. New dependencies are limited to the OAuth/PKCE and S3 client paths in `keytog-atproto` and fuzz tooling in dev-dependencies.

## Confirmed Phase 6 choices (2026-11-09)

| Choice | Decision |
| --- | --- |
| Scope | **Harness + full hardening**. Adversarial harness (§17.1–17.4 in CI), fuzz/chaos suites, usability tasks, runbooks, production-readiness gate, plus OAuth/DPoP, S3 R-2, `pk_recovery` re-split ceremony, and a backup-keys research review. |
| Production namespace | **Defer replacement; keep `dev.keytog.*` placeholder.** The placeholder constant stays one-line-swappable, production writes stay blocked by convention, and Phase 6 adds a namespace-check gate and migration note only. |
| Spaces | **Space-preferred default.** New Castle/Keep vaults default to a Space where the operator supports it. Compatibility is pinned to the `permissioned-data` branch commit/date; the Space-vs-public CLI choice still prints "Access control, not confidentiality." |
| Tracks | **Three tracks**: A = adversarial harness + fuzz/chaos, B = hardening (OAuth, S3, re-split, backup-keys research), C = docs/usability/production readiness. See `plans/PHASE-6-SPLIT.md`. |
| Backup manifest + keys | **Implement a robust backup; preserve a user-own-backup path; research and review key-backup methods** across multiple services/devices. Owner-only manifest stays the default; the research doc compares Shamir distribution, cloud/encrypted-container, hardware-key, and network-synced options and records the trade-offs. No new backup passphrase KDF is decided without the research. |

## Scope

### In scope

- **Adversarial harness (§17.1–17.4)**: local mock PDS deployment builder; full-download attacker fixture builder (CAR + firehose + every blob + DID + anchors); summary report type; countermeasure-ablation runs (each countermeasure on/off to show which change the outcome); full §17.2 truth table as a test; §17.3 crypto negative tests; §17.4 resilience tests (delete record → restore R-2; delete account → restore; corrupt R-2 blob → R-3 recovery; PDS offline → airplane-seat Keep decrypt).
- **Fuzz/chaos**: `cargo-fuzz`-style targets + corpus for `verify_repo_car`, record decoders, `CKP1`/`KBP1`/`KIP1` header parsers, `LocalRecordArchiveV1` import, backup manifest import, and space XRPC JSON. Chaos runs for every hostile mutation already in `HostilePdsAdapter` (record delete/truncate/replay, blob corruption, MIME override) driven by the harness.
- **OAuth/DPoP**: app-password remains; adds DPoP-bound access tokens (`com.atproto.server.createSession` with DPoP proof, `DPoP` header on credential-bearing XRPC, token binding), PKCE refresh for the CLI browser flow, and session-state migration from SM-6.
- **S3-compatible R-2 backend**: `S3ReplicaAdapter` behind `StorageAdapter` (records + content-addressed blobs in S3-compatible storage: S3, B2, R2, MinIO) with the same journaled `apply_writes` + CAS semantics as `LocalReplicaAdapter`.
- **`pk_recovery` re-split ceremony**: new 3-of-5 split of a fresh `K_root` (or re-derived from reconstructed `K_root`), new `pk_recovery` pin, re-wrap of every `K_keep_e` to the new `pk_recovery`, head/index re-issue with `prev` linkage, old `pk_recovery` rejected after the commit point. Roster of distributed holders, superseded `pkRecovery` history retained.
- **Backup-keys research + review**: `plans/BACKUP-KEYS-RESEARCH.md` comparing Shamir 3-of-5 distribution, encrypted-container (age/minisign-style) keys, hardware-backed keys (TPM/Secure Enclave/YubiKey), and network-synced key vaults — across threat models (single cloud compromise, house fire, device loss, quorum collusion), cost/UX, and ATProto portability. Records the decision before any code change.
- **Space-preferred default**: `vault init` defaults `--storage space` when the PDS supports Spaces (verified via 5.B1 matrix), with `--storage public` available. Matrix pins branch commit, XRPC method list, and `getBlob`/`listBlobs` isolation; skipped when unconfigured.
- **Docs + usability**: zone-reference docs, leak-assumption statements, incident runbooks (lost device, lost share, compromised Publisher, compromised TAK), and the 7 USER-MISTAKES task-based usability tests.

### Out of scope

- Production `dev.keytog.*` replacement (deferred; see choices).
- Rekor/RFC 3161/witness repos (local anchoring remains; CLI surfaces `rollback_checked`). May be stubbed as an interface if it falls out naturally, but not committed.
- Second vault per repository, comment-level `tck-frame` version changes, Saltpack interop.
- Cover traffic / constant-rate upload privacy (accepted leak; documented not solved).
- Automated fixes for SM-11/12/13 (trusted time / append-only log); docs + telemetry only.

## New dependencies and boundaries

- `keytog-atproto` adds DPoP/PKCE handling (reusing `reqwest` + `p256`; no new crypto crate) and an S3-compatible client (the lightest suitable crate for the chosen backend; `aws-sdk-s3` is the default candidate — pin the version in `PHASE-6-SPLIT.md` after the backup-keys research; B2/R2 must be verified against it before use).
- `cargo-fuzz` or `libfuzzer-sys` as dev-only; no fuzz dependency in `keytog-core`/`keytog-atproto` runtime deps.
- No new cryptographic primitive. No new KDF. Everything wraps with existing `XWing` HPKE, `XChaCha20Poly1305`, and `HKDF` inside HPKE.
- `keytog-core` never imports `keytog-atproto`/`keytog-cli`. The harness lives in `keytog-core/tests/` (Seam 1 simulation) + `keytog-atproto/tests/` (Seam 2 chaos) + a root `xtests/` or `crates/keytog-cli/tests/` for usability tasks. `keytog-cli` contains no crypto/storage implementation.
- Backups stay owner-only by default. A user-own backup (e.g. copying `vault.json` + replica directory into their own cloud/encrypted container) must remain possible and documented; keytog never requires the PDS as the backup.

## Core types and contracts

### Adversarial harness

```rust
// keytog-core::adversary (extends existing module)
pub struct AttackerView { /* full CAR bytes, firehose records, all blobs,
                             DID document, anchor logs */ }
pub struct AdversaryReport { /* plaintext_bytes: usize, exact_sizes: usize,
                               equality_classes: usize, count_buckets: usize,
                               timestamps_jittered: bool, signature_failures: usize */ }
pub fn simulate(
    deployment: &TestDeployment,
    countermeasures: Countermeasures,
) -> AdversaryReport;

// keytog-atproto::chaos (new test-only harness)
pub struct ChaosPlan { /* mutation sequence, targets (blob/record/mime/sync) */ }
pub fn run_chaos<A: StorageAdapter>(adapter: &A, plan: ChaosPlan) -> ChaosReport;
```

The harness runs with each countermeasure toggled individually (bucket padding on/off, jitter on/off, MIME gate on/off, encoder off, audit on/off) so the report shows which counters change which outcomes — security theatre becomes visible. The full §17.2 table is a test, not prose.

### Space compatibility matrix

```rust
pub struct SpaceCompat { /* branch commit, checked date, methods present,
                            publicRead, publishMembers, blob isolation,
                            tokenLifetime */ }
pub fn space_compat_for(pds_url: &str) -> Option<SpaceCompat>;
```

Pinned in `PHASE-6.md` (§REVIEW) and re-checked in CI on a schedule. When `space_compat_for` is `None`, `vault init` falls back to public storage and `doctor` says why.

### OAuth / DPoP session

Extends the SM-6 session machine with a DPoP-bound access token branch:

```rust
pub struct DpopKey { /* P-256 private key (zeroizing), public JWK */ }
pub struct SessionV2 { /* Active { access: DpopBoundToken, refresh: RefreshToken,
                            serverGeneration }, Dead */ }
```

App-password sessions keep working; DPoP proves possession of a client-held DPoP key that is never sent to the PDS. Token theft without the DPoP private key is insufficient.

### S3 replica

```rust
pub struct S3ReplicaConfig { /* endpoint, bucket, prefix, credentials file path,
                              region */ }
pub struct S3ReplicaAdapter; // implements StorageAdapter with journalled CAS
```

Records map to `s3://bucket/prefix/vaultId/.../records/<collection>/<rkey>.json` (0600-equivalent bucket policy), blobs to `s3://bucket/prefix/vaultId/.../blobs/<cid>`. The journal + `swap_cid` semantics match `LocalReplicaAdapter`; no stronger claim is made.

### `pk_recovery` re-split

```rust
pub struct ResplitPlan { /* new pkRecovery, new head, new envelopes,
                            superseded history, reissue checkpoint */ }
pub fn plan_resplit(
    old_head: &VerifiedKeepHead,
    reconstructed: &RootSeed,
    new_threshold: u8, new_count: u8,
) -> Result<ResplitPlan, KeepError>;
```

The plan generates a fresh `K_root'` (or re-derives `pk_recovery'` from it), splits 3-of-5, and produces re-signed head/index records. The commit point is the head CAS; a crash before it leaves the old `pk_recovery` current. The old pin is rejected after the commit. Holder roster + distribution checklist are CLI outputs.

### Backup-keys research deliverable

`plans/BACKUP-KEYS-RESEARCH.md` — the review. Sections per method (Shamir 3-of-5 on offline media / non-Castle trustees; encrypted-container keys; hardware-backed keys; network-synced vaults) with a common table: key material, quorum model, holder set, loss modes, compromise modes, UX cost, ATProto portability. Closes with the Phase 6 recommendation (the research, not this plan, decides the code change — if any).

## New state machines (registry additions)

| ID | Machine | Legal transitions |
| --- | --- | --- |
| SM-31 | Adversarial harness (`adversary` + `chaos`) | build deployment → snapshot attacker view → run countermeasure toggles → report (deterministic; no PDS write; fixture seeded) |
| SM-32 | Fuzz/chaos frame (`cargo-fuzz` targets) | seed corpus → fuzz run → crash triage → regression corpus pin (crashes are stateful tests in CI) |
| SM-33 | DPoP session (`pds` session) | login → DPoP proof → Active token → refresh-on-expiry → Dead on failure; server generation monotonic |
| SM-34 | S3 replica sync (`S3ReplicaAdapter`) | validate → durable journal → apply records → blob pass → delete journal (mirror of SM-7) |
| SM-35 | `pk_recovery` re-split | reconstruct `K_root` → split → re-wrap `K_keep_e` to new pin → head/index CAS (commit) → old pin rejected |
| SM-36 | Space-preferred default (`vault init`) | probe compat → choose storage (space if supported) → create vault → pin default → `doctor` reports choice + matrix date |

## Three-track work breakdown

Detailed per-track owns and merge order are in `PHASE-6-SPLIT.md`.

### Track A — Adversarial harness + fuzz/chaos

- 6.A1 Harness core: deployment builder, attacker-view builder, `AdversaryReport`, countermeasure toggling.
- 6.A2 §17.2 truth table + §17.3/17.4 resilience tests as the harness test matrix.
- 6.A3 Fuzz targets for `verify_repo_car`, record decoders, `CKP1`/`KBP1`/`KIP1`, `LocalRecordArchiveV1` import, backup import, space JSON; corpus checked in.
- 6.A4 CI wiring: harness runs on every merge; fuzz smoke runs nightly; coverage of new parsers claimed in PR bodies.

### Track B — Production hardening

- 6.B1 Spaces Q2 refresh (compat matrix pin) + Space-preferred default in `vault init`.
- 6.B2 OAuth/DPoP session flow (`SessionV2`, DPoP-bound tokens, migration from SM-6).
- 6.B3 S3 R-2 backend (`S3ReplicaAdapter`) + `sync_replica` adapter pairing.
- 6.B4 `pk_recovery` re-split ceremony (`ResplitPlan`, head/index re-issue, holder roster CLI output).
- 6.B5 Backup-keys research (`plans/BACKUP-KEYS-RESEARCH.md`) and, only if the research mandates it, a code change; otherwise documented recommendation.

### Track C — Docs/usability/production readiness

- 6.C1 Zone-reference docs (Town/Castle/Keep) answering "who can read this?" from the doc alone.
- 6.C2 Leak-assumption + forward-only-revocation + crypto-shred warning docs; README/`SECURITY.md` production-readiness section.
- 6.C3 Incident runbooks (lost device, lost share, compromised Publisher/TAK, PDS-in-`rotationKeys` detection + remediation).
- 6.C4 Task-based usability suite (7 USER-MISTAKES tasks, observed not self-reported).
- 6.C5 Release gate: namespace-check gate (placeholder block) + migration note, `cargo deny`, MSRV 1.90, reproducible-build note, version-tag policy.

## Completion criterion

All of the following pass:

1. `cargo test` runs the full §17.1–17.4 suite in CI; the summary report shows 0 plaintext bytes, 0 exact sizes, 0 equality classes for Castle/Keep, bucket-granularity counts only, jittered timestamps, and zero signature failures. Each countermeasure ablation is present in the report.
2. Fuzz smoke passes on all named targets in CI; every crash ever found is a checked-in regression test.
3. OAuth/DPoP sessions complete a full Town/Castle/Keep write/read cycle against a mock PDS and the ignored live tests; app-password sessions still work.
4. `S3ReplicaAdapter` round-trips records + blobs through a local MinIO/S3 mock with CAS conflict tests; `sync_replica` converges Local ↔ S3 ↔ Public with identical CID sets.
5. `pk_recovery` re-split recovers all epochs from 3-of-5 of the new set, rejects the old pin after the head commit, and refuses a `pkRecovery` change without a re-split.
6. `SPACE` default `vault init` creates a Space vault where the pinned matrix supports it; `doctor` shows the matrix date and the confidentiality caveat.
7. Docs answer "who can read this?" and "what happens if a phone is stolen?" without code (reviewer sign-off recorded); runbooks exist for every incident in USER-MISTAKES §L.
8. Backup-keys research is checked in and its Phase 6 recommendation is either implemented or explicitly deferred with a reason; user-own backups remain documented and possible.
9. Full gates pass: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, `cargo check --workspace --all-targets --locked`, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`, `cargo deny check`, `cargo +1.90.0 check --workspace --all-targets --locked`.

## Risks and follow-ups

- Spaces alpha churn: the compat matrix must be re-pinned as `permissioned-data` moves; a CLI that defaults to Space must fail loudly when the matrix ages out.
- OAuth/DPoP interop depends on PDS support; if the target operator lacks DPoP, the adapter must degrade to Bearer without claiming DPoP security.
- S3 lock/CAS semantics are weaker than local FS journals; the adapter must document that its commit point is a conditional-write and that cross-process writers remain unsupported.
- Namespace placeholder deference means Phase 6 still ships non-production-capable. The risk is a de facto production namespace forming around `dev.keytog.*`; the gate in 6.C5 blocks production writes by default rather than by convention.
