# Phase 6 Parallel Split

**Status:** Planned 2026-11-09.
**Execution base:** the `main` commit containing the plan; both worktrees start there.
**Plan:** `plans/PHASE-6.md`.

## Tracks

| Track | Branch | Worktree | Owns |
| --- | --- | --- | --- |
| Adversarial harness + fuzz/chaos | `phase-6-harness` | `.worktrees/phase-6-harness` | `keytog-core` adversarial simulation, `keytog-atproto` chaos harness, fuzz targets/corpora, CI wiring |
| Production hardening | `phase-6-hardening` | `.worktrees/phase-6-hardening` | OAuth/DPoP, S3 R-2 adapter, `pk_recovery` re-split, backup-keys research, Space-preferred default |
| Docs / usability / readiness | `phase-6-docs` | `.worktrees/phase-6-docs` | Zone-reference docs, runbooks, usability task suite, production-readiness gate |

Track A lands the adversarial harness core first. Track B may start OAuth/S3
research scaffolding and the Spaces compat-matrix refresh in parallel. Track C
may start docs and usability-task scaffolding first, then wires `doctor` /
runbook outputs once B's `SpaceCompat` and session types stabilize.

## Track A — Adversarial harness + fuzz/chaos

Owns:

- `crates/keytog-core/src/adversary.rs` (extend: `AttackerView`,
  `AdversaryReport`, `simulate`, countermeasure toggling)
- `crates/keytog-core/tests/adversary_suite.rs` (new: §17.1–17.4 matrix)
- `crates/keytog-atproto/src/chaos.rs` (new: test-only chaos planner + runner)
- `crates/keytog-atproto/tests/chaos.rs` (new)
- `fuzz/` (new: `cargo-fuzz` targets + seed corpora)
- `.github/workflows/harness.yml` (new: harness on merge, fuzz smoke nightly)
- `plans/PHASE-6.md` harness sections if the design changes

Implements slices 6.A1–6.A4:

1. Deployment builder, attacker-view builder, `AdversaryReport`,
   countermeasure-ablation runs.
2. Full §17.2 truth table + §17.3 negative tests + §17.4 resilience tests as
   `cargo test` cases with the summary report checked in.
3. Fuzz targets for `verify_repo_car`, record decoders, `CKP1`/`KBP1`/
   `KIP1`, `LocalRecordArchiveV1` import, backup import, Space JSON; seed
   corpora checked in.
4. CI wiring: harness on every merge, fuzz smoke nightly, crash→regression
   promotion in PR bodies.

No new runtime dependency. Fuzz deps are dev-only / `fuzz/Cargo.toml` only.

## Track B — Production hardening

Owns:

- `crates/keytog-atproto/src/pds.rs` (DPoP/PKCE session extension, `SessionV2`)
- `crates/keytog-atproto/src/space.rs` (compat matrix + Space-preferred default)
- `crates/keytog-atproto/src/s3.rs` (new: `S3ReplicaAdapter`, `S3ReplicaConfig`)
- `crates/keytog-atproto/src/backup.rs` (S3 pairing via existing `sync_replica`)
- `crates/keytog-core/src/keep/recovery.rs` (re-split: `ResplitPlan`, `plan_resplit`)
- `plans/BACKUP-KEYS-RESEARCH.md` (new: key-backup methods review)
- `crates/keytog-cli/src/vault.rs`, `doctor.rs` (Space-preferred default + compat reporting)
- `crates/keytog-atproto/tests/live_pds.rs` (OAuth live probes, ignored)
- `plans/PHASE-6.md` hardening sections if the design changes

Implements slices 6.B1–6.B5:

1. Spaces Q2 refresh: pin branch commit, re-check methods/defaults/isolation,
   `space_compat_for` + `vault init --storage space|public` defaulting.
2. OAuth/DPoP: `DpopKey`, `SessionV2`, mock-PDS full write/read cycle,
   app-password migration path kept working.
3. S3 R-2: `S3ReplicaAdapter` with journalled CAS, MinIO/S3 mock tests,
   `sync_replica` convergence Local ↔ S3 ↔ Public.
4. `pk_recovery` re-split: `ResplitPlan`, head/index re-issue, old pin
   rejection, holder-roster CLI output.
5. Backup-keys research: compare Shamir, encrypted-container, hardware,
   network-synced methods; record the recommendation. Code change only if the
   research mandates it.

No new cryptographic primitive. New runtime deps limited to the S3 client
(pinned after backend verification) and DPoP/PKCE plumbing reusing `reqwest` +
`p256`. `keytog-core` stays free of HTTP/S3/CLI code.

## Track C — Docs / usability / production readiness

Owns:

- `docs/` (new: zone-reference docs, leak-assumption docs, runbooks)
- `README.md`, `SECURITY.md` (production-readiness section, posture)
- `ONTOLOGY.md` (lifecycle entries for OAuth session, re-split, S3 replica)
- `plans/USER-MISTAKES.md` (usability task suite results, Q&A log)
- `xtests/` or `crates/keytog-cli/tests/usability.rs` (task harness)
- `.github/workflows/release.yml` (new: namespace gate, `cargo deny`, MSRV,
  reproducible-build note)
- `plans/PHASE-6.md` docs sections if the description changes

Implements slices 6.C1–6.C5:

1. Zone-reference docs (Town/Castle/Keep), each answering "who can read this?"
   from the doc alone.
2. Leak-assumption statements (timing leak, forward-only revocation,
   crypto-shred irreversibility, computational recovery) and production
   posture docs.
3. Incident runbooks: lost device, lost share, compromised Publisher,
   compromised TAK, PDS-in-`rotationKeys` detection/remediation.
4. Task-based usability suite: the 7 USER-MISTAKES tasks, observed with
   technical non-experts, findings recorded.
5. Release gate: namespace placeholder hard-block (not by convention),
   pinned deps, MSRV, reproducible-build note, version-tag policy. The
   production `dev.keytog.*` replacement itself is deferred past Phase 6.

No code behavior changes beyond wiring docs-generated `doctor` outputs.

## Agreed interfaces

These are the cross-track contracts. Change a contract in the same commit as
its implementation and tests.

```rust
// keytog-core::adversary (extended)
pub struct AttackerView { /* CAR bytes, firehose, blobs, DID, anchors */ }
pub struct AdversaryReport { /* plaintext_bytes, exact_sizes,
                               equality_classes, count_buckets,
                               timestamps_jittered, signature_failures */ }
pub struct Countermeasures { /* padding, jitter, mime_gate, audit, … */ }
pub fn simulate(deployment: &TestDeployment, cm: Countermeasures) -> AdversaryReport;

// keytog-atproto::chaos (new, test-only)
pub struct ChaosPlan { /* mutation sequence for hostile adapter */ }
pub struct ChaosReport { /* outcomes per mutation */ }

// keytog-atproto::space (extended)
pub struct SpaceCompat { /* branch commit, checked date, methods,
                            publicRead, publishMembers, isolation, tokenLifetime */ }
pub fn space_compat_for(pds_url: &str) -> Option<SpaceCompat>;

// keytog-atproto::pds (extended)
pub struct DpopKey { /* zeroizing P-256 private key + public JWK */ }
pub enum SessionV2 { Active { access: DpopBoundToken, refresh: RefreshToken,
                               serverGeneration: u64 }, Dead }

// keytog-atproto::s3 (new)
pub struct S3ReplicaConfig { /* endpoint, bucket, prefix, credentials file, region */ }
pub struct S3ReplicaAdapter; // StorageAdapter impl, journal+ CAS

// keytog-core::keep::recovery (extended)
pub struct ResplitPlan { /* new pkRecovery, head, envelopes, history, checkpoint */ }
pub fn plan_resplit(
    old_head: &VerifiedKeepHead, reconstructed: &RootSeed,
    new_threshold: u8, new_count: u8,
) -> Result<ResplitPlan, KeepError>;
```

`AdversaryReport` is the single CI artifact; a test fails if plaintext/exact/
equality targets are non-zero for Castle/Keep with countermeasures enabled.
Each countermeasure ablation is a separate harness run in the same report.

`space_compat_for` is the only gate for the Space-preferred default. The
matrix records the branch commit and check date; CI re-pins it on schedule.
When it returns `None`, `vault init` falls back to public and `doctor` says
why.

`SessionV2` is an extension of the SM-6 session machine with a DPoP-bound
branch. Bearer sessions keep working; DPoP-bound tokens prove possession of a
client-held DPoP key never sent to the PDS.

`S3ReplicaAdapter` mirrors `LocalReplicaAdapter`'s journaled CAS (`swap_cid`)
semantics. Its commit point is a conditional S3 write; cross-process writers
remain unsupported (SM-34).

`plan_resplit` produces only a plan. The commit point is the head/index CAS
migration; old `pkRecovery` is rejected after the commit. Backup-keys research
(`plans/BACKUP-KEYS-RESEARCH.md`) must land before any backup code change
beyond Owner-only manifest + encrypted indexes.

## Shared files and merge order

All three tracks may touch `plans/PHASE-6.md`. Commit narrative-only plan edits
separately; commit a wire or interface change with its plan contract and tests.
No workspace `Cargo.lock` change beyond the S3 client (Track B) and dev-only
fuzz deps.

1. Track A merges 6.A1: harness core + deployment/attacker builders.
2. Track B rebases and merges 6.B1 (Spaces compat matrix refresh) + 6.B5
   backup-keys research doc (no code yet).
3. Track C rebases and merges 6.C1–6.C2: zone docs + leak-assumption docs.
4. Track A merges 6.A2–6.A4: §17.2/17.3/17.4 matrix, fuzz targets, CI wiring.
5. Track B merges 6.B2–6.B4: DPoP session, S3 R-2, re-split ceremony.
6. Track C merges 6.C3–6.C5: runbooks, usability suite, release gate.
7. All tracks re-run the full gates on `main` before the phase is declared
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
- Track B waits on Track A only for harness test fixtures (chaos plans) and
  the Spaces matrix (6.B1).
- Live OAuth/Space/S3 tests are `#[ignore]`; they never run in CI and never
  read credentials from argv, environment, or shell history. The environment
  supplies a path to a protected credential file.
- Fuzz crashes become checked-in regression tests before the fix lands.
- If a Space wire method, OAuth token binding, or exit code changes, update
  `plans/PHASE-6.md`, this split contract, and the affected tests in the same
  commit.
- Update `CONTEXT.md` and `plans/ROADMAP.md` when settled behavior changes,
  and `plans/STATE-MACHINES.md` for SM-31–SM-36 in the same commit as the
  implementation.
