# Context: keytog

`keytog` is a Rust CLI and library for cryptographic personal data management
and sharing on ATProto, modelled on Tognazzini's **Town / Castle (Ramparts) /
Keep** security architecture and harvesting Keybase's best client-side
cryptographic patterns (Per-User Keys, Per-Team/Zone Keys, Box Auditing, and
chunked authenticated containers).

## Roadmap

The [alpha roadmap](plans/archive/ROADMAP.md) is archived with the
[phase 0–6 inventory](plans/archive/README.md). The
[beta planning document](plans/UI-AND-TESTING-ROADMAP-PLANNING.md) and the
[beta roadmap index](plans/ROADMAP.md) define the active roadmap. Completed beta
phases are archived. Remaining work is in three phase plans:

- [Beta live testing remainder](plans/PHASE-7.md) (`#182` Cocoon `at:space/`,
  upstream-blocked; `#103` S3 B2/R2 pending credentials)
- [Beta feature expansion](plans/PHASE-8.md) (`#211`, Tracks `#206`–`#209`,
  parallel split [PHASE-8-SPLIT.md](plans/PHASE-8-SPLIT.md))
- [Beta paired-user validation and release readiness](plans/PHASE-9.md) (`#212`)

Archived beta phases:

- [Beta encryption and permissions](plans/archive/PHASE-BETA-ENCRYPTION.md) (`#176`,
  landed in PR #177)
- [Beta user interfaces](plans/archive/PHASE-BETA-UI.md) (`#184`, Slices 1–2 landed)
- [Beta hardening and verification gate](plans/archive/PHASE-BETA-HARDENING.md) (`#210`,
  parallel split [PHASE-BETA-HARDENING-SPLIT.md](plans/archive/PHASE-BETA-HARDENING-SPLIT.md),
  Tracks `#203`–`#205` — implemented and integrated 2026-12-03, `1291` workspace
  tests + `2/2` Playwright + `6/6` Tauri passing)

Settled Phase B1–B3 planning decisions (2026-12-03): Phase B1 hardening runs to
green on `dev` before Phase B2 parallel tracks cut; verification, advisories,
release feature-graph audits, and nightly fuzzing run on `sulaco`/local while
keeping `.github/workflows/*.yml.disabled` disabled; `beta_content_https` and
`keytog-api` switch to per-chunk binary transfer matching local `tck-frame/v1`
64-chunk (~64 MiB) capacity; and `ExportItemCommand` adds a native Tauri
save-file dialog in `apps/keytog-gui` with explicit destination naming and
atomic `0o600` writes.

The [beta encryption phase](plans/archive/PHASE-BETA-ENCRYPTION.md) tracks implementation.
The core policy models approval, admission, role changes and fencing. The
private local authority store persists permission revisions and fences. The
recovery verifier checks newly issued files and the replacement quorum.
The identity-only OAuth library verifies the DID and approved PDS-to-issuer
route without keeping resource tokens. Verified OAuth enrollment binds a signed device request to the vault and
current revision. The local authority can approve and persist that binding.
Enrollment can resolve the DID from the configured PLC directory or an
approved did:web origin before OAuth. The authority library keeps pending
enrollments in bounded memory and consumes the callback handle once.
The HTTPS handler uses Hyper and Tokio Rustls, already present in the
lockfile, to reuse maintained HTTP parsing and TLS. It sends verified
candidates to the local approval consumer. The beta CLI provisions fresh device
keys and an authority, writes signed requests, and serves the browser
enrollment page with one explicit local account-and-device approval per
process. Beta now seals protected Town, Castle and Keep revisions with fresh
data keys and verifies independent manifest and key-wrap vectors. The local
authority selects active enrolled recipients, including the initial owner's
key. The local content application stages ciphertext in a separate replica,
authorizes delivery against current private state, and commits replacement
manifests and permission changes together. It also persists pending recovery
ceremonies and activates account-independent wrapping and administration in
the same commit as the rekeyed inventory. The beta CLI exposes these local
operations plus `keytog beta matrix`, `keytog beta zone`, and `keytog beta app-serve`.
PR #177 also delivers `beta_restore` (alpha-vault detection and current-reference /
`--new-vault` restore), per-request P-256 signed HTTPS content transport
(`beta_transport`, `beta_content_https`), the shared Rust application boundary
(`crates/keytog-app`), the loopback HTTP/JSON + metadata-only SSE TCP API
(`crates/keytog-api`), the checked-in `tests/fixtures/beta-access/` parity fixture,
the 10-case `plans/ACCESS-RED-TEAM.md` acceptance suite (`crates/keytog-app/tests/integration/red_team.rs`),
and the live `sulaco` Milestone 2 PDS matrix (`crates/keytog-app/tests/live_beta_lab.rs` via
`scripts/lab/network test-beta`, passing all 10 red-team scenarios, source-loss PDS restore,
and zero-plaintext canary scan on 2026-12-02). Live PDS qualification
(`#183` Milestone 1 & 2 complete; `#182` Cocoon `at:space/` tracked upstream) and UI implementation (`#184`) follow.

## Context pointers

- **Terminology and the conceptual model:** read `ONTOLOGY.md` for actors,
  zones, keys, records, formats, and terms that are easy to confuse.
- **Adversarial review, protocol findings, corrected key hierarchy, and D1–D10
  principal decisions:** read `plans/archive/RESEARCH-atproto-keybase.md` before
  changing cryptographic designs, record schemas, or scope.
- **Isolated ATProto lab (2026-11-26, Issue #108):** use
  [the PDS review and lab plan](plans/ATPROTO-TEST-LAB.md) for the Docker
  reference lane, separate Spaces preview, CLI scenarios, and live acceptance
  dependencies. The default application tests continue to run without a live PDS.
- **ATProto Core & Spaces Public Beta spec updates (2026-11-22, Issue #13,
  OD-1–OD-5):** read `plans/archive/RESEARCH-atproto-spaces-updates.md` before
  implementing OAuth/DPoP, `SpacePdsAdapter`, `keytog-core::star`, or
  `verify_repo_car` MST checks.
- **Original input specification (v0.1, with known errata):** read
  `plans/archive/SPEC-atproto-town-castle-keep-v0.1.md` when checking original
  requirements (R1, R2, B1–B5, P1–P6).
- **Phased vertical-slice plan and seams under test:** read `plans/archive/ROADMAP.md`,
  `plans/archive/PHASE-0.md`, and `plans/archive/PHASE-1.md` before scaffolding or writing code.
- **Parallel work split and cross-track interfaces:** read
  `plans/archive/PHASE-1-SPLIT.md` before Phase 1 tracks,
  `plans/archive/PHASE-2-SPLIT.md` before Phase 2 tracks,
  `plans/archive/PHASE-3-SPLIT.md` before Phase 3 tracks,
  `plans/archive/PHASE-4-SPLIT.md` before Phase 4 tracks,
  `plans/archive/PHASE-5-SPLIT.md` before Phase 5 tracks, and
  `plans/archive/PHASE-6-SPLIT.md` before Phase 6 tracks.
- **Phase 2 behavior, wire formats, and acceptance tests:** read
  `plans/archive/PHASE-2.md` before implementing storage, Town signing, or verification.
- **Phase 3 behavior, wire formats, and acceptance tests:** read
  `plans/archive/PHASE-3.md` before implementing Castle state, envelopes, item writes,
  grants, or the Box/Epoch Auditor.
- **Phase 4 behavior, wire formats, and acceptance tests:** read
  `plans/archive/PHASE-4.md` and `plans/archive/REVIEW-2026-11-18-PHASE-4-PLAN.md` before
  implementing Keep genesis/recovery, head/envelopes, the `KIP1` index, the Keep
  Auditor, or crypto-shredding.
- **Phase 5 behavior, wire formats, and acceptance tests:** read
  `plans/archive/PHASE-5.md` and `plans/archive/REVIEW-2026-11-18-PHASE-5-PLAN.md` before
  implementing CAR verification, backup/restore/sync, `SpacePdsAdapter`,
  interprocess locks, or the CLI.
- **Phase 6 behavior, wire formats, and acceptance tests:** read
  `plans/archive/PHASE-6.md` and `plans/archive/REVIEW-2026-11-18-PHASE-6-PLAN.md` before
  implementing the SPEC §17 adversarial harness, fuzz targets, OAuth 2.1/DPoP,
  `S3ReplicaAdapter`, `pk_recovery` re-split, `SpaceCompatStatus`, or the
  production-readiness release gate.
- **User mistake model and UX guardrails:** read `plans/USER-MISTAKES.md`
  before designing CLI commands, onboarding, destructive flows, recovery,
  backup/restore, or Space-versus-public choices.
- **Implicit state machines and commit points:** read `plans/STATE-MACHINES.md`
  (the living `SM-*` registry) before changing storage batch commits, Castle
  head verification, Town manifest/head updates, session handling, journals, or
  checkpoints. Use the `state-machine-review` skill for phase planning, stateful
  diff review, and security reviews. The 2026-11-07 rationale is in
  `plans/archive/REVIEW-2026-11-07-STATE-MACHINES.md`.
- **Rust code-quality backlog (`rust-skills` review, 2026-11-04):** read
  `plans/archive/REVIEW-2026-11-04-RUST-SKILLS.md` before changing public APIs,
  container arithmetic, or error constructors.
- **Upstream defects found in dependencies (not filed):** read
  `plans/UPSTREAM-ISSUES.md` before reporting or working around one.
- **External comparison (`pfrazee/nbd`, reviewed 2026-12-02):** read
  `plans/RESEARCH-pfrazee-nbd.md` for the comparison against `pfrazee/nbd`
  (pinned at `1427b4b`), what was adapted (`SM-49`), and the evolution tracking
  checklist.
- **Cryptography project survey & X-Wing interop review (2026-12-03):** read
  `plans/RESEARCH-crypto-projects.md` and `plans/RESEARCH-xwing-encryption.md`
  for the 24-project benchmark, hardening gates, non-expert UI patterns,
  draft `-05` Appendix A.5 pinning, and Phase B1–B3 plan inputs.
- **Workspace guardrails & agent skills (`laravel/rust-framework`, `#190`):**
  `[workspace.lints.clippy]` enables `cast_lossless`, `cloned_instead_of_copied`,
  `format_collect`, `format_push_string`, `inefficient_to_string`,
  `missing_errors_doc`, `missing_panics_doc`, `return_self_not_must_use`, and
  `unnecessary_wraps`; `[profile.dev]` uses `debug = "line-tables-only"` with
  `debug = false` on `[profile.dev.build-override]` and dependencies
  (mirrored in `apps/keytog-gui/Cargo.toml`), `just msrv` writes to isolated
  `target/msrv`, `just clean-workspace` / `just clean-msrv` prune local
  artifacts, and CI sets `CARGO_INCREMENTAL: 0`. Offline integration tests are
  consolidated into one `tests/integration/main.rs` harness per crate (73 -> 11
  integration test binaries; `live_*.rs` and `future_depth.rs` remain standalone),
  and `just sweep` / `just sweep-dry` prune stale artifacts via `cargo-sweep`.
  `AppError` and `ApiError` are `#[must_use]`;
  `AppSession`, `AppApiServer`, and `RedactedPlaintextBase64`
  (`#[serde(transparent)]`) redact secrets/plaintext in `Debug`; `keytog-api`
  and `beta_content_https` centralize `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, and `Cache-Control: no-store` headers;
  `crates/keytog-api/tests/integration/secrecy_and_policy.rs` and
  `crates/keytog-api/tests/future_depth.rs` (`#![recursion_limit = "64"]`)
  enforce canary secrecy, non-test `.unwrap()`/`.expect("/unsafe` bans, and
  async future depth in CI. Focused skills live in
  `.agents/skills/keytog-crypto-wire/`, `.agents/skills/keytog-beta-api/`, and
  `.agents/skills/keytog-live-lab/`.

## Status

- Phase 0 and Phase 1 complete (2026-11-03). The workspace, KAT harness,
  `tck-frame/v1` container, nonce generator, and adversary inspector pass
  `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
  `cargo test` (122 tests), and `cargo check`. Post-review fixes (2026-11-03) are
  in place: uniform nonces, MPEG-TS sniff check, key-verified Shamir `combine`,
  data-model attestation hashing, `$bytes` decoding, and OS-entropy failures
  returned as errors. The 2026-11-04 review fixes are also in place: the Shamir
  split polynomial is zeroized, share v1 bytes are pinned, the caller-RNG nonce
  helper is crate-private, `ObjectHeader` redacts the exact length, declared
  MIME labels are reported, and the plan's Shamir/timing/MIME/AAD claims are
  corrected. The 2026-11-05 pass-2 fixes are also in place: shares are written in
  place, context IDs are typed, container invariants are explicit, constructors
  use `TryFrom`, the data model borrows its input and enforces JavaScript-safe
  integers, fixed-size outputs use arrays, and CI adds advisory and doc gates.
  `p256` 0.14 removes the vulnerable `crypto-bigint` 0.5 line (RUSTSEC-2026-0387).
- Phase 2 complete (2026-11-06). `keytog-atproto` provides the async
  `StorageAdapter` seam, `MemoryAdapter`, `LocalReplicaAdapter` with journaled
  batches and `LocalRecordArchiveV1`, `HostilePdsAdapter` with the six Town
  mutations, `PublicPdsAdapter` over reqwest/rustls with app-password sessions,
  bounded responses, refresh-on-401, and `export_repo`, plus the blocking
  MIME/reseal gate. `keytog-core::town` provides canonical record/content CIDs,
  P-256 `did:key`, zeroizing TAK/Publisher keys, TAK-signed manifests and
  delegations, Publisher-signed entries and `TownHead`, the incremental
  verifier, and TAK-signed anchors. `FileAnchorPublisher` is the local
  newline-delimited anchor log; `TownRepository` owns initialize, manifest
  revision, atomic append, and paginated load. `plans/archive/PHASE-2.md` and
  `plans/archive/PHASE-2-SPLIT.md` record the slices and the execution base (`1ee12c9`).
  Phase 2 completed with 243 tests plus one ignored live-PDS test; the current
  workspace suite is 401 passed plus one ignored live-PDS test after Phase 3.
  All Phase 2 gates pass, including MSRV 1.90 and `cargo deny check`.
- Phase 2 post-completion hardening (2026-11-06): PDS uploads verify that the
  returned blob CID equals the local raw CID; the XRPC client enforces
  configurable connect/request timeouts (10 s / 60 s defaults); error messages
  redact known tokens, strip control characters, and are length-bounded;
  `MemoryAdapter::get_blob` accepts raw blob CIDs; `TownRepository::update_manifest`
  verifies the current manifest/head before use; `TownRepository::append` verifies
  the new entry and head signatures; and the anchor log opens with `O_NOFOLLOW`
  and caps reads. `SECURITY.md` records the pre-alpha status, threat model, and
  known limitations.
- Phase 3 complete (2026-11-08) in `plans/archive/PHASE-3.md` and
  `plans/archive/PHASE-3-SPLIT.md`: TAK-signed Castle head with bounded member/device
  history, member PUK chain, signed backward `castleEpochLink` records for full
  whole-Castle history, and `cenvelope` epoch rotation. Device revocation rotates
  both the member PUK and Castle epoch. Member-only `grant` mouseholes,
  verify-before-open sender authentication, strict local head continuity,
  encrypted per-object metadata, and fixed upload-attempt cadence with jitter
  complete the phase. Implementation started 2026-11-07: 3.A1–3.A3
  (shared primitives, `BlobRef` move, the TAK-signed Castle head, and
  cenvelope/deviceEnvelope/PUK-rotation/epoch-link records with
  verify-before-open chains) are in place; 3.A4 adds `citem`, `grant`, the
  `CKP1` encrypted header, object-DEK wrapping, and blob validation; 3.A5 adds
  rotation/revocation plans, checkpoint comparison, and the auditor; 3.A6 adds
  cadence, jitter, and minimum-bucket padding; 3.A7 adds Castle vectors and
  gate-chain tests, completing Track A; Track B 3.B1 (fixed-attempt object
  gate), 3.B2 (Castle head checkpoint), 3.B3 (hostile Castle mutations), and
  3.B4 (Castle repository with `CheckedCastleState`), 3.B5 (object and grant
  path), and 3.B6 (session executor and integration) are in place.
- State-machine review fixes (2026-11-08): SM-1 through SM-7 and SM-10 are
  fixed, including a `VerifiedCastleHead` typestate, Town writer cursor and
  store-revision CAS, PDS session states, and anchor partial-line repair.
  SM-7/SM-8 cross-process locks landed in Phase 5 (`FileLock` on
  `<root>/.keytog-lock` and `<path>.lock`); full SM-25 failure injection and
  read-only views remain. SM-16 is
  encoded: the Castle repository head-pins item/grant writes, audits before
  `update_head`, and the checkpoint verifies the TAK and repairs torn lines.
  `plans/STATE-MACHINES.md` is the registry.
- Phase 2/3 review fixes (2026-11-17, `037da41`): all pre-Phase-4 findings in
  `plans/archive/REVIEW-2026-11-08-PHASE-2-3.md` are closed. Manifest revisions require
  `+1`; transient PDS refresh failures stay retryable; `EpochKey` is bound to its
  epoch; item/grant writes re-check the head CID and CAS commit; the checkpoint
  verifies the TAK and repairs torn lines; `VerifiedCastleHead` binds the TAK
  pin; active members require an active device; rotation rejects all-zero key
  material; the session counts observed uploads. The next work is Phase 4
  (Keep).
- Phase 4 complete (2026-11-19). `keytog-core::keep` provides `KeepTrustPin`
  with the pinned principal device key, `KeepHead`/`VerifiedKeepHead` with
  prior-head active-signer transitions, `KeepGenesis` + 3-of-5 Shamir recovery,
  `kenvelope`/`keepEpochLink` with verify-before-unwrap chains, `kitem` with
  the `KBP1` header, the singleton `KIP1` index, the Keep Auditor, the fixed
  cadence planner, and the terminal `KeepShredPlan`. `keytog-atproto` provides
  `FileKeepHeadStore`/`FileKeepIndexStore` with full-line replay and torn-byte
  repair, hostile Keep mutations, `KeepRepository` (`initialize`, `load_state`,
  `update_head`, `append_item`, `replace_item`, `put_index`, `rebuild_index`,
  `list_objects`, `load_object`, `shred`), and the fixed-cadence
  `KeepSessionExecutor`. The SPEC §17.2 truth table is in
  `crates/keytog-core/tests/keep_gates.rs` (rows 1–6, 8) and row 7's offline
  local-replica path in `crates/keytog-atproto/tests/keep_repo.rs`. Keep
  Lexicon declarations are under `lexicons/dev/keytog/` (not published). The
  workspace suite is 504 passed plus two ignored live-PDS tests; all gates
  pass, including MSRV 1.90 and `cargo deny check`. Phase 4 interface
  clarifications are recorded in `plans/archive/PHASE-4.md` and `plans/archive/PHASE-4-SPLIT.md`.
- Phase 5 implementation (2026-11-23; landed before the Phase 6 merge, with
  live-profile drills still open): `keytog-core::car`
  verifies v3 commits and strict MSTs against an independently supplied
  `#atproto` key (`0x1200` only; `0xe7` fails closed on RUSTSEC-2026-0387);
  `keytog-core::star` verifies STAR, BLAKE3-XOF LtHash, P-256 HPKE Secret
  Export, and RFC 9421 MAC/credential signatures; `keytog-core::backup`
  defines the 15-collection inventory and redacted reports. `FileLock` closes
  SM-7/SM-8/SM-22 with owner-only advisory locks acquired before recovery or
  repair. `backup_vault`/`restore_vault`/`sync_replica` capture one source
  view, require empty destinations, stage blobs before records, verify every
  destination CID, run zone verifiers with disposable checkpoint state, and
  compare independent sample digests; sync refuses conflicting rewrites and
  terminal Keep shapes. `keytog-cli` exposes the full command tree, frozen
  exit codes `0`–`9`, owner-only vault/signer/authority/share files, `vault init`,
  checkpoints, Town/Castle/Keep CRUD (principal-device scope), backup, restore,
  restore drill, and sync. OAuth 2.1 + DPoP (`SessionV2`) and
  `SpacePdsAdapter` provide the 2026-11-12 Space lifecycle, members, record,
  blob, credential, and raw-export surfaces; `export_repo_verified` feeds raw
  STAR bytes and MAC headers to `keytog-core::star`. Public PDS CAR key
  extraction requires an independently resolved repository DID and matches it
  against the DID document ID, the qualified method ID when present, and the
  method controller. See `plans/archive/PHASE-5.md` for
  the remaining hardening and live-profile work.
- Space KEM extraction requires the independently authenticated author DID.
  The DID document ID, qualified KEM method ID, and method controller must
  bind the key to that author. Space record gets and lists verify values
  against their reported CIDs. Individual creates and puts check the write
  acknowledgement against the intended value CID, including comparison
  against the verified readback for singleton or swap-guarded puts.
- OAuth nonce retry uses the parser-only `http-auth` crate for structured
  `WWW-Authenticate` challenges. The dependency avoids maintaining a parser
  for quoted parameters and multiple challenges.
- Phase 6 implemented (2026-11-26) from the `e8c6834` execution base. Six
  track branches merged in order: `opencode-phase-6-harness` (6.A1–6.A2),
  `opencode-phase-6-space` (6.B1, 6.B2, 6.B5), `opencode-phase-6-resplit`
  (6.B4), `opencode-phase-6-fuzz` (6.A3–6.A4), `opencode-phase-6-s3` (6.B3),
  and `opencode-phase-6-docs` (6.C1–6.C3, 6.C5); the integration branch adds
  6.C4 and the final reconciliation. The workspace suite is 927 passed plus 3
  ignored live-profile tests. The adversarial harness, fuzz-corpus replay,
  OAuth 2.1/DPoP hardening, `S3ReplicaAdapter`, `pk_recovery` re-split with
  `supersededPkRecovery`, the Space-preferred default, the seven-task usability
  suite, and the release gate are in place. Residual live-profile and follow-up
  work is tracked by issues #101–#105 (Space host allowlist, OAuth
  issuer binding, live S3 probe, full-vault S3 batch cap, and full PDS CAR
  harness fidelity). The bounded production token
  response parser and malformed-token corpus replay address issue #106. The
  `dev.keytog.*` namespace remains a hard-blocked placeholder: writes require
  `--allow-placeholder-namespace` at `vault init`, warn on every write, and
  release tags stay blocked while the constant is compiled in.
- Durable P1–P8 publication outbox (`SM-49`, 2026-12-02, adapted from
  `pfrazee/nbd` — see `plans/RESEARCH-pfrazee-nbd.md`): `keytog-core::publication`
  provides the pure P1–P8 state machine (`PublicationRecord`,
  `PreparedPublication`, `EvidenceItem`, `AuthorizationSnapshot`) with
  invariant and monotonic-successor checks; `keytog-atproto::publication_outbox`
  provides `PublicationOutboxStore` (`MemoryPublicationOutbox`,
  `FilePublicationOutbox` over `FileLock` + `append_log`) and
  `PublicationExecutor`; `CastleRepository::prepare_grant_publication` and
  `CastleGrantAuthorizationEvaluator` wire Castle mousehole grants through the
  outbox.
- Phase 5 transfer publication (#51): backup, restore, and sync pin the
  destination revision before preflight and use it for the guarded record
  batch. Generic transfers require an atomic conditional batch. Memory,
  local replicas, Public PDS via `swapCommit`, and S3 under its per-prefix
  lease plus journal claim provide it. A Space destination fails closed on this
  path because its write endpoint has no atomic revision guard.
- Phase 5 CAR pruned-tree invariant (#90): the MST walker accepts an empty
  non-root node only when it carries a left child link to the next lower layer;
  such intermediate nodes preserve hash-derived levels after pruning. An empty
  non-root leaf is rejected, and an empty root with a child is rejected while
  the empty-repository root leaf remains valid. Strict global key order,
  canonical prefixes, layer checks, cycle/diamond detection, and record
  validation are unchanged. Tests use a fixed P-256 key and a hand-encoded
  reference graph with an empty intermediate node; the commit CID is pinned.
  Residual: malformed provider-specific tree shapes remain fail-closed rather
  than repaired.
- Phase 6 S3 transfer batch chunking (#104): `StorageAdapter` exposes
  optional `max_batch_writes`/`max_batch_bytes` capabilities; `MemoryAdapter`
  and local replicas leave them unbounded, while S3 reports its configured
  `max_batch_writes` and `max_json_bytes`. Restore and sync preflight the
  exact write set, reject an individual write above the byte cap before
  staging blobs, and publish bounded chunks through a destination fence that
  advances to the new revision after each successful atomic chunk. Rule B1 and
  post-publish readback are unchanged. Sync is idempotently resumable after a
  mid-chunk failure; a failed restore leaves prior chunks visible unless the
  CLI's #58 staging generation is discarded. Residual: chunk publication is
  not one whole-vault CAS, S3 journal pre-images can make a replacement chunk
  larger than the serialized write estimate, and S3's single-writer lease is
  required throughout a multi-chunk transfer.
- Phase 6 S3 lease and fencing (#107): `S3ReplicaAdapter` writes a bounded
  `lease.json` before any journal claim. The default policy is a 30-second TTL
  and 5-second maximum skew, with an injectable clock for deterministic tests;
  a lease is active until `expiresAt + max_skew`. An active lease makes
  `open()` return `Conflict` without touching the journal or records. An absent
  or expired lease is taken over with a fencing token strictly above both the
  previous lease and `replica.json`, and the token is persisted in
  `replica.json` so its ETag changes. Long batches refresh by conditional
  `If-Match`; a failed refresh aborts before the next record write and leaves
  the journal for recovery. Commit, rollback, and recovery revalidate the
  owner/token, and recovery rewrites the journal under the takeover token before
  deleting it conditionally. A stale writer therefore cannot commit, roll back,
  or delete a newer owner's journal. Legacy replica and journal JSON without
  lease fields remains readable. Residual risk: S3 has no cross-object
  transaction, so a non-cooperating process can still race a check-then-write
  window; live-provider behavior remains gated by #103 (`crates/keytog-atproto/tests/live_s3.rs` + `scripts/lab/test-s3` passed live against RustFS on `sulaco` 2026-12-02; see `plans/S3-LIVE-COMPATIBILITY.md`).
- Phase 5 sync replacement continuity (#54): `sync_replica` loads and verifies
  both Castle and Keep heads and binds each `ReplacePolicy` zone to the source
  and destination head CIDs. Zone-head advancement requires the source head to
  be the direct verified successor of the destination head; identical heads
  allow only same-object/epoch item reseals with a nondecreasing sender
  sequence. Equivocal same-sequence heads, sequence gaps, and independent
  branches return conflict for replacements, while missing records remain
  additive. Head CID checks bind the mutable zone-head singleton writes to the
  continuity decision. The current transfer context carries one Keep recovery
  pin and no head chain, so a Keep re-split that changes the recovery key is
  treated as independent and cannot authorize replacements.
- Phase 5 source snapshots (#55): backup, restore, sync, and read-only
  backup checks pin the source revision before inventory and recheck it
  through zone-verifier and blob reads. Transfers retain the captured records
  and exact CID- and size-verified ciphertext in one unnamed temporary file
  before destination staging. The existing locked `tempfile` crate provides
  owner-only scratch storage with automatic handle cleanup and avoids holding
  the full blob set in memory. Revision fencing assumes the adapter reports
  changes accurately.
- Phase 5 no-op sync comparison (#52): `sync --noop` captures both replicas
  through `plan_backup`, compares the record and referenced-blob inventories
  symmetrically, and returns `conflict` (exit `5`) on any source-only,
  destination-only, or differing-CID entry before the destination is opened
  for writes. Local replicas are read through
  `LocalReplicaAdapter::open_read_only`, which creates, repairs, and locks
  nothing and refuses mutating adapter calls. Its revision is a constant
  sentinel, so the comparison is a point-in-time read and does not fence out a
  concurrent writer.
- Phase 5 local journal durability (#79): a local replica batch writes its
  rollback journal, applies creates/puts/deletes, fsyncs every collection
  directory whose unlink it records (once per directory), and only then
  durably removes the journal. Recovery repeats the rollback and directory
  flushes before retirement. A directory flush failure propagates and keeps the
  journal for the next open; unsupported directory fsync is no longer
  suppressed. A crash before journal removal therefore converges to the
  journal's pre-batch state, and a crash after removal finds the deletions
  already durable.
- Phase 5 transfer budgets and inventory (#63): `capture_view` tracks the
  encoded bytes of every retained record value and checks the sum with the
  encoded manifest against `BackupLimits::max_record_bytes_total` before
  retaining each record and again after encoding the manifest. That memory cap
  defaults to 256 MiB and is distinct from the full-backup
  `BackupLimits::max_total_bytes` cap, which continues to bound records,
  manifest, and distinct blob sizes together. Over-budget inventories fail with
  `ResourceLimit`; the core API reports `RecordBytesTotalTooLarge` separately
  from `TotalTooLarge`. Sync builds one destination inventory index with a
  single list pass per collection instead of fetching every source record path,
  and readback uses distinct CID maps so each blob is read at most once per
  pass. CLI manifest/evidence reads use bounded descriptor reads
  (`take(limit + 1)`) before parsing. Residual: the source view remains
  in-memory up to the configured memory cap (default 256 MiB; adapter limits
  may be lower), while the aggregate backup cap still permits a 1 TiB transfer
  when blobs dominate; the memory cap counts DRISL bytes, not the allocator
  overhead of retained `serde_json::Value` trees; sync write/readback copies can
  hold a small constant multiple of the affected values; decode/verification
  scratch is not counted.
- Phase 5 private-zone verify coverage (#75): `keep verify` decrypts every
  object named by the encrypted index and fails on a missing `kitem`, missing
  or altered blob, authentication failure, or indexed object-ID mismatch.
  `castle verify` enumerates every `citem`, verifies each grant and its item
  linkage, checks every referenced blob, decrypts whole-Castle items and
  recipient-only items granted to the caller, and structurally verifies
  recipient-only items for other members without decrypting them. Reports keep
  the head/envelope/epoch-link/rollback fields and add item, answered-object,
  and opened-object counts. Residual: recipient-only items for other members
  are not decrypted, so verification proves signed inventory, blob integrity,
  and grant linkage rather than recipient confidentiality; verification reads
  all referenced blobs.
- Phase 5 temporary checkpoint ownership (#80): restore sample and checkpoint
  seeding stores live in an owner-only random
  `.keytog-tmp-<operation>-<nonce>` directory under the system temporary
  directory. An owner-only marker binds the operation, vault ID, and nonce.
  Checkpoint and lock files stay inside that directory and are removed only
  after the stores close. Cleanup removes only a marker-matched directory,
  never follows symlinks, and leaves unmarked or foreign temporary paths
  untouched. A crashed operation leaves a marked directory that a future run
  with the same operation and vault may remove. Residual: cleanup cannot
  distinguish a concurrent same-operation same-vault process from a crashed
  one, and it assumes the system temporary directory itself is trusted.
- Phase 5 transfer blob lifecycle (#53): restore and sync verify only the
  `uploadBlob` response metadata (raw CID, exact size, generic MIME) before
  record association; they do not download a blob while it is still in
  temporary PDS storage. Associated records are published next, and the
  existing #64 post-publish readback is the first point where every associated
  blob must be downloadable. Missing-destination detection uses
  `StorageError::is_blob_not_found`, covering `NotFound`, `BlobNotFound`, and
  the documented XRPC `BlobNotFound`/`RepoNotFound`/`NotFound` codes; other
  XRPC errors still fail. `PublicPdsAdapter` and `SpacePdsAdapter` normalize
  those `getBlob` responses to the typed missing case. A blob that remains
  hidden after association fails the post-publish readback. Residual: a remote
  PDS may expose a just-associated blob with eventual delay, and servers may
  use additional provider-specific not-found codes; those still fail closed.
- Phase 5 transfer readback (#64): restore, backup destination verification,
  and `verify_restored_vault` pin a fresh destination revision, require the
  exact manifest record/blob inventory, read every referenced blob one at a
  time while checking its size and recomputed raw CID, then re-check the
  revision after all zone/sample reads. Sync tracks the exact records it wrote
  plus every blob associated with those records (including reused blobs) and
  reads them back under a fresh revision before reporting counts. Residual
  limits: readback doubles destination blob reads on restore, a change outside
  the pinned window is not observable unless the adapter's revision moves, and
  a destination that consistently returns altered bytes with a matching
  revision is indistinguishable from an honest one.
- Spaces Public Beta compatibility (#110, #101): Space references and
  `RecordRoute::Space` record URIs now use the finalized `@atproto/pds@0.6.1`
  `at:space/{spaceDid}/{spaceType}/{skey}[/{repoDid}/{collection}/{rkey}]`
  syntax across `keytog-core::star`, `SpacePdsAdapter`, `RecordRoute`,
  `keytog-cli`, the `fe4a2fe4` STAR vector, and the `valid_mac_with_record.star`
  fuzz seed (#110; live `KEYTOG_LAB_STAR_TEST` replay on `sulaco` passed 2026-12-02). The compatibility matrix is re-pinned to `@atproto/pds@0.6.1`
  (`fe4a2fe4`, checked `2026-12-02`, `SPACE_TOKEN_LIFETIME_SECONDS = 600`, plus
  the 4 `com.atproto.space.*` notification methods), and the static
  `SPACE_PUBLIC_BETA_HOSTS` list is replaced by origin validation
  (`space_origin_unsupported_reason`, with `allow_private_ca` opt-in for lab
  TLDs) plus runtime capability verification (`SpacesMigrationHealth`,
  `SpaceCapabilities`, `probe_space_capabilities`) requiring both
  `#atproto_kem` and `/xrpc/_health` `spacesMigration`, while keeping retired
  alpha hosts blocked and `StaleMatrix` fail-closed (#101).
- Phase 5 placement-aware record routes and transfer identity (#62):
  `StorageAdapter` exposes `Placement` (`Local`, `Public`, `Space`) and a
  validated `RecordRoute` that builds and parses public
  `at://{repoDid}/{collection}/{rkey}` and Space-qualified
  `at:space/{spaceDid}/{spaceType}/{skey}/{repoDid}/{collection}/{rkey}`
  paths (migrated from `at://{spaceDid}/space/...` in #110). Default trait methods route through the adapter; `capture_view`,
  destination indexing, Town/Castle/Keep loaders, the local archive importer,
  and public PDS responses use the route instead of a repository-prefix check.
  Backup, restore, sync, and verification require a non-missing repository DID,
  vault ID, and placement before any read/write, require the route repository
  to match the pin, and refuse any Space endpoint with `config` before staging
  because generic Space transfer is not implemented. `MemoryAdapter` can bind a
  vault ID and Space route for tests; `PublicPdsAdapter` has an explicit
  `with_vault_id` binding. The public `parse_at_uri` helper remains for tests
  and route-less adapters. Residual: Space source/destination transfers remain
  disabled until route-aware capture, Space destination commit semantics, and
  cross-placement policy are implemented; a public PDS endpoint without
  `with_vault_id` is rejected before transfer.
- Phase 5 CLI placement and auth (#96): zone data operations (Town, Castle,
  Keep, backup/restore/sync, and checkpoints) always use the local
  `replicaPath` recorded in the vault config. `vault init --storage
  public|space` records intended ATProto placement metadata for
  `doctor`/`status` and Space planning; it does not select a PDS-backed
  zone-data backend. Space management is the only PDS-backed CLI path and uses
  the OAuth/DPoP protected inputs plus an explicit `--space-authority`, with a
  local `space.lock` under the replica path. The CLI no longer exposes
  `--app-password-file`; `PublicPdsAdapter` and `PdsAuth::AppPassword` remain
  library/test seams for a future zone-data backend. Residual: a vault may
  record `storage: "space"` while zone data still lives locally, and Space
  management does not move zone records into the Space.
- Phase 5 private lab CA trust (#109): `CaTrust` loads one or more PEM CA
  certificates from a protected owner-only file (regular, non-symlink,
  effective-user owned, no group/world bits, 1 MiB cap) and adds them to
  reqwest's root store without replacing the built-in WebPKI roots. The same
  trust object is applied to `PublicPdsAdapter`/`PdsConfig`, OAuth metadata,
  PAR/token and DPoP session clients, and `SpacePdsAdapter` owner/authority/
  credential clients through `with_ca_trust` builders. The global `--ca-file`
  loads and validates the bundle before command dispatch. Hostname, expiry, and
  chain validation stay enabled; there is no `danger_accept_invalid_certs`,
  process-global trust override, or revocation check. Real-TLS tests use
  in-memory `rcgen` certificates and a local `tokio-rustls` server; these are
  test-only dependencies (`rcgen`, `rustls-pemfile`, `tokio-rustls`), not
  production dependencies. Residual: adding a private CA broadens trust for
  every endpoint dialed by that client; the lab must use a CA-signed host
  certificate and should keep the CA file separate from the vault and signer.
- Phase 5 read-only dry runs (#47): dry-run dispatch opens the local replica,
  anchor log, Castle head, Keep head, and Keep index through read-only
  constructors. Those constructors never create, repair, chmod, lock, or append;
  a missing log reads as empty and a symlink or non-file fails. A read-only load
  may observe a newer verified head without advancing the checkpoint.
  Castle/Keep reads verify the object and destination but write no plaintext or
  output and report `dryRun: true`; keyring and `--dek-out` destinations are
  preflighted only. `backup create --dry-run` checks the destination, manifest,
  and evidence targets; restore/drill dry runs verify the source inventory,
  Keep chain, evidence binding, decrypted samples, and empty destination; `sync
  --dry-run` compares both replicas read-only and reports planned counts and
  conflicts. `doctor` and `status` also read through the read-only views. Space
  member and policy validation runs before the dry-run return, and a dry run
  does not write the OAuth session store. Residual: Space dry runs still make
  read-only PDS requests and may rotate OAuth tokens server-side, and read-only
  loads do not fence concurrent local writers, so they observe a point-in-time
  view.
- Phase 5 restore-drill isolation (#60): `restore drill` opens
  `VaultSession::open_drill`, which reads the recovery config pins plus the
  protected signer and authority, but never opens, creates, or advances the
  configured replica, anchor, Castle head, Keep head, or Keep index paths. The
  shared restore path still needs store-shaped handles, so those live in an
  owner-only marked temporary directory owned by the session and removed on
  drop. The isolation test moves the original vault, replica, checkpoints, and
  health sidecar offline, then runs the drill as a subprocess against a
  recovery workspace whose config still names the original paths and which
  contains only copied signer/authority files, the backup generation, manifest,
  and evidence. It asserts success, Castle and Keep sampled decryptions,
  generation equivalence, every manifest record/blob in the destination,
  drill health written only beside the recovery config, and byte-identical
  originals after they are moved back. Residual: the temporary replica and
  checkpoint stores are written under the system temporary directory during the
  drill, the test is same-host and same-user rather than a separate machine, and
  the backup replica, manifest, and evidence must remain reachable.
- Phase 5 generation staging (#58): `backup create` and `restore` build the
  generation in an owner-only random sibling `.keytog-staging-<nonce>` carrying
  an owner-only `.keytog-staging.json` marker with the operation, vault ID,
  canonical target, and nonce. Records, blobs, manifest bytes, and evidence are
  validated, then every staged directory is fsynced bottom-up (children before
  parents, root last) before one atomic directory rename activates the
  generation. A parent-scoped `.keytog-generation.lock` serializes generation
  changes. Dry-run backup uses the same read-only destination preflight but
  takes no lock and creates nothing. Failure removes only marker-matched staging; an unclaimed staging
  path blocks activation with `conflict`. An existing final generation is
  accepted only when it verifies against the intended manifest; missing
  manifest/evidence files are then republished idempotently without rewriting
  records. Restore seeds the Keep head/index checkpoints only after activation.
  Residual windows: external metadata publication and checkpoint seeding occur
  after the directory rename, so a crash can leave a complete generation with
  missing metadata or missing local checkpoints; a retry repairs metadata and
  checkpoint prefixes, but restore reports reduced sample evidence on that
  retry path.
- Phase 5 signed Keep head history (#57): backup manifests carry an optional,
  bounded `keepHeadChain` of complete signed Keep heads whose tip CID equals
  the manifest `keepHead` record. The chain is not a trust root: every entry is
  replayed from a principal-signed baseline under the caller's `KeepTrustPin`,
  checking successor/re-split signatures, sequence, `prev`, epoch and
  recovery-key transitions, and retained device history. Restore and backup
  verification use the carried chain for Keep state and sample decryption
  instead of an empty local checkpoint, so a later-enrolled signer survives
  machine loss. After a successful CLI restore, the verified chain seeds a
  fresh `FileKeepHeadStore` (and index checkpoint); a non-empty store must be an
  exact prefix, and a divergent chain fails closed. Signed history proves
  authorization, not freshness: a manifest cannot prove it is the newest
  generation.
- Phase 5 recovery-only Keep access (#71): `keep recover --keyring-out` opens a
  signer-free recovery session that loads the vault pins, local replica, and
  Keep head/index checkpoints and fully verifies the retained head chain,
  index, envelopes, epoch links, and audit. Quorum shares plus the current
  recovery envelope reconstruct every epoch; the result is written to an
  owner-only, no-clobber keyring file bound to `vaultId`, `headSeq`, and
  `headCid`. `keep read --keyring-file` validates the vault, exact verified
  head, and contiguous `1..=head.epoch` coverage before decrypting with the
  head-epoch key and signed links. Recovered keyrings are read-only: the flag
  exists only on `keep read`, and mutating Keep commands reject it. No key
  material is written to stdout or stderr.
- Phase 5 backup evidence (#59): `backup create --evidence` writes evidence
  format v2 with `vaultId`, `manifestCid`, and per-sample HMAC-SHA-256 values
  instead of plaintext SHA-256 digests. The evidence key is
  HKDF-SHA-256(TAK seed, info `keytog/evidence/v1`) from the vetted `hkdf`
  crate (already in the tree through `hpke`); the seed is read from the offline
  authority file on demand and the derived key is held in `Zeroizing`. Each
  HMAC binds the domain, vault ID, manifest CID, zone, rkey, and
  SHA-256(content), so a sample cannot be replayed across generations or
  vaults. Restore validates HMACs in constant time; v1 evidence is rejected.
  Raw SHA-256 sample mode remains only for unit tests.
- Phase 5 trusted zone inventory (#56): `PinnedSource::verify` requires each
  zone either to be absent from both the caller's pins and the source or to be
  present in both. A zone head without its pin is `StorageError::Config`; an
  enrolled pin without its head is `StorageError::NotFound`. Once any pin is
  supplied, zone-dependent records without their head are `NotFound`; a
  pinless, headless transfer is an unverified structural copy and cannot claim
  zone trust. Castle preflight signature-verifies every `citem` and links every
  `grant` to a matching item (`NotFound` when absent); Keep preflight verifies
  every `kitem`. Headless destinations still probe as `Ok(None)` so sync can
  populate an empty replica. The gates live in
  `crates/keytog-atproto/tests/backup_restore.rs`.
- Phase 5 Space target binding (#81): every Space command with an explicit
  `--space-ref` requires the exact `at://{spaceDid}/space/{spaceType}/{skey}`
  shape, the selected zone's Space type, and the vault's Space authority
  (`spaceDid`, or the repository DID when unset). `space create` validates the
  reference, type, key, and initial members before creating anything; a
  personalspace rejects a member list, and a memberspace reports the created
  reference plus the delete command if initial member publication fails after
  creation.
- Phase 5 Space endpoint separation and credential reads (#94): `SpaceConfig`
  requires an explicit, validated `space_authority_url` in addition to the
  owner PDS. The authority is the only origin used for `authorizeSpaceSync`;
  `getDelegationToken`, `getRecord`, `listRecords`, `getBlob`, `getRepo`, and
  `exportSpaceMeta` stay on the owner PDS per their Lexicons. The authority
  exchange is a plain JSON POST and never carries the owner PDS access token.
  Credential-authenticated reads now cover `getRecord`, `listRecords`, and
  `getBlob` as well as the exports, with DPoP fallback when no credential is
  installed. `BlobNotFound` maps to `NotFound`; record/list CIDs and blob raw
  CIDs are still verified. Credential `iss == space_did`, `sub == space_ref`,
  `cnf.kid == credentialKey`, and future `exp` remain mandatory. The explicit
  authority is an operator trust input; the adapter verifies those claims but
  does not verify the Space host's JWT signature.
- Phase 5 Space per-request MAC context (#86): `export_repo` takes an
  independently resolved author `#atproto_kem` key, derives one
  `SpaceMacContext` (ephemeral P-256 `did:key` plus a zeroizing HPKE-exported
  secret), and sends the exact `Accept-Signature` request for the
  `atproto-space-commit` profile. The context is bound to the repository DID,
  Space ref, and commit profile and redacts its secret from `Debug`.
  `export_repo_verified` takes that context instead of a caller-supplied
  secret, accepts a missing optional response `keyid`, and fails
  `InvalidSpaceMac` when a present `keyid` differs. Core adds keyed wrappers
  without changing the existing STAR, LtHash, header, or MAC bindings.
- Phase 5 secret buffer hygiene (#67): signer and authority seed fields are
  `Zeroizing<String>` (serde-enabled); generation arrays and serialized signer,
  authority, or share JSON are zeroized on drop; base64 decode/encode buffers
  for signer/authority seeds, Castle object DEKs, DPoP seeds, and recovery
  shares are zeroizing. Signer and authority `Debug` remain redacted.
- Phase 5 protected reads (#78): owner-only reads open with
  `O_NOFOLLOW | O_NONBLOCK`, then validate the descriptor as a regular file
  owned by the effective user with no group/world mode bits before any read.
  Reads are capped by `Read::take(limit + 1)` and return `resource-limit` when
  oversize. Caps are 64 KiB for the vault, 16 KiB for the signer and authority
  file, 4 KiB for
  secret text and recovery shares, and 64 MiB for backup manifests and 1 MiB
  for sample evidence. Explicitly named private Castle/Keep payloads use the same
  descriptor checks; public payloads keep their regular-file contract. FIFOs
  and devices are rejected without blocking. The ownership comparison uses the
  safe `rustix::process::geteuid` because `unsafe_code = "forbid"`.
- Phase 5 backup verification (#61): `backup verify` requires an explicit
  `--replica` and verifies that named local generation through
  `LocalReplicaAdapter::open_read_only`. The live vault adapter is never used,
  so a healthy live vault cannot hide a damaged backup and later live writes
  do not fail an intact generation.
- Phase 5 explicit health report (#97): `doctor` and `status` emit an explicit
  `health` object with `ok`, `failed`, or `absent` states and a redacted error
  for Town, Castle, Keep, the recorded backup generation, and the recorded
  restore drill. The existing checkpoint fields and
  `"Local checkpoint. Not an external witness."` warning remain. Both commands
  print the JSON report, then exit `verification` (4) if any zone verifier,
  recorded generation, or drill record fails. Verified backup and drill results
  are stored in an owner-only, vault-bound `<vault>.health.json` sidecar written
  with atomic replacement. It records the manifest CID/path, verified-at
  timestamp, record/blob counts, missing-blob result, and the last successful
  drill timestamp/manifest CID. `backup create` and `backup verify` update only
  after full verification; `restore drill` updates only after a successful
  real drill; dry runs and plain restores never write it. Doctor re-reads the
  recorded manifest path and fails the generation when its bytes no longer match
  the recorded CID. The sidecar is local evidence only, not an external witness,
  and can itself be rolled back by an attacker who can replace owner-controlled
  files; it also does not prove that the recorded backup replica still exists.
  A malformed, unsafe, wrong-vault, or invalid-CID health record fails closed.
- Phase 5 Town checkpoint history (#74): `vault checkpoint --zone town`
  replays the complete entry chain against the durable anchor before signing a
  new anchor. A missing, truncated, or mismatched history fails; the reported
  `rollbackChecked` is the verified summary, including `false` on the first
  baseline when no anchor exists yet.
- Phase 5 protected output publication (#65): `write_new_owner_only` stages
  bytes in an owner-only temporary file beside the target, writes and `fsync`s
  it, then publishes with `hard_link` so an existing final name is never
  replaced. A pre-existing final returns `conflict` and keeps its original
  bytes; `Drop` removes the staged file on every failure. Bare relative final
  names resolve their empty parent to the current directory, including the
  parent `fsync`. `write_protected_output` uses the same staged path, and
  `StagedVault` keeps its explicit rename replacement path for vault updates.
- Phase 5 OAuth issuer binding (#93, #102): the PDS origin and authorization
  server are separately trusted. `OAuthLoginConfig` pins the issuer and fetches
  `https://{issuer}/.well-known/oauth-authorization-server` once; the metadata
  `issuer` must match, `token_endpoint` must match the configured endpoint, and
  advertised authorization/PAR endpoints must be same-origin.
  `DpopSession::open` performs the same discovery before constructing a session
  and stores the pinned issuer in `SessionV2::ActiveDpop`; refresh re-checks the
  token endpoint origin and rejects a token response whose optional `iss` is
  not the pin. The CLI requires `--issuer` with `--token-endpoint`.
  `sub == expected_did`, the no-downgrade rule, and `DPoP-Nonce` handling are
  unchanged.
- Phase 5 rotating OAuth session store (#84): `SessionV2::ActiveDpop` keeps the
  client ID and sends it in refresh requests. `OAuthSessionStore` is an
  owner-only (`0600`) JSON store containing the version, DID, issuer, client ID,
  token endpoint, access and refresh tokens, and both nonces; secrets are
  zeroizing and `Debug`-redacted. Saves use a temporary file, `fsync`, atomic
  replace, and parent `fsync`. Refreshes hold a `<store>.lock` across reload,
  refresh, and save; a concurrent session adopts a newer stored access token
  instead of sending a stale refresh credential. The CLI takes optional
  `--session-store`; when present it wins over token files, and a corrupt or
  identity-mismatched store fails closed. The store is persisted before the
  request that triggered the refresh returns.
- Phase 5 OAuth PAR transitions (#83): `OAuthLoginConfig` now configures only
  the begin transition. `oauth_login_begin` fetches issuer metadata once,
  requires authorization and PAR endpoints, generates a fresh PKCE `S256`
  verifier and callback state, requests `atproto`, the Space scope, and the
  standalone blob scope (deduplicated) with `login_hint`, and returns the
  authorization URL plus an opaque pending value. `oauth_login_complete` parses
  the callback, rejects duplicate or error parameters and missing code/state,
  compares state in constant time, requires the RFC 9207 `iss` to equal the
  pinned issuer, and exchanges the code with the original verifier. It requires
  a DPoP token for the expected DID, an optional matching `iss`, and a returned
  scope that is a requested subset still containing `atproto`, the Space scope,
  and the blob scope; an omitted scope is treated as the requested set.
  Verifier, state, requested scope, and nonce stay in zeroizing containers and
  are redacted from `Debug`.
- Phase 5 mandatory zone samples (#49): a restore requires at least one
  independently captured `(rkey, SHA-256(content))` sample for every populated
  Castle (`citem`) and Keep (`kitem`) zone before staging, and the check runs
  after source preflight but before any destination write. Evidence capture now
  fails closed when a populated zone's keys or objects cannot be sampled
  instead of silently omitting that zone.
- Phase 5 vault init ordering (#66): the signer file, offline Town authority
  file, and recovery shares are durably published before any Town/Castle/Keep
  replica record is committed, and the vault config is written last. A later
  adapter, record, or config failure leaves no active config but preserves
  usable device keys, the offline authority, and recovery shares instead of
  stranding records without keys.
- Phase 6 offline authority split (#73): `SignerFile` is version 2 and stores
  only the Publisher and principal-device seeds plus Castle/Keep identifiers.
  The Town Authentication Key lives in a separate owner-only `AuthorityFile`
  with format `{version, takSeed}`, zeroizing seed material, redacted `Debug`,
  and a 16 KiB read cap. `vault init` generates the TAK in that file, writes
  both files before any replica record, reports the authority path as
  `authorityFile`, and warns that the file belongs offline; the default is
  `<signer-file>.authority.json`, with `--authority-out` overriding the output
  path. Sessions store only the authority path (global `--authority-file`
  overrides the default) and read the file on demand for TAK-authored Castle
  transitions, `vault checkpoint --zone town`, and backup evidence. Routine
  Town publication, Keep/Castle reads/writes/verification, backup without
  evidence, sync, Space, doctor, and status do not read the authority file.
  `SignerFile::read` accepts version 1 and 2; a version-1 legacy `takSeed` is a
  fallback only when the authority file is absent and prints a one-line
  migration warning, while version 2 never falls back. A missing, unsafe,
  malformed, or TAK-DID-mismatched authority file is `config`. Residual risks:
  legacy v1 files still colocate the seed until migrated, the authority file is
  unencrypted at rest, and the default sibling path must be moved offline.
- Phase 6 public device enrollment (#76): a new device creates a version-2
  signer with `vault enroll`, which writes a public `DeviceEnrollment` v1
  bundle bound to the vault ID, zone, Castle member (Castle only), device ID,
  P-256 signing `did:key`, XWing wrap public key, and the current signed head
  CID/sequence. The bundle is signed with a fixed
  `keytog/device-enrollment/v1` domain over canonical DRISL and verified with
  low-S P-256 before any mutation. `castle add-device` and `keep add-device`
  accept only `--enrollment-file`; they verify the bundle against the current
  head, build the public device entry, and never read the new device's private
  seeds. `vault enroll --new-member` additionally generates a fresh member PUK
  on the new device and carries its public key/ID/generation plus a new-device
  self-signed device envelope bound to the successor head sequence and current
  epoch. `castle add-member` verifies that self-wrap against the actual
  successor head before publishing it and the cenvelope. `VaultSession::open`
  no longer requires the signer to equal the principal device pin; Castle and
  Keep derive authorization from the verified head instead. A second device
  must have an active head entry whose signing key equals its signer, and a
  current device envelope; unauthorized signers fail zone mutations while
  signer-free reads (for example `castle list`) still work. A second device can
  write/read Keep and authorized Castle items, revoke the original device, and
  continue operating after revocation. Castle revocation still requires the
  offline TAK authority file. Residual risks: a captured bundle is replayable
  only while its bound head is current and the device is not yet enrolled; the
  self-signature proves possession of the signing key but not the human/device
  identity, so the operator must confirm the public keys out of band; new-member
  enrollment depends on the current head CID/sequence/epoch supplied by the
  enrolling device; and revocations remain forward-only. The enrollment-generated
  signer carries a fresh Publisher seed; it does not inherit the original Town
  Publisher delegation.
- Phase 5 Space policy readback (#82): `createSpace` is treated as a
  reference-only acknowledgement; creation then reads `getSpace` and validates
  the applied private profile before returning success. Every mutating Space
  operation re-reads and validates the effective policy, so a host-side policy
  change invalidates the next write; there is no indefinite authorization
  cache.
- Phase 5 Castle recipient-only atomicity (#48): `CastleRepository::append_item_with_grant`
  verifies the recipient grant and publishes the `citem` and `grant` in one
  revision-CAS batch. The CLI preflights `--dek-out` before any upload, writes
  the DEK before the batch, and reports the written DEK path if the batch
  fails, so a commit failure cannot leave an item without a grant and a DEK
  failure cannot leave a committed item.
- Phase 5 restore report semantics (#50): `RestoreReport.generation_equivalent`
  records that the destination reproduces the manifest generation by records,
  blobs, and signed heads. The Town/Castle/Keep rollback fields are `None`
  unless protected independent checkpoint evidence is supplied; they never
  report manifest equivalence as freshness.
- Phase 5 historical recipient-only reads (#77): `CastleRepository::load_object`
  resolves each grant's `pukId` through the verified TAK-signed PUK-rotation
  chain from the member's current PUK before opening the mousehole DEK. An
  authorized member therefore keeps reading historical recipient-only items
  across PUK rotation; a broken or branching chain fails closed.
- Phase 5 Castle grant DEK association and read fallback (#69):
  `CastleRepository::verify_item_dek` loads every citem blob, checks its size
  and raw CID, and opens the payload with the item's vault ID, creation epoch,
  and object ID before `castle grant` seals or publishes a grant; dry-run runs
  the same check. `load_object` collects every grant DEK that unwraps for the
  caller, orders candidates by grant rkey, and tries payload authentication
  until one succeeds, so an earlier wrong-but-unwrappable grant cannot mask a
  later valid one. Authentication, blob, and truncation failures remain typed
  `StorageError` values; no plaintext or DEK material is logged. Residual:
  grant and read verification decrypt the full payload, and candidate work is
  bounded by `CastleLoadLimits.max_grants`; DEKs remain in memory only for the
  operation and are zeroized on drop.
- Phase 5 Castle recipient-only upload pacing and accounting (#70): the
  recipient-only path computes the natural padded chunk count, plans
  `chunks * MIME_ATTEMPTS`, and uploads through
  `store_object_with_fixed_mime_attempts_paced` with `JitterPacing` over the
  same `JitterPolicy` and `TokioSessionDelay` used by the whole-Castle session.
  Every fixed attempt seals and uploads every chunk with fresh nonces; the
  report uses the helper's observed `upload_blob` count, and dry-run returns
  before uploading or writing records. Residual: pacing adds noise to upload
  and citem-write timing, not session existence; recipient-only payloads remain
  limited by the protected payload cap and each upload is one full 1 MiB chunk.
  The regression test adds the workspace `async-trait` crate as a dev-only
  dependency for a recording `SessionDelay`; no production dependency was added.
- Research & architecture review completed (2026-11-03, rev 2.1 errata):
  `plans/archive/RESEARCH-atproto-keybase.md` audits both the v0.1 Spec and the prior
  planning pass (`bf7a323`), correcting 14 flaws across the Keep/Castle key
  hierarchy, `hpke 0.15.1` (`XWing` PQ KEM), `badge.blue` attestations, PDS
  MIME-sniffing (`file-type`), Spaces blob isolation, and Keybase server
  feasibility.
- The [Phase 5 integrity review](plans/archive/REVIEW-2026-11-22-PHASE-5-INTEGRITY.md)
  gates the dependent slices on snapshot and publication capability,
  recoverable original-identity restore, terminal Keep replication fencing,
  and current Spaces authentication/export compatibility. D2 remains the
  placeholder `dev.keytog.*` NSID namespace; production Town records stay blocked
  until it is replaced with the production reverse-DNS domain. Phase 3 and
  Phase 4 choices are recorded in the decisions table below.

## Non-negotiables

| Area | Rule |
| --- | --- |
| Language | Rust 2024 edition (MSRV 1.90+, required by `atproto-attestation` / `atproto-dasl` 0.14.5; `hpke 0.15.1` needs 1.87). |
| Cryptography | Vetted crates only (`hpke`, `chacha20poly1305`, `vsss-rs`, `p256`/`k256`, `atproto-attestation`). Zero custom primitives or KDFs. |
| Compatibility | Claim a format only after passing known-answer test vectors from the spec or reference implementation. |
| Secrets | Wrap secrets in `zeroize` types; never expose secret bytes in `Debug`, `Display`, logs, error text, argv, or shell history. |
| CLI contract | Machine-readable data on stdout, diagnostics on stderr, documented exit codes, no prompt when stdin is not a TTY. |
| Vendor survival | The PDS is an untrusted ciphertext/record store, never a required custom server or key holder. |

## Ecosystem terms

- **Town / Castle (Ramparts) / Keep**: concentric zones from Tognazzini's *Ask
  Tog* column 031 (*"On Walls and Mouse Holes"*, Nov 1999): public signed
  broadcast (**Town**), family-shared with R1 adjustable porosity (**Castle**),
  and principal-only refuge with R2 strict independence (**Keep**).
- **PUK / PTK / Box Auditor**: Keybase's Per-User Key (`03-puk.md`),
  Per-Team Key (`06-crypto.md`), and Box Auditor (`12-box-auditor.md`) in
  `../book-content/D-docs/03-teams/`, adapted in `keytog` so adding a device is
  $O(1)$, whole-Castle object writes are $O(1)$, and member revocation is
  $O(N)$.
- **`XWing` (`MLKEM768-X25519`)**: hybrid post-quantum HPKE KEM shipped by
  default in `hpke 0.15.1` (`KEM_ID = 0x647a`), used with `ChaCha20Poly1305` to
  protect Keep and Castle envelopes against harvest-now-decrypt-later (A4).
- **`tck-frame/v1`**: `keytog`'s per-blob chunk container (exact 1 MiB
  ciphertext blobs, 24-byte uniform random nonce prefix, 90-byte binary AAD
  bound to `vaultId`). PDS `file-type` MIME sniffs are handled at upload, not
  by the nonce.
- **`badge.blue`**: CID-first ECDSA (P-256 / K-256 low-S) record attestation
  spec (`atproto-attestation 0.14.5`), used with a hash-chained `prev`/`seq` log
  for Town authenticity and truncation detection.
- **Spaces**: ATProto permissioned-data protocol (Proposal 0016 rev `b54ec685`,
  PR #5187 branch `permissioned-data` rev `9ded2074`, Public Beta launching
  2026-12-01). Provides access control (not confidentiality), requires
  `ACCESS_FULL` OAuth 2.1 + DPoP (`space:` + standalone `blob:` scopes) or
  RFC 9421-bound `Atproto-Space-Credential`, uses DASL STAR + BLAKE3-XOF LtHash
  + HPKE Secret Export (`#atproto_kem`) + RFC 9421 MACs for repos, and isolates
  `space_record_blob` from public `sync.getBlob`/`listBlobs`.

## Shape (Deep Modules & Seams)

1. **`keytog-core` (Seam 1 — Pure Cryptographic & Gate Module):** maps bytes to
   bytes (`tck-frame/v1` seal/open, `XWing` HPKE wrap/unwrap, `PUK`/Keep/Castle
   epoch chains, Shamir 3-of-5 recovery, `badge.blue` + Town entry/`TownHead`
   verifier, Adversary Byte Inspector). Zero I/O, zero network, zero terminal.
2. **`keytog-atproto` (Seam 2 — `StorageAdapter` Module):** abstracts repo and
   blob persistence across four adapters: `LocalReplicaAdapter` (offline Keep &
   local record archives), `HostilePdsAdapter` (fault-injecting adversary
   simulator), `PublicPdsAdapter`, and `SpacePdsAdapter`. A local
   `AnchorPublisher` stores rollback checkpoints outside the PDS.
3. **`keytog-cli` (Thin CLI Adapter):** parses args, reads inputs, invokes
   `keytog-core` and `StorageAdapter`, and formats output and exit codes.

## Decisions

| Decision | Choice | Why |
| --- | --- | --- |
| Language | Rust | Portable single-binary CLI, strong memory/type safety, mature crypto and ATProto crates. |
| Keybase server replacement | **Rejected** (D1) | Full Keybase server requires reverse-engineering ~180 undocumented HTTP endpoints and ~505 Avro RPCs (`plans/archive/RESEARCH-atproto-keybase.md` §3); building native ATProto `keytog` achieves the goal directly. |
| Custom `keytog-server` | **Rejected** | Manifests, entries, items, and grants are standard ATProto records; verification is client-side. A required custom server violates the vendor-survival rule. |
| Castle and Keep record keys | Castle and Keep per-object records use client-generated random keys: 16 bytes from the OS CSPRNG, encoded as 26 lowercase base32 characters (`[a-z2-7]`, no padding). Each Castle and Keep record lexicon declares `key: "any"`, not `"tid"`. Writes always send `rkey`: `com.atproto.repo.createRecord` makes it optional, so an omitted key leaves the choice to the PDS. Castle and Keep records carry no plaintext `createdAt`, and code orders them by fields inside the encrypted body, never by key. Singleton records may use `literal:self`. | A TID key reveals its creation time, and the record-key spec says so. The key appears in AT-URIs and repo paths, which public repos expose. Random keys remove that channel. The Phase 4 criterion is 0 bits of Keep plaintext and key material; session timing is the separate accepted leak below. Not removed: each commit's `rev` (a TID) and the firehose `time` still show when a commit was written. Phases 3 and 4 give Castle and Keep the same two gates, write cadence and write timing; the timing gate blurs but does not hide session existence (see the timing row). Cost: the spec says TIDs keep the MST local, so random keys may rewrite more tree nodes per commit. Accepted; not measured. Town keeps `seq` keys (RESEARCH §6.1). |
| Castle/Keep record relocation | `tck-frame/v1` AAD binds `vault_id`, zone, epoch, `object_id`, chunk index, padded count, dummy flag, and nonce. It does not bind `rkey` or the AT-URI. Phase 3 adds a signed `rkey` field to every per-object Castle record (`citem`, `grant`, `cenvelope`, `deviceEnvelope`, `pukRotation`); the repository rejects an AT-URI/rkey mismatch, so a relocated Castle record is detected. Keep follows the same signed-rkey rule in Phase 4. The AAD still binds `object_id`, not `rkey`; the signed record-layer `rkey` is the relocation defense, and clients treat `object_id` as identity. | Binding the record key in the AAD would block the deliberate portability and migration choice; a signed record-layer mapping detects relocation without changing the chunk format. The confidentiality boundary is the DEK, not the record path; the mapping closes the replay/relocation path for Castle records. |
| Castle/Keep timing leakage | Fixed writes per session plus jitter blur when in a window a session happened; they do not hide that a session happened. Constant-rate cover traffic independent of user activity is not implemented. Accepted leak: commit `rev` and firehose `time` remain visible. The Phase 3/4 "0 bits" criteria cover plaintext and key material, not timing. | Jitter is probabilistic and cannot hide session existence. Claiming 0 bits of Keep while publishing session times would be false. Cover traffic is a future option, not a Phase 1–4 guarantee. |
| Castle/Keep CLI read output | `castle read` and `keep read` write raw decrypted content bytes to the protected `--output` path and emit only `{"rkey":"…"}` JSON on stdout. Decrypted header fields, object IDs, and plaintext byte counts stay out of stdout; no metadata sidecar or bundle format is defined. | Captured stdout can outlive a local read. The caller-supplied public record key is enough to identify the completed read without disclosing decrypted metadata. |
| CI and local verification | `.github/workflows/*.yml.disabled` remain disabled; verification, advisories, release-audit, and nightly fuzzing run on `sulaco`/local via `scripts/lab/verify-all`, `scripts/lab/fuzz-nightly`, and `just`: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, `cargo check --workspace --all-targets --locked`, and `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` on stable, plus `just msrv` (Rust 1.90), `just deny` / `just advisories`, `just release-audit`, `just web-parity`, and `just tauri-gui`. | The AGENTS.md gates run deterministically on `sulaco`/local without depending on GitHub Actions runners. `--locked` fails the build when `Cargo.lock` is stale instead of letting it change silently. `just release-audit` verifies `keytog-cli`'s normal dependency tree excludes `test-support` and dev/policy-banned crates (`rand_chacha`, `wiremock`, `rcgen`, `proptest`, `aws-lc-rs`). |
| Scope authority | This file & `plans/archive/RESEARCH-atproto-keybase.md` §9 | Agents must not invent commands or wire formats outside settled decisions. |
| Interop evidence | Spec KAT vectors or sibling implementation | Round-tripping against our own code proves consistency, not compatibility. |
| Attestation CID encoding | `atproto-dasl 0.14.5` (DRISL) | `atproto-attestation` computes `$sig` content CIDs with this encoder. `serde_ipld_dagcbor` is not byte-identical for every map, so it is not a safe substitute for badge.blue interop. |
| Core dependency boundary | No `atproto-attestation` in `keytog-core` | It unconditionally pulls `atproto-client`/`identity`/`record`. Core uses `atproto-dasl` + `p256`; attestation interop belongs in `keytog-atproto` or dev-tests. |
| Nonce and MIME sniffing | Uniform random 24-byte nonces; no first-byte sampler. The `nonce` module is private and `generate_nonce` is gone; sealing draws nonces through `OsEntropy`. Upload uses the `mimeType` that `uploadBlob` returns; a mismatch re-seals the chunk with a fresh nonce (Phase 2). Phase 1's inspector reports `mime_sniff_matches` and `mime_label_leaks` but does not require zero matches on OS-entropy blobs. | SPEC P4 requires ciphertext indistinguishable from random. A first-byte rule fingerprints every blob. Uniform blobs match some `file-type` signature about 4.2 in 10,000 times (MP3/AAC sync dominates; MPEG-TS at offsets 4 and 196 is one class), so only upload-time checks are sound. A public non-generic MIME label is a separate leak and is reported by the inspector. |
| Recovery shares | Format v1, 44 bytes: version, k, n, random 4-byte set ID, participant ID, 32-byte secret, CRC32. `combine` takes exactly k shares from one set and errors unless the seed derives the expected `pk_recovery`. `shamir::tests::share_encoding_v1_is_pinned` fixes a 44-byte vector. `split` allocates the `vsss-rs` split polynomial in `Zeroizing` so the secret-derived coefficients are wiped; the crate's `split_bytes_*` helper does not do that. Each share is written straight into its `Zeroizing` value buffer, so no intermediate allocation is freed while holding share bytes. `Share` derives `Clone` so a caller can assemble a threshold subset; every copy is `ZeroizeOnDrop`. Share participants are 1-based, and `vault init`/`keep resplit` write `share-<id>.json` with holder label `holders[id - 1]`. `keep recover` rejects duplicate share IDs in the share directory, duplicate `--share-id` values, a selection mixed from several set IDs, and a set ID that differs from the vault's `recoverySetId`, all as `config` (exit `2`) before combining. | CRC32 detects transcription errors only. Before this change, `combine` returned a wrong seed for a mixed set, a wrong threshold, or a forged share with a valid CRC (probe, 2026-11-03). The pinned vector catches an encoder/decoder that change together and silently break saved shares. Zeroizing the polynomial and writing each share in place leave no freed heap block holding split material. |
| Attested-record hashing | ATProto data model before DRISL (`datamodel.rs`). `{"$link"}` becomes CID tag 42 (blessed CIDv1 only), floats are rejected, and `{"$bytes"}` becomes a byte string (next row). `badge.blue` §3 says "DAG-CBOR" without stating the mapping; the data model is the only JSON-to-DAG-CBOR mapping ATProto defines. `atproto-attestation` 0.14.5 hashes raw JSON, so its CIDs differ for `$link` records (scratch check, 2026-11-03; values in `plans/archive/PHASE-0.md`). Records without `$link`, `$bytes`, or floats match it exactly. Report the divergence upstream. Settled 2026-11-03 against `@atproto/lex-json` and `@atproto/lex-cbor` 0.1.7 in strict mode: 12 of 13 vector cases match byte for byte. The exception is `$link` CIDv0, which the reference accepts and the data model does not bless (`crates/keytog-core/tests/vectors/atproto_record_cids.json`). Integral JSON literals with a fraction or exponent (`1.0`, `1e2`) are rejected. The reference's strict mode normalizes them to integers, so its CIDs match `{"x":1}`. keytog keeps the rejection: the data model has no float syntax, and silent normalization would hide malformed input (checked 2026-11-03). Integers must be within ±(2^53 - 1): the reference rejects 2^53 in strict mode, and `datamodel` returns `DataModelError::IntegerOutOfRange` (checked 2026-11-05). The model borrows strings, numbers, and keys, and `content_cid` borrows the record through an object view; only the small metadata object is copied. |
| OS-entropy failure | `seal_object`, `seal_key`, and `split` return `ContainerError::Entropy`, `WrapError::Entropy`, or `ShamirError::Entropy` when the OS CSPRNG fails. They never panic and never return output built from failed randomness. The `*_with_rng` helpers are crate-private: a caller-chosen RNG can repeat nonces, predict HPKE ephemeral keys, or make Shamir polynomials predictable. |
| Secret-bearing outputs | `open_object` returns `Zeroizing<Vec<u8>>` and `Share::encode` returns `Zeroizing<[u8; 44]>`. Secret newtypes derive `Zeroize` and `ZeroizeOnDrop`; `TryFrom<&[u8]>` returns `KeyError::InvalidLength` unless the slice is 32 bytes. Public error enums and `InspectionReport` are `#[non_exhaustive]`, so variants can be added without a breaking change. Ciphertext, public keys, and DRISL bytes stay plain `Vec`s. | A plain `Vec` holding plaintext or share bytes was not wiped when opening or splitting failed partway. |
| Chunk AAD context | `ObjectContext` carries `VaultId` and `ObjectId` newtypes plus an exhaustive `ZoneId` whose wire byte comes from `ZoneId::wire_byte`. The struct is version-locked to the 90-byte AAD, so adding a field or changing a zone byte is a format change. `AAD_LEN` is derived from its fields, `MAX_CHUNKS` is asserted to be a power of two at compile time, and `seal`/`open` walk input with `split_at` rather than offset arithmetic. | Swapped IDs failed only at open time before the newtypes. A frozen AAD means `#[non_exhaustive]` adds no compatibility protection, so the struct stays exhaustive and documented. |
| Key construction | `RootSeed`, `EpochKey`, and `ObjectDek` implement `TryFrom<&[u8]>` (`KeyError::InvalidLength`) and `generate` returns `KeyError::Entropy`. `XWingPublicKey` implements `TryFrom<&[u8]>`. | Three ad-hoc constructors returned `Option`, `Result`, and a bare `getrandom::Error`; validating at the boundary gives one error type. |
| Public input types | `BlobInput` is `#[non_exhaustive]` with `new` and `with_*` builders. `ObjectContext` and `ZoneId` stay exhaustive because they are format-locked. `ObjectHeader` is crate-private; no public function exposes it. | Adding a field to `BlobInput` must not break callers. |
| Error sources | `DataModelError::Encoding` keeps its `atproto_dasl::EncodeError` as `#[source]`. `ShamirError::Split`/`Combine`, `ContainerError`, and `WrapError` stay coarse: `vsss-rs::Error` implements `Display` but not `std::error::Error`, and AEAD/HPKE failures must not say which check failed. | Debuggability where it is free; no oracle where it is not. |
| Dependency and publishing policy | The workspace sets `publish = false`; crates are not published. `x-wing` is a direct dependency with the `zeroize` feature so the `XWingPrivateKey` `ZeroizeOnDrop` marker cannot silently lose its premise. `proptest` and `criterion` are dev-only. `p256` is pinned at `>= 0.14.0`, which shares the `elliptic-curve` 0.14 / `crypto-bigint` 0.7 generation with `hpke` and `chacha20poly1305`; the tree resolves one RustCrypto generation. `libc` is a direct dependency only for `O_NOFOLLOW`/`O_NONBLOCK` in local anchor and protected-file opens; it was already in the tree through the runtime dependencies. `rustix` is a Unix-only direct dependency for the safe `geteuid` used by lock-file and CLI protected-read ownership validation; it avoids `unsafe` under `unsafe_code = "forbid"` and was already resolved in the dependency graph. `subtle` is a direct dependency only for constant-time OAuth callback-state comparison; it was already resolved through `p256`. | Publishing was never decided; metadata is not required for unpublished crates. p256 0.14 also removes `crypto-bigint 0.5.5`, affected by RUSTSEC-2026-0387. |
| Phase 2 PDS access | `PublicPdsAdapter` is a small `reqwest` XRPC client with app-password Bearer auth; no `atproto-client`, OAuth, or DPoP in Phase 2. Require HTTPS except for loopback mocks; credential-bearing requests do not follow redirects. Store `accessJwt` and `refreshJwt` in zeroizing values and refresh the session. Apply configurable connect/request timeouts (10 s / 60 s defaults). Verify that `uploadBlob` returns the raw CID computed from the uploaded bytes, not just the size and MIME type. Redact known tokens from XRPC error text, strip control characters, and bound the message length. The ignored live test uses a dedicated account, checks `KEYTOG_TEST_PDS_EXPECTED_DID`, and reads the password from a protected file whose path is supplied by `KEYTOG_TEST_PDS_APP_PASSWORD_FILE`; the environment never contains the password itself. | `atproto-client` 0.14.5 lacks `uploadBlob` and `sync.*`, so using it would still leave raw XRPC to write while adding the OAuth/identity stack. A narrow client keeps secret handling and error mapping auditable. No default test performs network I/O. Timeouts turn a hostile or stalled PDS into a bounded error; the CID check prevents a PDS from substituting a different blob reference into a signed record. |
| Phase 2 Town cardinality | One Town vault per ATProto repository. The manifest and `TownHead` use singleton `rkey = "self"`; entry rkeys are sequence numbers. Every record must match the repository's `vaultId`. | The chosen singleton collections and sequence keys do not namespace multiple Towns in one repository. |
| Phase 2 Town head | The TAK signs the manifest and Publisher delegation history. One delegated Publisher is active at a time, with one writer process per repository. A separate singleton `dev.keytog.townHead` points to the latest entry; the Publisher signs entries and head updates with `scope = "town.write"`. Entry/head writes are atomic. Manifest/delegation changes quiesce the writer. `manifestSeq` counts manifest revisions; `entrySeq` counts Town entries. Old delegations remain in the manifest for historical verification; TAK-signed `revokedAt` ends a key's write authority without invalidating earlier entries. This supersedes Research §6.1's mutable `manifest.town.head/seq`. | The TAK remains offline for routine publishing. A separate head record avoids requiring a TAK signature for every entry while preserving the manifest as the trust/delegation record. |
| Phase 2 Town trust | `TownTrustPin` contains the expected repository DID, `vaultId`, and TAK P-256 `did:key`, from trusted enrollment or caller configuration, never from the PDS response. A verifier without a local anchor can validate signatures and chain integrity but cannot claim rollback resistance. | A self-described DID, vault ID, or key from the same hostile PDS is not a trust bootstrap. |
| Phase 2 anchor | A signed local append-only anchor log behind an `AnchorPublisher` seam, never a PDS record. An explicit checkpoint operation stores anchors; Phase 2 has no background scheduler, so the caller chooses cadence. Each anchor pins `manifestCid`, `manifestSeq`, `entryHead`, and `entrySeq`; verification checks that the anchored entry is an ancestor of the current head. Equal sequences require equal CIDs. Rekor, RFC 3161, and witness repos are deferred. | Phase 2's truncation test needs a durable checkpoint, not an external service. A local anchor catches rollback relative to the last local checkpoint; it does not resist an attacker who can rewrite the anchor file. External anchoring is deferred beyond Phase 5. |
| Phase 2 anchor log | `FileAnchorPublisher` stores one TAK-signed `TownAnchor` per line as newline-delimited JSON. The file is created owner-only on Unix, each append is fsynced before success, reads are capped at 16 MiB, and every open uses `O_NOFOLLOW` so a replaced path cannot redirect an append. Reading enforces monotonic manifest/entry sequences and equal-sequence CID equality. A malformed line fails closed. The repository verifies the latest anchor's TAK signature; the log itself has no pin. | Newline-delimited JSON is append-only without rewriting history, is inspectable, and needs no database. Sequence checks catch rollback/equivocation before the core verifier; the verifier remains the signature authority. `O_NOFOLLOW` closes the local append TOCTOU without changing the format. |
| Phase 2 local archives | `PublicPdsAdapter::export_repo` is an inherent method returning a full ATProto repo CAR. `LocalReplicaAdapter` exports/imports a separate versioned `LocalRecordArchiveV1` CAR rooted at a `dev.keytog.localReplicaIndex` block; it contains records, not blobs, and is not PDS-importable. Blob files remain separately content-addressed. | A local JSON-record store has no ATProto MST or signed repo commit. Calling both formats `RepoArchive` would claim interoperability they do not provide. |
| Phase 2 Town verifier defaults | Missing `signatures` arrays deserialize as empty vectors on all Town records, so the verifier returns `MissingSignatures` instead of a generic JSON error. `TownHead::for_manifest` re-signs a head under a revised manifest while preserving an already-verified entry head/sequence; `TownRepository::update_manifest` uses it. `update_manifest` verifies the current manifest/head from the adapter before using its sequence or entry head, and `append` verifies the new entry/head signatures before writing. `TownRepository` rejects AT-URI/rkey mismatches and PDS-reported CID mismatches before core parsing. | A hostile PDS can strip a field or relocate a record; both must be reported as verification failures, not parser accidents. A manifest revision must not force a new entry or a TAK-signed entry head rewrite. Verifying both sides of a write keeps an untrusted adapter from supplying the state or signatures that get published. |
| Phase 2 LocalReplicaAdapter | Local directory stores format version, vault ID, and repository DID; validated collection/rkey path components; JSON record files; content-addressed blobs; journaled atomic batches; and `LocalRecordArchiveV1`. Missing records return `None`; missing blobs return `NotFound`. Multi-replica sync is Phase 5. S3 is Phase 6. | AT-URIs require a repository DID; validate path components before filesystem access and keep `swap_cid` checks atomic under concurrent callers. |
| Phase 2 runtime dependencies | `keytog-atproto` adds `reqwest` (rustls), `tokio`, and `async-trait`; `wiremock` is dev-only. `keytog-core` adds `time` (formatting/parsing/macros) for canonical UTC RFC 3339 timestamps with fixed millisecond precision and direct `multibase`/`unsigned-varint` dependencies for P-256 `did:key` encoding. No new cryptographic primitive. | These dependencies replace hand-written timestamp and multiformats codecs; rustls avoids a system OpenSSL dependency, and `wiremock` keeps PDS tests offline. |
| Phase 2 metadata scope | Phase 2 has no media-specific ingestion or EXIF scrubber. Town payloads are public and caller-supplied; callers that include media must scrub EXIF/location data. Future media writers must enforce that gate. Castle/Keep upload jitter and fixed cadence are Phase 3/4 gates. Town `createdAt` and `issuedAt` are public by design. | Apply each metadata gate in the phase that adds the corresponding write path; do not imply Phase 2 implements media hygiene or private timing protection. |
| Phase 3 Castle authority | The pinned offline TAK signs `dev.keytog.castleHead`, `pukRotation`, and every head transition that changes membership, devices, PUK generation, or current epoch. Principal devices sign `cenvelope` and `castleEpochLink`; member devices sign their own envelopes and object writes. The head retains bounded member/device history with `addedAtSeq`/`removedAtSeq`, so old senders remain verifiable after removal. The head is the only signed source of membership and current epoch; envelopes and epoch links do not define that state. Routine object writes stay online; state changes require the TAK. There is no CAK in Phase 3, and the PUK is an XWing decryption key with no separate signing role. | Reusing the Town trust root avoids a second authority key, a Town manifest change, and CAK rotation. Membership changes are infrequent and high-stakes, so an offline-key ceremony is acceptable; object writes remain online. Retained history is required to verify old senders after removal. TAK-authorized PUK rotation removes the need for a PUK signing key in this phase. |
| Phase 3 Castle records | `castleHead` is singleton `rkey = "self"`; `cenvelope`, `deviceEnvelope`, `pukRotation`, `castleEpochLink`, `citem`, and `grant` use random 26-character base32 rkeys. Member, device, PUK, and object IDs use 16 random bytes in the same encoding. Castle records carry no plaintext `createdAt` or `issuedAt`; `castleSignature` metadata omits time, and a `CKP1` header inside ciphertext carries logical timestamps, name, media type, and part links. Versioned, type-specific binary AAD uses raw 16-byte IDs and big-endian 64-bit counters; exact layouts are in `plans/archive/PHASE-3.md`. A current Castle epoch key opens earlier epoch keys through signed `castleEpochLink` records. Mousehole grants target active Castle members only; external counterparties are deferred, and paginated grant lookup is capped by `CastleLoadLimits.max_grants`. A session fixes upload requests across every full MIME attempt and citem writes, including no-op rewrites under fresh nonces; upload times are jittered. | Public record keys and timestamps would leak creation time and session timing. A timestamp-free signature keeps the sender-authentication gate without a public per-write time. The encrypted header gives logical ordering and labels without a separate index. Fixed upload attempts and jitter do not hide session existence; every attempt consumes the fixed budget. |
| Phase 3 Castle revocation | Revoking a member generates a fresh `K_castle_{e+1}`, wraps `K_castle_e` under it in one signed `castleEpochLink`, creates one `cenvelope` per remaining active member, then compare-and-swap updates the TAK-signed head. These are staged record writes, not an atomic multi-record batch; the head CAS is the commit point. Revoking a device also rotates that member's PUK and sends the new PUK only to surviving devices. Removed key holders keep old epoch keys and already accessible objects/grants (forward-only); they receive no new epoch key or PUK. PUK rotation is a TAK-signed chain link wrapping the old PUK seed to the new PUK. The Box/Epoch Auditor checks current-epoch coverage, epoch-link continuity, stale PUK/head injection, duplicate keys, removed-recipient envelopes, and sender authorization. A checkpoint only reports rollback checked when the new head directly links to the local checkpoint; sequence gaps stay unchecked and do not advance it. | Re-wrapping the epoch key is O(N) in members and independent of stored objects, satisfying R1. Backward epoch links give current and new members historical whole-Castle access while preventing old keys from opening future epochs. Old objects cannot be revoked without re-encryption, so the limit is explicit. The local signed-head checkpoint catches rollback only when continuity is proven. |
| Castle vectors | `crates/keytog-core/tests/vectors/castle_vectors.json` is generated by `scripts/castle_vectors.mjs` with `@atproto/lex-json` / `@atproto/lex-cbor` 0.1.7 and `multiformats` 13.4.2. It pins record CIDs for every Castle record type, repository-bound content CIDs, a two-signature citem, and all six frozen AAD layouts. Records are independent CID samples, not one consistent chain; the XWing public key comes from the checked-in HPKE vector. `castle_gates.rs` covers the gate-chain roles, and Castle/Keep zone separation is the R2 placeholder until Phase 4. | Independent reference CIDs catch data-model and wire-shape drift; the fixture deliberately separates CID evidence from chain-validity evidence so it cannot be mistaken for a full Castle KAT. |
| Phase 4 Keep authority, index, and shred | `KeepTrustPin` pins `vault_id`, `pk_recovery`, `repository_did`, and the enrolled `principal_device_did_key`. Genesis `keepHead` (`headSeq = 1`) must be signed by `principal_device_did_key`; every `headSeq + 1` transition is built on a pin-bound `VerifiedKeepHead` and must be signed by a device already active in `headSeq` (preventing self-enrolling or revoked signers). Uncheckpointed or gap loads at `headSeq > 1` require the pinned `principal_device_did_key`. `kenvelope` carries `deviceId: Option<KeepId>` (`Some` for a device, `None` for `pk_recovery`). `keepIndex` (`KIP1`, singleton `self`) uses `ObjectId = b"keepidx1" \|\| index_seq.to_be_bytes()` in its `tck-frame/v1` chunk AAD and a fresh `ObjectDek` wrapped under `K_keep_e` (`KeepIndexAad`). Every Keep session ends with 1 mandatory trailing `keepIndex` CAS write (`put_index` at `indexSeq + 1` under a fresh DEK, real or no-op); a crash between `append_item` and `put_index` is recovered by `rebuild_index`. Mutations require `CheckedKeepState` (both head and index checkpoints checked). `KeepRepository::shred` is a whole-Keep terminal operation that deletes all `kenvelope`s, all `keepEpochLink`s, and `keepIndex` under a head-pinned store-revision CAS and zeroizes `KeepKeyring`. | Pinning `principal_device_did_key` in `KeepTrustPin` and enforcing prior-head signer continuity prevents a hostile PDS from forging a self-signed `keepHead` on first load or across a gap without introducing an offline TAK ceremony into Keep. The `deviceId` field lets the Keep Auditor check device and recovery envelope coverage without private keys. A mandatory trailing `keepIndex` write gives every session a uniform record tail and advances `indexSeq` cleanly without equal-sequence CID equivocation. Whole-Keep shred deletes backward `keepEpochLink`s alongside `kenvelope`s so older epochs cannot be recovered from a surviving newer epoch key, re-reads every deleted rkey and the index before zeroizing (`DeleteNotApplied` otherwise, keyring intact), and shares `MAX_KEEP_SHRED_WRITES = 2 * MAX_KEEP_SHRED_RECORDS + 1` between plan and execution. Local checkpoint caps are configurable (`open_with_cap`); a verified state that cannot be appended at the cap loads with `KeepCheckpointStatus::Capacity` and `rollback_checked = false` instead of failing. A current-epoch `kenvelope` must be signed by a device active at the verified tip and, when the retained chain reaches the transition, at or after the head sequence that introduced the epoch (`EnvelopeAuthority`); more than one current-epoch envelope per device or for recovery makes the audit unclean (`ambiguous`). Genesis is one `apply_writes_at` batch after a preflight that refuses an existing `keepHead`, `keepIndex`, or any `kenvelope` (`AlreadyExists`), so a retry cannot stage a second epoch-1 envelope set; every batch write is re-read and CID-checked. `append_item` refuses an object identifier already named by a live `kitem` (`DuplicateObjectId`) using a caller-supplied `LiveKeepObjects` built from the decrypted index plus `live_object_ids`; `rebuild_index` reads no blobs, resolves duplicate object IDs by highest `senderHeadSeq` then record CID, and reports superseded rkeys; `delete_item` is the in-band remedy. `KeepLoadLimits.max_objects` cannot be set below `MAX_KEEP_INDEX_ENTRIES` (13 443, the exact 1 MiB `KIP1` capacity), so any decryptable index is rebuildable. |
| Phase 4 Keep storage interfaces | `KeepIndexStore::append`/`latest` take `&VerifiedKeepHead<'_>`; `KeepHeadStore` also exposes `chain`; `KeepLoadLimits.max_head_chain` bounds replay; `StoredKeepHead::{from_successor, from_verified}` are the checked trust-transfer constructors; `KeepState` stores the validated chain and lends verified views; `KeepRepository::replace_item` is the authenticated no-op rewrite; `KeepKeyring::insert_epoch` takes `&EpochKey`; Keep Lexicons live under `lexicons/dev/keytog/` with `any` per-object keys and `literal:self` singletons. Every append-only JSONL checkpoint (Keep head/index, Castle head, Town anchor) uses one `append_log` implementation: owner-only create, `O_NOFOLLOW`, capped read, torn-tail truncation as raw bytes before UTF-8, repair-before-append, and `fsync`. The fixed-attempt MIME gate is one implementation with an injectable `UploadPacer` (the session supplies jitter) that also returns the observed upload count. | Gate 2 and Gate 4 require every complete index checkpoint line to be signature-checked against a verified head and a valid non-principal tip to be replayed rather than reverified statically, so the head must be part of the trait call. `from_verified` carries an already-replayed proof instead of re-deriving trust from public fields. The Lexicon declarations make the `any`/`self` key contract auditable and testable without publishing them. |
| Phase 5 explicit health report (#97) | `doctor` and `status` share an explicit `health` section: Town, Castle, Keep, backup generation, and restore drill each report `ok`, `failed`, or `absent` plus a redacted error. The commands always print the JSON report, then exit `verification` (4) if a verifier or recorded generation fails. Successful `backup create`, `backup verify`, and real `restore drill` update an owner-only, vault-bound `<vault>.health.json` sidecar after verification completes; it stores the manifest CID/path, verified-at timestamp, record/blob counts, missing-blob result, and drill timestamp/CID. Dry runs and plain restores do not write it. Doctor re-reads the recorded manifest and fails a generation on CID mismatch or missing blobs. | Nullable `rollbackChecked` and swallowed `if let Ok` errors let failed or stale state look like an absent/unchecked state and exit 0. Explicit statuses plus a nonzero verification exit make failure actionable while preserving the report and compatibility fields. Binding the record to the vault and exact manifest bytes prevents a different generation or edited manifest from being reported as verified. The sidecar is local evidence only, not an external witness, and remains rollbackable by an attacker with owner-file access. |
| Phase 5 file integrity and security | [Phase 5](plans/archive/PHASE-5.md) requires a pinned, authorized source view, durable backup generations, isolated restore with the original DID, independent recovery and checkpoint inputs, and destination CAS publication. Restore drills leave the source intact. CLI preflight uses read-only views and private outputs commit without clobbering. Shred is gated on terminal replication fencing and can only report its actual scope. Space auth and signed export compatibility must pass Q2 for each supported profile. | A matching CID alone establishes byte integrity. Local checkpoints are the freshness baseline. Successful recovery also needs usable keys and the evidence that authorized writers and historical epochs. |
| Phase 5 CAR/STAR verification, OAuth/DPoP, Spaces, backup/restore, locks, and CLI | `verify_repo_car` in `keytog-core::car` takes an explicit `&RepoVerifyingKey` (parsed from `#atproto` `did:key` / Multikey; `0x1200` P-256 verified low-S, `0xe7` K-256 returns `CarError::UnsupportedRepoKeyCurve` while `k256 0.13` is blocked by `RUSTSEC-2026-0387`), requires a TID-formatted v3 `rev` and explicit nullable `prev`, then verifies the commit signature over the unsigned `Ipld::Map` while preserving `"prev": null`, and walks the MST in-order with cycle detection, pruned-tree invariants (`atproto#5975`), canonical prefix encoding, height `>= 0`, and strict global ascending key order. `keytog-core::star` (`5.A4b`, `SM-47`, OD-4) verifies DASL STAR archives (`0x2A 0x6C 0x01 0x00`, `0x01`/`0x00` control bytes), BLAKE3-XOF LtHash digests (adding `blake3` and `hmac`), HPKE Secret Export (`DHKEM(P-256, HKDF-SHA256)`, `info="atproto-mac"`) against `#atproto_kem`, and RFC 9421 HTTP Message Signatures (`ecdsa-p256-sha256` accepting high-S/low-S, and `hmac-sha256`). `PdsAuth::OAuthDpop` (`SessionV2::ActiveDpop`, `SM-33`, `5.B2b`, OD-1) moves into Phase 5 ahead of `SpacePdsAdapter` with `space:` + standalone `blob:` scopes, per-origin `as_nonce`/`pds_nonce` caches, single `use_dpop_nonce` retry on HTTP `4xx` from a structured DPoP resource challenge or OAuth authorization-server JSON error, mandatory `DPoP-Nonce` header validation (`e09d0a89`), opaque access tokens, and no automatic downgrade to Bearer. `SpacePdsAdapter` (`5.B3`, `SM-28`) maps Keep to `com.atproto.personalspace.policy` (`dev.keytog.keepSpace`) and Castle to `com.atproto.memberspace.policy` (`publicRead/publicWrite/publishPolicy/publishMembers = false`, `dev.keytog.castleSpace`, OD-3), stages blobs via `com.atproto.repo.uploadBlob`, uses exact 2026-11-12 `com.atproto.space.*` and `com.atproto.memberspace.*` Lexicons (including `authorizeSpaceSync` + RFC 9421 presentation, single-repo scope in Phase 5 per OD-5), enforces `createRecord` `RecordAlreadyExists` for per-object records and local `FileLock` (`SM-25`) + pre-write `getLatestCommit` + post-write CID verify for Space singletons (OD-2, since Space writes omit `swapCommit`/`swapRecord`), and verifies `getRepo` STAR exports via `keytog-core::star`. `backup_vault`, `restore_vault`, and `sync_replica` live in `keytog-atproto`, check `StorageAdapter::{repository_did, vault_id}` (`G4`), upload and verify all referenced blobs to `dest` **before** writing records (Rule B1), and write non-singleton records before singleton heads/manifests/indexes. `restore_vault` takes `RestoreVerifyContext` to run Town/Castle/Keep verifiers and decrypt sample objects per populated private zone; `BackupManifest` stores only CIDs and sizes. Interprocess locks (`SM-25`) use safe `std::fs::File::try_lock()` (`unsafe_code = "forbid"`) on `<root>/.keytog-lock` and a canonical resource's `<path>.lock`; symlinked names share one identity and symlink/hard-link resource aliases are rejected. | Pure `keytog-core` has no network I/O, so verifying keys (`#atproto`, `#atproto_kem`) must be passed in. `com.atproto.space.*` requires `ACCESS_FULL` and rejects app passwords, so OAuth 2.1 + DPoP must precede `SpacePdsAdapter` (OD-1). Space repos use STAR + LtHash + HPKE-MAC rather than CAR/MST (OD-4); `blake3` and `hmac` are vetted crates avoiding hand-rolled primitives. Space writes omit `swapCommit`/`swapRecord`, requiring explicit local lock + verify semantics for singletons (OD-2). Uploading blobs before records on `dest` is required by ATProto PDS `verifyBlob` (`Rule B1`). |
| Phase 5 populated upstream STAR/LtHash KAT (#89) | `crates/keytog-core/tests/vectors/space_repo_upstream_fe4a2fe4.json` pins the upstream `one`+`two` LtHash digest (`ae05cb6d…`) and a complete `atproto-space-repo` STAR archive built from the pinned `CID_A`/`CID_B` record values (`n.c.a/1`, `n.c.b/2`), with canonical DRISL metadata, a TID-form rev, a fixed 32-byte test MAC key, the `Atproto-Space-Commit` header, RFC 9421 signature input, and signature. The populated archive's digest, metadata, frame, and MAC were derived once from `bluesky-social/atproto@9ded2074` with standalone BLAKE3-XOF/u16-lane/SHA-256 and HMAC-SHA256 code, not `keytog_core`; tests decode the pinned bytes and assert exact records/digest/MAC. The raw `one`+`two` KAT runs through the internal element path, and the populated archive exercises `compute_lt_hash`/`lt_hash_digest` plus `verify_space_repo_star`. | The prior populated fixtures were built by the same Rust CID/LtHash/signing code under test, so they only proved self-consistency, and the empty vector skipped BLAKE3/lane arithmetic. Pinning upstream-derived values catches drift in the hash element format, lane arithmetic, CID computation, DRISL metadata, STAR framing, and MAC base. Residual: upstream publishes no byte-exact repo STAR fixture at this commit, so the archive is a documented byte-exact reproduction; the upstream repo-commit rev is not TID-valid, so the fixture uses a TID-form replacement; and there is no fixed upstream `atproto-space-meta` archive. |
| Phase 5 implementation shape | `keytog-cli` owns a protected signer file (standard-base64 Publisher, device signing, and device wrap seeds plus the Castle/Keep principal IDs), a separate protected offline Town authority file (TAK seed), and a protected recovery-share directory; none is in the vault JSON. Sessions load the authority file on demand, so routine operations do not need it. `vault init` stages keys/authority/shares, initializes Town/Castle/Keep records in one local replica, and publishes the vault file last. Backup and restore require an empty destination, so each run creates one generation; rotation of a previous generation and resumable operation identity remain open. Restore reports `rollbackChecked` by comparing the restored signed head and index CIDs to the CIDs the manifest inventoried, not to an external witness. `sync_replica` accepts same-rkey citem/kitem rewrites only when the source zone head is newer and refuses a destination with `keepHead` but no `keepIndex`. `keep shred` stays disabled until terminal replication fencing is defined. | One explicit command and file boundary keeps secrets out of argv and the vault JSON. Separating the offline TAK from online seeds keeps routine operations working without the authority key. Empty-destination generations avoid overwriting a prior backup before a replacement is complete without inventing an unverified atomic-rename protocol. Manifest-pinned head comparison is the only freshness evidence a fresh destination can reproduce; it is labelled local. Refusing rewrites without a proven continuity path prevents silent divergence. |
| Phase 5 trusted zone inventory (#56) | `PinnedSource::verify` matches zone heads to pins in both directions: a head without its pin is `Config`, and a pin without its head is `NotFound`. Once any pin is supplied, dependent records from a headless zone are `NotFound`; a transfer with no pins and no zone heads is an unverified structural copy. Castle preflight loads the state, verifies every `citem` with `CastleRepository::list_items`, and verifies every `grant` against a matching item (`NotFound` when absent). Keep preflight loads the state and verifies every `kitem` through `KeepRepository::verify_items`. `verify_castle` and `verify_keep` still return `Ok(None)` for a genuinely absent head so sync can probe an empty destination, but a present head with a missing required record is an error. | Record shape alone cannot distinguish an omitted zone from an absent one. Requiring pins for present heads and heads for supplied pins prevents a partial source from being published as a verified generation, and auditing items/grants closes the gap between head authentication and object authentication. Source revision pinning remains the freshness baseline. |
| Phase 5 protected reads (#78) | Protected files are opened with `O_NOFOLLOW \| O_NONBLOCK` on Unix and validated by descriptor metadata after open: regular file, effective-user owner, and no group/world mode bits. Owner comparison uses `rustix::process::geteuid` rather than `unsafe` `libc::geteuid`. Reads are bounded by `Read::take(limit + 1)` so a growing file cannot exhaust memory; oversize input is exit `6` (`resource-limit`) and an unsafe file is exit `2` (`config`). Format caps: 64 KiB vault, 16 KiB signer, 4 KiB secret text and recovery share, 64 MiB backup manifest, 1 MiB sample evidence. Private Castle/Keep payload files use the same descriptor gate; public Town payloads keep the regular-file-only contract. | Opening before type validation can block forever on a FIFO; checking `symlink_metadata` before `File::open` is a TOCTOU race; `read_to_end` can exhaust memory. Descriptor validation closes all three while preserving the frozen exit-code table and the public payload contract. |
| Phase 5 protected output publication (#65) | Every protected output is staged in a new owner-only temporary file in the destination directory, fully written and `fsync`ed, then published with `hard_link`. `hard_link` refuses an existing final name, so a pre-existing output returns `conflict` and keeps its original bytes. A `StagedFile` guard removes the temporary file on drop or any failed publish. Bare relative final names resolve an empty parent to the current directory for both the hard link and the parent `fsync`. `StagedVault` still stages through this writer and publishes vault replacements with its explicit rename path. | Creating the final path before writing exposes partial bytes and blocks a safe no-clobber retry. Hard-link publication makes the final name appear only after the complete file is durable, while retaining the no-replace guarantee. Normalizing the empty parent fixes bare output names without process-wide `chdir`. |
| Phase 5 OAuth issuer binding (#93, #102) | The PDS and authorization server are separately trusted roles. `OAuthLoginConfig` and `PdsAuth::OAuthDpop` pin an issuer URL; login and `DpopSession::open` fetch the AT Protocol authorization-server metadata once before credentials are used. The metadata `issuer` must equal the pin (trailing slash normalized), `token_endpoint` must equal the configured endpoint, and any advertised `authorization_endpoint` or `pushed_authorization_request_endpoint` must be same-origin with the issuer. The login helper derives PAR and token endpoints from metadata; the session stores the issuer in protected state, re-checks token-endpoint origin on refresh, and rejects a token response `iss` that differs from the pin. The CLI requires `--issuer`. | A token endpoint accepted only by URL syntax can be swapped for one that returns the expected `sub`. Binding the AS issuer from its own HTTPS metadata, and matching the configured token endpoint to it, makes that substitution fail before a refresh credential is sent. The issuer is kept distinct from the PDS because they are independent trust roles. |
| Phase 5 rotating OAuth session store (#84) | `SessionV2::ActiveDpop` stores the client ID and includes it in refresh forms. `OAuthSessionRecord`/`OAuthSessionStore` persist version, DID, issuer, client ID, token endpoint, access/refresh tokens, and nonces as owner-only `0600` JSON with zeroizing, `Debug`-redacted tokens. Saves stage a temp file, `fsync` it, rename over the destination (replacement allowed), and `fsync` the parent. Refresh takes `<store>.lock` across store reload, token refresh, and save; if another process already rotated the access token, the session adopts it instead of refreshing with a stale token. The CLI `--session-store` wins over token files when present; absent stores fall back to token files, while corrupt or issuer/client/endpoint/DID-mismatched stores fail closed. | Rotating refresh tokens otherwise die with the process, so the next invocation reuses a stale token. Atomic replacement prevents partial credential files, and the cross-process lock prevents two refreshes from discarding each other's update. Persisting before the triggering request returns makes the store the durable source for the next invocation. |
| Phase 5 OAuth PAR transitions (#83) | The login API is split into `oauth_login_begin` and `oauth_login_complete`. Begin fetches AS metadata once, requires authorization and PAR endpoints, creates a fresh PKCE `S256` verifier and constant-time-compared callback state, requests `atproto` + instructed Space scope + standalone blob scope with `login_hint`, and returns the authorization URL with `client_id` and `request_uri` plus an opaque zeroizing pending value. Complete rejects duplicate/error/missing callback parameters, requires state equality and the RFC 9207 `iss` equal to the pinned issuer, exchanges the code with the original verifier, and validates DPoP token type, `sub`, optional `iss`, and granted scopes (subset of requested, including `atproto`, the Space scope, and blob; omitted scope means requested). | A code-first helper cannot bind PAR, PKCE, and callback state to the same authorization attempt. Begin/complete makes the verifier, state, issuer, token endpoint, and requested scopes travel together, so a swapped or replayed callback fails before the token request. Requiring `atproto` and checking the granted subset prevents a server from silently granting a different profile or fewer permissions. |
| Phase 5 Space endpoint separation and credential reads (#94) | `SpaceConfig::new` takes an explicit `space_authority_url` alongside the owner `pds_url`; both are validated as HTTPS origins outside loopback with no credentials, query, path, or fragment. There is no fallback to the owner PDS: the Space host is a pinned operator input and the credential `iss` must equal `space_did`. `authorizeSpaceSync` is a plain JSON POST to the authority and never carries the owner access token; `getDelegationToken`, `getRecord`, `listRecords`, `getBlob`, `getRepo`, and `exportSpaceMeta` remain owner-PDS calls per their Lexicons. Reads use the installed Space credential when present and fall back to DPoP when absent; `BlobNotFound` maps to `NotFound`, and record/blob CID checks remain. | The pinned Lexicons place only `authorizeSpaceSync` on the Space host; sending it to the PDS could not complete a real delegation and leaked the owner token to the wrong origin. Making the authority explicit avoids an ambiguous DID-document choice while keeping the owner and authority roles separately validated. Using the credential for the read Lexicons that explicitly accept it lets sync read Space data without owner credentials. |
| Phase 5 Space per-request MAC context (#86) | `export_repo` requires the independently resolved author `#atproto_kem` key, derives a `SpaceMacContext` with a fresh ephemeral P-256 key share and zeroizing HPKE-exported secret, and sends `Accept-Signature: mac=("atproto-space-commit";sf);keyid="did:key:...";tag="atproto-space-commit"` through the existing credential/DPoP read path. The context binds repository DID, Space ref, and the commit profile; `Debug` redacts the secret. `export_repo_verified` uses that context, accepts a missing optional response `keyid`, and maps a mismatched `keyid` to `InvalidSpaceMac`. Core exposes `format_space_mac_request`, `verify_hmac_sha256_with_key_id`, and `verify_space_repo_star_with_key_id`; existing unkeyed functions remain thin wrappers. | A caller-supplied secret and an unused author key did not tie the response MAC to the key share requested for that export. Deriving per request and checking the optional key identifier prevents cross-export or cross-Space MAC reuse while retaining compatibility with hosts that omit the optional `keyid`. |
| Phase 5 Space credential and MAC parameter binding (#87) | `verify_space_credential` accepts the `Atproto-Space-Credential` scheme case-insensitively and requires exactly one RFC 7235 `token68` credential. It takes `expected_key_id: Option<&str>`: a present signature `keyid` must equal it, while an absent optional `keyid` is accepted. The covered components remain exactly `("authorization" "atproto-space-audience")` in order with `ecdsa-p256-sha256`. `tag`, `alg`, and `keyid` are interpreted; other RFC 9421 parameters (`created`, `expires`, `nonce`, and vendor extensions) are covered by the signature but ignored, as the proposal and pinned upstream verifier require. Commit and record MAC verification likewise ignores uninterpreted parameters, so `created` is accepted. `select_signature` ignores unrelated non-inner-list dictionary members. HMAC comparison remains constant time. | HTTP authentication schemes are case-insensitive, and the credential's `cnf.kid` must bind the mandatory signature without breaking hosts that omit the optional `keyid`. Rejecting extension parameters made Keytog incompatible with the pinned profile; ignoring them matches the proposal, while exact components, tag, algorithm, keyid type, and constant-time MAC verification keep authentication fail-closed. Residual: the core verifier checks the HTTP signature only; callers must validate the JWT's `iss`, `sub`, expiry, revocation, and that `cnf.kid` is a P-256 `did:key`, and must pass it as `expected_key_id`. |
| Phase 6 adversarial harness, S3, `pk_recovery` re-split, and release gate | The SPEC §17 adversarial harness is split across Seam 1 (`keytog-core::adversary::{AttackerView, Countermeasures, AdversaryReport, analyze_view}`) and Seam 2 (`keytog-atproto::chaos::{TestDeployment, simulate_deployment, ChaosPlan, run_chaos}`), with `AdversaryReport` tracking all five countermeasure-ablation axes. `fuzz/` is excluded from the root workspace (`exclude = ["fuzz"]`) while checked-in seed and regression corpora (including STAR and RFC 9421 parsers) replay deterministically in `cargo test --workspace --locked`. `S3ReplicaAdapter` uses `reqwest` + AWS SigV4 (verified by official AWS SigV4 KAT vectors) and conditional writes (`If-None-Match: "*"` on `journal.json` and `create_record`; `If-Match: "<etag>"` on `replica.json` and `put_record`). `plan_resplit` (`SM-35`) requires an active principal device holding `K_keep_e` (never requiring the old `RootSeed`), generates a fresh `new_root_seed`, rotates the Keep epoch to `e + 1`, deletes old `deviceId == None` recovery `kenvelope`s, and appends the old key to `keepHead.supersededPkRecovery`. `space_compat_for` returns `SpaceCompatStatus::{Supported, StaleMatrix, UnsupportedHost}` targeting the 2026-12-01 Spaces Public Beta PDS release (with optional `/xrpc/_health` `spacesMigration` probe) so an aged-out matrix fails closed (exit `2`). CLI writes to `dev.keytog.*` require explicit `--allow-placeholder-namespace` in Phase 6 (`6.C5`), and compromised-TAK recovery uses vault supersession (`vaultId'`). OAuth/DPoP (`SM-33`) landed in Phase 5 (`5.B2b`) and receives live/adversarial hardening in Phase 6. | `keytog-core` cannot run storage adapters or resilience drills, so Seam 1 analyzes views while Seam 2 runs deployments. Reusing `reqwest` + SigV4 avoids the 100+ crate `aws-sdk-s3` dependency tree. Rotating to `K_keep_{e+1}` on re-split ensures compromised old shares cannot decrypt future Keep epochs, and not requiring the old `RootSeed` allows an active device to re-split when $\ge 3$ shares are lost. Pinning `SpaceCompat` to Public Beta replaces the retired alpha PDS. |
| Phase 6 harness fidelity (#105) | `TestDeployment::with_full_repo_car` accepts a `PublicPdsAdapter::export_repo` result; the chaos test serves a fixed P-256-signed v3 CAR from a mock PDS, verifies it with `verify_repo_car`, and scans a marker present only in the signed commit block. The default record-only CAR remains a pinned non-full baseline. `BlobInput::private` labels every Castle/Keep blob, `plaintext_private_timestamps` scans all private-labeled blobs including orphans, and `inject_private_orphan_blob` proves an unreferenced timestamp is detected. `ChaosStepReport` separates `honest_copy_readable` from `backup_restored`; `run_chaos` never sets the latter, and `mark_backup_restored` is called only after a real `restore_vault` succeeds. | The prior harness exercised only a record-only CAR, so the SPEC §17 full-CAR claim was untested; it skipped unreferenced private blobs; and `recovered` could be read as a restore claim. The fixed full CAR, private label, and separate restore flag close those fidelity gaps without changing production storage behavior. Residual: `MemoryAdapter` still has no full export, so the full CAR is externally captured and injected; the orphan blob is a labeled harness input; and `backup_restored` depends on caller discipline after restore verification. |
| Phase 6 S3 lease and fencing (#107) | `S3ReplicaAdapter` acquires a bounded `lease.json` before claiming `journal.json`. The lease stores a format version, random owner token, absolute `expiresAt`, and a monotonic `fencingToken`. Default TTL is 30 seconds and maximum clock skew 5 seconds; a lease is active until `expiresAt + max_skew`, and tests inject a manual `S3Clock` instead of sleeping. An active lease makes `open()` and mutations return `Conflict` before rollback or deletion. An absent or expired lease is taken over with `fencingToken = max(leaseToken, replicaToken) + 1`; the token is persisted in `replica.json`, changing its ETag. Writers refresh with `If-Match` when one third of the TTL remains. Commit and rollback revalidate the owner, expiry, and persisted token; recovery rewrites the journal under the takeover token and deletes it conditionally. A failed refresh aborts before the next record write and leaves the journal for recovery. Legacy `replica.json`/`journal.json` without lease fields defaults to token zero/absent. | A journal alone could not distinguish a live writer from a crashed one, so a second `open()` could roll back an in-flight batch. The lease makes liveness explicit, and the persisted fencing token plus conditional journal/replica writes make a stale commit, rollback, or journal delete fail after takeover. S3 lacks a cross-object transaction, so a non-cooperating process that ignores the lease can still race a check-then-write window; live-provider behavior remains gated by #103. |
| Phase 6 public device enrollment (#76) | `keytog-core::enrollment` defines `DeviceEnrollment` v1: vault ID, zone (`castle`/`keep`), Castle member (Castle only), device ID, P-256 signing `did:key`, XWing wrap public key, head CID/sequence, and a low-S self-signature over `keytog/device-enrollment/v1` plus canonical DRISL. `vault enroll` generates a v2 signer and request (reusing the signer for the second zone); `--new-member` additionally generates the new member PUK on the new device and carries the PUK public key/ID/generation plus a new-device self-signed device envelope bound to the successor sequence and epoch. `castle add-member`, `castle add-device`, and `keep add-device` take `--enrollment-file` and verify the current head, member/device, vault, zone, keys, and signature before building the public device entry; `add-member` verifies the carried self-wrap against the actual successor head. `VaultSession::open` no longer requires the principal pin; Castle and Keep authorize non-principal signers from the verified head's active device entry, signing key, and current device envelope. A second device can write/read Keep, read authorized Castle items, and revoke the original device; the original signer then fails zone mutations. Castle revocation needs the TAK authority file. | Requiring private recipient seeds made every enrollment a key-compromise path. Public self-signed bundles plus current-head/successor binding let the enrolling device use only public keys and give the new device independent operation. Carrying a device-generated PUK self-wrap removes the last private seed from new-member enrollment while preserving the existing TAK-signed head and cenvelope flow. Authorizing signers from the signed head preserves the principal as the genesis trust anchor without making it the only usable device. Residual risks: bundle replay while its bound head is current, self-signature not proving human identity, new-member requests depending on the out-of-band current head/epoch, forward-only revocation, and fresh signers not inheriting the Town Publisher delegation. |
| Open-source release posture | Pre-alpha and unaudited. `SECURITY.md` states the threat model, known limitations, and private reporting path; `README.md` carries the same warning and links to it. Crates stay `publish = false`, and production Town writes stay blocked on the `dev.keytog.*` placeholder NSIDs. | Publishing source is not a production-readiness claim. A crypto tool needs a user-facing warning and a private disclosure channel before it invites use, and the placeholder namespace must not become a de facto production namespace. |
| Security advisories | `p256` 0.14.0 is the minimum: it uses `crypto-bigint 0.7.10`, patched for RUSTSEC-2026-0387 (timing variability in `crypto-bigint < 0.7.6`). CI runs `cargo deny check advisories`. | `p256` verifies public-key signatures only, so the affected secret-integer paths were not reachable, but the dependency is removed rather than ignored. |
| Frozen `tck-frame/v1` digest | `container::tests::sealed_bytes_match_the_frozen_digest` pins the SHA-256 of a seeded 3-chunk seal (padded to 4). No sibling implements `tck-frame/v1`, so this is a regression pin, not interop evidence. It changes only with a format version bump. `sha2` is a test-only dev-dependency, already in `Cargo.lock`. |
| XWing draft revisions and evidence | The vendored XWing / HKDF-SHA256 / ChaCha20-Poly1305 Base-mode fixture matches [`draft-ietf-hpke-pq-05` Appendix A.5](https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.html#appendix-A.5) at sequence zero across every field except the descriptive note. The production wrapper also exchanged fresh envelopes with independent implementations. The [encryption investigation](plans/RESEARCH-xwing-encryption.md) pins the tested revisions and distinguishes HPKE labeled derivation from standalone X-Wing seed derivation. Use both checks before changing either dependency or the envelope profile. |
| X-Wing sender authentication | `hpke 0.15.1` has no authenticated encapsulation for X-Wing: `OpModeS::Auth` and `OpModeR::Auth` panic rather than return `HpkeError`. keytog uses Base mode only, and `xwing_panics_on_authenticated_encapsulation` pins the behavior. Sender authentication must come from a signature over the envelope (ROADMAP Phase 3). |
| Epoch in AAD | A citem's AAD epoch and DEK wrap use the Castle epoch current when the object was created. Rotation leaves the citem and body unchanged. The new epoch key wraps the previous epoch key in a signed `castleEpochLink`; current members follow links backward to read old objects. A revoked member keeps old epoch keys but receives no new key, so it cannot follow the chain forward. | Re-encrypting bodies on rotation would make revocation cost grow with stored bytes instead of with the wrap count. The AAD still binds each object to its zone and creation epoch (`tck-frame/v1`). |
| `$bytes` decoding | Standard base64 (RFC 4648 §4). Padding is optional: padded input must be fully padded, and unpadded input must have no `=`. Non-zero trailing bits are ignored, as the reference does, so the decoded bytes are identical. Characters outside the alphabet and wrong padding are rejected. Uses `data-encoding` 2.11.1, already in the build through `cid`/multibase, so no new crate. Phase 2 needs it: Record CIDs for `prev` cover signature bytes. |

## Principal decisions (confirmed 2026-11-03)

| ID | Decision | Confirmed |
| --- | --- | --- |
| **D1** | Scope | ATProto-native Town/Castle/Keep CLI and library. No legacy Keybase server. Saltpack v2 is deferred, not part of the MVP. |
| **D2** | NSID namespace | Placeholder `dev.keytog.*`, parameterized in config. Phase 2 uses it for local/mock tests and the dedicated live smoke account; production Town records remain blocked until it is replaced with the production reverse-DNS domain. |
| **D3** | Keep independence | Strict R2: zero Castle-side wrap of Keep keys. Keep keys wrap only to principal devices and `pk_recovery`. |
| **D4** | PQ KEM | `hpke::kem::XWing` (`MLKEM768-X25519`) + `ChaCha20Poly1305` as the default KEM from Day 1. |
| **D5** | Town TAK | P-256 low-S signatures with `badge.blue` inline attestations. K-256 may be added later without changing the record shape. |
| **D6** | `did:plc` rotation keys | Remove the PDS from `rotationKeys` after account creation. Hold rotation keys offline. See the security warning below. |
| **D7** | Castle/Keep placement | Support both `PublicPdsAdapter` and `SpacePdsAdapter` behind `StorageAdapter`. |
| **D8** | Shamir threshold | Default 3-of-5 over $GF(2^8)$ (`vsss-rs`); configurable at init with $2 \le k \le n \le 10$. `K_root` derives the public `XWing` `pk_recovery` and is zeroized. Fewer than k shares *alone* reveal 0 bits of `K_root`; because `pk_recovery` is public, recovery security is computational (about 128-bit PQ against XWing inversion), not information-theoretic. An unbounded adversary can test candidate seeds against `pk_recovery`. |
| **D9** | Town write delegation | Principal TAK signs the manifest and vault-bound `town.write` delegations for one active online Publisher Key. The Publisher signs entries and `TownHead` updates; the TAK remains necessary for manifest changes and local anchors. Retain expired/revoked delegation history for verification. Multi-agent delegation certificates use the same structure later. Phase 2 head/manifest split clarified 2026-11-06. |
| **D10** | License & MSRV | `MIT OR Apache-2.0`, Rust 2024, MSRV 1.90 (corrected from 1.87 for `atproto-attestation` / `atproto-dasl` 0.14.5). |

**D6 security warning:** after account creation, remove the PDS key from the
`did:plc` `rotationKeys` list and keep the remaining rotation keys offline. A PDS
left in `rotationKeys` can rewrite the DID document and redirect the account;
the 72-hour PLC recovery window is the only mitigation. `keytog` never treats the
PDS as a trusted rotation authority. This warning must also appear in `README.md`
and any user-facing account-setup flow.

## Account access levels (UI prototype)

The prototype presents Town, Castle, and Keep as three columns. Each row is a
person identified by an ATProto handle. Several accounts can share one physical
device. Enrollment is one access check for the selected account.

For the next roadmap, Castle entry requires account verification by the Keep
owner or a delegated principal and a Castle key issued to that account.
The delegated principal role combines verification and key issuance. Each
Castle key explicitly includes Town entry. Revoking Town entry ends access
to protected Town and Castle items even with a retained credential. Public Town items remain
anonymously readable. Restricted Town items require active Town admission.
Ordinary Keep entry requires active Castle access and independent Keep
checks. D3 governs current wrapping.

Direct handover adds the successor as a full principal alongside the previous
owner. The successor explicitly revokes the previous owner's account to end
the overlap. Any three valid shares from the current five-share set unlock
all principal functions independently of an account. Recovery itself leaves
prior Castle revocations in place. The old recovery set can be revoked only
after a successful recovery drill using three issued replacement shares and
confirmation for all five shares. Evidence of confirmation is a future
ceremony decision.
The [planning document](plans/UI-AND-TESTING-ROADMAP-PLANNING.md) records
the original handoff rationale. The settled beta architecture decisions below
govern `#176`, `#183`, and `#184` (code for `#176` remains in draft PR #177 until
merged to `dev`).

### Beta architecture decisions (settled 2026-12-02)

| Area | Settled decision | Rationale |
| --- | --- | --- |
| Authority + PDS/Space topology | Unified beta model: the owner-operated private authority (`AccessStore` / `beta serve`) owns policy, fences, freshness, and signed protected item manifests; PDSes, Spaces, S3, and local directories plug into `ProtectedContent` strictly as untrusted ciphertext replicas. | Avoids maintaining two incompatible PDS-backed zone stacks while enforcing revocation freshness at one gate. |
| Public Town format | `keytog-app` reuses the audited alpha `TownRepository` format (`badge.blue` TAK/Publisher signing + `TownHead` + local anchors) directly against the public PDS, enforcing beta's `publisher` role on writes and remaining readable when the authority is offline. | Prevents wire-format duplication and keeps public Town independent of authority availability. |
| Spaces Public Beta (`@atproto/pds@0.6.1`) | Migrate Space refs/URIs to `at:space/{spaceDid}/{spaceType}/{skey}[/{authorDid}/{collection}/{rkey}]` (`#110`), re-pin the matrix to `@atproto/pds@0.6.1` (`fe4a2fe44c68`), and replace the static `SPACE_PUBLIC_BETA_HOSTS` list with runtime capability verification (`#atproto_kem` + `/xrpc/_health` `spacesMigration` + HTTPS/non-loopback + `--ca-file` opt-in for labs) while keeping retired alpha hosts blocked and `StaleMatrix` fail-closed (`#101`). | Supports the 1,300+ federated Spaces hosts and private labs without weakening staleness or alpha-host blocking. |
| Delegated custody boundary | Delegated principals verify accounts and grant forward Town/Castle admission immediately; historical item backfill requires an actor already holding those wraps (full principal / owner device or recovery quorum). | Keeps delegates out of historical DEK escrow while keeping admission immediate for new items. |
| Remote protected transport | `beta serve` authenticates remote devices with per-request P-256 device signatures (bound to `vaultId`, method, path, body digest, and replay-protected timestamp/nonce; OAuth stays identity-only at enrollment) and proxies protected ciphertext to/from `StorageAdapter`. | Enforces freshness and revocation fencing on every protected read/write without exposing OAuth tokens on content routes. |
| Shared app boundary & TCP API | Add `crates/keytog-app` (view models, commands, `DenialReason`, single-active-session zeroization) and `crates/keytog-api` (`hyper` loopback `127.0.0.1`, per-launch 256-bit bearer token, strict `Host`/`Origin`, metadata-only SSE `GET /v1/events`) and route `keytog beta` CLI through `keytog-app` before `#177` merges. | Prevents behavioral drift across CLI, TUI, Web, and Tauri while protecting localhost TCP listeners from CSRF/DNS rebinding. |
| Anti-oracle `DenialReason` | Account/zone denials return explicit reasons (`UnverifiedAccount`, `MissingCastleKey`, `TownAdmissionRevoked`, `AuthorityUnreachable`, `RevocationFenceActive`, `InsufficientRecoveryShares`, `WrongAccountForDevice`); unauthorized per-item lookups collapse uniformly to `ItemUnavailableOrDenied`. | Gives clear operator feedback at zone level without creating an existence oracle for private items or narrow grants. |
| Session, offline, alpha, & restore | Single active session in `keytog-app` (zeroize keys/plaintext and wipe open views on switch or revocation); unreachable authority leaves Public Town readable (`"Authority unreachable — public Town only"`) and fails closed on protected zones; alpha vaults fail closed before mutation; same-vault beta restore requires a current-state pin (`vaultId`, `revision`, `authorityStateCid`), while older backups require `--new-vault`. | Prevents stale-session leaks, silent downgrade to historical state, or accidental mutation of alpha vaults. |
| UI & parity layout | `crates/keytog-tui` (Ratatui, in-process + optional `--api-url`) in root workspace; `apps/web` (minimal strict TS + semantic HTML/CSS + Vite over HTTP/JSON); `apps/keytog-gui` (thin Tauri v2 wrapper excluded from root Cargo workspace with its own CI job). Verified by shared `tests/fixtures/beta-access/` parity and Playwright/Ratatui a11y gates. | Makes web first-class, keeps Tauri and Web identical, and isolates desktop WebView dependencies from headless Rust CI. |
| Beta UI Slice 1 & Slice 2 (`#184`) | Slice 1 MVP parity and Slice 2 mutations/ceremonies landed across `crates/keytog-app` (sealed `AuthorizedCommand` compile-time policy binding requiring `CommandAuth` + `FreshnessPolicy`), `crates/keytog-api` (Slice 2 `/v1/publish/*`, `/v1/revoke/*`, `/v1/recovery/*` endpoints), `crates/keytog-tui` (`ratatui`, `crossterm`), `apps/web` (`vite`, `typescript`, `eslint`, `typescript-eslint`, `@playwright/test` — no runtime JS framework, verified by `parity.spec.ts` and `slice2.spec.ts`), and `apps/keytog-gui` (`tauri = "2"`, `tauri-build = "2"`, `serde`, `serde_json`, `zeroize` in its standalone lockfile). Equivalent workflows are documented in `docs/BETA-UI-WORKFLOWS.md`. | Keeps web dependency surface minimal and zero-runtime-framework, enforces compile-time authorization contracts on all mutations, and isolates Tauri WebView dependencies from the headless root workspace. |
| Execution sequence | Land `#110` and `#101` on `dev` first, then finish and merge `#176` / PR `#177` before cutting `live-testing` (`#183`) and `user-interface` (`#184`). | Ensures Spaces compatibility and the shared `keytog-app`/`keytog-api` contract are stable on `dev` before downstream branches start. |

## Alpha implementation sequence

1. ~~Principal review of `plans/archive/RESEARCH-atproto-keybase.md` §9 and confirmation
   of D1–D10.~~ Completed 2026-11-03.
2. ~~Execute `plans/archive/PHASE-0.md` (workspace scaffold + four KAT slices at Seam
   1).~~ Completed 2026-11-03.
3. ~~Execute `plans/archive/PHASE-1.md` (`tck-frame/v1` chunk container + Adversary Byte
   Inspector at Seam 1).~~ Completed 2026-11-03.
4. ~~Plan Phase 2 (`StorageAdapter` + Town authenticity).~~ Completed
   2026-11-06 in `plans/archive/PHASE-2.md` and `plans/archive/PHASE-2-SPLIT.md`.
5. ~~Execute `plans/archive/PHASE-2.md` (storage seam, MIME gate, Town gate, local
   anchor log, and `TownRepository`).~~ Completed 2026-11-06.
6. ~~Apply Phase 2 post-completion hardening (upload CID check, XRPC timeouts,
   error redaction, append/update verification, anchor `O_NOFOLLOW`, and
   `SECURITY.md`).~~ Completed 2026-11-06.
7. ~~Plan Phase 3 (Castle / Ramparts).~~ Completed 2026-11-06 in
   `plans/archive/PHASE-3.md` and `plans/archive/PHASE-3-SPLIT.md`.
8. ~~Execute `plans/archive/PHASE-3.md` (Castle head, PUK chain, envelopes, epoch
   rotation, item/grant, auditor, cadence, and storage integration).~~
   Completed 2026-11-08: Track A 3.A1–3.A7 and Track B 3.B1–3.B6, including
   vectors, the repository, object/grant path, session executor, local-replica
   integration, and an ignored live-PDS Castle smoke test.
9. ~~Plan Phase 4 (Keep Gate & Shamir Disaster Recovery).~~ Completed
   2026-11-09 and revised 2026-11-18 in `plans/archive/PHASE-4.md` and
   `plans/archive/PHASE-4-SPLIT.md`: `KeepTrustPin` with pinned principal device
   `did:key` and prior-head active-signer transitions, genesis `K_root` →
   `pk_recovery` + 3-of-5 Shamir + zeroization, independent epoch-bound
   `K_keep_e` chain (`deviceId: Option<KeepId>` on `kenvelope`), encrypted
   singleton `KIP1` index with trailing session index CAS and `rebuild_index`
   crash recovery, offline access, and whole-Keep terminal library
   crypto-shredding.
10. ~~Plan Phase 5 (Multi-Replica Sync, Spaces, Restore Drill, and CLI).~~
    Drafted 2026-11-09 and revised 2026-11-22 in [the phase plan](plans/archive/PHASE-5.md)
    and [track split](plans/archive/PHASE-5-SPLIT.md). The implementation landed
    2026-11-23; live Public Beta and Space drills remain open. See the
    [file integrity and security gates](plans/archive/REVIEW-2026-11-22-PHASE-5-INTEGRITY.md).
11. ~~Plan Phase 6 (Adversarial Harness, Production Hardening, and
    Documentation).~~ Completed 2026-11-09 and revised 2026-11-18 in
    `plans/archive/PHASE-6.md` and `plans/archive/PHASE-6-SPLIT.md`: SPEC §17 adversarial
    harness split across Seam 1 (`analyze_view`) and Seam 2
    (`simulate_deployment`) + isolated `fuzz/` with deterministic corpus replay
    in CI (Track A), ATProto OAuth 2.1/DPoP with `use_dpop_nonce` retry,
    `S3ReplicaAdapter` over `reqwest` + AWS SigV4 with conditional-PUT journal,
    `pk_recovery` re-split with fresh `RootSeed` and mandatory epoch rotation
    to `e + 1`, backup-keys research, and `SpaceCompatStatus` default (Track B),
    and zone-reference docs + incident runbooks + usability tasks +
    `--allow-placeholder-namespace` release gate (Track C). Three-track split.
12. ~~Apply the Phase 2/3 review pre-Phase-4 fixes.~~ Completed 2026-11-17
    (`037da41`); see `plans/archive/REVIEW-2026-11-08-PHASE-2-3.md` §11.
13. ~~Execute `plans/archive/PHASE-4.md` (Keep gate).~~ Completed 2026-11-19: Tracks
    4.A1–4.A7 and 4.B1–4.B6, the eight-row §17.2 gate table, reference
    vectors, Lexicon declarations, and the ignored live-PDS Keep smoke.
14. ~~Execute `plans/archive/PHASE-5.md` (multi-replica sync, Spaces, restore drill,
    and CLI).~~ Implementation landed 2026-11-23; live Public Beta and Space
    drills remain open.
15. ~~Execute `plans/archive/PHASE-6.md` (adversarial harness, production hardening,
    and documentation).~~ Implemented 2026-11-26 on the Phase 5 base: all
    six tracks merged, 927 workspace tests plus three ignored live-profile
    tests, the seven-task usability suite, and the release gate. Residual
    live-profile and follow-up items are tracked by issues #101–#105; #106 and
    #107 are addressed.
