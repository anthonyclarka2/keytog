# Phase 2 and Phase 3 review plan

- **Status:** planned, not executed.
- **Date:** 2026-11-08.
- **Review base:** `0f133ff`, the code state the plan was checked against.
- **Phase 2 code:** `1ee12c9..8786fd1`.
- **Phase 3 code:** `ef489e2..c1c6b1b`.
- **Report:** `plans/archive/REVIEW-2026-11-08-PHASE-2-3.md`. The review writes and commits it.

This file is the plan only. Results go in the report. Edit this file only to correct the plan.

## Purpose

Find and prove defects in Phase 2 (storage seam and Town gate) and Phase 3 (Castle gate). The review covers:

- errors and defects;
- implicit state machines and missing commit points;
- design and seam problems;
- code smells;
- drift between code, specs, and docs.

The review proves and records defects. It does not fix them.

## Decisions

| Topic | Decision |
|---|---|
| Report | `plans/archive/REVIEW-2026-11-08-PHASE-2-3.md`, committed after the review. |
| Proof standard | Every finding that claims a defect gets a probe that decides it. |
| Nits | Recorded without probes. |
| Probes | Throwaway worktrees under `.worktrees/`. Never committed. |
| Reviewers | Six parallel read-only reviewers, R1 to R6. |
| Verification | The main agent re-reads every cited line for every High and Medium lead. |
| Fixes | None in this pass. |
| Keep readiness (Phase 4) | Deferred. Not in this plan. |

## 1. Scope

| | Phase 2 | Phase 3 |
|---|---|---|
| Commits | `1ee12c9..8786fd1` (11, including merges) | `ef489e2..c1c6b1b` (17) |
| `keytog-core` | `src/town/*`, `attest.rs` | `src/castle/*`, `wire.rs` (BlobRef move), `wrap.rs`, `container.rs`, `keys.rs` |
| `keytog-atproto` | `storage.rs`, `local.rs`, `pds.rs`, `mime.rs`, `anchor_store.rs`, `town_repo.rs`, `hostile.rs` | `castle_repo.rs`, `castle_checkpoint.rs`, `castle_session.rs`, `mime.rs`, `hostile.rs` |
| Tests | `keytog-core/tests/town.rs`; `keytog-atproto/tests/{pds,town_repo,live_pds}.rs` | `keytog-core/tests/castle*.rs`; `keytog-atproto/tests/castle_*.rs`; `live_pds.rs` |
| Specs | `plans/archive/PHASE-2.md`, `plans/archive/PHASE-2-SPLIT.md` | `plans/archive/PHASE-3.md`, `plans/archive/PHASE-3-SPLIT.md` |

Phase 1 code is out of scope except the shared primitives Phase 3 changed. Keep and the CLI are out of scope.

Source of truth, in order: `CONTEXT.md` non-negotiables and decisions; `PHASE-2.md` and `PHASE-3.md`; the SPLIT contracts; `STATE-MACHINES.md` and `REVIEW-2026-11-07-STATE-MACHINES.md`; `SECURITY.md`; code. Where two sources disagree, record the disagreement as a finding (L20).

## 2. Accepted limits

These are not defects unless code contradicts them:

- Entries in `SECURITY.md` "Known limitations", except the stale bullet at `SECURITY.md:86-87` (L20).
- SM-11, SM-12, SM-13 (documented trust limits).
- SM-15 (test-only hostile wrapper).
- The single-process contract for the local replica and the anchor log.
- PDS commit and MST verification (Phase 5).
- No trusted time and no external anchoring.

## 3. Calibration

### 3.1 Refuted during recon (do not report)

| Candidate | Evidence |
|---|---|
| Future `senderHeadSeq` accepted | `castle/record.rs:47` rejects a sequence above the head's. |
| Non-canonical `CastleId` accepted | `castle/id.rs:75` re-encodes and compares. Test at `id.rs:122-132`. |
| Concurrent PDS refresh double-refreshes | `pds.rs:566-576` re-checks the used token under `refresh_lock`. |
| Castle head size cap runs after parse | `castle_repo.rs:957-960` caps record bytes inside `parse_castle_record`. |
| App password leaks in login errors | `pds.rs:308-320` redacts the password from the XRPC message. |
| Panics in production code | Awk over non-test code finds no `unwrap`, `expect`, `panic!`, `unreachable!`, `todo!`, or `unimplemented!`. |
| `unsafe` in Phase 2 or 3 | None found by grep. |
| Phase 3 added dependencies | `git diff ef489e2..c1c6b1b` on manifests and `Cargo.lock` is empty. |
| Forward-only copy missing | `USER-MISTAKES.md:131,203,314`; `ONTOLOGY.md:266,308,347`. |
| Anchor log torn line | `anchor_store.rs:104-109,132-163` tolerates and repairs it. |
| Secret `Debug` leaks | `EpochKey` redacts (`keys.rs` test at line 213); `CastleObject` redacts (`castle_repo.rs:313-322`). |

### 3.2 Verified controls

- `Cenvelope::open_verified` calls `verify` first (`castle/envelope.rs:212-218`). `verify` checks the principal sender, the sender's activity at the claimed sequence, and the signature (`envelope.rs:174-205`).
- `Cenvelope::seal` refuses a signer that is not an active principal device at the head sequence (`envelope.rs:62-65`).
- `check_successor` enforces `prev`, epoch steps, principal continuity, and history immutability (`castle/head.rs:687-776`).
- Castle mutations take `CheckedCastleState`, which only `require_checked` builds (`castle_repo.rs:187-195`).
- `StoredCastleHead::from_parts` binds the CID to the head (`castle_checkpoint.rs:49-55`).
- `load_state` runs the auditor before it appends the checkpoint (`castle_repo.rs:531-554`).
- `CastleRotation::build` reopens the epoch link and compares it with the current key (`castle/rotation.rs:95-98`).
- PDS: no redirects (`pds.rs:275`); streamed reads with byte caps (`pds.rs:915-960`); DID check on refresh (`pds.rs:614-616`).
- Anchor log: `O_NOFOLLOW` on every open (`anchor_store.rs:88,137,182`); owner-only creation (`:62`); 16 MiB read cap (`:97-102`); monotonic check (`:121-126`); partial-line repair (`:132-163`).
- Town: `initialize` is one `apply_writes` (`town_repo.rs:106-119`); `update_manifest` snapshots before reads and commits with a CAS (`:136`, `:154-168`); `load` enforces strictly increasing rkeys, cursor-loop detection, and caps (`:199-245`).
- `CastleId::from_text` rejects non-canonical text (`castle/id.rs:60-79`).

### 3.3 Open checks

These are assigned to reviewers. They are not findings yet.

- Verify-before-open in `PukRotation::open_previous_verified` (`envelope.rs:673`), `CastleEpochLink::open_verified_previous` (`:863`), `Citem::open_verified` (`item.rs:289`), `Citem::open_mousehole_verified` (`:309`), `Grant::open_verified` (`:556`), `unwrap_dek`, and `unwrap_previous_epoch`.
- Fields of `PukRotationPlan` and `DeviceRevocationPlan`, which derive `Debug`.
- Nonce sources in `wrap_dek`, `wrap_previous_epoch`, `seal_secret`, and `container`.
- Length checks in `castle/zone.rs` and arithmetic in `castle/payload.rs` decode.
- Randomness source and bias in `JitterPolicy::sample` (`castle/cadence.rs`).
- `live_pds.rs`: password file mode and DID check order.
- Whether `CastleKeyring::insert_epoch` silently overwrites.
- Use of `OpModeS` and `OpModeR` (must be absent in production).
- Journal ordering in `local.rs`.
- `town/writer.rs`, `town/verifier.rs`, and `town/validate.rs` details.
- DID validation in `TownTrustPin::new` (`town/pin.rs`).
- Symlink races in `ensure_directory` (`castle_checkpoint.rs`, `anchor_store.rs`).

## 4. Leads

A lead is a hypothesis from reading the cited code. Reviewers and the main agent must re-read the lines. The probe decides. The start severity is a guess that verification may change.

| ID | Start | Lead | Location | Probe (CONFIRMED means the bug is real) |
|---|---|---|---|---|
| L1 | High | A stale `CheckedCastleState` can still write after a head transition. The type is `Copy`. `update_head` takes it by reference. `append_item` and `append_grant` do not CAS the head, and `Citem::verify` accepts any epoch up to the head's. | `castle_repo.rs:202`, `:577-581`, `:649-658`; `item.rs:248-260` | Revoke a member with `update_head`, then call `append_item` with the state from before the revocation. CONFIRMED if the append succeeds. |
| L2 | High | `update_head` commits a staged set that fails the auditor. It verifies each record on its own and never runs `CastleAuditor::audit`. `initialize` does run it. | `castle_repo.rs:577-641`; compare `:364-373` | Stage a rotation that omits one current-epoch `cenvelope`. CONFIRMED if `update_head` returns `Ok` and the next `load_state` fails. |
| L3 | High | `EpochKey` has no epoch field. `Citem::reseal` and `Citem::seal` trust the caller's key. A no-op rewrite with another epoch's key commits an object no reader can open, under a successful CAS. | `keys.rs:36,46`; `item.rs:152-190`; `castle_session.rs:194-210` | Reseal an old-epoch citem with the current epoch key. CONFIRMED if `put_record` succeeds and `load_object` then fails. |
| L4 | High | A torn final line makes the Castle checkpoint unreadable. `heads()` parses every line strictly, and `append` reads through `latest()` first. The anchor log tolerates the same tear. | `castle_checkpoint.rs:144-182`, `:221-244`; contrast `anchor_store.rs:104-163` | Write one valid line and one torn line, then call `latest()`. CONFIRMED if it returns `Err`. |
| L5 | Medium | `StoredCastleHead::new` and `from_parts` accept unverified heads. Older log lines are never TAK-verified. This is the SM-2 bug class. | `castle_checkpoint.rs:38,49,170-178`; `castle_repo.rs:477-481` | Append a head with a forged signature. CONFIRMED if `append` returns `Ok`. |
| L6 | Medium | Test-only transitions and stale `allow`s. The `allow(dead_code)` comments say revocation plans use these helpers. Tests use `with_member_removed`, `with_device_removed`, and `re_sign`. Production uses `with_member_removed_at_new_epoch` and `with_device_removed_at_new_epoch`. | `head.rs:431,456,616` (allows); `:432,457,617` (helpers); `:846,892` (production); `envelope.rs:1062,1088`; `item.rs:950` (test module starts at 604); `head.rs:1163-1199` (test module starts at 1114) | Remove the three allows in a worktree and run clippy with `-D warnings`. CONFIRMED if `dead_code` fires. Also diff each test helper against its production counterpart. |
| L7 | Medium | The checkpoint store's successor check is weaker than the core check. It checks sequence, `prev`, and epoch regression. It skips history checks. At equal sequence it compares CIDs but not epochs. | `castle_checkpoint.rs:194-219`; core `head.rs:687-776`, `audit.rs:46-73` | Append a successor that clears `removed_at_seq` on a removed device. CONFIRMED if the store accepts it. |
| L8 | Low | `_ => {}` in `load_state` silently ignores any future `CastleCheckpointStatus` variant that should be persisted. | `castle_repo.rs:544-554` | In a worktree, add a variant to the core enum. CONFIRMED if the crate compiles with no error at the match. |
| L9 | Medium | `VerifiedCastleHead` does not record the trust pin it was verified under, and it dereferences to `CastleHead`. A verified head can be used with a different pin. | `head.rs:238-256`; use sites in `envelope.rs` | Verify a head under pin A, then verify a record under pin B with the same vault and a different TAK. CONFIRMED if the record verifies. |
| L10 | Low | Rotation takes caller-supplied epoch and PUK keys. Nothing requires CSPRNG output or a non-zero key. `EpochKey::from_bytes` and `Puk::from_seed` are public. | `rotation.rs:17-60,116`; `castle/keys.rs:44`; `keys.rs:46` | Rotate with an all-zero next epoch key. CONFIRMED if it succeeds. This is an API-shape finding, so severity stays Low. |
| L11 | Medium | `update_manifest` accepts any higher manifest sequence. Core `revise` increments by exactly one. | `town_repo.rs:143-145`; `town/manifest.rs:104-107` | Revise from sequence 1 to sequence 5 through `update_manifest`, with valid TAK signatures. CONFIRMED if it succeeds. |
| L12 | Medium | Any refresh failure marks the session `Dead` permanently, including transport errors and 5xx responses. | `pds.rs:584-594` | Mock `refreshSession` with a 503, then with a connection reset. CONFIRMED if the next call fails with `Auth` without retrying the refresh. |
| L13 | Low | `load_object` returns `ResourceLimit` when there is no matching grant and `grants().len() >= max_grants`, even if the scan was complete. | `castle_repo.rs:906-908` | Create exactly `max_grants` grants, none for this member. CONFIRMED if the error is `ResourceLimit`, not `NotGranted`. |
| L14 | Medium | `validate_static` accepts a head in which an active member has no active device, or the principal has no active device. `CastleHistoryLimits` has no ceiling, so callers can pass any cap. | `head.rs:27-47`, `:953-1037` | Build a head with either shape under a valid TAK signature. CONFIRMED if `verify` accepts it. Separate probe: limits of `usize::MAX`. |
| L15 | Low | `CastleSessionExecutor::execute` checks counts after writes. Its upload count comes from plan arithmetic, not from observed `upload_blob` calls. | `castle_session.rs:136,158,193,214-218` | Wrap the adapter in a counting layer and compare observed calls with the outcome. CONFIRMED if they can diverge, or if a failure after the first `put_record` leaves committed items. |
| L16 | Low | The blob size and CID rule is implemented four times, with different strictness. | `castle_repo.rs:830-869`; `castle_session.rs:254-259`; `mime.rs:42,96` | Find which layer rejects a wrong-size blob, and whether the rejection comes before or after the upload. CONFIRMED if an upload happens before the rejection. |
| L17 | Low | The app password is copied into non-zeroizing carriers during login: a `serde_json::Value` (`pds.rs:295-298`), then a byte `Vec` from `serde_json::to_vec` (`:457`). The project rule is to wrap secrets in zeroize types. | `pds.rs:295-298,457` | Compile probe: pass the `json!` body to a function with the bound `T: zeroize::ZeroizeOnDrop`. CONFIRMED if it fails to compile. |
| L18 | Low | `initialize` cannot be retried after a partial failure. Envelopes use `create_record`, so a retry after the first envelope returns `AlreadyExists`. | `castle_repo.rs:341-407` | Fail the adapter after the first envelope, then retry `initialize`. CONFIRMED if the retry returns `AlreadyExists`. No spec requires retry, so severity stays Low. |
| L19 | Low | `sync_directory` discards errors with `let _ =`. The durability claim covers the file but not the directory entry. | `anchor_store.rs:195-199`, call at `:161`; `castle_checkpoint.rs:126` | Static probe: `cargo clippy -p keytog-atproto -- -W clippy::let-underscore-must-use`. CONFIRMED if the lint fires at these lines. |
| L20 | Low | Documentation and plan drift, listed below. | See list | Grep evidence showing both sides of each contradiction. No code probe. |

L20 items:

- `plans/archive/PHASE-2-SPLIT.md` lists `apply_writes` as the only `StorageAdapter` write. The code adds `repo_revision`, `apply_writes_at`, and `StoreRevision`. None of the four phase docs or `CONTEXT.md` records the change. Grep confirms.
- `plans/archive/PHASE-2-SPLIT.md:47-48` lists a `repo_export` module. No such file exists; export lives in `pds.rs`.
- `plans/archive/PHASE-3-SPLIT.md:33-34` lists test files `castle_cadence.rs` and `castle_epoch_links.rs`. Neither exists.
- `plans/archive/PHASE-3-SPLIT.md:156-158` names `remove_member` and `remove_device`. The code and `PHASE-3.md:766` use `revoke_member` and `revoke_device`.
- `plans/archive/PHASE-3.md:703` names `CastleHead::rotate_epoch`. The code defines it on `VerifiedCastleHead` (`castle/rotation.rs:308`).
- `plans/archive/PHASE-3.md:703-705` says the white-box `re_sign` fixture is replaced once 3.A5 lands. `castle/envelope.rs:1062,1088` still use it.
- `plans/archive/ROADMAP.md:198-201` calls SM-16 "Partially fixed". `plans/STATE-MACHINES.md` marks SM-16 "Encoded". `CONTEXT.md:106-107` says SM-16 "remain".
- `SECURITY.md:86-87` lists "Castle/Keep sender authentication, fixed write cadence, and timing jitter" as a Phase 3 and 4 limitation. Phase 3 ships the Castle part. Keep stays in Phase 4. This matters for Phase 3 completion criterion 11.

Lead-to-worktree assignment: see section 6.4.

## 5. Work packages

Each reviewer loads the listed skills and reads every file it cites. Reviewer output is leads, not findings.

### R1 Spec conformance

Inputs: `plans/archive/PHASE-2.md` (slices 2.B1 to 2.B5 and 2.A1 to 2.A6; the six attacks at lines 252 to 265; additional assertions at 267 to 298; completion at 622 to 660). `plans/archive/PHASE-2-SPLIT.md`. `plans/archive/PHASE-3.md` (wire shapes 93 to 321; AAD 323 to 361; core flows 382 to 510; freshness 511 to 568; cadence 569 to 622; slices 623 to 1035; completion 1036 to 1079; risks 1081 to 1128). `plans/archive/PHASE-3-SPLIT.md`.

Checks:

- Build a requirement matrix. Make one row for each sentence in the slice sections that says must, shall, rejects, requires, or fails. Columns: REQ, spec line, code location, test name, status (met, partial, missing, drifted). The matrix may exceed the 700-word limit.
- Byte layouts: `castle/aad.rs` against `PHASE-3.md:335-357` (labels with a trailing NUL, field order, widths, zone byte, big-endian u64, safe-integer range).
- Wire sizes: KeyEnvelope 1,168 bytes (1,120 plus 48); `wrappedDek` 72 bytes; CKP1 header cap 4,096 bytes; header length u32 big-endian.
- Keys: 26-character lowercase base32 for Castle identifiers and rkeys; 12-digit zero-padded for Town entries.
- Timestamps: canonical UTC RFC 3339 at exact millisecond precision for Town. No `createdAt` or `issuedAt` in Castle records.
- Blobs: 1 to 64 entries, each exactly 1 MiB, generic MIME type, blessed CIDv1.
- Limits: every public entry point calls `.validate()`. Known call sites are `castle_repo.rs` 422, 471, 694, 756; `town_repo.rs` 60, 192; `local.rs` 115, 291, 386; `pds.rs` 117, 167. Confirm none is skipped.
- Interface names against the SPLIT contracts (L20).
- ATProto record shapes: `$type`, `$bytes`, `$link`, blob reference, AT-URI parsing, `deny_unknown_fields`.

Skills: `atproto`, `code-review` (Spec axis), `review-cheat-sheet`, `review-accuracy-calibration`.

### R2 State and commit points

Inputs: `plans/STATE-MACHINES.md`; `plans/archive/REVIEW-2026-11-07-STATE-MACHINES.md`; `.agents/skills/state-machine-review/SKILL.md`; commits `2bbd1c3` and `4fbef3a`; the modules in section 1.

Checks:

- Verify each registry row (SM-1 to SM-18): enforcement site, commit point, recovery path, named test. Confirm each named test exists.
- Model these machines, which the registry omits or underspecifies:
  - M-a Castle checkpoint store: tear, crash, reader locking, `new` and `from_parts`, older-line verification, the 16 MiB cap.
  - M-b `CheckedCastleState` lifecycle: `Copy`, not invalidated by `update_head`, no head CAS in `append_item`.
  - M-c `update_head`: staged-set completeness, per-record verify versus the auditor, checkpoint append after the CAS, and what happens when that append fails.
  - M-d Plan to `CastleUpdate` assembly: caller-assembled parts can disagree with the plan.
  - M-e Session executor: plan versus observed calls, post-write checks, no-op CAS, key and epoch pairing.
  - M-f PDS session: Active and Dead, `refresh_lock`, transient versus auth failure, write retries.
  - M-g Town manifest revision: `>` versus `+1`, `swapCommit`, `snapshot_revision` ordering.
  - M-h Town writer and verifier cursors (`&mut self`, `finish(self)`).
  - M-i Local replica journal: validate, journal, apply, delete; recovery on open; directory fsync after rename and unlink.
  - M-j Anchor log: repair is present; no interprocess lock.
  - Also: `initialize` partial-failure states, and whether `VerifiedCastleHead` is bound to its pin.
- Method: the seven steps of `state-machine-review`. For each bypass, name the misuse, the commit point, and the probe.

Skills: `state-machine-review`, `concurrency-patterns`, `error-handling-patterns`, `code-review` (State axis).

### R3 Security and cryptography

Inputs: `CONTEXT.md` non-negotiables; `SECURITY.md`; `castle/{keys,zone,aad,envelope,item,record,id,payload,rotation}.rs`; `wrap.rs`; `keys.rs`; `p256.rs`; `attest.rs`; `town/{keys,sign,didkey,pin,validate}.rs`; `pds.rs`; `local.rs`; `anchor_store.rs`; `castle_checkpoint.rs`; `live_pds.rs`.

Checks:

- Verify-before-open: confirm every unwrap path in section 3.3 runs signature verification first.
- AAD: every seal and open goes through a shared encoder. No ad hoc AAD at call sites.
- Nonce sources: OS entropy only, in `wrap_dek`, `wrap_previous_epoch`, `seal_secret`, and `container`. No counters.
- Zeroization: every secret-bearing type, and every stack or heap copy of secret bytes (section 11 lists known copy sites).
- Debug and Display: check every derived `Debug` on a type that holds secrets, starting with `PukRotationPlan` and `DeviceRevocationPlan`. Check the text of `CastleError`, `StorageError`, and `TownError`.
- Public constructors that accept raw key material.
- Transport: HTTPS only, loopback exception, host parsing for `localhost.` and `[::1]`, byte caps, upload CID check, and a CID check on `get_blob` in the adapter.
- File security: `O_NOFOLLOW` and owner-only modes on every open; directory modes; symlink handling in `local.rs`.
- Denial of service: caps applied before allocation; growth of logs.
- Live test: code review only. Check password file mode, DID check before writes, and vault-scoped cleanup.
- `OpModeS::Auth` and `OpModeR::Auth` panic with X-Wing (CONTEXT.md). Grep confirms they are unused in production.
- Optional tool: `bash ~/.agents/skills/code-quality/scripts/security-scan.sh --project-root <repo> --language rust`. Semgrep is not installed; record the scan as skipped.

Skills: `security-patterns-code-review`, `ai-generated-code-review` (check APIs against the versions in `Cargo.lock`), `error-handling-patterns`, `review-code-quality-process` (security dimension), `code-quality`.

### R4 Rust and API design

Inputs: all modules in section 1.

Checks:

- Typestate soundness: `CheckedCastleState` (`Copy`); `VerifiedCastleHead` (no pin, `Deref`); `StoredCastleHead` (unverified constructors); `TownWriter` (`&mut self`); `TownVerifier` (`finish(self)`).
- Public surface: `pub` fields on limit and config structs; `#[non_exhaustive]` on public enums and structs; constructors that skip validation.
- Errors: `#[source]` chains; lowercase messages; `# Errors` sections on public fallible functions.
- Async: `#[async_trait]` on `StorageAdapter`, `CastleHeadStore`, and `AnchorPublisher`. Decide whether `dyn` use needs it. Check for locks held across `.await`.
- Casts: prefer `u64::try_from` over `as` for `usize` to `u64` (section 11 lists sites). No narrowing casts were found.
- Lints: `cargo clippy -p keytog-core -p keytog-atproto --all-targets --locked -- -W clippy::pedantic`, grouped by lint and limited to Phase 2 and 3 files. Review every `allow` and `expect` in those files.
- Clones: whole-value clones such as `castle_repo.rs:965`.

Skills: `rust-review`, `rust-review-patterns`, `rust-best-practices`, `rust-skills`, `type-system-patterns`, `concurrency-patterns`, `error-handling-patterns`.

### R5 Seams, design, and smells

Inputs: all modules in section 1.

Checks:

- Module sizes and responsibilities. `castle/envelope.rs` has about 980 production lines covering four record types, two resolvers, and chain walkers. `castle/head.rs` covers the data model, validation, transitions, and `re_sign`. `castle_repo.rs` has six operations plus helpers. `local.rs` covers replica, journal, archive, and locks. `pds.rs` covers transport, session, XRPC mapping, and the adapter. `storage.rs` covers the trait, memory adapter, and validators.
- Deletion test on `CastleRepository`, `TownRepository`, `CastleAuditor`, and `CastleSessionExecutor`. Several are unit or near-unit structs.
- One-implementation seams: `AnchorPublisher` and `CastleHeadStore` each have one production implementation. Check whether test fakes justify the trait.
- Data clumps: (trust pin, head, key, signer) recur across the Castle APIs. Propose a context value or plan object.
- Duplication: blob verification (L16); `check_successor` (three copies); four limits structs with similar `validate`; `parse_at_uri` in two modules.
- `update_head` takes four caller-assembled parts instead of a plan object.
- Smell baseline from `code-review`: Mysterious Name, Duplicated Code, Feature Envy, Data Clumps, Primitive Obsession (`u64` sequences, `String` CIDs and DIDs), Repeated Switches, Shotgun Surgery (count files changed to add one record type), Divergent Change, Speculative Generality (`has_expected_types`, the hostile log), Middle Man.
- `similarity-rs` is not installed. Use grep for duplicate search. Do not install tools during the review without approval.

Skills: `codebase-design` (with `DEEPENING.md` and `DESIGN-IT-TWICE.md`), `code-design-patterns` (rubric in `references/07-evaluation-rubric.md`), `review-solid-clean-code`, `code-review` (Standards axis), `review-efficiency-patterns`.

### R6 Tests, documentation, and drift

Inputs: all tests in section 1; `plans/`; `CONTEXT.md`; `ROADMAP.md`; `ONTOLOGY.md`; `SECURITY.md`; `USER-MISTAKES.md`; `README.md`; `scripts/*_vectors.mjs`.

Checks:

- Map each named negative test in the specs to a test function. Flag named tests that do not exist.
- Tautology scan: assertions that recompute the expected value with the code under test.
- Vectors: fixtures come from the independent JS harness. Check that each fixture's note records the library versions.
- Concurrency tests: check for MemoryAdapter batches (present, `storage.rs:849-865`), two appends from the same head, two head updates, and journal crash points. A torn Castle checkpoint line has no test (confirms L4).
- Mutation results (section 10).
- Doc accuracy, audit mode only: status claims and counts in `CONTEXT.md`, `ROADMAP.md`, `SECURITY.md`, and `README.md`. Do not rewrite.
- Phase 3 completion criterion 11: the listed docs reflect shipped behavior. Check `ONTOLOGY.md` terms (`Castle revoke`, `CastleAuditor`, `VerifiedCastleHead`, `CheckedCastleState`). Check whether `SECURITY.md` states the single-process limit for the Castle checkpoint.
- Repo hygiene, not defects: `.worktrees/phase-2-storage` and `.worktrees/phase-2-town` are clean and merged. `.agents/skills/state-machine-review/` duplicates the global copy.

Skills: `testing-patterns`, `tdd`, `code-documentation-patterns`, `review-prose` (audit mode only), `domain-modeling`, `review-feedback-quality`.

## 6. Execution

### 6.1 Preflight

```sh
git status --short
git rev-parse --short HEAD
git worktree list
rustup toolchain list
```

Expect a clean tree, `0f133ff` (or the plan commit on top of it), the two existing Phase 2 worktrees, and toolchain 1.90.0 present. Do not remove the existing worktrees during the review.

### 6.2 Phase A: review

- Launch R1 to R6 as `reviewer` subagents with `background=true`. One per package.
- Each prompt contains its package text, the commit ranges, the output contract (section 8), and the instruction to load the listed skills and read every file it cites.
- Reviewers read the main checkout and do not build. They run without worktrees because they never write. This keeps the AGENTS.md purpose (isolate writes).
- The main agent runs gates while they work (section 10). Do not poll. Completion arrives as a notification.

### 6.3 Phase B: verification

- Triage each report. Merge duplicates by root cause, not by symptom.
- For every High and Medium candidate: re-read the cited lines; search for guards, locks, and tests that cover the path; try to disprove the claim.
- Assign `F-###` IDs. Record each refuted candidate with its counter-evidence.

### 6.4 Phase C: probes

Create the worktrees below, detached at `0f133ff`. Create `phase-2-review-town` only when a `town/*` finding needs a probe.

```sh
git worktree add --detach .worktrees/phase-2-review-storage 0f133ff
git worktree add --detach .worktrees/phase-3-review-castle-core 0f133ff
git worktree add --detach .worktrees/phase-3-review-castle-storage 0f133ff
```

Lead assignments:

- `phase-2-review-storage`: L11, L12, L17, L19.
- `phase-3-review-castle-core`: L6, L9, L10, L14.
- `phase-3-review-castle-storage`: L1, L2, L3, L4, L5, L7, L8, L13, L15, L16, L18.
- `phase-2-review-town`: `town/*` findings from reviewers, if any.
- L20 (docs): main checkout, grep evidence, no worktree.

Rules:

- One `general` subagent per worktree. It edits only its own worktree.
- Probe names: `review_probe_F###_<slug>`. Put probes in the closest existing test file, or in a new `tests/review_probes.rs` inside the worktree.
- Run `cargo test -p <crate> --locked review_probe_ -- --nocapture`.
- Each probe ends as CONFIRMED, REFUTED, or INVALID (section 7). INVALID means the probe is wrong; fix it and rerun. It does not count.
- Two agents never share a worktree. Do not copy `target/` between worktrees.
- Commit nothing from the probes.
- After the report is written: `git worktree remove --force .worktrees/<name>` for each, then `git worktree prune`.

### 6.5 Phase D: report and commit

- Write `plans/archive/REVIEW-2026-11-08-PHASE-2-3.md` using the outline in section 9.
- Paste gate output with the exact command, the exit status, and the counts. Compare the test count with the 389 reported in commit `c1c6b1b`.
- Commit the report alone. Follow the `using-git` skill: imperative subject, wrapped body, and the `Co-authored-by` trailer.
- Registry and doc corrections go in a separate follow-up commit. This review does not edit them.

## 7. Probe catalogue

| Finding class | Probe | CONFIRMED when | REFUTED when | INVALID when |
|---|---|---|---|---|
| Behavior bypass | Runtime test that asserts the correct rejection or result | The bad operation succeeds, or the bad state commits | The correct rejection occurs | Setup or test code is wrong |
| Typestate or API hole | Test that calls the bypass path with normal types | The bypass compiles and its assertion fails | The types reject the bypass at compile time | A compile error unrelated to the bypass |
| Stale allow or test-only code | Remove the `allow` in the worktree; `cargo clippy -p <crate> --all-targets --locked -- -D warnings` | A lint fires at the cited item | No lint fires | Clippy fails for another reason |
| Missing invariant | Craft an object that breaks the invariant but has a valid TAK signature; expect rejection | The object is accepted | The object is rejected | The object cannot be signed |
| Resource limit | Oversized or extra input; expect `ResourceLimit` before allocation | Accepted, or the error comes after the allocation | Early `ResourceLimit` | Setup error |
| Redaction | Format the value with `{:?}`; assert secret bytes are absent | Secret bytes appear | Absent | Not applicable |
| Concurrency | Two tasks released by a barrier; assert one commit | Both commit | Exactly one commit | Deadlock or setup error |
| Zeroization (static type probe) | Pass the carrier to `fn assert_zeroize<T: zeroize::ZeroizeOnDrop>(_: &T) {}` | Compile error on the bound | Compiles | Not applicable |
| Swallowed result (static) | `cargo clippy -p <crate> -- -W clippy::let-underscore-must-use` | The lint fires at the cited line | No lint at that line | Not applicable |
| Test gap | `cargo mutants -p <crate> --file <path>`; check whether a mutant on a security check survives | A mutant survives on a security check | The mutant is killed | Not applicable |
| Doc drift | grep or `cargo test -- --list`, quoting both sides | Both quotes are present and contradict each other | One side is wrong | Not applicable |

A CONFIRMED result is the only way to reach C4 confidence. Static and doc-drift evidence can reach C3 with exact quotes.

## 8. Finding format and calibration

Reviewer output (700 words or fewer, except R1's matrix), one entry per candidate:

```
ID: R<n>-<k>
Severity: Critical | High | Medium | Low | Nit
Axis: Spec | State | Security | Rust | Design | Tests | Docs
Location: file:line(-line)
Claim: one sentence
Trace: one to three steps, from call to state to bad outcome
Probe: type and assertion
Counter-evidence searched: guard, lock, or test with file:line, or "none"
```

Final finding fields: ID, severity, confidence (C4 with a CONFIRMED probe), axis, location, trace, probe name and result, fix class (typestate, CAS, checkpoint, lock, runtime guard, document, refactor, test), window (fix now, before Phase 4, before Phase 5, documented, or no action), test to add, and registry impact.

Severity rules:

- Confidentiality or integrity, confirmed, with no compensating guard: High or Critical.
- Permanent loss of availability (bricked state): High.
- Typestate or invariant gap: Medium.
- Smells and documentation: Low.
- Style: Nit.

Deduplicate by root cause. For example, L1 and L2 may share a fix: the commit path should re-derive state rather than trust the caller.

## 9. Report outline

`plans/archive/REVIEW-2026-11-08-PHASE-2-3.md`:

1. Verdict: one paragraph. Name the highest-impact confirmed issues and state whether the Phase 2 and Phase 3 claims hold.
2. Scope and method: commit ranges, the six packages, probe counts, and what could not run (live PDS, Semgrep, similarity-rs, and any other missing tool).
3. Gate evidence: exact commands, exit statuses, test count, mutation counts.
4. Lead disposition: each L-ID with CONFIRMED, REFUTED, or INVALID, and the worktree and commit used.
5. Findings table: sorted by severity, with probe results.
6. Refuted candidates and verified controls, updated with probe outcomes.
7. Spec and documentation drift: the L20 items plus anything R1 and R6 add.
8. Proposed registry delta: new `SM-*` rows for M-a to M-j that prove real, and a corrected SM-16 status. Applied later.
9. Test gaps: named tests that do not exist and mutants that survive on security checks.
10. Follow-up order: fixes by window, without doing them.
11. Limits (section 13).

## 10. Gates and tools

Gates, run in the main checkout, with output pasted into the report:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --locked -- --list 2>/dev/null | grep -c ': test'
cargo check --workspace --all-targets --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo deny check
cargo +1.90.0 check --workspace --all-targets --locked
cargo machete
typos
grep -rn 'OpModeS\|OpModeR' crates --include='*.rs'
```

If `cargo deny` needs network access and none is available, record it as not run.

Mutation testing, time-boxed. Record counts only:

```sh
cargo mutants -p keytog-core --file crates/keytog-core/src/castle/head.rs
```

Repeat for `castle/envelope.rs`, `castle/audit.rs`, `castle/rotation.rs`, `castle/item.rs`, `castle/cadence.rs`, `town/validate.rs`, `town/writer.rs`, and `town/verifier.rs` (with `-p keytog-core`). Repeat for `castle_repo.rs`, `castle_checkpoint.rs`, and `town_repo.rs` (with `-p keytog-atproto`).

Tools: `typos`, `cargo-machete`, `cargo-mutants`, `cargo-deny`, and `cargo-llvm-cov` are installed. `similarity-rs` and `semgrep` are not. Toolchains 1.90.0 and 1.99.0 are installed.

## 11. Nits (recorded, not probed)

- `castle/rotation.rs:83,96` compare epoch key bytes with `==` and `!=`. These are keys, not authenticators.
- `castle_repo.rs:965` clones the whole record value before deserializing.
- Stack copies of key bytes: `castle_repo.rs:881`; `castle/envelope.rs:900,914,949,964`; `castle/rotation.rs:116`.
- `as` casts from `usize` to `u64`: `pds.rs:918`, `anchor_store.rs:159`, `castle_repo.rs:836,860`, `mime.rs:42,96`, `local.rs:846`, `storage.rs:453`.
- Five `#[allow(clippy::too_many_arguments)]`: `castle_session.rs:118,227`, `castle/rotation.rs:172`, `castle/aad.rs:105`, `container.rs:471`.

## 12. Deferred

- Keep readiness (Phase 4 seams). Add later as a separate package or plan, after the Phase 3 findings have dispositions.

## 13. Limits

- The live PDS test is not run. There are no credentials. Reviewers check its code only.
- These are engineering findings, not a cryptographic proof and not an external audit.
- Castle has no sibling implementation to check against. Only the independent record CIDs and AAD vectors apply (CONTEXT.md).
- Miri does not apply: there is no `unsafe` in scope.
- A probe proves one behavior. A clean probe does not prove the absence of other defects.
- Keep and the CLI are not reviewed.

## 14. Changes from the chat draft

- L17 (login echo) was refuted: `pds.rs:308-320` redacts the password. It is replaced by a new L17 (password in non-zeroizing carriers).
- The worktree names follow the repo's track convention (`phase-<n>-<track>`, as in `PHASE-2-SPLIT.md` and `PHASE-3-SPLIT.md`), not the earlier `p2-` and `p3-` names.
- The clippy lint is `clippy::let-underscore-must-use`, confirmed in the installed clippy.
- Five `too_many_arguments` allows, not six.
- `CONTEXT.md:74` (243 tests) is a Phase 2 completion count, not drift. Phase 3 commit `c1c6b1b` reports 389 tests (1 ignored). Count again at review time.
- Stale-doc items added to L20: `SECURITY.md:86-87`, `CONTEXT.md:106-107`, `PHASE-3.md:703-705`.
- Nits stay unprobed. Keep readiness is deferred. Both are as decided.
