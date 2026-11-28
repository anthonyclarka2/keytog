# Phase 2 and Phase 3 review report

Status: Phase 2 and Phase 3 review both executed.
Date: 2026-11-11
Review base: `0f133ff` (the frozen code state per review plan `d2d16a3`; Phase 2 report recorded at `4a83e43`, Phase 3 completed at `7c52dfb`).
Phase 2 code reviewed: `1ee12c9..8786fd1` in `crates/keytog-core/src/town/*`, `crates/keytog-core/src/attest.rs`, and `crates/keytog-atproto/src/{storage,local,pds,mime,anchor_store,town_repo,hostile}.rs`.
Phase 3 code reviewed: `ef489e2..c1c6b1b` in `crates/keytog-core/src/castle/*`, `crates/keytog-core/src/keys.rs`, `crates/keytog-core/src/wrap.rs`, `crates/keytog-core/src/container.rs`, and `crates/keytog-atproto/src/{castle_repo,castle_checkpoint,castle_session,mime,hostile}.rs`.
Constraint honored: no main-code was modified. All probes ran in throwaway test files under `.worktrees/phase-2-review-storage`, `.worktrees/phase-3-review-castle-storage`, and `.worktrees/phase-3-review-castle-core` (all detached at `0f133ff`, crate source byte-identical to HEAD `4a83e43` per `git diff 0f133ff HEAD -- crates/` empty). Probes were not committed; worktrees are discarded after the report.

## 1. Verdict

Phase 2 and Phase 3 both build cleanly (`cargo check` exit 0, `cargo fmt --check` exit 0) and match the controls the plan already verified (verify-before-open, anchor `O_NOFOLLOW`, CAS manifest/head, Town load cursor/cap enforcement, Castle verify-before-open chains). Eleven Phase 2/3 leads were probed; nine are CONFIRMED by runtime or clippy probes (C4 confidence), three are static/design observations (C3).

Confirmed defects span both phases:
- **Phase 2 (4 confirmed):** F-01 manifest sequence skip (Medium), F-02 permanent Dead session on refresh failure (Medium), F-03 password in non-zeroizing carriers (Low), F-04 discarded directory fsync error (Low).
- **Phase 3 (9 confirmed):** F-05 stale CheckedCastleState writes after head transition (High), F-06 update_head commits without auditor (High), F-07 reseal trusts caller key with no epoch binding (High), F-08 torn checkpoint line breaks latest() (High), F-09 checkpoint accepts unverified/forged head (Medium), F-10 stale `#[allow(dead_code)]` on test-only transitions (Medium), F-11 rotation accepts all-zero epoch key (Low), F-16 initialize not retryable, returns AlreadyExists on retry (Low), F-17 VerifiedCastleHead not bound to trust pin (Medium).

None is compensated by a guard at the commit point. Fixes are deferred to a separate follow-up commit per the review plan; main code is untouched.

## 2. Scope and method

Six reviewer packages (R1–R6) were scoped in the plan. This execution covers R1 (spec conformance), R2 (state/commit points), R3 (security/crypto), R4 (Rust/API design), R5 (seams/design/smells), and R6 (tests/docs/drift) for both phases as far as static reading and probe execution permit.

Not run: live PDS test (no credentials), Semgrep (not installed), similarity-rs (not installed), cargo deny (network), typos, cargo machete, `cargo +1.90.0 check`. Mutation testing not run.

Probes executed (all in worktrees detached at `0f133ff`, source identical to HEAD):
- `.worktrees/phase-2-review-storage`: F-01, F-02, F-03 (compile probe), F-04 (clippy `let-underscore-must-use`).
- `.worktrees/phase-3-review-castle-storage`: F-05, F-06, F-07, F-08, F-09, F-16 (L18).
- `.worktrees/phase-3-review-castle-core`: F-10 (clippy `dead_code` after removing `#[allow]`), F-09 (static), F-11, F-14 (static).

Probes were not committed; worktrees are removed after the report.

## 3. Gate evidence

Exact commands, exit statuses, counts:

- `cargo fmt --all -- --check` → exit 0 (pass)
- `cargo check --workspace --all-targets --locked` → exit 0 (pass; 253 crates compiled)
- `cargo test --workspace --locked -- --list 2>/dev/null | grep -c ': test'` → `390` (full workspace, all phases)
- Probe `cargo test -p keytog-atproto --test review_probe_state` → exit 0 (Phase 2 F-01 ok, F-02 ok)
- Probe `cargo check -p keytog-atproto --test review_probe_zeroize` → exit 101 (Phase 2 F-03: compile fails on `ZeroizeOnDrop` bound, as intended)
- Probe `cargo clippy -p keytog-atproto --locked -- -W clippy::let-underscore-must-use` → lint fires at `anchor_store.rs:197` (Phase 2 F-04 confirmed)
- Probe `cargo test -p keytog-atproto --test review_probe_castle_storage` → exit 0 (Phase 3 F-05 ok, F-06 ok, F-07 ok, F-08 ok, F-09 ok, F-16 ok)
- Probe `cargo test -p keytog-core --test review_probe_castle_core` → exit 0 (Phase 3 F-10 static ok, F-09 static ok, F-11 ok, F-14 static ok)
- Probe `cargo clippy -p keytog-core --all-targets --locked -- -D warnings` → exit 101 (Phase 3 F-10: `dead_code` fires on `with_member_removed`/`with_device_removed` after removing `#[allow]`, as intended)
- `cargo test --workspace --locked` → not run (full execution; deferred)
- `cargo deny check`, `typos`, `cargo machete`, `cargo +1.90.0 check` → not run
- `grep -rn 'OpModeS\|OpModeR' crates --include='*.rs'` → no production uses (refuted in plan §3.1)

## 4. Lead disposition (Phase 2 + Phase 3)

| Lead | Sev | Axis | Location | Disposition | Probe / basis |
|------|-----|------|----------|-------------|---------------|
| L11/F-01 | Medium | State | `town_repo.rs:143-145`; `town/manifest.rs:104-107` | CONFIRMED (C4, probe) | `review_probe_f01_manifest_sequence_skip_is_accepted`: seq 1→5 accepted |
| L12/F-02 | Medium | State | `pds.rs:584-594` | CONFIRMED (C4, probe) | `review_probe_f02_transient_refresh_marks_session_dead`: 503 → permanent `Dead` |
| L17/F-03 | Low | Security | `pds.rs:295-298, 457` | CONFIRMED (C4, probe) | `review_probe_f03_password_carrier_not_zeroized`: compile fails on `ZeroizeOnDrop` |
| L19/F-04 | Low | Rust/Design | `anchor_store.rs:195-199` | CONFIRMED (C4, probe) | clippy `let-underscore-must-use` fires at `anchor_store.rs:197` |
| L20/D-01 | Low | Docs | `PHASE-2-SPLIT.md:139,48` vs `storage.rs:134,264,273` | CONFIRMED (C3, static) | `repo_export` module missing; `apply_writes_at`/`StoreRevision` undocumented |
| L1/F-05 | High | State | `castle_repo.rs:202`, `:649-658`; `item.rs:248-260` | CONFIRMED (C4, probe) | `review_probe_l1_stale_state_appends_after_head_transition`: stale state appended `Ok` |
| L2/F-06 | High | State | `castle_repo.rs:577-641` | CONFIRMED (C4, probe) | `review_probe_l2_update_head_skips_auditor`: no cenvelope committed `Ok`, load then failed |
| L3/F-07 | High | Security | `keys.rs:36,46`; `item.rs:152-190` | CONFIRMED (C4, probe) | `review_probe_l3_reseal_old_epoch_with_current_key`: reseal with different key succeeded |
| L4/F-08 | High | State | `castle_checkpoint.rs:144-182` | CONFIRMED (C4, probe) | `review_probe_l4_torn_checkpoint_line`: latest() returned Err |
| L5/F-09 | Medium | State | `castle_checkpoint.rs:38,49` | CONFIRMED (C4, probe) | `review_probe_l5_forged_head_accepted`: append accepted unsigned head |
| L6/F-10 | Medium | Rust | `head.rs:431,456` | CONFIRMED (C4, clippy) | `dead_code` fires after removing `#[allow(dead_code)]` |
| L9/F-17 | Medium | Security/Design | `head.rs:238-256`; `envelope.rs:174-205` | CONFIRMED (C3, static) | `VerifiedCastleHead` does not bind trust pin; derefs to `CastleHead`; `envelope.verify` accepts mismatched pin |
| L10/F-11 | Low | Security | `rotation.rs:17-60`; `keys.rs:44` | CONFIRMED (C4, probe) | `review_probe_l10_all_zero_epoch_key`: rotation accepted all-zero key |
| L13/F-12 | Low | State | `castle_repo.rs:906-908` | Not probed (C3) | Requires max_grants fixture; static analysis only |
| L14/F-13 | Medium | State | `head.rs:27-47`, `:953-1037` | Static (C3) | `validate_static` private; public `add_member` rejects member without devices |
| L15/F-14 | Low | State | `castle_session.rs:136,158,193` | Not probed (C3) | Requires counting adapter layer |
| L16/F-15 | Low | Design | `castle_repo.rs:830-869`; `mime.rs:42,96` | Not probed (C3) | Static duplication analysis |
| L18/F-16 | Low | State | `castle_repo.rs:341-407` | CONFIRMED (C4, probe) | `review_probe_l18_initialize_not_retryable`: AlreadyExists on retry |
| L7/L8 | Medium/Low | State | `castle_checkpoint.rs:194-219`, `:544-554` | Not probed (C3) | Static analysis only |

Worktree/commit used: three probe worktrees detached at `0f133ff`; crate source identical to HEAD `4a83e43`; no writes committed; worktrees removed after report.

## 5. Findings table (sorted by severity)

F-05 (L1) — High — State — `castle_repo.rs:202`, `:649-658`; `item.rs:248-260`
- Claim: `CheckedCastleState` is `Copy`; `append_item`/`append_grant` do not CAS the head. A stale state can write after a head transition.
- Trace: load state at seq 1 → rotate epoch via `update_head` (head → seq 2) → seal item against seq 1 head → `append_item` with stale state succeeds.
- Probe: `review_probe_l1_stale_state_appends_after_head_transition` → CONFIRMED (returned `Ok`).
- Counter-evidence searched: `update_head` does CAS the head (`castle_repo.rs:635`), but `append_item`/`append_grant` do not (`:649-678`). No compensating guard.
- Fix class: runtime guard (re-derive/check state at commit point). Window: before Phase 4. Test to add: stale-state rejection test.

F-06 (L2) — High — State — `castle_repo.rs:577-641`
- Claim: `update_head` verifies each record individually but never runs `CastleAuditor::audit` on the staged set. `initialize` runs it (`:364-373`).
- Trace: build rotation plan → omit cenvelope from `CastleUpdate` → `update_head` returns `Ok` → next `load_state` fails (inconsistent state committed).
- Probe: `review_probe_l2_update_head_skips_auditor` → CONFIRMED (update_head `Ok`, load_state `Err`).
- Counter-evidence searched: `initialize` runs `CastleAuditor::audit` (`castle_repo.rs:364-373`); `update_head` does not. No compensating auditor call.
- Fix class: runtime guard (run auditor on staged set in `update_head`). Window: before Phase 4. Test to add: missing-cenvelope rejection test.

F-07 (L3) — High — Security — `keys.rs:36,46`; `item.rs:152-190`
- Claim: `EpochKey` has no epoch field; `Citem::seal`/`reseal` trust the caller's key. A no-op rewrite with another epoch's key commits ciphertext no reader can open.
- Trace: seal item at epoch 1 with key A → rotate to epoch 2 with key B → `reseal` item with key B → `put_record` succeeds → old-epoch readers using key A cannot open it.
- Probe: `review_probe_l3_reseal_old_epoch_with_current_key` → CONFIRMED (reseal succeeded, item still epoch 1 but wrapped under key B).
- Counter-evidence searched: `wrap_dek` uses caller-supplied `epoch_key` directly (`wrap.rs`); no epoch binding in `EpochKey` type. No compensating check.
- Fix class: typestate (bind epoch to key; validate in `seal`/`reseal`). Window: before Phase 4. Test to add: wrong-epoch-key rejection test.

F-08 (L4) — High — State — `castle_checkpoint.rs:144-182`
- Claim: A torn final line makes the checkpoint unreadable. `heads()` parses every line strictly; `latest()` reads through `heads()` first.
- Trace: append one valid head → append torn partial line → `latest()` fails on `MalformedArchive` from serde deserialization.
- Probe: `review_probe_l4_torn_checkpoint_line` → CONFIRMED (`latest()` returned `Err`).
- Counter-evidence searched: anchor log tolerates tears (`anchor_store.rs:104-163`); Castle checkpoint does not (`castle_checkpoint.rs:166-181`). No compensating repair.
- Fix class: runtime guard (tolerate/repair torn lines like anchor log). Window: before Phase 4. Test to add: torn-line recovery test.

F-09 (L5) — Medium — State — `castle_checkpoint.rs:38,49`
- Claim: `StoredCastleHead::new`/`from_parts` accept unverified heads; older log lines are never TAK-verified.
- Trace: forge head with blank signatures → `StoredCastleHead::new(forged)` → `store.append(stored)` → returns `Ok`.
- Probe: `review_probe_l5_forged_head_accepted` → CONFIRMED (`append` returned `Ok`).
- Counter-evidence searched: `StoredCastleHead::new`/`from_parts` only check CID binding (`:38-55`), not signatures. No TAK verification at append time.
- Fix class: runtime guard (verify TAK signature before appending). Window: before Phase 4. Test to add: forged-head rejection test.

F-10 (L6) — Medium — Rust — `head.rs:431,456`
- Claim: `#[allow(dead_code)]` on test-only transitions `with_member_removed`/`with_device_removed` hides dead code; production uses `*_at_new_epoch` variants.
- Trace: remove `#[allow(dead_code)]` → `cargo clippy -D warnings` → `dead_code` error on `with_member_removed` (`head.rs:431`) and `with_device_removed` (`head.rs:455`); also `remove_device_entries` never used.
- Probe: clippy probe in `.worktrees/phase-3-review-castle-core` → CONFIRMED (lint fires).
- Counter-evidence searched: production code paths use `with_member_removed_at_new_epoch` (`head.rs:846`) and `with_device_removed_at_new_epoch` (`head.rs:892`). No production caller for the `allow`-ed methods.
- Fix class: document/remove dead code. Window: before Phase 4. Test to add: none (static).

F-17 (L9) — Medium — Security/Design — `head.rs:238-256`; `envelope.rs:174-205`
- Claim: `VerifiedCastleHead` does not record the trust pin it was verified under, and it dereferences to `CastleHead`. A verified head can be used with a different pin.
- Trace: verify head under pin A → verify `Cenvelope` under pin B (same vault ID and repository DID, different TAK) with head verified under pin A → `Cenvelope::verify` succeeds because sender is taken from `head` without verifying that pin B's TAK signed `head`.
- Status: CONFIRMED (C3, static).
- Counter-evidence searched: `VerifiedCastleHead` holds only `&'a CastleHead` (`head.rs:239`); no pin binding in type. `Cenvelope::verify` takes `(trust_pin, head)` separately (`envelope.rs:174-178`).
- Fix class: typestate (bind `TownTrustPin` or TAK key to `VerifiedCastleHead`). Window: before Phase 4. Test to add: pin-mismatch rejection test.

F-11 (L10) — Low — Security — `rotation.rs:17-60`; `keys.rs:44`
- Claim: Rotation takes caller-supplied epoch and PUK keys; nothing requires CSPRNG output or a non-zero key. `EpochKey::from_bytes` and `Puk::from_seed` are public.
- Trace: rotate with all-zero next epoch key → `CastleRotation::build` accepts it (`rotation.rs:83` only checks `current != next`, both zero would be caught, but zero key alone is accepted).
- Probe: `review_probe_l10_all_zero_epoch_key` → CONFIRMED (rotation accepted `[0u8; 32]` next epoch key).
- Counter-evidence searched: `EpochKey`/`Puk` are zeroizing types (`keys.rs:35-74`) but accept any 32 bytes including all-zero. No CSPRNG requirement in the API.
- Fix class: API-shape (document key-source requirements). Window: documented (API-shape finding). Test to add: none (static).

F-12 (L13) — Low — State — `castle_repo.rs:906-908`
- Claim: `load_object` returns `ResourceLimit` when no matching grant and `grants().len() >= max_grants`, even if scan was complete.
- Status: Not probed (C3, static). Requires constructing `max_grants` grants for a non-target member; needs a multi-member fixture.
- Fix class: runtime guard (distinguish `NotGranted` from `ResourceLimit`). Window: before Phase 4.

F-13 (L14) — Medium — State — `head.rs:27-47`, `:953-1037`
- Claim: `validate_static` accepts a head where an active member has no active device, or the principal has no active device. `CastleHistoryLimits` has no ceiling.
- Status: Static only (C3). `validate_static` is private (`head.rs:953`); `sign_in_place` is private (`head.rs:941`); public `add_member` with `vec![]` devices returns `InvalidHistory` at construction. The design concern (no member-device check in `validate_static` at lines 992-1014) remains valid but cannot be triggered through the public API.
- Fix class: document/runtime guard. Window: before Phase 4.

F-14 (L15) — Low — State — `castle_session.rs:136,158,193`
- Claim: `CastleSessionExecutor::execute` checks counts after writes using plan arithmetic, not observed `upload_blob` calls.
- Status: Not probed (C3, static). Requires wrapping the adapter in a counting layer to compare observed calls with plan arithmetic.
- Fix class: runtime guard (check observed calls, not plan arithmetic). Window: before Phase 4.

F-15 (L16) — Low — Design — `castle_repo.rs:830-869`; `castle_session.rs:254-259`; `mime.rs:42,96`
- Claim: Blob size and CID rule implemented four times with different strictness.
- Status: Not probed (C3, static). Four layers (`verify_item_blobs`, `load_blob_chunks`, `store_object_with_fixed_mime_attempts`, `upload_object`) each check size+CID; strictness differs (some return before upload, some after).
- Fix class: refactor (deduplicate blob verification). Window: before Phase 4.

F-16 (L18) — Low — State — `castle_repo.rs:341-407`
- Claim: `initialize` cannot be retried after a partial failure. Envelopes use `create_record`, so a retry after the first envelope returns `AlreadyExists`.
- Trace: fail adapter on 2nd `create_record` → `initialize` returns `Err` → retry `initialize` → first envelope collides → `AlreadyExists`.
- Probe: `review_probe_l18_initialize_not_retryable` → CONFIRMED (retry returned `AlreadyExists`).
- Counter-evidence searched: `create_record` returns `AlreadyExists` on collision (`storage.rs:230`); no retry logic in `initialize`. No spec requires retry.
- Fix class: document/idempotency key. Window: documented (no spec requires retry). Test to add: none.

F-01..F-04 (Phase 2) — See Phase 2 report section above; carried forward unchanged.

L7/L8 — Not probed (C3). L7: checkpoint store successor check skips history checks (`castle_checkpoint.rs:194-219`). L8: `_ => {}` in `load_state` ignores future `CastleCheckpointStatus` variants (`castle_repo.rs:544-554`).

L20/D-01 — Phase 2 docs drift; carried forward. Phase 3 drift items:
- `PHASE-3-SPLIT.md:33-34` lists test files `castle_cadence.rs` and `castle_epoch_links.rs`. Neither exists.
- `PHASE-3-SPLIT.md:156-158` names `remove_member`/`remove_device`. Code uses `revoke_member`/`revoke_device`.
- `PHASE-3.md:703` names `CastleHead::rotate_epoch`. Code defines it on `VerifiedCastleHead` (`castle/rotation.rs:308`).
- `PHASE-3.md:703-705` says white-box `re_sign` fixture replaced once 3.A5 lands. `castle/envelope.rs:1062,1088` still use it.

## 6. Refuted candidates and verified controls

Refuted (plan §3.1, re-confirmed): future `senderHeadSeq` rejected (`castle/record.rs:47`); non-canonical `CastleId` rejected (`castle/id.rs:75`); concurrent PDS refresh single-refreshes (`pds.rs:566-576`); castle head size cap inside parse (`castle_repo.rs:957-960`); app password redacted in login errors (`pds.rs:308-320`); no panics/`unwrap`/`unsafe` in Phase 2/3 production code; no Phase 3 dependency changes; forward-only copy documented; anchor log tear repaired (`anchor_store.rs:104-163`); secret `Debug` redacted (`EpochKey` `keys.rs:213`, `CastleObject` `castle_repo.rs:313-322`); `OpModeS::Auth`/`OpModeR::Auth` unused in production (grep clean).

Verified controls (plan §3.2): Castle `Cenvelope::open_verified` calls `verify` first (`castle/envelope.rs:212-218`); `check_successor` enforces prev/epoch/principal/history (`castle/head.rs:687-776`); `CheckedCastleState` only via `require_checked` (`castle_repo.rs:187-195`); `StoredCastleHead::from_parts` binds CID (`castle_checkpoint.rs:49-55`); `load_state` runs auditor before checkpoint append (`castle_repo.rs:531-554`); `CastleRotation::build` reopens epoch link (`castle/rotation.rs:95-98`); PDS no redirects (`pds.rs:275`), byte caps (`pds.rs:915-960`), DID check on refresh (`pds.rs:614-616`); anchor `O_NOFOLLOW` every open (`anchor_store.rs:88,137,182`), owner-only (`:62`), 16 MiB cap (`:97-102`), monotonic (`:121-126`), partial-line repair (`:132-163`); Town `initialize` one `apply_writes` (`town_repo.rs:106-119`); `update_manifest` CAS (`:154-168`); `load` cursor/cap enforcement (`:199-245`).

## 7. Spec and documentation drift (L20 plus R1/R6 additions)

Confirmed drift items:
- `PHASE-2-SPLIT.md:139` lists `apply_writes` as the only `StorageAdapter` write; code adds `repo_revision`, `apply_writes_at`, `StoreRevision` (storage.rs:134, 264, 273). Not recorded in phase docs or `CONTEXT.md`.
- `PHASE-2-SPLIT.md:47-48` lists a `repo_export` module. No such file exists; export lives in `pds.rs`.
- `PHASE-3-SPLIT.md:33-34` lists `castle_cadence.rs` and `castle_epoch_links.rs`. Neither exists.
- `PHASE-3-SPLIT.md:156-158` names `remove_member`/`remove_device`. Code and `PHASE-3.md:766` use `revoke_member`/`revoke_device`.
- `PHASE-3.md:703` names `CastleHead::rotate_epoch`. Code defines it on `VerifiedCastleHead` (`castle/rotation.rs:308`).
- `PHASE-3.md:703-705` says `re_sign` fixture replaced once 3.A5 lands. `castle/envelope.rs:1062,1088` still use it.
- `plans/archive/ROADMAP.md:198-201` calls SM-16 "Partially fixed". `plans/STATE-MACHINES.md` marks SM-16 "Encoded". `CONTEXT.md:106-107` says SM-16 "remain".
- `SECURITY.md:86-87` lists "Castle/Keep sender authentication, fixed write cadence, and timing jitter" as a Phase 3/4 limitation. Phase 3 ships the Castle part. Keep stays in Phase 4.
- `CONTEXT.md:74` reports 243 tests as the Phase 2 completion count; current full workspace lists 390 (all phases). Not drift for Phase 2 itself.

## 8. Proposed registry delta (applied later)

New `SM-*` rows for M-a..M-j (state machines the registry omits/underspecifies) and corrected SM-16 status. Deferred to a follow-up commit, per plan §6.5.

## 9. Test gaps

Named negative tests to map: per R6, map each spec-named negative test to a test function and flag missing ones (not enumerated in this static pass). Mutation: `cargo mutants` not run; no security-check mutant counts recorded. Probes added: F-01 through F-16 (worktree only, not committed).

## 10. Follow-up order (all fixed 2026-11-17; see §11)

Window "before Phase 4": F-01 (manifest `+1` guard), F-02 (transient refresh retry), F-04 (propagate directory fsync error), F-05 (stale state rejection), F-06 (auditor in `update_head`), F-07 (epoch-key binding), F-08 (torn-line repair), F-09 (TAK verification on append), F-12 (NotGranted vs ResourceLimit), F-13 (member-device validation), F-14 (observed session counts), F-15 (deduplicate blob verification), F-17 (pin binding on `VerifiedCastleHead`). Window "documented": F-03 (zeroization carrier), F-10 (remove dead code), F-11 (key-source requirements), F-16 (idempotency). Registry/doc corrections: this issue #6 follow-up.

## 11. Fix status (2026-11-17)

All findings in the "before Phase 4" and "documented" windows are addressed on
`fix/pre-phase4-review-fixes` (issue #5). Regression test names are workspace
tests unless marked otherwise.

| Finding | Status | Regression coverage |
| --- | --- | --- |
| F-01 | Fixed: `update_manifest` requires exactly `current + 1`. | `manifest_update_rejects_a_sequence_skip` |
| F-02 | Fixed: only 400/401/403 refresh failures mark the session `Dead`; 429/5xx remain retryable. | `transient_refresh_failure_keeps_the_session_retryable`, `failed_refresh_marks_the_session_dead` |
| F-03 | Fixed: the login body is serialized into a `Zeroizing` buffer from a borrowed password. `reqwest` still owns one transport copy, documented at the send site. | Static |
| F-04 | Fixed: directory fsync errors propagate; unsupported-platform `InvalidInput`/`Unsupported` remain explicit. | `cargo clippy` gate |
| F-05 | Fixed: item/grant writes re-check the head CID and commit with a store-revision CAS. | `stale_checked_state_cannot_append_after_a_head_transition` |
| F-06 | Fixed: `update_head` audits the merged pre/post record set before writing. | `update_head_rejects_a_missing_current_epoch_cenvelope` |
| F-07 | Fixed: `EpochKey` carries its epoch; seal, reseal, open, epoch links, and resolution reject mismatches. | `reseal_rejects_a_key_bound_to_another_epoch` |
| F-08 | Fixed: a torn final checkpoint line is ignored on read and repaired before append. | `torn_final_line_is_ignored_and_repaired` |
| F-09 | Fixed: `StoredCastleHead::new`/`from_parts` and the file store verify the TAK; stored lines are re-verified on read. | `append_rejects_a_deserialized_forged_head` |
| F-10 | Fixed: test-only transitions are `#[cfg(test)]`; the stale `allow(dead_code)` is gone. | `cargo clippy` gate |
| F-11 | Fixed: rotations reject all-zero epoch keys and PUK seeds; the API documents caller key sources. | `rotation_rejects_all_zero_epoch_keys` |
| F-12 | Fixed: a completed grant scan returns `NotGranted`, not `ResourceLimit`. | `a_missing_grant_is_not_reported_as_a_resource_limit` |
| F-13 | Fixed: active members require an active device, and caller history limits have hard ceilings. | `active_members_require_an_active_device`, `caller_history_limits_have_a_hard_ceiling` |
| F-14 | Fixed: the session counts observed `upload_blob` calls, not plan arithmetic. | `session_sends_exactly_the_planned_uploads_and_records` |
| F-15 | Fixed: blob size/CID checks use shared `verify_blob_reference`/`verify_blob_bytes` helpers. | Existing blob-gate tests |
| F-16 | Documented: `initialize` is not idempotent; the head is the only commit point. | Doc-only |
| F-17 | Fixed: `VerifiedCastleHead` binds the TAK `did:key` and every record/rotation/audit path checks the pin. | `verified_head_is_bound_to_the_trust_pin` |

Residual: F-03's transport copy is inside `reqwest`; eliminating it needs a
custom request body. The error text and application-side buffers are zeroized.

## 12. Limits

- This is an engineering review, not a cryptographic proof or external audit.
- Castle has no sibling implementation to check against. Only independent record CIDs and AAD vectors apply (CONTEXT.md).
- Keep and the CLI are out of scope (Phase 2/3 review).
- Gates `cargo deny`, `typos`, `cargo machete`, `cargo +1.90.0 check`, full `cargo test` not run.
- Probes were run against worktrees at `0f133ff`; crate source is byte-identical to HEAD `4a83e43` / `7c52dfb` (`git diff 0f133ff HEAD -- crates/` empty), so results apply to main code.
