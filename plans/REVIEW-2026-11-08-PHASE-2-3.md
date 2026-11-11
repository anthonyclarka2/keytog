# Phase 2 and Phase 3 review report (Phase 2 executed)

Status: Phase 2 review executed; Phase 3 not reviewed (deferred).
Date: 2026-11-11
Review base: `3743204` (clean tree; the Phase 2/3 plan commit `d2d16a3` on top of `0f133ff`).
Phase 2 code reviewed: `1ee12c9..8786fd1` in `crates/keytog-core/src/town/*`, `crates/keytog-core/src/attest.rs`, and `crates/keytog-atproto/src/{storage,local,pds,mime,anchor_store,town_repo,hostile}.rs` plus `crates/keytog-core/tests/town.rs` and `crates/keytog-atproto/tests/{pds,town_repo,live_pds}.rs`.
Constraint honored: no main-code was modified. All four Phase 2 leads were probed in throwaway test files under `.worktrees/phase-2-review-storage` (detached at `0f133ff`, crate source identical to HEAD); probes were not committed and the worktree is discarded after the report.

## 1. Verdict

Phase 2 builds cleanly (`cargo check` exit 0, `cargo fmt --check` exit 0) and matches the controls the plan already verified (verify-before-open, anchor `O_NOFOLLOW`, CAS manifest/head, Town load cursor/cap enforcement). All four Phase 2 leads are CONFIRMED by executed probes (C4 confidence): F-01 (`update_manifest` accepts a non-consecutive manifest sequence), F-02 (any refresh failure marks the session permanently `Dead`), F-03 (app password in non-zeroizing carriers during login), and F-04 (`sync_directory` discards directory fsync errors). None is compensated by a guard at the commit point, so the Phase 2 authenticity/availability claims hold only where those paths are not exercised. L20 documentation drift is confirmed for both Phase 2 split-contract items. No fix was applied, per the plan's "fixes in a separate follow-up" rule; main code is untouched.

## 2. Scope and method

Six reviewer packages (R1–R6) were scoped in the plan; this execution covers the Phase 2 half of R1 (spec conformance), R2 (state/commit points), R3 (security/crypto), R4 (Rust/API design), R5 (seams/design/smells), and R6 (tests/docs/drift). Not run: live PDS test (no credentials), Semgrep (not installed), similarity-rs (not installed), cargo deny (network), typos, cargo machete, `cargo +1.90.0 check`. Mutation testing not run. Four probes were executed in `.worktrees/phase-2-review-storage` (detached at `0f133ff`): `review_probe_f01_manifest_sequence_skip_is_accepted`, `review_probe_f02_transient_refresh_marks_session_dead`, `review_probe_f03_password_carrier_not_zeroized` (compile probe, expected to fail), and `clippy::let-underscore-must-use` at `anchor_store.rs:197`. All four confirmed their leads. Probes were not committed; the worktree is removed after the report.

## 3. Gate evidence

Exact commands, exit statuses, counts:

- `cargo fmt --all -- --check` → exit 0 (pass)
- `cargo check --workspace --all-targets --locked` → exit 0 (pass; 253 crates compiled)
- `cargo test --workspace --locked -- --list 2>/dev/null | grep -c ': test'` → `390` (full workspace, all phases; Phase 2 alone was 243 per CONTEXT.md:74; Phase 3 commit `c1c6b1b` reported 389)
- Probe `cargo test -p keytog-atproto --test review_probe_state` → exit 0 (F-01 ok, F-02 ok)
- Probe `cargo check -p keytog-atproto --test review_probe_zeroize` → exit 101 (F-03: compile fails on `ZeroizeOnDrop` bound, as intended)
- Probe `cargo clippy -p keytog-atproto --locked -- -W clippy::let-underscore-must-use` → lint fires at `anchor_store.rs:197` (F-04 confirmed)
- `cargo test --workspace --locked` → not run (full execution; deferred)
- `cargo deny check`, `typos`, `cargo machete`, `cargo +1.90.0 check` → not run
- `grep -rn 'OpModeS\|OpModeR' crates --include='*.rs'` → no production uses (refuted in plan §3.1)

## 4. Lead disposition (Phase 2)

| Lead | Sev | Axis | Location | Disposition | Probe / basis |
|------|-----|------|----------|-------------|---------------|
| L11 | Medium | State | `crates/keytog-atproto/src/town_repo.rs:143-145`; `crates/keytog-core/src/town/manifest.rs:104-107` | CONFIRMED (C4, probe) | `review_probe_f01_manifest_sequence_skip_is_accepted`: seq 1→5 accepted via `update_manifest` |
| L12 | Medium | State | `crates/keytog-atproto/src/pds.rs:584-594` | CONFIRMED (C4, probe) | `review_probe_f02_transient_refresh_marks_session_dead`: 503 refresh → permanent `Dead`, no retry |
| L17 | Low | Security | `crates/keytog-atproto/src/pds.rs:295-298, 457` | CONFIRMED (C4, probe) | `review_probe_f03_password_carrier_not_zeroized`: `Value`/`Vec<u8>` fail `ZeroizeOnDrop` bound |
| L19 | Low | Rust/Design | `crates/keytog-atproto/src/anchor_store.rs:195-199` (called `:161`, `castle_checkpoint.rs:126`) | CONFIRMED (C4, probe) | clippy `let-underscore-must-use` fires at `anchor_store.rs:197` |
| L20 (D-01) | Low | Docs | `plans/PHASE-2-SPLIT.md:139,48` vs `crates/keytog-atproto/src/storage.rs:134,264,273` | CONFIRMED (C3, static) | Split lists `apply_writes` as only write + `repo_export` module; code adds `repo_revision`/`apply_writes_at`/`StoreRevision`; no `repo_export` file exists |

Worktree/commit used: `.worktrees/phase-2-review-storage` detached at `0f133ff` (probe worktree, no writes committed; crate source identical to HEAD `3743204`).

## 5. Findings table (sorted by severity)

F-01 (L11) — Medium — State — `town_repo.rs:143-145`, `town/manifest.rs:104-107`
- Claim: `update_manifest` accepts any manifest sequence strictly greater than current, not `current + 1`.
- Trace: read manifest seq 1 → chain four `revise` calls to a validly TAK-signed seq-5 manifest → build binding head → `update_manifest` accepts (5 > 1) → CAS commits seq 5, skipping seqs 2–4.
- Probe: `review_probe_f01_manifest_sequence_skip_is_accepted` → CONFIRMED (returns `Ok`).
- Counter-evidence searched: `TownVerifier` validates signatures + manifest/head binding (`town_repo.rs:141-152`), but not `+1` progression. None found.
- Fix class: runtime guard (enforce `manifest_seq == current + 1`). Window: before Phase 4. Test to add: sequence-skip rejection test.

F-02 (L12) — Medium — State — `pds.rs:584-594`
- Claim: any refresh failure (transport reset, 5xx) marks the session permanently `Dead`.
- Trace: `refreshSession` returns 503 → `session.state = SessionState::Dead` → subsequent calls fail with `Auth` without retrying refresh.
- Probe: `review_probe_f02_transient_refresh_marks_session_dead` → CONFIRMED (first `get_record` Auth after 503; second still Auth, refresh mock called exactly once).
- Counter-evidence: `refresh_lock` re-checks used token under lock (`pds.rs:566-576`) — covers double-refresh, not transient failure. No compensating retry guard found.
- Fix class: runtime guard (retry transient/5xx, only mark Dead on auth failure). Window: before Phase 4. Test to add: transient-refresh-retry test.

F-03 (L17) — Low — Security — `pds.rs:295-298, 457`
- Claim: app password copied into non-zeroizing carriers (`serde_json::Value` body, then `serde_json::to_vec` heap `Vec`) during login.
- Trace: `config.app_password.as_str()` into `json!({password})` → `send_unauth` → `serde_json::to_vec(body)` → password bytes on heap beyond the call.
- Probe: `review_probe_f03_password_carrier_not_zeroized` → CONFIRMED (compile fails: `Value`/`Vec<u8>` do not implement `ZeroizeOnDrop`).
- Counter-evidence: XRPC error redacts password (`pds.rs:308-320`); session JWTs stored in `Zeroizing` (`pds.rs:287-288`). No compensating zeroization of the body carriers found.
- Fix class: document / zeroize carrier. Window: documented (API-shape finding). Test to add: none (static).

F-04 (L19) — Low — Rust/Design — `anchor_store.rs:195-199`
- Claim: `sync_directory` discards `sync_all` errors with `let _ =`.
- Trace: `append` → `sync_directory(parent)` → `let _ = directory.sync_all().await` → directory fsync failure not propagated; caller believes write durable.
- Probe: clippy `let-underscore-must-use` → CONFIRMED (fires at `anchor_store.rs:197`; also `castle_checkpoint.rs:999`).
- Counter-evidence: file `sync_all` propagated (`anchor_store.rs:159, 186`); owner-only creation + `O_NOFOLLOW` (`:62, :88`). No directory fsync guard found.
- Fix class: runtime guard (propagate directory fsync error). Window: before Phase 4. Test to add: none (static).

D-01 (L20) — Low — Docs — `PHASE-2-SPLIT.md:139,48` vs `storage.rs:134,264,273`
- Claim: split contract lists `apply_writes` as the only `StorageAdapter` write and a `repo_export` module; code adds `repo_revision`, `apply_writes_at`, `StoreRevision`; no `repo_export` module.
- Fix class: document. Window: documented. Test to add: none.

## 6. Refuted candidates and verified controls

Refuted (plan §3.1, re-confirmed): future `senderHeadSeq` rejected (`castle/record.rs:47`); non-canonical `CastleId` rejected (`castle/id.rs:75`); concurrent PDS refresh single-refreshes (`pds.rs:566-576`); castle head size cap inside parse (`castle_repo.rs:957-960`); app password redacted in login errors (`pds.rs:308-320`); no panics/`unwrap`/`unsafe` in Phase 2/3 production code; no Phase 3 dependency changes; forward-only copy documented; anchor log tear repaired (`anchor_store.rs:104-163`); secret `Debug` redacted (`EpochKey` `keys.rs:213`, `CastleObject` `castle_repo.rs:313-322`).

Verified controls (plan §3.2, Phase 2 relevant): Town `initialize` one `apply_writes` (`town_repo.rs:106-119`); `update_manifest` snapshots before reads and CAS commits (`:136`, `:154-168`); `load` enforces increasing rkeys, cursor-loop detection, caps (`:199-245`); anchor `O_NOFOLLOW` every open (`anchor_store.rs:88,137,182`), owner-only (`:62`), 16 MiB cap (`:97-102`), monotonic check (`:121-126`), partial-line repair (`:132-163`); PDS no redirects (`pds.rs:275`), streamed byte caps (`pds.rs:915-960`), DID check on refresh (`pds.rs:614-616`).

## 7. Spec and documentation drift (L20 plus R1/R6 additions)

Confirmed drift items:
- `PHASE-2-SPLIT.md:139` lists `apply_writes` as the only `StorageAdapter` write; code adds `repo_revision`, `apply_writes_at`, `StoreRevision` (storage.rs:134, 264, 273). None of the phase docs or `CONTEXT.md` records the change.
- `PHASE-2-SPLIT.md:47-48` lists a `repo_export` module (`pds`, `town_repo`, `anchor_store`, `repo_export`). No such file exists; export lives in `pds.rs`.
- `CONTEXT.md:74` reports 243 tests as the Phase 2 completion count; current full workspace lists 390 (all phases). Not drift for Phase 2 itself; count at Phase 2 scope only if the suite is split.
- `SECURITY.md:86-87` lists "Castle/Keep sender authentication, fixed write cadence, and timing jitter" as a Phase 3/4 limitation (Phase 3 note; Castle part ships in Phase 3).

## 8. Proposed registry delta (applied later)

New `SM-*` rows for M-a..M-j (state machines the registry omits/underspecifies) and corrected SM-16 status. Deferred to a follow-up commit, per plan §6.5.

## 9. Test gaps

Named negative tests to map: per R6, map each spec-named negative test to a test function and flag missing ones (not enumerated in this static pass). Mutation: `cargo mutants` not run; no security-check mutant counts recorded. Probes added: F-01, F-02, F-03, F-04 (worktree only, not committed).

## 10. Follow-up order (fixes not done)

Window "before Phase 4": F-01 (manifest `+1` guard), F-02 (transient refresh retry), F-04 (propagate directory fsync error). Window "documented": F-03 (zeroization carrier), D-01 (split contract drift). Registry/doc corrections: separate follow-up commit. Probes executed in `.worktrees/phase-2-review-storage` (to be removed after this commit).

## 11. Limits

- This is an engineering review, not a cryptographic proof or external audit.
- Keep and the CLI are out of scope (Phase 2 review). Phase 3 not reviewed.
- Gates `cargo deny`, `typos`, `cargo machete`, `cargo +1.90.0 check`, full `cargo test` not run.
- Probes were run against `.worktrees/phase-2-review-storage` at `0f133ff`; crate source is byte-identical to HEAD `3743204` (`git diff 0f133ff HEAD -- crates/` empty), so results apply to main code.
