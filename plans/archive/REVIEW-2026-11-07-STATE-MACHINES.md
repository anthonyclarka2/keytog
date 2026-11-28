# State-Machine Review: `keytog`

**Date:** 2026-11-07
**Scope:** All Rust under `crates/`, plus the state machines specified in
`plans/archive/PHASE-2.md`, `plans/archive/PHASE-3.md`, and `plans/archive/PHASE-3-SPLIT.md`.
**Method:** Three parallel `explore` subagents (core, storage, plan/documented
state), followed by direct source verification of every high-impact claim.
**Status:** Most findings fixed 2026-11-08; see Resolution. The living registry
is `plans/STATE-MACHINES.md`; the reusable workflow is the
`state-machine-review` skill.

## Verdict

The search is worth repeating. It found eight real gaps that the existing test
suite and `rust-skills` review did not surface. Three are high impact:

1. `MemoryAdapter::apply_writes` silently loses concurrent commits.
2. Castle record verification trusts a caller-supplied `CastleHead` without
   checking the TAK signature or static state.
3. `TownRepository::update_manifest` is check-then-write with no compare-and-swap,
   so a concurrent append can be overwritten by a stale head.

Three fixes are small and should land before Phase 3 Track B: `SM-1`, `SM-3`,
and `SM-6`. `SM-2` should land before the A4 item/grant APIs take
`&CastleHead`; otherwise the unverified-head precondition spreads.

## Resolution (2026-11-08)

- **SM-1:** `MemoryAdapter::apply_writes` holds one write guard across snapshot,
  validation, and commit. Concurrent and failed-batch tests added.
- **SM-2:** Castle records and chains require `VerifiedCastleHead`, produced
  only by `CastleHead::verified`/`verified_with_limits`.
- **SM-3:** `check_successor` checks principal continuity and rejects a changed
  PUK key when the PUK id/generation are unchanged.
- **SM-4:** `TownWriter::append` verifies the previous head and tracks the last
  returned head; reuse returns `WriterFork`. It now takes `&mut self`.
- **SM-5:** `StorageAdapter` gained `StoreRevision`, `repo_revision`, and
  `apply_writes_at`; `TownRepository` uses the revision for append and manifest
  updates. PDS sends `swapCommit`; memory/local compare an atomic revision.
- **SM-6:** PDS sessions reject empty tokens, have an explicit `Dead` state, and
  retry only idempotent requests on 401.
- **SM-7:** local replica readers now take the same instance lock as writers.
  Cross-process sharing remains unsupported.
- **SM-8:** the anchor log ignores a trailing partial line and repairs it on
  append. An interprocess lock remains before multi-process use.
- **SM-10:** `TownManifest::new` accepts only genesis sequence 1.
- **SM-11 through SM-13:** recorded in `SECURITY.md`.
- **SM-16:** still planned for A5/A6.

Verification: `cargo fmt --all -- --check`,
`cargo clippy --workspace --all-targets --locked -- -D warnings`,
`cargo test --workspace --locked`, `cargo check --workspace --all-targets
--locked`, and `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
--locked`.

## Definition used

An **implicit state machine** is a component whose behavior depends on a
combination of values accumulated over time (sequence numbers, chain pointers,
journals, tokens, retry counters, checkpoints), where legal transitions are
enforced by scattered runtime checks or caller discipline rather than by one
named transition function or a type that cannot represent an invalid state.

This is narrower than "any mutable struct". Value objects, one-shot codecs, and
fully encapsulated verifier loops are excluded.

## Findings

| ID | Severity | Verified | Location | State / transition gap | Worth fixing? |
|---|---|---|---|---|---|
| SM-1 | High | Direct | `keytog-atproto/src/storage.rs:400-445` | `MemoryAdapter::apply_writes` clones the map, validates and mutates without a lock, then overwrites the live map. Two batches or a single write committed in between are lost while both callers get `Ok`. | **Yes, now.** Hold the write guard across the whole transition and add a concurrent-batch test. |
| SM-2 | High (security) | Direct | `keytog-core/src/castle/envelope.rs:174-235, 393-469, 621-651, 811-913`; `castle/head.rs:604-643` | Every envelope verify/open takes `&CastleHead` and trusts its membership/principal state. `CastleHead::verify` exists, but no record path requires that it ran. A forged head with copied public keys and no signatures can authorize a `cenvelope` open. | **Yes, now (before A4).** Introduce `VerifiedCastleHead` (borrowed newtype) returned only by head verification. Make all Castle record verify/open, and future auditor/repository APIs, take it. |
| SM-3 | Medium | Direct | `castle/head.rs:656-735` | `check_successor` retains history but does not compare `principal_member_id`, and accepts a changed `puk_key` when `puk_id`/`puk_generation` are unchanged. A TAK-signed successor can switch the principal or substitute a member key without a rotation record. | **Yes, now.** Compare principal continuity; require `puk_key` equality when id/generation are unchanged. Add negative tests. |
| SM-4 | Medium-High | Direct | `town/writer.rs:149-155, 212-240` | `append` checks head fields but never verifies the previous head's signature, and `TownWriter` keeps no last-head cursor. Reusing one valid `previous_head` creates two signed heads at the same sequence; a forged head is extended. | **Yes, in part.** Verify the previous head in `check_head_binding`. A writer cursor/typestate is the full fix; decide whether the one-writer rule is enough. |
| SM-5 | High | Direct | `keytog-atproto/src/town_repo.rs:130-167` | `update_manifest` reads manifest+head, validates, then `apply_writes` unconditionally. A concurrent `append` can commit between read and write; the stale head overwrites `entrySeq`, orphaning the new entry and wedging future appends. Two manifest revisions can both commit. | **Yes, before Phase 5.** Add a CAS write (`swap_cid`) to the atomic batch, or commit the head last with `put_record(..., swap_cid)`. Add a race test. |
| SM-6 | Medium-High | Direct | `keytog-atproto/src/pds.rs:201-204, 378-399, 470-496, 774-780` | Session state is an implicit `(access, refresh, server generation)` tuple. Empty JWTs are accepted as active, refresh failure leaves a permanently retrying session, and every 401 retries even non-idempotent writes. | **Yes, now.** Reject empty tokens; add explicit `Active`/`Dead` state; retry only idempotent requests; document timeout ambiguity. |
| SM-7 | Medium-High | Direct | `keytog-atproto/src/local.rs:185-190, 596-613, 757, 773-842` | The journal is a state machine (`validate → journal → apply → delete`), but the mutex is per adapter instance. Readers never take it; two instances/processes can interleave journals and roll back each other's batches. | **Yes, in stages.** Same-instance readers must lock. Cross-process needs a lock file or an explicit single-process contract. |
| SM-8 | Medium | Direct | `keytog-atproto/src/anchor_store.rs:83-177` | Append-only log state is enforced by read-latest then append under a per-instance mutex. Concurrent appenders can write a non-monotonic line; a crash-partial final line bricks the whole log. | **Yes, later.** Add an interprocess lock and a documented partial-line recovery policy (truncate last partial line or fail closed with repair tooling). |
| SM-9 | Medium | Direct | `castle/envelope.rs:868-962` | Epoch and PUK chains are implicit in `(head epoch/PUK, link/rotation set)`. `resolve_epoch`/`resolve_puk` re-verify links per call and reject gaps/branches, but there is no chain value, so every caller repeats the setup and can pass unrelated records. | **Maybe.** A `ResolvedEpochKeys`/`ResolvedPuks` deep module would shrink the interface. Current functions are correct; not urgent. |
| SM-10 | Medium | Direct | `town/manifest.rs:29-42, 86-132` | Manifest revision is relative only to the receiver. `new` accepts any nonzero sequence, and two `revise` calls on one base produce same-sequence forks; only an anchor at that sequence detects equivocation. | **Yes, with SM-5.** Require genesis sequence 1; rely on CAS plus anchors for revision forks. |
| SM-11 | Medium | Direct | `town/head.rs:65-105` | `TownHead::for_manifest` accepts any `entry_head`/`entry_seq`; the TAK can reissue a valid head that truncates the chain. Anchors catch rollback only if the caller has one. | **Mostly document.** A `VerifiedChainTip` parameter would prevent accidental truncation. |
| SM-12 | Medium | Direct | `town/writer.rs:149-168`; `town/validate.rs:339-411` | The transition clock is caller-supplied. A revoked publisher can backdate `now_unix` into its old validity window and extend an old head. | **Document only for now.** No trusted time exists. Add monotonic timestamp checks as defense in depth; record the accepted limit in `SECURITY.md`. |
| SM-13 | Medium | Direct | `castle/envelope.rs:975-1002`; `plans/archive/PHASE-3.md:989-996` | `senderHeadSeq` is self-asserted. A removed device can create a new envelope claiming an old sequence; historical senders verify by design. | **Document only.** The plan already states the write-integrity limit. Surface author/epoch/sequence to readers. |
| SM-14 | Low | Direct | `keytog-atproto/src/mime.rs:30-82` | Attempt/reseal is a small state machine whose "fresh nonce every attempt" rule is only a doc comment; the builder may ignore the returned `BlobRef`. | **No change now.** The fixed-attempt session executor (A6) should own sealing and enforce freshness. |
| SM-15 | Low | Subagent | `keytog-atproto/src/hostile.rs:93-229` | The hostile wrapper keeps mutable observed-head history; `TruncateHead` depends on it, `observe_head` accepts unverified values, and history/recorded bytes grow unbounded. | **Test-only.** Cap history; not production risk. |
| SM-16 | High (planned) | Direct | `plans/archive/PHASE-3.md:520-616, 855-893`; `plans/archive/PHASE-3-SPLIT.md:278-292` | Castle `rollback_checked`, staged revocation with head CAS, and fixed session cadence are specified but absent. Implementing them ad hoc would recreate exactly the gaps above. | **Yes, by construction in A5/A6.** Use `CastleState<Unchecked>`/`Checked`, a `RevocationPlan` commit function, and a validated `SessionPlan`. |
| SM-17 | Low | Direct | `container.rs`, `shamir.rs`, archive format tags | Container header and Shamir share-set invariants are scattered but fully enforced inside one transition function; archive tags fail closed. | **No action.** |

## What is already well designed

- `TownVerifier` is the reference machine: `push_entry`/`finish`, private cursor,
  `finish` consumes `self`, so a caller cannot skip a transition.
- Castle epoch/PUK resolution already rejects missing links, branches, cycles,
  and generation gaps, and verifies signatures before unwrapping.
- The local replica journal has the right write/rollback/recovery shape; its gap
  is locking, not the journal transition itself.
- The anchor log rejects malformed lines, symlinks, non-monotonic sequences, and
  equal-sequence CID disagreement.

## Recommended fix order

1. **SM-1** (lost update) — small, isolates the storage seam.
2. **SM-3** (Castle successor continuity) — small, closes a TAK-signed key
   substitution.
3. **SM-2** (`VerifiedCastleHead`) — do before A4 item/grant APIs.
4. **SM-6** (PDS session state) — small, prevents credential/session confusion.
5. **SM-5 + SM-10** (Town CAS and genesis sequence) — before Phase 5.
6. **SM-7/SM-8** (local replica and anchor locking) — before multi-process use.
7. **SM-16** — design the A5/A6 APIs as typestates from the start.
8. Document SM-11 through SM-13 in `SECURITY.md`; no code change.

## Proposed workflow integration

**Implemented 2026-11-07:** the living registry is `plans/STATE-MACHINES.md` and
the skill is `/Users/ajc/.agents/skills/state-machine-review/SKILL.md`. The
remaining fits are recorded in `plans/archive/ROADMAP.md` under "State-machine review
gate".

### 1. Keep a living registry

Create `plans/STATE-MACHINES.md` from the table above and update it when a phase
adds or changes a machine. Each row records the state tuple, legal transitions,
enforcement site, owner, and test. `CONTEXT.md` points to it next to
`ONTOLOGY.md`'s "Processes and states" section.

### 2. Add a `state-machine-review` skill

Use it in phase planning and security reviews, not on every small PR. The skill
runs one subagent per seam with a fixed output contract:

1. Inventory state tuples (`seq`, `prev`, `epoch`, `generation`, `cid`,
   `journal`, `token`, `cursor`, `attempt`, `rollback`, `checked`).
2. Write the transition table and the enforcement site for each edge.
3. Attempt three bypasses: skip a transition, replay an old value, race a
   concurrent caller or crash point.
4. Classify the fix: typestate, CAS/transaction, checkpoint, lock, or
   document-only.
5. Require one regression test per bypass.

The main agent verifies only high-impact claims directly; subagent output is a
lead list, not evidence.

### 3. Add a "State" axis to `code-review`

Run it beside Standards and Spec when a diff touches stateful modules. Block on:

- a new field that participates in cross-call state without a named transition;
- a public function that accepts a value whose verification precondition is not
  encoded in its type;
- a check-then-write across an await point without CAS or a lock;
- a new sequence/chain without a gap, replay, and fork test.

### 4. Require a PR "State delta"

For stateful modules, the PR body states: state tuple, transitions added or
removed, bypass considered, and test names. This is cheap and catches the class
of bug that ordinary diff review misses.

### 5. Phase-completion gate

Before declaring a phase complete: update the registry, add transition-matrix
and negative tests, and confirm no new implicit state was introduced. A phase
that adds a checkpoint, session, journal, or chain must name its commit point
and recovery path.

### 6. Test patterns worth standardizing

- **Transition matrix:** one test per legal edge and one per rejected edge.
- **Bypass tests:** call the low-level transition with a value that skipped its
  precondition; assert the type system or verifier rejects it.
- **Crash/race tests:** barrier tests for concurrent batches and head updates;
  journal recovery tests for each crash point.
- **Typestate compile tests:** a small `trybuild` suite only for the few
  security-critical wrappers (`VerifiedCastleHead`, checked checkpoint), not
  for every state.

This cadence is deliberately not per-commit. The valuable cases are cross-call
state and commit points; reviewing every boolean as a state machine would cost
more than it catches.
