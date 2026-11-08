---
name: state-machine-review
description: >-
  Audit code and plans for implicit state machines: cross-call state whose legal
  transitions are enforced by scattered checks or caller discipline. Use for
  state-machine or stateful-invariant audits, phase planning and completion,
  security reviews, or diffs that add sequences, chains, journals, checkpoints,
  sessions, retries, cursors, or commit points.
---

# State-machine review

Find cross-call state whose legal transitions are not encoded in a type or one
named transition function. Report the bypass, name the commit point, and
classify the fix. This is a phase and security-review tool, not a per-commit
lint.

## Scope

Check only:

- state definitions: enums, status fields, consts, state columns, mode flags;
- transition logic, guards, actions, and invalid-event policy;
- invariants, impossible states, and missing transitions;
- terminal states, cleanup, cancellation, retries, and shutdown;
- commit points, crash recovery, concurrency, and replay;
- model-versus-runtime consistency: does the code's state model match what
  actually happens?

Leave style, language idioms, performance, general security review, and broad
test-coverage complaints to other reviewers. Report a missing transition test
only when it covers a transition or bypass named here.

## Process

### 1. Scope and inventory

List the modules in scope and the state each one carries across calls.

Search for state words: `seq`, `prev`, `epoch`, `generation`, `cid`, `journal`,
`checkpoint`, `rollback`, `checked`, `session`, `token`, `cursor`, `attempt`,
`retry`, `pending`, `staged`, `lock`, `snapshot`.

Then search for the code shapes that usually hide them:

- `enum .*Status|State`, `const STATUS_|STATE_`, status fields and columns;
- `switch`/`match` on a status, and exhaustive state maps;
- transition methods named with domain verbs (`activate`, `revoke`, `rotate`,
  `append`, `commit`, `refresh`, `recover`, `complete`, `cancel`);
- generic `setStatus`/`updateStatus`/`transitionTo` setters;
- guards (`if status ==`, `canTransition`, `allowedTransitions`);
- terminal sets (`isFinal`, `isTerminal`, `terminal_states`);
- direct field mutation, event emission, and cleanup calls around a transition.

**Completion criterion:** every stateful module is listed with file anchors, its
state tuple, its owner, and the value that is the commit point. Value objects,
one-shot codecs, and pure verifier loops with a private cursor are excluded by
name.

### 2. Model the machine and its invariants

For each machine, write:

| From | Event | Guard | Action | Next | Enforced at | Test |
|---|---|---|---|---|---|---|

Separate the transition from its side effects: `Event + Guard` selects the next
state; `Action` is what runs because of it. A transition that is split across
several awaits or writes needs an explicit atomicity rule. Atomicity is the
first modeling mistake to check: name the step that must happen as one unit.

Write one invariant record per safety property:

```text
Predicate:      P(state)
Owner:          module/type/service/table/lock/transaction
Holds:          always | after construction | under lock | at commit | after apply
Maintained by:  every transition that can break P
Enforced at:    parse | construct | API | DB | lock | transaction | protocol
Counterexample: the shortest trace that breaks it today
Verification:   property/stateful/stress/model/differential test
```

Find impossible states: contradictory combinations such as
`status = completed && result = null`, `running && worker = none`, or
`removed_at = null` for an already-removed entity. Find missing transitions:
reachable states with no exit, stuck states, retry states that cannot be
re-entered, and ghost state that should be cleared. Keep safety ("nothing bad
happens") separate from liveness ("the work eventually finishes").

**Completion criterion:** every machine has a transition table, an owner, and
at least one invariant record. Every impossible state and missing transition is
named or explicitly ruled out.

### 3. Bypass probes

Try concrete bypasses, not theoretical ones:

- **Skip:** call the transition without its precondition (unverified value,
  stale head, missing journal, dead session, direct field write).
- **Replay:** reuse an old head, sequence, nonce, token, event, or batch.
- **Duplicate/out-of-order:** apply the same event twice, deliver it late, or
  race a success event with a timeout or cancellation.
- **Race/crash:** interleave two callers on the same state, or stop after each
  durable step and recover. Check whether a reader can observe a half-applied
  transition.
- **Terminal/cleanup:** enter every terminal state and ask whether running work
  is actually stopped. A terminal state that blocks retry without cancelling
  work creates an immortal entity. Check shutdown racing an in-progress
  transition and whether every failure path leaves a retryable state.
- **Reentrancy:** emit an event from inside a transition; confirm nested
  transitions are supported or rejected.
- **Invalid event:** state what happens to an event that is illegal in the
  current state: ignore, log, assert, error transition, or recover.

**Completion criterion:** each candidate has a concrete misuse, a `no bypass
found` note, or an accepted-limitation reference. Do not invent bypasses the
threat model excludes.

### 4. Verify claims directly

Subagent and search output is a lead list. The main agent must read the cited
lines for every high-impact finding before reporting it. Try to disprove the
finding first by looking for a compensating guard, lock, transaction, or
invariant elsewhere.

**Completion criterion:** every high or medium finding has a direct source
citation and a checkable misuse. Unverified leads are labelled as such or
dropped.

### 5. Classify and rank

Choose the strongest cheap boundary, in this order:

1. **Type/construction:** illegal states are unrepresentable; parse once into a
   verified type or typestate such as `VerifiedCastleHead`.
2. **Persistence/transaction:** a schema constraint, compare-and-swap, or
   atomic batch enforces the invariant at rest or at commit.
3. **Checkpoint:** a durable sequence/CID baseline with explicit `checked`
   semantics.
4. **Lock:** a shared lock covering readers and writers, or a documented
   single-process contract.
5. **Runtime guard:** a named transition function or guard at one choke point.
6. **Document only:** no trusted input exists to enforce the rule; record the
   accepted limit and surface it to callers.

Avoid scattered validators, duplicated truths without a single writer, and
fix-up routines on every read. Rank by impact × likelihood, then fix cost, and
put each finding in one window: `fix now`, `before <phase/slice>`,
`before production`, `documented`, or `no action`.

**Completion criterion:** every finding has one owner, one enforcement boundary,
one fix class, and one window.

### 6. Regression tests

For each accepted gap, add:

- one transition-matrix test per new legal edge and one per rejected edge;
- one bypass test for the concrete skip, replay, duplicate, or race;
- one stateful/model-based sequence test over a set of operations, checking the
  invariant after each step;
- a crash/recovery test for journals and checkpoints;
- a concurrency stress test that asserts the invariant at quiescent points;
- a compile-fail test only for security-critical typestates.

If full enforcement must be staged, add an observability tripwire: transition
name, current state, entity IDs, and versions. Log the transition, not secrets.

**Completion criterion:** the bypass from step 3 fails in a test before the fix
and passes after it, and at least one verification signal is tied to each
invariant record.

### 7. Report and update the registry

Use the output contract below. Update `plans/STATE-MACHINES.md` in the same
change as any state-machine edit.

## Output contract

```markdown
## Verdict
<one paragraph: real gaps, highest impact, whether the audit was worth it>

## Findings
| ID | Machine | State tuple | Bypass | Fix class | Window | Verified |
|---|---|---|---|---|---|---|

## Invariant gaps
<impossible states, missing transitions, terminal/cleanup failures>

## Accepted limitations
<documented gaps with the reason no code fix exists>

## No action
<contained or test-only candidates, with why>

## Registry delta
<rows added, changed, or closed in plans/STATE-MACHINES.md>
```

## Quality signals

| Signal | Good | Warning | Critical |
|---|---|---|---|
| State representation | one explicit enum/type | named constants | stringly typed or boolean soup |
| Mutation | one named transition function | a few guarded setters | direct field writes bypass guards |
| Guards | every edge guarded | partial | none |
| Reachability | every state reachable and exitable | documented dead ends | unreachable or immortal terminal |
| Terminal semantics | runtime work actually stopped | cleanup assumed elsewhere | "final" only in the UI/API view |
| Action coupling | transition separated from side effects | some hidden effects | half-completed action leaves inconsistent state |
| Ownership | one owner per state | shared with clear protocol | split-brain state and behavior |
| Runtime model | code model matches observed behavior | minor gaps | docs/model say one thing, runtime does another |

## Integration

- **Phase planning:** run once per seam before implementation; feed the rows
  into the phase plan.
- **Code review:** when a diff changes a stateful module, run this as the
  **State** axis beside Standards and Spec. Block on a new cross-call field with
  no named transition, a public function taking an unverified value, a
  check-then-write across an await without CAS or a lock, or a terminal
  transition that leaves work running.
- **PR body:** add a **State delta** section with the state tuple, transitions
  added or removed, bypass considered, and test names.
- **Phase completion:** update the registry, confirm every new machine has a
  commit point and recovery path, and add the transition/bypass tests.
- **Security review:** rerun on the trust boundaries: verification preconditions,
  key chains, replay, rollback, and revocation.

## Anti-patterns

- Calling every boolean or local flag a state machine.
- Converting checklist items or ordinary skill steps into states; use the
  smallest graph that enforces real control flow.
- Trusting a subagent's file claim without reading the lines.
- Proposing a new type for a one-shot codec or a pure function.
- Adding a lock without naming the commit point and recovery path.
- Trying to fix a trust limit (no trusted time, self-asserted sequence) with
  more local checks; document it and change the trust input instead.
- Reporting every candidate as equally urgent; the registry exists to rank them.
- Manufacturing findings to justify the audit; a clean pass is valid.

## Influences

Reviewed 2026-11-08. Adopted concepts, not wording:

- `peteski22/agent-pragma` `state-machine`: terminal means terminated, cleanup
  on terminal entry, reachability, model-versus-runtime consistency.
- `dykyi-roman/awesome-claude-code` `extract-state-machine`: detection patterns,
  guard/action extraction, transition-table output, stringly-typed and
  direct-mutation anti-patterns.
- `coder/coder` `contract-auditor`: lifecycle completeness, immortal terminal
  states, failure halfway, shutdown races, adversarial traces.
- `sdiamante13/tw-invariant-ace`: invariant owner/scope, protection ladder,
  counterexample-driven verification, coordination check.
- `easyzoom/aix-skills` `embedded-state-machine-libs`: transition/action
  separation, invalid-event policy, reentrancy, transition observability.
- `libevm` `tla-reasoning`: invariants, impossible states, missing transitions,
  retry/duplicate/out-of-order counterexample search, ghost state.
- `validation-first`: boolean soup, stringly-typed states, partial transition
  coverage, split-brain state, state explosion.
