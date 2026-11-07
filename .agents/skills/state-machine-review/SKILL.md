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

## Process

### 1. Scope and inventory

List the modules in scope and the state each one carries across calls.

Search for the usual state words: `seq`, `prev`, `epoch`, `generation`, `cid`,
`journal`, `checkpoint`, `rollback`, `checked`, `session`, `token`, `cursor`,
`attempt`, `retry`, `pending`, `staged`, `lock`, `snapshot`.

**Completion criterion:** every stateful module is listed with file anchors, its
state tuple, and the value that is the commit point. Value objects, one-shot
codecs, and pure verifier loops with a private cursor are excluded by name.

### 2. Build the transition table

For each machine, write:

| From state | Event | Next state | Enforced at | Test |
|---|---|---|---|---|

Include the failure path: crash, timeout, concurrent caller, replay, and
partial write. Mark every transition whose only enforcement is a doc comment or
caller discipline.

**Completion criterion:** every public write path and every recovery path has a
row, and each row names the enforcement site or says `caller`.

### 3. Bypass probes

Try three concrete bypasses per machine:

- **Skip:** call the transition without its precondition (unverified value,
  stale head, missing journal, dead session).
- **Replay:** reuse an old head, sequence, nonce, token, or batch.
- **Race/crash:** interleave two callers on the same state, or stop after each
  durable step and recover.

**Completion criterion:** each candidate has a concrete misuse, a `no bypass
found` note, or an accepted-limitation reference. Do not invent theoretical
bypasses the threat model excludes.

### 4. Verify claims directly

Subagent and search output is a lead list. The main agent must read the cited
lines for every high-impact finding before reporting it.

**Completion criterion:** every high or medium finding has a direct source
citation and a checkable misuse. Unverified leads are labelled as such or
dropped.

### 5. Classify and rank

Pick the smallest enforcing fix:

- **Typestate:** a verified-input newtype such as `VerifiedCastleHead`, or a
  consumed transition token such as `CheckedState`.
- **CAS/transaction:** a single compare-and-swap or atomic batch at the commit
  point.
- **Checkpoint:** a durable sequence/CID baseline with explicit `checked`
  semantics.
- **Lock:** a shared lock covering readers and writers, or a documented
  single-process contract.
- **Document only:** no trusted input exists to enforce the rule; record the
  accepted limit and surface it to callers.

Rank by impact × likelihood, then by fix cost. Put each finding in one window:
`fix now`, `before <phase/slice>`, `before production`, `documented`, or
`no action`.

**Completion criterion:** every finding has one fix class, one window, and one
owner.

### 6. Regression tests

For each accepted gap, add:

- one transition-matrix test per new legal edge and one per rejected edge;
- one bypass test for the concrete skip, replay, or race;
- a crash/recovery test for journals and checkpoints;
- a compile-fail test only for security-critical typestates.

**Completion criterion:** the bypass from step 3 fails in a test before the fix
and passes after it.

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

## Accepted limitations
<documented gaps with the reason no code fix exists>

## No action
<contained or test-only candidates, with why>

## Registry delta
<rows added, changed, or closed in plans/STATE-MACHINES.md>
```

## Integration

- **Phase planning:** run once per seam before implementation; feed the rows
  into the phase plan.
- **Code review:** when a diff changes a stateful module, run this as the
  **State** axis beside Standards and Spec. Block on a new cross-call field with
  no named transition, a public function taking an unverified value, or a
  check-then-write across an await without CAS or a lock.
- **PR body:** add a **State delta** section with the state tuple, transitions
  added or removed, bypass considered, and test names.
- **Phase completion:** update the registry, confirm every new machine has a
  commit point and recovery path, and add the transition/bypass tests.
- **Security review:** rerun on the trust boundaries: verification preconditions,
  key chains, replay, rollback, and revocation.

## Anti-patterns

- Calling every boolean or local flag a state machine.
- Trusting a subagent's file claim without reading the lines.
- Proposing a new type for a one-shot codec or a pure function.
- Adding a lock without naming the commit point and recovery path.
- Trying to fix a trust limit (no trusted time, self-asserted sequence) with
  more local checks; document it and change the trust input instead.
- Reporting every candidate as equally urgent; the registry exists to rank them.
