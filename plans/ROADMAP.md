# keytog roadmaps

[Alpha](archive/ROADMAP.md) covers phases 0–6. The [phase inventory](archive/README.md)
records what landed and where remaining validation is tracked.

[Beta](UI-AND-TESTING-ROADMAP-PLANNING.md) is the design handoff. Remaining beta work is
in three phase files, numbered to continue after alpha:

7. [Beta live testing remainder](PHASE-7.md) ([issue #182](https://github.com/anthonyclarka2/keytog/issues/182), upstream-blocked) — Cocoon full Keytog compatibility and the S3 B2/R2 live probes.
8. [Beta feature expansion](PHASE-8.md) ([issue #211](https://github.com/anthonyclarka2/keytog/issues/211)) — Phase B2 tracks (`#206`–`#209`): wire interop gate and posture inventories, sharing scope and route diagnostics, device SAS approval and `Revocation::Device`, and Keep recovery triage with explicit export. Worktree plan in [PHASE-8-SPLIT.md](PHASE-8-SPLIT.md).
9. [Beta paired-user validation and release readiness](PHASE-9.md) ([issue #212](https://github.com/anthonyclarka2/keytog/issues/212)) — Phase B3 parity fixtures, the two-person usability protocol in [USER-MISTAKES.md](USER-MISTAKES.md), and the live `sulaco` release gate.

Completed beta phases are archived in `plans/archive/`:

- [Beta encryption and permissions](archive/PHASE-BETA-ENCRYPTION.md) ([issue #176](https://github.com/anthonyclarka2/keytog/issues/176), landed in PR #177).
- [Beta user interfaces](archive/PHASE-BETA-UI.md) ([issue #184](https://github.com/anthonyclarka2/keytog/issues/184), Slices 1–2 landed on `dev`).
- [Beta hardening and verification gate](archive/PHASE-BETA-HARDENING.md) ([issue #210](https://github.com/anthonyclarka2/keytog/issues/210), Phase B1 merged via PR #214 at `cd75c57`). Its split is [archive/PHASE-BETA-HARDENING-SPLIT.md](archive/PHASE-BETA-HARDENING-SPLIT.md).
- Beta live testing milestones 1–2 and the S3 RustFS probe landed 2026-12-02 under [issue #183](https://github.com/anthonyclarka2/keytog/issues/183). The summary is in [PHASE-7.md](PHASE-7.md#completed).

**Execution order:**

1. Phase 7 is independent. `LIVE-T1` waits on upstream Cocoon. `LIVE-T2` waits on provider credentials.
2. Cut Phase 8 worktrees from `dev` at or after the Phase B1 merge commit `cd75c57`.
3. Merge the Phase 8 tracks in the order in [PHASE-8-SPLIT.md](PHASE-8-SPLIT.md), then run Phase 9.

**Dashboard convention:** the Emacs agent dashboard in `dotfiles` reads these files.

- One file per phase: `plans/PHASE-<n>.md`, with `<n>` a plain number. Archived phases live under `plans/archive/`, which the dashboard does not scan.
- One task per line: `- [ ] <PREFIX>-T<n> <title>`. The prefix is uppercase letters and digits. Use single spaces. Other checkbox formats are not read.
- Tick a box only when its task merges to `dev`. A ticked box shows as done when no dispatch state exists.
- Put task context in indented sub-bullets under the task line. Do not start a sub-bullet with `[ ]`.
- Phase approval is recorded in `~/Org/dispatch.org` by the dashboard, not in the repo.

Supporting references: [ATProto lab runbook](ATPROTO-TEST-LAB.md), [Cocoon lab runbook](COCOON-TEST-LAB.md), [access red-team cases](ACCESS-RED-TEAM.md), [user mistakes](USER-MISTAKES.md), and [state machines](STATE-MACHINES.md).
