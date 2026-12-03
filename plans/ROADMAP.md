# keytog roadmaps

[Alpha](archive/ROADMAP.md) covers phases 0–6. The [phase inventory](archive/README.md)
records what landed and where remaining validation is tracked.

[Beta](UI-AND-TESTING-ROADMAP-PLANNING.md) is organized into six phase plans:

1. [Beta encryption and permissions](PHASE-BETA-ENCRYPTION.md) ([issue #176](https://github.com/anthonyclarka2/keytog/issues/176), landed in PR #177) — owner authority, access rework, `crates/keytog-app`, `crates/keytog-api`, remote transport, and red-team acceptance.
2. [Beta live testing on sulaco](PHASE-BETA-TESTING.md) ([issue #183](https://github.com/anthonyclarka2/keytog/issues/183)) — Spaces Public Beta (`@atproto/pds@0.6.1`, #110, #101), unified beta live matrix (Milestones 1–2 landed), Cocoon (#182, upstream), and S3 (#103).
3. [Beta user interfaces](PHASE-BETA-UI.md) ([issue #184](https://github.com/anthonyclarka2/keytog/issues/184), landed on `dev`) — Ratatui TUI (`crates/keytog-tui`), shared web UI (`apps/web`), thin Tauri v2 shell (`apps/keytog-gui`), and CLI/TUI/API/Web parity for Slices 1 and 2.
4. [Beta hardening and verification gate](PHASE-BETA-HARDENING.md) ([issue #210](https://github.com/anthonyclarka2/keytog/issues/210), parallel split [PHASE-BETA-HARDENING-SPLIT.md](PHASE-BETA-HARDENING-SPLIT.md)) — Phase B1 security fixes (`#203`, `#204`), `sulaco`/local verification & feature-graph audit (`#205`), and B2 modularization seam.
5. [Beta feature expansion](PHASE-BETA-FEATURES.md) ([issue #211](https://github.com/anthonyclarka2/keytog/issues/211), parallel split [PHASE-BETA-FEATURES-SPLIT.md](PHASE-BETA-FEATURES-SPLIT.md)) — Phase B2 parallel tracks (`#206`–`#209`): wire interop gate & posture inventories, allow/deny audience assertions & route diagnostics, device SAS approval & `Revocation::Device`, and 3-step Keep recovery triage & explicit `ExportItemCommand` + Tauri save dialog.
6. Beta paired-user validation and release readiness ([issue #212](https://github.com/anthonyclarka2/keytog/issues/212), [PHASE-BETA-FEATURES.md](PHASE-BETA-FEATURES.md)) — Phase B3 expanded parity fixtures, `60x20` narrow TUI & keyboard-only gates, two-person usability protocol in [USER-MISTAKES.md](USER-MISTAKES.md), and live `sulaco` qualification.

**Execution order:** run Phase B1 (`#210`: `#203` -> `#204` -> `#205`) to green on `dev` first, cut the four parallel Phase B2 tracks (`#211`: `#206`–`#209`) from the verified Phase B1 merge commit, then execute Phase B3 (`#212`).

Supporting references: [ATProto lab runbook](ATPROTO-TEST-LAB.md), [Cocoon lab runbook](COCOON-TEST-LAB.md), [access red-team cases](ACCESS-RED-TEAM.md), [user mistakes](USER-MISTAKES.md), and [state machines](STATE-MACHINES.md).
