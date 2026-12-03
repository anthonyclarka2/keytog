# keytog roadmaps

[Alpha](archive/ROADMAP.md) covers phases 0–6. The [phase inventory](archive/README.md)
records what landed and where remaining validation is tracked.

[Beta](UI-AND-TESTING-ROADMAP-PLANNING.md) is organized into three phase plans:

1. [Beta encryption and permissions](PHASE-BETA-ENCRYPTION.md) ([issue #176](https://github.com/anthonyclarka2/keytog/issues/176), draft PR #177) — owner authority, access rework, `crates/keytog-app`, `crates/keytog-api`, remote transport, and red-team acceptance.
2. [Beta live testing on sulaco](PHASE-BETA-TESTING.md) ([issue #183](https://github.com/anthonyclarka2/keytog/issues/183)) — Spaces Public Beta (`@atproto/pds@0.6.1`, #110, #101), unified beta live matrix, Cocoon (#182), and S3 (#103).
3. [Beta user interfaces](PHASE-BETA-UI.md) ([issue #184](https://github.com/anthonyclarka2/keytog/issues/184)) — Ratatui TUI (`crates/keytog-tui`), shared web UI (`apps/web`), thin Tauri v2 shell (`apps/keytog-gui`), and CLI/TUI/API/Web parity. Slice 1 MVP parity and Slice 2 mutations, ceremonies, and `AuthorizedCommand` compile-time policy binding implemented.

**Execution order:** land #110 and #101 on `dev` first, then finish and merge #176 / PR #177 (`crates/keytog-app` + `crates/keytog-api` + red-team acceptance) before cutting `live-testing` and `user-interface`.

Supporting references: [ATProto lab runbook](ATPROTO-TEST-LAB.md), [Cocoon lab runbook](COCOON-TEST-LAB.md), [access red-team cases](ACCESS-RED-TEAM.md), [user mistakes](USER-MISTAKES.md), and [state machines](STATE-MACHINES.md).
