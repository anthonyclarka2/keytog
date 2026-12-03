# Phase B2 Parallel Split & Phase B3 Integration

**Status:** Planned. Cut worktrees only from the verified Phase B1 merge commit ([PHASE-BETA-HARDENING.md](PHASE-BETA-HARDENING.md)).
**Epics:** Phase B2 ([issue #211](https://github.com/anthonyclarka2/keytog/issues/211)), Phase B3 ([issue #212](https://github.com/anthonyclarka2/keytog/issues/212)).
**Plan:** [PHASE-BETA-FEATURES.md](PHASE-BETA-FEATURES.md).

## Prerequisite Seam (from Phase B1 Integrator)

Before cutting Phase B2 worktrees, `crates/keytog-app/src/commands/` and `apps/web/src/panels/` must already be split into domain modules so Tracks B2-B, B2-C, and B2-D own disjoint files with minimal `mod.rs` / router wiring.

## Tracks

| Track | Issue | Branch | Worktree | Owns |
| --- | --- | --- | --- | --- |
| B2-A: Wire Interop Gate & Posture Inventories | `#206` | `antigravity-beta-b2-interop-posture` | `./.worktrees/beta-b2-interop-posture` | `scripts/interop/**`, `crates/keytog-core/tests/vectors/**`, `crates/keytog-core/tests/integration/kat_*.rs`, `crates/keytog-atproto/src/beta_restore.rs`, `docs/posture/{crypto-inventory.md,trust-boundaries.md}` |
| B2-B: Sharing Scope, Assertions & Route Diagnostics | `#207` | `antigravity-beta-b2-sharing-diagnostics` | `./.worktrees/beta-b2-sharing-diagnostics` | `crates/keytog-app/src/{commands/publish.rs,commands/revoke.rs,commands/admission.rs,diagnostics.rs}`, `crates/keytog-api/src/routes/{publish,revoke,diagnostics}.rs`, `apps/web/src/panels/{publish,revoke,zone}.ts`, `crates/keytog-tui/src/panels/{publish,revoke,zone}.rs` |
| B2-C: Device Approval SAS & Single-Device Revocation | `#208` | `antigravity-beta-b2-device-sas` | `./.worktrees/beta-b2-device-sas` | `crates/keytog-core/src/{beta_access.rs,beta_enrollment.rs}`, `crates/keytog-app/src/commands/device.rs`, `crates/keytog-api/src/routes/device.rs`, `apps/web/src/panels/device.ts`, `crates/keytog-tui/src/panels/device.rs` |
| B2-D: Keep Recovery Triage & Export/Inspect UX | `#209` | `antigravity-beta-b2-recovery-export` | `./.worktrees/beta-b2-recovery-export` | `crates/keytog-app/src/commands/{recovery.rs,export.rs}`, `crates/keytog-api/src/routes/{recovery,export}.rs`, `apps/web/src/panels/{recovery,export}.ts`, `apps/keytog-gui/src/export.rs`, `crates/keytog-tui/src/panels/{recovery,export}.rs`, `crates/keytog-cli/src/beta_export_cmd.rs` |

## Merge Order & Phase B3 Integration

1. Merge `B2-A` (`#206`) — independent interop gate, posture docs, and `beta_restore` snapshot binding.
2. Merge `B2-C` (`#208`) — introduces `Revocation::Device` in `keytog-core` and device SAS approval.
3. Rebase `B2-B` (`#207`) onto `B2-C` (if needed for `Revocation::Device` in revocation 3-state UI) and merge.
4. Merge `B2-D` (`#209`) — 3-step Keep recovery triage, `ExportItemCommand` + native Tauri save dialog, `InspectMetadataCommand`, and disclosure cards.
5. **Phase B3 Integrator (`#212`):**
   - Expand `tests/fixtures/beta-access/` for all Phase B2 workflows and run full CLI/TUI (`80x24` + `60x20`)/API/Playwright parity gates.
   - Add two-person paired-user usability study scripts to `plans/USER-MISTAKES.md`.
   - Run `just interop-gate`, `just release-audit`, and `scripts/lab/network test-beta` on `sulaco`.
   - Update `plans/ROADMAP.md`, `plans/STATE-MACHINES.md`, and `CONTEXT.md`, and open the Phase B2/B3 PR targeting `dev`.
