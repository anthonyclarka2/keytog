# Beta paired-user validation and release readiness (Phase 9, Phase B3)

Track Phase B3 in [issue #212](https://github.com/anthonyclarka2/keytog/issues/212). Phase 9 runs after [Phase 8](PHASE-8.md) merges to `dev`.

**Status:** PROPOSED.
**Approval:** pending. Approve with `a` in the agent dashboard after Phase 8 merges. The dispatcher then stamps `APPROVED` on this phase in `~/Org/dispatch.org`.

## Prerequisites

- Phase 8 tasks `B2-T1`, `B2-T2`, `B2-T3`, and `B2-T4` are merged to `dev`, in the order in [PHASE-8-SPLIT.md](PHASE-8-SPLIT.md).
- The Phase B2 integration commit passes the verification set in `AGENTS.md`.

## Tasks

- [ ] B3-T1 Parity fixtures and dual-client acceptance gate (#212)
  - Expand `tests/fixtures/beta-access/` for device approval with SAS, owner allow and deny assertions, pending-fence three-state revocation, three-step recovery triage (one unusable share plus three valid shares), and route-separated diagnostics.
  - Verify the fixtures across CLI, `keytog-tui` at `80x24` and `60x20` (keyboard-only), `keytog-api`, and Playwright (keyboard-only, dual affordance and backend assertions).
- [ ] B3-T2 Paired-user usability protocol (#212)
  - Extend [USER-MISTAKES.md](USER-MISTAKES.md) with two-person study scripts: a sender and a recipient on separate devices.
  - Cover file-only sharing versus Castle membership, forward-only revocation while the recipient holds a saved copy, and fresh-device recovery with reachable ciphertext and one unusable share.
- [ ] B3-T3 Live `sulaco` and release gate (#212)
  - Run `scripts/lab/network test-beta`, `just interop-gate`, and `just release-audit` on `sulaco`.
  - Reconcile [ROADMAP.md](ROADMAP.md), [STATE-MACHINES.md](STATE-MACHINES.md), and [CONTEXT.md](../CONTEXT.md).
  - Open the Phase 8 and Phase 9 pull request targeting `dev`. The user merges it unless auto-merge is authorized.

## Acceptance criteria

- CLI, TUI, API, and Web/GUI agree on selected account, storage location, allowed actions, item audience, and `DenialReason` for every fixture case.
- Account switch and mid-session revocation while an item view is open wipe the decrypted DOM and terminal content immediately.
- TUI passes keyboard-only navigation at `80x24` and `60x20`. Web and GUI pass Playwright keyboard-only navigation and ARIA role and name assertions.
- Each live scenario from `scripts/lab/network test-beta` reports `pass`, `fail`, or `blocked`, with expected and observed results.
- Fresh output from the `AGENTS.md` verification set is recorded before the release gate is claimed.
