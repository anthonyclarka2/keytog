# Beta user interfaces (`keytog-app`, TCP API, Ratatui TUI, Web, and Tauri)

Track this stream in [issue #184](https://github.com/anthonyclarka2/keytog/issues/184). The visual model is [the account-level containment sketch](../../docs/prototypes/containment/account-levels.svg). The stream branches from the verified [beta encryption merge](PHASE-BETA-ENCRYPTION.md) (`#176`).

## Architecture

### Two HTTP/TCP trust boundaries

1. **Authority HTTPS API (`beta serve`):** Owner-operated and multi-device. Holds policy, fences, and signed item manifests; authenticates remote devices with per-request P-256 signatures; never holds other members' private keys.
2. **Client App TCP API (`crates/keytog-api` / `keytog app-serve`):** Runs locally on the user's device wrapping `crates/keytog-app`. Holds the active local device's keys and single-active zeroizable session, talks to the Authority HTTPS API and PDS/replicas, and serves JSON view models and commands to `apps/web` and `apps/keytog-gui` (and optionally `crates/keytog-tui --api-url`).

### Client App TCP API security contract

- Binds strictly to `127.0.0.1` by default (`hyper`, reusing workspace HTTP dependencies).
- Requires a per-launch random 256-bit bearer token (delivered via protected owner-only file or parent-child pipe, never in URLs, zeroized on exit).
- Enforces strict `Host` and `Origin` validation (no wildcard CORS) to block DNS rebinding and cross-origin browser access.
- Exposes a bearer-authenticated, metadata-only SSE stream (`GET /v1/events`) emitting `revision_changed`, `session_switched`, and `session_revoked` (never plaintext) so open views react immediately to mid-session revocation.
- Any future remote web deployment must either connect to a user-local agent or explicitly opt into single-user self-hosted key custody behind authenticated TLS.

### Workspace and application layout

- **Root Cargo workspace:**
  - `crates/keytog-app`: Pure view models, commands, `DenialReason`, single-active-session manager, and Public Town (`TownRepository`) + Protected Content (`ProtectedContent`) orchestration.
  - `crates/keytog-api`: `hyper` HTTP/JSON + SSE TCP boundary over `keytog-app`.
  - `crates/keytog-cli`: Exercises `keytog-app` directly (landed in `#176`).
  - `crates/keytog-tui`: Ratatui terminal UI consuming `keytog-app` directly (plus `--api-url` option to exercise the TCP boundary).
- **Web and desktop:**
  - `apps/web`: Minimal strict TypeScript + plain semantic HTML/CSS + Vite talking solely to `keytog-api` over HTTP/JSON + SSE (no heavy JS framework, no client-side crypto or key storage).
  - `apps/keytog-gui`: Thin Tauri v2 desktop wrapper (excluded from root `[workspace].members` like `fuzz/`, with its own dedicated CI job) that spawns `keytog app-serve` on an ephemeral loopback port with a per-launch 256-bit bearer token and loads `apps/web`.

### Shared behavioral invariants

- **Single-active-session hygiene:** Switching accounts immediately drops and zeroizes the prior account's loaded keys and decrypted plaintext buffers, fetches a fresh authority view, and re-checks authorization on every item open/refresh. Revocation mid-session immediately clears any open item view and renders the denial state.
- **Two-tier anti-oracle `DenialReason`:**
  - Account/zone level returns explicit reasons: `UnverifiedAccount`, `MissingCastleKey`, `TownAdmissionRevoked`, `AuthorityUnreachable`, `RevocationFenceActive`, `InsufficientRecoveryShares`, `WrongAccountForDevice`.
  - Unauthorized per-item lookups (missing zone access or excluded from a narrow Castle grant) collapse uniformly to `ItemUnavailableOrDenied`. Full reader/audience lists are shown only to authorized readers and principals.
- **Offline clarity:** Unreachable authority keeps Public Town readable with `"Authority unreachable — public Town only"` while protected zones fail closed.

## Milestones

### Slice 1 — MVP parity (completed 2026-12-03)

1. Account-level matrix view (rows = accounts, columns = Town / Castle / Keep; reading across shows where an account can go, reading down shows who can enter).
2. Shared-device account switching with zeroization and immediate state refresh.
3. Zone inspection showing actual storage location (local replica, Public PDS, Space PDS, S3, or authority-proxied) and offline/authority status.
4. Item view with Town audience label (public vs. restricted) and authorized reader/principal list.
5. Consistent structured denial explanations across CLI, TUI, API, and Web/GUI.

Equivalent Slice 1 workflows across CLI, TUI, API, Web, and Tauri GUI are documented in [BETA-UI-WORKFLOWS.md](../../docs/BETA-UI-WORKFLOWS.md).

### Slice 2 — Mutations and ceremonies (completed 2026-12-03)

1. Sharing and publishing with pre-commit audience preview (`PublishAudience`, `PublishPreviewView`, `PublishItemCommand`).
2. Revocation flow with explicit D3 consequence prompts reusing [user-mistake scenarios](../USER-MISTAKES.md) (`"Stops future access — does not erase historical copies"`, fenced rekeying vs. retained historical copies).
3. Distinct 3-of-5 recovery (`RecoverQuorumCommand`) and 5-confirmation + 3-of-5 drill replacement ceremony flow (`IssueRecoveryCommand`, `ConfirmRecoveryShareCommand`, `DrillRecoveryCommand`, `ActivateRecoveryCommand`, `CancelRecoveryCommand`).
4. Compile-time authorization policy binding: every mutating `keytog-app` command type implements the sealed `AuthorizedCommand` trait (`crates/keytog-app/src/commands.rs`), declaring its required `CommandAuth` (`Permission` or `RecoveryQuorum`) and `FreshnessPolicy` at the type level so no CLI, TUI, API, or Web endpoint can dispatch a mutation without an explicit authorization contract.

Equivalent Slice 1 & Slice 2 workflows across CLI, TUI, API, Web, and Tauri GUI are documented in [BETA-UI-WORKFLOWS.md](../../docs/BETA-UI-WORKFLOWS.md).

## Automated parity and accessibility gate

- **Shared fixture suite (`tests/fixtures/beta-access/`):** Run identically across `keytog-cli`, `keytog-tui` (Ratatui `TestBackend` at `80x24`, keyboard-only), `keytog-api`, and `apps/web` (Playwright headless browser checks).
- **Required assertions:**
  - CLI, TUI, API, and Web/GUI agree on selected account, storage location, allowed actions, item audience, and `DenialReason` for every fixture case.
  - Account switch and mid-session revocation while an item view is open wipe decrypted DOM/terminal content immediately via SSE + action re-check.
  - TUI passes keyboard-only navigation at `80x24`; Web/GUI passes Playwright keyboard-only (`Tab`/`Enter`/`Escape`) navigation and accessible ARIA role/name assertions.
  - `apps/web` CI enforces zero-warning, type-aware linting (`denyWarnings: true`) and `tsc --noEmit` alongside Playwright parity and accessibility checks.
- Document equivalent workflows across all clients before closing `#184`.

## Parallelization

- `crates/keytog-tui` and `apps/web` + `apps/keytog-gui` can develop in separate worktrees in parallel once `#176` (`keytog-app` + `keytog-api` + `tests/fixtures/beta-access/`) lands on `dev`.
