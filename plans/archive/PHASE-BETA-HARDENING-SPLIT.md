# Phase B1 Parallel Split

**Status:** Executed 2026-12-03. All three tracks (`B1-A` @ `896154a`, `B1-B` @ `e36b457`, `B1-C` @ `96d40bd`) merged into `antigravity-beta-b1-integration` with mandatory end-to-end `PreviewBinding` wiring and `commands/` + `panels/` modularization.
**Epic:** [issue #210](https://github.com/anthonyclarka2/keytog/issues/210).
**Plan:** [PHASE-BETA-HARDENING.md](PHASE-BETA-HARDENING.md).

## Tracks

| Track | Issue | Branch | Worktree | Owns |
| --- | --- | --- | --- | --- |
| B1-A: Core/Authority Security & Transport | `#203` | `antigravity-beta-b1-core-security` | `./.worktrees/beta-b1-core-security` | `crates/keytog-core/**`, `crates/keytog-atproto/**`, `crates/keytog-app/src/{lib.rs,commands.rs}` |
| B1-B: Client Hygiene, SSE & CLI Bridge | `#204` | `antigravity-beta-b1-client-hygiene` | `./.worktrees/beta-b1-client-hygiene` | `crates/keytog-api/**`, `crates/keytog-cli/**`, `crates/keytog-tui/**`, `apps/web/**`, `apps/keytog-gui/**` |
| B1-C: Verification, Feature Graph & Docs | `#205` | `antigravity-beta-b1-verification` | `./.worktrees/beta-b1-verification` | `Cargo.toml`, `Cargo.lock`, `crates/*/Cargo.toml` (feature wiring), `fuzz/**`, `scripts/lab/{verify-all,fuzz-nightly}`, `justfile`, `docs/posture/production-readiness.md`, `SECURITY.md`, `CONTEXT.md` |

## Merge Order & Integrator

1. Merge `B1-A` (`#203`) first — establishes `PreviewBinding`, per-chunk binary transport traits/endpoints on `BetaContentHttps`/`RemoteBetaClient`, and move-consumed `VerifiedDeviceEnrollment`.
2. Rebase and merge `B1-B` (`#204`) — wires `keytog-api`, CLI, Web, TUI, and Tauri to `PreviewBinding` and per-chunk binary routes, and updates `beta_cmd.rs` for owned `VerifiedDeviceEnrollment`.
3. Merge `B1-C` (`#205`) — gates `test-support` features, removes dev `aws-lc-rs`, converges `fuzz/Cargo.lock`, adds `sulaco`/local runners, and reconciles posture docs.
4. **Phase B1 Integrator:** runs the full verification suite (`cargo fmt/clippy/test/check`, `just msrv`, `just deny`, `just release-audit`, `apps/web` Playwright, `apps/keytog-gui` checks, CLI `app-serve` smoke test), modularizes `crates/keytog-app/src/commands/` and `apps/web/src/panels/`, updates `plans/STATE-MACHINES.md`, and opens the Phase B1 PR targeting `dev`.

## Track B1-A — Core/Authority Security & Transport (`#203`)

Owns:
- `crates/keytog-core/src/container.rs` (framing boundary tests: trailing power-of-two chunks, tampered dummy chunk via `open_object`, `2 -> 3` real / `2 -> 4` padded chunk boundaries)
- `crates/keytog-atproto/src/beta_access_store.rs` (owned `VerifiedDeviceEnrollment` in `PolicyChange::ApproveVerifiedDevice` + redaction/non-clone tests)
- `crates/keytog-atproto/src/beta_content_https.rs` & `beta_transport.rs` (fence anti-oracle ordering, auth-before-nonce-insert + oldest-timestamp eviction, per-chunk binary transfer up to 64 chunks)
- `crates/keytog-atproto/tests/integration/castle_objects.rs` (post-rotation old-epoch write-rejection test)
- `crates/keytog-app/src/{lib.rs,commands.rs}` (fence anti-oracle ordering, narrow-grant `OpenItemBuffer` wipe, `PreviewBinding` on `PublishPreviewView`/`RevocationPreviewView`/`PublishItemCommand`/`RevokeAccessCommand`, single-read `run_publish`, `PublicTown` commit revision check, `run_revoke` pending target check)

## Track B1-B — Client Hygiene, SSE & CLI Bridge (`#204`)

Owns:
- `crates/keytog-cli/src/{beta_cmd.rs,beta_content_cmd.rs}` (writable `app_serve` replica, pre-bind loopback check, route mutations through `AppSession`, D3 revoke confirm, chunk-N failure disk-hygiene read test)
- `crates/keytog-api/src/lib.rs` & `crates/keytog-api/tests/integration/secrecy_and_policy.rs` (per-chunk binary routes, SSE timeout exemption + keepalive + `RecvError::Lagged` -> `resyncRequired`/close, `Zeroizing` request bodies, `expectedBinding` DTOs + `409`, scan `apps/keytog-gui/src`)
- `apps/web/src/{app.ts,api.ts}` & `apps/web/e2e/{parity,slice2}.spec.ts` (`sessionEpoch` + `AbortController`, `wipeSensitiveUiState()`, `revisionChanged` preview invalidation, SSE reconnect + wipe-until-fresh, Vaultwarden dual affordance + backend assertions, keyboard-only E2E)
- `crates/keytog-tui/src/{app.rs,main.rs,ui.rs,client.rs}` & `crates/keytog-tui/tests/integration/tui_parity.rs` (two-step publish ack, SSE `Lagged`/`Closed` wipe, `data:` parser, per-cell denial reasons, all 3 recovery warnings, multiline scroll, `<80`-col layout, real SSE revocation test)
- `apps/keytog-gui/src/lib.rs` & `apps/keytog-gui/tauri.conf.json` (gate dev origin `127.0.0.1:5173` to `cfg!(debug_assertions)`, one-shot `get_api_bootstrap`, atomic `0o700` temp dir with RAII cleanup, zeroized token read)

## Track B1-C — Verification, Feature Graph & Docs (`#205`)

Owns:
- `Cargo.toml`, `Cargo.lock`, `crates/*/Cargo.toml` (`test-support` feature gating `adversary`/`chaos`/`hostile`/`MemoryAdapter`, dev `tokio-rustls` -> `ring` dropping `aws-lc-rs`)
- `fuzz/Cargo.lock`, `fuzz/README.md` (lockfile convergence with root `Cargo.lock`, fix `tests/integration/fuzz_corpus.rs` paths)
- `scripts/lab/verify-all`, `scripts/lab/fuzz-nightly`, `justfile` (observable `sulaco`/local verification & nightly fuzzing with crash artifact retention and regression promotion; `just web-parity`, `just tauri-gui`, `just fuzz-smoke`, `just fuzz-promote`, `just release-audit`)
- `docs/posture/production-readiness.md`, `SECURITY.md`, `CONTEXT.md` (reconcile `#101`/`#102`/`#106`/`#107`, test counts, `fe4a2fe4`, and `sulaco`/local runner posture while keeping `.github/workflows/*.yml.disabled` disabled)
