# Beta hardening and verification gate (Phase B1)

**Status:** Implemented on `antigravity-beta-b1-integration` (`#203` @ `896154a`, `#204` @ `e36b457`, `#205` @ `96d40bd`, modularized and integrated 2026-12-03). Track this stream in [issue #210](https://github.com/anthonyclarka2/keytog/issues/210) and [the Phase B1 parallel split](PHASE-BETA-HARDENING-SPLIT.md).

## Why Phase B1 runs before Phase B2

An audit of `dev` (`6b371d1`) against [the crypto-project research survey](../RESEARCH-crypto-projects.md) and [the X-Wing encryption review](../RESEARCH-xwing-encryption.md) identified 11 concrete defects in already-merged beta code (`#176`, `#183`, `#184`):

1. **Revocation-fence anti-oracle leak:** `AppSession::open_item` (`crates/keytog-app/src/lib.rs:746-758`) and `BetaContentHttps::handle_deliver` (`crates/keytog-atproto/src/beta_content_https.rs:451-466`) check `pending.fences(target)` before caller authorization, returning `409 RevocationFenceActive` for an existing fenced item vs `403 ItemUnavailableOrDenied` for a missing item.
2. **Unauthenticated nonce-cache poisoning:** `BetaContentHttps` (`crates/keytog-atproto/src/beta_content_https.rs:262-315`) inserts nonces before verifying `has_approved_device` and evicts by lexicographic `BTreeMap` key rather than oldest timestamp, permitting unauthenticated floods to evict legitimate nonces for replay within the 60s skew window.
3. **Web plaintext resurrection race and incomplete wipe:** `handleOpenItem` (`apps/web/src/app.ts:642-667`) lacks a request-generation counter or `AbortController`, so a late in-flight `GET /v1/items/{id}` resolving after `sessionRevoked` or account switch writes revoked plaintext into `#item-plaintext`. Revocation and account switches also leave share inputs, `publishPlaintext`, `issuedShares`, and previews populated.
4. **Silent SSE death and narrow-grant wipe gap:** `keytog-api` drops `RecvError::Lagged` (`crates/keytog-api/src/lib.rs:594`) and terminates `/v1/events` at `CONNECTION_TIMEOUT = 300s` (`L46, L556`); neither Web nor TUI reconnects or wipes open views on SSE drop/lag (`crates/keytog-tui/src/main.rs:336-339`). Narrow-grant revocation (`CastleAccounts`) also fails to wipe `OpenItemBuffer` or emit `SessionRevoked` (`crates/keytog-app/src/lib.rs:767-780`).
5. **Broken `keytog beta app-serve` write path:** `app_serve` calls `build_app_session` (`crates/keytog-cli/src/beta_cmd.rs:376-385`), opening replicas via `LocalReplicaAdapter::open_read_only` and breaking mutating API routes. `TcpListener::bind` also runs before loopback validation (`L583-599`).
6. **Unbound preview-to-commit and double-read race:** `PublishPreviewView` and `RevocationPreviewView` (`crates/keytog-app/src/commands.rs:221-291`) omit `revision`, acting `account`, and `device`; `run_publish` reads `authority.current()` twice (`L784, L925`); `PublicTown` publishes ignore authority revision at commit (`L865-901`); and TUI's publish modal hardcodes `acknowledged_preview = true` on `Enter` while editing (`crates/keytog-tui/src/app.rs:601-633`).
7. **Three-way chunk/payload limit mismatch:** Local `tck-frame/v1` supports 64 chunks (~64 MiB), `BetaContentHttps` caps base64 JSON bodies at 8 MiB (~4 chunks), and `keytog-api` caps `POST /v1/publish` at 256 KiB (~1 chunk) while leaving `GET /v1/items/{id}` uncapped.
8. **Disabled CI and lockfile drift:** All four `.github/workflows/*.yml.disabled` files are inactive; `fuzz/Cargo.lock` drifted (`hpke 0.15.2` vs root `0.15.1`); and `aws-lc-rs 1.19.0` enters `Cargo.lock` via bare `tokio-rustls` dev-dependencies.
9. **Test-only code in release binaries and Tauri dev leakage:** `keytog_core::adversary`, `keytog_atproto::{chaos, hostile}`, and `MemoryAdapter` compile unconditionally into release `keytog-cli`. `apps/keytog-gui` (`apps/keytog-gui/src/lib.rs:14-245`) includes `"http://127.0.0.1:5173"` in release `ALLOWED_ORIGINS`, allows `connect-src http://127.0.0.1:*`, has a temp-dir umask/leak bug, and exposes repeatable non-zeroizing `get_api_bootstrap`.
10. **CLI mutation bypass:** `crates/keytog-cli/src/beta_content_cmd.rs:139-281` calls `ProtectedContent` directly, bypassing `AppSession` and `AuthorizedCommand`; `beta content revoke` executes without D3 warning or confirmation.
11. **Stale posture documentation:** `docs/posture/production-readiness.md`, `SECURITY.md`, `fuzz/README.md`, and `CONTEXT.md` contradict the codebase on `#101`, `#102`, `#106`, `#107`, test counts, `fe4a2fe4`, and active CI.

Landing Phase B1 first turns `AuthorizedCommand` + `PreviewBinding` into one enforced choke point, so every Phase B2 feature track inherits anti-oracle, anti-TOCTOU, and zeroization guarantees automatically.

## Settled Decisions

- **Sequencing (A1):** Phase B1 merges to `dev` and passes all verification gates before Phase B2 worktrees are cut.
- **Verification & Fuzzing Runner (A2):** Keep all four `.github/workflows/*.yml.disabled` files `.disabled`. Run verification, advisories, release feature-graph audits, and nightly fuzzing exclusively on `sulaco`/local (`scripts/lab/verify-all`, `scripts/lab/fuzz-nightly`, and `just` recipes). Reconcile all posture docs to name `sulaco`/local as the active runner.
- **Unified Remote Payload Contract (A3):** Switch `beta_content_https` and `keytog-api` content upload/download to per-chunk binary transfer (`PUT/GET .../chunks/{index}` + manifest/metadata routes, raw bytes verified per-chunk against SHA-256 and `CHUNK_TOTAL_LEN = 1_048_576`) so remote HTTPS and loopback API match local `tck-frame/v1`'s 64-chunk (~64 MiB) capacity.

## Tracks

1. **Track B1-A ([issue #203](https://github.com/anthonyclarka2/keytog/issues/203)):** Core/Authority security (`AppSession::open_item` & `BetaContentHttps` fence anti-oracle, narrow-grant wipe, auth-before-nonce-insert + oldest-timestamp eviction, `PreviewBinding` on `Publish`/`Revoke`, single-read `run_publish`, `PublicTown` commit revision check, move-consumed `VerifiedDeviceEnrollment`, per-chunk binary transport up to 64 chunks, `container.rs` framing blind spots, and Castle post-rotation old-epoch write-rejection test).
2. **Track B1-B ([issue #204](https://github.com/anthonyclarka2/keytog/issues/204)):** Client hygiene, SSE lifecycle & CLI bridge (writable `app-serve` mount + pre-bind loopback check, CLI `AppSession` bridge + D3 revoke confirmation + disk-hygiene read test, SSE keepalive/lag/reconnect + `Zeroizing` request body + `expectedBinding` DTOs, Web `sessionEpoch` + `AbortController` + `wipeSensitiveUiState()`, TUI two-step publish ack + SSE lag/close wipe + per-cell matrix denial + 3 recovery warnings + multiline scroll + `<80`-col layout + real SSE test, `apps/keytog-gui` hardening + `secrecy_and_policy.rs` scan, Vaultwarden-style dual affordance + backend E2E assertions).
3. **Track B1-C ([issue #205](https://github.com/anthonyclarka2/keytog/issues/205)):** CI, fuzzing, feature graph & docs (`test-support` feature gating `adversary`/`chaos`/`hostile`/`MemoryAdapter`, dev `tokio-rustls` -> `ring` removing `aws-lc-rs`, `fuzz/Cargo.lock` convergence, `scripts/lab/verify-all` + `scripts/lab/fuzz-nightly` + `just release-audit`/`fuzz-smoke`/`fuzz-promote`/`web-parity`/`tauri-gui`, and posture doc reconciliation).

## Integrator Modularization Seam

At the end of Phase B1 (after merging `B1-A -> B1-B -> B1-C`), the B1 Integrator splits:
- `crates/keytog-app/src/commands.rs` into `crates/keytog-app/src/commands/{mod,publish,revoke,recovery,device,export}.rs`
- `apps/web/src/app.ts` into `apps/web/src/panels/{matrix,zone,publish,revoke,recovery,device}.ts`

This prepares disjoint file ownership for the four parallel Phase B2 tracks.

## Durable Transitions & State Machines

Update [STATE-MACHINES.md](../STATE-MACHINES.md) alongside Phase B1 changes for:
- `PreviewBinding` commit-time freshness enforcement across `PublishItemCommand` (including `PublicTown`) and `RevokeAccessCommand`.
- `BetaContentHttps` replay-cache authentication ordering and timestamp-eviction invariants.
- `AppSession` narrow-grant (`CastleAccounts`) revocation wipe and SSE `Lagged`/`Closed` client invalidation.

## Acceptance Criteria

All of the following pass fresh on the Phase B1 integration commit before cutting Phase B2:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo check --workspace --all-targets --locked
just msrv
just deny
just release-audit
cd apps/web && pnpm install --frozen-lockfile && pnpm typecheck && pnpm lint && pnpm build && pnpm test:e2e
cargo fmt --manifest-path apps/keytog-gui/Cargo.toml -- --check
cargo clippy --manifest-path apps/keytog-gui/Cargo.toml --all-targets --locked -- -D warnings
cargo test --manifest-path apps/keytog-gui/Cargo.toml --locked
cargo run --locked -p keytog-cli -- --help
cargo run --locked -p keytog-cli -- beta --help
```
