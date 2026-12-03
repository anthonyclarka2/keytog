---
name: keytog-beta-api
description: Trust-boundary, anti-oracle, and UI parity conventions for keytog-app, keytog-api, CLI, TUI, Web, and Tauri (#184). Use when editing keytog-app, keytog-api, or any beta UI client.
---

# `keytog` Beta App & API Guardrails

## Two Trust Boundaries

1. **Owner Authority HTTPS API (`beta serve`):** `crates/keytog-atproto/src/beta_content_https.rs`. Authenticates remote devices with per-request P-256 signatures (`vaultId`, method, path, body digest, replay-protected timestamp/nonce). OAuth stays identity-only at enrollment.
2. **Client App Loopback TCP API (`keytog app-serve`):** `crates/keytog-api/src/lib.rs` wrapping `crates/keytog-app/src/lib.rs`.
   - Binds strictly to loopback (`127.0.0.1` / `::1`); refuses non-loopback addresses.
   - Requires a per-launch 256-bit bearer token (constant-time verified, zeroized on drop, redacted in `Debug`).
   - Enforces single `Host` and exact-match `Origin` (no wildcard CORS).
   - Centralizes `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Cache-Control: no-store` (`no-cache, no-store` on SSE) in `finalize_response` so no route or error path drifts.
   - Wraps decrypted item payloads in `RedactedPlaintextBase64` (`#[serde(transparent)]`).

## Session & Anti-Oracle Invariants

- **Single-active-session hygiene:** Switching accounts (`select_account`) or clearing (`clear_session`) immediately drops and zeroizes prior keys and `OpenItemBuffer` plaintext.
- **Metadata-only SSE (`GET /v1/events`):** Emits `revision_changed`, `session_switched`, and `session_revoked`—never plaintext, keys, or item contents.
- **Two-tier anti-oracle `DenialReason`:** Account/zone denials return explicit reasons; unauthorized or missing per-item lookups collapse uniformly to `DenialReason::ItemUnavailableOrDenied`.
- **Offline clarity:** Unreachable authority keeps Public Town readable with `"Authority unreachable — public Town only"` while protected zones fail closed.
- **Cross-client parity:** Keep CLI, TUI, `keytog-api`, and `apps/web` aligned against `tests/fixtures/beta-access/`.
