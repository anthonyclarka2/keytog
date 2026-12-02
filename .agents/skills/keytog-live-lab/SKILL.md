---
name: keytog-live-lab
description: Running and debugging live ATProto PDS, Spaces, Cocoon, and S3/RustFS lab tests on sulaco or Docker without breaking offline workspace CI. Use when touching scripts/lab/ or ignored live tests.
---

# `keytog` Live Lab & `sulaco` Workflows

## Offline vs. Live Boundary

- **Default workspace tests must stay offline:** `cargo test --workspace --locked` runs without Docker, `sulaco`, or network access. Keep live-lab tests marked `#[ignore]`.
- **No relaxed assertions:** Never skip or weaken offline checks to make a live lab pass.

## Lab Entry Points (`scripts/lab/`)

- `scripts/lab/network test-beta`: runs the unified beta live matrix (`crates/keytog-app/tests/live_beta_lab.rs`) against `sulaco` (10 `ACCESS-RED-TEAM` scenarios, source-loss PDS restore, zero-plaintext canary scan).
- `scripts/lab/test-s3` / `live_s3_probe`: probes S3-compatible storage against RustFS.
- `scripts/lab/test-spaces`: exercises `@atproto/pds@0.6.1` Spaces STAR and runtime capability checks (`#atproto_kem` + `/xrpc/_health` `spacesMigration`).
- `scripts/lab/test-cocoon`: exercises Cocoon `at:space/` + CoreDNS `_lexicon.keytog.dev` scopes.

## Footguns

- **TLS trust in labs:** Use `--ca-file` opt-in for private lab CAs; never disable TLS verification globally or weaken production HTTPS/non-loopback checks.
- **No-secret discipline:** Never commit lab credentials, tokens, or `.env` files; read secrets from stdin or protected owner-only files.
- **Reference plan:** Check `plans/ATPROTO-TEST-LAB.md`, `plans/COCOON-TEST-LAB.md`, and `plans/S3-LIVE-COMPATIBILITY.md` before changing lab scripts or Space host capability checks.
