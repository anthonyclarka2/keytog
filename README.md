# keytog

`keytog` is a Rust CLI and library for cryptographic personal data management
and sharing on ATProto. It is modelled on Tognazzini's **Town / Castle
(Ramparts) / Keep** security architecture and on Keybase's client-side
cryptographic patterns: per-user keys, per-zone keys, box auditing, and chunked
authenticated containers.

> **Security status:** pre-alpha and unaudited. Do not use `keytog` to protect
> real secrets. See [`SECURITY.md`](SECURITY.md) for the threat model, known
> limitations, and the private reporting path.

## Status

Alpha Phases 0 through 6 are complete and archived
([`plans/archive/ROADMAP.md`](plans/archive/ROADMAP.md),
[`plans/archive/README.md`](plans/archive/README.md)). Beta development is
organized in [`plans/ROADMAP.md`](plans/ROADMAP.md). Completed beta phases are
archived. Three phase plans remain:

- **Beta live testing remainder** ([`plans/PHASE-7.md`](plans/PHASE-7.md), `#182`):
  Cocoon full compatibility is blocked upstream, and the S3 B2/R2 probes await
  provider credentials.
- **Beta feature expansion** ([`plans/PHASE-8.md`](plans/PHASE-8.md), `#211`):
  planned. Tracks `#206`–`#209` add interop gates, sharing scope, device approval
  with SAS, and Keep recovery triage.
- **Beta paired-user validation and release readiness**
  ([`plans/PHASE-9.md`](plans/PHASE-9.md), `#212`): planned after Phase 8.

Landed beta phases:

- **Beta encryption and permissions**
  ([`plans/PHASE-BETA-ENCRYPTION.md`](plans/archive/PHASE-BETA-ENCRYPTION.md)): landed
  on `dev` — owner-operated authority (`AccessStore` / `beta serve`),
  identity-only OAuth device enrollment, per-request P-256 signed HTTPS content
  transport, fenced revocation and rekeying, account-free 3-of-5 recovery with
  5-confirmation replacement, alpha-vault detection and current-reference /
  `--new-vault` restore, shared application boundary (`crates/keytog-app`),
  loopback HTTP/JSON and metadata-only SSE TCP API (`crates/keytog-api`),
  `keytog beta` CLI commands, and the 10-case access red-team suite
  ([`plans/ACCESS-RED-TEAM.md`](plans/ACCESS-RED-TEAM.md)).
- **Beta live testing** (`#183`, closed): Spaces Public Beta (`at:space/` URIs,
  runtime capability checks for `@atproto/pds@0.6.1`), the unified beta live PDS
  matrix on `sulaco` (all 10 red-team cases, source-loss restore, zero-plaintext
  canary scan), and the RustFS S3 probe have passed. Remaining items are in
  [`plans/PHASE-7.md`](plans/PHASE-7.md).
- **Beta user interfaces**
  ([`plans/archive/PHASE-BETA-UI.md`](plans/archive/PHASE-BETA-UI.md), `#184`): landed on
  `dev` (terminal UI, shared TypeScript web UI, and thin Tauri v2 desktop wrapper;
  Slices 1–2).
- **Beta hardening and verification gate**
  ([`plans/archive/PHASE-BETA-HARDENING.md`](plans/archive/PHASE-BETA-HARDENING.md), `#210`):
  landed on `dev` via PR #214 at `cd75c57` (Phase B1 security fixes and the
  `sulaco`/local verification gate).

Default workspace tests run completely offline; live PDS, Spaces, and S3
probes remain `#[ignore]` integration tests or scripts under `scripts/lab/`.
Principal decisions D1–D10 are recorded in `CONTEXT.md`. Pre-alpha: wire
formats, record schemas, and command names may change.

## Production readiness

`keytog` is not production-ready. It is pre-alpha and unaudited. Do not use it
to protect real secrets, production accounts, or other people's data.

The release gate is `.github/workflows/release.yml.disabled` on `v*` tags
(GitHub Actions workflows are currently disabled in
`.github/workflows/*.disabled`, while the same gates run locally). It blocks
the release while the CLI still compiles the `dev.keytog` placeholder namespace
and runs the format, lint, test, check, rustdoc, `cargo deny`, MSRV 1.90, and
release-build gates. It uses no secrets and does not publish artifacts.
`--production` refuses placeholder writes. A vault must be initialized with
`--allow-placeholder-namespace` before it can write `dev.keytog.*` records, and
every such write prints a prominent warning.

Read the detail before making any deployment decision:

- [`docs/posture/production-readiness.md`](docs/posture/production-readiness.md)
  - release gate, reproducible-build note, and the pre-production checklist.
- [`docs/posture/leaks.md`](docs/posture/leaks.md) - timing, forward-only
  revocation, crypto-shred limits, computational recovery, placeholder
  namespace, and accepted metadata leaks.
- [`docs/reference/town.md`](docs/reference/town.md),
  [`docs/reference/castle.md`](docs/reference/castle.md), and
  [`docs/reference/keep.md`](docs/reference/keep.md) - who can read and write
  each zone, what the host sees, and what happens on device loss.
- [`docs/runbooks/`](docs/runbooks/README.md) - lost device, lost recovery
  share, compromised Publisher, compromised TAK, and a PDS in `rotationKeys`.

## Scope

- ATProto-native Town / Castle / Keep application.
- No legacy Keybase server, and no custom `keytog-server`.
- Saltpack v2 file compatibility is deferred, not part of the MVP.
- The PDS is an untrusted ciphertext and record store, never a key holder.
- Castle and Keep support public-repo, ATProto Spaces, and `S3ReplicaAdapter`
  backends behind the `StorageAdapter` seam; PDSes, Spaces, and S3 act strictly
  as untrusted ciphertext replicas.

## Security: remove the PDS from `did:plc` rotation keys (D6)

After creating the ATProto account, **remove the PDS key from the `did:plc`
`rotationKeys` list and keep the remaining rotation keys offline.** A PDS left
in `rotationKeys` can rewrite your DID document and redirect your account; the
72-hour PLC recovery window is the only mitigation. `keytog` never treats the
PDS as a trusted rotation authority.

This warning also applies to any account-setup flow, documentation, or
onboarding material added later.

The PDS is untrusted, Town data is public, verification is client-side, and the
local Town anchor and Castle/Keep checkpoints are the only rollback checks; they
are not external witnesses. No external security audit has been performed.
[`SECURITY.md`](SECURITY.md) lists the full threat model, known limitations, and
reporting process.

## Cryptographic baseline

- Rust 2024, MSRV 1.90.
- Hybrid post-quantum HPKE: `XWing` (`MLKEM768-X25519`) with
  `ChaCha20Poly1305`.
- Chunk AEAD: `XChaCha20-Poly1305` in the `tck-frame/v1` container.
- Town signatures: P-256 low-S with `badge.blue` inline attestations.
- Recovery: 3-of-5 Shamir over GF(2^8), configurable at initialization.
- Vetted crates only; no hand-rolled primitives or KDFs. Wire formats are
  limited to those documented and versioned in this repository (for example
  `tck-frame/v1` and recovery-share format v1); ad-hoc formats are prohibited.

## Layout

- `crates/keytog-core` — pure cryptographic, policy, and gate module. No I/O,
  network, or terminal.
- `crates/keytog-atproto` — `StorageAdapter` implementations (local, Public PDS,
  Space PDS, S3), ATProto record handling, OAuth enrollment, and HTTPS
  authority transport.
- `crates/keytog-app` — shared application boundary, view models, anti-oracle
  denial mapping, and single-active-session manager.
- `crates/keytog-api` — loopback HTTP/JSON and metadata-only SSE TCP boundary
  over `keytog-app`.
- `crates/keytog-cli` — command-line interface, input/output, and exit codes.

## Verification

GitHub Actions workflows (`.github/workflows/ci.yml.disabled` and
`.github/workflows/advisories.yml.disabled`) are currently disabled, so run the
gates locally. Every cargo command uses `--locked`.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo check --workspace --all-targets --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo deny check
cargo +1.90.0 check --workspace --all-targets --locked   # MSRV
```

`just check` runs format, clippy, tests, and rustdoc locally; `just deny` runs
the dependency policy; `just msrv` runs the 1.90.0 check; and `just hygiene`
runs `cargo machete` and `typos`.

## Documentation

- `docs/index.html` — visual concept guide for the Town / Castle / Keep model,
  ATProto storage, encryption, and permissions, with six selected SVG diagrams
  and an archive of twelve treatments.
- `docs/reference/` — current zone reference for Town, Castle, and Keep,
  including readers, writers, host visibility, pins, epochs, grants, recovery,
  device loss, and accepted leaks.
- `docs/posture/` — leak assumptions and production-readiness posture, with the
  release gate and reproducible-build note.
- `docs/runbooks/` — incident runbooks for lost device, lost recovery share,
  compromised Publisher, compromised TAK, and a PDS in `rotationKeys`.
- `ONTOLOGY.md` — canonical terminology for actors, zones, keys, records,
  storage, formats, and commonly confused terms, including the session,
  re-split, and S3 replica lifecycles.
- `CONTEXT.md` — scope, confirmed decisions, non-negotiables.
- `plans/archive/RESEARCH-atproto-keybase.md` — adversarial review, corrected
  architecture, and evidence.
- [Roadmaps](plans/ROADMAP.md) — alpha archive and beta planning.
- `plans/STATE-MACHINES.md` — living `SM-*` registry of stateful transitions and
  commit points.
- `plans/ACCESS-RED-TEAM.md` — 10-case beta access and revocation acceptance
  suite.
- `plans/ATPROTO-TEST-LAB.md` and `plans/COCOON-TEST-LAB.md` — isolated live
  PDS, Spaces, and Cocoon lab runbooks.
- `plans/USER-MISTAKES.md` — user mistake register and UX guardrails for the
  CLI, recovery, backup, and destructive flows.
- `plans/archive/PHASE-0.md` through `plans/archive/PHASE-5.md` — phase plans;
  `plans/archive/PHASE-6.md` and `plans/archive/PHASE-6-SPLIT.md` — Phase 6 implementation,
  deviations, and the six-branch execution record.
- `plans/archive/PHASE-2-SPLIT.md` — the Phase 2 two-track split and cross-track
  contracts.
- `crates/keytog-atproto/tests/live_*.rs` and
  `crates/keytog-app/tests/live_beta_lab.rs` — ignored live PDS, Spaces, S3,
  and beta-matrix tests.
- `plans/archive/SPEC-atproto-town-castle-keep-v0.1.md` — original input specification,
  with errata.
- `SECURITY.md` — threat model, known limitations, and private reporting path.

## License

Licensed under either of

- Apache License, Version 2.0 (`LICENSE-APACHE`)
- MIT License (`LICENSE-MIT`)

at your option.
