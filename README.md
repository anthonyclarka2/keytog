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

Phases 0 through 4 are complete. The Phase 5 implementation has landed with
live-profile drills still open. Phase 6 is implemented as of 2026-11-26: the
adversarial harness, fuzz-corpus replay, S3 R-2 replica, `pk_recovery` re-split,
Space compatibility default, task-based usability suite, and release gate have
landed. The workspace suite is 927 passed plus 3 ignored live-profile tests.
Residual live-profile and follow-up gaps are tracked in issues #101–#107 and
recorded in `plans/archive/ROADMAP.md`.

The CLI reads and writes a local replica for Town, Castle, and Keep. The PDS and
Space adapters exist in `keytog-atproto`, but the zone commands do not upload to
them yet. Principal decisions D1–D10 were confirmed on 2026-11-03 and are
recorded in `CONTEXT.md`. Pre-alpha: wire formats, record schemas, and command
names may change.

## Production readiness

`keytog` is not production-ready. It is pre-alpha and unaudited. Do not use it
to protect real secrets, production accounts, or other people's data.

The release gate is `.github/workflows/release.yml` on `v*` tags. It blocks the
release while the CLI still compiles the `dev.keytog` placeholder namespace and
runs the format, lint, test, check, rustdoc, `cargo deny`, MSRV 1.90, and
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
- Castle and Keep support both public-repo and ATProto Spaces adapters behind
  the `StorageAdapter` seam.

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

- `crates/keytog-core` — pure cryptographic and gate module. No I/O, network,
  or terminal.
- `crates/keytog-atproto` — `StorageAdapter` implementations and ATProto record
  handling.
- `crates/keytog-cli` — argument parsing, input/output, and exit codes.

## Verification

CI (`.github/workflows/ci.yml`) runs these on each push to `main` and each pull
request. Every cargo command uses `--locked`.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo check --workspace --all-targets --locked
cargo deny check
cargo +1.90.0 check --workspace --all-targets --locked   # MSRV
```

`just check` runs the same gates locally, and `just deny` runs the dependency
policy. `.github/workflows/advisories.yml` rechecks advisories daily.

## Open items

- **Upstream defects: submitted.** Four open defects in `@atproto/lex-json`
  and `hpke`, plus a comment on `vsss-rs` #26, were filed on 2026-11-06; links
  and archived bodies are in `plans/upstream-reports/`. None is fixed yet.
  `atproto-attestation`'s raw-JSON hashing bug is fixed in the unreleased
  0.15.0-rc.7 line.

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
- `plans/USER-MISTAKES.md` — user mistake register and UX guardrails for the
  CLI, recovery, backup, and destructive flows.
- `plans/UPSTREAM-ISSUES.md` — dependency defects and their filing status.
- `plans/upstream-reports/` — filed upstream reports, links, and archived bodies.
- `plans/archive/PHASE-0.md` through `plans/archive/PHASE-5.md` — phase plans;
  `plans/archive/PHASE-6.md` and `plans/archive/PHASE-6-SPLIT.md` — Phase 6 implementation,
  deviations, and the six-branch execution record.
- `plans/archive/PHASE-2-SPLIT.md` — the Phase 2 two-track split and cross-track
  contracts.
- `crates/keytog-atproto/tests/live_pds.rs` — ignored live-PDS smoke test; it
  needs a dedicated account and reads the app password from a protected file.
- `plans/archive/SPEC-atproto-town-castle-keep-v0.1.md` — original input specification,
  with errata.
- `SECURITY.md` — threat model, known limitations, and private reporting path.

## License

Licensed under either of

- Apache License, Version 2.0 (`LICENSE-APACHE`)
- MIT License (`LICENSE-MIT`)

at your option.
