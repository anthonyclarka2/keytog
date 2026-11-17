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

Phases 0–3 complete: workspace scaffold, cryptographic known-answer harness,
`tck-frame/v1` container, adversary byte inspector, `StorageAdapter` adapters
(memory, local replica, hostile PDS, public PDS), the blocking upload MIME/reseal
gate, the Town authenticity gate (TAK-signed manifest, delegated Publisher
entries and `TownHead`, incremental verifier, local anchor log, and
`TownRepository`), and the Castle/Ramparts gate (TAK-signed head, PUK and epoch
chains, envelopes, items, grants, auditor, checkpoint, repository, and
fixed-cadence session executor). Phase 4 (Keep) is next; the user-facing CLI
lands in Phase 5. Phase status is recorded in `plans/ROADMAP.md`. The 2026-11-17
Phase 2/3 review fixes closed the pre-Phase-4 window. Pre-alpha: wire formats,
record schemas, and command names may change. Principal decisions D1–D10 were
confirmed on 2026-11-03 and are recorded in `CONTEXT.md`.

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
local anchor is the only rollback check in Phase 2. No external security audit
has been performed. [`SECURITY.md`](SECURITY.md) lists the full threat model,
known limitations, and reporting process.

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
- `ONTOLOGY.md` — canonical terminology for actors, zones, keys, records,
  storage, formats, and commonly confused terms.
- `CONTEXT.md` — scope, confirmed decisions, non-negotiables.
- `plans/RESEARCH-atproto-keybase.md` — adversarial review, corrected
  architecture, and evidence.
- `plans/ROADMAP.md` — phased vertical slices.
- `plans/USER-MISTAKES.md` — user mistake register and UX guardrails for the
  CLI, recovery, backup, and destructive flows.
- `plans/UPSTREAM-ISSUES.md` — dependency defects and their filing status.
- `plans/upstream-reports/` — filed upstream reports, links, and archived bodies.
- `plans/PHASE-0.md`, `plans/PHASE-1.md`, `plans/PHASE-2.md` — completed phase
  plans.
- `plans/PHASE-2-SPLIT.md` — the Phase 2 two-track split and cross-track
  contracts.
- `crates/keytog-atproto/tests/live_pds.rs` — ignored live-PDS smoke test; it
  needs a dedicated account and reads the app password from a protected file.
- `plans/SPEC-atproto-town-castle-keep-v0.1.md` — original input specification,
  with errata.
- `SECURITY.md` — threat model, known limitations, and private reporting path.

## License

Licensed under either of

- Apache License, Version 2.0 (`LICENSE-APACHE`)
- MIT License (`LICENSE-MIT`)

at your option.
