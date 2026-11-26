# Production readiness

**Status:** not production-ready. `keytog` is pre-alpha and unaudited. This page
records the release gate, the current constraints, and the work that must land
before any production claim. It does not claim that the planned items are
implemented.

## Current position

- Phases 0 through 4 are complete. The Phase 5 implementation has landed in
  `dev`; its live-profile and hardening gates remain open. The container, Town,
  Castle, Keep, backup and restore, local and hostile adapters, OAuth/DPoP, the
  Space adapter, and the CLI exist.
- Phase 6 is in progress. The adversarial harness, S3 replica, `pk_recovery`
  re-split, Space compatibility default, and usability suite are planned in
  `plans/PHASE-6.md`; this change adds the documentation and release-gate
  slices.
- The record namespace is the placeholder `dev.keytog`. Production records are
  not supported.
- The CLI reads and writes a local replica for Town, Castle, and Keep. PDS and
  Space publication paths exist in `keytog-atproto` but are not wired through
  the Town/Castle/Keep CLI commands. Do not describe the CLI as a production
  PDS client.

## The release gate

`.github/workflows/release.yml` runs on `v*` tags and on manual dispatch. It
does not publish artifacts. It must pass these gates:

1. **Namespace gate.** The workflow greps the CLI source for a
   `DEFAULT_NAMESPACE` or `PLACEHOLDER_NAMESPACE` constant assigned
   `"dev.keytog"`. If found, the release fails with a clear error. This is a
   hard block, not a warning.
2. **Format.** `cargo fmt --all -- --check`.
3. **Lints.** `cargo clippy --workspace --all-targets --locked -- -D warnings`.
4. **Tests.** `cargo test --workspace --locked`.
5. **Check.** `cargo check --workspace --all-targets --locked`.
6. **Docs.** `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`.
7. **Dependency policy.** `cargo deny check` for advisories, licenses, bans, and
   sources.
8. **MSRV.** `cargo +1.90.0 check --workspace --all-targets --locked`.
9. **Release build.** `cargo build --release --locked -p keytog-cli`, followed
   by a recorded toolchain version and binary digest.

The workflow pins every third-party action to the same commit SHA used in
`.github/workflows/ci.yml`. It uses no secrets and requests only
`contents: read`.

### Namespace state in this worktree

The Phase 5 CLI has a global `--production` flag. Setting it makes the CLI
refuse with exit code `2` while `dev.keytog` is compiled in. `vault init` also
refuses any namespace other than the compiled placeholder.

The Phase 6 plan changes this to:

- writes refused by default with exit code `2` (`config`) unless the vault was
  initialized with `--allow-placeholder-namespace`;
- `allowPlaceholderNamespace: true` recorded in the vault config;
- a prominent stderr warning on every write;
- `release.yml` blocking `v*` tags while the constant is `"dev.keytog"`.

The `--allow-placeholder-namespace` flag and the vault-config field are planned
in the hardening track and are not present in this worktree. Do not instruct a
user to run them against the Phase 5 CLI.

## Reproducible builds

The project records the inputs that make a build repeatable. It does not claim
bit-identical output.

- `Cargo.lock` is committed, and every release cargo command passes `--locked`.
  A stale lockfile fails the gate instead of being rewritten.
- The release profile is fixed in `Cargo.toml`: `opt-level = 3`, `lto = "fat"`,
  `codegen-units = 1`, `panic = "abort"`, `strip = true`.
- The MSRV check uses Rust 1.90.0, the workspace `rust-version`. The release
  build uses the stable toolchain; the workflow records `rustc -Vv` and
  `cargo -V`.
- The workflow records the SHA-256 of `target/release/keytog`.

These inputs reduce drift, but they do not make output byte-identical across
operating systems, linkers, C libraries, CPU features, filesystem ordering, or
Rust releases. A reproducible-build claim needs a controlled builder and an
independent rebuild comparison; neither is implemented here.

## What must be true before a production claim

### Namespace and identity

- Replace `dev.keytog.*` with a controlled production reverse-DNS namespace.
- Update the CLI constant, the vault guard, the release gate, all Lexicons, and
  the test vectors together. The namespace is part of every record type and
  content CID.
- Remove the PDS key from `did:plc` `rotationKeys` and keep at least two
  independent rotation keys offline. Verify the DID document after the change.
  See `docs/runbooks/pds-in-rotation-keys.md`.
- Decide and document whether multiple vaults per repository are allowed. Phase
  2 allows one Town per repository.

### Cryptographic validation

- Independent security audit of the container, HPKE composition, Shamir
  handling, Castle/Keep authority rules, and CLI secret handling.
- A sustained fuzzing campaign for every untrusted parser, with regression
  corpus replay in CI.
- Live validation of OAuth 2.1/DPoP, the Space Public Beta profile, STAR
  export, and the S3 replica against the supported service versions.
- A recovery ceremony tested from shares, including the clean-device path. The
  current CLI has a recovery gap: shares prove the quorum can recover epoch
  keys, but a fresh device with a new signer cannot open the vault session and
  there is no turnkey enrollment command.
- A restore drill that deletes the local replica, restores from a backup, and
  decrypts a sampled object for every populated zone.

### Freshness and availability

- Decide whether local anchoring is sufficient. It detects rollback relative to
  the last local checkpoint only; it is not an external witness.
- Define terminal replication fencing before enabling `keep shred`.
- Define backup generation rotation and off-site retention. The current backup
  writes one generation to an empty destination and does not rotate an older
  generation.
- Document the operator's PDS, Space, and S3 provider trust assumptions,
  including provider snapshots, logs, and retention.

### Privacy posture

- Accept, mitigate, or explicitly reject the timing and metadata leaks in
  `docs/posture/leaks.md`. Constant-rate cover traffic is not implemented.
- Decide whether the Castle membership graph and the Keep device set may be
  public in the chosen deployment. A Space hides them from the public internet
  but not from the host.
- Publish the forward-only revocation language and the crypto-shred limits in
  every user-facing flow.

### Release engineering

- Sign release artifacts and publish provenance. The current workflow proves
  gates and builds; it does not sign or upload.
- Define the version-tag policy for pre-releases and release candidates.
- Test the release workflow on a throwaway tag before using it for a real
  release.
- Keep `publish = false` until the command surface and wire formats are stable.

## What the release gate does not prove

A green workflow means the named commands passed on that runner and commit. It
does not prove:

- that the code is correct, audited, or free of vulnerabilities;
- that a Space host enforces access control or that a PDS is honest;
- that no plaintext leaked outside the tested write paths;
- that a backup restores on different hardware or after provider deletion;
- that a binary is bit-identical to another build;
- that `dev.keytog.*` records are production records.

## Documentation map

- `docs/reference/town.md` - public payloads, pins, Publisher authority.
- `docs/reference/castle.md` - member PUKs, epochs, grants, revocation.
- `docs/reference/keep.md` - device PUKs, recovery, index, shred.
- `docs/posture/leaks.md` - timing, forward-only, shred, computational
  recovery, placeholder namespace, metadata.
- `docs/runbooks/` - lost device, lost share, compromised Publisher,
  compromised TAK, PDS in `rotationKeys`.
- `SECURITY.md` - threat model, known limitations, private reporting.
- `ONTOLOGY.md` - canonical terms and lifecycles.
