# Production readiness

**Status:** not production-ready. `keytog` is pre-alpha and unaudited. This page
records the release gate, the current constraints, and the work that must land
before any production claim.

## Current position

- Phases 0 through 4 are complete. The Phase 5 implementation has landed with
  live-profile drills still open. Phase 6 is implemented as of 2026-11-26: the
  adversarial harness, fuzz-corpus replay, S3 replica, `pk_recovery` re-split,
  Space compatibility default, task-based usability suite, and release gate
  have landed. The workspace suite is 1274 passed plus 6 ignored live-profile
  tests.
- The container, Town, Castle, Keep, backup and restore, local and hostile
  adapters, OAuth/DPoP, Space adapter, S3 adapter, and CLI exist.
- The record namespace is the placeholder `dev.keytog`. Production records are
  not supported. Writes are blocked by default unless the vault was initialized
  with `--allow-placeholder-namespace`.
- The CLI reads and writes a local replica for Town, Castle, and Keep. PDS and
  Space publication paths exist in `keytog-atproto` but are not wired through
  the Town/Castle/Keep CLI commands. Do not describe the CLI as a production
  PDS client.

### Remaining Phase 6 tracked limitations

These are real gaps, not planned features. Each links to its tracking issue.
(`#101`, `#102`, `#106`, and `#107` are addressed: runtime Space capability
verification and `fe4a2fe4` matrix, OAuth issuer metadata binding, the
production `parse_token_response` fuzz seam in `space_oauth_json`, and
`S3ReplicaAdapter` lease/fencing.)

| Limitation | Issue |
| --- | --- |
| The S3 adapter is validated against a mock, not a live B2/R2/MinIO provider; ETag quoting and conditional writes differ between providers. | [#103](https://github.com/anthonyclarka2/keytog/issues/103) |
| A full-vault S3 sync can exceed the adapter's per-batch write cap and fail after blobs are staged; there is no chunked or resumable path. | [#104](https://github.com/anthonyclarka2/keytog/issues/104) |
| The adversarial harness uses a local record CAR, not a full PDS MST/commit CAR, and its firehose transcript is simulated. | [#105](https://github.com/anthonyclarka2/keytog/issues/105) |

## The release gate

`.github/workflows/*.yml.disabled` remain disabled; verification, advisories,
release-audit, and nightly fuzzing run on `sulaco`/local via
`scripts/lab/verify-all`, `scripts/lab/fuzz-nightly`, and `just`. The local
release gate must pass:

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
   by a recorded toolchain version and binary digest, plus `just release-audit`
   to confirm no `test-support` feature or dev/policy-banned crates enter the
   normal `keytog-cli` dependency tree.

All gates run locally or on `sulaco` via `scripts/lab/verify-all` and `just`.

### Namespace state in this worktree

The CLI has a global `--production` flag. Setting it makes the CLI refuse with
exit code `2` while `dev.keytog` is compiled in. `vault init` also refuses any
namespace other than the compiled placeholder.

The Phase 6 guard is shipped:

- writes are refused by default with exit code `2` (`config`) unless the vault
  was initialized with `--allow-placeholder-namespace`;
- `allowPlaceholderNamespace: true` is recorded in the vault config;
- every mutating command prints a prominent stderr warning; read-only commands
  do not;
- a vault whose placeholder writes are blocked can still be inspected and read;
- `release.yml` blocks `v*` tags while the constant is `"dev.keytog"`.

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
  corpus replay in `cargo test` (`scripts/lab/fuzz-nightly` / `just fuzz-smoke`
  on `sulaco`). The Phase 6 corpus replay and production `parse_token_response`
  fuzz seam (`#106`) are active.
- Live validation of OAuth 2.1/DPoP, the Space Public Beta profile, STAR
  export, and the S3 replica against the supported service versions. The Space
  capability matrix (`#101`) and OAuth issuer binding (`#102`) are addressed;
  live S3 provider probing (`#103`) remains open.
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
- Resolve the S3 per-batch cap for full-vault sync (#104). S3 lease/fencing
  (#107) is implemented in `S3ReplicaAdapter`; a non-cooperating process that
  ignores the lease remains out of contract.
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
