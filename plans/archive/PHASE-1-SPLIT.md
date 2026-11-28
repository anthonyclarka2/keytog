# Phase 1 Parallel Split

**Status:** Complete 2026-11-03. Both tracks merged sequentially (Linux PR #2
first, macOS PR #1 rebased and merged second). This file remains as the record
of the split contract and the verification procedure.
**Base commit:** `2ae060f` (Phase 0 complete).

## Tracks

| Track | Machine | Branch | Worktree |
| --- | --- | --- | --- |
| Container | macOS | `phase-1-mac-container` | `.worktrees/phase-1-mac-container` |
| Adversary | Linux | `phase-1-linux-adversary` | `.worktrees/phase-1-linux-adversary` |

### macOS track — nonce and container

Owns:

- `crates/keytog-core/src/nonce.rs`
- `crates/keytog-core/src/container.rs`
- `crates/keytog-core/tests/` for container and nonce
- `crates/keytog-core/src/lib.rs` module declarations for those modules

Implements PHASE-1 slices 1.1, 1.2, and 1.3: the uniform nonce generator,
the fixed 1 MiB chunk sealer/opener, bucket padding, and tamper/reorder/
truncation rejection.

### Linux track — adversary inspector and independent oracle

Owns:

- `crates/keytog-core/src/adversary.rs`
- `crates/keytog-core/tests/` for adversary analysis
- `scripts/file_type_oracle.mjs`
- `crates/keytog-core/src/lib.rs` module declaration for `adversary`
- Any Linux-only verification scripts

Implements PHASE-1 slice 1.4 plus independent verification: the adversary byte
inspector, the Node `file-type` oracle, and black-box checks over sealed blobs.

**Why nonce moved to macOS:** the nonce generator and container share the
`tck-frame/v1` byte layout. Keeping both on one branch avoids a cross-branch
compile dependency. Linux verifies the nonce generator independently with the
real `file-type` table; that is the harder, more valuable half.

## Agreed interfaces

These are the only cross-track contracts. Change them by opening an issue or
comment on the PR before editing.

```rust
// nonce.rs (macOS)
pub(crate) const NONCE_LEN: usize = 24;
// Crate-private: a caller-chosen RNG can repeat nonces under one DEK. The
// module and this helper are crate-private after the 2026-11-05 review.
pub(crate) fn generate_nonce_with_rng(rng: &mut impl CryptoRng) -> [u8; NONCE_LEN];

// container.rs (macOS)
pub struct VaultId([u8; 16]); // VaultId::new(bytes)
pub struct ObjectId([u8; 16]); // ObjectId::new(bytes)
pub struct ObjectContext {
    pub vault_id: VaultId,
    pub zone_id: ZoneId, // wire byte from ZoneId::wire_byte
    pub epoch: u64,
    pub object_id: ObjectId,
}
pub fn seal_object(
    plaintext: &[u8],
    dek: &ObjectDek,
    context: &ObjectContext,
) -> Result<SealedObject, ContainerError>;
pub fn open_object(
    chunks: &[Vec<u8>],
    dek: &ObjectDek,
    context: &ObjectContext,
) -> Result<Zeroizing<Vec<u8>>, ContainerError>;

// adversary.rs (Linux)
#[non_exhaustive]
pub struct InspectionReport {
    pub plaintext_bytes_recovered: u64,
    pub exact_sizes_recovered: u64,
    pub equality_classes_found: u64,
    pub mime_sniff_matches: u64,
    pub mime_label_leaks: u64, // added 2026-11-04
}
```

The adversary inspector consumes raw blobs and metadata. It must not depend on
`container` internals; feed it bytes. The inspector is per-blob; it cannot test
object-level chunk-count bucket inference (see
`plans/archive/RESEARCH-atproto-keybase.md` §5.3).

## Shared files and merge order

Both branches may touch `crates/keytog-core/src/lib.rs` and
`crates/keytog-core/Cargo.toml`. Keep those edits minimal: one module
declaration and one dependency line per track.

1. Linux branch merges first. It has no dependency on the macOS branch.
2. macOS branch rebases on the new `main`, resolves `lib.rs` / `Cargo.toml`,
   and runs the full suite.
3. macOS adds any integration wrapper needed by the CLI; Linux re-runs the
   independent verification against `main`.

Run after every merge:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo check
```

## Linux setup

```sh
git clone git@github.com:anthonyclarka2/keytog.git
cd keytog
rustup toolchain install 1.90
rustup component add rustfmt clippy --toolchain 1.90
git worktree add .worktrees/phase-1-linux-adversary -b phase-1-linux-adversary
cd .worktrees/phase-1-linux-adversary
cargo test
```

If the repository is already cloned:

```sh
git fetch origin
git worktree add .worktrees/phase-1-linux-adversary -b phase-1-linux-adversary origin/main
```

## Node `file-type` oracle

The PDS uses the JavaScript `file-type` package, not `infer`. `infer` is a
proxy. Build the oracle in a temporary directory so `node_modules` stays out of
the repository:

```sh
mkdir -p /tmp/keytog-file-type && cd /tmp/keytog-file-type
npm init -y
npm install file-type
```

The committed script reads newline-delimited hex blobs from stdin and reports
`fileTypeFromBuffer` matches. Run it on full sealed blobs, never on nonces:
`file-type` checks offsets past 23, so a 24-byte input cannot show a BDAV match
at offset 196. Generate blobs with `dump_blobs` and redirect them to a file
(`readFileSync` on a macOS pipe can fail with EAGAIN):

```sh
cargo run -q -p keytog-core --example dump_blobs -- 2 --control > blobs.hex
FILE_TYPE_MODULE=/tmp/keytog-file-type/node_modules/file-type/source/index.js \
  node scripts/file_type_oracle.mjs < blobs.hex
```

Expect `0 matches` for sealed chunks and exactly one `video/mp2t` match for the
`--control` blob.

## Coordination rules

- Never run two agents in one worktree.
- Do not sync `target/`; each machine builds locally.
- Regenerate `Cargo.lock` on one machine at a time when dependencies change.
- Push the branch early, open a draft PR, and rebase before merging.
- If a contract must change, update this file in the same commit that changes
  the code.
