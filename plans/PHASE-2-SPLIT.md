# Phase 2 Parallel Split

**Status:** Planned 2026-11-06. Not started.
**Base commit:** `0eb5324`.
**Plan:** `plans/PHASE-2.md`.

## Tracks

| Track | Branch | Worktree | Owns |
| --- | --- | --- | --- |
| Town gate | `phase-2-town` | `.worktrees/phase-2-town` | `keytog-core` Town model, signing, verifier, anchor model |
| Storage seam | `phase-2-storage` | `.worktrees/phase-2-storage` | `keytog-atproto` adapters, upload gate, XRPC, Town repository integration |

Both tracks start from `0eb5324`. Track B merges first because Track A's
integration slice consumes the Town types. Track A can implement and test its
adapters and upload gate before that merge; only slice 2.A6 waits.

## Track B — Town gate

Owns:

- `crates/keytog-core/src/town/` (new module tree)
- `crates/keytog-core/src/attest.rs` (TAK signing helper, low-S normalization)
- `crates/keytog-core/src/lib.rs` (module declaration)
- `crates/keytog-core/tests/town.rs` (or unit tests under `town/`)
- `plans/PHASE-2.md` Town sections if the design changes

Implements slices 2.B1–2.B5:

1. Town record model and canonical CIDs.
2. Zeroizing TAK signing key and low-S signatures.
3. Town writer, publisher delegation, manifest construction.
4. Town verifier and the six attack cases.
5. Anchor model and verification.

No I/O, network, or terminal code. No new dependency.

## Track A — Storage seam

Owns:

- `crates/keytog-atproto/src/` (new modules: `storage`, `local`, `hostile`,
  `pds`, `town_repo`, `anchor_store`)
- `crates/keytog-atproto/Cargo.toml`
- `crates/keytog-atproto/tests/` (mock PDS, live PDS, integration)
- Root `Cargo.toml` workspace dependency lines
- `Cargo.lock`
- `plans/PHASE-2.md` storage sections if the design changes

Implements slices 2.A1–2.A6:

1. `StorageAdapter`, errors, `MemoryAdapter`.
2. Blocking upload/reseal gate.
3. `LocalReplicaAdapter`, atomic local directory, CAR v1 export/import.
4. `HostilePdsAdapter` with the six mutations plus MIME override.
5. `PublicPdsAdapter`, app-password login, XRPC, mock server tests.
6. `TownRepository` load-and-verify integration.

Slice 2.A6 waits for Track B to merge.

## Agreed interfaces

These are the only cross-track contracts. Change one by updating this file in
the same commit as the code.

```rust
// keytog-core::town (Track B)
pub struct TownManifest { /* serde wire type; CIDs stay strings */ }
pub struct TownEntry { /* serde wire type; CIDs stay strings */ }
pub struct InlineSignature { /* $type, key, issuedAt, cid, signature */ }
pub struct PublisherDelegation { /* key, scope, notBefore, notAfter, signature */ }
pub struct TownAnchor { /* vaultId, manifestCid, manifestSeq, entryHead,
                           entrySeq, anchoredAt, signature */ }

pub struct PinnedTak {
    pub key: String,          // did:key
    pub sec1: Vec<u8>,        // P-256 SEC1 public key
}

pub fn verify_town(
    manifest: &TownManifest,
    entries: &[TownEntry],
    anchor: Option<&TownAnchor>,
    repository: &str,        // account DID bound into every signature
    now_unix: u64,           // deterministic delegation-window check
    pinned_tak: &PinnedTak,
) -> Result<TownSummary, TownError>;
```

```rust
// keytog-atproto::storage (Track A)
#[async_trait]
pub trait StorageAdapter: Send + Sync {
    async fn get_record(&self, collection: &str, rkey: &str)
        -> Result<Option<StoredRecord>, StorageError>;
    async fn list_records(&self, collection: &str)
        -> Result<Vec<StoredRecord>, StorageError>;
    async fn create_record(&self, collection: &str, rkey: &str, value: &serde_json::Value)
        -> Result<RecordRef, StorageError>;
    async fn put_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &serde_json::Value,
        swap_cid: Option<&str>,
    ) -> Result<RecordRef, StorageError>;
    async fn delete_record(&self, collection: &str, rkey: &str)
        -> Result<(), StorageError>;
    async fn upload_blob(&self, bytes: &[u8], content_type: &str)
        -> Result<BlobRef, StorageError>;
    async fn get_blob(&self, cid: &str) -> Result<Vec<u8>, StorageError>;
    async fn export_repo(&self) -> Result<RepoArchive, StorageError>;
}

pub struct StoredRecord {
    pub uri: String,
    pub cid: String,
    pub value: serde_json::Value,
}

pub struct RecordRef {
    pub uri: String,
    pub cid: String,
}

pub struct BlobRef {
    pub cid: String,
    pub mime_type: String,
    pub size: u64,
}

pub struct RepoArchive {
    pub format: RepoFormat, // CarV1 in Phase 2
    pub bytes: Vec<u8>,
}
```

`keytog-core` never imports `keytog-atproto`. `TownRepository` converts
`StoredRecord` values into `keytog_core::town` types and rejects a PDS-reported
CID that differs from the recomputed Record CID before verification.

## Shared files and merge order

Both tracks may touch `plans/PHASE-2.md`. Keep plan edits in separate commits
from code. Track B owns `keytog-core/src/lib.rs`; Track A owns the workspace
`Cargo.toml` and `Cargo.lock`.

1. Track B (`phase-2-town`) merges first. It has no new dependency and no
   `keytog-atproto` dependency.
2. Track A (`phase-2-storage`) rebases on the new `main`, adds the new
   dependencies once, and regenerates `Cargo.lock` on one machine.
3. Track A adds slice 2.A6 against the merged Town types.
4. Both tracks re-run the full gates on `main` before the phase is declared
   complete.

Run after every merge:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo check --workspace --all-targets --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
```

## Coordination rules

- Never run two agents in one worktree.
- Do not sync `target/`; each worktree builds locally.
- Regenerate `Cargo.lock` in Track A only, after both dependency edits are in
  one commit.
- The live PDS smoke test is `#[ignore]`; it never runs in CI and never reads
  credentials from argv.
- If a Town wire field changes, update `plans/PHASE-2.md`, the split contract,
  and the affected tests in the same commit.
