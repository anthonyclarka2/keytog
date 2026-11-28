# Phase 2 Parallel Split

**Status:** Complete 2026-11-06. Both tracks merged; see the Phase 2 work log.
**Execution base:** `1ee12c9`; both worktrees used the same commit.
**Plan:** `plans/archive/PHASE-2.md`.

## Tracks

| Track | Branch | Worktree | Owns |
| --- | --- | --- | --- |
| Town gate | `phase-2-town` | `.worktrees/phase-2-town` | `keytog-core` Town model, signing, verifier, anchor model |
| Storage seam | `phase-2-storage` | `.worktrees/phase-2-storage` | `keytog-atproto` adapters, upload gate, XRPC, Town repository integration |

Both worktrees start from the recorded execution base. Track A merges its
independent storage work first. Track B then rebases and merges the Town types;
Track A rebases again and completes the anchor store and Town repository
integration, which depend on those types.

## Track B — Town gate

Owns:

- `crates/keytog-core/src/town/` (new module tree)
- `crates/keytog-core/src/attest.rs` (TAK signing helper, low-S normalization)
- `crates/keytog-core/src/lib.rs` (module declaration)
- `crates/keytog-core/tests/town.rs` (or unit tests under `town/`)
- `crates/keytog-core/Cargo.toml` and the workspace dependency entries for
  `time`, `multibase`, and `unsigned-varint`
- `Cargo.lock` for those core dependency changes
- `plans/archive/PHASE-2.md` Town sections if the design changes

Implements slices 2.B1–2.B5:

1. Town record model and canonical CIDs.
2. P-256 `did:key` encoding/decoding, zeroizing TAK signing key, and low-S
   signatures.
3. TAK-signed manifest/delegation plus Publisher-signed entries and `TownHead`.
4. Town verifier and the six attack cases, with `TownHead` as current head.
5. Anchor model and signature verification.

No I/O, network, or terminal code. No new cryptographic primitive.

## Track A — Storage seam

Owns:

- `crates/keytog-atproto/src/` (new modules: `storage`, `local`, `hostile`,
  `pds`, `town_repo`, `anchor_store`; `PublicPdsAdapter::export_repo` is an
  inherent method in `pds`, not a separate `repo_export` module)
- `crates/keytog-atproto/Cargo.toml`
- `crates/keytog-atproto/tests/` (mock PDS, live PDS, integration)
- Root `Cargo.toml` workspace dependency lines for `reqwest`, `tokio`,
  `async-trait`, and `wiremock`
- `Cargo.lock` (Track A commits adapter dependencies first; Track B regenerates
  it after rebasing with the complete graph)
- `plans/archive/PHASE-2.md` storage sections if the design changes

Implements slices 2.A1–2.A5 before Track B merges, then 2.A6:

1. `StorageAdapter`, errors, `MemoryAdapter`.
2. Blocking upload/reseal and integrated record-write gate.
3. `LocalReplicaAdapter`, atomic local directory, and `LocalRecordArchiveV1`.
4. `HostilePdsAdapter` with the six mutations plus MIME override.
5. `PublicPdsAdapter`, app-password login/refresh, XRPC, and its inherent
   `export_repo` method.
6. `AnchorPublisher` local log and `TownRepository` load-and-verify integration
   after Track B merges.

Slice 2.A6 waits for Track B to merge.

## Agreed interfaces

These are the cross-track contracts. Change a contract in the same commit as
its implementation and tests.

```rust
// keytog-core::town (Track B)
pub struct TownManifest { /* serde wire type; publisherDelegations[] retain history */ }
pub struct TownHead { /* vaultId, manifestCid, manifestSeq, entryHead, entrySeq */ }
pub struct TownEntry { /* serde wire type; CIDs stay strings */ }
pub struct InlineSignature { /* $type, key, issuedAt, cid, signature */ }
pub struct PublisherDelegation { /* vaultId, key, scope, notBefore, notAfter,
                                    revokedAt?, signatures[] */ }
pub struct TownAnchor { /* vaultId, manifestCid, manifestSeq, entryHead,
                           entrySeq, anchoredAt, signatures[]; local-only */ }

pub struct TownTrustPin {
    // Private expected repository DID, vault ID, and validated P-256 did:key.
    // Never derive any of them from the PDS.
}

impl TownTrustPin {
    pub fn new(
        repository_did: &str,
        vault_id: VaultId,
        tak_did_key: &str,
    ) -> Result<Self, TownError>;
}

pub struct TownVerifier { /* incremental chain and anchor state */ }

impl TownVerifier {
    pub fn new(
        manifest: &TownManifest,
        town_head: &TownHead,
        anchor: Option<&TownAnchor>,
        trust_pin: &TownTrustPin,
    ) -> Result<Self, TownError>;
    pub fn push_entry(&mut self, entry: &TownEntry) -> Result<(), TownError>;
    pub fn finish(self) -> Result<TownSummary, TownError>;
}
```

```rust
// keytog-atproto::storage (Track A)
#[async_trait]
pub trait StorageAdapter: Send + Sync {
    async fn get_record(&self, collection: &str, rkey: &str)
        -> Result<Option<StoredRecord>, StorageError>;
    async fn list_records(
        &self,
        collection: &str,
        cursor: Option<&str>,
        limit: u8, // 1..=100
    ) -> Result<RecordPage, StorageError>;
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
    async fn apply_writes(&self, writes: &[RecordWrite]) -> Result<(), StorageError>;
}

pub struct RecordPage {
    pub records: Vec<StoredRecord>, // sorted by rkey
    pub cursor: Option<String>,
}

pub struct TownLoadLimits {
    pub page_size: u8, // 1..=100
    pub max_entries: usize,
    pub max_encoded_bytes: usize,
    pub max_record_depth: usize,
    pub max_record_nodes: usize,
}

pub struct ResponseLimits {
    pub max_json_bytes: usize,
    pub max_blob_bytes: usize,
    pub max_repo_car_bytes: usize,
}

pub struct LocalRecordArchiveLimits {
    pub max_archive_bytes: usize,
    pub max_records: usize,
    pub max_record_depth: usize,
    pub max_record_nodes: usize,
}

pub enum RecordWrite {
    Create {
        collection: String,
        rkey: String,
        value: serde_json::Value,
    },
    Put {
        collection: String,
        rkey: String,
        value: serde_json::Value,
    },
    Delete { collection: String, rkey: String },
}

#[async_trait]
pub trait AnchorPublisher: Send + Sync {
    async fn append(&self, anchor: &TownAnchor) -> Result<(), StorageError>;
    async fn latest(&self, vault_id: &str) -> Result<Option<TownAnchor>, StorageError>;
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
    pub format: RepoFormat, // AtprotoRepoCarV1
    pub bytes: Vec<u8>,
}

pub struct LocalRecordArchive {
    pub format: LocalRecordArchiveFormat, // LocalRecordArchiveV1
    pub bytes: Vec<u8>,                 // CARv1 with a path-index root
}

impl LocalReplicaAdapter {
    pub async fn open(
        root: &std::path::Path,
        repository_did: &str,
        vault_id: &str,
    ) -> Result<Self, StorageError>;
    pub async fn export_records(
        &self,
        limits: &LocalRecordArchiveLimits,
    ) -> Result<LocalRecordArchive, StorageError>;
    pub async fn import_records(
        &self,
        archive: &LocalRecordArchive,
        limits: &LocalRecordArchiveLimits,
    ) -> Result<(), StorageError>;
}

impl PublicPdsAdapter {
    // Full com.atproto.sync.getRepo CAR; not a StorageAdapter requirement.
    pub async fn export_repo(&self) -> Result<RepoArchive, StorageError>;
}
```

`keytog-core` never imports `keytog-atproto`. `TownRepository` follows
`listRecords` cursors, validates each AT-URI repository against
`trust_pin.repository_did`, collection/rkey against the expected record, and
`vaultId` against `trust_pin.vault_id`. It rejects a PDS-reported CID that
differs from the recomputed Record CID, loads the newest local anchor, and feeds
ordered entries one at a time to `TownVerifier`. Caller supplies `TownLoadLimits`
for page size, record count, encoded bytes, depth, and node count. Caller supplies
`TownTrustPin` from trusted enrollment; it never comes from the PDS.

`StorageAdapter::apply_writes` commits a batch atomically. PublicPdsAdapter maps
it to `com.atproto.repo.applyWrites`; LocalReplicaAdapter uses a journaled local
transaction. The trait also exposes `repo_revision` and `apply_writes_at`; a
`StoreRevision` is an opaque adapter token (a repository commit CID for a PDS,
a monotonic counter for a local or in-memory store), and a CAS batch at a stale
revision returns `Conflict`. `RepoArchive` is untrusted full-repo CAR bytes returned by
`PublicPdsAdapter::export_repo`; Phase 2 does not verify its commit/MST. The
local `LocalRecordArchiveV1` is record-only, carries a versioned
`dev.keytog.localReplicaIndex` root with vault ID, repository DID, and
`{uri, record: {$link: recordCid}}` entries. It excludes blob bytes, is bound to
that repository DID, and is not PDS-importable. `TownLoadLimits`,
`LocalRecordArchiveLimits`, and `ResponseLimits` are required inputs; the
adapters never use an unbounded default.

## Shared files and merge order

Both tracks may touch `plans/archive/PHASE-2.md`. Commit narrative-only plan edits
separately; commit any wire/interface change with its plan contract and tests.
Track A owns the workspace dependencies and lock entries for its adapters and
merges that independent work first. Track B then adds the core dependencies and
regenerates the lock after rebase from the combined manifests. Track A's final
integration adds no dependency. Resolve lockfile conflicts by regeneration, not
by hand-merging generated entries.

1. Track A (`phase-2-storage`) merges slices 2.A1–2.A5 and its dependencies.
2. Track B (`phase-2-town`) rebases on the new `main`, adds core dependencies,
   updates `Cargo.lock`, and merges the Town module.
3. Track A rebases again and adds `anchor_store` and slice 2.A6 against the
   merged Town types.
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
- Track A commits its adapter lock changes first. Track B regenerates the full
  lock after rebase; resolve conflicts by regeneration, not manual edits.
- The live PDS smoke test is `#[ignore]`; it never runs in CI and never reads
  the app password from argv, environment, or shell history. The environment
  supplies a path to a protected password file.
- If a Town wire field changes, update `plans/archive/PHASE-2.md`, the split contract,
  and the affected tests in the same commit. Update `CONTEXT.md` and
  `plans/archive/ROADMAP.md` when the settled behavior or phase scope changes.
