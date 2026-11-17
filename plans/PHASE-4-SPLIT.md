# Phase 4 Parallel Split

**Status:** Planned 2026-11-09.
**Execution base:** `037da41` (`dev` after the Phase 2/3 review fixes); both worktrees start there.
**Plan:** `plans/PHASE-4.md`.

## Tracks

| Track | Branch | Worktree | Owns |
| --- | --- | --- | --- |
| Keep core | `phase-4-keep-core` | `.worktrees/phase-4-keep-core` | `keytog-core` models, genesis/recovery, verifier, auditor, cadence planner |
| Keep storage | `phase-4-keep-storage` | `.worktrees/phase-4-keep-storage` | `keytog-atproto` checkpoint, hostile mutations, repository, MIME/session integration, shred repo op |

Track A lands shared primitives, genesis/recovery, and head/kenvelope/epoch-link
contracts first. Track B may start the MIME/session scaffolding in parallel,
then rebases for the checkpoint and repository once Track A's `VerifiedKeepHead`
and chain-resolver contracts merge.

## Track A — Keep core

Owns:

- `crates/keytog-core/src/keep/` (new module tree: `id`, `head`, `keys`,
  `genesis`, `recovery`, `envelope`, `item`, `payload`, `index`, `zone`
  re-export, `auditor`, `cadence`, `shred`, `error`, `aad`, `record`)
- `crates/keytog-core/src/castle/zone.rs` + `castle/aad.rs` only if shared
  extraction is needed; Castle public APIs stay unchanged
- `crates/keytog-core/src/lib.rs` (module declarations and re-exports)
- `crates/keytog-core/src/shamir.rs` and `keys.rs` only if a test motivates a
  narrow addition; the v1 share format and key-verified `combine` stay fixed
- `crates/keytog-core/tests/keep.rs`, `keep_audit.rs`, `keep_recovery.rs`,
  `keep_gates.rs`, `keep_epoch_links.rs`
- `crates/keytog-core/tests/vectors/keep_vectors.json`
- `scripts/keep_vectors.mjs` (or an extension of `scripts/castle_vectors.mjs`)

Implements slices 4.A1–4.A7:

1. Keep IDs/rkeys, `KeepSignature`, `KeepKeyring`, `KeepTrustPin`, AAD encoders.
2. Genesis (`K_root` → `pk_recovery` + 3-of-5 split + zeroization) and recovery
   unwrap.
3. Principal-device-signed `KeepHead` (`VerifiedKeepHead` typestate),
   `kenvelope` (device + recovery), `keepEpochLink`, sender authentication.
4. `kitem` with `KBP1` header, zone DEK wrap, singleton `KIP1` index.
5. Device revocation, epoch rotation, Keep Auditor, checkpoint comparison,
   shred plan.
6. Cadence planner and jitter policy.
7. ATProto data-model vectors and the full §17.2 gate-chain truth table.

No I/O, network, filesystem, or terminal code. No new cryptographic primitive.

## Track B — Keep storage

Owns:

- `crates/keytog-atproto/src/keep_repo.rs` (new)
- `crates/keytog-atproto/src/keep_checkpoint.rs` (new)
- `crates/keytog-atproto/src/keep_session.rs` (new)
- `crates/keytog-atproto/src/mime.rs` (reuse fixed-attempt gate; no new gate)
- `crates/keytog-atproto/src/hostile.rs` (Keep mutations)
- `crates/keytog-atproto/src/storage.rs` (no wire change)
- `crates/keytog-atproto/src/lib.rs` (module declarations)
- `crates/keytog-atproto/tests/keep_repo.rs` (new)
- `crates/keytog-atproto/tests/live_pds.rs` (ignored Keep smoke test)
- `plans/PHASE-4.md` storage sections if the design changes

Implements slices 4.B1–4.B6:

1. Reuse the fixed-attempt MIME gate for `kitem` and index blobs.
2. `FileKeepHeadStore` + `FileKeepIndexStore` with `O_NOFOLLOW`, fsync, caps.
3. Hostile Keep mutations and recorded bytes.
4. `KeepRepository`, `KeepLoadLimits`, compare-and-swap head updates,
   current-state envelope/epoch-link loading, bounded URI/rkey/value
   validation. New records are written first; the singleton head is the commit
   point and the singleton index CAS follows.
5. Whole-Keep object read/write paths, blob verification, `KBP1`/`KIP1`
   parsing, index-driven listing.
6. `KeepSessionExecutor`, jitter delay seam, local-replica offline
   integration, `shred` repository operation, ignored live-PDS Keep test.

No new dependency. `PublicPdsAdapter` and `LocalReplicaAdapter` need no new
XRPC or archive format; Keep records and blobs use the existing
`StorageAdapter`.

## Agreed interfaces

These are the cross-track contracts. Change a contract in the same commit as
its implementation and tests.

```rust
// keytog-core::keep
pub struct KeepHead { /* vaultId, zone, headSeq, prev, epoch,
                         pkRecovery, devices[], signatures[] */ }
pub struct VerifiedKeepHead<'a> { /* private */ }
pub struct KeepDevice { /* deviceId, wrapKey, signingKey,
                           addedAtSeq, removedAtSeq */ }
pub struct Kenvelope { /* vaultId, zone, rkey, epoch, wrapped,
                          senderDeviceId, senderHeadSeq,
                          signatures[] */ }
pub struct KeepEpochLink { /* vaultId, zone, rkey, fromEpoch, toEpoch,
                              wrappedPrevious, senderDeviceId,
                              senderHeadSeq, signatures[] */ }
pub struct Kitem { /* vaultId, zone, rkey, objectId, epoch, blobs[],
                     wrappedDek, senderDeviceId, senderHeadSeq,
                     signatures[] */ }
pub struct KeepIndex { /* vaultId, zone, indexSeq, epoch, blobs[],
                         wrappedDek, senderDeviceId, senderHeadSeq,
                         signatures[] */ }
pub struct KeepSignature { /* $type, key, cid, signature */ }
pub struct KeepTrustPin { /* vaultId, pkRecovery (XWing pub), repository DID */ }

pub struct KeepAuditReport { /* rollback_checked, devices[], stale,
                                missing, counts */ }
pub struct KeepCadence { /* upload_chunks_per_session,
                            records_per_session,
                            mime_attempts_per_object, jitter */ }
pub struct SessionPlan { /* real and no-op writes incl. index */ }
pub struct KeepGenesis { /* head, envelopes, index, shares */ }
pub struct KeepRotation { /* next epoch key, envelopes, epoch link,
                             updated head */ }
pub struct KeepShredPlan { /* epochs destroyed, envelope targets,
                              confirmed guard */ }

impl KeepHead {
    pub fn genesis(
        trust_pin: &KeepTrustPin,
        signer: &DeviceSigningKey,
        devices: Vec<KeepDevice>,
    ) -> Result<Self, KeepError>;

    pub fn verified<'a>(
        &'a self,
        trust_pin: &KeepTrustPin,
    ) -> Result<VerifiedKeepHead<'a>, KeepError>;
    pub fn verified_with_limits<'a>(
        &'a self,
        trust_pin: &KeepTrustPin,
        limits: &KeepHistoryLimits,
    ) -> Result<VerifiedKeepHead<'a>, KeepError>;

    pub fn add_device(/* … */) -> Result<Self, KeepError>;
    pub fn revoke_device(/* … */) -> Result<KeepRotation, KeepError>;
    pub fn rotate_epoch(/* … */) -> Result<KeepRotation, KeepError>;
    pub fn verify(&self, trust_pin: &KeepTrustPin) -> Result<(), KeepError>;
}

impl KeepAuditor {
    pub fn audit(/* head, checkpoint, envelopes, rotations, links, index,
                    limits */)
        -> Result<KeepAuditReport, KeepError>;
}

impl KeepCadence {
    pub fn plan_session(/* real, existing */) -> Result<SessionPlan, KeepError>;
}

pub fn recover_latest_epoch(
    shares: &[Share],
    trust_pin: &KeepTrustPin,
    recovery_envelope: &Kenvelope,
    head: &VerifiedKeepHead<'_>,
) -> Result<EpochKey, KeepError>;
```

`upload_chunks_per_session` counts actual `StorageAdapter::upload_blob` calls,
including every fixed MIME attempt and every index upload. Each object
(including the index) consumes its padded chunk count multiplied by
`mime_attempts_per_object`; the executor performs every attempt even after an
all-generic candidate succeeds. `records_per_session` counts successful
`kitem` + index writes. The attempt count is fixed for the session. The
upload budget must be divisible by the attempt count, yield `1..=64` logical
chunk slots, and equal a satisfiable sum of real and no-op object costs.
`plans/PHASE-4.md` freezes the five shared versioned binary AAD layouts; both
tracks use the same encoders and vectors.

Every Keep record verify/open, `resolve_epoch`, and future auditor/repository
API takes `&VerifiedKeepHead`, not `&KeepHead`. `KeepHead::verified` is the
only constructor. `pkRecovery` is compared against the pin on every
verification; a head that changes it is rejected.

```rust
// keytog-atproto::keep_checkpoint
pub struct StoredKeepHead { /* verified head, Record CID */ }
pub struct StoredKeepIndex { /* verified index, Record CID */ }

pub trait KeepHeadStore: Send + Sync {
    async fn append(&self, head: &StoredKeepHead) -> Result<(), StorageError>;
    async fn latest(&self, vault_id: &str) -> Result<Option<StoredKeepHead>, StorageError>;
}

pub trait KeepIndexStore: Send + Sync {
    async fn append(&self, index: &StoredKeepIndex) -> Result<(), StorageError>;
    async fn latest(&self, vault_id: &str) -> Result<Option<StoredKeepIndex>, StorageError>;
}

pub struct FileKeepHeadStore { /* JSONL, owner-only, O_NOFOLLOW, fsync */ }
pub struct FileKeepIndexStore { /* JSONL, owner-only, O_NOFOLLOW, fsync */ }

// keytog-atproto::keep_repo
pub struct KeepLoadLimits {
    pub page_size: u8,             // 1..=100
    pub max_head_bytes: usize,
    pub max_devices: usize,
    pub max_envelopes: usize,
    pub max_epoch_links: usize,
    pub max_objects: usize,
    pub max_record_bytes: usize,
    pub max_object_bytes: usize,
    pub max_record_depth: usize,
    pub max_record_nodes: usize,
}

pub struct KeepRepository;

impl KeepRepository {
    pub async fn initialize<A: StorageAdapter, H: KeepHeadStore, I: KeepIndexStore>(
        adapter: &A,
        trust_pin: &KeepTrustPin,
        head_store: &H,
        index_store: &I,
        head: &KeepHead,
        envelopes: &[Kenvelope],
        index: &KeepIndex,
    ) -> Result<(), StorageError>;

    pub async fn load_state<A: StorageAdapter, H: KeepHeadStore, I: KeepIndexStore>(
        adapter: &A,
        trust_pin: &KeepTrustPin,
        head_store: &H,
        index_store: &I,
        limits: &KeepLoadLimits,
    ) -> Result<KeepState, StorageError>;

    pub async fn update_head<A: StorageAdapter, H: KeepHeadStore>(
        adapter: &A,
        trust_pin: &KeepTrustPin,
        head_store: &H,
        old_state: &CheckedKeepState<'_>,
        update: KeepUpdate<'_>,
    ) -> Result<(), StorageError>;

    pub async fn append_item<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &KeepTrustPin,
        state: &CheckedKeepState<'_>,
        item: &Kitem,
    ) -> Result<RecordRef, StorageError>;

    pub async fn list_objects<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &KeepTrustPin,
        state: &KeepState,
        limits: &KeepLoadLimits,
    ) -> Result<Vec<StoredKitem>, StorageError>;

    pub async fn load_object<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &KeepTrustPin,
        state: &KeepState,
        item_rkey: &str,
        key_source: &KeepKeySource<'_>,
        limits: &KeepLoadLimits,
    ) -> Result<KeepObject, StorageError>;

    pub async fn shred<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &KeepTrustPin,
        plan: &KeepShredPlan,
    ) -> Result<(), StorageError>;
}
```

`initialize` appends the created head and index to the local checkpoints
after the PDS creates succeed. If a local append fails, initialization returns
an error but the PDS head/index remains visible; a subsequent load may verify
and establish local baselines.

`KeepRepository::load_state` reads the latest local checkpoints. Head and
index sequences each follow Castle-style checkpoint semantics: only a direct
successor is checked; gaps are unchecked. Membership changes, item writes,
head updates, and shred require `rollback_checked = true`. Read-only
list/open may use an unchecked state but must propagate the status.

`KeepState::require_checked` is the only way to obtain
`CheckedKeepState`, and every mutation API takes that type. Device revocation
rotates the Keep epoch; removing the last device without a genesis reset
fails. Each epoch transition creates one device-signed `keepEpochLink`.
Index updates follow the `kitem` write with `swap_cid`; the head and index
are separate commit points whose pair and crash-recovery path are recorded in
`plans/STATE-MACHINES.md`.

## Shared files and merge order

Both tracks may touch `plans/PHASE-4.md`. Commit narrative-only plan edits
separately; commit a wire or interface change with its plan contract and tests.
There are no workspace dependency or `Cargo.lock` changes. Shared-primitive
extraction (e.g. a generic cadence or ID type) lands in Track A first.

1. Track A merges 4.A1–4.A3: shared primitives, genesis/recovery, head,
   envelopes, and epoch links.
2. Track B rebases and merges 4.B1 (MIME reuse), 4.B2 (checkpoints), and 4.B3
   hostile scaffolding.
3. Track A merges 4.A4–4.A7: `kitem`, `KBP1`, `KIP1`, auditor, cadence,
   vectors, gate-chain table.
4. Track B rebases and merges 4.B3–4.B6: repository, object/index path,
   session executor, offline/shred integration, ignored live-PDS Keep test.
5. Both tracks re-run the full gates on `main` before the phase is declared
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
- Track B waits for 4.A3 before the checkpoint and for 4.A4–4.A5 before the
  repository integration, including index types and revocation contracts.
  MIME/session scaffolding may proceed in parallel.
- The live PDS smoke test is `#[ignore]`; it never runs in CI and never reads
  the app password from argv, environment, or shell history. The environment
  supplies a path to a protected password file.
- If a Keep wire field changes, update `plans/PHASE-4.md`, this split
  contract, the vector fixture, and the affected tests in the same commit.
- Update `CONTEXT.md` and `plans/ROADMAP.md` when settled behavior or phase
  scope changes, and `plans/STATE-MACHINES.md` for every new machine.
