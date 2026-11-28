# Phase 4 Parallel Split

**Status:** Planned 2026-11-09; revised 2026-11-18 after adversarial review.
**Execution base:** `037da41` (`dev` after the Phase 2/3 review fixes); both worktrees start from the latest `dev` containing this revised plan.
**Plan:** `plans/archive/PHASE-4.md`.

## Tracks

| Track | Branch | Worktree | Owns |
| --- | --- | --- | --- |
| Keep core | `phase-4-keep-core` | `.worktrees/phase-4-keep-core` | `keytog-core` models, genesis/recovery, verifier, auditor, cadence planner, vectors, gate-chain table |
| Keep storage | `phase-4-keep-storage` | `.worktrees/phase-4-keep-storage` | `keytog-atproto` checkpoints, hostile mutations, repository (`append_item`, `put_index`, `rebuild_index`, `shred`), MIME/session integration |

Track A lands shared primitives, genesis/recovery, and head/kenvelope/epoch-link
contracts first. Track B may start the MIME/session scaffolding in parallel,
then rebases for the checkpoints and repository once Track A's `VerifiedKeepHead`
and chain-resolver contracts merge.

## Track A — Keep core

Owns:

- `crates/keytog-core/src/keep/` (new module tree: `id`, `head`, `keys`,
  `genesis`, `recovery`, `envelope`, `item`, `payload`, `index`, `zone`,
  `auditor`, `cadence`, `shred`, `error`, `aad`, `record`, `rotation`)
- `crates/keytog-core/src/castle/zone.rs` + `castle/aad.rs` only if shared
  extraction is needed; Castle public APIs stay unchanged
- `crates/keytog-core/src/shamir.rs` (read-only `Share::{set_id, threshold, count}`
  getters; the v1 44-byte share format and key-verified `combine` stay fixed)
- `crates/keytog-core/src/lib.rs` (module declarations and re-exports)
- `crates/keytog-core/tests/keep.rs`, `keep_audit.rs`, `keep_envelopes.rs`,
  `keep_gates.rs`, `keep_items.rs`, `keep_recovery.rs`, `keep_rotation.rs`,
  `keep_vectors.rs`
- `crates/keytog-core/tests/vectors/keep_vectors.json`
- `scripts/keep_vectors.mjs`

Implements slices 4.A1–4.A7:

1. Keep IDs/rkeys, `KeepSignature`, `KeepKeyring`, `KeepTrustPin` (including
   pinned `principal_device_did_key`), AAD encoders, and `KeepIndex::object_id`.
2. Genesis (`K_root` → `pk_recovery` + 3-of-5 split + zeroization), `Share`
   metadata getters, and recovery unwrap (`recover_latest_epoch`,
   `recover_all_epochs`).
3. Principal-device-signed `KeepHead` (pin-bound `VerifiedKeepHead<'a>`
   typestate, prior-head active-signer enforcement, `MAX_HISTORY_DEVICES`
   ceiling, active-device invariant), `kenvelope` (`deviceId: Option<KeepId>`
   for device vs recovery), `keepEpochLink`, sender authentication, and
   `EpochKey` epoch binding.
4. `kitem` with `KBP1` header, zone DEK wrap, singleton `KIP1` `keepIndex`.
5. Device addition/revocation, epoch rotation, Keep Auditor, head/index
   checkpoint comparisons, whole-Keep terminal `KeepShredPlan`.
6. Cadence planner (`KeepCadence`, `KeepSessionPlan` with mandatory trailing
   index slot) and `JitterPolicy` reuse.
7. ATProto data-model vectors and the full 8-row SPEC §17.2 gate-chain truth
   table.

No I/O, network, filesystem, or terminal code. No new cryptographic primitive.

## Track B — Keep storage

Owns:

- `crates/keytog-atproto/src/keep_repo.rs` (new)
- `crates/keytog-atproto/src/keep_checkpoint.rs` (new)
- `crates/keytog-atproto/src/keep_session.rs` (new)
- `crates/keytog-atproto/src/mime.rs` (reuse fixed-attempt gate and
  `verify_blob_reference` / `verify_blob_bytes`; no new gate)
- `crates/keytog-atproto/src/hostile.rs` (Keep mutations)
- `crates/keytog-atproto/src/storage.rs` (add `StorageError::Keep(#[from] KeepError)`;
  no wire change)
- `crates/keytog-atproto/src/lib.rs` (module declarations)
- `crates/keytog-atproto/tests/keep_repo.rs` (new)
- `crates/keytog-atproto/tests/live_pds.rs` (ignored Keep smoke test)
- `plans/archive/PHASE-4.md` storage sections if the design changes

Implements slices 4.B1–4.B6:

1. Reuse the fixed-attempt MIME gate and blob-verification helpers for `kitem`
   and `keepIndex` blobs.
2. `FileKeepHeadStore` + `FileKeepIndexStore` with `KeepTrustPin` verification,
   `O_NOFOLLOW`, file + directory `fsync` propagation, torn-line repair, and
   16 MiB caps.
3. Hostile Keep mutations and recorded bytes.
4. `KeepRepository`, `KeepLoadLimits`, pre-commit `KeepAuditor::audit` in
   `initialize` and `update_head`, compare-and-swap head updates, current-state
   envelope/epoch-link/index loading, bounded URI/rkey/value validation. New
   records are written first; the singleton head is the commit point.
5. Whole-Keep object and index paths (`append_item` with head-CID re-check and
   store-revision CAS, `put_index` with head-CID re-check, `swap_cid`, and
   `KeepIndexStore::append`, `rebuild_index` crash recovery, `list_objects`,
   `load_object`), blob verification, `KBP1`/`KIP1` parsing.
6. `KeepSessionExecutor` (reusing `SessionDelay` / `TokioSessionDelay`,
   counting observed `upload_blob` calls, and committing the trailing
   `keepIndex` update last), local-replica offline integration, whole-Keep
   `shred` repository operation, ignored live-PDS Keep test.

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
pub struct VerifiedKeepHead<'a> { /* head: &'a KeepHead, trust_pin: &'a KeepTrustPin */ }
pub struct KeepDevice { /* deviceId, wrapKey, signingKey,
                           addedAtSeq, removedAtSeq */ }
pub struct Kenvelope { /* vaultId, zone, rkey, epoch, deviceId: Option<KeepId>,
                          wrapped, senderDeviceId, senderHeadSeq,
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
pub struct KeepIndexEntry { /* objectId: KeepId, rkey: KeepId */ }
pub struct KeepSignature { /* $type, key, cid, signature */ }
pub struct KeepTrustPin { /* vault_id: VaultId, pk_recovery: XWingPublicKey,
                             repository_did: String,
                             principal_device_did_key: DevicePublicKey */ }

pub struct KeepAuditReport { /* rollback_checked, head_checked, index_checked,
                                devices[], stale, missing, counts */ }
pub struct KeepCadence { /* upload_chunks_per_session,
                            records_per_session,
                            mime_attempts_per_object, jitter */ }
pub struct KeepSessionPlan { /* real_items, no_op_items, index_chunks,
                                upload_chunks_per_session, records_per_session,
                                mime_attempts_per_object */ }
pub struct KeepGenesis { /* head, envelopes, shares, epoch_key */ }
pub struct KeepRotation { /* next_epoch_key, envelopes, epoch_link,
                             updated_head */ }
pub struct KeepDeviceAdditionPlan { /* envelope, updated_head */ }
pub struct KeepShredPlan { /* vault_id, head_seq, epochs_destroyed,
                              envelope_rkeys, epoch_link_rkeys,
                              delete_index: bool */ }

impl KeepHead {
    pub fn genesis(
        trust_pin: &KeepTrustPin,
        signer: &DeviceSigningKey,
        devices: Vec<KeepDevice>,
    ) -> Result<Self, KeepError>;

    pub fn verified<'a>(
        &'a self,
        trust_pin: &'a KeepTrustPin,
    ) -> Result<VerifiedKeepHead<'a>, KeepError>;
    pub fn verified_with_limits<'a>(
        &'a self,
        trust_pin: &'a KeepTrustPin,
        limits: &KeepHistoryLimits,
    ) -> Result<VerifiedKeepHead<'a>, KeepError>;

    pub fn verify(&self, trust_pin: &KeepTrustPin) -> Result<(), KeepError>;
    pub fn verify_with_limits(
        &self,
        trust_pin: &KeepTrustPin,
        limits: &KeepHistoryLimits,
    ) -> Result<(), KeepError>;
}

impl<'a> VerifiedKeepHead<'a> {
    pub fn head(&self) -> &'a KeepHead;
    pub fn ensure_trust_pin(&self, trust_pin: &KeepTrustPin) -> Result<(), KeepError>;
    pub fn check_successor(&self, previous: &VerifiedKeepHead<'_>) -> Result<(), KeepError>;

    pub fn add_device(
        &self,
        trust_pin: &KeepTrustPin,
        signer: &DeviceSigningKey,
        previous_head_cid: &CidCore,
        current_epoch_key: &EpochKey,
        new_device: KeepDevice,
    ) -> Result<KeepDeviceAdditionPlan, KeepError>;

    pub fn revoke_device(
        &self,
        trust_pin: &KeepTrustPin,
        signer: &DeviceSigningKey,
        previous_head_cid: &CidCore,
        current_epoch_key: &EpochKey,
        next_epoch_key: EpochKey,
        removed_device_id: KeepId,
    ) -> Result<KeepRotation, KeepError>;

    pub fn rotate_epoch(
        &self,
        trust_pin: &KeepTrustPin,
        signer: &DeviceSigningKey,
        previous_head_cid: &CidCore,
        current_epoch_key: &EpochKey,
        next_epoch_key: EpochKey,
    ) -> Result<KeepRotation, KeepError>;
}

impl KeepIndex {
    pub fn object_id(index_seq: u64) -> ObjectId; // b"keepidx1" || index_seq.to_be_bytes()
}

impl KeepAuditor {
    pub fn audit(
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
        head_checkpoint: Option<&KeepHeadCheckpoint>,
        index_checkpoint: Option<&KeepIndexCheckpoint>,
        envelopes: &[Kenvelope],
        epoch_links: &[KeepEpochLink],
        index: &KeepIndex,
    ) -> Result<KeepAuditReport, KeepError>;
}

impl KeepCadence {
    pub fn plan_session(
        &self,
        real_items: &[u32],
        existing_items: &[u32],
        index_chunks: u32,
    ) -> Result<KeepSessionPlan, KeepError>;
}

pub fn recover_latest_epoch(
    shares: &[Share],
    trust_pin: &KeepTrustPin,
    recovery_envelope: &Kenvelope,
    head: &VerifiedKeepHead<'_>,
) -> Result<EpochKey, KeepError>;

pub fn recover_all_epochs(
    shares: &[Share],
    trust_pin: &KeepTrustPin,
    recovery_envelope: &Kenvelope,
    epoch_links: &[KeepEpochLink],
    head: &VerifiedKeepHead<'_>,
) -> Result<KeepKeyring, KeepError>;
```

`upload_chunks_per_session` counts actual `StorageAdapter::upload_blob` calls,
including every fixed MIME attempt and the trailing `keepIndex` upload. Each
object (every real `kitem`, every no-op `kitem`, and the trailing `keepIndex`)
consumes its padded chunk count multiplied by `mime_attempts_per_object`; the
executor performs every attempt even after an all-generic candidate succeeds.
`records_per_session` (`1..=64`) counts successful `kitem` writes plus the 1
mandatory trailing `keepIndex` CAS write. The attempt count is fixed for the
session. The upload budget must be divisible by the attempt count, yield
`1..=64` logical chunk slots, and equal a satisfiable sum of real `kitem`,
no-op `kitem`, and trailing `keepIndex` costs. `plans/archive/PHASE-4.md` freezes the
five shared versioned binary AAD layouts and `KeepIndex::object_id`; both
tracks use the same encoders and vectors.

Every Keep record verify/open, `resolve_epoch`, transition builder, and
auditor/repository API takes `&VerifiedKeepHead<'_>`, not `&KeepHead`.
`KeepHead::verified` is the only constructor, and it binds `&'a KeepTrustPin`.
`pkRecovery` and signer authority are checked against the pin on every
verification; a head that changes `pkRecovery` or uses an unauthorized signer
is rejected.

```rust
// keytog-atproto::keep_checkpoint
pub struct StoredKeepHead { /* verified head, Record CID */ }
pub struct StoredKeepIndex { /* verified index, Record CID */ }

impl StoredKeepHead {
    pub fn new(head: KeepHead, trust_pin: &KeepTrustPin) -> Result<Self, KeepError>;
    pub fn from_parts(
        head: KeepHead,
        cid: impl Into<String>,
        trust_pin: &KeepTrustPin,
    ) -> Result<Self, KeepError>;
}

impl StoredKeepIndex {
    pub fn new(
        index: KeepIndex,
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
    ) -> Result<Self, KeepError>;
    pub fn from_parts(
        index: KeepIndex,
        cid: impl Into<String>,
        trust_pin: &KeepTrustPin,
        head: &VerifiedKeepHead<'_>,
    ) -> Result<Self, KeepError>;
}

pub trait KeepHeadStore: Send + Sync {
    async fn append(&self, head: &StoredKeepHead) -> Result<(), StorageError>;
    async fn latest(&self, vault_id: &str) -> Result<Option<StoredKeepHead>, StorageError>;
    // Every stored head in append order, replayed from the statically verified
    // first entry (needed to lend a verified view of a non-principal tip).
    async fn chain(&self, vault_id: &str) -> Result<Vec<StoredKeepHead>, StorageError>;
}

pub trait KeepIndexStore: Send + Sync {
    // Both methods carry the verified head so every complete index line is
    // signature-checked, not only the tip.
    async fn append(
        &self,
        index: &StoredKeepIndex,
        head: &VerifiedKeepHead<'_>,
    ) -> Result<(), StorageError>;
    async fn latest(
        &self,
        vault_id: &str,
        head: &VerifiedKeepHead<'_>,
    ) -> Result<Option<StoredKeepIndex>, StorageError>;
}

pub struct FileKeepHeadStore { /* JSONL, KeepTrustPin, owner-only, O_NOFOLLOW,
                                  torn-line repair, file + dir fsync */ }
pub struct FileKeepIndexStore { /* JSONL, KeepTrustPin, owner-only, O_NOFOLLOW,
                                   torn-line repair, file + dir fsync */ }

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
    pub max_head_chain: usize,     // replay bound for a non-principal tip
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

    pub async fn replace_item<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &KeepTrustPin,
        state: &CheckedKeepState<'_>,
        item: &Kitem,
        expected_cid: &str,
    ) -> Result<RecordRef, StorageError>;

    pub async fn put_index<A: StorageAdapter, I: KeepIndexStore>(
        adapter: &A,
        trust_pin: &KeepTrustPin,
        index_store: &I,
        state: &CheckedKeepState<'_>,
        index: &KeepIndex,
    ) -> Result<RecordRef, StorageError>;

    #[allow(clippy::too_many_arguments)]
    pub async fn rebuild_index<A: StorageAdapter, I: KeepIndexStore>(
        adapter: &A,
        trust_pin: &KeepTrustPin,
        index_store: &I,
        state: &CheckedKeepState<'_>,
        signer: &DeviceSigningKey,
        current_epoch_key: &EpochKey,
        index_dek: &ObjectDek,
        limits: &KeepLoadLimits,
    ) -> Result<KeepIndex, StorageError>;

    pub async fn list_objects<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &KeepTrustPin,
        state: &KeepState,
        key_source: &KeepKeySource<'_>,
        limits: &KeepLoadLimits,
    ) -> Result<Vec<KeepIndexEntry>, StorageError>;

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
        state: &CheckedKeepState<'_>,
        plan: &KeepShredPlan,
        keyring: &mut KeepKeyring,
    ) -> Result<(), StorageError>;
}
```

`StoredKeepHead::from_successor` / `from_verified` wrap a head verified through a
continued chain; `StoredKeepHead::new`/`from_parts` remain the baseline route.
`KeepState` stores the validated chain and lends `VerifiedKeepHead` views so a
non-principal tip is never rebuilt from unverified public fields.

`initialize` audits the genesis records first, writes envelopes, creates
`keepHead` and `keepIndex`, and appends both to the local checkpoints after the
PDS creates succeed. It is not idempotent: a retry after partial `create_record`
staging returns `AlreadyExists`. If a local checkpoint append fails after the
PDS records are created, initialization returns an error while the PDS
head/index remain visible; a subsequent `load_state` verifies them and
establishes the local baselines.

`KeepRepository::load_state` reads the latest local checkpoints from
`KeepHeadStore` and `KeepIndexStore`. Head and index sequences each follow
Castle-style checkpoint semantics: only an equal sequence or direct `+1`
successor is checked; gaps are unchecked and do not advance the checkpoint.
`KeepState::rollback_checked()` is `true` only when **both** head and index
checkpoints are checked. Device/epoch changes (`update_head`), item writes
(`append_item`), index updates (`put_index`, `rebuild_index`), session
execution (`KeepSessionExecutor::execute`), and `shred` require
`&CheckedKeepState<'_>`, obtained only via `KeepState::require_checked()`.
Read-only `list_objects` and `load_object` may use an unchecked `KeepState`
and propagate `rollback_checked`.

`update_head` merges the prior state's records with `update`'s new records by
`rkey` and runs `KeepAuditor::audit(...)?.require_clean()?` before writing any
record (`SM-39`). `append_item`, `put_index`, and `shred` re-check the current
`keepHead` CID on the adapter (`state.head_cid()`) and commit with a
store-revision CAS (`SM-38`). Device revocation rotates the Keep epoch;
removing the last active device fails. Each epoch transition creates one
device-signed `keepEpochLink`. In `KeepSessionExecutor`, the trailing
`keepIndex` CAS write follows the `kitem` writes via `put_index`; `keepHead`
and `keepIndex` are separate commit points whose pair and `rebuild_index`
crash-recovery path are recorded in `plans/STATE-MACHINES.md`.

## Shared files and merge order

Both tracks may touch `plans/archive/PHASE-4.md`. Commit narrative-only plan edits
separately; commit a wire or interface change with its plan contract and tests.
There are no workspace dependency or `Cargo.lock` changes. Shared-primitive
extraction lands in Track A first.

1. Track A merges 4.A1–4.A3: shared primitives, genesis/recovery, head,
   envelopes, and epoch links.
2. Track B rebases and merges 4.B1 (MIME reuse), 4.B2 (checkpoints), and 4.B3
   hostile scaffolding.
3. Track A merges 4.A4–4.A7: `kitem`, `KBP1`, `KIP1`, auditor, cadence,
   shred plan, vectors, gate-chain table.
4. Track B rebases and merges 4.B3–4.B6: repository, object/index/rebuild path,
   session executor, offline/shred integration, ignored live-PDS Keep test.
5. Both tracks re-run the full gates on `dev` before the phase is declared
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
- Track B waits for 4.A3 before the checkpoints and for 4.A4–4.A6 before the
  repository and session integration, including index types, cadence plan, and
  revocation/shred contracts. MIME/hostile scaffolding may proceed in parallel.
- The live PDS smoke test is `#[ignore]`; it never runs in CI and never reads
  the app password from argv, environment, or shell history. The environment
  supplies a path to a protected password file.
- If a Keep wire field changes, update `plans/archive/PHASE-4.md`, this split
  contract, the vector fixture, and the affected tests in the same commit.
- Update `CONTEXT.md` and `plans/archive/ROADMAP.md` when settled behavior or phase
  scope changes, and `plans/STATE-MACHINES.md` for every new machine.
