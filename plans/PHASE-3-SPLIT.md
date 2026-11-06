# Phase 3 Parallel Split

**Status:** Planned 2026-11-06. Implementation not started.
**Execution base:** `7958089`; both worktrees start there.
**Plan:** `plans/PHASE-3.md`.

## Tracks

| Track | Branch | Worktree | Owns |
| --- | --- | --- | --- |
| Castle core | `phase-3-castle-core` | `.worktrees/phase-3-castle-core` | `keytog-core` models, crypto composition, verifier, auditor, cadence planner |
| Castle storage | `phase-3-castle-storage` | `.worktrees/phase-3-castle-storage` | `keytog-atproto` checkpoint, hostile mutations, repository, MIME object gate, session executor |

Track A lands the shared primitives and head model first. Track B may start the
MIME object gate and the hostile-record scaffolding in parallel, then rebases for
the checkpoint and repository once Track A's model and envelope types merge.

## Track A — Castle core

Owns:

- `crates/keytog-core/src/castle/` (new module tree: identifiers, head, keys,
  envelopes, items, grants, payload header, zone wrap, auditor, cadence, errors)
- `crates/keytog-core/src/wire.rs` (moved `BlobRef`)
- `crates/keytog-core/src/wrap.rs` (`seal_secret` / `open_secret`, envelope wire
  bytes)
- `crates/keytog-core/src/container.rs` (`seal_object_with_min_padding`)
- `crates/keytog-core/src/lib.rs` (module declarations and re-exports)
- `crates/keytog-core/src/town/keys.rs` or the extracted private P-256 module
  (shared wrappers; Town's public API unchanged)
- `crates/keytog-core/tests/castle.rs`, `castle_audit.rs`, `castle_cadence.rs`,
  `castle_gates.rs`
- `crates/keytog-core/tests/vectors/castle_vectors.json`
- `scripts/castle_vectors.mjs` (or an extension of `scripts/town_vectors.mjs`)
- `plans/PHASE-3.md` core sections if the design changes

Implements slices 3.A1–3.A7:

1. Shared identifiers, random rkeys, `BlobRef`, envelope wire bytes, Castle
   signatures, device/PUK key types.
2. TAK-signed Castle head with bounded member/device history.
3. `cenvelope`, `deviceEnvelope`, PUK rotation chain, and verify-before-open
   sender authentication.
4. `citem`, zone DEK wrap, encrypted payload header, and mousehole grants.
5. Epoch rotation, revocation, Box/Epoch Auditor, and checkpoint comparison.
6. Cadence planner, jitter policy, and minimum bucket padding.
7. ATProto data-model vectors and the gate-chain test subset.

No I/O, network, filesystem, or terminal code. No new cryptographic primitive.

## Track B — Castle storage

Owns:

- `crates/keytog-atproto/src/castle_repo.rs` (new)
- `crates/keytog-atproto/src/castle_checkpoint.rs` (new)
- `crates/keytog-atproto/src/mime.rs` (multi-blob gate)
- `crates/keytog-atproto/src/hostile.rs` (Castle mutations)
- `crates/keytog-atproto/src/storage.rs` (re-export moved `BlobRef`; no wire
  change)
- `crates/keytog-atproto/src/lib.rs` (module declarations)
- `crates/keytog-atproto/tests/castle_repo.rs` (new)
- `crates/keytog-atproto/tests/live_pds.rs` (ignored Castle smoke test)
- `plans/PHASE-3.md` storage sections if the design changes

Implements slices 3.B1–3.B6:

1. Whole-object MIME gate with full re-seal on a non-generic type.
2. `FileCastleHeadStore` with monotonic sequence, equal-sequence CID equality,
   `O_NOFOLLOW`, fsync, and cap.
3. Hostile Castle mutations and recorded bytes.
4. `CastleRepository`, `CastleLoadLimits`, compare-and-swap head updates,
   current-state envelope loading, on-demand historical envelopes, and
   URI/rkey/value validation. New envelopes are written first; the singleton head
   is the commit point.
5. Whole-Castle and mousehole object read/write paths, blob verification, and
   encrypted-header parsing.
6. `CastleSessionExecutor`, jitter delay seam, local-replica integration, and the
   ignored live-PDS Castle test.

No new dependency. `PublicPdsAdapter` and `LocalReplicaAdapter` need no new XRPC
or archive format; Castle records and blobs use the existing `StorageAdapter`.

## Agreed interfaces

These are the cross-track contracts. Change a contract in the same commit as its
implementation and tests.

```rust
// keytog-core::wire
pub struct BlobRef { /* cid, mime_type, size; Phase 2 wire shape */ }

// keytog-core::castle
pub struct CastleHead { /* vaultId, zone, headSeq, prev, epoch,
                           principalMemberId, members[], devices[],
                           signatures[] */ }
pub struct CastleMember { /* memberId, pukId, pukKey, pukGeneration,
                             addedAtSeq, removedAtSeq */ }
pub struct CastleDevice { /* deviceId, memberId, signingKey, wrapKey,
                             addedAtSeq, removedAtSeq */ }
pub struct Cenvelope { /* vaultId, zone, rkey, epoch, memberId, pukId,
                           pukGeneration, wrapped, senderDeviceId,
                           senderHeadSeq, signatures[] */ }
pub struct DeviceEnvelope { /* vaultId, zone, rkey, memberId, deviceId, pukId,
                               pukGeneration, wrapped, senderDeviceId,
                               senderHeadSeq, signatures[] */ }
pub struct PukRotation { /* vaultId, zone, rkey, memberId, fromPukId, toPukId,
                            toPukKey, generation, wrappedPrevious,
                            headSeq, signatures[] */ }
pub struct Citem { /* vaultId, zone, rkey, objectId, epoch, blobs[],
                      wrappedDek, senderDeviceId, senderHeadSeq,
                      signatures[] */ }
pub struct Grant { /* vaultId, zone, rkey, objectId, epoch, memberId, pukId,
                      pukGeneration, wrappedDek, senderDeviceId,
                      senderHeadSeq, signatures[] */ }
pub struct CastleSignature { /* $type, key, cid, signature */ }

pub struct CastleAuditReport { /* rollback_checked, members[], stale,
                                  missing, counts */ }
pub struct CastleCadence { /* chunks_per_session, records_per_session,
                              jitter */ }
pub struct SessionPlan { /* real and no-op writes */ }

impl CastleHead {
    pub fn genesis(
        trust_pin: &TownTrustPin,
        tak: &TakSigningKey,
        principal_member: CastleMember,
        principal_devices: Vec<CastleDevice>,
    ) -> Result<Self, CastleError>;

    pub fn add_member(/* … */) -> Result<Self, CastleError>;
    pub fn remove_member(/* … */) -> Result<CastleRotation, CastleError>;
    pub fn add_device(/* … */) -> Result<Self, CastleError>;
    pub fn remove_device(/* … */) -> Result<CastleRotation, CastleError>;
    pub fn rotate_puk(/* … */) -> Result<PukRotationPlan, CastleError>;
    pub fn verify(&self, trust_pin: &TownTrustPin) -> Result<(), CastleError>;
}

impl CastleAuditor {
    pub fn audit(/* head, checkpoint, envelopes, device envelopes,
                     rotations, limits */) -> Result<CastleAuditReport, CastleError>;
}

impl CastleCadence {
    pub fn plan_session(/* real, existing */) -> Result<SessionPlan, CastleError>;
}
```

```rust
// keytog-atproto::castle_checkpoint
pub trait CastleHeadStore: Send + Sync {
    async fn append(&self, head: &CastleHead) -> Result<(), StorageError>;
    async fn latest(&self, vault_id: &str) -> Result<Option<StoredCastleHead>, StorageError>;
}

pub struct FileCastleHeadStore { /* JSONL, owner-only, O_NOFOLLOW, fsync */ }

// keytog-atproto::castle_repo
pub struct CastleLoadLimits {
    pub page_size: u8,             // 1..=100
    pub max_head_bytes: usize,
    pub max_members: usize,
    pub max_devices: usize,
    pub max_envelopes: usize,
    pub max_puk_rotations: usize,
    pub max_items: usize,
    pub max_record_bytes: usize,
    pub max_object_bytes: usize,
    pub max_record_depth: usize,
    pub max_record_nodes: usize,
}

pub struct CastleRepository;

impl CastleRepository {
    pub async fn initialize<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &TownTrustPin,
        head: &CastleHead,
        cenvelopes: &[Cenvelope],
        device_envelopes: &[DeviceEnvelope],
        rotations: &[PukRotation],
    ) -> Result<(), StorageError>;

    pub async fn load_state<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &TownTrustPin,
        checkpoint: Option<&StoredCastleHead>,
        limits: &CastleLoadLimits,
    ) -> Result<CastleState, StorageError>;

    pub async fn update_head<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &TownTrustPin,
        old_head: &StoredCastleHead,
        new_head: &CastleHead,
        new_cenvelopes: &[Cenvelope],
        new_device_envelopes: &[DeviceEnvelope],
        new_rotations: &[PukRotation],
    ) -> Result<(), StorageError>;

    pub async fn append_item<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &TownTrustPin,
        head: &CastleHead,
        item: &Citem,
    ) -> Result<RecordRef, StorageError>;

    pub async fn append_grant<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &TownTrustPin,
        head: &CastleHead,
        grant: &Grant,
    ) -> Result<RecordRef, StorageError>;

    pub async fn list_items<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &TownTrustPin,
        head: &CastleHead,
        limits: &CastleLoadLimits,
    ) -> Result<Vec<StoredCitem>, StorageError>;

    pub async fn load_object<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &TownTrustPin,
        head: &CastleHead,
        item_rkey: &str,
        key_source: &CastleKeySource<'_>,
        limits: &CastleLoadLimits,
    ) -> Result<CastleObject, StorageError>;
}
```

`keytog-core` never imports `keytog-atproto`. `TownTrustPin` comes from trusted
enrollment or caller configuration, never from Castle records. Every Castle
AT-URI must match the pinned repository DID, and every in-record `rkey` must
match the returned path. Every per-object Castle record carries a signed `rkey`;
the repository rejects an AT-URI/rkey mismatch before verification or
decryption. The head is the only signed source of membership and epoch state;
envelopes never define membership. New envelopes are written first, and the
singleton head is updated last with `put_record` and `swap_cid`; the head is the
commit point. A failure before the head leaves only future-epoch or
unknown-member envelopes, which readers ignore. A partial revocation must never
change the current epoch.

## Shared files and merge order

Both tracks may touch `plans/PHASE-3.md`. Commit narrative-only plan edits
separately; commit a wire or interface change with its plan contract and tests.
There are no workspace dependency or `Cargo.lock` changes. The `BlobRef` move is
Track A's first merge; Track B rebases its imports after that.

1. Track A merges 3.A1–3.A2: shared primitives, `BlobRef` move, and Castle head.
2. Track B rebases and merges 3.B1 (MIME object gate), 3.B2 (checkpoint), and the
   3.B3 hostile scaffolding.
3. Track A merges 3.A3–3.A7: envelopes, items, grants, auditor, cadence, vectors.
4. Track B rebases and merges 3.B3–3.B6: repository, object path, session
   executor, integration, and the ignored live-PDS Castle test.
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
- Track A lands the `BlobRef` move and shared P-256 extraction before Track B
  changes storage imports.
- Track B waits for 3.A2 before the checkpoint and for 3.A3–3.A4 before the
  repository integration. MIME and hostile scaffolding may proceed in parallel.
- The live PDS smoke test is `#[ignore]`; it never runs in CI and never reads the
  app password from argv, environment, or shell history. The environment
  supplies a path to a protected password file.
- If a Castle wire field changes, update `plans/PHASE-3.md`, this split contract,
  the vector fixture, and the affected tests in the same commit.
- Update `CONTEXT.md` and `plans/ROADMAP.md` when settled behavior or phase scope
  changes.
