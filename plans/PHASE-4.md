# Phase 4: The Keep Gate

**Status:** Planned 2026-11-09. Pending execution.
**Execution base:** `037da41` (`dev` after the Phase 2/3 review fixes); both
worktrees start there.
**Seams under test:** Seam 1 (`keytog-core` Keep model, crypto, verifier, and
auditor) and Seam 2 (`keytog-atproto` Keep repository, checkpoint, and session
executor).
**State machines:** SM-19–SM-24 in `plans/STATE-MACHINES.md` (head, envelopes and
epoch links, index, checkpoint, session cadence, and shred).

## Goal

Replace the Phase 3 R2 placeholder (`castle_gates.rs` checks only that
`ZoneId::Castle` AAD does not open a `ZoneId::Keep` frame) with real Keep
independence:

- Genesis `K_root` (random 256-bit, never stored on a device or the PDS)
  derives `pk_recovery` via `XWing::derive_keypair(K_root)` and is split
  3-of-5 via Shamir (`shamir::split`/`combine` already exist and check the
  reconstructed seed against `pk_recovery`). `K_root` and `sk_recovery` are
  zeroized on the genesis device.
- An independent `K_keep_e` chain. Each epoch is a fresh random 256-bit key
  from the OS CSPRNG on an active principal device. `K_keep_e` is
  HPKE-wrapped (`XWing` + `ChaCha20Poly1305`) to each active principal device
  and to `pk_recovery`; `K_keep_{e-1}` is AEAD-wrapped under `K_keep_e`
  (backward chain).
- Zero Castle-side wrap (D3 strict R2). No `K_castle_e`, no PUK, and no grant
  ever wraps a Keep key.
- A sealed encrypted Keep index, offline `LocalReplicaAdapter` access, and a
  library crypto-shred operation.

No new cryptographic primitive and no new Cargo dependency (see the index-key
note below).

## Confirmed Phase 4 choices (2026-11-09)

| Choice | Decision |
| --- | --- |
| Keep head authority | Principal devices sign `keepHead`, `kenvelope`, `keepEpochLink`, `kitem`, and the index. No TAK. The trust pin is `pk_recovery` + `vaultId` + repository DID, from enrollment or caller configuration, never from the PDS. `pk_recovery` is immutable after genesis. |
| Recovery | Default 3-of-5 (`DEFAULT_THRESHOLD=3`, `DEFAULT_SHARE_COUNT=5`, max 10). `combine` requires exactly `k` shares; more than `k` is `WrongShareCount`. Fewer-than-`k` shares alone leak 0 bits; with the public `pk_recovery`, recovery security is computational (~128-bit PQ against XWing inversion), not information-theoretic (D8). |
| Keep index | A singleton sealed `tck-frame/v1` object (`KIP1`), encrypted under a fresh random DEK wrapped under `K_keep_e`. Not a header scan and not HKDF-derived (see dependencies). |
| Crypto-shredding | Library operation: a core shred plan plus `KeepRepository::shred` that deletes recipient `kenvelope`s and zeroizes in-memory epoch keys. CLI typed confirmation is Phase 5. Shredding is irreversible by design. |
| Epoch/key custody | `K_keep_e` lives only in device memory and as wrapped ciphertext. Recovered `K_root` reconstructs `sk_recovery` for unwrapping only; recovery never exposes prior `K_root` to the PDS. |
| Work split | **Two tracks**: Track A core (`keytog-core`) and Track B storage/integration (`keytog-atproto`). See `plans/PHASE-4-SPLIT.md`. |

## Scope

### In scope

- Keep genesis (`K_root` generation, `pk_recovery` derivation, Shamir split,
  zeroization), 3-of-5 recovery, and `pk_recovery` pinning.
- `keepHead` with principal-device history, `kenvelope`, `keepEpochLink`,
  backward epoch chain, device add/revoke, and epoch rotation.
- Whole-Keep `kitem` with an inline wrapped DEK and `KBP1` encrypted header.
- Sender authentication before every HPKE or symmetric unwrap.
- Encrypted singleton Keep index (`KIP1`) with `indexSeq` continuity.
- Keep Auditor and local head/index checkpoint (rollback detection).
- Random Keep record keys, signed `rkey` relocation defense, fixed
  upload-attempt cadence, and jitter.
- `KeepRepository` over `StorageAdapter`, hostile-PDS Keep mutations, offline
  local-replica round-trip, library crypto-shred, full §17.2 gate-chain truth
  table, and `keep_vectors.json`.

### Out of scope

- Spaces and `SpacePdsAdapter`.
- Backup/restore sync, R-2/R-3 replication, restore drill, CLI, and exit-code
  contract (Phase 5).
- `pk_recovery` rotation or re-split. Genesis fixes `pk_recovery`; changing
  it needs a new split ceremony (future work).
- External timestamping or anchoring of the Keep head/index.
- Media-specific ingestion, EXIF scrubbing, or plaintext Keep payloads.
- Secret-sharing changes: the existing v1 44-byte share format and
  key-verified `combine` stay as-is.

## New dependencies and boundaries

No new Cargo dependency and no new cryptographic primitive.

- `keytog-core` adds a `keep` module tree mirroring `castle` (identifiers,
  head, keys, envelopes, epoch links, items, payload header, zone wrap,
  auditor, cadence, errors, genesis/recovery, index).
- Reuse `castle::zone::wrap_previous_epoch`/`unwrap_previous_epoch`,
  `wrap_dek`/`unwrap_dek`, `CastleId`/`DeviceSigningKey`/`DeviceWrapKey`, and
  `CastleCadence`/`JitterPolicy` shapes. Extraction into shared modules is
  permitted when both call sites need them, with Town/Castle public APIs
  unchanged.
- Reuse `keytog-core::wrap::seal_secret`/`open_secret` and
  `KeyEnvelope::to_bytes`/`from_bytes` (1,168-byte wire form) for `kenvelope`.
- Reuse `container::seal_object`/`open_object` with `ZoneId::Keep` and
  `seal_object_with_min_padding` for cadence buckets.
- The Research `K_keep_index_e = HKDF-SHA256(K_keep_e, vaultId, ...)` sketch is
  **not** implemented. The index uses a fresh random `ObjectDek` per index
  version wrapped under `K_keep_e` via the existing `CastleDek`-shaped AEAD
  wrap. This avoids a new `hkdf` dependency, reuses the vetted
  `XChaCha20Poly1305` composition, and provides equivalent confidentiality.
  A future HKDF derivation can be added without changing the wire shape if a
  reason appears.
- `keytog-core` never imports `keytog-atproto`. `TownTrustPin` binds the
  repository DID and `vaultId`; the Keep `pk_recovery` pin is a separate
  `KeepTrustPin` from the same enrollment input, never from Keep records.

## Keep wire shapes

All records use the configurable `dev.keytog.*` placeholder (D2), deny
unknown fields, and carry no plaintext `createdAt` or `issuedAt`. Keep
signatures use timestamp-free metadata; logical times live only inside
ciphertext.

Per-object identifiers (`deviceId`, `objectId`, `indexSeq` carrier) are 16
random bytes encoded as 26 lowercase base32 characters (`[a-z2-7]`, no
padding), reusing the Castle generator. Per-object record rkeys use the same
generator. Singleton records use `rkey = "self"`. Every per-object Keep
record carries its own random `rkey` inside the signed value; the repository
rejects an AT-URI whose rkey does not match. This closes record relocation
for Keep at the record layer, matching the Castle rule.

### `dev.keytog.keepHead` — singleton `rkey = "self"`

```json
{
  "$type": "dev.keytog.keepHead",
  "vaultId": "…",
  "zone": "keep",
  "headSeq": 7,
  "prev": "bafyrei…",
  "epoch": 3,
  "pkRecovery": { "$bytes": "<1216-byte XWing public key>" },
  "devices": [{
    "deviceId": "…",
    "wrapKey": { "$bytes": "<XWing public key>" },
    "signingKey": "did:key:zDna…",
    "addedAtSeq": 1,
    "removedAtSeq": null
  }],
  "signatures": [{
    "$type": "dev.keytog.keepSignature",
    "key": "did:key:…",
    "cid": "…",
    "signature": { "$bytes": "<64-byte low-S r||s>" }
  }]
}
```

- `headSeq` starts at 1. `epoch` starts at 1 and never decreases.
  `prev` is the previous head's ATProto Record CID; `null` at genesis.
- Removed devices stay with `removedAtSeq`. Active iff `removedAtSeq == null`.
  A device is active at sequence `s` when `addedAtSeq <= s` and
  (`removedAtSeq` is null or `s < removedAtSeq`).
- `pkRecovery` must equal the pinned value on every head. A head that changes
  it is rejected. There is no re-split in Phase 4.
- The head is signed by an active principal device. It is the only signed
  source of device membership and current epoch. Envelopes never define
  membership.

### `dev.keytog.kenvelope` — random rkey

```json
{
  "$type": "dev.keytog.kenvelope",
  "vaultId": "…",
  "zone": "keep",
  "rkey": "…",
  "epoch": 3,
  "wrapped": { "$bytes": "<1120-byte enc || 48-byte ciphertext>" },
  "senderDeviceId": "…",
  "senderHeadSeq": 7,
  "signatures": [KeepSignature]
}
```

`wrapped` is an XWing HPKE envelope carrying `K_keep_e`. Its AAD distinguishes
device vs recovery recipients (see below); both are verified before
`open_secret` runs, and the sender must be active at `senderHeadSeq`.

### `dev.keytog.keepEpochLink` — random rkey

```json
{
  "$type": "dev.keytog.keepEpochLink",
  "vaultId": "…",
  "zone": "keep",
  "rkey": "…",
  "fromEpoch": 2,
  "toEpoch": 3,
  "wrappedPrevious": { "$bytes": "<24-byte nonce || 32-byte ct || 16-byte tag>" },
  "senderDeviceId": "…",
  "senderHeadSeq": 7,
  "signatures": [KeepSignature]
}
```

`wrappedPrevious` is XChaCha20-Poly1305 under `K_keep_toEpoch` and contains
`K_keep_fromEpoch`. Require `toEpoch = fromEpoch + 1`. One accepted link per
transition. The sender device signs; verify before unwrapping.

### `dev.keytog.kitem` — random rkey

```json
{
  "$type": "dev.keytog.kitem",
  "vaultId": "…",
  "zone": "keep",
  "rkey": "…",
  "objectId": "…",
  "epoch": 3,
  "blobs": [{
    "$type": "blob",
    "ref": { "$link": "…" },
    "mimeType": "application/octet-stream",
    "size": 1048576
  }],
  "wrappedDek": { "$bytes": "<24-byte nonce || 32-byte ct || 16-byte tag>" },
  "senderDeviceId": "…",
  "senderHeadSeq": 7,
  "signatures": [KeepSignature]
}
```

- `blobs` has 1–64 entries, each exactly 1 MiB, generic MIME, blessed CIDv1.
- `wrappedDek` is never null. There are no grants in Keep.
- The container header's padded count must equal `blobs.len()` after opening
  chunk 0.
- Plaintext begins with `"KBP1" || header_len (u32 BE) || JSON header ||
  content`, mirroring `CKP1`: `logicalCreatedAt`, optional `logicalUpdatedAt`,
  `name`, `mediaType`, `nextPart`, `kind`. JSON capped at 4096 bytes.

### `dev.keytog.keepIndex` — singleton `rkey = "self"`

```json
{
  "$type": "dev.keytog.keepIndex",
  "vaultId": "…",
  "zone": "keep",
  "indexSeq": 12,
  "epoch": 3,
  "blobs": [{ "$type": "blob", "ref": { "$link": "…" }, "mimeType": "application/octet-stream", "size": 1048576 }],
  "wrappedDek": { "$bytes": "<24-byte nonce || 32-byte ct || 16-byte tag>" },
  "senderDeviceId": "…",
  "senderHeadSeq": 7,
  "signatures": [KeepSignature]
}
```

The index plaintext is `"KIP1" || index_len (u32 BE) || JSON`, where JSON is
a list of `{objectId, rkey}` with `deny_unknown_fields`. `indexSeq` starts at
1 and increments by one per successful index update. The index is sealed with
`ZoneId::Keep`, its `objectId` derived from `indexSeq` bytes for AAD binding,
and its DEK wrapped under the creation epoch key. The index enumerates
Keep objects without scanning; `list_objects` reads only the index, while
`load_object` still verifies the `kitem` itself.

### `dev.keytog.keepSignature`

```json
{
  "$type": "dev.keytog.keepSignature",
  "key": "did:key:…",
  "cid": "…",
  "signature": { "$bytes": "<64-byte low-S r||s>" }
}
```

Content CID metadata is `{"$type": "dev.keytog.keepSignature", "key":
"did:key:…"}`. No timestamp. Reuses `attest::content_cid` and strict low-S
P-256, as Castle does.

### Cryptographic AAD encoding

`vaultId` uses the 16 raw bytes of the pinned hyphenated hex value. IDs are
decoded from base32 to 16 raw bytes. `zone` is one byte (`0x02` for Keep).
Integers are u64 BE and must fit the ATProto safe-integer range. Each label
is ASCII + `0x00`, then fixed-width fields, no separators.

```text
KenvelopeAad = "keytog/v1/keep/kenvelope\0"
  || vaultId[16] || zone[1] || epoch[8] || deviceId[16]
  || senderDeviceId[16] || senderHeadSeq[8]

KenvelopeRecoveryAad = "keytog/v1/keep/kenvelope-recovery\0"
  || vaultId[16] || zone[1] || epoch[8]
  || senderDeviceId[16] || senderHeadSeq[8]

KeepEpochLinkAad = "keytog/v1/keep/epoch-link\0"
  || vaultId[16] || zone[1] || fromEpoch[8] || toEpoch[8]
  || senderDeviceId[16] || senderHeadSeq[8]

KeepDekAad = "keytog/v1/keep/dek-wrap\0"
  || vaultId[16] || zone[1] || epoch[8] || objectId[16]

KeepIndexAad = "keytog/v1/keep/index-dek-wrap\0"
  || vaultId[16] || zone[1] || epoch[8] || indexSeq[8]
```

Tests pin exact AAD bytes and deterministic HPKE/AEAD outputs. The
implementation uses shared encoders; it must not reconstruct AAD at call
sites.

## Key hierarchy

```text
KEEP
  K_root (never stored) ──derives──> (sk_recovery, pk_recovery)
  K_root ──split 3-of-5──> offline shares; K_root/sk_recovery zeroized
  principal device ──signs──> keepHead, kenvelope, keepEpochLink, kitem, index
  K_root ──combine 3 shares──> sk_recovery ──unlocks──> K_keep_e (recovery envelope)
  device XWing key ──unlocks──> K_keep_e (device envelope)
  K_keep_e ──opens signed link──> K_keep_{e-1} ──…──> K_keep_1
  K_keep_e ──wraps──> object DEK (kitem.wrappedDek)
  K_keep_e ──wraps──> index DEK (keepIndex.wrappedDek)
```

There is no arrow from any Castle key, PUK, or `K_castle_e` to any Keep key
(R2). `pk_recovery` is public. Recovery requires exactly `k` shares and the
pinned `pk_recovery` check.

## Core flows

### Genesis

1. Generate `K_root` from the OS CSPRNG (`RootSeed::generate`).
2. Derive `pk_recovery` via `XWingPrivateKey::from_root_seed(&K_root)`.
3. Split `K_root` 3-of-5 (caller-supplied threshold/count, defaults 3/5).
4. Generate `K_keep_1` and the principal device(s).
5. Create one `kenvelope` per device plus one recovery `kenvelope`, signed by
   the principal device.
6. Create `keepHead` (`headSeq=1`, `epoch=1`, `prev=null`, pinned
   `pkRecovery`). Create the genesis index (`indexSeq=1`, empty list).
7. Write envelopes first, then the head, then the index. The head is the
   commit point; orphan envelopes before it are ignored. Zeroize `K_root`
   and `sk_recovery` after step 6.

The API returns a genesis plan (head, envelopes, index, shares) so tests can
assert zeroization. No function stores `K_root` on disk or in a record.

### Add device

1. An active device wraps the current `K_keep_e` to the new device
   (`kenvelope`) and signs. A replacement device gets a fresh `deviceId`.
2. The new head adds the device. Envelopes are written first; the head CAS
   (`swap_cid`) is the commit point. Failure before the head leaves an
   envelope for an unknown device, which readers ignore.
3. The new device opens the current envelope, then follows backward
   `keepEpochLink` records for historical objects.

### Revoke device

1. Verify the head with `rollback_checked = true`. Reject removal of the
   principal's last active device without a same-transition genesis reset.
2. Generate `K_keep_{e+1}`; create the signed `keepEpochLink`; create one
   `kenvelope` per remaining device plus a fresh recovery `kenvelope`. Never
   create a `kenvelope` for the removed device.
3. The new head is `headSeq+1`/`epoch+1` with the removed device's
   `removedAtSeq`. Write link + envelopes first; head CAS commits.
4. The removed device keeps `K_keep_e` and old objects but cannot open the
   new epoch or future index versions.

### Rotate Keep epoch

Same as revoke-device minus the device removal. New `K_keep_e` chain link +
fresh device/recovery envelopes. No Shamir ceremony.

### Keep write

1. Generate a random object DEK and `objectId`.
2. Build the `KBP1` header + content; seal with `ZoneId::Keep` and the current
   epoch.
3. Wrap the DEK under the epoch key (`KeepDekAad`).
4. Upload every chunk through the fixed-attempt MIME gate. Every attempt
   re-seals the whole object with fresh nonces.
5. Write the `kitem` only after all blobs pass. Then `put` the singleton
   index with `swap_cid` (new `indexSeq` listing the new `objectId`).
   Both uploads and the index update consume the session cadence budget.

### Recovery

1. Supply exactly `k` shares from one set (set ID must match).
2. `shamir::combine(shares, pinned_pk_recovery)` → `K_root`; derive
   `sk_recovery`. Mismatch is `RecoveryKeyMismatch`, never a wrong seed.
3. Open the latest-epoch recovery `kenvelope`, then walk `keepEpochLink`
   backward. Verify every signature before every unwrap.
4. Zeroize `K_root`/`sk_recovery` after unwrapping. Do not auto-open objects.

### Crypto-shred (library)

1. Build a shred plan requiring an explicit `confirmed = true` guard (the
   library analogue of a typed confirmation; CLI enforces the phrase).
2. `KeepRepository::shred` deletes every `kenvelope` for the vault and returns
   a destroy list for in-memory epoch keys; the caller zeroizes them.
3. Tests prove surviving `kitem` blobs fail with `Authentication` after shred.
   Shredding one epoch does not imply older epochs are unrecoverable if their
   keys survive — the plan names the exact epoch(s) destroyed.

## Freshness and the Keep Auditor

`FileKeepHeadStore` is a local append-only JSONL log of verified
device-signed heads and their Record CIDs. `FileKeepIndexStore` is the index
checkpoint. Neither is a PDS record.

- Owner-only, `O_NOFOLLOW`, fsync before success, 16 MiB read cap.
- Head store rejects malformed lines, non-contiguous `headSeq`, `prev`
  mismatch, epoch regression, equal-seq CID disagreement, and `pkRecovery`
  change.
- `load_state` semantics mirror Castle: no checkpoint → baseline with
  `rollback_checked = false`; equal seq requires equal CIDs; exactly +1 seq
  must link `prev` to the checkpoint; >+1 seq stays unchecked and does not
  advance the checkpoint. Mutations require `rollback_checked = true`.
- The index store requires `indexSeq` monotonicity and epoch non-regression;
  a `put` that does not CAS the pinned index CID is rejected.

The auditor checks: head pin/vault/zone/`headSeq`/`epoch` bounds, duplicate
devices/keys, every active device has a current-epoch `kenvelope`, recovery
envelope present for the current epoch, no current-epoch envelope for a removed
device, `keepEpochLink` gap-free chain from the head epoch to 1, every
envelope's sender was active at `senderHeadSeq` with a valid low-S signature,
`pkRecovery` equality, and index `indexSeq` continuity. The report includes
`rollback_checked`, coverage, and stale/missing counts.

Accepted limits: a PDS can withhold a link or blob; checkpoint gaps stay
unchecked; a local writer can rewrite the logs; a device-signing holder can
equivocate at equal sequence.

## Write cadence and jitter

```rust
pub struct KeepCadence {
    pub upload_chunks_per_session: u16, // actual calls, 1..=192
    pub records_per_session: u8,        // kitem + index writes, at most 64
    pub mime_attempts_per_object: u8,   // fixed 1..=3
    pub jitter: JitterPolicy,
}
```

Rules mirror Castle cadence: `plan_session` produces exactly
`records_per_session` writes and exactly `upload_chunks_per_session` uploads
on a successful session. Each object (including the index) consumes
`padded_chunk_count * mime_attempts`. Remaining budget is filled by no-op
rewrites under fresh nonces, including no-op index rewrites under a fresh
DEK. Unsatisfiable budgets fail before I/O.

`KeepSessionExecutor` in `keytog-atproto` runs every fixed MIME attempt,
uses the first complete all-generic attempt, applies `SessionDelay` jitter
between uploads/writes (injectable; `tokio::time::sleep` in production), and
updates the index last with `swap_cid`. Jitter blurs when in a window a
session happened; it does not hide that one happened. Commit `rev` and
firehose `time` are accepted leaks.

## Track A — Keep core (`keytog-core`, Seam 1)

### Slice 4.A1 — Shared primitives

**Test (Red):**

- Keep IDs/rkeys reuse the Castle base32 generator; a Keep write with unset
  `rkey` is rejected; AT-URI/rkey mismatch rejected before decryption.
- `KeepSignature` content CIDs match the data-model vector; no time field;
  `createdAt`/`issuedAt` in a Keep record is rejected.
- `KeepKeyring` redacts `Debug`, zeroizes on drop; no secret bytes in error
  text.
- `pk_recovery` length 1,216 bytes enforced; wrong-length pin rejected.
- Panic openers prove signatures run **before** `open_secret`/symmetric
  unwrap on every Keep path.

**Implementation (Green):**

- `keep` module tree, `KeepId` alias/wrapper, `KeepSignature`,
  `KeepTrustPin`, `KeepError`, shared-encoder AAD builders.

### Slice 4.A2 — Genesis and recovery

**Test (Red):**

- Genesis from `RootSeed::generate` yields `pk_recovery` checkable against
  `recovery_public_key`; 3-of-5 recovers `K_root`; wrong `pk_recovery` fails
  with `RecoveryKeyMismatch`.
- Two shares alone remain consistent with every candidate byte
  (information-theoretic witness, reusing `shamir` candidate tests).
- Mixed sets, wrong counts, wrong `k`, duplicate IDs, forged share with valid
  CRC all rejected.
- Genesis zeroizes `K_root`/`sk_recovery` (memory assertions + no record
  contains them).

**Implementation (Green):**

- `KeepGenesis::generate`, recovery `unlock_latest_epoch`, zeroizing
  orchestration. No persistence of `K_root`.

### Slice 4.A3 — Head, `kenvelope`, and epoch links

**Test (Red):**

- Genesis head `headSeq=1`/`epoch=1`/`prev=null`; `pkRecovery` pin enforced.
- Head transition rejects `pkRecovery` change, epoch regression, duplicate
  device/key, vault/zone/`$type` mismatch, non-pinned head signer.
- Each transition has exactly one signed `keepEpochLink`; a new device opens
  a pre-join object via the backward chain.
- Forged/removed sender rejected; AAD swaps (vault/epoch/device/senderSeq)
  rejected on both device and recovery paths.

**Implementation (Green):**

- `KeepHead`, `KeepDevice`, `VerifiedKeepHead` typestate, `kenvelope`,
  `keepEpochLink` types, `resolve_epoch`, verify-before-open openers.

### Slice 4.A4 — `kitem`, `KBP1`, and index

**Test (Red):**

- `kitem` round-trip; tampered `wrappedDek`/wrong epoch/object/vault rejected.
- `KBP1` header round-trip; no header bytes in the public record; blobs must
  be 1 MiB/generic/blessed CIDv1.
- Index `KIP1` round-trip; `indexSeq` bounds; index DEK wrap AAD binding.
- Cross-zone: Castle epoch key cannot open a Keep `kitem` (and vice versa).

**Implementation (Green):**

- `Kitem`, `KeepPayloadHeader` (`KBP1`), `KeepIndex`, `KeepIndexEntry` types.

### Slice 4.A5 — Rotation, revocation, auditor, shred plan

**Test (Red):**

- Revoking one of N devices stages N-1 device envelopes + 1 recovery envelope
  + 1 epoch link; staged bytes below a documented bound.
- Removed device opens old-epoch objects, fails on new ones and new indexes.
- Auditor rejects stale envelope, rolled-back/equivocating head, missing
  device/recovery envelope, missing/branched epoch link, removed-recipient
  envelope, duplicate keys, unknown sender, `pkRecovery` change.
- Gap `rollback_checked=false` and does not advance the checkpoint.
- Shred plan requires explicit confirmation; after shred, old `kitem`s fail.

**Implementation (Green):**

- `revoke_device`, `rotate_epoch`, `KeepAuditor`, `compare_checkpoint`,
  `KeepShredPlan`.

### Slice 4.A6 — Cadence and padding

**Test (Red):**

- `KeepCadence` validation, exact upload/record counts including index
  writes, unsatisfiable budgets, `JitterPolicy` bounds, minimum-bucket
  alignment via `seal_object_with_min_padding`.

**Implementation (Green):**

- `KeepCadence`, `SessionPlan` integration, shared jitter sampler.

### Slice 4.A7 — Vectors and gate-chain tests

**Test (Red):**

- `keep_vectors.json`: ATProto content CIDs for every Keep type, repository
  binding, multi-sig `kitem`, all five frozen AADs, fixed `vaultId` hex, base32
  ↔ raw ID pins.
- Full §17.2 table: anonymous scraper, honest/hostile PDS, compliant device,
  compromised device, principal (all others offline), 2-of-5 holder.
- R2: no Castle key (PUK, `K_castle_e`, `cenvelope` content, grant) opens Keep;
  no Keep key opens Castle; recovery shares are not Castle material.

**Implementation (Green):**

- `scripts/keep_vectors.mjs` (or extension of `castle_vectors.mjs`) with
  `@atproto/lex-json`/`@atproto/lex-cbor` 0.1.7; checked-in fixture with
  reference versions noted.

## Track B — Keep storage (`keytog-atproto`, Seam 2)

### Slice 4.B1 — MIME gate reuse

**Test (Red):**

- `store_object_with_fixed_mime_attempts` covers `kitem` and index objects;
  per-object fixed attempts; no `kitem`/index on failure; size/CID failures
  do not retry.

**Implementation (Green):** No new gate; reuse Castle B1 code for Keep zones.

### Slice 4.B2 — Keep head + index checkpoints

**Test (Red):**

- Reopen preserves heads; monotonic sequences; equal-seq CID equality;
  `pkRecovery` stability; `O_NOFOLLOW`, owner-only, fsync, caps; index
  `indexSeq` monotonicity.

**Implementation (Green):**

- `KeepHeadStore` + `FileKeepHeadStore`, `KeepIndexStore` +
  `FileKeepIndexStore`.

### Slice 4.B3 — Hostile Keep mutations

**Test (Red):**

- Delete/mutate a `kenvelope`, stale PUK/Castle envelope served as Keep
  material, rollback head, truncate epoch chain, relocate `kitem` rkey,
  override MIME, substitute `pkRecovery` head, swap index.
- Each fails with the expected `KeepError`/`StorageError`; relocated `kitem`
  fails `RkeyMismatch`.

**Implementation (Green):**

- Extend `HostileMutation`/`HostilePdsAdapter` for Keep collections.

### Slice 4.B4 — `KeepRepository`

**Test (Red):**

- `initialize` writes envelopes → head → index, then checkpoints; failure
  before head leaves no visible Keep.
- `load_state` validates AT-URIs, collections, rkeys, signatures, limits;
  loads head, current `kenvelope`s, full epoch chain, and index.
- `update_head` requires a checked checkpoint, `swap_cid`, `headSeq+1`.
- Only `CheckedKeepState` can write. Two concurrent heads cannot both commit.
- Interrupted revocation leaves the old epoch current.

**Implementation (Green):**

- `KeepRepository`, `KeepLoadLimits`, staged writes with head/index commits.

### Slice 4.B5 — Object and index path

**Test (Red):**

- All blobs upload before `kitem`; index `put` CASes after `kitem`.
- `list_objects` follows the index, stops at `max_objects`, rejects cursor
  loops; `load_object` verifies CIDs/sizes/AAD/count/`objectId` and resolves
  historical epochs via verified links.
- No plaintext name/timestamp in records or blob metadata.

**Implementation (Green):**

- `append_item`, `load_object`, `list_objects`, `KBP1`/`KIP1` parsing.

### Slice 4.B6 — Session executor, offline, shred, integration

**Test (Red):**

- Exact upload/record counts including index writes and no-op rewrites;
  jitter recorded in bounds; all-attempts-fail writes nothing; transport/size/
  CID failure aborts without a `kitem`.
- `LocalReplicaAdapter` round-trips Keep records/blobs fully offline.
- `shred` deletes `kenvelope`s; post-shred `load_object` fails.
- Ignored live-PDS test writes/loads a valid head, envelopes, epoch link,
  fixed-attempt `kitem`, index, and blob.

**Implementation (Green):**

- `KeepSessionExecutor`, `SessionDelay`, integration + live tests.

## Completion criterion

All of the following pass:

1. Principal-device-signed genesis, device, and epoch changes verify against
   the pinned `pk_recovery` and `TownTrustPin`; `pk_recovery` cannot change.
2. Revoking one of N devices stages N-1 device `kenvelope`s, one recovery
   `kenvelope`, and one `keepEpochLink`; one CAS head update commits.
3. A compromised/removed device cannot open future epochs or future
   indexes. Survivors open old objects via the backward chain. A new device
   opens pre-join objects without a grant (Keep has no grants).
4. The Keep Auditor rejects stale Keep envelopes, Castle-envelope
   substitution, broken head/epoch continuity, missing device/recovery
   coverage, revoked-recipient envelopes, duplicate keys, unknown senders,
   and `pk_recovery` changes.
5. Every HPKE/symmetric unwrap follows signature verification. Cross-zone
   opens (Castle↔Keep) fail; the full §17.2 truth table passes.
6. 3-of-5 recovery reconstructs all epochs; wrong `pk_recovery`, wrong count,
   or mixed sets fail. Fewer-than-`k` shares alone leak 0 bits in the
   candidate-consistency witness; the public `pk_recovery` keeps recovery
   computational.
7. Exactly the configured blob-upload requests (every MIME attempt,
   including index) and `kitem`/index writes occur per successful session;
   jitter is bounded. Relocated Keep records fail; no Keep record carries
   plaintext `createdAt`/`issuedAt`; rkeys are random base32.
8. Offline `LocalReplicaAdapter` Keep read/write works with the PDS and
   Castle offline; library shred makes surviving blobs unopenable.
9. Independent reference vectors cover every Keep type and all five AADs.
10. No default test performs network I/O. The live-PDS Keep test is ignored
    and uses a protected password file.

## Risks and follow-ups

- Single-process contract inherited from SM-7/SM-8: cross-process Keep head
  or index writes need interprocess locking (Phase 5).
- The singleton index is a second commit point after `kitem`; a crash between
  them leaves a `kitem` absent from the index. Recovery re-scans `kitem`s to
  rebuild the index; document this in `STATE-MACHINES.md` as the commit-point
  pair.
- `pk_recovery` immutability means a lost share set is unrecoverable by
  design. Re-split ceremonies and `SECURITY.md` runbooks are follow-ups, not
  Phase 4 deliverables.
