# Phase 3: The Castle / Ramparts Gate

**Status:** Planned 2026-11-06. Implementation not started.
**Execution base:** `7958089` (`docs: add ONTOLOGY.md term reference`).
**Seams under test:** Seam 1 (`keytog-core` Castle model, crypto, verifier, and
auditor) and Seam 2 (`keytog-atproto` Castle repository, checkpoint, and session
executor).

## Goal

Implement the shared, encrypted Castle zone against an untrusted PDS:

- A TAK-signed Castle head with bounded member and device history.
- Member PUKs, device keys, TAK-authorized PUK rotation, and `deviceEnvelope`
  records.
- Castle epoch keys, `cenvelope` records, epoch rotation, and member/device
  revocation.
- Inline whole-Castle object DEK wraps in `citem` records.
- Selective `grant` mouseholes, with mousehole as the default share.
- Sender authentication for every key-wrap envelope before `open_key` runs.
- A Box/Epoch Auditor and local head checkpoint that detect stale PUK injection,
  missing envelopes, and rollback.
- Encrypted per-object logical metadata, random record keys, fixed write cadence,
  and upload jitter.

No Keep code, server component, or new cryptographic primitive is introduced.

## Confirmed Phase 3 choices (2026-11-06)

| Choice | Decision |
| --- | --- |
| Castle authority | The pinned offline **TAK** signs the Castle head, PUK rotations, and all membership/device/epoch changes. Object writes stay online. No CAK and no Town manifest change. Routine Castle object writes do not need the TAK. |
| Head history | The head retains **bounded member and device history** with `addedAtSeq` / `removedAtSeq`, so old envelopes remain sender-verifiable after removal. History is capped by `CastleLoadLimits`. |
| PUK rotation | A **TAK-authorized `pukRotation` chain** ships in Phase 3. Old epoch objects remain readable after a PUK rotation; new epochs use the new PUK. |
| Write cadence | An **executable session**: exactly the configured chunks and records per session, no-op rewrites under fresh nonces, injectable jitter, and the MIME gate. |
| Logical metadata | A **per-object encrypted header** inside the ciphertext carries logical timestamps, name, media type, and part links. No separate Castle index record in Phase 3. |
| Work split | **Two tracks**: Track A core (`keytog-core`) and Track B storage/integration (`keytog-atproto`). See `plans/PHASE-3-SPLIT.md`. |

## Scope

### In scope

- Castle head genesis, membership, device directory, PUK envelopes, PUK chain.
- Castle epoch keys, `cenvelope`, epoch rotation, member/device revocation.
- Whole-Castle `citem` with an inline wrapped DEK.
- Mousehole `grant` records and the read path.
- Sender authentication for every key-wrap envelope.
- Box/Epoch Auditor and signed-head freshness with a local checkpoint.
- Random Castle record keys, encrypted logical metadata, fixed write cadence,
  and jitter.
- `CastleRepository` over `StorageAdapter`, hostile-PDS Castle mutations, and an
  offline local-replica Castle test.

### Out of scope

- Keep, recovery shares, Shamir, crypto-shredding.
- Spaces and `SpacePdsAdapter`.
- CAK, TAK rotation, and multi-writer Castle head updates.
- A dedicated Castle index; clients derive an index by decrypting headers.
- External timestamping or anchoring of Castle heads.
- The CLI, EXIF scrubbing, backup/restore, and multi-replica sync.
- Media-specific ingestion or plaintext Castle payloads.

## New dependencies and boundaries

No new Cargo dependency and no new cryptographic primitive.

- `keytog-core` adds a `castle` module tree.
- Move the ATProto blob-reference wire type from `keytog-atproto::storage` to
  `keytog-core::wire` and re-export it from `keytog-atproto::storage`. The Castle
  `citem` needs the same `{ref, mimeType, size}` shape, and a duplicate codec
  would risk divergence.
- Extract the P-256 public/private wrappers shared by Town and Castle into a
  crate-private module. Town's public API stays unchanged; Castle adds
  `DeviceSigningKey` and `DevicePublicKey` role wrappers.
- Add `wrap::seal_secret` / `open_secret` for 32-byte non-DEK secrets, such as
  PUK and epoch keys. `seal_key` and `open_key` keep their existing signatures
  and KATs.
- Add `KeyEnvelope::to_bytes` / `from_bytes` for the fixed 1,168-byte wire form
  (`1,120`-byte encapsulated key followed by the `48`-byte ciphertext).
- Add `container::seal_object_with_min_padding`. The `tck-frame/v1` wire format
  does not change; the caller selects a larger power-of-two bucket.
- Add `castle::zone::wrap_dek` / `unwrap_dek` over `XChaCha20Poly1305` with a
  fixed binary AAD. This is composition of a vetted AEAD, not a new primitive.

## Castle wire shapes

All records use the configurable `dev.keytog.*` placeholder (D2), deny unknown
fields, and carry no plaintext `createdAt` or `issuedAt`. Castle signatures use
timestamp-free metadata; logical times live only inside ciphertext.

Per-object identifiers (`memberId`, `deviceId`, `pukId`, `objectId`) are 16
random bytes encoded as 26 lowercase base32 characters (`[a-z2-7]`, no padding).
Per-object record rkeys use the same generator. Sixteen zero bytes encode to 26
`a` characters; a syntax test enforces the ATProto record-key rule. Singleton
records use `rkey = "self"`. Every per-object record carries its own random
`rkey` inside the signed value; the repository rejects an AT-URI whose rkey does
not match. This closes record relocation for Castle records at the record layer.

### `dev.keytog.castleHead` — singleton `rkey = "self"`

```json
{
  "$type": "dev.keytog.castleHead",
  "vaultId": "…",
  "zone": "castle",
  "headSeq": 7,
  "prev": "bafyrei…",
  "epoch": 3,
  "principalMemberId": "…",
  "members": [{
    "memberId": "…",
    "pukId": "…",
    "pukKey": { "$bytes": "<XWing public key>" },
    "pukGeneration": 2,
    "addedAtSeq": 1,
    "removedAtSeq": null
  }],
  "devices": [{
    "deviceId": "…",
    "memberId": "…",
    "signingKey": "did:key:zDna…",
    "wrapKey": { "$bytes": "<XWing public key>" },
    "addedAtSeq": 1,
    "removedAtSeq": null
  }],
  "signatures": [{
    "$type": "dev.keytog.castleSignature",
    "key": "did:key:…",
    "cid": "…",
    "signature": { "$bytes": "<64-byte low-S r||s>" }
  }]
}
```

- `headSeq` starts at 1 and increments by one. `epoch` starts at 1 and never
  decreases.
- `prev` is the previous head's ATProto Record CID; `null` at genesis.
- Removed members and devices stay in the arrays with `removedAtSeq`. An active
  entry has `removedAtSeq = null`. A member or device is active at head sequence
  `s` when `addedAtSeq <= s` and `removedAtSeq` is null or `s < removedAtSeq`.
- The head is signed by the pinned TAK. The signature covers `prev`, `epoch`,
  membership, and history.
- The head is the only signed source of membership and epoch state. Envelopes
  never define membership.

### `dev.keytog.cenvelope` — random rkey

```json
{
  "$type": "dev.keytog.cenvelope",
  "vaultId": "…",
  "zone": "castle",
  "rkey": "…",
  "epoch": 3,
  "memberId": "…",
  "pukId": "…",
  "pukGeneration": 2,
  "wrapped": { "$bytes": "<1120-byte enc || 48-byte ciphertext>" },
  "senderDeviceId": "…",
  "senderHeadSeq": 7,
  "signatures": [CastleSignature]
}
```

`wrapped` is an XWing HPKE envelope carrying the 32-byte Castle epoch key. The
AAD binds `vaultId`, `zone`, `epoch`, `memberId`, `pukId`, `pukGeneration`, and
`senderDeviceId`. The sender must be an active principal device at
`senderHeadSeq`.

### `dev.keytog.deviceEnvelope` — random rkey

Wraps a member's PUK seed to one device's XWing key. The shape mirrors
`cenvelope`, with `deviceId` replacing `epoch` and its own random `rkey` field.
The AAD binds `vaultId`, `zone`, `memberId`, `deviceId`, `pukId`,
`pukGeneration`, and `senderDeviceId`. The sender is an active device of the same
member; a member's first device self-wraps.

### `dev.keytog.pukRotation` — random rkey

```json
{
  "$type": "dev.keytog.pukRotation",
  "vaultId": "…",
  "zone": "castle",
  "rkey": "…",
  "memberId": "…",
  "fromPukId": "…",
  "toPukId": "…",
  "toPukKey": { "$bytes": "<XWing public key>" },
  "generation": 2,
  "wrappedPrevious": { "$bytes": "<HPKE envelope>" },
  "headSeq": 8,
  "signatures": [TAK CastleSignature]
}
```

`wrappedPrevious` HPKE-wraps the old PUK seed to the new PUK. The head's member
entry must name `toPukId` at `headSeq >= 8`. A reader follows TAK-signed links
backward to open old-epoch `cenvelope` records. The TAK signature is the
authentication for the chain link and is verified before the wrapped previous
seed is opened.

### `dev.keytog.citem` — random rkey

```json
{
  "$type": "dev.keytog.citem",
  "vaultId": "…",
  "zone": "castle",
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
  "signatures": [CastleSignature]
}
```

- `blobs` has 1–64 entries. Each blob is exactly 1 MiB, has the generic MIME
  type, and uses a blessed CIDv1.
- `wrappedDek` is XChaCha20-Poly1305 under the Castle epoch key. Its AAD binds
  vault, zone, epoch, and object ID. Its wire length is exactly 72 bytes.
- `wrappedDek = null` means a mousehole item; the DEK is in a `grant`.
- The container header's padded chunk count must equal `blobs.len()` after
  opening chunk 0.
- The plaintext begins with a versioned encrypted header:

```text
"CKP1" (4 bytes) || header_len (u32 BE) || JSON header || content
```

The header carries `logicalCreatedAt`, optional `logicalUpdatedAt`, `name`,
`mediaType`, `nextPart`, and `kind`. All fields are inside the ciphertext.
Logical timestamps use the existing canonical UTC RFC 3339 format with
millisecond precision. A length cap rejects oversized headers.

### `dev.keytog.grant` — random rkey

```json
{
  "$type": "dev.keytog.grant",
  "vaultId": "…",
  "zone": "castle",
  "rkey": "…",
  "objectId": "…",
  "epoch": 3,
  "memberId": "…",
  "pukId": "…",
  "pukGeneration": 2,
  "wrappedDek": { "$bytes": "<HPKE envelope>" },
  "senderDeviceId": "…",
  "senderHeadSeq": 7,
  "signatures": [CastleSignature]
}
```

The grant HPKE-wraps the object DEK to the recipient member's PUK, with a
fixed-length AAD binding object ID, epoch, member, PUK, generation, and sender.
Only the citem's sender member, or the principal, may create a grant. The
recipient must be active at the grant's `senderHeadSeq`, and the grant's
`pukGeneration` must be the recipient's generation in effect at that sequence; a
grant to a member removed at or before that sequence or to a superseded PUK
generation is rejected. A grant to a removed member is rejected at creation.
Existing grants survive revocation; the old object remains readable to that
member (forward-only limitation).

### `dev.keytog.castleSignature`

```json
{
  "$type": "dev.keytog.castleSignature",
  "key": "did:key:…",
  "cid": "…",
  "signature": { "$bytes": "<64-byte low-S r||s>" }
}
```

The content CID metadata is
`{"$type": "dev.keytog.castleSignature", "key": "did:key:…"}`. There is no
timestamp. The verifier recomputes the CID with the existing
`attest::content_cid` and verifies strict low-S P-256. This keeps public Castle
records free of a per-write signing time.

## Key hierarchy

```text
CASTLE
  TAK (offline) ──signs──> castleHead, pukRotation
  principal device ──signs──> cenvelope
  member device ──signs──> deviceEnvelope, citem, grant
  device XWing key ──unlocks──> PUK seed (deviceEnvelope)
  member PUK (XWing) ──unlocks──> K_castle_e (cenvelope)
  K_castle_e ──wraps──> object DEK (citem.wrappedDek)
  mousehole: object DEK ──HPKE to PUK──> grant.wrappedDek
```

The PUK is an XWing decryption key in Phase 3. It has no separate P-256 signing
role because PUK rotation is TAK-authorized and device additions are signed by
the member's existing device. A future member-self-service rotation can add a
PUK signing key without changing the current record shapes.

## Core flows

### Genesis

1. Create the principal member with a PUK and one device.
2. Build `castleHead` at `headSeq = 1`, `epoch = 1`, `prev = null`, TAK-signed.
3. Generate `K_castle_1` and create one `cenvelope` to the principal PUK, signed
   by the principal device.
4. Create a self `deviceEnvelope` for the principal PUK.
5. Write both envelopes first, then create the head. The head is the commit
   point; an orphan envelope before the head is ignored.

### Add member

1. The TAK signs a head with `headSeq + 1`, the new member, and its initial
   device or devices. Re-adding a removed person uses a fresh `memberId` and PUK;
   a removed member ID is never reused.
2. A principal device creates a current-epoch `cenvelope` to the new PUK.
3. The new member's device self-wraps its PUK in a `deviceEnvelope`.
4. Write both envelopes first, then update the head with `swap_cid` equal to the
   old head CID. A failure before the head leaves only envelopes for an unknown
   member, which readers ignore.

### Add device

1. The member's existing device wraps the current PUK to the new device. A
   replacement device gets a fresh `deviceId`.
2. The TAK signs a head adding the device.
3. Write the `deviceEnvelope` first, then update the head with `swap_cid` equal
   to the old head CID. A failure before the head leaves an envelope for an
   unknown device, which readers ignore. The new device opens the existing epoch
   `cenvelope` through the member PUK.

### Revoke member or device

1. Verify the current head and local checkpoint.
2. Generate a random `K_castle_{e+1}`.
3. For each remaining active member, create one `cenvelope` for the current PUK,
   signed by a principal device.
4. The TAK signs head `headSeq + 1` with `epoch + 1`; the removed member or
   device gets `removedAtSeq = newSeq`.
5. Write the `N-1` new envelopes first, then update the head with
   `swap_cid = oldHeadCid`. The head is the commit point. A failure before the
   head leaves only future-epoch envelopes, which readers ignore while the old
   epoch is current.
6. Removed key holders keep old epochs and old objects. They receive no new epoch
   key, so future objects are unreadable.

### Rotate PUK

1. A member device generates a new PUK seed.
2. Create a TAK-signed `pukRotation` wrapping the old seed to the new PUK.
3. The TAK signs a head updating the member's `pukId`, `pukKey`, and generation.
4. The rotating device creates `deviceEnvelope`s for the new PUK to every active
   device.
5. Write the rotation and new envelopes first, then update the head with
   `swap_cid` equal to the old head CID. The head is the commit point; a failure
   before it leaves a chain that does not start at the current head and envelopes
   for a PUK the head does not name, both ignored.
6. Old epochs remain readable through the chain. New epochs use the new PUK.
   PUK rotation alone does not revoke a device that already holds the current
   epoch key; pair it with an epoch rotation when a device is compromised.

### Whole-Castle write

1. Generate a random object DEK and `objectId`.
2. Build the `CKP1` header and content.
3. Seal with `tck-frame/v1`, `ZoneId::Castle`, and the head's current epoch.
4. Wrap the DEK under the epoch key (`wrappedDek`).
5. Upload all chunks through the MIME gate; re-seal the whole object on a
   non-generic MIME.
6. Sign the `citem` and create it only after every upload passes.

### Mousehole write and read

1. Write the `citem` with `wrappedDek = null`.
2. Create a `grant` for each selected member PUK.
3. The reader verifies the citem sender and signature, finds a grant for its
   member/PUK/generation, verifies the grant sender and signature **before**
   `open_key`, unwraps the DEK, and opens the chunks.
4. A current epoch key alone does not open an ungranted mousehole.
5. A revoked member keeps access to grants created before removal. New grants to
   them are rejected.

### Read path

1. Verify the Town gate first with the pinned `TownTrustPin`.
2. Load and verify the Castle head; check the local checkpoint.
3. Run the Box/Epoch Auditor on the head and envelope set.
4. Resolve the sender device from head history and verify the signature.
5. For whole-Castle items, unwrap `wrappedDek` with the epoch key; for
   mouseholes, use a grant.
6. Verify blob CIDs, exact sizes, `tck-frame` AAD, padded chunk count, and
   `objectId`.
7. Parse and return the encrypted logical header.

## Freshness and the Box / Epoch Auditor

`FileCastleHeadStore` is a local append-only JSONL log of TAK-signed heads. It is
never a PDS record.

- Owner-only on Unix, `O_NOFOLLOW`, fsync before success, and a 16 MiB read cap.
- Rejects malformed lines, wrong TAK signatures, non-monotonic `headSeq`, and
  equal-sequence CID disagreement.
- `latest(vaultId)` returns the newest verified head and its Record CID.

`CastleRepository::load_state` compares the PDS head with the checkpoint:

- No checkpoint: valid but `rollback_checked = false`; no rollback claim.
- Checkpoint exists: `headSeq >= checkpoint.headSeq`; equal sequences require
  equal CIDs.
- `prev` is carried for chain auditing; the TAK signature is the authority for
  higher sequences.

The auditor checks:

1. Head type, vault, zone, TAK signature, `headSeq`/`epoch` ranges, history
   bounds, and duplicate IDs.
2. Every active member has a current-epoch `cenvelope` to the current PUK or a
   PUK reachable through the TAK-signed chain.
3. Every active device has a `deviceEnvelope` for the current PUK generation.
4. No current or future-epoch envelope exists for a removed member or device.
   Old-epoch envelopes are historical and allowed.
5. No duplicate PUK or device keys exist, and no device belongs to two members.
6. Every envelope's sender was active at `senderHeadSeq`, belongs to the
   principal for `cenvelope` records, belongs to the same member for
   `deviceEnvelope` records, and has a valid low-S signature.
7. PUK chain links are TAK-signed, member-bound, generation-increasing, acyclic,
   no newer than the head's `headSeq`, and end at the head's current PUK.
8. The report includes `rollback_checked`, per-member coverage, and stale or
   missing counts.

Accepted limitations: an old epoch whose envelopes were deleted may be
unreadable; a local attacker can rewrite the checkpoint; a TAK holder can
equivocate at equal sequence.

## Write cadence and jitter

```rust
pub struct CastleCadence {
    pub chunks_per_session: u16,   // power of two, 1..=64
    pub records_per_session: u8,   // 1..=chunks_per_session
    pub jitter: JitterPolicy,      // min_ms <= max_ms, bounded maximum
}
```

`plan_session(real, existing, cadence)` produces exactly `records_per_session`
citem writes and exactly `chunks_per_session` chunk writes.

- Real writes consume their padded chunk counts.
- Remaining slots are no-op rewrites of existing objects under fresh nonces.
- A real object may be padded to a minimum bucket with
  `seal_object_with_min_padding`. The wire format is unchanged and
  `true_chunk_count` stays honest.
- If the budget cannot be satisfied, the session fails with
  `CadenceUnsatisfiable`; it never silently writes fewer chunks.

`CastleSessionExecutor` in `keytog-atproto`:

- Uploads every chunk through the existing MIME gate. A non-generic MIME
  re-seals the whole object with fresh nonces and restarts its uploads.
- Writes or updates the citem only after all blobs pass; no record on failure.
- No-op rewrites re-seal caller-supplied plaintext under the same DEK, upload
  the whole object under fresh nonces, update the full `blobs` array and the
  signature, and `put` with the old citem CID as `swap_cid`.
- Applies jitter between uploads and writes through an injectable `SessionDelay`
  trait. Production uses `tokio::time::sleep`; tests use a recorder.
- Uses the default three MIME attempts and never reuses a nonce.

Jitter blurs when in a window a session happened. It does not hide that a session
happened; commit `rev` and firehose `time` remain accepted leaks.

## Track A — Castle core (`keytog-core`, Seam 1)

### Slice 3.A1 — Shared primitives

**Test (Red):**

- 16-byte base32 identifiers and rkeys: zero-byte KAT (26 `a`s), nonzero vector,
  `[a-z2-7]{26}` syntax, and ATProto record-key validation.
- Every per-object Castle record includes its signed `rkey`; an AT-URI/rkey
  mismatch is rejected before decryption.
- `KeyEnvelope` 1,168-byte wire round-trip and wrong-length rejection.
- `BlobRef` serde shape matches the Phase 2 ATProto blob form.
- `Puk`, `DeviceSigningKey`, and secret seed types redact `Debug`/`Display` and
  implement `ZeroizeOnDrop`.
- In-memory `CastleKeyring` stores epoch keys and PUK seeds, redacts `Debug`, and
  zeroizes on drop; no secret bytes appear in error text.
- `CastleSignature` content CIDs match the ATProto data-model vector; the
  signature metadata contains no time field.
- A Castle record with a `createdAt` or `issuedAt` field is rejected.

**Implementation (Green):**

- Move `BlobRef` to `keytog-core::wire`; re-export it from
  `keytog-atproto::storage`.
- Extract shared P-256 wrappers into a crate-private module; add
  `DeviceSigningKey`/`DevicePublicKey`.
- Add `CastleId`, `Puk`/`PukPublic`, `CastleSignature`, `CastleKeyring`, and
  `CastleError`.
- Add the base32 identifier/rkey generator and validation.

### Slice 3.A2 — Castle head model

**Test (Red):**

- Genesis head with `headSeq = 1`, `epoch = 1`, `prev = null`.
- Add and remove member; add and remove device; TAK mismatch; wrong vault, zone,
  or `$type`; `headSeq`/`epoch` validation; history bounds; duplicate member,
  device, or PUK IDs; `prev` and Record CID binding.
- A head signed by a non-pinned TAK is rejected.
- Removed history remains available for sender authorization.
- No plaintext timestamp appears in the serialized head.

**Implementation (Green):**

- `CastleHead`, `CastleMember`, `CastleDevice`, constructors, TAK signing,
  history helpers, and head verification.
- `principalMemberId` binding and principal-only operations.

### Slice 3.A3 — Envelopes, sender authentication, and PUK chain

**Test (Red):**

- HPKE wrap/open of a Castle epoch key and a PUK seed.
- AAD binding rejects a swapped vault, epoch, member, device, PUK, or generation.
- A forged or removed sender is rejected.
- A `deviceEnvelope` whose opened seed does not derive the head's `pukKey` is
  rejected.
- A test opener that panics proves signature verification runs **before**
  `open_key`.
- A PUK rotation chain opens old-epoch envelopes and objects.
- A rotation without a matching TAK-signed head is rejected.
- Chain cycles, generation gaps, and a wrong member are rejected.

**Implementation (Green):**

- `cenvelope`, `deviceEnvelope`, and `pukRotation` wire types and constructors.
- Sender authorization from head history.
- `open_verified_envelope` with signature-first ordering.
- `wrap::seal_secret` / `open_secret` for 32-byte secrets.

### Slice 3.A4 — Items, zone DEK wrap, and grants

**Test (Red):**

- `citem` round-trip; tampered `wrappedDek`; wrong epoch, object, or vault.
- A mousehole citem requires a grant; a whole-Castle citem opens with the epoch
  key.
- A grant to the wrong member, PUK, generation, or epoch fails.
- A grant recipient removed at or before `senderHeadSeq`, or addressed to a PUK
  generation superseded before that sequence, is rejected.
- A grant sender that is not the citem sender or the principal is rejected.
- A citem with `wrappedDek = null` and no grant fails with `NotGranted`.
- A current epoch key alone cannot open an ungranted mousehole.
- The encrypted header round-trips; no header bytes appear in the public record.
- Blob refs must be exactly 1 MiB, generic MIME, and blessed CIDv1.

**Implementation (Green):**

- `citem`, `grant`, and `CastlePayloadV1` header.
- `castle::zone::wrap_dek` / `unwrap_dek` with XChaCha20-Poly1305 and fixed AAD.
- Frozen digest test for a seeded wrap.

### Slice 3.A5 — Rotation, revocation, and the auditor

**Test (Red):**

- Revoking one of five members produces four `cenvelope` records and a total
  encoded batch below 10 KiB.
- The removed member can open old-epoch objects and fails on new ones.
- A removed device cannot open a future epoch or an ungranted mousehole.
- Remaining members open the new epoch.
- The Box Auditor rejects a stale PUK envelope, a stale or rolled-back head, a
  missing current envelope, an envelope for a revoked recipient, duplicate
  device keys, and an unknown sender.
- Equal-sequence head equivocation is rejected against a checkpoint.
- `rollback_checked = false` when no checkpoint exists.

**Implementation (Green):**

- `revoke_member`, `remove_device`, and `rotate_epoch`.
- `CastleAuditor`, `CastleAuditReport`, and checkpoint comparison.
- Head history authorization for old envelopes.

### Slice 3.A6 — Cadence and padding

**Test (Red):**

- A session emits exactly the configured chunk and record counts.
- A no-op rewrite changes nonce bytes and CIDs without changing the object ID.
- `JitterPolicy` samples inside the inclusive bounds.
- An unsatisfiable budget returns `CadenceUnsatisfiable`.
- `seal_object_with_min_padding` emits the requested power-of-two bucket, opens
  correctly, and preserves `true_chunk_count`.
- A non-power-of-two or below-true-count minimum is rejected.

**Implementation (Green):**

- `CastleCadence`, `JitterPolicy`, `SessionPlan`, and `plan_session`.
- `container::seal_object_with_min_padding`.

### Slice 3.A7 — Vectors and gate-chain tests

**Test (Red):**

- `castle_vectors.json` contains content CIDs for `castleHead`, `cenvelope`,
  `deviceEnvelope`, `pukRotation`, `citem`, and `grant`, including `$bytes`,
  multiple signatures, and repository binding.
- The gate-chain subset covers the anonymous scraper, honest and hostile PDS,
  compliant member, compromised member device, principal device, removed member,
  and recovery share holder.
- A Castle key wraps no Keep test key (R2 placeholder until Phase 4).

**Implementation (Green):**

- Extend `scripts/town_vectors.mjs` or add `scripts/castle_vectors.mjs` using the
  existing `@atproto/lex-json` / `@atproto/lex-cbor` 0.1.7 harness.
- Check in the fixture and record the reference versions in its note.

## Track B — Castle storage (`keytog-atproto`, Seam 2)

### Slice 3.B1 — Multi-blob MIME gate

**Test (Red):**

- A sealer returns `Vec<Vec<u8>>`; a non-generic MIME causes exactly one full
  re-seal with fresh nonces for every chunk.
- A size or CID mismatch fails without a retry.
- No citem is written when the gate fails.
- The attempt cap applies to the whole object.

**Implementation (Green):**

- `store_object_with_mime_gate` beside the existing one-blob gate.
- Upload with `application/octet-stream`; write only returned MIME and size.

### Slice 3.B2 — Castle head checkpoint

**Test (Red):**

- Reopen preserves the latest head.
- Monotonic `headSeq`; equal-sequence CID equality.
- A tampered or malformed line fails closed.
- `O_NOFOLLOW`, owner-only creation, fsync before success, and the read cap.
- A newer head with a lower epoch is rejected.

**Implementation (Green):**

- `CastleHeadStore` trait and `FileCastleHeadStore` JSONL implementation.

### Slice 3.B3 — Hostile Castle mutations

**Test (Red):**

- Serve an older signed head; swap a head; delete a current `cenvelope`;
  substitute a stale PUK or device envelope; swap a grant; relocate a citem
  rkey; override a MIME type.
- Each mutation fails with the expected `CastleError` at the repository or
  auditor layer; the relocated citem fails with `RkeyMismatch`.

**Implementation (Green):**

- Extend `HostileMutation` and `HostilePdsAdapter`, preserving the recorded-byte
  behavior.

### Slice 3.B4 — `CastleRepository`

**Test (Red):**

- `initialize` writes the envelopes first and creates the head last; a failure
  before the head leaves no visible head.
- `load_head` and `load_state` validate AT-URIs, collections, rkeys, values,
  signatures, and configured limits; page cursors, item-count, and byte caps are
  enforced.
- `load_state` loads the head, current-epoch `cenvelope` records,
  current-generation `deviceEnvelope` records, and all PUK rotations up to
  `max_puk_rotations`; historical envelopes are loaded on demand for historical
  object reads.
- `update_head` requires `prev`, `headSeq + 1`, and a valid TAK signature; a
  stale `swap_cid` fails the head update. Already-written future-epoch or
  unknown-member envelopes are ignored by the auditor.
- Two concurrent head updates cannot both commit; the losing `swap_cid` fails.
- A revocation interrupted before the head leaves the old epoch current and no
  new head visible.
- A hostile PDS cannot supply the vault, repository DID, or TAK pin.

**Implementation (Green):**

- `CastleRepository::initialize`, `load_head`, `load_state`, and `update_head`.
- Envelopes are written first; the singleton head is the commit point and is
  updated with `put_record` and `swap_cid`. No `apply_writes` CAS extension is
  required.
- `CastleLoadLimits` with positive page, head-byte, member, device, envelope,
  rotation, item-count, record-byte, object-byte, depth, and node caps.

### Slice 3.B5 — Object and grant path

**Test (Red):**

- All blobs upload before the citem is written; a missing or failed blob writes
  nothing.
- `append_grant` verifies the citem sender or principal and writes only for a
  mousehole citem. A grant to a superseded PUK generation is rejected.
- `list_items` follows cursors, stops at `max_items`, and rejects repeated
  cursors or oversized records.
- `load_object` verifies raw blob CIDs, exact sizes, `tck-frame` AAD, padded
  chunk count, and object ID.
- A historical-epoch object read loads the matching old `cenvelope` on demand
  after the PUK chain resolves the old PUK.
- A whole-Castle item opens with the epoch key; a mousehole opens only through a
  grant.
- A removed member fails to open a new-epoch item.
- No plaintext or logical filename appears in records or blob metadata.

**Implementation (Green):**

- `append_item`, `append_grant`, `list_items`, `load_object`, `open_grant`, and
  encrypted-header parsing.
- Blob limits and per-object total-byte bounds.

### Slice 3.B6 — Session executor and integration

**Test (Red):**

- Exactly the configured chunks and records per session, including no-op
  rewrites.
- Jitter delays are recorded inside the configured bounds.
- A MIME retry re-seals the whole object and never reuses a nonce.
- Concurrent no-op rewrites conflict on `swap_cid`; the losing write changes
  nothing.
- `LocalReplicaAdapter` round-trips Castle records and blobs offline.
- The ignored live-PDS test writes and loads a valid Castle head, `cenvelope`,
  MIME-gated citem, and blob.

**Implementation (Green):**

- `CastleSessionExecutor`, `SessionDelay`, and integration tests.
- Extend `crates/keytog-atproto/tests/live_pds.rs`; it remains ignored by default
  and performs no network I/O in CI.

## Completion criterion

All of the following pass:

1. TAK-signed genesis, membership, device, PUK, and epoch changes verify against
   the pinned Town trust root.
2. Revoking one of five members writes exactly four `cenvelope` records, total
   encoded size below 10 KiB, and one compare-and-swap head update that is the
   commit point.
3. A compromised member device cannot open future epochs or ungranted
   mouseholes, and can still open objects granted before revocation.
4. The Box/Epoch Auditor rejects stale PUK injection, stale or rolled-back heads,
   missing current envelopes, extra revoked-recipient envelopes, duplicate
   devices, and unknown senders.
5. Every HPKE envelope and PUK chain link is authenticated before `open_key`
   runs; envelope signatures use the sending device key, and chain links use the
   TAK.
6. A session writes exactly the configured chunk and record counts, including
   no-op rewrites under fresh nonces; jitter is applied and bounded.
7. No Castle record carries a plaintext `createdAt` or `issuedAt`; all rkeys are
   random 26-character base32; logical metadata is encrypted.
8. Castle record CIDs and signatures match the checked-in ATProto vectors.
9. Offline `LocalReplicaAdapter` Castle read/write works; hostile mutations fail
   with the expected errors, including `RkeyMismatch` for a relocated Castle
   record; the MIME gate never writes a citem on failure.
10. The gates pass:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo check --workspace --all-targets --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo deny check
cargo +1.90.0 check --workspace --all-targets --locked
```

11. `CONTEXT.md`, `plans/ROADMAP.md`, `ONTOLOGY.md`, `SECURITY.md`,
    `USER-MISTAKES.md`, `plans/PHASE-3.md`, and `plans/PHASE-3-SPLIT.md` reflect
    the shipped behavior and limitations.

## Risks and follow-ups

- TAK-gated membership: member, device, PUK, and epoch changes require the
  offline TAK. Routine Castle object writes stay online. Document this in the
  enrollment and revocation guardrails.
- Forward-only revocation: removed members keep objects and grants they already
  decrypted. User-facing copy must say “stops future access”, never “revokes all
  access”.
- A removed member retains old epoch keys and can create new items or grants
  under an old epoch number because `senderHeadSeq` is self-asserted and there is
  no trusted time. Readers must surface the author, epoch, and current
  membership; preventing old-key writes needs re-encryption or a trusted
  append-only log. This is the write-integrity counterpart of the forward-only
  read limit.
- Public metadata: member/device counts, epoch changes, grant graph, citem
  sender/epoch/object IDs, object count, commit `rev`, and firehose `time` remain
  visible. Spaces are Phase 5.
- Jitter is not cover traffic; it does not hide session existence.
- The local checkpoint protects against PDS rollback relative to the last local
  checkpoint; it does not resist an attacker with local write access.
- One Castle writer per repository; head updates use `swap_cid` and conflicting
  updates fail. A failed head update can leave future-epoch or unknown-member
  envelopes in the repo; readers ignore them, and a future cleanup operation can
  prune them.
- No CAK or TAK rotation. TAK replacement remains a Town-level operation outside
  Phase 3.
- No external timestamp; logical timestamps are signer assertions inside
  ciphertext.
- Castle per-object records carry a signed `rkey`, so a relocated Castle record
  is rejected by the repository. The `tck-frame/v1` AAD still binds `objectId`,
  not `rkey`; the signed record-layer `rkey` is the relocation defense, and
  clients treat `objectId` as identity. Keep follows the same signed-rkey rule in
  Phase 4.
- Retained head history is bounded; exceeding `CastleLoadLimits` fails closed.
- No dedicated index; listing decrypts citems. A dedicated encrypted index is
  deferred.
- PUK and epoch key storage is caller-owned; Phase 3 provides in-memory keyring
  types and does not implement secure-element or OS keychain storage.
- A hostile PDS can withhold old envelopes, making historical objects
  unreadable. It cannot forge current-epoch coverage without failing the
  auditor.

## Out of scope

- Keep, Shamir recovery, `kenvelope`, `kitem`, and crypto-shredding.
- Spaces, STAR-lite, and space credentials.
- S3 local replicas and multi-replica sync.
- External anchoring, Rekor, RFC 3161, and witness repos.
- A Castle index, media ingestion, and EXIF scrubbing.
- The CLI command surface and exit-code contract.
- Production `dev.keytog.*` replacement; the constant stays configurable.
