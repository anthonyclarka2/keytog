# Phase 3: The Castle / Ramparts Gate

**Status:** Complete 2026-11-08. 3.A1–3.A3 landed 2026-11-07 (shared primitives, the TAK-signed head, envelopes, PUK chain, and epoch links), with 3.A3's negative-path tests closed the same day. 3.A4 landed 2026-11-08 (items, DEK wrap, encrypted header, grants, blob validation); 3.A5 landed the same day (rotation/revocation plans, checkpoint comparison, and the auditor); 3.A6 landed the same day (cadence, jitter, and minimum-bucket padding); 3.A7 landed the same day (Castle vectors and gate-chain tests), completing Track A. Track B started 2026-11-08: 3.B1 (fixed-attempt object gate), 3.B2 (Castle head checkpoint), 3.B3 (hostile Castle mutations), 3.B4 (Castle repository), 3.B5 (object and grant path), and 3.B6 (session executor and integration).
**Execution base:** the `main` commit containing this revised plan; both worktrees start there.
**Seams under test:** Seam 1 (`keytog-core` Castle model, crypto, verifier, and
auditor) and Seam 2 (`keytog-atproto` Castle repository, checkpoint, and session
executor).

## UI prototype follow-up

The account access prototype uses the Castle member roster for the whole-Castle audience and distinguishes narrower item grants. See the [prototype plan](ROADMAP.md#account-access-prototype).

## Goal

Implement the shared, encrypted Castle zone against an untrusted PDS:

- A TAK-signed Castle head with bounded member and device history.
- Member PUKs, device keys, TAK-authorized PUK rotation, and `deviceEnvelope`
  records.
- Castle epoch keys, `cenvelope` records, backward epoch links for full history,
  epoch rotation, and member/device revocation.
- Inline whole-Castle object DEK wraps in `citem` records.
- Selective `grant` mouseholes, with mousehole as the default share.
- Sender authentication before every HPKE or symmetric unwrap.
- A Box/Epoch Auditor and local head checkpoint that detect stale PUK injection,
  missing envelopes, and rollback when head continuity is proven.
- Encrypted per-object logical metadata, random record keys, fixed upload-attempt
  cadence, and upload jitter.

No Keep code, server component, or new cryptographic primitive is introduced.

## Confirmed Phase 3 choices (2026-11-06)

| Choice | Decision |
| --- | --- |
| Castle authority | The pinned offline **TAK** signs the Castle head, PUK rotations, and every head transition that changes membership, devices, PUK generation, or current epoch. Principal devices sign `cenvelope` and `castleEpochLink`; member devices sign their own envelopes and object writes. No CAK and no Town manifest change. Routine Castle object writes do not need the TAK. In the CLI, the TAK seed is stored in a separate owner-only authority file, not in the online signer; Castle transitions read it on demand. New members enroll from a public self-signed request that carries the device-generated PUK public key and a device-signed self-wrap; the enrolling device never receives the new device's private seeds. |
| Head history | The head retains **bounded member and device history** with `addedAtSeq` / `removedAtSeq`, so old envelopes remain sender-verifiable after removal. History is capped by `CastleLoadLimits`. |
| PUK rotation | A **TAK-authorized `pukRotation` chain** ships in Phase 3. Old epoch objects remain readable after a PUK rotation; new epochs use the new PUK. |
| Epoch history | Each `castleEpochLink` wraps `K_castle_{e-1}` under `K_castle_e`. A current member key opens every earlier epoch; a new member can read pre-join whole-Castle objects. |
| Device revocation | Removing a device rotates that member's PUK and the Castle epoch in one TAK-authorized head transition. New PUK envelopes go only to surviving devices. Removing a member's last device requires removing the member too. |
| Mousehole scope | Phase 3 grants target active Castle members only. External counterparty grants are deferred. |
| Write cadence | An **executable session**: exactly the configured upload requests and citem writes per successful session. Every object uses a fixed MIME-attempt count, even after an attempt passes; no-op rewrites use fresh nonces, and jitter is injectable. |
| AAD encoding | Castle HPKE and symmetric-wrap AAD use versioned, type-specific fixed-width binary layouts. Field order and encoding are frozen below and pinned by vectors. |
| Logical metadata | A **per-object encrypted header** inside the ciphertext carries logical timestamps, name, media type, and part links. No separate Castle index record in Phase 3. |
| Work split | **Two tracks**: Track A core (`keytog-core`) and Track B storage/integration (`keytog-atproto`). See `plans/archive/PHASE-3-SPLIT.md`. |

## Scope

### In scope

- Castle head genesis, membership, device directory, PUK envelopes, PUK chain.
- Castle epoch keys, `cenvelope`, `castleEpochLink`, epoch rotation, and
  member/device revocation.
- Whole-Castle `citem` with an inline wrapped DEK.
- Mousehole `grant` records to active Castle members and the read path.
- Sender authentication before every HPKE or symmetric unwrap.
- Box/Epoch Auditor and signed-head freshness with a local checkpoint.
- Random Castle record keys, encrypted logical metadata, fixed upload-attempt
  cadence, and jitter.
- `CastleRepository` over `StorageAdapter`, hostile-PDS Castle mutations, and an
  offline local-replica Castle test.

### Out of scope

- Keep, recovery shares, Shamir, crypto-shredding.
- Spaces and `SpacePdsAdapter`.
- CAK, TAK rotation, and multi-writer Castle head updates.
- A dedicated Castle index; clients derive an index by decrypting headers.
- External timestamping or anchoring of Castle heads.
- External counterparty/Guild mousehole grants.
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
- Add `castle::zone::wrap_dek` / `unwrap_dek` and epoch-link wrapping over
  `XChaCha20Poly1305` with the versioned binary AAD below. This composes a vetted
  AEAD; it adds no primitive.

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

`wrapped` is an XWing HPKE envelope carrying the 32-byte Castle epoch key. Its
AAD is `CenvelopeAad` below, including `senderHeadSeq`. The sender must be an
active principal device at `senderHeadSeq`.

### `dev.keytog.castleEpochLink` — random rkey

```json
{
  "$type": "dev.keytog.castleEpochLink",
  "vaultId": "…",
  "zone": "castle",
  "rkey": "…",
  "fromEpoch": 2,
  "toEpoch": 3,
  "wrappedPrevious": { "$bytes": "<24-byte nonce || 32-byte ct || 16-byte tag>" },
  "senderDeviceId": "…",
  "senderHeadSeq": 7,
  "signatures": [CastleSignature]
}
```

`wrappedPrevious` is XChaCha20-Poly1305 under `K_castle_toEpoch` and contains
`K_castle_fromEpoch`. Require `toEpoch = fromEpoch + 1`. The principal device
signs the link; it must be active at `senderHeadSeq`. A reader verifies that
signature before opening the previous key. There is exactly one accepted link
per epoch transition.

### `dev.keytog.deviceEnvelope` — random rkey

Wraps a member's PUK seed to one device's XWing key. The shape mirrors
`cenvelope`, with `deviceId` replacing `epoch` and its own random `rkey` field.
Its AAD is `DeviceEnvelopeAad` below, including `senderHeadSeq`. The sender is
an active device of the same member; a member's first device self-wraps.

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
  "wrappedPrevious": { "$bytes": "<1,120-byte enc || 48-byte ciphertext>" },
  "headSeq": 8,
  "signatures": [TAK CastleSignature]
}
```

`wrappedPrevious` HPKE-wraps the old PUK seed to the new PUK with
`PukRotationAad` below. The head's member entry must name `toPukId` at
`headSeq >= 8`. The TAK signature authenticates the link and is verified before
the previous seed is opened. The PUK chain recovers older PUKs; `castleEpochLink`
records separately recover older Castle epoch keys.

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
- `wrappedDek` is XChaCha20-Poly1305 under the object's creation-epoch key. Its
  AAD is `CastleDekAad` below. Its wire length is exactly 72 bytes.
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
millisecond precision. `nextPart` is the next part's `objectId`. `kind` is 1–32
lowercase ASCII letters, digits, `.`, `_`, or `-`. The encoded JSON header is
capped at 4096 bytes; `header_len` counts only the JSON.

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
  "wrappedDek": { "$bytes": "<1,120-byte enc || 48-byte ciphertext>" },
  "senderDeviceId": "…",
  "senderHeadSeq": 7,
  "signatures": [CastleSignature]
}
```

The grant HPKE-wraps the object DEK to an active Castle member's PUK. Its AAD is
`GrantAad` below.
Only the citem's sender member, or the principal, may create a grant. The
recipient must be active at the grant's `senderHeadSeq`, and the grant's
`pukGeneration` must be the recipient's generation in effect at that sequence; a
grant to a member removed at or before that sequence or to a superseded PUK
generation is rejected. A grant to a removed member is rejected at creation.
Existing grants survive revocation. A device that already held the recipient's
PUK can retain access to those grants; grants to a new PUK generation are not
available to a device excluded from that generation.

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

### Cryptographic AAD encoding

`vaultId` must equal the pinned canonical lowercase hyphenated hex value; the
AAD encoder takes its 16 raw bytes from `TownTrustPin::vault_id()`. Castle
`memberId`, `deviceId`, `pukId`, and `objectId` are decoded from canonical
26-character base32 to 16 raw bytes. `zone` is one byte (`0x01` for Castle).
Every integer is an unsigned 64-bit big-endian value and must also fit the
ATProto safe-integer range. Each domain label below is its ASCII bytes followed
by one `0x00` byte. Concatenate the listed fixed-width fields with no additional
separators or length prefixes. The labels and field order are format-locked.

```text
CenvelopeAad = "keytog/v1/castle/cenvelope\0"
  || vaultId[16] || zone[1] || epoch[8] || memberId[16] || pukId[16]
  || pukGeneration[8] || senderDeviceId[16] || senderHeadSeq[8]

DeviceEnvelopeAad = "keytog/v1/castle/device-envelope\0"
  || vaultId[16] || zone[1] || memberId[16] || deviceId[16] || pukId[16]
  || pukGeneration[8] || senderDeviceId[16] || senderHeadSeq[8]

PukRotationAad = "keytog/v1/castle/puk-rotation\0"
  || vaultId[16] || zone[1] || memberId[16] || fromPukId[16] || toPukId[16]
  || generation[8] || headSeq[8]

CastleEpochLinkAad = "keytog/v1/castle/epoch-link\0"
  || vaultId[16] || zone[1] || fromEpoch[8] || toEpoch[8]
  || senderDeviceId[16] || senderHeadSeq[8]

GrantAad = "keytog/v1/castle/grant\0"
  || vaultId[16] || zone[1] || objectId[16] || epoch[8] || memberId[16]
  || pukId[16] || pukGeneration[8] || senderDeviceId[16] || senderHeadSeq[8]

CastleDekAad = "keytog/v1/castle/dek-wrap\0"
  || vaultId[16] || zone[1] || epoch[8] || objectId[16]
```

Tests pin exact AAD bytes for every wrap context and deterministic HPKE/AEAD
outputs for each wrap type. The implementation must use shared encoders; it
must not reconstruct AAD independently at call sites.

## Key hierarchy

```text
CASTLE
  TAK (offline) ──signs──> castleHead, pukRotation
  principal device ──signs──> cenvelope, castleEpochLink
  member device ──signs──> deviceEnvelope, citem, grant
  device XWing key ──unlocks──> PUK seed (deviceEnvelope)
  member PUK (XWing) ──unlocks──> K_castle_e (cenvelope)
  K_castle_e ──opens signed link──> K_castle_{e-1} ──…──> K_castle_1
  K_castle_e ──wraps──> object DEK (citem.wrappedDek)
  mousehole: object DEK ──HPKE to PUK──> grant.wrappedDek
```

The PUK is an XWing decryption key in Phase 3. It has no separate P-256 signing
role because PUK rotation is TAK-authorized and device additions are signed by
the member's existing device. A future member-self-service rotation can add a
PUK signing key without changing the current record shapes.

### CLI offline-authority boundary (#73)

The CLI keeps the TAK out of the online signer. `SignerFile` version 2 holds
only the Publisher and principal-device seeds plus the Castle/Keep identifiers.
The TAK seed lives in a separate owner-only `AuthorityFile` with format
`{ version, takSeed }`, zeroizing seed material, redacted `Debug`, and the same
16 KiB read cap as signer material. `vault init` writes both files before any
replica record and reports the authority path; the default is
`<signer-file>.authority.json` and `--authority-out` overrides it. Sessions
store only the path (`--authority-file` overrides the default) and read the file
on demand for TAK-authored Castle transitions, `vault checkpoint --zone town`,
and backup evidence derivation. Routine reads, writes, Town publication, sync,
and backups without evidence do not need it. A version-1 signer with a legacy
`takSeed` is accepted only when the authority file is absent and emits a
one-line migration warning; a version-2 signer never falls back. Missing,
unsafe, malformed, or TAK-DID-mismatched authority files fail `config`. The
authority file is unencrypted at rest and the default sibling location is not
offline until the operator moves it.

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
5. The new member opens older whole-Castle objects by following the signed
   `castleEpochLink` chain from the current epoch. Mousehole objects still
   require a grant to that member; grants created before admission are not
   retroactively extended to the new member.

### Add device

1. The member's existing device wraps the current PUK to the new device. A
   replacement device gets a fresh `deviceId`.
2. The TAK signs a head adding the device.
3. Write the `deviceEnvelope` first, then update the head with `swap_cid` equal
   to the old head CID. A failure before the head leaves an envelope for an
   unknown device, which readers ignore. The new device opens the existing epoch
   `cenvelope` through the member PUK, then follows `castleEpochLink` records to
   access older whole-Castle objects.

### Revoke member

1. Verify the current head with `rollback_checked = true`.
2. Generate a random `K_castle_{e+1}`.
3. Create one `castleEpochLink` wrapping `K_castle_e` under
   `K_castle_{e+1}`, signed by a principal device.
4. For each remaining active member, create one `cenvelope` for the current PUK,
   signed by a principal device.
5. The TAK signs head `headSeq + 1` with `epoch + 1`; the removed member gets
   `removedAtSeq = newSeq`.
6. Write the epoch link and `N-1` new envelopes first, then update the head with
   `swap_cid = oldHeadCid`. The head is the commit point. A failure before the
   head leaves future-epoch records that readers ignore while the old epoch is
   current. These records are not an atomic multi-record batch.
7. The removed member keeps old epoch keys and old objects but receives no new
   epoch key. Future objects are unreadable; earlier whole-Castle objects remain
   readable through the epoch links.

### Revoke device

1. Verify the current head with `rollback_checked = true`. Reject removal of a
   member's last active device unless the same transition also removes that
   member.
2. Generate a new PUK seed and ID for the affected member. Create a TAK-signed
   `pukRotation` wrapping the old seed to the new PUK.
3. Wrap the new PUK only to the member's remaining active devices. Never create a
   `deviceEnvelope` for the removed device. The head advances the member's PUK
   generation and sets the removed device's `removedAtSeq`.
4. Generate `K_castle_{e+1}`, create the signed `castleEpochLink` from epoch `e`
   to `e+1`, and create one `cenvelope` per remaining active member. The affected
   member's envelope targets the new PUK.
5. The TAK signs the new head with `headSeq + 1` and `epoch + 1`.
6. Write the PUK rotation, surviving-device envelopes, epoch link, and new
   `cenvelope` records first. Update the singleton head last with `swap_cid`.
   The head is the commit point, not an atomic batch of all records.
7. The removed device keeps its old PUK and old epoch keys. It cannot open the
   new PUK, the new epoch, or future grants addressed to the new PUK. It retains
   access to old objects and grants it could already open.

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
   PUK rotation alone does not revoke any device: it sends the new PUK to every
   active device, and existing devices retain the current epoch key. To revoke a
   compromised device, use `Revoke device`, which excludes it from the new PUK
   and rotates the Castle epoch.

### Whole-Castle write

1. Generate a random object DEK and `objectId`.
2. Build the `CKP1` header and content.
3. Seal with `tck-frame/v1`, `ZoneId::Castle`, and the head's current epoch.
4. Wrap the DEK under the epoch key (`wrappedDek`).
5. Upload every chunk through the fixed-attempt MIME gate. Each attempt re-seals
   the whole object with fresh nonces; all configured attempts run even if an
   earlier attempt passes.
6. Sign the `citem` and create it only after every upload passes.

### Mousehole write and read

1. Write the `citem` with `wrappedDek = null`.
2. Create a `grant` for each selected active Castle member PUK.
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
5. For whole-Castle items, obtain the item's creation-epoch key by opening
   `castleEpochLink` records backward from the current epoch. Verify each link
   signature before unwrapping. For mouseholes, use a grant.
6. Verify blob CIDs, exact sizes, `tck-frame` AAD, padded chunk count, and
   `objectId`.
7. Parse and return the encrypted logical header.

## Freshness and the Box / Epoch Auditor

`FileCastleHeadStore` is a local append-only JSONL log of verified TAK-signed
heads and their Record CIDs. It is never a PDS record.

- Owner-only on Unix, `O_NOFOLLOW`, fsync before success, and a 16 MiB read cap.
- Rejects malformed lines, wrong TAK signatures, non-contiguous `headSeq`, a
  `prev` that does not equal the preceding stored CID, epoch regression, and
  equal-sequence CID disagreement.
- `latest(vaultId)` returns the newest verified head and its Record CID.

`CastleRepository::load_state` reads and advances the checkpoint only after
verifying the PDS head and its records:

- No checkpoint: after full signature and audit validation, append and fsync the
  head as the local baseline. Return `rollback_checked = false` because no prior
  state was pinned.
- Equal sequence: require equal Record CIDs and epochs; report
  `rollback_checked = true`.
- Exactly one sequence newer: require `prev == checkpoint.cid` and a
  non-decreasing epoch. Append and fsync the verified head before reporting
  `rollback_checked = true`.
- More than one sequence newer: the latest head's `prev` cannot prove the
  intervening chain. Return the valid state with `rollback_checked = false` and
  leave the checkpoint unchanged. Do not use this state for membership changes,
  grants, or head updates.
- A lower sequence, a broken direct link, equal-sequence CID disagreement, or
  epoch regression is rejected.
- `update_head` requires a checked checkpoint and appends the new stored head
  after the PDS compare-and-swap succeeds. A local append failure is returned;
  the next load revalidates the PDS head against the previous durable checkpoint.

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
7. `castleEpochLink` records form one gap-free chain from the head's current
   epoch to epoch 1. Each link advances exactly one epoch, has an active
   principal-device sender, and verifies before its previous key is opened.
8. PUK chain links are TAK-signed, member-bound, generation-increasing, acyclic,
   no newer than the head's `headSeq`, and end at the head's current PUK.
9. The report includes `rollback_checked`, per-member coverage, epoch-link
   coverage, and stale or missing counts.

Accepted limitations: a PDS can withhold an epoch link or blob and make
historical objects unavailable; a checkpoint-to-head sequence gap is valid but
unchecked; a local attacker can rewrite the checkpoint; a TAK holder can
equivocate at equal sequence.

## Write cadence and jitter

```rust
pub struct CastleCadence {
    pub upload_chunks_per_session: u16, // actual calls; 1..=192, attempts x slots
    pub records_per_session: u8,        // successful citem writes, at most 64
    pub mime_attempts_per_object: u8,   // fixed 1..=3, same for every object
    pub jitter: JitterPolicy,           // min_ms <= max_ms, bounded maximum
}
```

`plan_session(real, existing, cadence)` produces exactly `records_per_session`
citem writes and exactly `upload_chunks_per_session` upload requests on a
successful session. Each object consumes
`padded_chunk_count * mime_attempts_per_object` upload requests. The upload
budget must be divisible by `mime_attempts_per_object`; the resulting logical
chunk slots are `1..=64`, and `records_per_session` cannot exceed that slot
count. The budget must also be a satisfiable sum of the real and no-op object
costs.

- Real writes consume their padded chunk counts for every fixed MIME attempt.
- Remaining budget is filled by no-op rewrites of existing objects, with the
  same fixed attempt count and fresh nonces.
- A real object may be padded to a minimum bucket with
  `seal_object_with_min_padding`. The wire format is unchanged and
  `true_chunk_count` stays honest.
- If the budget cannot be satisfied, the session fails with
  `CadenceUnsatisfiable` before network I/O; it never silently sends fewer
  uploads.

`CastleSessionExecutor` in `keytog-atproto`:

- For each object, performs exactly `mime_attempts_per_object` full-object MIME
  attempts. Every attempt re-seals every chunk with fresh nonces, even after an
  earlier attempt passes. It uses the first complete all-generic attempt in the
  citem and leaves other attempt blobs unreferenced.
- Every upload request, including unused MIME attempts, consumes a cadence slot.
  A PDS cannot change the request count by returning a non-generic MIME early.
- If no attempt passes, the session fails after consuming its fixed upload
  budget and writes no citem. Transport, size, or CID failures abort the session;
  exact record counts apply only to successful sessions.
- Writes or updates the citem only after all blobs pass; no record on failure.
- No-op rewrites re-seal caller-supplied plaintext under the same DEK, upload
  the whole object under fresh nonces, update the full `blobs` array and the
  signature, and `put` with the old citem CID as `swap_cid`.
- Applies jitter between every upload and record write through an injectable
  `SessionDelay` trait. Production uses `tokio::time::sleep`; tests use a
  recorder.
- Production uses three MIME attempts per object. The configured attempt count
  is fixed for the whole session, and no nonce is reused.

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
- Every accepted epoch transition has one signed `castleEpochLink`; a new
  member opens a whole-Castle object created before admission.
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
- Panic openers prove signatures run **before** `open_key`, `open_secret`, and
  the symmetric `castleEpochLink` unwrap.
- PUK rotation opens old-PUK envelopes; the epoch-link chain opens every older
  Castle epoch key and object.
- A rotation without a matching TAK-signed head is rejected.
- Chain cycles, generation gaps, and a wrong member are rejected.

**Implementation (Green):**

- `cenvelope`, `deviceEnvelope`, `pukRotation`, and `castleEpochLink` wire types
  and constructors.
- Sender authorization from head history.
- `open_verified_envelope` and epoch-link opening with signature-first ordering.
- `wrap::seal_secret` / `open_secret` for 32-byte secrets.

**Coverage note (2026-11-07):** the negative-path matrix lives in the
`castle::envelope` unit tests: unauthorized and removed senders, bad epoch
steps, stale heads, wrong-width wraps, signature-before-unwrap on the
`cenvelope`, `deviceEnvelope`, `pukRotation`, and `castleEpochLink` paths,
rotation seal binding, generation gaps, and chain branches. Epoch-link cases
build their epoch-2/3 heads with a white-box re-signed fixture because
`VerifiedCastleHead::rotate_epoch` (3.A5) is the only public epoch transition;
the fixture remains for white-box cases that need an unsigned intermediate head. The `to_epoch > head.epoch()` filter in
`resolve_epoch` and the `head_seq > head.head_seq()` filter in `resolve_puk`
are redundant with per-record `verify`: the walk never retrieves such a record,
or `verify` rejects it. They stay as defense-in-depth and are not separately
testable.

### Slice 3.A4 — Items, zone DEK wrap, and grants

**Test (Red):**

- `citem` round-trip; tampered `wrappedDek`; wrong epoch, object, or vault.
- A mousehole citem requires a grant; a whole-Castle citem opens with the epoch
  key.
- A grant to the wrong member, PUK, generation, or epoch fails; a non-member
  recipient is rejected.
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
- `castle::zone::wrap_previous_epoch` / `unwrap_previous_epoch` for
  `castleEpochLink` records, with type-specific AAD.
- Frozen digest test for a seeded wrap.

**Coverage note (2026-11-08):** `castle_items.rs` covers whole-Castle and
mousehole round-trips, encrypted-header secrecy, wrong-vault rejection, grant
authorization by the citem sender's member or the principal, removed recipients,
and a superseded PUK generation. `castle::item` unit tests cover a tampered
`wrappedDek`, wrong epoch/object AAD, non-member grants, wrong PUK ids, and blob
shape. The seeded DEK wrap is pinned in `castle::zone`; `grant` and `castleDek`
AAD bytes are pinned in `castle::aad`.

### Slice 3.A5 — Rotation, revocation, and the auditor

**Test (Red):**

- Revoking one of five members produces four `cenvelope` records and one
  `castleEpochLink`; the encoded staged records total below 10 KiB.
- The removed member can open old-epoch objects and fails on new ones.
- Removing one of two devices rotates that member's PUK and the Castle epoch.
  The removed device cannot open the new epoch or future grants to the new PUK;
  the surviving device still opens old objects and grants.
- Removing a member's last device fails unless the same transition removes the
  member.
- Remaining members open the new epoch and every prior whole-Castle epoch.
- The Box Auditor rejects a stale PUK envelope, a stale or rolled-back head, a
  missing current envelope, a missing or branched epoch link, an envelope for a
  revoked recipient, duplicate device keys, and an unknown sender.
- Equal-sequence head equivocation is rejected against a checkpoint.
- A direct successor with the wrong `prev` is rejected; a sequence gap returns
  `rollback_checked = false` and does not advance the checkpoint.
- `rollback_checked = false` when no checkpoint exists.

**Implementation (Green):**

- `revoke_member`, `revoke_device` (member PUK plus Castle epoch), and
  `rotate_epoch`.
- `CastleAuditor`, `CastleAuditReport`, and checkpoint comparison.
- Head history authorization for old envelopes.

**Coverage note (2026-11-08):** `castle_rotation.rs` covers five-member
revocation (four cenvelopes, one link, under 10 KiB), old-epoch reads through the
new link, device revocation with PUK and epoch rotation, last-device rejection,
PUK rotation without an epoch change, and a future mousehole grant that the
removed device cannot open. `castle_audit.rs` covers clean coverage, missing
envelopes, required and unique epoch links, PUK-chain reachability, duplicate
PUK/device keys, direct successors, gaps, rollback, equivocation, and a broken
`prev`. `castle::audit` unit tests cover stale PUK envelopes, current-epoch
envelopes for removed members, new-generation envelopes for removed devices,
and unknown senders.

### Slice 3.A6 — Cadence and padding

**Test (Red):**

- A successful session sends exactly `upload_chunks_per_session` upload requests
  and writes exactly `records_per_session` citems.
- Each object consumes exactly its padded chunk count times the fixed MIME
  attempt count, even when an early attempt passes.
- A no-op rewrite changes nonce bytes and CIDs without changing the object ID.
- `JitterPolicy` samples inside the inclusive bounds.
- An unsatisfiable budget returns `CadenceUnsatisfiable`.
- `seal_object_with_min_padding` emits the requested power-of-two bucket, opens
  correctly, and preserves `true_chunk_count`.
- A non-power-of-two or below-true-count minimum is rejected.

**Implementation (Green):**

- `CastleCadence`, `JitterPolicy`, `SessionPlan`, and `plan_session`.
- `container::seal_object_with_min_padding`.

**Coverage note (2026-11-08):** `castle::cadence` covers cadence validation,
budget filling with real and no-op costs, unsatisfiable budgets, non-bucket
costs, and inclusive jitter sampling. `container` covers minimum-bucket sealing,
invalid buckets, and fresh nonce/CID rewrites. Track B's session executor
consumes the `SessionPlan`; it cannot change the fixed upload or record counts.

### Slice 3.A7 — Vectors and gate-chain tests

**Test (Red):**

- `castle_vectors.json` contains ATProto content CIDs for all Castle record
  types, including `$bytes`, multiple signatures, and repository binding. Frozen
  AAD and envelope known-answer vectors cover `cenvelope`, `deviceEnvelope`,
  `pukRotation`, `castleEpochLink`, `citem`, and `grant`. The AAD vector pins
  `vaultId = "0192f03a-7c8b-7000-8000-112233445566"` to its existing 16-byte
  representation and pins base32 Castle IDs to their raw bytes.
- The gate-chain subset covers the anonymous scraper, honest and hostile PDS,
  compliant member, compromised member device, principal device, removed member,
  and recovery share holder.
- A Castle key wraps no Keep test key (R2 placeholder until Phase 4).

**Implementation (Green):**

- Extend `scripts/town_vectors.mjs` or add `scripts/castle_vectors.mjs` using the
  existing `@atproto/lex-json` / `@atproto/lex-cbor` 0.1.7 harness.
- Check in the fixture and record the reference versions in its note.

**Coverage note (2026-11-08):** `scripts/castle_vectors.mjs` generated
`castle_vectors.json` with `@atproto/lex-json` / `@atproto/lex-cbor` 0.1.7 and
`multiformats` 13.4.2. `castle_vectors.rs` checks record CIDs, repository-bound
content CIDs, low-S signatures, and Rust shape round-trips for `castleHead`,
`cenvelope`, `deviceEnvelope`, `pukRotation`, `castleEpochLink`, `citem` (two
signatures), and `grant`. The `castle::aad` unit test pins all six AAD layouts
from the same fixture. `castle_gates.rs` covers the anonymous scraper, honest
and hostile PDS, compliant member, compromised device, principal, removed
member, and the Castle/Keep zone-separation placeholder.

## Track B — Castle storage (`keytog-atproto`, Seam 2)

### Slice 3.B1 — Multi-blob MIME gate

**Test (Red):**

- A sealer returns `Vec<Vec<u8>>`; every MIME attempt uploads the full object
  with fresh nonces. The gate selects the first complete all-generic attempt.
- A fixed-attempt session performs every configured full-object attempt even
  when an earlier attempt passes; unused attempt blobs remain unreferenced.
- A size or CID mismatch fails without a retry.
- No citem is written when the gate fails.
- The fixed attempt count applies to the whole object, not per blob.

**Implementation (Green):**

- `store_object_with_fixed_mime_attempts` beside the existing one-blob gate;
  it consumes all configured attempts even after an all-generic candidate.
- Upload with `application/octet-stream`; write only returned MIME and size.

**Coverage note (2026-11-08):** `mime::store_object_with_fixed_mime_attempts`
uploads every chunk of every fixed attempt, selects the first all-generic
attempt, and fails without a retry on a size or CID mismatch. Tests cover
per-attempt fresh nonces, all attempts running after an early success, attempt
selection, zero/empty inputs, and no record on failure.

### Slice 3.B2 — Castle head checkpoint

**Test (Red):**

- Reopen preserves the latest head.
- Monotonic `headSeq`; equal-sequence CID equality.
- A direct successor's `prev` equals the stored checkpoint CID; a broken link
  fails closed.
- A sequence gap returns `rollback_checked = false` and does not advance the
  stored checkpoint.
- A tampered or malformed line fails closed.
- `O_NOFOLLOW`, owner-only creation, fsync before success, and the read cap.
- A newer head with a lower epoch is rejected.

**Implementation (Green):**

- `CastleHeadStore` trait and `FileCastleHeadStore` JSONL implementation.

**Coverage note (2026-11-08):** `FileCastleHeadStore` is an append-only JSONL
log with owner-only creation, `O_NOFOLLOW`, a 16 MiB read cap, fsync on append,
record-CID validation, monotonic sequence, equal-sequence CID equality, direct
`prev` linkage, and non-decreasing epochs. Tests cover reopen, idempotent
equal-sequence appends, equivocation, gaps, wrong `prev`, epoch regression,
malformed lines, CID tampering, the read cap, permissions, and symlinks.

### Slice 3.B3 — Hostile Castle mutations

**Test (Red):**

- Serve an older signed head; supply a broken `prev`; delete a current
  `cenvelope` or epoch link; substitute a stale PUK or device envelope; swap a
  grant; relocate a citem rkey; override a MIME type.
- Each mutation fails with the expected `CastleError` at the repository or
  auditor layer; the relocated citem fails with `RkeyMismatch`.

**Implementation (Green):**

- Extend `HostileMutation` and `HostilePdsAdapter`, preserving the recorded-byte
  behavior.

**Coverage note (2026-11-08):** `HostileMutation` now hides Castle records,
truncates to an observed Castle head, rewrites PUK fields on a `cenvelope` or
`deviceEnvelope`, and swaps a `grant` object. Existing relocation and MIME
mutations apply to Castle paths. B3 tests cover the mutation and recorded-byte
mechanics; B4 asserts the repository and auditor reject them.

### Slice 3.B4 — `CastleRepository`

**Test (Red):**

- `initialize` writes the envelopes first, creates the head last, then appends
  and fsyncs it as the local baseline. A failure before head creation leaves no
  visible Castle; a checkpoint failure after creation returns an error while the
  head remains visible and can be loaded to establish a baseline.
- `load_head` and `load_state` validate AT-URIs, collections, rkeys, values,
  signatures, and configured limits; page cursors, item-count, and byte caps are
  enforced.
- `load_state` loads the head, current-epoch `cenvelope` records,
  current-generation `deviceEnvelope` records, the full epoch-link chain up to
  `max_epoch_links`, bounded grants, and PUK rotations up to
  `max_puk_rotations`.
- `update_head` requires a checked local checkpoint, `prev`, `headSeq + 1`, and
  a valid TAK signature; a stale `swap_cid` fails the head update. It durably
  appends the returned head and CID to the checkpoint after the CAS succeeds.
  Already-written future-epoch or unknown-member records are ignored by the
  auditor.
- A head more than one sequence ahead of the checkpoint returns
  `rollback_checked = false`, leaves the checkpoint unchanged, and cannot be
  used for mutations or grants.
- `append_item` and `append_grant` reject a `CastleState` with
  `rollback_checked = false`; read-only list/open calls propagate that status.
- Two concurrent head updates cannot both commit; the losing `swap_cid` fails.
- A revocation interrupted before the head leaves the old epoch current and no
  new head visible.
- A hostile PDS cannot supply the vault, repository DID, or TAK pin.

**Implementation (Green):**

- `CastleRepository::initialize`, `load_head`, `load_state`, and `update_head`
  share the `CastleHeadStore`; initialization and successful updates persist the
  resulting head and Record CID.
- Envelopes, PUK rotations, and epoch links are written first; the singleton
  head is the commit point and is updated with `put_record` and `swap_cid`. These
  writes are staged, not an atomic multi-record batch. No `apply_writes` CAS
  extension is required.
- `CastleLoadLimits` with positive page, head-byte, member, device, envelope,
  rotation, epoch-link, grant, item-count, record-byte, object-byte, depth, and
  node caps.

**Coverage note (2026-11-08):** `CastleRepository` initializes records before
the head, appends the baseline, loads bounded and validated records, runs the
auditor, advances only a direct successor, and leaves a gap unchecked. Head
updates stage records and commit with `swap_cid`. `CastleState::require_checked`
returns `CheckedCastleState`, the only type accepted by item, grant, and head
mutations. Tests cover baseline/reopen, checkpoint failure after head creation,
stale envelopes, CAS conflicts, checked-state enforcement, resource limits, a
clean sequence gap that leaves the checkpoint unchanged, missing envelopes, and
a relocated head.

### Slice 3.B5 — Object and grant path

**Test (Red):**

- All blobs upload before the citem is written; a missing or failed blob writes
  nothing.
- `append_grant` verifies the citem sender or principal and writes only for a
  mousehole citem. The recipient must be an active Castle member; a grant to a
  superseded PUK generation is rejected.
- `list_items` follows cursors, stops at `max_items`, and rejects repeated
  cursors or oversized records.
- Grant lookup follows cursors, stops at `max_grants`, rejects repeated cursors,
  and returns `ResourceLimit` rather than `NotGranted` when the scan cap is hit.
- `load_object` verifies raw blob CIDs, exact sizes, `tck-frame` AAD, padded
  chunk count, and object ID.
- A historical-epoch object read follows verified `castleEpochLink` records to
  the citem's creation epoch. A newly added member opens pre-join whole-Castle
  items through the same chain.
- A whole-Castle item opens with the epoch key; a mousehole opens only through a
  grant.
- A removed member fails to open a new-epoch item.
- No plaintext or logical filename appears in records or blob metadata.

**Implementation (Green):**

- `append_item`, `append_grant`, `list_items`, `load_object`, `open_grant`, and
  encrypted-header parsing.
- Blob limits and per-object total-byte bounds.

**Coverage note (2026-11-08):** `append_item` verifies every blob exists with
the exact size and CID before writing the citem. `list_items` paginates, rejects
cursor loops and relocated records, verifies each citem, and enforces
`max_items`. `load_object` fetches and verifies every blob, resolves the
creation epoch through verified epoch links, opens whole-Castle items with the
epoch key, opens mouseholes only through a matching member grant, and parses the
encrypted `CKP1` header. Tests cover whole-Castle and mousehole round-trips,
missing blobs, grant mismatch, historical epochs, a removed holder's old key,
the item cap, and the absence of plaintext names in records and blob bytes.

### Slice 3.B6 — Session executor and integration

**Test (Red):**

- Exactly the configured upload-request and record counts on a successful
  session, including no-op rewrites and every fixed MIME attempt.
- Jitter delays are recorded inside the configured bounds.
- A first-attempt MIME failure does not change the upload count; the executor
  re-seals the whole object for each remaining fixed attempt and never reuses a
  nonce.
- All fixed attempts failing writes no citem; upload-call count remains fixed
  unless transport, size, or CID validation aborts the session.
- Concurrent no-op rewrites conflict on `swap_cid`; the losing write changes
  nothing.
- `LocalReplicaAdapter` round-trips Castle records and blobs offline.
- The ignored live-PDS test writes and loads a valid Castle head, `cenvelope`,
  `castleEpochLink`, fixed-attempt MIME-gated citem, and blob.

**Implementation (Green):**

- `CastleSessionExecutor`, `SessionDelay`, and integration tests.
- Extend `crates/keytog-atproto/tests/live_pds.rs`; it remains ignored by default
  and performs no network I/O in CI.

**Coverage note (2026-11-08):** `CastleSessionExecutor` runs the fixed upload
and record budgets from `SessionPlan`, re-seals every object for every MIME
attempt, leaves unused attempts unreferenced, applies jitter through
`SessionDelay`, and rewrites no-op citems with fresh nonces under the old CID.
Tests assert exact upload/record counts, delay bounds, no item on all-failing
MIME attempts, plan mismatch rejection, and an offline `LocalReplicaAdapter`
round-trip. The ignored live-PDS test writes and loads a Castle head, envelopes,
epoch link, fixed-attempt blob, and citem.

## Completion criterion

All of the following pass:

1. TAK-signed genesis, membership, device, PUK, and epoch changes verify against
   the pinned Town trust root.
2. Revoking one of five members writes exactly four `cenvelope` records and one
   `castleEpochLink`; the staged record set is below 10 KiB, and one
   compare-and-swap head update is the commit point.
3. A compromised member or removed device cannot open future epochs or future
   grants to an excluded PUK. Surviving members can open old whole-Castle items;
   already accessible objects and grants remain accessible to removed holders.
   A newly added member can open pre-join whole-Castle items through epoch links,
   but does not inherit earlier mousehole grants.
4. The Box/Epoch Auditor rejects stale PUK injection, broken head continuity,
   missing current envelopes, missing or branched epoch links,
   revoked-recipient envelopes, duplicate devices, and unknown senders.
5. Every HPKE signature is checked before `open_key` or `open_secret`. PUK
   rotation links are TAK-signed; epoch links are principal-device-signed. Each
   signature is checked before its secret is unwrapped.
6. A successful session sends exactly `upload_chunks_per_session` blob-upload
   requests, including every fixed MIME attempt and no-op rewrite, and writes
   exactly `records_per_session` citems. Jitter is applied and bounded.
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

11. `CONTEXT.md`, `plans/archive/ROADMAP.md`, `ONTOLOGY.md`, `SECURITY.md`,
    `USER-MISTAKES.md`, `plans/archive/PHASE-3.md`, and `plans/archive/PHASE-3-SPLIT.md` reflect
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
- Every successful session uploads the configured number of full MIME attempts,
  even when an earlier attempt passes. This fixed profile costs more uploads; a
  transport, size, or CID failure aborts the session and writes no citem.
- The local checkpoint protects against PDS rollback relative to the last local
  checkpoint only when continuity is proven. A sequence gap is reported as
  unchecked and is not checkpointed; local write access can rewrite the log.
- One Castle writer per repository; head updates use `swap_cid` and conflicting
  updates fail. A failed head update can leave future-epoch or unknown-member
  envelopes or epoch links in the repo; readers ignore them, and a future cleanup
  operation can prune them.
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
- A new member receives historical access to whole-Castle objects through the
  epoch chain. Mousehole grants are not inherited; each remains bound to its
  named member PUK.
- No dedicated index; listing decrypts citems. A dedicated encrypted index is
  deferred.
- PUK and epoch key storage is caller-owned; Phase 3 provides in-memory keyring
  types and does not implement secure-element or OS keychain storage.
- A hostile PDS can withhold an epoch link or blob, making historical objects
  unreadable. It cannot forge current-epoch coverage or an epoch link without
  failing the auditor.

## Out of scope

- Keep, Shamir recovery, `kenvelope`, `kitem`, and crypto-shredding.
- Spaces, STAR-lite, and space credentials.
- External counterparty/Guild mousehole grants.
- S3 local replicas and multi-replica sync.
- External anchoring, Rekor, RFC 3161, and witness repos.
- A Castle index, media ingestion, and EXIF scrubbing.
- The CLI command surface and exit-code contract.
- Production `dev.keytog.*` replacement; the constant stays configurable.
