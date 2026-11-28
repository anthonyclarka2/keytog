# Phase 4: The Keep Gate

**Status:** Planned 2026-11-09; revised 2026-11-18 after adversarial review. Implemented 2026-11-19.
**Execution base:** `037da41` (`dev` after the Phase 2/3 review fixes); both
worktrees start from the latest `dev` containing this revised plan.
**Seams under test:** Seam 1 (`keytog-core` Keep model, crypto, verifier, and
auditor) and Seam 2 (`keytog-atproto` Keep repository, checkpoints, and session
executor).
**State machines:** SM-19–SM-24 in `plans/STATE-MACHINES.md` (head, envelopes and
epoch links, index, checkpoints, session cadence, and shred), incorporating the
SM-37–SM-41 review lessons from Phase 3 and the findings in
`plans/archive/REVIEW-2026-11-18-PHASE-4-PLAN.md`.

## UI prototype follow-up

The account access prototype adds a planned Castle membership check for ordinary Keep entry. Keep keys retain their independent wrapping and quorum recovery remains available after Castle revocation. The next roadmap requires three valid shares to unlock all principal functionality independently of any account. See the [prototype plan](ROADMAP.md#account-access-prototype).

## Implementation notes (2026-11-19)

The reviewed plan holds. The following interface clarifications were needed to
satisfy its own Gate 2/Gate 4 requirements and are recorded in the split
contract:

1. `KeepIndexStore::append`/`latest` take `&VerifiedKeepHead<'_>` so every
   complete index line is signature-checked against a verified head, as Gate 4
   requires; the earlier two-argument form could only check the tip.
2. `KeepHeadStore` exposes `chain(vault_id)` in addition to `latest`, so a valid
   non-principal tip is replayed from the statically verified baseline instead of
   being reverified statically. `StoredKeepHead::from_successor` /
   `from_verified` are the matching trust-transfer constructors.
3. `KeepLoadLimits` adds `max_head_chain` to bound that replay; a repository
   state stores the validated chain and lends `VerifiedKeepHead` views from it.
4. `KeepRepository::replace_item` is the authenticated no-op rewrite path
   (creation epoch and identity retained, expected old item CID pinned).
5. `KeepKeyring::insert_epoch` takes `&EpochKey`; insertion is keyed by the
   contained epoch and rejects all-zero material.
6. Keep Lexicon declarations were added under `lexicons/dev/keytog/`
   (`keep_head`, `kenvelope`, `keep_epoch_link`, `kitem`, `keep_index`,
   `keep_signature`); per-object records declare `key: "any"` and the singletons
   declare `literal:self`. They are not published in this phase.
7. The ignored live check is the separate `live_pds_keep_smoke` test, which
   shares the existing dedicated-account and password-file preconditions.
8. `plans/archive/ROADMAP.md` status is updated by the phase-closer, not by this
   implementation pass.

## Goal

Replace the Phase 3 R2 placeholder (`castle_gates.rs` checks only that
`ZoneId::Castle` AAD does not open a `ZoneId::Keep` frame) with real Keep
independence:

- Genesis `K_root` (random 256-bit `RootSeed`, non-zero, never stored on a
  device or the PDS) derives `pk_recovery` via
  `XWingPrivateKey::from_root_seed(&K_root)` (and
  `shamir::recovery_public_key(&K_root)`) and is split 3-of-5 via Shamir
  (`shamir::split`/`combine` already exist and check the reconstructed seed
  against `pk_recovery`). `K_root` and `sk_recovery` are zeroized on the
  genesis device.
- An independent `K_keep_e` chain. Each epoch is a fresh random 256-bit
  `EpochKey` bound to `e` (`EpochKey::generate(e)`, non-zero) from the OS CSPRNG
  on an active principal device. `K_keep_e` is HPKE-wrapped (`XWing` +
  `ChaCha20Poly1305`) to each active principal device and to `pk_recovery`;
  `K_keep_{e-1}` is AEAD-wrapped under `K_keep_e` (backward chain).
- Zero Castle-side wrap (D3 strict R2). No `K_castle_e`, no PUK, and no grant
  ever wraps a Keep key.
- A sealed encrypted Keep index (`KIP1`), offline `LocalReplicaAdapter` access,
  index crash-recovery rebuild, and a whole-Keep terminal library crypto-shred
  operation.

No new cryptographic primitive and no new Cargo dependency (see the index-key
note below).

## Confirmed Phase 4 choices (2026-11-09, revised 2026-11-18)

| Choice | Decision |
| --- | --- |
| Keep head authority | Principal devices sign `keepHead`, `kenvelope`, `keepEpochLink`, `kitem`, and `keepIndex`. No TAK. `KeepTrustPin` pins `vault_id`, `pk_recovery`, `repository_did`, and the enrolled `principal_device_did_key` (`DevicePublicKey`), from enrollment or caller configuration, never from the PDS. Genesis (`headSeq = 1`) must be signed by the pinned `principal_device_did_key`. Every successor head (`headSeq + 1`) must be signed by a device that was already active in the previous verified head at `headSeq`, so a newly added device cannot sign the head that enrolls itself and a revoked device cannot sign after removal. On an uncheckpointed load (`NoCheckpoint`) or across a sequence gap (`Gap`) at `headSeq > 1`, the head must be signed by the pinned `principal_device_did_key` (still active with `addedAtSeq == 1`) until a contiguous checkpoint chain establishes successor device authority. `pk_recovery` is immutable after genesis. In the CLI, a non-principal signer is authorized by the current verified head: its `keepDeviceId` entry must be active, its signing key must match the signer, and a current-epoch device envelope must exist. |
| Recovery | Default 3-of-5 (`DEFAULT_THRESHOLD=3`, `DEFAULT_SHARE_COUNT=5`, max 10). `combine` requires exactly `k` shares; more than `k` is `WrongShareCount`. `Share` exposes `set_id()`, `threshold()`, and `count()` getters alongside `id()` for ceremony and `doctor` inspection. Fewer-than-`k` shares alone leak 0 bits; with the public `pk_recovery`, recovery security is computational (~128-bit PQ against XWing inversion), not information-theoretic (D8). |
| Keep index & cadence | A singleton sealed `tck-frame/v1` object (`KIP1`), encrypted under a fresh random `ObjectDek` wrapped under `K_keep_e`. Not a header scan and not HKDF-derived. Its 16-byte `ObjectContext.object_id` is `b"keepidx1" \|\| index_seq.to_be_bytes()`. Every Keep session ends with 1 trailing `keepIndex` CAS write at `indexSeq + 1` under a fresh DEK (incorporating new `kitem`s if any were written, or re-sealing the existing entry list as a no-op if not). `KeepRepository` provides `append_item`, `delete_item`, `put_index`, `live_object_ids`, and `rebuild_index` (the crash-recovery path when a write stops between `kitem` and `keepIndex`). `MAX_KEEP_INDEX_ENTRIES` (13 443) is the exact capacity of a 1 MiB `KIP1` payload, and `KeepLoadLimits.max_objects` may not be configured below it. |
| Crypto-shredding | Whole-Keep terminal library operation: `KeepShredPlan` (requiring `confirmed = true`) plus `KeepRepository::shred` (requiring `&CheckedKeepState<'_>` and `&mut KeepKeyring`) deletes all `kenvelope` records, all `keepEpochLink` records, and `keepIndex` for the vault under a head-pinned store-revision CAS, then re-reads every deleted rkey and the index singleton before zeroizing: an adapter that reports success but keeps a record yields `KeepError::DeleteNotApplied` with the keyring intact. The plan and the execution batch share `MAX_KEEP_SHRED_WRITES` (`2 * MAX_KEEP_SHRED_RECORDS + 1`), so a legitimate maximum inventory is not refused at the terminal operation. CLI typed confirmation is Phase 5. Shredding is irreversible by design. |
| Epoch/key custody | `K_keep_e` lives only in device memory (`EpochKey` bound to `e`, rejecting all-zero bytes) and as wrapped ciphertext. Recovered `K_root` reconstructs `sk_recovery` for unwrapping only and is zeroized immediately; recovery never exposes `K_root` to the PDS. |
| Work split | **Two tracks**: Track A core (`keytog-core`) and Track B storage/integration (`keytog-atproto`). See `plans/archive/PHASE-4-SPLIT.md`. |

## Scope

### In scope

- Keep genesis (`K_root` generation, `pk_recovery` derivation, Shamir split,
  zeroization), 3-of-5 recovery, `Share` metadata getters, and `KeepTrustPin`
  pinning (`vaultId`, `pkRecovery`, `repositoryDid`, `principalDeviceDidKey`).
- `keepHead` with bounded principal-device history (`MAX_HISTORY_DEVICES`
  ceiling, at least one active device), pin-bound `VerifiedKeepHead<'a>`,
  `kenvelope` (with `deviceId: Option<KeepId>` distinguishing device vs recovery
  recipients), `keepEpochLink`, backward epoch chain, device add/revoke, and
  epoch rotation.
- Whole-Keep `kitem` with an inline wrapped DEK and `KBP1` encrypted header.
- Sender authentication before every HPKE or symmetric unwrap.
- Encrypted singleton Keep index (`KIP1`) with `indexSeq` continuity, frozen
  `b"keepidx1" || index_seq.to_be_bytes()` chunk-AAD `ObjectId`, `put_index`,
  and `rebuild_index` crash recovery.
- Keep Auditor (invoked on `load_state`, `initialize`, and pre-commit in
  `update_head`) and local head/index checkpoints with signature verification,
  torn-line repair, and directory `fsync` propagation.
- Random Keep record keys, signed `rkey` relocation defense, fixed
  upload-attempt cadence with a mandatory trailing index write per session,
  observed-upload counting, and jitter.
- `KeepRepository` over `StorageAdapter` with head-pinned store-revision CAS on
  item, index, and shred mutations, hostile-PDS Keep mutations, offline
  local-replica round-trip, whole-Keep library crypto-shred, full 8-row §17.2
  gate-chain truth table, and `keep_vectors.json`.

### Out of scope

- Spaces and `SpacePdsAdapter`.
- Backup/restore sync, R-2/R-3 replication, restore drill, CLI, and exit-code
  contract (Phase 5).
- `pk_recovery` rotation or re-split. Genesis fixes `pk_recovery`; changing
  it needs a new split ceremony (Phase 6).
- External timestamping or anchoring of the Keep head/index.
- Media-specific ingestion, EXIF scrubbing, or plaintext Keep payloads.
- Secret-sharing wire changes: the existing v1 44-byte share format and
  key-verified `combine` stay as-is (only read-only getters are added to
  `Share`).

## New dependencies and boundaries

No new Cargo dependency and no new cryptographic primitive.

- `keytog-core` adds a `keep` module tree mirroring `castle` (`id`, `head`,
  `keys`, `genesis`, `recovery`, `envelope`, `item`, `payload`, `index`, `zone`,
  `auditor`, `cadence`, `shred`, `error`, `aad`, `record`).
- Reuse or extract shared symmetric-wrap helpers from
  `castle::zone::{wrap_previous_epoch, unwrap_previous_epoch, wrap_dek, unwrap_dek}`
  (including the 4-argument `unwrap_previous_epoch` that binds
  `previous_epoch: u64`), `CastleId`/`DeviceSigningKey`/`DevicePublicKey`/`DeviceWrapKey`,
  and `JitterPolicy`. Extraction into crate-private shared modules is permitted
  when both call sites need them, with Town/Castle public APIs unchanged.
- Reuse `keytog-core::wrap::{seal_secret, open_secret}` and
  `KeyEnvelope::{to_bytes, from_bytes}` (1,168-byte wire form) for `kenvelope`.
- Reuse `container::{seal_object, open_object, seal_object_with_min_padding}`
  with `ZoneId::Keep`.
- Reuse `castle_session::{SessionDelay, TokioSessionDelay}` and
  `mime::{ store_object_with_fixed_mime_attempts, verify_blob_reference, verify_blob_bytes }`
  in `keytog-atproto`.
- The Research `K_keep_index_e = HKDF-SHA256(K_keep_e, vaultId, ...)` sketch is
  **not** implemented. The index uses a fresh random `ObjectDek` per index
  version wrapped under `K_keep_e` via the `XChaCha20Poly1305` DEK wrap with
  `KeepIndexAad`. This avoids a new `hkdf` dependency, reuses the vetted AEAD
  composition, and provides equivalent confidentiality.
- `keytog-core` never imports `keytog-atproto`. `KeepTrustPin` binds the
  repository DID, `vaultId`, `pk_recovery`, and enrolled
  `principal_device_did_key` from trusted enrollment input, never from Keep
  records.

### Public device enrollment (#76)

A new Keep or Castle device generates a v2 signer with `vault enroll` and signs
a public `DeviceEnrollment` v1 bundle: vault ID, zone, Castle member (Castle
only), device ID, P-256 signing `did:key`, XWing wrap public key, and the
current signed head CID/sequence. The signature is low-S P-256 over a fixed
`keytog/device-enrollment/v1` domain followed by canonical DRISL. The enrolling
`keep add-device` verifies the bundle against its current verified head before
building the `KeepDevice` entry and sealing the current epoch key to the bundle
wrap key; no private key of the new device reaches the enrolling process.
`VaultSession::open` accepts a non-principal signer and `keep_epoch_key`
authorizes it from the verified head: the device entry must be active, its
signing key must equal the signer, and a current-epoch device envelope must
exist. A second device can therefore write/read Keep, be the signer for Keep
revocation, and continue after revoking the original device.

The enrollment bundle is public, not a secret. Its self-signature proves
possession of the new signing key, not the device's human identity; the
enrolling operator must confirm the device ID and public keys out of band. The
head CID/sequence binding rejects a bundle after the head advances, but a
captured bundle remains replayable while that head is current and the device is
not yet enrolled. A fresh enrollment-generated signer carries a new Publisher
seed and does not inherit the original Town Publisher delegation.

New-member enrollment uses `vault enroll --new-member` on the new device. It
generates the member PUK locally and adds `newMember` to the public request:
PUK public key, PUK ID, generation `1`, current Castle epoch, expected successor
head sequence, and a device-signed `deviceEnvelope` self-wrap. The self-wrap
uses `DeviceEnvelope::seal_new_member` with explicit vault/member/device/PUK
and successor-sequence binding; the enrolling `castle add-member` verifies it
against the actual successor head (member/device active, matching PUK and
epoch/sequence, sender equal to the new device, signature valid) before
publishing the head, cenvelope, and carried self-wrap. The initial device
therefore never shares its signing or wrap seed with the enrolling device.

Residual risks are out-of-band device identity confirmation, replay while the
claimed head/epoch remains current, forward-only revocation, and dependence on
the enrolling device supplying the current head CID/sequence/epoch.

## Keep wire shapes

All records use the configurable `dev.keytog.*` placeholder (D2), deny
unknown fields, and carry no plaintext `createdAt` or `issuedAt`. Keep
signatures use timestamp-free metadata; logical times live only inside
ciphertext.

Per-object identifiers (`deviceId`, `objectId`) and per-object record `rkey`s
are 16 random bytes encoded as 26 lowercase base32 characters (`[a-z2-7]`, no
padding), reusing the Castle generator. Singleton records (`keepHead`,
`keepIndex`) use `rkey = "self"`. Every per-object Keep record (`kenvelope`,
`keepEpochLink`, `kitem`) carries its own random `rkey` inside the signed
value; the repository rejects an AT-URI whose rkey does not match. This closes
record relocation for Keep at the record layer, matching the Castle rule.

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

- `headSeq` starts at 1 and increments by 1. `epoch` starts at 1 and never
  decreases. `prev` is the previous head's ATProto Record CID; `null` at
  genesis (`headSeq == 1`) and required when `headSeq > 1`.
- Removed devices stay in `devices` with `removedAtSeq`. A device is active at
  sequence `s` when `addedAtSeq <= s` and (`removedAtSeq` is `null` or
  `s < removedAtSeq`). Every valid head requires at least one currently active
  device (`removedAtSeq == null`), no duplicate `deviceId`, `signingKey`, or
  `wrapKey`, and `devices.len() <= limits.max_devices <= MAX_HISTORY_DEVICES`
  (`16_384`).
- `pkRecovery` must equal `trust_pin.pk_recovery()` on every head. A head that
  changes it is rejected. There is no re-split in Phase 4.
- Signer authorization:
  - At `headSeq == 1` (genesis), the head must be signed by
    `trust_pin.principal_device_did_key()`, which must be an active device in
    `devices` with `addedAtSeq == 1`.
  - On any head transition (`check_successor` from `previous` at `headSeq` to
    `next` at `headSeq + 1`), `next` must be signed by a device that is active
    in `next` at `headSeq + 1` **and was already active in `previous` at
    `headSeq`**. A newly added device (`addedAtSeq == headSeq + 1`) cannot sign
    the head that adds itself, and a device removed at `headSeq + 1` cannot
    sign the head that removes it.
  - When verifying a head at `headSeq > 1` without a verified predecessor
    (`NoCheckpoint` or `Gap`), static `KeepHead::verify` requires the signer to
    be `trust_pin.principal_device_did_key()` (still active in `devices` with
    `addedAtSeq == 1`). A head signed by a later-added device is accepted only
    when verified through a contiguous `check_successor` chain rooted at the
    pinned principal device key.
- The head is the only signed source of device membership and current epoch.
  Envelopes never define membership.

### `dev.keytog.kenvelope` — random rkey

```json
{
  "$type": "dev.keytog.kenvelope",
  "vaultId": "…",
  "zone": "keep",
  "rkey": "…",
  "epoch": 3,
  "deviceId": "…",
  "wrapped": { "$bytes": "<1120-byte enc || 48-byte ciphertext>" },
  "senderDeviceId": "…",
  "senderHeadSeq": 7,
  "signatures": [KeepSignature]
}
```

- `deviceId` is `Some(KeepId)` (`"deviceId": "…"`) for a principal-device
  recipient and `None` (`"deviceId": null`) for the recovery recipient
  (`pk_recovery`).
- `wrapped` is an XWing HPKE envelope carrying the 32-byte `K_keep_e`.
  - When `deviceId` is `Some(id)`, its AAD is `KenvelopeAad` (binding `id`),
    and `Kenvelope::verify` checks that `id` exists in `head.devices()` and was
    active at `senderHeadSeq`.
  - When `deviceId` is `None`, its AAD is `KenvelopeRecoveryAad`, wrapped to
    `head.pk_recovery()`.
- In both cases, `1 <= epoch <= head.epoch()`, `1 <= senderHeadSeq <= head.head_seq()`,
  the sender device must be active at `senderHeadSeq`, and the signature is
  verified before `open_secret` runs. The opened key is returned as an
  `EpochKey` bound to `self.epoch` (and rejected if all-zero).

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

`wrappedPrevious` is XChaCha20-Poly1305 under `K_keep_toEpoch` (`EpochKey`
bound to `toEpoch`) and contains `K_keep_fromEpoch` (`EpochKey` bound to
`fromEpoch`). Require `fromEpoch >= 1`, `toEpoch == fromEpoch + 1`,
`toEpoch <= head.epoch()`, and `1 <= senderHeadSeq <= head.head_seq()`. One
accepted link per transition. The sender device signs; verify the signature
before unwrapping.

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
- `wrappedDek` is never null (72 bytes, XChaCha20-Poly1305 under the item's
  creation-epoch `EpochKey` with `KeepDekAad`). There are no grants in Keep.
- `Kitem::seal`, `Kitem::reseal`, and `Kitem::open_verified` verify that
  `epoch_key.epoch() == self.epoch` (`KeepError::EpochMismatch` otherwise) and
  reject all-zero keys.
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

- The index plaintext is `"KIP1" || index_len (u32 BE) || JSON`, where JSON is
  an object `{"entries": [{"objectId": "…", "rkey": "…"}]}` (or list of
  `KeepIndexEntry { object_id, rkey }`) with `deny_unknown_fields` and no
  duplicate `objectId` or `rkey`.
- `indexSeq` starts at 1 and increments by 1 per successful index update.
- `KeepIndex::verify` requires `indexSeq >= 1`, `1 <= epoch <= head.epoch()`,
  `1 <= senderHeadSeq <= head.head_seq()`, valid 1 MiB generic-MIME blessed
  CIDv1 `blobs` (`1..=64`), 72-byte `wrappedDek`, and a valid low-S signature by
  a device active at `senderHeadSeq`. Note that `index.epoch() < head.epoch()`
  is legal after a head epoch rotation before the next session writes the
  index; sealing a new index requires `epoch_key.epoch() == head.epoch()`, and
  consecutive index versions must satisfy `next.index_seq() == prev.index_seq() + 1`
  and `next.epoch() >= prev.epoch()`.
- The index chunks are sealed with `ZoneId::Keep`, `epoch = index.epoch()`, and
  a deterministic 16-byte `ObjectId` derived from `indexSeq`:
  `KeepIndex::object_id(index_seq) = ObjectId::new(*b"keepidx1" || index_seq.to_be_bytes())`
  (8 ASCII bytes `"keepidx1"` followed by 8 big-endian bytes of `index_seq`).
  Its per-version `ObjectDek` is wrapped under `K_keep_epoch` with
  `KeepIndexAad`.
- The index enumerates Keep objects without scanning the collection on routine
  reads: `list_objects` decrypts and parses the singleton `keepIndex`, while
  `load_object` still loads and verifies the target `kitem` itself.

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

And for `KeepIndex` `tck-frame/v1` chunks, `ObjectContext.object_id` is:

```text
KeepIndexObjectId = "keepidx1" (8 bytes ASCII) || indexSeq[8] (u64 BE)
```

Tests pin exact AAD bytes, `KeepIndexObjectId`, and deterministic HPKE/AEAD
outputs. The implementation uses shared encoders; it must not reconstruct AAD
at call sites.

## Key hierarchy

```text
KEEP
  K_root (never stored) ──derives──> (sk_recovery, pk_recovery)
  K_root ──split 3-of-5──> offline shares; K_root/sk_recovery zeroized
  pinned principal device ──signs──> genesis keepHead (headSeq=1)
  active device in head_s ──signs──> keepHead (headSeq=s+1), kenvelope, keepEpochLink, kitem, keepIndex
  K_root ──combine 3 shares──> sk_recovery ──unlocks──> K_keep_e (recovery kenvelope, deviceId=null)
  device XWing key ──unlocks──> K_keep_e (device kenvelope, deviceId=Some)
  K_keep_e ──opens signed link──> K_keep_{e-1} ──…──> K_keep_1
  K_keep_e ──wraps──> object DEK (kitem.wrappedDek)
  K_keep_e ──wraps──> index DEK (keepIndex.wrappedDek)
```

There is no arrow from any Castle key, PUK, or `K_castle_e` to any Keep key
(R2). `pk_recovery` is public. Recovery requires exactly `k` shares and the
pinned `pk_recovery` check.

## Core flows

### Genesis

1. Generate non-zero `K_root` from the OS CSPRNG (`RootSeed::generate`).
2. Derive `pk_recovery` via `XWingPrivateKey::from_root_seed(&K_root)` (and
   `shamir::recovery_public_key(&K_root)`).
3. Split `K_root` 3-of-5 (`shamir::split`, caller-supplied threshold/count,
   defaults 3/5).
4. Generate `K_keep_1` (`EpochKey::generate(1)`, non-zero) and register the
   initial principal device(s), including the pinned
   `trust_pin.principal_device_did_key()`.
5. Create `keepHead` (`headSeq=1`, `epoch=1`, `prev=null`, pinned
   `pkRecovery`), signed by the pinned principal device key, and obtain
   `VerifiedKeepHead`.
6. Create one device `kenvelope` (`deviceId = Some(id)`) per initial device
   plus one recovery `kenvelope` (`deviceId = None`), signed by the pinned
   principal device.
7. Seal the genesis `keepIndex` (`indexSeq=1`, `epoch=1`, empty entry list)
   with a fresh `ObjectDek` and upload its 1 MiB chunk through the MIME gate.
8. Run `KeepAuditor::audit` on the genesis set before writing records. Reject
   the write when `keepHead`, `keepIndex`, or any `kenvelope` already exists
   (`AlreadyExists`), then commit envelopes → `keepHead` → `keepIndex` as one
   `apply_writes_at` revision-CAS batch and re-read every record to verify the
   batch took effect. Both singletons and the full envelope set are preflighted
   because an interrupted pre-batch genesis leaves valid epoch-1 envelopes that
   a second ceremony would duplicate with different epoch keys. Append both
   `StoredKeepHead` and `StoredKeepIndex` to the local checkpoints. Zeroize
   `K_root` and `sk_recovery` before returning the genesis plan.
   `KeepRepository::initialize` is not idempotent: a retry after any partial
   staging returns `AlreadyExists` with no record written.

The core API returns `KeepGenesis` (head, envelopes, shares, and initial
`EpochKey`) while `K_root` and `sk_recovery` are zeroized inside `KeepGenesis::generate`.
No function stores `K_root` on disk or in a record.

### Add device

1. Start from a `VerifiedKeepHead<'_>` with `rollback_checked = true`.
2. An existing active device builds the successor head (`headSeq + 1`, same
   `epoch`, `prev = old_head_cid`) adding the new device (`addedAtSeq = headSeq + 1`),
   and signs the new head. The signer must have been active in the old head.
   A replacement device gets a fresh `deviceId`.
3. The active device wraps the current `K_keep_e` to the new device's
   `wrapKey` in a `kenvelope` (`deviceId = Some(new_id)`,
   `senderHeadSeq = headSeq + 1`) and signs it.
4. `KeepRepository::update_head` merges the old and new record sets, runs
   `KeepAuditor::audit(...).require_clean()?` before writing, writes the new
   `kenvelope`, then updates `keepHead` with `swap_cid = Some(old_head_cid)`
   (commit point), and appends the new head to `KeepHeadStore`. Failure before
   the head CAS leaves an envelope for an unknown device, which readers ignore.
5. The new device opens the current envelope, then follows backward
   `keepEpochLink` records for historical objects.

### Revoke device

1. Start from a `VerifiedKeepHead<'_>` with `rollback_checked = true`. Reject
   removal of the principal's last active device.
2. Generate non-zero `K_keep_{e+1}` (`EpochKey::generate(e + 1)`).
3. Using a surviving device that was active in the old head, sign the new head
   (`headSeq + 1`, `epoch + 1`, `prev = old_head_cid`) with the removed
   device's `removedAtSeq = headSeq + 1`. The removed device itself cannot sign
   this transition.
4. Create the signed `keepEpochLink` (`fromEpoch = e`, `toEpoch = e + 1`,
   `senderHeadSeq = headSeq + 1`), one device `kenvelope` per remaining active
   device, and one fresh recovery `kenvelope` (`deviceId = None`). Never create
   a `kenvelope` for the removed device.
5. `KeepRepository::update_head` audits the merged post-transition set before
   writing, stages the link and envelopes first, commits `keepHead` via
   `swap_cid`, and checkpoints the head.
6. The removed device keeps `K_keep_e` and old objects (forward-only) but
   cannot open `K_keep_{e+1}`, future objects, or future index versions sealed
   under `e + 1`.

### Rotate Keep epoch

Same as revoke-device without removing a device: a current active device
generates non-zero `K_keep_{e+1}`, signs `keepHead` (`headSeq + 1`,
`epoch + 1`), signs the `keepEpochLink` (`e -> e + 1`), and signs fresh device
and recovery `kenvelope`s. No Shamir ceremony.

### Keep write and session cadence

1. Generate a random non-zero `ObjectDek` and `objectId` (`KeepId`).
2. Build the `KBP1` header + content; seal with `ZoneId::Keep` and the current
   head epoch (`epoch_key.epoch() == head.epoch()`).
3. Wrap the DEK under the current `EpochKey` (`KeepDekAad`).
4. Upload every chunk through the fixed-attempt MIME gate. Every attempt
   re-seals the whole object with fresh nonces.
5. Write the `kitem` via `KeepRepository::append_item` (which re-checks the
   current `keepHead` CID and commits with a store-revision CAS) only after all
   blobs pass.
6. In `KeepSessionExecutor`, after all planned real and no-op `kitem` writes in
   the session succeed, build the updated `KIP1` index at `indexSeq + 1` under
   the current head epoch and a fresh `ObjectDek`, upload its chunks through
   the fixed-attempt MIME gate, and commit it via `KeepRepository::put_index`
   with `swap_cid = Some(old_index_cid)` and checkpoint it in `KeepIndexStore`.
   If a session has zero real `kitem` writes, the trailing index write is a
   no-op rewrite of the existing entry list at `indexSeq + 1` under a fresh
   `ObjectDek` and fresh nonces.
7. If a crash occurs after a `kitem` write and before `put_index` commits,
   `KeepRepository::rebuild_index` scans verified `kitem` records in the
   repository, reconstructs the `(objectId, rkey)` entry list, seals a new
   `KeepIndex` at `indexSeq + 1`, and commits it with `swap_cid`. The scan
   verifies records and signatures but downloads no blobs: the `kitem`
   signature binds its blob references and liveness is re-checked at
   `load_object`, so one withheld blob cannot wedge recovery. A duplicate
   `objectId` resolves deterministically (highest `senderHeadSeq`, then record
   CID) and the superseded rkeys are reported for `delete_item`.

### Recovery

1. Supply exactly `k` shares from one set (set ID must match).
2. `shamir::combine(shares, trust_pin.pk_recovery())` → `K_root`; derive
   `sk_recovery = XWingPrivateKey::from_root_seed(&K_root)`. Mismatch is
   `RecoveryKeyMismatch`, never a wrong seed.
3. Verify `keepHead` (`VerifiedKeepHead`) and verify the latest-epoch recovery
   `kenvelope` (`deviceId == None`) before unwrapping `K_keep_e` with
   `sk_recovery`.
4. Walk `keepEpochLink` backward (`e -> e - 1 -> ... -> 1`) via
   `resolve_epoch` / `recover_all_epochs`, verifying every link signature
   before every symmetric unwrap.
5. Zeroize `K_root` and `sk_recovery` immediately after unwrapping the latest
   epoch key. Do not auto-open objects.

### Crypto-shred (library, whole-Keep terminal)

1. Build a `KeepShredPlan` from the verified `KeepHead`, current `kenvelope`s,
   `keepEpochLink`s, and `keepIndex`, requiring an explicit `confirmed = true`
   guard (`KeepError::ShredNotConfirmed` when `false`; the CLI enforces the
   typed confirmation phrase in Phase 5).
2. `KeepRepository::shred(adapter, trust_pin, state, &plan, &mut keyring)`
   requires `&CheckedKeepState<'_>` (`rollback_checked = true`), re-checks the
   current `keepHead` CID on the adapter, deletes every `kenvelope`, every
   `keepEpochLink`, and the singleton `keepIndex` in a store-revision CAS
   batch (`apply_writes_at(Some(&revision), ...)`), and calls `keyring.shred()`
   to zeroize and clear all in-memory epoch keys.
3. Because both the recovery/device `kenvelope`s and the backward
   `keepEpochLink` chain are deleted and in-memory keys are zeroized, no epoch
   key can be resolved from the repository and surviving `kitem` blobs cannot
   be opened (key lookup returns `None`; unwrapping with a zeroized key fails
   with `KeepError::Authentication`; repository state load after shred fails
   with missing envelopes/index).

## Freshness and the Keep Auditor

`FileKeepHeadStore` is a local append-only JSONL log of verified
device-signed heads and their Record CIDs. `FileKeepIndexStore` is the local
append-only JSONL log of verified `keepIndex` records and their Record CIDs.
Neither is a PDS record.

- Owner-only (`0600` on Unix), `O_NOFOLLOW` on every open, file + parent
  directory `fsync` (`sync_directory`) with errors propagated, 16 MiB read cap.
- Both stores ignore a torn trailing line (missing final `\n`) on read and
  truncate/repair it (`repair_partial_line`) before the next append, matching
  the `SM-37` Castle checkpoint contract.
- `StoredKeepHead::new` / `from_parts` and `FileKeepHeadStore` verify the head
  signature and Record CID against `KeepTrustPin` on construction, before
  append, and on every line read from disk. The head store enforces monotonic
  contiguous `headSeq`, `prev == previous.cid`, non-decreasing `epoch`,
  equal-sequence CID equality, `pkRecovery` stability, and `check_successor`
  (including the prior-head active-signer rule) across consecutive lines.
- `StoredKeepIndex::new` / `from_parts` verify the index signature against
  `KeepTrustPin` and `&VerifiedKeepHead<'_>` and verify the Record CID.
  `FileKeepIndexStore` validates the Record CID, `vaultId`, `indexSeq`
  monotonicity (equal `indexSeq` requires equal CID; advancing `indexSeq` in
  the store requires `+1`), and epoch non-regression (`next.epoch >= prev.epoch`)
  on every line, and `KeepRepository::load_state` verifies the checkpointed
  index signature against the verified head.
- `load_state` checkpoint comparison runs independently for the head and the
  index:
  - No checkpoint → append baseline after full verification and audit, report
    status `NoCheckpoint` (`is_checked = false`).
  - Equal sequence → require equal Record CIDs and epochs (`Current`,
    `is_checked = true`).
  - Exactly `+1` sequence → for head, require `prev == checkpoint.cid` and
    `check_successor` against the checkpointed head; for index, require
    `epoch >= checkpoint.epoch`. Append and fsync before reporting `Advanced`
    (`is_checked = true`).
  - `>+1` sequence → report `Gap` (`is_checked = false`) and leave that
    checkpoint unchanged.
  - A verified transition whose append is refused at the store's byte cap →
    report `Capacity` (`is_checked = false`), keep the state readable, and
    refuse mutations. The cap is configurable with `open_with_cap`; it bounds
    the local rollback window, not readability.
  - All append-only JSONL stores share `keytog_atproto::append_log`: owner-only
    create, `O_NOFOLLOW`, capped read, raw-byte torn-tail truncation before
    UTF-8 decoding, repair-before-append, and `fsync`. The Keep, Castle, and
    Town-anchor stores cannot drift on those rules.
  - Lower sequence, equal-sequence CID mismatch, broken `prev`, or epoch
    regression → fail closed (`KeepError::HeadRollback`,
    `KeepError::HeadEquivocation`, `KeepError::IndexRollback`,
    `KeepError::IndexEquivocation`).
- `KeepState::rollback_checked()` is `true` iff **both** head and index
  checkpoint comparisons are checked (`Current` or `Advanced`). Mutations
  (`update_head`, `append_item`, `put_index`, `rebuild_index`, `shred`, and
  `KeepSessionExecutor::execute`) require `&CheckedKeepState<'_>`, obtained
  only via `KeepState::require_checked()`.

The `KeepAuditor` checks:

1. Head pin (`vaultId`, `zone == "keep"`, `pkRecovery`, repository DID, and
   signer authority), `headSeq`/`epoch` bounds, history limits, at least one
   active device, and no duplicate device IDs, signing keys, or wrap keys.
2. Every currently active device has a current-epoch `kenvelope`
   (`deviceId == Some(device_id)`).
3. A current-epoch recovery `kenvelope` (`deviceId == None`) is present.
4. No current- or future-epoch `kenvelope` exists for a removed device (or an
   unknown `deviceId`). Old-epoch envelopes for devices active at that old
   `senderHeadSeq` are historical and allowed.
5. `keepEpochLink` records form one unique, gap-free backward chain from
   `head.epoch()` down to `1` (`toEpoch = fromEpoch + 1`).
6. Every envelope and epoch link has an active sender device at
   `senderHeadSeq <= head.head_seq()` with a valid low-S P-256 signature.
7. The `keepIndex` record verifies against `head`, has `1 <= index.epoch() <= head.epoch()`,
   and satisfies checkpoint continuity when an index checkpoint is supplied.
8. Both `KeepRepository::initialize` and `KeepRepository::update_head` run
   `KeepAuditor::audit(...)?.require_clean()?` before writing any record to the
   adapter (`SM-39`).

Accepted limits: a PDS can withhold a link or blob; checkpoint gaps stay
unchecked; a local writer can rewrite the logs; a device-signing holder can
equivocate at equal sequence before a checkpoint is recorded.

## Write cadence and jitter

```rust
pub struct KeepCadence {
    pub upload_chunks_per_session: u16, // actual upload_blob calls, 1..=192
    pub records_per_session: u8,        // kitem writes + 1 trailing keepIndex write, 1..=64
    pub mime_attempts_per_object: u8,   // fixed 1..=3
    pub jitter: JitterPolicy,
}
```

Rules mirror Castle cadence with a mandatory trailing index write:

- Every successful Keep session performs `records_per_session` total record
  writes (`1..=64`): `0..=(records_per_session - 1)` `kitem` writes (real
  creates followed by no-op `kitem` rewrites) plus **exactly 1 trailing
  `keepIndex` CAS write** (`indexSeq + 1` under a fresh `ObjectDek` and current
  head epoch).
- Every object (each real `kitem`, each no-op `kitem`, and the trailing
  `keepIndex`) consumes `padded_chunk_count * mime_attempts_per_object` actual
  `upload_blob` calls.
- `KeepCadence::plan_session(real_items: &[u32], existing_items: &[u32], index_chunks: u32)`
  validates all power-of-two chunk costs (`1..=64`), reserves 1 record slot and
  `index_chunks * mime_attempts_per_object` upload slots for the trailing
  `keepIndex`, subtracts `real_items`, and fills the remaining
  `records_per_session - 1 - real_items.len()` record slots and remaining
  upload slots using `existing_items`. If `real_items` is empty, the trailing
  `keepIndex` write is a no-op index rewrite at `indexSeq + 1` under a fresh
  DEK. Unsatisfiable budgets fail with `KeepError::CadenceUnsatisfiable` before
  any I/O.
- `KeepSessionExecutor` in `keytog-atproto` runs every fixed MIME attempt for
  each `kitem` and for the trailing `keepIndex`, counts actual observed
  `adapter.upload_blob` calls (`SM-41`), verifies every returned `BlobRef` with
  `mime::verify_blob_reference`, uses the first complete all-generic attempt,
  applies `SessionDelay` jitter between uploads and record writes, and commits
  the trailing `keepIndex` last via `KeepRepository::put_index` (updating both
  the adapter with `swap_cid` and `KeepIndexStore`).

Jitter blurs when in a window a session happened; it does not hide that one
happened. Commit `rev` and firehose `time` are accepted leaks.

## Track A — Keep core (`keytog-core`, Seam 1)

### Slice 4.A1 — Shared primitives

**Test (Red):**

- Keep IDs/rkeys reuse the Castle base32 generator; a Keep write with unset
  `rkey` is rejected; AT-URI/rkey mismatch rejected before decryption.
- `KeepSignature` content CIDs match the data-model vector; no time field;
  `createdAt`/`issuedAt` in a Keep record is rejected.
- `KeepKeyring` stores `EpochKey`s by epoch, redacts `Debug`, zeroizes on drop
  and on `shred()`; no secret bytes in error text.
- `KeepTrustPin` enforces 1,216-byte `pk_recovery`, valid `VaultId`, non-empty
  `repository_did`, and valid P-256 `principal_device_did_key`.
- All five AAD encoders and `KeepIndex::object_id(index_seq)` (`b"keepidx1" || index_seq.to_be_bytes()`)
  match fixed byte vectors.
- Panic openers prove signatures run **before** `open_secret`/symmetric
  unwrap on every Keep path.

**Implementation (Green):**

- `keep` module tree, `KeepId` alias/wrapper, `KeepSignature`,
  `KeepTrustPin`, `KeepKeyring`, `KeepError`, shared-encoder AAD builders.

### Slice 4.A2 — Genesis and recovery

**Test (Red):**

- Genesis from `RootSeed::generate` yields `pk_recovery` checkable against
  `recovery_public_key`; 3-of-5 recovers `K_root`; wrong `pk_recovery` fails
  with `RecoveryKeyMismatch`.
- `Share` exposes `set_id()`, `threshold()`, and `count()` without changing the
  pinned 44-byte v1 encoding.
- Two shares alone remain consistent with every candidate byte
  (information-theoretic witness, reusing `shamir` candidate tests).
- Mixed sets, wrong counts, wrong `k`, duplicate IDs, forged share with valid
  CRC all rejected.
- All-zero `RootSeed` or `EpochKey` rejected (`InsecureKeyMaterial`).
- Genesis zeroizes `K_root`/`sk_recovery` (memory assertions + no record
  contains them).

**Implementation (Green):**

- `Share::{set_id, threshold, count}` getters in `shamir.rs`.
- `KeepGenesis::generate`, `recover_latest_epoch`, `recover_all_epochs`,
  zeroizing orchestration. No persistence of `K_root`.

### Slice 4.A3 — Head, `kenvelope`, and epoch links

**Test (Red):**

- Genesis head `headSeq=1`/`epoch=1`/`prev=null` signed by
  `trust_pin.principal_device_did_key()`; `pkRecovery` pin enforced; at least
  one active device required; `MAX_HISTORY_DEVICES` ceiling enforced.
- `VerifiedKeepHead<'a>` binds `&'a KeepTrustPin`; using a `VerifiedKeepHead`
  with a mismatched `KeepTrustPin` fails with `PrincipalSignerMismatch` /
  `RecoveryKeyMismatch` / `VaultMismatch`.
- Head transition (`VerifiedKeepHead::{add_device, revoke_device, rotate_epoch}`
  and `check_successor`) rejects `pkRecovery` change, epoch regression,
  duplicate device/key, vault/zone/`$type` mismatch, a signer that was not
  active in the *previous* head (e.g. a newly added device signing its own
  addition), or a removed signer.
- Uncheckpointed head at `headSeq > 1` signed by a non-pinned device is
  rejected by static `KeepHead::verify`.
- `Kenvelope` with `deviceId = Some(id)` uses `KenvelopeAad` and checks `id`
  against head devices; `deviceId = None` uses `KenvelopeRecoveryAad` and
  unwraps with `sk_recovery`.
- Each epoch transition has exactly one signed `keepEpochLink`; a new device
  opens a pre-join object via the backward chain; `EpochKey` epoch mismatch is
  rejected.
- Forged/removed sender rejected; AAD swaps (vault/epoch/device/senderSeq)
  rejected on both device and recovery paths.

**Implementation (Green):**

- `KeepHead`, `KeepDevice`, `KeepHistoryLimits`, pin-bound `VerifiedKeepHead<'a>`
  typestate, `Kenvelope` (device + recovery), `KeepEpochLink`,
  `resolve_epoch`, verify-before-open openers.

### Slice 4.A4 — `kitem`, `KBP1`, and index

**Test (Red):**

- `kitem` round-trip; tampered `wrappedDek`, wrong `EpochKey` epoch
  (`EpochMismatch`), wrong object/vault, or all-zero key rejected.
- `Kitem::reseal` requires `epoch_key.epoch() == item.epoch()` (creation epoch).
- `KBP1` header round-trip; no header bytes in the public record; blobs must
  be 1 MiB/generic/blessed CIDv1.
- Index `KIP1` round-trip (`KeepIndex::seal` / `open_verified`); `indexSeq`
  bounds; `KeepIndex::object_id(index_seq)` AAD binding; index DEK wrap AAD
  binding (`KeepIndexAad`); duplicate entry rejection.
- Cross-zone: Castle epoch key cannot open a Keep `kitem` or `keepIndex` (and
  vice versa).

**Implementation (Green):**

- `Kitem`, `KeepPayloadV1` (`KBP1`), `KeepIndex`, `KeepIndexPayloadV1` (`KIP1`),
  `KeepIndexEntry` types.

### Slice 4.A5 — Rotation, revocation, auditor, shred plan

**Test (Red):**

- Revoking one of N devices stages N-1 device envelopes + 1 recovery envelope
  + 1 epoch link; staged bytes below a documented bound; removing the last
  active device is rejected.
- Removed device opens old-epoch objects, fails on new ones and new indexes.
- Auditor rejects stale envelope, rolled-back/equivocating head or index,
  missing device/recovery envelope, missing/branched epoch link,
  removed-recipient envelope, duplicate keys, unknown sender, `pkRecovery`
  change, or `index.epoch() > head.epoch()`.
- Auditor accepts `index.epoch() < head.epoch()` when a head rotation occurred
  after the last index write.
- Gap returns `rollback_checked=false` and does not advance the checkpoint.
- `KeepShredPlan::build` requires `confirmed = true`, enumerates all
  `kenvelope`s, all `keepEpochLink`s, and `keepIndex`, and names all epochs
  `1..=head.epoch()`; `KeepKeyring::shred` zeroizes and removes all keys.

**Implementation (Green):**

- `VerifiedKeepHead::{add_device, revoke_device, rotate_epoch}`, `KeepRotation`,
  `KeepAuditor`, `compare_head_checkpoint`, `compare_index_checkpoint`,
  `KeepShredPlan`.

### Slice 4.A6 — Cadence and padding

**Test (Red):**

- `KeepCadence` validation, exact upload/record counts including the mandatory
  trailing `keepIndex` write (both when `real_items` is non-empty and when
  `real_items` is empty so the index write is a no-op rewrite at `indexSeq + 1`),
  unsatisfiable budgets, `JitterPolicy` bounds, minimum-bucket alignment via
  `seal_object_with_min_padding`.

**Implementation (Green):**

- `KeepCadence`, `KeepSessionPlan`, reuse of `JitterPolicy`.

### Slice 4.A7 — Vectors and gate-chain tests

**Test (Red):**

- `keep_vectors.json`: ATProto record and content CIDs for `keepHead`,
  device `kenvelope`, recovery `kenvelope`, `keepEpochLink`, multi-sig `kitem`,
  and `keepIndex`, repository binding, all five frozen AADs,
  `KeepIndexObjectId`, fixed `vaultId` hex, base32 ↔ raw ID pins.
- Full 8-row SPEC §17.2 truth table:
  1. Anonymous scraper with full PDS contents (Town read; Castle/Keep 0 bits)
  2. Honest PDS operator (Town read; Castle/Keep 0 bits)
  3. Hostile PDS operator (Town read + tamper detected; Castle/Keep 0 bits)
  4. Compliant Castle member holding `PUK_m` + `K_castle_e` + mousehole `grant`
     (Town read; Castle read; Keep 0 bits)
  5. Compromised Castle member device after revocation (Town read; Castle old
     epoch/granted only, new epoch blocked; Keep 0 bits)
  6. Principal on own enrolled device (Town/Castle/Keep read+write)
  7. Principal with all other devices and PDS offline via local replica (Town
     read/write; Keep read/write)
  8. Holder of 2-of-5 recovery shares (Town read; Castle/Keep 0 bits)
- R2: no Castle key (PUK, `K_castle_e`, `cenvelope` content, grant) opens Keep;
  no Keep key opens Castle; recovery shares are not Castle material.

**Implementation (Green):**

- `scripts/keep_vectors.mjs` with `@atproto/lex-json`/`@atproto/lex-cbor` 0.1.7
  and `multiformats` 13.4.2; checked-in fixture with reference versions noted.

## Track B — Keep storage (`keytog-atproto`, Seam 2)

### Slice 4.B1 — MIME gate reuse

**Test (Red):**

- `store_object_with_fixed_mime_attempts` and `verify_blob_reference` /
  `verify_blob_bytes` cover `kitem` and `keepIndex` objects; per-object fixed
  attempts; no `kitem`/index written on failure; size/CID failures do not retry.

**Implementation (Green):** No new gate; reuse `mime.rs` helpers for Keep zones
and add `StorageError::Keep(#[from] KeepError)`.

### Slice 4.B2 — Keep head + index checkpoints

**Test (Red):**

- Reopen preserves heads and indexes; monotonic contiguous sequences; equal-seq
  CID equality; `pkRecovery` stability; prior-head active-signer check across
  stored heads; `O_NOFOLLOW`, owner-only, file + directory `fsync` error
  propagation, 16 MiB cap; torn trailing line ignored on read and repaired
  before append; forged/unverified head or index rejected on `new`/`from_parts`,
  `append`, and read.

**Implementation (Green):**

- `StoredKeepHead`, `KeepHeadStore`, `FileKeepHeadStore`; `StoredKeepIndex`,
  `KeepIndexStore`, `FileKeepIndexStore`.

### Slice 4.B3 — Hostile Keep mutations

**Test (Red):**

- Delete/mutate a device or recovery `kenvelope`, serve a Castle `cenvelope` /
  `deviceEnvelope` as Keep material, rollback head or index, truncate epoch
  chain, relocate `kitem`/`kenvelope`/`keepEpochLink` rkey, override MIME,
  substitute `pkRecovery` or unpinned signer in head, swap index.
- Each fails with the expected `KeepError`/`StorageError`; relocated records
  fail with `RkeyMismatch`.

**Implementation (Green):**

- Extend `HostileMutation`/`HostilePdsAdapter` for Keep collections.

### Slice 4.B4 — `KeepRepository`

**Test (Red):**

- `initialize` audits the genesis set, preflights both singletons and the
  envelope collection, writes envelopes → head → index as one revision-CAS
  batch, verifies every write by re-reading it, then appends both checkpoints;
  a retry against an initialized or head-less partial vault returns
  `AlreadyExists` and stages nothing.
- `load_state` validates AT-URIs, collections, rkeys, signatures, limits;
  loads head, current `kenvelope`s, full epoch chain, and `keepIndex`; runs
  `KeepAuditor::audit`; sets `rollback_checked = true` only when **both** head
  and index checkpoints are checked.
- `update_head` requires `&CheckedKeepState<'_>`, merges old and new records,
  runs `KeepAuditor::audit` before writing any record (`SM-39`), stages
  envelopes/links first, CAS-updates `keepHead` with `swap_cid`, and appends
  to `KeepHeadStore`.
- Only `CheckedKeepState` can mutate. A stale `CheckedKeepState` after a head
  transition is rejected (`SM-38`). Two concurrent heads cannot both commit.
- Interrupted revocation leaves the old epoch current.

**Implementation (Green):**

- `KeepRepository`, `KeepLoadLimits`, `KeepState`, `CheckedKeepState`,
  `KeepUpdate`, staged writes with pre-commit audit and head/index commits.

### Slice 4.B5 — Object, index, and crash-recovery rebuild path

**Test (Red):**

- `append_item` verifies all blobs exist with exact size and raw CID before
  writing `kitem`, refuses an object identifier already named by a live
  `kitem` (`DuplicateObjectId`, from a caller-supplied `LiveKeepObjects` set
  built from the decrypted index plus `live_object_ids`), re-checks `keepHead`
  CID == `state.head_cid()`, and commits with a store-revision CAS
  (`apply_writes_at`).
- `put_index` verifies `keepIndex` and its blobs, requires
  `indexSeq == state.index().index_seq() + 1` and `epoch == state.head().epoch()`,
  re-checks `keepHead` CID == `state.head_cid()`, CAS-updates `keepIndex` with
  `swap_cid = Some(state.index_cid())`, and appends to `KeepIndexStore`.
- `rebuild_index` recovers from a simulated crash between `append_item` and
  `put_index` without reading any blob: scans all verified `kitem`s, resolves
  duplicate object identifiers deterministically, rebuilds the `KIP1` entry
  list at `indexSeq + 1`, commits via `put_index`, restores `list_objects`
  parity, and reports superseded rkeys. `delete_item` removes an orphan or
  superseded `kitem` and re-reads it to prove the deletion took effect.
- `list_objects` decrypts the singleton `keepIndex` (resolving historical epoch
  keys if the head rotated after the last index write) and returns verified
  `KeepIndexEntry` items; `load_object` verifies `kitem` CIDs/sizes/AAD/count/`objectId`
  and resolves historical epochs via verified `keepEpochLink`s.
- No plaintext name/timestamp in records or blob metadata.

**Implementation (Green):**

- `append_item`, `put_index`, `rebuild_index`, `load_object`, `list_objects`,
  `KBP1`/`KIP1` integration.

### Slice 4.B6 — Session executor, offline, shred, integration

**Test (Red):**

- Exact observed `upload_blob` and record counts (`kitem`s + 1 trailing
  `keepIndex` CAS write, including no-op `kitem` rewrites at creation epoch and
  no-op trailing `keepIndex` rewrite at `indexSeq + 1`); jitter recorded in
  bounds; all-attempts-fail writes nothing; transport/size/CID failure aborts
  without writing a record.
- `LocalReplicaAdapter` round-trips Keep records/blobs fully offline.
- `KeepRepository::shred` requires `CheckedKeepState`, re-checks head CID,
  deletes all `kenvelope`s, all `keepEpochLink`s, and `keepIndex`, and zeroizes
  `KeepKeyring`; post-shred `load_state` and `load_object` fail.
- Ignored live-PDS test writes/loads a valid head, device + recovery envelopes,
  epoch link, fixed-attempt `kitem`, `keepIndex`, and blob.

**Implementation (Green):**

- `KeepSessionExecutor` (reusing `SessionDelay` and `TokioSessionDelay`),
  `KeepRepository::shred`, integration + live tests.

## Completion criterion

All of the following pass:

1. Principal-device-signed genesis, device, and epoch changes verify against
   `KeepTrustPin` (`vault_id`, `pk_recovery`, `repository_did`,
   `principal_device_did_key`); `pk_recovery` cannot change, and every
   `headSeq + 1` signer must have been active in `headSeq`.
2. Revoking one of N devices stages N-1 device `kenvelope`s, one recovery
   `kenvelope`, and one `keepEpochLink`; `update_head` audits the merged set
   before writing, and one CAS head update commits.
3. A compromised/removed device cannot open future epochs or future
   indexes. Survivors open old objects via the backward chain. A new device
   opens pre-join objects without a grant (Keep has no grants).
4. The Keep Auditor rejects stale Keep envelopes, Castle-envelope
   substitution, broken head/epoch/index continuity, missing device/recovery
   coverage, revoked-recipient envelopes, duplicate keys, unknown or
   self-enrolling senders, and `pk_recovery` changes.
5. Every HPKE/symmetric unwrap follows signature verification. Cross-zone
   opens (Castle↔Keep) fail; the full 8-row SPEC §17.2 truth table passes.
6. 3-of-5 recovery reconstructs all epochs; wrong `pk_recovery`, wrong count,
   or mixed sets fail. Fewer-than-`k` shares alone leak 0 bits in the
   candidate-consistency witness; the public `pk_recovery` keeps recovery
   computational.
7. Exactly the configured observed blob-upload requests (every MIME attempt,
   including the trailing index) and `kitem` + trailing `keepIndex` writes
   occur per successful session; jitter is bounded. Relocated Keep records
   fail; no Keep record carries plaintext `createdAt`/`issuedAt`; per-object
   rkeys are random base32.
8. Offline `LocalReplicaAdapter` Keep read/write and `rebuild_index` recovery
   work with the PDS and Castle offline; whole-Keep library `shred` deletes all
   `kenvelope`s, `keepEpochLink`s, and `keepIndex`, zeroizes `KeepKeyring`, and
   makes surviving blobs unopenable.
9. Independent reference vectors cover every Keep record type,
   `KeepIndexObjectId`, and all five AADs.
10. No default test performs network I/O. The live-PDS Keep test is ignored
    and uses a protected password file.

## Risks and follow-ups

- Single-process contract inherited from SM-7/SM-8: cross-process Keep head
  or index writes need interprocess locking (Phase 5, SM-25).
- The singleton index (`keepIndex`) is a second commit point after `kitem`; a
  crash between `append_item` and `put_index` leaves a `kitem` on the adapter
  that is not yet listed in `keepIndex`. `KeepRepository::rebuild_index` is the
  explicit recovery transition (`SM-21`).
- Uncheckpointed loads (`NoCheckpoint` or `Gap`) at `headSeq > 1` require the
  pinned `principal_device_did_key` to remain the active signer until a
  contiguous checkpoint chain exists. Replacing the genesis principal device
  therefore requires an intact checkpoint chain (or a Phase 6 recovery/re-pin
  ceremony).
- `pk_recovery` immutability means a lost share set is unrecoverable in Phase 4
  by design. Re-split ceremonies (`SM-35`) and `SECURITY.md` runbooks ship in
  Phase 6.
- Current-epoch envelope authority is enforced against the verified tip and,
  when the retained head chain reaches the transition, the head sequence that
  introduced the epoch (`KeepError::EnvelopeAuthority`). A static or gapped
  load cannot prove when the epoch began, so a still-active device that
  pre-signed a future epoch is only caught once a contiguous chain exists;
  such loads cannot mutate (`CheckedKeepState` requires both checkpoints), and
  the scenario needs a compromised principal device — the threat revocation
  exists for. Phase 3 documents the weaker Castle analogue.
