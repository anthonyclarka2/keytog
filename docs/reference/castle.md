# Castle reference

**Zone:** shared encrypted zone, also called Ramparts.
**Status:** implemented through Phase 5. The project is pre-alpha and
unaudited. The record namespace is still the placeholder `dev.keytog`.
**Audience:** active Castle members and the principal.

This page answers the operational questions from the document alone. The
normative decisions are in `CONTEXT.md` and `plans/archive/PHASE-3.md`; where they
disagree with this page, the decision wins.

## Answers in one table

| Question | Answer |
| --- | --- |
| Who can read a Castle payload? | An active Castle member holding the current PUK generation, or a device holding that member's PUK. A whole-Castle item is readable by every active member at its creation epoch. A mousehole item is readable by the recipient named in its `grant` and by the sender that kept the DEK. Removed members keep the old keys and objects they already had. |
| Who can write? | The TAK signs the Castle head, membership changes, and PUK rotations. Principal devices sign `cenvelope` and `castleEpochLink` records. Member devices sign their own `deviceEnvelope` records and their object writes. A `grant` is created by the item's sender member or the principal. The PDS cannot create a valid Castle record. |
| What does the PDS or Space host see? | Ciphertext for blobs and object content. It also sees plaintext Castle metadata: the head's member/device IDs and public keys, epochs, envelopes, recipient IDs, object IDs, blob counts, and commit timing. It does not see filenames, media types, or logical timestamps; those are inside `CKP1` ciphertext. |
| Which keys and pins are required? | The `TownTrustPin` (repository DID, `vaultId`, TAK `did:key`) for the TAK-signed head; a local Castle head checkpoint for rollback checking; a member device signing key and XWing wrap key; the member PUK; the current `K_castle_e`; and a per-object DEK. |
| What happens on device loss? | The lost device keeps the old PUK and epoch keys it held. Revoking it rotates the member PUK and the Castle epoch, so it cannot read future epochs or new mousehole grants. It can still read old objects. Castle has no recovery quorum; losing every principal device can block the next membership or epoch ceremony. |
| What is deliberately leaked? | The membership/device graph, public keys, PUK generations, epochs, recipient IDs for envelopes and grants, object IDs, blob counts, and the commit `rev` and firehose time of every write. |

## What Castle is

Castle is a key boundary layered over one or more ATProto storage locations.
It can live in the public repository as ciphertext, or in a Space for metadata
isolation. A Space is access control, not confidentiality: its host reads every
record and blob it serves.

Castle records:

- `dev.keytog.castleHead`, singleton `rkey = "self"`: TAK-signed authority for
  current members, devices, PUK generations, and current epoch. It retains
  bounded history with `addedAtSeq` and `removedAtSeq`.
- `dev.keytog.cenvelope`, random `rkey`: wraps `K_castle_e` to one member PUK.
- `dev.keytog.deviceEnvelope`, random `rkey`: wraps a member PUK seed to one
  device's XWing key.
- `dev.keytog.pukRotation`, random `rkey`: TAK-signed link wrapping an old PUK
  seed to a new PUK generation.
- `dev.keytog.castleEpochLink`, random `rkey`: signed link wrapping
  `K_castle_{e-1}` under `K_castle_e`.
- `dev.keytog.citem`, random `rkey`: one encrypted object. It carries blob
  references, `objectId`, `epoch`, a wrapped DEK for a whole-Castle item, or a
  null `wrappedDek` for a mousehole item.
- `dev.keytog.grant`, random `rkey`: wraps one object DEK to one active member
  PUK for a mousehole item.

The head is the only signed source of membership and the current epoch.
Envelopes do not define membership.

## Who can read a payload

| Reader | Whole-Castle item | Mousehole item |
| --- | --- | --- |
| Active member with current PUK | Yes, for every epoch at or before the object's creation epoch, through the backward epoch link chain. | Yes, if a `grant` names that member and its PUK generation. |
| Active member without a grant | Yes for a whole-Castle item. | No. |
| Removed member | Yes for objects it could read before removal. Old keys and decrypted copies survive. | Yes for grants it already held; no new grants. |
| Principal device | Yes for a whole-Castle item. | Yes when the principal is the sender or the grant recipient. |
| Castle member who is not the sender or recipient | No for a mousehole item. | No. |
| Counterparty outside Castle | No. External grants are deferred. | No. |
| PDS, Space host, relay | No usable plaintext. It sees ciphertext and metadata. | No usable plaintext. It sees the `grant` recipient ID and object ID. |

Castle has no Keep key and no path from a PUK or Castle epoch key to a Keep
epoch key (R2). Being a Castle member does not grant Keep access.

## Who can write

| Signer | May sign | Must not sign |
| --- | --- | --- |
| TAK (offline) | `castleHead`, `pukRotation`, membership and epoch transitions. | Routine `citem` or `grant` writes. |
| Principal device | `cenvelope`, `castleEpochLink`, its own `deviceEnvelope`, and object writes. | Another member's PUK wrap. |
| Member device | Its own `deviceEnvelope`, `citem`, and a `grant` for an item it sent. | The TAK-signed head or another member's PUK. |
| PDS `#atproto` key | Repo commits that carry records. | Any Castle signature or key wrap. |

Rules enforced by the core and repository:

- A device must be active in the verified head at the claimed `senderHeadSeq`.
- A `cenvelope` sender must be an active principal device at `senderHeadSeq`.
- A `deviceEnvelope` sender must be a device of the same member.
- A `grant` sender must be the item's sender member or the principal.
- A grant recipient must be an active member at `senderHeadSeq`, with the PUK
  generation in effect there.
- A removed member or superseded PUK generation cannot receive a new grant.
- The head signature covers membership and the epoch. The verifier rejects a
  head that skips a prior-head active signer or changes authority unexpectedly.
- Routine object writes do not need the TAK. Membership and epoch changes do.

## What the PDS and Space host see

| Item | Visible? |
| --- | --- |
| `castleHead` | Member IDs, device IDs, signing and wrap public keys, PUK IDs and public keys, PUK generations, `addedAtSeq`/`removedAtSeq`, current epoch, head sequence, TAK signature. |
| `cenvelope` | Recipient `memberId`, `pukId`, generation, epoch, sender device, `senderHeadSeq`, ciphertext length. |
| `deviceEnvelope` | Device ID, member ID, PUK ID, generation, sender, `senderHeadSeq`, ciphertext length. |
| `pukRotation` | Member ID, PUK IDs, generation, `headSeq`, ciphertext, TAK signature. |
| `castleEpochLink` | `fromEpoch`, `toEpoch`, sender device, `senderHeadSeq`, ciphertext. |
| `citem` | `objectId`, `epoch`, blob references (CID, generic MIME, 1 MiB size), wrapped DEK or null, sender device, `senderHeadSeq`. |
| `grant` | `objectId`, epoch, recipient member and PUK generation, sender device, `senderHeadSeq`, ciphertext. |
| Blobs | Ciphertext only, exactly 1 MiB per chunk, generic MIME, content-addressed. |
| Filenames, media types, logical timestamps | Inside the `CKP1` header in ciphertext. |
| Commit `rev` and firehose `time` | Visible for every write. |
| Space membership and ACL | Visible to the Space host and, depending on policy, to Space members. `publishMembers` is false in the default Castle Space policy. |

Record keys are random 26-character base32 values, not TIDs. That removes the
record key as a creation-time signal. It does not remove the commit `rev` or the
firehose time.

## Records versus blobs

A Castle item is split into sealed chunks. Each chunk is uploaded as a separate
1 MiB blob and referenced from the `citem` or `grant` record. The record and the
blobs are separate objects with separate CIDs.

- The record layer carries the signed `rkey`, `objectId`, epoch, sender, and
  blob references. A repository rejects an AT-URI whose `rkey` differs from the
  signed value.
- The blob layer is the `tck-frame/v1` ciphertext. The AAD binds `vaultId`,
  zone, epoch, `objectId`, chunk index, padded count, dummy flag, and nonce,
  but not `rkey` or the AT-URI. The record-layer `rkey` is the relocation
  defense.
- A CAR export contains records but no blobs. Backups must copy both.
- Deleting a `citem` record does not delete the blobs. Deleting a blob does not
  remove copies held by the host, backups, or members who downloaded it.

## Keys, wrapping, and epochs

```text
member device signing key -> signed envelopes and items
member device wrap key    -> opens deviceEnvelope -> PUK seed
PUK_m,g                   -> opens cenvelope -> K_castle_e
K_castle_e                -> opens castleEpochLink -> K_castle_{e-1} -> ...
K_castle_e                -> unwraps wrappedDek in a whole-Castle citem
object DEK                -> opens the 1 MiB chunks
grant                     -> object DEK wrapped to one member PUK
```

The hierarchy is one-way:

- A device unlocks its member PUK. Adding a device wraps the same PUK to the
  new device, so device addition is O(1) in members.
- A PUK unlocks the current Castle epoch key. A newer PUK generation can open
  older PUK generations through signed `pukRotation` records.
- A new `K_castle_e` wraps the previous epoch key in one `castleEpochLink`.
  Current and new members can walk backward to old whole-Castle objects.
- An old epoch key cannot open a newer epoch. Epoch links are backward only.
- A whole-Castle write is one DEK wrap under the current epoch key, so it is
  O(1) in members.
- Revocation is O(N) in members: rotate the epoch and create one `cenvelope`
  per remaining member.

Adding a member creates a PUK generation, wraps the current castle epoch key to
it, and adds the member to a TAK-signed head. The new member can follow epoch
links backward for earlier whole-Castle objects.

Rotating or revoking changes the head sequence and, for revocation, the epoch.
The current epoch never decreases. The head is the source of truth; an envelope
for a member not active in the head is ignored.

## Grants

A mousehole grant shares one object with one active Castle member without
re-encrypting the object or sharing the whole Castle.

- A mousehole `citem` has `wrappedDek = null`.
- The `grant` wraps the object DEK to the recipient member's PUK with HPKE.
- The grant AAD binds `vaultId`, zone, `objectId`, epoch, `memberId`, `pukId`,
  `pukGeneration`, sender device, and `senderHeadSeq`.
- A grant is valid only for an active member and the PUK generation in effect at
  the grant's `senderHeadSeq`.
- Grants survive later revocation. A device that held the recipient PUK can
  still open an old grant.
- External counterparties are deferred. Phase 3 and Phase 5 grants target
  active Castle members only.
- A grant record reveals the recipient member ID and the opaque object ID. It
  does not reveal a filename.

## Write path

1. Load and verify the Castle head against the `TownTrustPin` and the local head
   checkpoint. Mutations require a rollback-checked state.
2. Unwrap the current Castle epoch key through the device PUK and `cenvelope`.
3. Build the plaintext: `"CKP1" || header_len || JSON header || content`. The
   header holds logical timestamps, name, media type, part links, and kind.
4. Generate a fresh `objectId` and object DEK. Seal the chunks with the current
   Castle epoch and bucket-pad the count. Upload every chunk through the
   fixed-attempt MIME gate.
5. Write the `citem`. For a whole-Castle item, wrap the DEK under the current
   epoch key. For a mousehole item, write a `grant` to the recipient PUK and
   keep the DEK in the protected output for the sender.
6. The repository verifies the new record and head binding and commits with a
   compare-and-swap on the store revision. The head CAS is the commit point for
   membership and epoch changes. It is not an atomic multi-record batch.

A session uses a fixed record and upload budget with jitter. Every attempt
consumes the budget. Jitter blurs when a session happened, not whether one
happened.

## Device loss, revocation, and recovery

- **Lost member device**: revoke the device. The ceremony rotates that member's
  PUK and the Castle epoch, creates a `cenvelope` for each remaining member,
  creates a `deviceEnvelope` for each surviving device of the affected member,
  and updates the TAK-signed head. The lost device cannot read future epochs.
  It keeps the old epoch keys and everything it already decrypted.
- **Lost device of another member**: the principal cannot revoke that member's
  device without the member's current PUK. The options are for the member to
  revoke its own device with its signer, or for the principal to revoke the
  whole member. Revoking the whole member also rotates the epoch.
- **Lost principal device**: a surviving principal device can revoke it. If no
  principal device survives, the principal cannot sign the new `cenvelope` or
  epoch link needed for a rotation. Castle has no recovery quorum. Plan for at
  least two principal devices.
- **Compromised member**: revoke the member. This stops future Castle epochs
  and new grants. It does not unshare objects, grants, or keys the member
  already had.
- **Lost recovery share**: Castle does not use Shamir shares. Recovery shares
  belong to Keep only.
- **Compromised TAK**: the Castle head is TAK-signed, so Castle authority is
  compromised too. Keep remains independent under R2. See
  `docs/runbooks/compromised-tak.md`.

A Castle checkpoint detects rollback relative to the last local checkpoint only
when the next head directly links to it. A sequence gap stays unchecked and is
not advanced. Local write access can rewrite the checkpoint log.

## Accepted leaks

The Castle head is intentionally public in a public repository. It exposes the
member and device set, public keys, PUK generations, epochs, and membership
changes. Envelopes expose recipient IDs and generations. Citems and grants
expose object IDs, epochs, sender device IDs, and blob counts. The host sees
commit `rev` and firehose time. Record keys are random, records carry no
plaintext `createdAt` or `issuedAt`, and names/timestamps are inside `CKP1`.

The blob count reveals a size bucket: bucket padding hides the exact size but
not the power-of-two bucket. The host can correlate writes by session and
device. There is no cover traffic.

## What is not claimed

Castle does not claim that revocation unshares existing objects, that a removed
holder forgets plaintext, or that old ciphertext becomes unreadable. It does
not claim per-object revocation, external counterparty grants, membership
anonymity, metadata confidentiality from the Space host, or constant-rate
traffic. It does not claim that a removed device cannot create an old-looking
record that names an earlier `senderHeadSeq`; readers must show the claimed
sender sequence and current membership. It does not claim production readiness
while `dev.keytog.*` is the namespace.

## Commands

The current CLI reads and writes a local replica (`LocalReplicaAdapter`). The
PDS and Space adapters exist in `keytog-atproto`, but Castle CLI commands do not
upload to them in Phase 5.

```sh
# Whole-Castle write. Readable by every active Castle member.
keytog --vault "$VAULT" --signer-file "$SIGNER" \
  castle write --payload-file "$PAYLOAD" --whole-castle --zone castle

# Mousehole write to one active member. Keep the DEK output protected.
keytog --vault "$VAULT" --signer-file "$SIGNER" \
  castle write --payload-file "$PAYLOAD" --recipient "$MEMBER_ID" \
  --dek-out "$PROTECTED_DEK" --zone castle

# Grant the saved DEK to the recipient.
keytog --vault "$VAULT" --signer-file "$SIGNER" \
  castle grant --recipient "$MEMBER_ID" --rkey "$CITEM_RKEY" \
  --dek-file "$PROTECTED_DEK" --zone castle

# Verify the head, envelopes, epoch links, and object authorization.
keytog --vault "$VAULT" --signer-file "$SIGNER" castle verify --zone castle

# Read and decrypt one item to a protected destination.
keytog --vault "$VAULT" --signer-file "$SIGNER" \
  castle read --rkey "$CITEM_RKEY" --output "$PROTECTED_OUTPUT" --zone castle
```

Revocation and rotation require a typed confirmation phrase. Use `--dry-run`
first; it performs preflight and writes nothing.

```sh
# Own member's device, or a device you can authenticate with the member PUK.
keytog --vault "$VAULT" --signer-file "$SIGNER" \
  castle revoke-device --member "$MEMBER_ID" --device "$DEVICE_ID" \
  --zone castle --confirm "revoke castle device $DEVICE_ID"

# Revoke a whole member. Stops future epochs; old objects remain readable.
keytog --vault "$VAULT" --signer-file "$SIGNER" \
  castle revoke-member --member "$MEMBER_ID" --zone castle \
  --confirm "revoke castle member $MEMBER_ID"

# Rotate the epoch without changing membership.
keytog --vault "$VAULT" --signer-file "$SIGNER" castle rotate --zone castle \
  --confirm "rotate castle epoch"

# Write an explicit local Castle checkpoint.
keytog --vault "$VAULT" --signer-file "$SIGNER" vault checkpoint --zone castle
```

## Related

- `docs/reference/town.md` and `docs/reference/keep.md`
- `docs/posture/leaks.md`
- `docs/runbooks/lost-device.md`
- `SECURITY.md`
- `ONTOLOGY.md`
