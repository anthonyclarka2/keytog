# Keep reference

**Zone:** principal-only encrypted zone, also called the Castle Keep.
**Status:** implemented through Phase 6 (2026-11-26), including `keep resplit`
and `supersededPkRecovery`. The project is pre-alpha and unaudited. The record
namespace is still the placeholder `dev.keytog`; writes are hard-blocked
unless the vault was initialized with `--allow-placeholder-namespace`.
**Audience:** the principal, principal devices, and the recovery quorum.

This page answers the operational questions from the document alone. The
normative decisions are in `CONTEXT.md` and `plans/PHASE-4.md`; where they
disagree with this page, the decision wins.

## Answers in one table

| Question | Answer |
| --- | --- |
| Who can read a Keep payload? | A principal device with a current device `kenvelope`, or an exact threshold of recovery shares from one set. A Castle member, PUK, or Castle epoch key has no path to a Keep key (R2). |
| Who can write? | An active device in the signed `keepHead`. The genesis head is signed by the pinned principal device. Every later head transition is signed by a device that was already active in the previous head. `pk_recovery` can unwrap but cannot sign; a share holder cannot write. The PDS cannot create a valid Keep record. |
| What does the PDS or Space host see? | Ciphertext for blobs and payloads, plus plaintext Keep metadata: device IDs and public keys, head sequence, epoch, `pkRecovery`, envelope recipients, object IDs, blob counts, and commit timing. It does not see filenames, media types, object names, or logical timestamps; those are inside `KBP1`/`KIP1` ciphertext. |
| Which keys and pins are required? | `KeepTrustPin` (repository DID, `vaultId`, `pk_recovery`, pinned principal device `did:key`), a local head checkpoint and index checkpoint for rollback checking, a device signing key and XWing wrap key, the current `K_keep_e`, and a per-object DEK. Recovery needs the share set and exactly `k` shares. |
| What happens on device loss? | The lost device keeps the old epoch keys and everything it already decrypted. `keep revoke-device` rotates the Keep epoch and excludes it from future epochs and future index versions. If it was the last active device, the recovery shares are needed; the current CLI has no clean-device enrollment command. |
| What is deliberately leaked? | The principal device set and public keys, head and epoch progress, `pkRecovery` and its superseded history, envelope recipients, object IDs, blob counts, and the commit `rev` and firehose time of every write. |

## What Keep is

Keep is the principal-only zone. It is encrypted with keys that no Castle
member receives through Castle membership. It can live in a personal Space or
as ciphertext in the public repository; a personal Space adds access control
and metadata isolation, not confidentiality from the Space host.

`vault init` prefers a Space when the pinned compatibility matrix returns
`Supported` for the PDS host, fails closed with exit code `2` on a stale matrix,
and falls back to public storage with a doctor-visible reason on an unsupported
host. Space placement requires `--space-did` and prints
"Access control only. The Space host can still read the bytes."

Keep records:

- `dev.keytog.keepHead`, singleton `rkey = "self"`: device-signed authority for
  the active device set, current epoch, `pkRecovery`, and any superseded
  recovery public keys.
- `dev.keytog.kenvelope`, random `rkey`: wraps `K_keep_e` to one device's XWing
  key (`deviceId` is a value) or to `pk_recovery` (`deviceId` is null).
- `dev.keytog.keepEpochLink`, random `rkey`: wraps `K_keep_{e-1}` under
  `K_keep_e`.
- `dev.keytog.kitem`, random `rkey`: one encrypted object with blob references,
  `objectId`, creation epoch, and a wrapped object DEK.
- `dev.keytog.keepIndex`, singleton `rkey = "self"`: the encrypted `KIP1`
  index of `(objectId, rkey)` entries. Every successful Keep session ends with
  a mandatory index write at `indexSeq + 1`.

The head is the only signed source of device membership and the current epoch.
Envelopes never define membership.

## Who can read a payload

| Reader | Can read Keep? | Why |
| --- | --- | --- |
| Active principal device | Yes, for the current epoch and every earlier epoch reachable through signed `keepEpochLink` records. | Its device wrap key opens its current `kenvelope`; `K_keep_e` unwraps object DEKs. |
| Recovery quorum | Yes, after reconstructing `K_root` and deriving `sk_recovery`. | Exactly `k` shares from one set unwrap the current recovery `kenvelope`. |
| Removed device | Yes for epochs and objects it already held. | It keeps old epoch keys. It cannot open a newer epoch or a newer index. |
| Castle member without a Keep device or shares | No. | There is no Castle-key-to-Keep-key path (R2). |
| Castle member who is also a Keep device holder | Yes, in the Keep-device role. | The read path is the Keep device key, not Castle membership. |
| PDS, Space host, relay | No usable plaintext. | It sees ciphertext and metadata. |
| Holder of fewer than `k` shares | No, information-theoretically. | The Shamir split reveals nothing about `K_root` below the threshold. |

`pk_recovery` is public. Anyone can see it; only a holder of `sk_recovery`,
derived from a reconstructed `K_root`, can unwrap the recovery envelope.

## Who can write

| Signer | May sign | Must not sign |
| --- | --- | --- |
| Pinned principal device at genesis | The genesis `keepHead` at `headSeq = 1`, its `kenvelope`s, and the genesis index. | A later head unless it remains active and follows the transition rules. |
| Active Keep device | `keepHead` transitions, `kenvelope`, `keepEpochLink`, `kitem`, and `keepIndex`. | A head that adds itself or removes itself; the signer must have been active in the previous head. |
| Recovery key `sk_recovery` | Nothing. It only unwraps a recovery `kenvelope`. | Any record signature. |
| Recovery share holder | Nothing. A share contributes to `K_root`; it is not a signing key. | Any record signature. |
| PDS `#atproto` key | Repo commits that carry records. | Any Keep signature or key wrap. |

Important consequences:

- A new device cannot sign the head that adds it. An existing active device
  signs that transition.
- A device removed at `headSeq + 1` cannot sign the head that removes it.
- An uncheckpointed or gap load at `headSeq > 1` must be signed by the pinned
  principal device. A later-added device is accepted only through a contiguous
  verified chain.
- The recovery path restores decryption. It does not create a new authorized
  writer.

## What the PDS and Space host see

| Item | Visible? |
| --- | --- |
| `keepHead` | Device IDs, signing and wrap public keys, `addedAtSeq`/`removedAtSeq`, `headSeq`, `epoch`, `pkRecovery`, and `supersededPkRecovery` entries, plus signatures. |
| `kenvelope` | Recipient device ID or null, epoch, sender device, `senderHeadSeq`, ciphertext length. |
| `keepEpochLink` | `fromEpoch`, `toEpoch`, sender device, `senderHeadSeq`, ciphertext. |
| `kitem` | `objectId`, creation epoch, blob references (CID, generic MIME, 1 MiB size), wrapped DEK, sender device, `senderHeadSeq`. |
| `keepIndex` | `indexSeq`, epoch, blob references, wrapped DEK, sender device, `senderHeadSeq`. |
| Blobs | Ciphertext only, exactly 1 MiB per chunk, generic MIME, content-addressed. |
| Filenames, media types, object names, logical timestamps | Inside `KBP1` ciphertext. Index entries are inside `KIP1` ciphertext. |
| Commit `rev` and firehose `time` | Visible for every write. |
| Space membership and ACL | Visible to the Space host. Personal Space policy is not configurable in the CLI. |

If Keep lives in the public repository, all of the metadata above is public.
If it lives in a Space, the host and credentialed Space members can read that
metadata. Neither location hides the device set or the epoch progress from the
host.

Record keys are random 26-character base32 values, and records carry no
plaintext `createdAt` or `issuedAt`. The head still reveals membership changes
through `addedAtSeq`/`removedAtSeq`, and the commit `rev` still reveals write
time.

## Records versus blobs

A Keep item is split into sealed 1 MiB chunks. The chunks are separate blobs;
the `kitem` record holds the `BlobRef` list, `objectId`, epoch, and wrapped DEK.
The encrypted `KIP1` index is itself one or more blobs referenced by the
singleton `keepIndex` record.

- The AAD binds `vaultId`, zone, epoch, `objectId`, chunk index, padded count,
  dummy flag, and nonce. The signed record-layer `rkey` prevents record
  relocation; the AAD does not bind `rkey`.
- Bucket padding hides the exact chunk count but not the power-of-two bucket.
- A CAR export contains records but no blobs. Backups must copy both.
- Deleting a record does not delete a blob. Deleting a blob does not delete
  copies held by the host, backups, or devices that downloaded it.
- A blob that fails CID verification is not opened.

## Keys, wrapping, epochs, and the index

```text
principal device signing key -> signed head, envelopes, items, index
principal device wrap key    -> opens current device kenvelope -> K_keep_e
K_root -> (sk_recovery, pk_recovery)
exactly k shares             -> K_root -> sk_recovery
sk_recovery                  -> opens current recovery kenvelope -> K_keep_e
K_keep_e                     -> opens keepEpochLink -> K_keep_{e-1} -> ...
K_keep_e                     -> unwraps kitem DEK and keepIndex DEK
object DEK                   -> opens the 1 MiB chunks
```

- `K_root` is a random 256-bit seed. It is never stored on a device or in a
  record. It is split into Shamir shares and zeroized.
- `pk_recovery` is derived from `K_root`; `sk_recovery` is derived only during
  recovery and zeroized after the latest epoch key is unwrapped.
- `K_keep_e` is a fresh random key per epoch. A new epoch is introduced by
  `keep revoke-device` or `keep rotate`.
- A `keepEpochLink` wraps the previous epoch key under the new one. Links go
  backward only. An old epoch key cannot open a newer epoch.
- A device or recovery envelope for an old epoch remains historical. Only a
  current-epoch envelope covers new writes.
- The encrypted index is authoritative for listing objects. A crash between a
  `kitem` write and the trailing index write is repaired by
  `keep rebuild-index`, which scans verified `kitem` records without downloading
  blobs.

Epoch rules:

- Genesis is epoch 1.
- Revoking a device or rotating increments the epoch by exactly one.
- The current epoch never decreases.
- A `kitem` names its creation epoch and must be opened with that epoch key.
- A current epoch key opens earlier objects through the link chain.
- An object written under epoch `e` is not re-encrypted by a later rotation.

## Recovery

Recovery requires exactly `k` shares from one split. The share set ID must
match, and the combined seed must derive the pinned `pk_recovery`. A wrong set,
wrong count, forged share, or wrong recovery key is an error, never a wrong
seed.

1. Combine exactly `k` shares into `K_root`.
2. Derive `sk_recovery`.
3. Verify the current recovery `kenvelope` (`deviceId = null`) against the
   verified `keepHead`.
4. Unwrap `K_keep_e`.
5. Verify and walk `keepEpochLink` backward to epoch 1.
6. Zeroize `K_root` and `sk_recovery`. Do not auto-open objects.

Recovery limits in the current CLI:

- `keep recover` uses the existing vault and signer, verifies the share set, and
  reports how many epochs were recovered. It does not write plaintext, export a
  key file, or enroll a new device.
- A fresh device with a new signer does not match `principal_device_did_key`
  and cannot open the vault session. Clean-device disaster recovery is not a
  turnkey Phase 5 flow.
- If every principal device is lost and the original signer file is lost, the
  shares alone prove the quorum can recover keys, but the current CLI has no
  command to provision a new authorized device. Treat that state as a recovery
  gap and keep an offline, protected copy of the signer material with the
  recovery plan, or plan a reviewed library ceremony.

A recovery share is not a password and not a backup. It is one piece of
`K_root`. It does not contain Keep plaintext, and it does not grant write
access.

## `pk_recovery` re-split

The re-split ceremony replaces a lost or compromised share set. The command is:

```sh
keytog --vault "$VAULT" --signer-file "$SIGNER" keep resplit \
  --share-dir "$NEW_SHARE_DIR" --threshold 3 --count 5 \
  --holder offline-card-1 --holder offline-card-2 --holder offline-card-3 \
  --holder offline-card-4 --holder offline-card-5 --zone keep \
  --confirm "resplit keep recovery"
```

The typed phrase `resplit keep recovery` is required even with `--yes`.
Old shares are not required: the command reads no old share and works after
every old share is lost. It needs an active principal device holding the current
`K_keep_e`.

Behavior:

- Generates a fresh `RootSeed`, a new `pk_recovery`, and new threshold/count
  shares in a new `generation-<set-id>` directory below `--share-dir`. The new
  share files are `0600` and the directory is `0700`.
- Rotates the Keep epoch to `e + 1`, creates one signed `keepEpochLink`, and
  wraps the new epoch key to every active device and to the new
  `pk_recovery`.
- Deletes the old recovery `kenvelope`s and appends the old `pk_recovery` to
  `keepHead.supersededPkRecovery` with the sequence and epoch at which it was
  superseded.
- Commits the new link, envelopes, deletions, and `keepHead` in one head-pinned
  store-revision batch, then publishes the new vault pin and checkpoints the
  new head.

Forward-only limit: the re-split protects epochs `>= e + 1`. An attacker who
already has old shares and captured old ciphertext can still decrypt epochs
`<= e`. It does not re-encrypt historical objects, and it does not recover
plaintext that was never stored in the repository. Keep the old shares only if
historical access is still wanted; a subset containing an old share fails the
`pk_recovery` check for the current epoch.

## Device loss and revocation

- **Lost device, another device active**: run `keep revoke-device` from a
  surviving device. It removes the device from the head, rotates `K_keep_e` to
  `e + 1`, creates a device `kenvelope` for each remaining active device and a
  fresh recovery envelope, and commits the new head. The lost device keeps old
  epoch keys and old objects.
- **Do not use `keep rotate` alone for a lost device**: rotation re-wraps the
  new epoch key to every device still active in the head, including the lost
  one. A device must be removed from the head to be excluded.
- **Lost device, principal's last device**: `keep revoke-device` refuses to
  remove the last active device. Use the recovery quorum and a protected copy
  of the principal signer, or follow the recovery gap note above.
- **Lost recovery share**: if at least `k` shares remain, the quorum still
  works, but the margin is smaller. Run `keep resplit` with the typed phrase
  `resplit keep recovery` to replace the set; the old shares are not required.
  A stolen share is different: rotating the Keep epoch does not invalidate
  shares, because shares reconstruct `K_root` and can unwrap the new recovery
  envelope. Only a re-split changes `pk_recovery` and the recovery envelopes.

## Crypto-shred

The library supports a whole-Keep terminal shred: it deletes every
`kenvelope`, every `keepEpochLink`, and the `keepIndex` under a head-pinned
store-revision compare-and-swap, then zeroizes the in-memory keyring. It
re-reads every deleted record before zeroizing. `kitem` ciphertext may remain,
but no key path remains in that repository.

The current CLI deliberately refuses `keep shred` until terminal replication
fencing is defined. It returns a configuration error. A working CLI shred is
not claimed.

Shredding is not deletion of every copy:

- The PDS, a Space host, S3 replicas, backup generations, filesystem snapshots,
  and members' downloads may retain ciphertext or keys.
- A successful shred only removes the key path in the repository it operates
  on. Anyone holding the old epoch keys, old shares, or a plaintext copy can
  still read what they hold.
- It is not secure erase of storage media. It cannot prove that a deleted key
  is unrecoverable from a disk, backup, or provider snapshot.

## Accepted leaks

The host sees the principal device set, public keys, head and epoch progress,
`pkRecovery` and superseded recovery keys, envelope recipients, object IDs, and
blob counts. It sees the commit `rev` and firehose time of every write. A Space
host also sees the Space ACL and request pattern. Record keys are random and
payload metadata is encrypted, but the write schedule and coarse object sizes
remain visible. Jitter blurs when a session happened; it does not hide that one
happened. See `docs/posture/leaks.md`.

## What is not claimed

Keep does not claim that Castle membership grants access, that a removed device
forgets old plaintext, or that revocation unshares old objects. It does not
claim that a fresh device can recover without an existing signer, or that
shredding reaches PDS copies, backups, or provider snapshots. It does not claim
metadata confidentiality from the Space host, constant-rate traffic, denial of
service resistance, or production readiness while `dev.keytog.*` is the
namespace. It does not claim that a
removed device cannot create an old-looking record with an earlier
`senderHeadSeq`; the signature checks only that the device was active at the
claimed sequence.

## Commands

The current CLI reads and writes a local replica (`LocalReplicaAdapter`). The
PDS and Space adapters exist in `keytog-atproto`, but Keep CLI commands do not
upload to them in Phase 5.

```sh
# Write one Keep item. A trailing encrypted index write is mandatory.
keytog --vault "$VAULT" --signer-file "$SIGNER" \
  keep write --payload-file "$PAYLOAD" --zone keep

# Add an authorized device using protected seed files.
keytog --vault "$VAULT" --signer-file "$SIGNER" \
  keep add-device --device "$DEVICE_ID" \
  --device-signing-key-file "$PROTECTED_SIGNING_SEED" \
  --device-wrap-key-file "$PROTECTED_WRAP_SEED" --zone keep

# Revoke a device and rotate the Keep epoch.
keytog --vault "$VAULT" --signer-file "$SIGNER" \
  keep revoke-device --device "$DEVICE_ID" --zone keep \
  --confirm "revoke keep device $DEVICE_ID"

# Rotate the epoch without changing the device set.
keytog --vault "$VAULT" --signer-file "$SIGNER" keep rotate --zone keep \
  --confirm "rotate keep epoch"

# Verify the head, envelopes, epoch links, index, and objects.
keytog --vault "$VAULT" --signer-file "$SIGNER" keep verify --zone keep

# Recover epoch keys from an exact threshold share subset.
keytog --vault "$VAULT" --signer-file "$SIGNER" \
  keep recover --share-dir "$SHARE_DIR" --share-id 1 --share-id 2 --share-id 3 \
  --zone keep

# Replace a lost or compromised share set. No old share is required.
keytog --vault "$VAULT" --signer-file "$SIGNER" \
  keep resplit --share-dir "$NEW_SHARE_DIR" --threshold 3 --count 5 \
  --holder alice --holder bob --holder carol --holder dave --holder erin \
  --zone keep --confirm "resplit keep recovery"

# Rebuild the encrypted index after an interrupted session.
keytog --vault "$VAULT" --signer-file "$SIGNER" keep rebuild-index --zone keep

# Write an explicit local Keep checkpoint.
keytog --vault "$VAULT" --signer-file "$SIGNER" vault checkpoint --zone keep
```

`keep shred` exists in the argument parser but is refused with a configuration
error until terminal replication fencing is implemented. `keep resplit` is
available; it requires the typed phrase `resplit keep recovery` and does not
read the old share set.

## Related

- `docs/reference/town.md` and `docs/reference/castle.md`
- `docs/posture/leaks.md`
- `docs/runbooks/lost-device.md`
- `docs/runbooks/lost-recovery-share.md`
- `docs/runbooks/compromised-tak.md`
- `SECURITY.md`
- `ONTOLOGY.md`
