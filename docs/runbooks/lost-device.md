# Runbook: lost or stolen device

## Scope

A principal device or a Castle member device is lost, stolen, or otherwise no
longer under the owner's control. The device may hold:

- the protected `keytog.signer.json`, which contains the TAK, Publisher, device
  signing seed, device wrap seed, and Castle/Keep device identifiers;
- the owner-only vault file and local replica;
- an app password or OAuth token;
- decrypted Castle or Keep plaintext.

The worst case is not a lost phone. A lost signer file can expose the Town
authority and Publisher keys as well as the device key. Branch accordingly.

## Symptoms

- The device is missing, stolen, or was accessed by someone else.
- A backup or inventory shows the protected signer file was stored on it.
- The device may have had an unlocked vault session or cached plaintext.
- The device held a recovery share, which it must not. Shares belong offline.

## Immediate containment

1. **Classify the loss.** Did the device hold the signer file? Did it hold
   recovery shares, app passwords, or decrypted data? Record the answer; it
   changes the severity.
2. **If the signer file was on the device**, assume the TAK, Publisher, and
   device keys are compromised. Open
   [`compromised-publisher.md`](compromised-publisher.md) and
   [`compromised-tak.md`](compromised-tak.md) immediately. A device revocation
   alone does not recover from a stolen TAK.
3. **Revoke the transport credentials.** Revoke the app password or OAuth
   session at the PDS, and change the account password if it was exposed. These
   are not keytog authority keys, but they can write to the repository.
4. **Revoke the device from Castle and Keep** using a surviving device. If the
   device belonged to another Castle member, that member must revoke it with
   their signer; the principal can revoke the whole member but cannot revoke
   another member's device without the member's current PUK.
5. **Do not use `keep rotate` or `castle rotate` alone for a lost device.**
   Rotation re-wraps the new epoch to every device or member still active in the
   head, including the lost one. Revoke the device first.
6. **Preserve evidence** if the device is recovered or if an investigation is
   required. Do not wipe it before capturing what is safe and lawful to capture.

## Commands

Set the protected paths and identifiers in the shell. Do not put secret values
in these variables.

```sh
VAULT=/absolute/path/keytog.vault.json
SIGNER=/absolute/path/keytog.signer.json
MEMBER_ID="<castle member id>"
CASTLE_DEVICE_ID="<castle device id>"
KEEP_DEVICE_ID="<keep device id>"
NEW_KEEP_DEVICE_ID="<replacement keep device id>"
NEW_DEVICE_SIGNING_SEED=/absolute/path/protected/new-device-signing.seed
NEW_DEVICE_WRAP_SEED=/absolute/path/protected/new-device-wrap.seed
EMPTY_BACKUP_DIR=/absolute/path/empty-backup-dir
PROTECTED_MANIFEST=/absolute/path/backup/manifest.json
PROTECTED_EVIDENCE=/absolute/path/backup/evidence.json
```

First inspect the current state. `doctor` shows the pinned identity, namespace,
checkpoint paths, recovery holders, and whether each checkpoint is
rollback-checked.

```sh
keytog --vault "$VAULT" --signer-file "$SIGNER" doctor
keytog --vault "$VAULT" --signer-file "$SIGNER" castle verify --zone castle
keytog --vault "$VAULT" --signer-file "$SIGNER" keep verify --zone keep
```

Revoke the principal device. Use the Castle member ID that owns the device. The
typed phrase is exact.

```sh
# Preflight first: no local or remote changes.
keytog --vault "$VAULT" --signer-file "$SIGNER" \
  castle revoke-device --member "$MEMBER_ID" --device "$CASTLE_DEVICE_ID" \
  --zone castle --confirm "revoke castle device $CASTLE_DEVICE_ID" --dry-run

# Commit the revocation. This rotates the member PUK and the Castle epoch.
keytog --vault "$VAULT" --signer-file "$SIGNER" \
  castle revoke-device --member "$MEMBER_ID" --device "$CASTLE_DEVICE_ID" \
  --zone castle --confirm "revoke castle device $CASTLE_DEVICE_ID"
```

Revoke the Keep device and rotate the Keep epoch.

```sh
keytog --vault "$VAULT" --signer-file "$SIGNER" \
  keep revoke-device --device "$KEEP_DEVICE_ID" --zone keep \
  --confirm "revoke keep device $KEEP_DEVICE_ID" --dry-run

keytog --vault "$VAULT" --signer-file "$SIGNER" \
  keep revoke-device --device "$KEEP_DEVICE_ID" --zone keep \
  --confirm "revoke keep device $KEEP_DEVICE_ID"
```

If the lost device belonged to another member and that member cannot revoke it,
the principal can revoke the whole membership. This also rotates the Castle
epoch. It is heavier than a device revocation and removes every device of that
member.

```sh
keytog --vault "$VAULT" --signer-file "$SIGNER" \
  castle revoke-member --member "$MEMBER_ID" --zone castle \
  --confirm "revoke castle member $MEMBER_ID" --dry-run

keytog --vault "$VAULT" --signer-file "$SIGNER" \
  castle revoke-member --member "$MEMBER_ID" --zone castle \
  --confirm "revoke castle member $MEMBER_ID"
```

If the lost device was the last active Keep device, `keep revoke-device`
refuses to remove it. If a protected backup of the current signer exists, add a
replacement device first, then revoke the lost device.

```sh
# On the replacement device, generate a signer and public Keep enrollment
# request bound to the current verified head.
keytog --vault "$VAULT" --signer-file "$NEW_SIGNER" \
  vault enroll --zone keep --device "$NEW_KEEP_DEVICE_ID" \
  --head-cid "$KEEP_HEAD_CID" --head-seq "$KEEP_HEAD_SEQ" \
  --request-out "$NEW_KEEP_ENROLLMENT"

# On an active device, enroll the replacement from the public request.
keytog --vault "$VAULT" --signer-file "$SIGNER" \
  keep add-device --device "$NEW_KEEP_DEVICE_ID" \
  --enrollment-file "$NEW_KEEP_ENROLLMENT" --zone keep

keytog --vault "$VAULT" --signer-file "$SIGNER" \
  keep revoke-device --device "$KEEP_DEVICE_ID" --zone keep \
  --confirm "revoke keep device $KEEP_DEVICE_ID"
```

If no protected copy of the signer exists, the current CLI has no clean-device
enrollment command. Use the recovery quorum and a reviewed library ceremony;
see [`lost-recovery-share.md`](lost-recovery-share.md) and the recovery gap in
`docs/reference/keep.md`.

After containment, take a fresh backup and checkpoint before any further
changes.

```sh
keytog --vault "$VAULT" --signer-file "$SIGNER" \
  backup create --dest "$EMPTY_BACKUP_DIR" --manifest "$PROTECTED_MANIFEST" \
  --evidence "$PROTECTED_EVIDENCE"
keytog --vault "$VAULT" --signer-file "$SIGNER" vault checkpoint --zone castle
keytog --vault "$VAULT" --signer-file "$SIGNER" vault checkpoint --zone keep
keytog --vault "$VAULT" --signer-file "$SIGNER" vault checkpoint --zone town
```

## Verification

- `castle verify` reports a higher `headSeq` and `epoch` than before the
  revocation, and `rollbackChecked` is `true`.
- `keep verify` reports a higher `headSeq` and `epoch`, and `rollbackChecked`
  is `true`.
- `doctor` still shows the expected `vaultId`, repository DID, namespace, and
  pinned keys. It should not show a changed pin.
- A fresh `castle list` and `keep list` still return the expected objects. A
  sample `castle read` or `keep read` succeeds on a surviving device.
- The removed device cannot read a new Keep epoch or a new Castle epoch. Its
  old-epoch reads remain possible by design.
- The revoked device cannot sign a new Keep head transition. A device that
  signs a record claiming an earlier `senderHeadSeq` is a historical-sender
  limitation, not a new-head authorization.

## Residual risk

- The lost device keeps every old epoch key and every plaintext it already
  decrypted. Revocation is forward-only.
- A removed device can create a record that names an earlier `senderHeadSeq`
  and still verify as a historical sender. Readers must show the claimed
  sequence and current membership.
- If the signer file was on the device, the TAK and Publisher keys are exposed.
  Device revocation does not fix that; vault supersession may be required.
- If the device held a recovery share, the share set is compromised. Rotating
  the Keep epoch does not invalidate shares; run `keep resplit` with the typed
  phrase `resplit keep recovery`. Old shares are not required for the new
  generation, and the old ones remain valid only for historical epochs.
- The local checkpoint is not an external witness. Local write access can
  rewrite it.
- The PDS may have copied records, blobs, or sessions before containment.
