# Runbook: compromised TAK

## Scope

The offline Town Authority Key (TAK) is stolen, copied, or used by someone
other than the principal. The TAK signs the Town manifest, Publisher
delegations, and local anchors. It also signs the Castle head, membership
changes, and PUK rotations.

A TAK cannot be rotated in place under the same `vaultId`: every client pins the
TAK key, and a replacement key under the same vault ID would be
indistinguishable from an attacker's key. The plan's recovery is **vault
supersession**: create a new vault with a new `vaultId'`, a new TAK, and new
records.

Keep is independent of the TAK under R2. A TAK compromise does not give the
attacker a Castle-key-to-Keep-key path. It does give the attacker Town and
Castle authority, and it may be combined with a stolen device or share.

## Symptoms

- A manifest, delegation, or `TownHead` appears with a TAK key or `manifestSeq`
  you did not authorize.
- A local anchor does not match the published manifest/head, or an anchor was
  rewritten.
- The TAK file or the signer file that contains it was accessed, copied, or
  stored on a lost device.
- A Castle head or `pukRotation` appears that the principal did not sign.
- A DID document or PDS endpoint changed unexpectedly. A PDS left in
  `rotationKeys` can cause this; see
  [`pds-in-rotation-keys.md`](pds-in-rotation-keys.md).

## Immediate containment

1. **Stop all Town, Castle, and Keep writes.** Quiesce every writer. Do not
   publish a "correction" entry with the compromised TAK.
2. **Preserve evidence.** Copy the old vault, signer file, manifest,
   `TownHead`, entry pages, anchors, Castle and Keep checkpoints, and relevant
   host logs to protected offline storage. Do not delete the old repository.
3. **Assume Town and Castle authority is compromised.** Old `town verify` and
   `castle verify` still report valid signatures because the attacker used a
   valid key. A valid signature from a compromised TAK is not trustworthy
   authority.
4. **Check Keep separately.** If the attacker also has a principal device
   signer, recovery shares, or an old Keep epoch key, Keep is compromised too.
   R2 protects against Castle keys, not against stolen Keep material.
5. **Do not try to rotate the TAK in place.** A new TAK under the old
   `vaultId` will fail the pin, and an attacker-signed manifest is
   indistinguishable from yours without an out-of-band identity change.
6. **Prepare the supersession.** Choose a new repository identity (one Town per
   repository), new vault paths, a new signer file, and a new share directory.
   Do not reuse the old `vaultId` or TAK.

## Commands

Back up and inspect the old vault read-only before creating the replacement.
The old Keep may still be readable with the old vault and signer.

```sh
OLD_VAULT=/absolute/path/old/keytog.vault.json
OLD_SIGNER=/absolute/path/old/keytog.signer.json
OLD_SHARE_DIR=/absolute/path/old/shares
OLD_BACKUP_DIR=/absolute/path/empty-old-backup
OLD_MANIFEST=/absolute/path/old-backup/manifest.json
OLD_EVIDENCE=/absolute/path/old-backup/evidence.json
OLD_RKEY="<old keep item rkey>"
PROTECTED_PLAINTEXT=/absolute/path/protected/old-keep-plaintext

NEW_VAULT=/absolute/path/new/keytog.vault.json
NEW_SIGNER=/absolute/path/new/keytog.signer.json
NEW_REPLICA=/absolute/path/new/replica
NEW_SHARE_DIR=/absolute/path/new/shares
NEW_DID="<new repository did>"
NEW_PDS="https://<pds>"
NEW_PAYLOAD=/absolute/path/new/payload.bin
NEW_BACKUP_DIR=/absolute/path/empty-new-backup
NEW_MANIFEST=/absolute/path/new-backup/manifest.json
NEW_EVIDENCE=/absolute/path/new-backup/evidence.json

keytog --vault "$OLD_VAULT" --signer-file "$OLD_SIGNER" doctor
keytog --vault "$OLD_VAULT" --signer-file "$OLD_SIGNER" town verify --zone town
keytog --vault "$OLD_VAULT" --signer-file "$OLD_SIGNER" keep verify --zone keep
keytog --vault "$OLD_VAULT" --signer-file "$OLD_SIGNER" \
  backup create --dest "$OLD_BACKUP_DIR" --manifest "$OLD_MANIFEST" \
  --evidence "$OLD_EVIDENCE"
```

If the old Keep signer and shares are still trusted, confirm recovery before
changing anything.

```sh
keytog --vault "$OLD_VAULT" --signer-file "$OLD_SIGNER" \
  keep recover --share-dir "$OLD_SHARE_DIR" \
  --share-id 1 --share-id 2 --share-id 3 --zone keep
```

Create the replacement vault with a new TAK, Publisher, device keys, Castle,
Keep, and recovery set. `vault init` generates a fresh random `vaultId`; the
vault, signer, and share paths must not already exist.

```sh
keytog --vault "$NEW_VAULT" --signer-file "$NEW_SIGNER" vault init \
  --repository-did "$NEW_DID" --pds-url "$NEW_PDS" \
  --replica-path "$NEW_REPLICA" --share-dir "$NEW_SHARE_DIR" \
  --recovery-threshold 3 --recovery-share-count 5 \
  --holder offline-card-1 --holder offline-card-2 --holder offline-card-3 \
  --holder offline-card-4 --holder offline-card-5
```

`vault init` has no `--dry-run`; it refuses an existing vault, signer, or
non-empty share directory. It stages keys and shares before publishing the
vault file. If it is interrupted, re-run only after checking which outputs
exist; do not overwrite them.

Publish a new genesis Town and write new Keep/Castle objects only after the new
vault verifies. The old Town is evidence, not a base to append to.

```sh
keytog --vault "$NEW_VAULT" --signer-file "$NEW_SIGNER" \
  town publish --payload-file "$NEW_PAYLOAD" --zone town
keytog --vault "$NEW_VAULT" --signer-file "$NEW_SIGNER" \
  keep write --payload-file "$NEW_PAYLOAD" --zone keep
keytog --vault "$NEW_VAULT" --signer-file "$NEW_SIGNER" \
  backup create --dest "$NEW_BACKUP_DIR" --manifest "$NEW_MANIFEST" \
  --evidence "$NEW_EVIDENCE"
keytog --vault "$NEW_VAULT" --signer-file "$NEW_SIGNER" doctor
```

There is no automatic Castle, Keep, or Town migration command. To carry Keep
content forward, read it with the old trusted vault and signer into protected
files, then write it into the new Keep. This changes the record, object ID,
logical timestamp, and possibly the payload header; it is a copy, not a
migration.

```sh
keytog --vault "$OLD_VAULT" --signer-file "$OLD_SIGNER" \
  keep list --zone keep --limit 100
keytog --vault "$OLD_VAULT" --signer-file "$OLD_SIGNER" \
  keep read --rkey "$OLD_RKEY" --output "$PROTECTED_PLAINTEXT" --zone keep
keytog --vault "$NEW_VAULT" --signer-file "$NEW_SIGNER" \
  keep write --payload-file "$PROTECTED_PLAINTEXT" --zone keep
```

Do the same for Castle only after accepting that old Castle authority is
compromised. Old Town content should be reviewed and republished deliberately,
not copied as if the old signatures still meant something.

## Verification

- The new vault `doctor` shows a different `vaultId`, TAK `did:key`,
  `pkRecovery`, repository DID, and checkpoint paths from the old vault.
- The new `town verify` passes against the new `TownTrustPin`; an old manifest
  or head fails against the new pin.
- The new `keep verify` reports a fresh genesis, `headSeq = 1`, `epoch = 1`,
  `rollbackChecked` is true, and the new recovery holders match the new set.
- The old `keep verify` still passes under the old pin when run with the old
  vault and signer. This is expected: the TAK is not in the Keep trust path.
- A sampled old Keep object decrypts with the old device or old shares. A
  sampled new Keep object decrypts only with the new device or new shares.
- The new recovery shares recover the new Keep. The old shares do not recover
  the new vault; they are bound to the old `pk_recovery` and old `vaultId`.
- The new backup verifies and the new local anchor records the new manifest and
  entry head.

## Residual risk

- **Old authority is permanently compromised.** The attacker can sign
  conflicting old-vault manifests, delegations, Castle heads, and anchors
  forever. Nothing in the old vault can revoke the old TAK.
- **Old Town and Castle records remain readable.** Town is public and Castle is
  encrypted, but the Castle authority (membership and epoch) is not trustworthy
  after the compromise.
- **Archived copies.** PDS, relays, AppViews, backups, and old devices may keep
  old records. Supersession creates a new identity; it does not delete the old
  one.
- **Keep is only as safe as its own keys.** If the attacker also has a device
  signer, a recovery share quorum, or an old `K_keep_e`, R2 does not protect the
  old Keep.
- **No trusted time.** You may not be able to prove which old records predate
  the compromise.
- **Contacts and verifiers must update the pin.** A new `vaultId`, TAK, and
  repository DID are a new trust bootstrap. An old pin intentionally rejects
  the new vault.
- **The new vault starts empty.** There is no automatic migration, and copying
  plaintext forward creates new records with new metadata.
