# Runbook: lost or stolen recovery share

## Scope

One or more Keep recovery shares are lost, destroyed, or no longer trusted. A
recovery share is one 44-byte Shamir piece of `K_root`. It is not a Keep
password and not a backup. Keep requires exactly `k` shares from one set.

This runbook uses the Phase 6 `keep resplit` command, which is shipped and
requires the typed phrase `resplit keep recovery`. Old shares are not required:
the ceremony reads none of them and works after every old share is lost.

## Symptoms

- A holder reports a lost, destroyed, or unreadable share.
- A share was photographed, copied to a chat, cloud drive, or laptop, or its
  storage is no longer trusted.
- The holder roster in `doctor` no longer matches who can actually produce a
  share.
- Fewer than `k` shares are known to be available.
- A share set ID or holder label does not match the vault record.

## Immediate containment

1. **Classify the incident: lost or stolen.** A lost share is an availability
   problem. A stolen or copied share is a confidentiality problem.
2. **Do not collect shares digitally.** Do not email, chat, or upload shares to
   recover from the incident. Use the offline media or a reviewed offline
   ceremony.
3. **Check the remaining quorum.** `doctor` reports the set ID, threshold, share
   count, and holder labels. Confirm that at least `k` independent, trustworthy
   shares still exist.
4. **If the share was stolen, assume the recovery set is compromised.** Rotating
   the Keep epoch does not help. Shares reconstruct `K_root`, and `K_root`
   unwraps the current recovery envelope. Only a re-split changes
   `pk_recovery` and the recovery envelopes.
5. **Do not destroy the remaining shares** until the new set is generated,
   verified, and distributed. A failed ceremony with no old quorum can make
   future recovery impossible.
6. **Preserve the old vault and share set offline** for decrypting historical
   epochs. A re-split is forward-only.

## Commands

Inspect the recovery roster and Keep state. Do not pass shares as arguments.

```sh
VAULT=/absolute/path/keytog.vault.json
SIGNER=/absolute/path/keytog.signer.json
SHARE_DIR=/absolute/path/protected/shares
EMPTY_BACKUP_DIR=/absolute/path/empty-backup-dir
PROTECTED_MANIFEST=/absolute/path/backup/manifest.json
PROTECTED_EVIDENCE=/absolute/path/backup/evidence.json

keytog --vault "$VAULT" --signer-file "$SIGNER" doctor
keytog --vault "$VAULT" --signer-file "$SIGNER" keep verify --zone keep
```

If at least `k` existing shares remain, confirm the quorum still recovers the
current epoch. `keep recover` reads the protected share files and reports the
number of recovered epochs. It does not print shares or plaintext.

```sh
keytog --vault "$VAULT" --signer-file "$SIGNER" \
  keep recover --share-dir "$SHARE_DIR" \
  --share-id 1 --share-id 2 --share-id 3 --zone keep
```

If a share is lost or stolen, re-split from an active principal device. The
command is:

```sh
NEW_SHARE_DIR=/absolute/path/protected/new-shares

keytog --vault "$VAULT" --signer-file "$SIGNER" keep resplit \
  --share-dir "$NEW_SHARE_DIR" --threshold 3 --count 5 \
  --holder offline-card-1 --holder offline-card-2 --holder offline-card-3 \
  --holder offline-card-4 --holder offline-card-5 --zone keep \
  --confirm "resplit keep recovery"
```

The typed phrase is required even with `--yes`. Behavior:

- It requires an active principal device holding the current `K_keep_e`, not the
  old `K_root`. It does not read the old share set; old shares are not required.
- It generates a fresh `RootSeed`, a new `pk_recovery`, and new shares for the
  requested threshold and count in a new `generation-<set-id>` directory. The
  directory is `0700` and the shares are `0600`.
- It rotates the Keep epoch to `e + 1`, creates one signed `keepEpochLink`, and
  wraps the new epoch key to every active device and to the new
  `pk_recovery`.
- It deletes the old recovery `kenvelope`s and appends the old `pk_recovery` to
  `keepHead.supersededPkRecovery`.
- It commits the new link, new envelopes, old recovery-envelope deletions, and
  the new `keepHead` in one head-pinned compare-and-swap batch, then updates the
  vault pin.

Do not hand-edit `keepHead` or any record.

After a successful re-split, take a fresh backup and checkpoint. Keep the old
vault configuration and old share set offline only for historical decryption;
destroy them after the new set is verified if historical epochs do not need to
remain accessible.

```sh
keytog --vault "$VAULT" --signer-file "$SIGNER" \
  backup create --dest "$EMPTY_BACKUP_DIR" --manifest "$PROTECTED_MANIFEST" \
  --evidence "$PROTECTED_EVIDENCE"
keytog --vault "$VAULT" --signer-file "$SIGNER" vault checkpoint --zone keep
```

## Verification

- `keep verify` reports `epoch` increased by exactly one and `headSeq`
  increased by exactly one, with `rollbackChecked` true.
- The new share count and threshold match the requested values, and every holder
  label matches the distribution record.
- `keep recover` succeeds with exactly the new threshold subset and reports all
  epochs through the new tip.
- A subset that includes an old share fails the `pk_recovery` check. It must not
  silently recover a wrong seed.
- The new recovery envelope is present and the old `deviceId = null` recovery
  envelopes are gone. Old shares are not listed as current holders.
- `keepHead.supersededPkRecovery` contains the old `pk_recovery` with the
  sequence and epoch of the re-split.
- A sampled `keep read` succeeds on an active device after the re-split.

## Residual risk

- Old shares still decrypt historical epochs `<= e` if the attacker also has
  those ciphertexts. Re-split protects epochs `>= e + 1` only.
- Old recovery envelopes, old backups, and old vault configurations may still
  exist. Destroy them only after the new set is verified and the historical
  access decision is recorded.
- A stolen share plus `k - 1` other shares reconstructs the old `K_root`. If the
  attacker also captured old ciphertext, the old Keep is exposed.
- Re-split does not change the principal device set, the Castle, Town, or the
  PDS. It does not remove copies held by the PDS or a Space host.
- The old `pk_recovery` remains visible in `supersededPkRecovery` for audit. It
  does not decrypt anything by itself.
- The current CLI cannot enroll a fresh device from shares alone. Keep the
  protected signer material and a tested recovery plan.
