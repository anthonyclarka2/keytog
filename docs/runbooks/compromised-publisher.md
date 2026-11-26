# Runbook: compromised Publisher

## Scope

The online Town Publisher key is stolen, copied, or used by someone other than
the delegated writer. The Publisher signs Town entries and `TownHead` under
`scope = "town.write"` for one vault. It cannot sign a manifest, a delegation,
or an anchor.

This runbook uses the in-band revocation path: a TAK-signed manifest revision at
`manifestSeq + 1` that appends a same-key delegation carrying `revokedAt` and,
if needed, a new Publisher delegation. The Phase 5 CLI has no command for this
ceremony; it is a reviewed library operation. The commands below are the
inspection, backup, and verification commands that do exist.

## Symptoms

- A `TownHead` or entry sequence advances without a local write.
- An entry or head contains a payload, timestamp, or signature you did not
  authorize.
- `town verify` passes signatures but the chain contains unknown entries. A
  valid stolen key produces valid signatures; verification is not a plagiarism
  detector.
- The Publisher signer file, host, or process was accessed.
- The PDS app password or OAuth session was used from an unknown address.
- A manifest or delegation changed outside the quiesced ceremony.

## Immediate containment

1. **Quiesce the Town writer.** Stop every process that can use the Publisher
   key. Confirm no writer holds the local replica or anchor file. One writer per
   repository is a protocol rule, not an option.
2. **Take the Publisher key offline.** Remove the signer file and any copies
   from network-accessible storage. Do not delete them before preserving
   evidence.
3. **Preserve evidence.** Copy the current manifest, `TownHead`, entries, local
   anchor, access logs, and the suspected signer file path. Do not edit records
   by hand.
4. **Revoke the transport credential.** Revoke the app password or OAuth session
   at the PDS. A stolen Publisher key plus a live session can publish; closing
   the session slows the attacker even before the manifest revision lands.
5. **Check the TAK.** The Publisher compromise is separate from a TAK
   compromise, but the signer file may contain both. If the TAK was exposed,
   use [`compromised-tak.md`](compromised-tak.md) instead of trying an in-band
   Publisher revocation.
6. **Do not delete entries or rewrite `TownHead` by hand.** Entries are
   immutable and hash-chained. A hand edit breaks the chain and does not revoke
   the key.

## Commands

Inspect and back up the current state before changing authority.

```sh
VAULT=/absolute/path/keytog.vault.json
SIGNER=/absolute/path/keytog.signer.json
PROTECTED_MANIFEST=/absolute/path/backup/manifest.json
PROTECTED_EVIDENCE=/absolute/path/backup/evidence.json
EMPTY_BACKUP_DIR=/absolute/path/empty-backup-dir

keytog --vault "$VAULT" --signer-file "$SIGNER" doctor
keytog --vault "$VAULT" --signer-file "$SIGNER" town verify --zone town
keytog --vault "$VAULT" --signer-file "$SIGNER" town list --zone town --limit 100

keytog --vault "$VAULT" --signer-file "$SIGNER" \
  backup create --dest "$EMPTY_BACKUP_DIR" --manifest "$PROTECTED_MANIFEST" \
  --evidence "$PROTECTED_EVIDENCE"
keytog --vault "$VAULT" --signer-file "$SIGNER" vault checkpoint --zone town
```

The revocation ceremony, using the library and the offline TAK:

1. Verify the current manifest and `TownHead` against `TownTrustPin`.
2. Build a TAK-signed `PublisherDelegation::revocation` for the compromised
   Publisher key. It is a same-key delegation carrying `revokedAt` (Unix
   seconds). Keep the original delegation history.
3. If a replacement Publisher is needed, build a new TAK-signed delegation for
   its `did:key` with a fresh validity window. Do not reuse the compromised key.
4. Build the revised manifest with `TownManifest::revise`, which appends the
   delegations and increments `manifestSeq` by exactly one.
5. Build `TownHead::for_manifest` from the verified current entry head and
   entry sequence. The manifest revision must not change or truncate the Town
   entry chain.
6. Commit the manifest and head together with `TownRepository::update_manifest`.
   It verifies the current state, requires exactly `manifestSeq + 1`, preserves
   the entry head and sequence, verifies both new signatures, and uses one
   revision compare-and-swap batch.
7. Append a new local anchor with `vault checkpoint --zone town`.
8. Distribute the new manifest sequence and TAK-signed delegation history to
   verifiers. They must update their anchors; an old anchor still checks the
   old manifest.

The exact confirmation phrase and CLI surface for this ceremony are not frozen.
The planned Phase 6 CLI guard and release gate do not add a manifest command.
Do not invent a command name or edit JSON to simulate one.

## Verification

- `manifestSeq` is exactly one higher than the pre-incident sequence.
- The compromised delegation has `revokedAt` and remains in the history.
- The new delegation, if any, names the expected Publisher `did:key` and a valid
  `notBefore`/`notAfter` window.
- The `TownHead` still points to the same entry head and entry sequence as
  before the manifest revision. A manifest revision must not discard entries.
- `town verify` passes with the new manifest and head.
- The new anchor records the new manifest CID/sequence and the unchanged entry
  head/sequence.
- The old Publisher key can no longer append at the current time.
  `TownWriter::append` rejects it after `revokedAt`.
- Historical signatures from the old key still verify when their claimed
  `issuedAt` is before `revokedAt`. This is expected.

## Residual risk

- **Backdating.** There is no trusted time. A compromised Publisher can write
  an entry with a claimed `issuedAt` before `revokedAt`, and the verifier may
  accept it as historical. Revocation stops future claims at or after the
  revocation time; it cannot prove when a signature was made.
- **Already-published entries.** In-band revocation does not retract entries the
  attacker already published. Treat every entry after the compromise window as
  suspect and communicate the incident to readers.
- **Delegation overlap.** The new manifest must not create overlapping active
  delegations. The core rejects overlap, so the ceremony may need to revoke the
  old delegation before or with the new one.
- **PDS and relay copies.** A PDS, relay, or AppView may have mirrored the
  forged entries. Revocation does not delete those copies.
- **Transport access.** A stolen app password or OAuth session may remain valid
  until revoked at the PDS. Publisher revocation is not a session revocation.
- **TAK exposure.** If the signer file contained the TAK, the attacker can sign
  a competing manifest and the in-band revocation is not trustworthy. Supersede
  the vault.
- **No external witness.** A local anchor catches rollback relative to the last
  local checkpoint only. It does not prove publication time or prevent a
  competing history.
