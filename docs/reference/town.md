# Town reference

**Zone:** public signed broadcast.
**Status:** implemented through Phase 5. The project is pre-alpha and
unaudited. The record namespace is still the placeholder `dev.keytog`.
**Audience:** anyone who can fetch the ATProto repository.

This page answers the operational questions from the document alone. The
normative decisions are in `CONTEXT.md` and `plans/archive/PHASE-2.md`; where they
disagree with this page, the decision wins.

## Answers in one table

| Question | Answer |
| --- | --- |
| Who can read a Town payload? | Anyone. Town records and any Town blobs are plaintext. The PDS, relays, AppViews, crawlers, and the public can read them. |
| Who can write? | The offline TAK signs the manifest, delegations, and anchors. A delegated Publisher signs entries and `TownHead`. The PDS signs repo commits but cannot forge Town authority signatures. |
| What does the PDS see? | Everything in Town: payloads, timestamps, signatures, delegation history, entry sequences, commit revisions, and any Town blobs. It cannot make a forged entry verify. |
| Which keys and pins are required? | `TownTrustPin` (repository DID, `vaultId`, TAK `did:key`) plus an optional local anchor. Writing needs the offline TAK and the online Publisher key. Reading needs no secret, but authenticity needs the pin. |
| What happens on device loss? | Reading is unaffected. Losing the Publisher signer stops new routine writes until another signer or a new delegation exists. Losing the TAK stops manifest, delegation, and anchor updates; there is no in-place TAK rotation. |
| What is deliberately leaked? | The payload, Town timestamps, the manifest and delegation history, entry count and sequence, and the commit `rev` and firehose time of every write. |

## What Town is

Town is not a server and not a separate account. It is a set of signed records
in an ATProto repository:

- `dev.keytog.manifest`, singleton `rkey = "self"`: the TAK-signed trust root.
  It contains `vaultId`, the TAK public key, `manifestSeq`, and the publisher
  delegation history.
- `dev.keytog.townHead`, singleton `rkey = "self"`: a Publisher-signed pointer
  to the latest entry and to the manifest version it was written under.
- `dev.keytog.entry`, one record per entry: `seq`, `prev`, the public payload,
  `createdAt`, and inline signatures.
- `dev.keytog.anchor`: a TAK-signed local checkpoint. It is never a PDS record
  and is never published.

The manifest is the authority record. `TownHead` is the freshness record. The
anchor is a local checkpoint, not an external witness.

## Who can read a payload

Anyone. Town is plaintext by design, and the authenticity layer does not add
confidentiality.

| Reader | What they can read |
| --- | --- |
| Public user, crawler, relay, AppView | All Town records and Town blobs. |
| PDS or Space host | All Town records and blobs it stores. Town belongs in the public broadcast repository, not a Space. |
| Castle member without a Town pin | The bytes, but cannot claim they are authentic for a vault. |
| Reader with `TownTrustPin` | The bytes plus a verified signature chain; rollback checking needs a local anchor. |

A Town payload can be denied, withheld, reordered, or replaced by the host.
Verification detects forged or inconsistent records, not unavailability.

## Who can write

| Signer | May sign | Must not sign |
| --- | --- | --- |
| TAK (offline, per vault) | `manifest`, `publisherDelegation`, `TownAnchor`; an entry only when explicitly used as the writer. | Routine entries or `TownHead` on behalf of a delegated Publisher. |
| Publisher (online, delegated) | `entry` and `TownHead` under `scope = "town.write"` and a valid delegation window. | The manifest, a delegation, or an anchor. |
| ATProto repo `#atproto` key | Repo commits, including the commit that carries a record. | Keytog manifest, delegation, entry, or anchor authority. |
| App-password or OAuth session | Transports the write to the PDS. | Any keytog signature. |

Operational rules:

- One Town per repository.
- One active writer process per repository.
- Manifest or delegation changes require quiescing the writer and an atomic
  manifest plus `TownHead` update. The entry head is preserved.
- A Publisher cannot escalate to a manifest signer. A verifier rejects it.
- A hosted PDS may hold the `#atproto` repo signing key. That lets it rewrite
  the repository's bytes; it does not let it produce a valid TAK or Publisher
  signature. The verifier rejects the result.

## What the PDS and network see

| Item | Visible? |
| --- | --- |
| Entry payload | Yes, plaintext. |
| `createdAt`, `manifestSeq`, `entrySeq`, `seq` | Yes. |
| TAK and Publisher public keys, delegation windows, `revokedAt` | Yes. |
| Inline signatures and content CIDs | Yes. |
| Commit `rev` (a TID) and firehose `time` | Yes. These reveal when a commit was written. |
| Blobs referenced by Town | Yes, if any exist. Phase 2 rejects nested ATProto blob objects in Town payloads; a future Town media writer must sanitize EXIF and location data. |
| Reader IP addresses and request patterns | Yes, to the PDS or Space host. |

A Space is not a Town privacy control. A Space host can read every byte it
serves, and Town must stay in the public repository.

## Records versus blobs

An ATProto record is DAG-CBOR or JSON in the signed repository. A blob is a
separate content-addressed byte string uploaded through `uploadBlob`.

- Town entries carry the payload inline in the record. Phase 2 rejects nested
  ATProto blob objects, so there is no Town blob path to document as shipped.
- A CAR export contains records, MST nodes, and the signed commit, but no
  blobs.
- A backup that contains only records is not a complete backup of a vault.
  Phase 5 backup and restore copy records and blobs, verify every destination
  CID, and compare independent sample digests.

## Keys, pins, and trust bootstrap

| Value | Source | What it proves |
| --- | --- | --- |
| Repository DID | Enrollment or trusted configuration | Binds `badge.blue` content CIDs to one repository. Never take it from the same PDS response you are verifying. |
| `vaultId` | Enrollment | Separates vaults and prevents cross-vault replay. |
| TAK `did:key` | Enrollment or trusted configuration | Pins the Town authority. A self-described DID or key is not a trust bootstrap. |
| Publisher delegation | TAK-signed `manifest` | Authorizes one Publisher key for `town.write` in one vault. |
| Local anchor | Local checkpoint operation | Detects rollback relative to the last local checkpoint. It is not an external witness. |

A verifier without a local anchor can check signatures, hashes, sequence
continuity, and the pin. It cannot claim rollback resistance. An anchor also
does not resist an attacker who can rewrite the local file.

## Write path

1. The writer loads and verifies the manifest and current `TownHead` against
   `TownTrustPin`. It does not use PDS-supplied identity or sequence values
   without verifying them.
2. The writer checks the Publisher delegation at the write time. An unknown,
   expired, or revoked Publisher cannot append.
3. The writer builds the next entry: `seq = entrySeq + 1`, `prev` = the
   previous entry CID, and the zero-padded decimal `rkey`.
4. The Publisher signs the entry and the new `TownHead`.
5. The repository writes the entry and the head atomically, then verifies the
   new entry and head signatures before success.
6. The local anchor is appended separately by an explicit checkpoint.

`createdAt` and signature `issuedAt` are signer assertions, not trusted time.
There is no external timestamp or witness in Phase 5.

## Verify path

1. Recompute each record CID from the record bytes.
2. Verify the TAK signature on the manifest and every delegation.
3. Verify every entry and `TownHead` signature against the TAK or a delegated
   Publisher, using the signature's own `issuedAt` and content CID.
4. Check `vaultId`, `zone`, `rkey`, `seq`, `prev`, `manifestSeq`, and the head
   binding.
5. If an anchor is supplied, check it against the chain. If it is absent,
   report `rollback_checked = false`.

Historical signatures remain valid after a delegation expires or is revoked
when their claimed `issuedAt` falls inside the delegation window. This is why a
compromised Publisher can still produce a signature that claims to predate its
revocation.

## Revocation and device loss

- **Removing a Publisher**: the TAK signs a new manifest with `manifestSeq + 1`
  and a `revokedAt` value on the old delegation, and adds a new delegation if
  needed. Existing entries remain valid. The current CLI has no
  manifest-revision command; see `docs/runbooks/compromised-publisher.md`.
- **Lost Publisher signing device**: if another protected copy of the Publisher
  key exists, continue with it. Otherwise revoke the delegation and delegate a
  new Publisher. A Publisher key is online; losing it is not a Town data loss.
- **Lost TAK**: existing Town records still verify, but no new manifest,
  delegation, or anchor can be signed. Restore the TAK from offline backup. A
  TAK cannot be rotated in place under the same `vaultId` because every client
  pins it. A compromised TAK requires vault supersession; see
  `docs/runbooks/compromised-tak.md`.
- **Lost reader device**: Town is public, so reads are unaffected. The pin and
  anchor are still needed to make a trust claim.
- **Lost app password or OAuth session**: revoke it at the PDS. It is a
  transport credential, not a Town authority key.

## Accepted leaks

The full Town payload is public. So are all Town timestamps, the manifest and
delegation history, the entry sequence, and the commit `rev`/firehose time of
each write. Relays may mirror and retain everything. Deletion from one PDS does
not delete copies held by relays, crawlers, or backups. See
`docs/posture/leaks.md`.

## What is not claimed

Town does not claim confidentiality, unlinkability, anonymity, or deletion.
It does not claim rollback resistance without a local anchor, and a local anchor
is not an external witness. It does not claim trusted time, sender anonymity,
or protection from a Publisher that backdates `issuedAt`. It does not claim that
`dev.keytog.*` records are production records.

## Commands

The current CLI reads and writes a local replica (`LocalReplicaAdapter`). The
PDS adapters exist in `keytog-atproto`, but the Town CLI commands do not upload
to a PDS in Phase 5. Treat remote publication as a library or later-phase path.

```sh
# Publish a public payload to the configured local replica.
keytog --vault "$VAULT" --signer-file "$SIGNER" \
  town publish --payload-file "$PAYLOAD" --zone town

# Verify the manifest, head, entries, and local anchor.
keytog --vault "$VAULT" --signer-file "$SIGNER" town verify --zone town

# List entries with a bounded walk.
keytog --vault "$VAULT" --signer-file "$SIGNER" town list --zone town --limit 100

# Write an explicit local anchor checkpoint.
keytog --vault "$VAULT" --signer-file "$SIGNER" vault checkpoint --zone town

# Report vault identity, namespace, pins, checkpoints, and recovery holders.
keytog --vault "$VAULT" --signer-file "$SIGNER" doctor
```

`--dry-run` performs preflight and writes nothing. Data is on stdout,
diagnostics on stderr. Exit codes are `0` success, `1` usage, `2` config,
`3` auth, `4` verification, `5` conflict, `6` resource limit, `7` not found,
`8` transport, and `9` internal.

## Related

- `docs/reference/castle.md` and `docs/reference/keep.md`
- `docs/posture/leaks.md`
- `docs/posture/production-readiness.md`
- `SECURITY.md`
- `ONTOLOGY.md`
