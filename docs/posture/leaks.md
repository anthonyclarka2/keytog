# Leak assumptions and security posture

**Status:** applies to the Phase 6 implementation (2026-11-26). The project is
pre-alpha and unaudited. This page states what `keytog` protects, what it
deliberately leaks, and what it does not claim. It does not replace
`SECURITY.md` or the phase plans.

## Summary

| Assumption | What is protected | What leaks or is not protected |
| --- | --- | --- |
| Timing | Payload bytes, filenames, media types, and logical timestamps inside Castle/Keep ciphertext. | Each commit's `rev` (a TID) and the firehose `time`, plus record counts, upload counts, and session existence. Fixed cadence and jitter blur *when*, not *whether*. |
| Forward-only revocation | Future epochs and future objects after a member or device is removed. | Old epochs, old objects, old grants, decrypted copies, and old keys held by the removed party. `keep resplit` protects epochs `>= e + 1`, not earlier ones. |
| Crypto-shred | The repository's ability to resolve keys after a terminal shred. | PDS copies, Space host copies, S3 replicas, backups, snapshots, and any key or plaintext held elsewhere. Shred is not secure erase. |
| Computational recovery | `K_root` against an attacker who has `pk_recovery` and ciphertext. | The security margin is computational (about 128-bit post-quantum as designed), not information-theoretic. A recovered or stolen quorum bypasses it. |
| Namespace | Nothing production-facing. | `dev.keytog.*` is a placeholder. Records may be ignored or invalid later, and releases are blocked while it is compiled in. |
| Metadata | Payload content, names, media types, and logical times. | Membership graphs, public keys, epochs, recipient IDs, object IDs, blob counts, and write times. |
| Availability | Nothing. | A PDS, Space host, relay, or network can withhold, reorder, replay, or delete data. |

## 1. Timing leak

### What is visible

Every ATProto commit has a `rev`, which is a TID, and a firehose `time`. A
public repository exposes both. A Space host sees the same commit flow for the
records it stores. Even when a Castle or Keep record key is random and the
record has no plaintext `createdAt` or `issuedAt`, the commit still shows that a
write happened and when the host observed it.

The host also sees:

- the number of records in a session and the number of blobs per object;
- the power-of-two blob bucket, because exact chunk counts are padded to
  `[1, 2, 4, 8, 16, 32, 64]`;
- repeated access patterns and the devices or addresses that produce them;
- the `headSeq` and `epoch` progress in Castle and Keep metadata records.

The Castle and Keep sessions use a fixed record and upload budget with jitter.
Every attempt consumes the budget, and no-op rewrites keep the shape uniform
within a session. This blurs when in a window a session happened. It does not
hide that a session happened, how many sessions occurred, or which bucket an
object fell into.

### What is not implemented

There is no constant-rate cover traffic independent of user activity. There is
no padding of the number of sessions in a time window. There is no traffic
shaping at the network layer. A host that is online for the whole period can
count sessions even when each session is jittered.

### Accepted claim

`keytog` claims that Castle and Keep payload bytes, object names, media types,
and logical timestamps are not in public records or plaintext blobs under the
normal write path. It does not claim that the existence or approximate time of
a write is hidden. The Phase 3 and Phase 4 "zero bits" criteria cover plaintext
and key material, not timing.

## 2. Forward-only revocation

### Castle

Removing a member or device rotates the Castle epoch and stops future access.
The removed holder keeps the epoch keys, PUKs, and object DEKs it already had.
Old `citem`s are not re-encrypted. Old `grant`s remain valid for a device that
already held the recipient PUK. A removed member can still read every object it
could read before removal, including copies outside the repository.

### Keep

Removing a device rotates the Keep epoch and stops future access. The removed
device keeps `K_keep_e`, earlier epoch keys, and the objects it already
decrypted. Future `kitem`s and future `keepIndex` versions are sealed under
`K_keep_{e+1}` and are not readable by the removed device.

### Re-split is also forward-only

A compromised or lost recovery share set is addressed by `keep resplit`,
which requires the typed phrase `resplit keep recovery` and does not read the
old share set. Re-split generates a fresh `RootSeed`, a new `pk_recovery`, and
a new share set, rotates the Keep epoch to `e + 1`, deletes the old recovery
`kenvelope`s, and appends the old key to `keepHead.supersededPkRecovery`.

- Epochs `>= e + 1` are protected from an attacker who holds old shares.
- Epochs `<= e` are not protected if the attacker already captured those
  ciphertexts. Old shares can still derive the old `K_root` and old recovery
  key, and old epoch links remain readable from an old epoch key.
- Re-split does not re-encrypt historical objects and does not recover
  plaintext that was never stored.
- Rotating the Keep epoch without re-splitting does not invalidate a stolen
  share. Shares reconstruct `K_root`, which unwraps the new recovery envelope.

### Accepted claim

`keytog` claims that revocation stops future access under the rotated key. It
does not claim that revocation unshares existing objects, erases plaintext, or
invalidates copies. Every command and document must say "stops future access"
rather than "revokes all access".

## 3. Crypto-shred irreversibility and limits

### What the library shreds

`KeepRepository::shred` is a whole-Keep terminal operation. It deletes every
`kenvelope`, every `keepEpochLink`, and the singleton `keepIndex` under a
head-pinned store-revision compare-and-swap. It re-reads each deleted record
before zeroizing the in-memory `KeepKeyring`. After a successful shred, the
repository has no key path to the remaining `kitem` ciphertext.

The operation requires a rollback-checked Keep state and an explicit
confirmation guard. The current CLI refuses `keep shred` with a configuration
error until terminal replication fencing is implemented.

### What it cannot reach

- **PDS and Space host copies.** Deleting a record through the API does not
  prove the host removed its copy, a previous version, a backup, or a log.
- **S3 and other R-2 replicas.** A replica may hold records and ciphertext that
  the primary no longer serves.
- **Backup generations.** A backup made before the shred remains a complete
  copy. Destroying the current vault does not destroy old backups.
- **Snapshots and filesystem copies.** Storage media, provider snapshots, and
  local files may retain deleted blocks.
- **Keys held elsewhere.** Old shares, a copied signer file, a device that was
  not revoked, or a plaintext export all defeat the shred's intent.
- **The `keepHead` and `kitem` records.** The repository may still contain the
  head and ciphertext. Shred removes the key records and index; it does not
  promise that every ciphertext record disappears.

### Accepted claim

Crypto-shred destroys key material in the repository it operates on. It makes
data encrypted solely under those keys unrecoverable through that repository's
normal key path. It is not secure erase, not a proof of deletion, and not a
guarantee about copies outside the operation's control.

## 4. Computational recovery

Recovery has two different guarantees:

- **Share threshold**: fewer than `k` shares reveal nothing about `K_root`
  information-theoretically. The Shamir split is over GF(2^8), and a wrong set,
  wrong threshold, duplicate ID, or forged share is rejected. `combine` checks
  the reconstructed seed against the pinned `pk_recovery` before returning it.
- **Public-key recovery**: `pk_recovery` is public and is stored in the Keep
  head. Once an attacker has `pk_recovery` and the recovery `kenvelope`
  ciphertext, recovering `K_keep_e` requires breaking the XWing KEM
  (`MLKEM768-X25519`) and the HPKE/ChaCha20Poly1305 composition. The intended
  security is about 128-bit post-quantum and about 128-bit classical, not a
  formal proof.

There is no password-based KDF and no user-chosen recovery passphrase. `K_root`
is generated from the operating-system CSPRNG. An attacker cannot mount an
offline password-guessing attack because there is no password to guess. The
attack surface is the 256-bit seed, the share set, and the KEM.

`supersededPkRecovery` keeps old recovery public keys in the head history for
audit. An old public key does not decrypt anything by itself. It matters only
if the attacker also obtains the corresponding old `sk_recovery` or enough old
shares and ciphertext.

### Accepted claim

Recovery is computational against a public-key attacker and
information-theoretic against a sub-threshold share holder. It is not
post-quantum forever, not resistant to a compromised device or quorum, and not
a substitute for keeping shares offline and distributed.

## 5. Placeholder namespace posture

The CLI compiles in `dev.keytog` as `PLACEHOLDER_NAMESPACE` in
`crates/keytog-cli/src/vault.rs`. `--production` is still refused while it is
compiled in, with exit code `2` (`config`).

- Writes are blocked by default with exit code `2` unless the vault was
  initialized with `--allow-placeholder-namespace`.
- Every mutating command on such a vault prints a prominent stderr warning.
  Read-only commands do not print it, and a blocked-write vault can still be
  inspected.
- The flag is recorded as `allowPlaceholderNamespace` in the vault config. It
  is only accepted at `vault init`; passing it to a later write does not
  upgrade a vault.
- `.github/workflows/release.yml` blocks `v*` tags while a
  `DEFAULT_NAMESPACE` or `PLACEHOLDER_NAMESPACE` constant assigns
  `"dev.keytog"`.
- Records under `dev.keytog.*` are test records. A production domain must be a
  reverse-DNS namespace controlled by the project. Do not publish real data
  under the placeholder, and do not treat it as stable because a test vector
  exists.

## 6. Other metadata that remains visible

| Signal | Visible to | Why |
| --- | --- | --- |
| Castle member/device set and public keys | Public repo readers, Space host | The TAK-signed `castleHead` is plaintext. |
| Keep device set and public keys | Public repo readers, Space host | The device-signed `keepHead` is plaintext. |
| `pkRecovery` and `supersededPkRecovery` | Public repo readers, Space host | They are public verification values in the head. |
| Envelope and grant recipients | Public repo readers, Space host | `cenvelope`, `kenvelope`, and `grant` name the recipient ID and generation. |
| Object IDs, epochs, blob counts | Public repo readers, Space host | The item record binds these. IDs are random but stable and linkable. |
| Space membership | Space host and, if published, Space members | Space access control is visible to the authority and host. |
| Town payload and timestamps | Everyone | Town is plaintext by design. |
| Local anchor and checkpoint files | Local machine and anyone who can read them | They reveal vault activity and checkpoint history. They are not PDS records. |
| Backup manifest and evidence | Local machine and anyone who can read them | They inventory record and blob CIDs and sample hashes. |

Pseudonymous IDs are not anonymity. A member ID, device ID, public key, or
object ID that appears in two places is linkable. The DID and handle are public
ATProto identity, and the PDS sees the network address that made each request.

## 7. What is not claimed

`keytog` does not claim any of the following:

- production readiness, external audit, or formal verification;
- confidentiality from the PDS, Space host, S3 provider, or any host that
  stores the bytes;
- anonymity, unlinkability, deniability, or plausible deniability;
- deletion, secure erase, or that a crypto-shred reaches backups and replicas;
- rollback resistance without a local checkpoint, or external witnessing;
- revocation of objects, grants, or plaintext already copied;
- protection after a device, signer file, share quorum, TAK, or Publisher key
  is compromised;
- constant-rate traffic or hiding that a session happened;
- trusted time, or protection from a Publisher that backdates `issuedAt`;
- resistance to malware, a compromised operating system, a keylogger, or
  physical coercion;
- correct behavior under an unverified Space profile or an unsupported PDS
  release;
- that a Space is confidential, or that a Castle member is a Keep reader.

## Related

- `docs/reference/town.md`, `docs/reference/castle.md`, `docs/reference/keep.md`
- `docs/posture/production-readiness.md`
- `docs/runbooks/lost-recovery-share.md`
- `SECURITY.md`
- `plans/archive/PHASE-6.md`
- `plans/USER-MISTAKES.md` section J and section L
