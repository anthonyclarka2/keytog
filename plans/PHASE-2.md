# Phase 2: Storage Seam and the Town Gate

**Status:** Complete 2026-11-06.
**Execution base:** `1ee12c9` (`docs: close Phase 2 plan gaps`); both worktrees
started there. Track A merged as `7f73623`/`7f1cc2b`; Track B merged as
`7399e3c`; A6 landed as `fb3b522`. Final verification ran on `main` after the
A6 merge.
**Seams under test:** Seam 1 (`keytog-core` Town model and verifier) and Seam 2
(`keytog-atproto` `StorageAdapter` implementations).

## Goal

Implement the storage seam and the public Town authenticity gate:

- `StorageAdapter` plus `LocalReplicaAdapter`, `HostilePdsAdapter`, and
  `PublicPdsAdapter`.
- Atomic batch writes for publishing a Town entry and its signed `TownHead`.
- The blocking upload/reseal gate: use the `mimeType` that `uploadBlob`
  returns, re-seal with a fresh nonce when it is not
  `application/octet-stream`, and write the record only with the returned
  `mimeType` and exact ciphertext size.
- Town `manifest`, hash-chained `entry`, separately signed `TownHead`, TAK
  `badge.blue` signing, a local anchor log, and a client-side verifier.
- A local record archive distinct from the full ATProto repo CAR returned by a
  PDS.
- A live-PDS smoke test that uses an app password and is ignored by default.

The PDS remains an untrusted record and blob store. No server-side component is
introduced.

## Confirmed Phase 2 choices (2026-11-06)

| Choice | Decision |
| --- | --- |
| D2 NSID namespace | Keep the configurable `dev.keytog.*` placeholder for all Phase 2 tests and the live smoke test. Do not publish production Town records until the namespace is replaced. |
| Public PDS verification | A real-PDS smoke test is required but ignored by default. CI uses `HostilePdsAdapter` and a mock XRPC server. |
| PDS authentication | App password only. Require HTTPS outside loopback tests, reject redirects for credential-bearing requests, and refresh sessions with a zeroizing `refreshJwt`. No OAuth/DPoP flow in Phase 2. |
| Town cardinality | One Town vault per ATProto repository in Phase 2. The singleton manifest/head and sequence-keyed entries share that repository; every record must carry the same `vaultId`. |
| Town publishing | The TAK signs the manifest and Publisher delegations. One delegated online Publisher is active at a time and signs entries plus the separate singleton `TownHead`; `town.write` covers both. Phase 2 permits one Town writer process per repository. The manifest retains delegation history and does not change for every entry. |
| Town trust | `TownTrustPin` contains the expected repository DID, `vaultId`, and P-256 `did:key`, from trusted enrollment or caller configuration, never from the PDS response. Without a local anchor, verification proves signatures and chain integrity but not rollback resistance. |
| Anchor | Signed local append-only anchor log behind an `AnchorPublisher` seam. Phase 2 exposes explicit checkpoints; it has no background scheduler, so the caller chooses cadence. Anchors are never trusted from the PDS. Rekor, RFC 3161, and witness repos are deferred. |
| Local replica | Local directory only. `LocalRecordArchive` is a record-only CAR with a path index; it is not an ATProto repo CAR and cannot be imported by a PDS. S3 and multi-replica sync are Phase 5. |
| Metadata scope | Phase 2 adds no high-level plaintext-media workflow or private-object upload scheduler. Town payloads are public and caller-supplied; there is no EXIF sanitizer. A later media writer must scrub metadata. Upload timing/cadence gates apply to Castle/Keep writes in Phases 3/4. |
| Work split | Two parallel tracks with a written split contract. |

## New dependencies and boundaries

Add these workspace dependencies:

- `reqwest` 0.12 with `rustls-tls`, `json`, `http2`, `charset`, `stream`, and
  `system-proxy`. Direct XRPC avoids `atproto-client` 0.14.5, which lacks
  `uploadBlob` and `sync.*` and pulls the OAuth/identity stack we do not use.
- `tokio` 1 with `rt-multi-thread`, `macros`, `fs`, `sync`, and `time`.
- `async-trait` 0.1 for the object-safe async `StorageAdapter`.
- `time` 0.3 with `std`, `formatting`, `parsing`, and `macros`, plus direct
  `multibase` and `unsigned-varint` dependencies in `keytog-core`. `time` pins
  canonical timestamp encoding; the multiformats crates implement `did:key`
  P-256 encoding and decoding without hand-rolled codecs.

Add `serde`, `serde_json`, `thiserror`, `zeroize`, `atproto-dasl`, and
`keytog-core` to `keytog-atproto`. Add `wiremock` 0.6 as a dev-dependency for
the mock PDS.

`keytog-core` adds no cryptographic primitive. `p256` supplies signing and
verification; `atproto-dasl` supplies record CIDs and CAR v1.

No `atproto-attestation` dependency. Town signing uses the core data-model
content CID and strict low-S P-256. This avoids the 0.14.5 raw-JSON CID defect
recorded in `plans/UPSTREAM-ISSUES.md`.

## Town wire shapes (Phase 2)

These are the fields the Phase 2 tests pin. Exact names are frozen when the first
independent data-model and badge.blue vectors land; changing one is a format
change. All `createdAt` and `issuedAt` strings use canonical UTC RFC 3339 with
exactly millisecond precision (for example, `2026-11-03T12:00:00.000Z`). Sequence
fields are ATProto-safe integers; entry sequences also fit the 12-digit rkey.
The separate `TownHead` supersedes Research §6.1's mutable
`manifest.town.head/seq`; the manifest now holds identity and delegation state.
Each repo record's top-level `$type` equals its collection; embedded signatures
and delegations carry the `$type` shown below.

- `dev.keytog.entry`:
  `vaultId`, `zone = "town"`, `rkey` (12-digit decimal `seq`), `seq`, `prev`
  (Record CID or `null`), `payload` (object), `createdAt`, `signatures[]`.
- `dev.keytog.manifest`:
  singleton `rkey = "self"`; `vaultId`, `zone = "town"`, `manifestSeq`,
  `tak` (`key` + compressed P-256 SEC1 `publicKey` as `$bytes`),
  `publisherDelegations[]`, `createdAt`, and `signatures[]` from the TAK. It
  retains every delegation needed to verify historical entries, not the changing
  entry head.
- `dev.keytog.townHead`:
  singleton `rkey = "self"`; `vaultId`, `zone = "town"`, `manifestCid`,
  `manifestSeq`, `entryHead` (Record CID or `null`), `entrySeq`, `createdAt`, and
  `signatures[]` from the TAK or the delegated Publisher. It points to the last
  committed entry.
- `dev.keytog.publisherDelegation`:
  embedded in the manifest with `$type = "dev.keytog.publisherDelegation"`;
  `vaultId`, `key` (`did:key`),
  `scope = "town.write"`, `notBefore` and `notAfter` (Unix seconds), optional
  `revokedAt` (Unix seconds), and `signatures[]` from the TAK. The delegation
  authorizes entries and `TownHead` updates only for its vault.
- `dev.keytog.anchor`:
  `vaultId`, `manifestCid`, `manifestSeq`, `entryHead`, `entrySeq`,
  `anchoredAt` (Unix seconds), and `signatures[]` from the TAK. This is a local
  anchor-log record, not a PDS collection record.
- `dev.keytog.signature`:
  `key` (`did:key`), `issuedAt`, `cid` (content CID), and `signature` as
  `$bytes` (64-byte low-S `r || s`).

`payload` is an object with its own `$type`; its bytes are opaque to the Town
authenticity verifier. TownWriter rejects ATProto blob objects, but it does not
inspect or scrub arbitrary caller fields. Payloads are public; callers must
sanitize any media metadata before signing.
The first entry uses `prev = null`; the genesis `TownHead` has `entryHead = null`
and `entrySeq = 0`. Each entry signature has its own content CID: the metadata
for that signature (`key`, `issuedAt`, and `$type`) is included under `$sig`.

## Track B — Town gate (`keytog-core`, Seam 1)

### Slice 2.B1 — Town record model and canonical CIDs

**Test (Red):**

- Define `TownManifest`, `TownHead`, `TownEntry`, `InlineSignature`,
  `PublisherDelegation`, and `TownAnchor` with the shapes above. `TownHead` is
  the mutable singleton; the TAK-signed manifest changes only when its
  `manifestSeq` or delegation changes.
- The manifest and `TownHead` use `rkey = "self"`; entries use the 12-digit
  zero-padded decimal `seq` as both record `rkey` and in-record `rkey`.
- Signature bytes use a `Bytes` wire newtype that serializes as
  `{"$bytes": "<base64>"}`; a plain `Vec<u8>` would serialize as a number array
  and change every record CID.
- Encode P-256 `did:key` identifiers as multibase base58btc over multicodec
  `p256-pub` (`0x1200`) plus the 33-byte compressed SEC1 point. Decode only that
  codec and reject invalid points, wrong lengths, and trailing bytes. Assert the
  manifest key matches its `$bytes` public key, and pin an independent P-256
  `did:key` known-answer vector.
- Assert the 12-digit zero-padded entry `rkey` equals decimal `seq`
  (`"000000000042"` for 42), and anything else is rejected.
- Assert `entry.record_cid()` uses `datamodel::record_cid` over the complete
  entry including `signatures[]`, and changes when a signature is added.
- Assert `entry.content_cid_for(signature, repository)` uses
  `attest::content_cid` with that signature's `$type`, `key`, and `issuedAt`,
  strips `signatures`, and binds `$sig.repository`. Adding another signature
  leaves the original signature's content CID unchanged but gives the new
  signature its own content CID.
- Check in Town record and badge.blue content-CID vectors generated in strict
  mode by the independent `@atproto/lex-json` / `@atproto/lex-cbor` 0.1.7
  harness. Generate a complete low-S P-256 signature vector with an independent
  badge.blue implementation (for example, `atproto-attestation` 0.15.0-rc.7) in
  an external vector-generation harness; add no Cargo dependency. Include entry,
  `TownHead`, manifest, delegation, and anchor records; `$bytes`, multiple
  signatures, and repository binding. These are interoperability vectors, not
  self-generated regression pins. Check in the generator and record exact
  reference versions in each fixture's note.
- Reject floats, out-of-range integers, malformed `$bytes`, and CIDv0 `$link`
  through the existing data-model layer.
- Reject a `manifestSeq`, `entrySeq`, or embedded `seq` outside the ATProto
  safe-integer range before serialization.

**Implementation (Green):** a new `keytog-core::town` module with borrowed
serialization helpers, canonical timestamp formatting/parsing, `did:key`
encoding, and `Cid` validation at the boundary. JSON fields that hold CIDs stay
strings in the wire types; parse them only when verifying.

### Slice 2.B2 — TAK signing and low-S enforcement

**Test (Red):**

- Add zeroizing `TakSigningKey` and `PublisherSigningKey` role wrappers over a
  private P-256 signing-key module. `Debug` and `Display` redact both private
  scalars. `TakPublicKey` and `PublisherPublicKey` expose only validated public
  keys. Derive each P-256 `did:key` from its compressed public key.
- Sign a content CID and verify it with `attest::verify_low_s`.
- Assert signing normalizes to low-S, and a high-S encoding is rejected by the
  verifier.
- Pin the RFC 6979 A.2.5 P-256/SHA-256 vector already used by `attest` tests.
- Reject a signature over a different CID, a different repository DID, or a
  different key.

**Implementation (Green):** `TakSigningKey::generate/from_seed` and
`PublisherSigningKey::generate/from_seed` use the same private zeroizing P-256
implementation. Both expose `public_key_sec1_compressed`, `did_key`, and
`sign_cid`; role-specific constructors prevent a Publisher from signing a
manifest. Keep error text free of key material.

### Slice 2.B3 — Town writer and chain construction

**Test (Red):**

- `TownManifest::new(trust_pin, manifest_seq, now_unix, tak_signer,
  publisher_delegations)` binds its signatures to the pinned account DID and
  `vaultId`.
  The initial `manifestSeq` is 1; each later TAK-signed manifest update appends
  delegation history and increments it without removing prior delegations.
- Manifest creation fails if `tak_signer` does not match the pin's P-256 `did:key`.
- `TownWriter::new(manifest, trust_pin, writer_signer)` accepts either the
  pinned TAK or one Publisher in the manifest's delegation history.
  `append(previous_head, payload, now_unix)` checks the delegation at write time
  and returns an entry and a new `TownHead` without I/O.
- An unknown key or an expired/revoked Publisher cannot append; a Publisher
  cannot sign a manifest.
- `TownWriter` rejects nested ATProto blob objects in `payload`; Phase 2 does not
  publish plaintext media or attachments.
- Appending to the genesis head creates `seq = 1`, `prev = null`,
  `rkey = "000000000001"`, and signatures from the authorized writer.
- Appending entry 2 sets `prev` to entry 1's Record CID and `rkey` to
  `"000000000002"`.
- Entries are immutable after creation. Attach every signer before publishing;
  adding a signature later changes the Record CID and invalidates descendants.
- The new `TownHead` carries the latest entry Record CID and sequence, plus the
  current manifest CID and sequence. The Publisher signs entries and heads under
  `scope = "town.write"`; it cannot sign or update the manifest.
- A TAK-signed delegation binds `vaultId`, publisher `did:key`,
  `scope = "town.write"`, and its Unix-second validity interval. A different
  vault, scope, key, or out-of-window signing time is rejected. Active
  delegations cannot overlap. A write requires current time within the
  inclusive validity interval and before `revokedAt`, when present.
- A publisher signature remains verifiable after its delegation expires when
  its signed `issuedAt` fell inside the delegation window. Expiry blocks new
  writes; `issuedAt` is a signer assertion, not an independent timestamp. A
  trusted timestamp is required to prove when a signature existed. The local
  anchor only records the checkpoint seen by that client.
- Replacing or revoking a Publisher appends the new TAK-signed delegation while
  retaining old delegations. Revocation adds `revokedAt`; the old key cannot sign
  at or after that time, but signatures from before it remain valid. The new
  manifest increments `manifestSeq`, and an atomic manifest/`TownHead` update
  preserves the current entry head.
- `seq` overflow past `999999999999` and a payload that is not an object fail
  before a record is returned.

**Implementation (Green):** the TAK signs manifests and delegations; the online
Publisher signs entry/head pairs. Publishing the entry and its new `TownHead`
uses one atomic `StorageAdapter::apply_writes` transaction. The manifest is not
rewritten for each entry. The caller serializes writes per repository; manifest
or delegation updates require quiescing the Town writer. Concurrent append
batches still fail atomically on the duplicate next-entry rkey.

### Slice 2.B4 — Town verifier and the six attacks

**Test (Red):**

`TownVerifier::new` receives `manifest`, `town_head`,
`anchor: Option<&TownAnchor>`, and `TownTrustPin` (repository DID, vault ID, and
TAK `did:key`). It creates a pure incremental verifier. `push_entry(entry)`
checks each sorted entry; `finish()`
returns a summary (`vault_id`, `manifest_seq`, `entry_seq`,
`entry_head`, entry count, and whether rollback was checked). It rejects:

1. **Flipped payload byte:** an entry payload changed after signing. The
   verifier recomputes the entry Record CID and sees the next `prev` or
   `TownHead.entryHead` no longer matches.
2. **PDS-forged entry without TAK:** an entry with no `signatures[]` or with a
   signature from a PDS-controlled key. Signature verification fails before the
   chain is accepted.
3. **Swapped manifest:** a manifest and head for another vault or TAK. The
   out-of-band `TownTrustPin` rejects them even when no local anchor exists.
4. **Deleted middle entry:** entry 2 removed from a chain of 3. The `seq` gap or
   `prev` mismatch fails.
5. **Truncated head:** `TownHead.entrySeq` is lower than the locally stored
   anchor's `entrySeq`. The anchor check fails with `TruncatedHead`.
6. **Relocated `rkey`:** the PDS returns the same record value and CID under a
   different AT-URI rkey. `TownRepository` rejects the mismatch between the
   actual URI and the signed in-record `rkey` before calling this pure verifier.

Additional assertions:

- Entry order must be strictly increasing by `seq`; duplicates and unsorted
  input fail. The verifier retains only the previous Record CID, sequence, and
  anchor-match state; it does not materialize the full history.
- First entry has `prev = null`; later entries must name the previous entry's
  Record CID.
- The manifest `vaultId` matches the trusted pin, and its TAK key and compressed
  SEC1 bytes match the pinned key. Every signature's `key` is the pinned TAK or
  a Publisher in the manifest's delegation history. Each signature's `cid` is
  computed with its own metadata and `trust_pin.repository_did`; its signature
  verifies low-S against that key.
- The manifest and every Publisher delegation carry a valid low-S TAK
  signature. Delegation scope, vault ID, key ID, and time bounds are covered by
  its signed content CID.
- A Publisher signature is valid only when its signed `issuedAt` lies within the
  inclusive TAK-signed delegation interval (`notBefore <= issuedAt <= notAfter`)
  and `issuedAt < revokedAt` when present, and the delegation's `vaultId`
  matches the entry/head. Verification does not invalidate historical
  signatures merely because the delegation has since expired or been revoked.
- Every record has the expected `$type`, `zone = "town"`, and the pinned
  `vaultId`.
- `TownHead.manifestCid` and `manifestSeq` match the verified manifest. Its
  `entrySeq` and `entryHead` match the last entry (or the genesis state).
- If an anchor is present, its `manifestSeq <= manifest.manifestSeq` and
  `entrySeq <= TownHead.entrySeq`. The entry at `anchor.entrySeq` has the
  anchored Record CID; `entrySeq = 0` requires `entryHead = null`. Equal
  manifest or entry sequences require equal CIDs.
- With no anchor, return a valid-but-unanchored summary; do not claim rollback
  resistance. The caller must provide the independently trusted `TownTrustPin`.
- A separately generated, fully valid Town for another vault using the same TAK
  is rejected against this vault's `TownTrustPin`, even with no anchor.

**Implementation (Green):** `TownVerifier` in `keytog-core::town` is pure,
incremental, and returns a non-exhaustive `TownError` whose variants are safe to
log. URI-to-record binding belongs to `TownRepository`, which has the storage
metadata the core verifier does not.

### Slice 2.B5 — Anchor model

**Test (Red):**

- `TownAnchor` carries `vault_id`, `manifest_cid`, `manifest_seq`,
  `entry_head`, `entry_seq`, `anchored_at` (Unix seconds), and `signatures[]`
  from the TAK.
- A newer anchor cannot have a lower `manifestSeq` or `entrySeq` than the
  previous anchor for the same vault. Equal sequences require identical CIDs.
- `TownAnchor::new(manifest, town_head, trust_pin, anchored_at,
  tak_signer)` pins the current manifest and entry head and binds its
  badge.blue signature to the repository DID. The caller explicitly appends it
  through `AnchorPublisher`; Phase 2 defines no periodic scheduler.
- A tampered anchor signature, a mismatched vault, or an anchor whose
  `entry_head` does not match the chain at `entry_seq` is rejected.
- An anchor is accepted when it is an ancestor of the current head; it does not
  have to match the current head.

**Implementation (Green):** anchor construction and signature verification in
`keytog-core::town::anchor`. Persistent append/read behavior belongs to Track A's
`AnchorPublisher` and is tested separately.

## Track A — Storage seam (`keytog-atproto`, Seam 2)

### Slice 2.A1 — `StorageAdapter`, errors, and in-memory adapter

**Test (Red):**

- Define `StorageAdapter` with:
  - `get_record(collection, rkey) -> Result<Option<StoredRecord>, StorageError>`
  - `list_records(collection, cursor, limit) -> Result<RecordPage, StorageError>`;
    `limit` is 1–100 and the page carries an optional next cursor.
  - `create_record(collection, rkey, value) -> Result<RecordRef, StorageError>`
  - `put_record(collection, rkey, value, swap_cid) -> Result<RecordRef, StorageError>`
  - `delete_record(collection, rkey) -> Result<(), StorageError>`
  - `apply_writes(writes) -> Result<(), StorageError>` for all-or-nothing
    create/update/delete batches.
  - `upload_blob(bytes, content_type) -> Result<BlobRef, StorageError>`
  - `get_blob(cid) -> Result<Vec<u8>, StorageError>`
- `StoredRecord` carries the AT-URI, the PDS-reported Record CID, and the record
  value. `RecordRef` carries the AT-URI and CID. `BlobRef` carries the CID, MIME
  type, and exact size. `BlobRef` serializes to the ATProto blob shape:
  `$type = "blob"`, `ref: { "$link": cid }`, `mimeType`, and `size`.
- `RecordPage` carries the page's records and optional next cursor. `RecordWrite`
  is a closed `Create | Put | Delete` enum; `apply_writes` either commits every
  operation or makes no visible change.
- `MemoryAdapter` round-trips records and blobs and computes CIDs with
  `keytog_core::datamodel::record_cid` and `atproto_dasl::compute_raw_cid`.
- All adapters return each page ordered by rkey. The caller follows cursors,
  rejects repeated cursors, and enforces its `TownLoadLimits` for record count
  and encoded bytes.
- Missing records return `None`; duplicate `create_record` returns
  `AlreadyExists`; a stale `swap_cid` on `put_record` returns `Conflict`.
- Missing blobs return `NotFound`; missing records return `Ok(None)`.
- `apply_writes` is atomic in `MemoryAdapter` and `LocalReplicaAdapter`. The
  public adapter uses `com.atproto.repo.applyWrites`; concurrent Town appends
  that collide on the next entry rkey fail as a whole.
- `PublicPdsAdapter::export_repo()` is an inherent method returning the full PDS
  repo CAR as untrusted bytes. It does not verify the PDS commit or MST; repo
  restore verification remains Phase 5. Local record archives use a distinct
  type and are not part of `StorageAdapter`.

**Implementation (Green):** `keytog-atproto::storage` with an async trait,
non-exhaustive error enum, and an in-memory test adapter. Path inputs are
validated before reaching file or XRPC adapters. Secrets and auth tokens never
appear in `Debug`.

### Slice 2.A2 — Blocking upload/reseal gate

**Test (Red):**

- A fake adapter returns `video/mp2t` for the first upload and
  `application/octet-stream` for the second.
- Calling the gate with a closure that re-seals the same plaintext under a fresh
  nonce uploads twice and returns the second `BlobRef`.
- Every upload attempt supplies request `content_type = "application/octet-stream"`.
- The high-level `create_record_with_sealed_blob` path injects the gate's returned
  `BlobRef` into the record and writes it with that exact `mimeType` and size.
- A persistent non-generic MIME stops after the configured attempt cap and
  returns `MimeNotGeneric`; no record is written.
- A returned size that differs from the uploaded ciphertext length returns
  `SizeMismatch` and is not retried.
- A MIME type with parameters (`video/mp2t; charset=binary`) is treated as
  non-generic.
- The gate never reuses a nonce: the two uploaded ciphertexts differ in their
  first 24 bytes.
- `max_attempts = 0` is rejected before upload; `1` performs exactly one upload.

**Implementation (Green):**

```rust
pub async fn store_blob_with_mime_gate<A: StorageAdapter>(
    adapter: &A,
    mut seal: impl FnMut() -> Result<Vec<u8>, StorageError>,
    max_attempts: usize,
) -> Result<BlobRef, StorageError>;
```

The record-writing path is `create_record_with_sealed_blob`: it accepts the same
sealer plus a record builder that receives the returned `BlobRef`, then writes
only after the gate succeeds. It serializes the blob as the ATProto blob shape;
callers do not supply MIME or size independently.

The caller supplies a sealer that draws fresh OS entropy. The gate checks the
returned `mimeType` and `size`, always uploads with request content type
`application/octet-stream`, re-seals at most `max_attempts - 1` times, and returns
the blob ref that the record must use. The default cap is 3. Ciphertext
record writers use `create_record_with_sealed_blob`; they do not assemble a blob
reference from caller-provided MIME or size fields. This gate handles the PDS's
reported MIME and protocol consistency; it cannot force a malicious PDS to
report its internal sniff result honestly.

### Slice 2.A3 — `LocalReplicaAdapter`

**Test (Red):**

- Directory layout:

```text
<root>/
  replica.json              # format version, vault ID, repository DID
  records/<nsid>/<rkey>.json  # {"cid": "...", "value": {...}}
  blobs/<cid>               # raw bytes
```

- Create, get, put, list, and delete survive a reopen.
- `LocalReplicaAdapter` is configured with the repository DID and vault ID; it
  stores both in `replica.json` and refuses reopen with mismatched values.
- Collection and rkey components pass ATProto syntax validation before path
  construction; reject separators, `.`/`..`, and symlink escapes. Create owner-only
  directories as well as files on Unix.
- A record file whose value no longer hashes to its stored CID returns
  `CidMismatch`; a blob file whose bytes no longer hash to its CID returns
  `CidMismatch`.
- Single-record writes and `swap_cid` checks are atomic under concurrent callers.
- `apply_writes` uses a journaled local transaction; reopening after an injected
  failure either completes or rolls back the whole batch.
- Files are created with owner-only permissions on Unix.
- `create_record` refuses an existing rkey; `put_record` replaces it and honors
  `swap_cid`.
- `export_records` returns a `LocalRecordArchiveV1`: a CAR v1 rooted at a
  `$type = "dev.keytog.localReplicaIndex"` block containing `version = 1`, the
  vault ID, repository DID, and `{uri, record: {"$link": cid}}` entries. Record
  blocks verify against their CIDs. `import_records` restores the paths and CIDs
  into a fresh directory bound to the same repository DID. The importer
  validates the root, every linked block, every URI, duplicate paths, and
  caller-supplied `LocalRecordArchiveLimits` before writing.
  This archive is not a PDS `getRepo` CAR and cannot be imported by a PDS. Blob
  files remain separate and are verified by their raw CIDs.
- `LocalRecordArchiveLimits` requires positive archive-byte, record-count,
  record-depth, and node-count caps; oversized or malformed archives fail before
  any file is written.
- Missing records return `Ok(None)`; missing blob files return `NotFound`.

**Implementation (Green):** `tokio::fs` plus `atproto-dasl` CAR reader/writer.
The local index block is versioned and has an independent known-answer vector.
No S3 backend in Phase 2.

### Slice 2.A4 — `HostilePdsAdapter`

**Test (Red):**

- A generic wrapper over any `StorageAdapter` applies exactly one configured
  mutation:
  - `FlipPayload { collection, rkey }`
  - `StripSignatures { collection, rkey }`
  - `SwapManifest { value }`
  - `DeleteMiddleEntry { seq }`
  - `TruncateHead { seq }` (return an older signed `TownHead`)
  - `RelocateRkey { from, to }` (change only the returned AT-URI rkey; preserve
    the value and PDS-reported CID)
  - `MimeOverride { mime_type }`
- Non-target records pass through unchanged.
- The wrapper records every byte returned to the caller so tests can assert the
  Town verifier rejects the mutation, not the wrapper itself.

**Implementation (Green):** `keytog-atproto::hostile`. The wrapper is public and
usable by Phase 3/4 tests; it is not a production adapter.

### Slice 2.A5 — `PublicPdsAdapter` and XRPC

**Test (Red):**

- App-password login calls `com.atproto.server.createSession` with the
  identifier and app password read into a zeroizing value. `accessJwt` and
  `refreshJwt` are zeroizing values; password and tokens never appear in
  `Debug`, errors, or logs. The Bearer header is marked sensitive.
- The session DID must equal the configured expected repository DID; mismatch
  fails before any write.
- `get_record`, `list_records`, `create_record`, `put_record`, and
  `delete_record` send the expected XRPC paths, query parameters, and JSON
  bodies with `Authorization: Bearer`.
- `list_records` exposes one cursor page per call, uses `limit <= 100`, and never
  parses an XRPC response beyond the configured byte limit. `TownRepository`
  streams all pages into `TownVerifier`, detects repeated cursors and ordering
  errors, and stops at its required record/byte limits.
- `PublicPdsAdapter` sends `reverse = false`; each adapter returns its page in
  ascending rkey order. `TownRepository` rejects cursor loops.
- `apply_writes` calls `com.atproto.repo.applyWrites`; the entry create and
  `TownHead` update commit together or neither is visible.
- `upload_blob` posts raw bytes to `com.atproto.repo.uploadBlob` with
  `Content-Type: application/octet-stream` and parses the returned `BlobRef`
  (`ref`, `mimeType`, `size`).
- `get_blob` fetches `com.atproto.sync.getBlob`; `PublicPdsAdapter::export_repo`
  fetches `com.atproto.sync.getRepo` and returns the bounded full CAR (records,
  MST, signed commit; no blob bytes).
- `PdsClient` requires positive `ResponseLimits` for JSON, blobs, and repo CARs;
  oversized bodies fail with `ResourceLimit` before parsing or allocation.
- XRPC errors map to `StorageError::Xrpc { status, code, message }` without
  leaking auth headers or echoed credentials. A malformed BlobRef, a missing
  `cid`, or a size mismatch is an error.
- A `wiremock` server covers success, `refreshSession`, 401, 400 with an XRPC
  error body, multiple `listRecords` pages, atomic `applyWrites`, truncated and
  oversized CARs, oversized JSON pages, rejected public HTTP URLs, and rejected
  redirects on `createSession`.
- `ResponseLimits` requires positive JSON, blob, and repo-CAR byte caps. The
  client streams response bodies and fails with `ResourceLimit` before buffering
  past a cap.
- No default test performs network I/O.

**Implementation (Green):** a small `PdsClient` over `reqwest`. It implements
`StorageAdapter` for a configured PDS URL, expected account DID, and explicit
response limits. Its write-validation setting is explicit; the live placeholder
namespace uses `validate = false`, and production Town writes stay blocked until
the namespace and lexicons are installed. `PublicPdsAdapter::export_repo` is an
inherent method.
Only HTTPS is accepted except for loopback mock servers. Credential-bearing
requests do not follow redirects. `accessJwt` and `refreshJwt` use zeroizing
storage; refresh with `com.atproto.server.refreshSession`, and sanitize response
errors before returning them. `PdsClient` requires `ResponseLimits` and bounds
response bytes before JSON/CAR parsing. `describeServer` is optional; if called,
it records `blobUploadLimit` and the 1 MiB chunk must fit.

### Slice 2.A6 — Town repository integration

**Test (Red):**

- `TownLoadLimits` requires positive entry, encoded-byte, depth, and node-count
  limits, plus a `page_size` from 1 to 100. Exceeding a limit returns
  `ResourceLimit` before verification succeeds.
- `TownRepository::initialize(adapter, trust_pin, manifest, genesis_head)` checks
  the manifest against the pin and atomically creates the manifest and genesis
  `TownHead`; a partial initialization is never visible.
- `TownRepository::update_manifest(trust_pin, manifest, town_head)` atomically
  writes a new TAK-signed manifest and a `TownHead` that binds its CID/sequence
  while preserving the entry head.
- `TownRepository::load(adapter, anchor_publisher, trust_pin,
  limits)` reads the manifest, singleton `TownHead`, every entry page, and the
  latest local anchor. It streams pages into `TownVerifier` and never obtains
  the repository DID, vault ID, or TAK pin from PDS data.
- Before converting records to core types, it validates each returned AT-URI's
  repository against `trust_pin.repository_did`, collection against the
  expected NSID, and actual rkey against the signed record value.
- Each XRPC page is byte-bounded before JSON parsing; parsed records are also
  checked against depth and node-count limits.
- `AnchorPublisher` persists and reloads signed anchors across reopen, enforces
  monotonic manifest/entry sequences, and rejects equal-sequence equivocation.
- The local anchor log is owner-only on Unix; append is durable before success.
  Tampered or malformed log records fail closed.
- An empty local anchor log yields `rollback_checked = false`; a new checkpoint
  makes later truncation detectable.
- A valid memory-backed Town passes through the incremental verifier.
- Each of the six `HostilePdsAdapter` mutations makes `load` fail with the
  expected `TownError`/`StorageError`.
- The verifier rejects an entry whose PDS-reported CID does not match the
  recomputed Record CID, even when the next `prev` is consistent with the
  forged value.
- `TownRepository::append(adapter, trust_pin, entry, town_head)` validates the
  vault/repository binding and writes the entry and `TownHead` in one
  `apply_writes` call; an injected failure leaves neither visible.
- Two concurrent appends from the same `TownHead` cannot both commit the next
  sequence; the losing batch changes neither entry nor head.
- A live `PublicPdsAdapter` loads and verifies the Town records written by the
  live test, using the test's independently held `TownTrustPin` and local anchor.

**Implementation (Green):** `keytog-atproto::town_repo`, a thin I/O-to-pure
adapter. It owns `load` and `append`, streams cursor pages through
`TownVerifier`, and validates the AT-URI before passing a record to core.

## Live PDS smoke test

`crates/keytog-atproto/tests/live_pds.rs` is `#[ignore]`. It runs only when the
operator asks for it:

```sh
KEYTOG_TEST_PDS_URL=https://bsky.social \
KEYTOG_TEST_PDS_IDENTIFIER=alice.example \
KEYTOG_TEST_PDS_EXPECTED_DID=did:plc:replace-with-dedicated-test-did \
KEYTOG_TEST_PDS_APP_PASSWORD_FILE="$HOME/.config/keytog/test-pds-app-password" \
  cargo test -p keytog-atproto --test live_pds -- --ignored --nocapture
```

- Use a dedicated test account and a dedicated app password from the PDS web
  settings, not the account password. Require `KEYTOG_TEST_PDS_EXPECTED_DID` and
  compare it with the DID returned by `createSession` before any write. No OAuth
  client, DPoP key, or browser flow is needed.
- The environment contains a path, not the password. Read the password from
  that protected file into a zeroizing value; never put it in argv, shell
  history, logs, or a committed file.
- On Unix, reject a password file accessible to group or other users.
- The session response supplies the DID. The test writes under
  `dev.keytog.test` with a unique rkey, uploads one sealed 1 MiB chunk through
  the MIME gate, creates and reads back the record with `validate: false` (the
  test lexicon is not installed on the PDS), verifies the blob CID and
  decryption, then deletes the record. It also writes a valid manifest, entry,
  and `TownHead` under the placeholder collections and verifies them through
  `TownRepository` before cleanup. The `dev.keytog.*` test client sets
  `validate = false` for these writes because its placeholder lexicons are not
  installed.
- Use a fixed test-only `vaultId` on that dedicated account. Before writing,
  clear stale records only for that vault; cleanup runs after the assertions.
  Never use a production DID.
- Blob deletion is best-effort: the PDS garbage-collects an unreferenced blob
  after its grace window. The test does not assume immediate deletion.
- If any required `KEYTOG_TEST_PDS_*` value is unset, the ignored test exits
  with a skip message and never prompts.

## Completion criterion

All of the following pass:

1. `TownVerifier` accepts a valid Town snapshot and rejects all six
  `HostilePdsAdapter` mutations:
  byte flip, PDS-forged entry without TAK, swapped manifest, deleted middle
  entry, truncated `TownHead` against a newer local anchor, and a path-only
  `rkey` relocation.
2. The manifest is TAK-signed; delegated Publisher signatures authorize entries
   and `TownHead` only for the bound vault and validity interval. Historical
   signatures remain verifiable after expiry by their signed `issuedAt`.
3. Entry and `TownHead` updates are one atomic batch in the memory, local, and
   public adapters. Injected failures leave neither half visible.
4. A BDAV-positive blob (`video/mp2t`) causes exactly one re-seal; the integrated
   record writer stores the returned `mimeType` and exact size, and writes
   nothing when the MIME gate fails.
5. Attested Town records, per-signature content CIDs, DID keys, and Record CIDs
   match independent ATProto/badge.blue vectors, including `$bytes` cases.
6. `LocalReplicaAdapter` round-trips records and blobs, detects tampering, and
   exports/imports a verified `LocalRecordArchiveV1`. Only
   `PublicPdsAdapter::export_repo` returns full PDS repo CARs.
7. `list_records` consumes all cursor pages and rejects repeated cursors or
   configured record/byte limits before verification.
8. The ignored live-PDS test writes and loads a valid Town, passes the MIME-gated
   blob smoke test, and reads the app password from a protected file.
9. No default test performs network I/O. A missing anchor reports an unanchored
   result and never claims rollback resistance.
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

## Post-completion hardening (2026-11-06)

- `PublicPdsAdapter::upload_blob` rejects a returned blob CID that differs from
  the raw CID computed over the uploaded bytes.
- `PdsConfig` accepts `PdsTimeouts` (10 s connect / 60 s request defaults); a
  stalled PDS now fails with `StorageError::Http` instead of hanging.
- XRPC error messages redact the access token and app password, strip control
  characters, and cap the retained length.
- `MemoryAdapter::get_blob` validates raw blob CIDs, so it can read the blobs it
  stores.
- `TownRepository::update_manifest` verifies the current manifest/head before
  using its sequence or entry head; `TownRepository::append` verifies the new
  entry and `TownHead` signatures before writing.
- `FileAnchorPublisher` opens the log and each append with `O_NOFOLLOW` and caps
  reads at 16 MiB.
- CI actions are pinned to commit SHAs; `.github/dependabot.yml` updates them.
  `SECURITY.md` records the pre-alpha status, threat model, and limitations.
- The default suite is 243 tests plus one ignored live-PDS test.

## Out of scope

- Rekor, RFC 3161, and witness-repo anchoring.
- S3-compatible local replicas and multi-replica sync.
- Spaces (`SpacePdsAdapter`), STAR-lite, and space credentials.
- Castle/Keep key wrapping, epochs, grants, and revocation.
- PDS repo-CAR commit/MST verification and restore. Phase 2 bounds and transports
  `sync.getRepo` output; Phase 5 verifies it during the restore drill.
- A high-level plaintext Town media workflow or EXIF/location sanitizer. The
  generic storage adapter can upload arbitrary bytes; its caller owns that data.
- Private-object upload jitter and fixed write cadence; these gates apply when
  Phase 3/4 add Castle/Keep writes.
- The final `keytog` CLI command surface and exit-code contract.
- Production `dev.keytog.*` replacement; the constant stays configurable.

## Work log (2026-11-06)

- Track A (`.worktrees/phase-2-storage`, branch `phase-2-storage`) implemented
  2.A1–2.A5 and merged first: `StorageAdapter`, `MemoryAdapter`,
  `LocalReplicaAdapter`/`LocalRecordArchiveV1`, `HostilePdsAdapter`, the MIME
  gate, and `PublicPdsAdapter` with offline wiremock coverage.
- Track B (`.worktrees/phase-2-town`, branch `phase-2-town`) implemented
  2.B1–2.B5: Town wire records, canonical timestamps, P-256 `did:key`,
  zeroizing role keys, TAK/Publisher signing, the writer, the incremental
  verifier, and anchors. The independent `@atproto/lex-*` 0.1.7 vector harness
  is `scripts/town_vectors.mjs`; its fixture is
  `crates/keytog-core/tests/vectors/town_vectors.json`. No vector divergence.
- Track A rebased and added 2.A6: `FileAnchorPublisher`, `TownRepository`,
  `TownLoadLimits`, and the ignored live-PDS test.
- Interface additions beyond the split contract: `TownHead::for_manifest`
  (manifest revision preserving the entry head) and
  `HostilePdsAdapter::observe_head` (seed an older signed head for the
  `TruncateHead` test). `PublisherDelegation::new` takes an explicit
  `repository_did` because its content CID binds the repository. Missing
  `signatures` arrays deserialize as empty so the verifier returns
  `MissingSignatures`.
- Gates on the final `main`: `cargo fmt --all -- --check`; `cargo clippy
  --workspace --all-targets --locked -- -D warnings`; `cargo test --workspace
  --locked` (235 passed, 1 ignored live test before post-completion hardening;
  243 passed after); `cargo check --workspace --all-targets --locked`;
  `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`;
  `cargo deny check`; `cargo +1.90.0 check --workspace --all-targets --locked`.
- `deny.toml` allows ISC (`ring`, `rustls-webpki`, `untrusted`) and
  CDLA-Permissive-2.0 (`webpki-roots`) for the rustls stack.
- The live-PDS test was not run in this environment: it needs a dedicated
  account and a protected app-password file. Its default-test path is skipped
  and CI performs no network I/O.

## Risks and follow-ups

- `PublicPdsAdapter` against a real PDS depends on the operator's app-password
  policy and blob limits. The live test uploads one 1 MiB chunk; a PDS with a
  lower blob limit fails that upload. `describeServer` remains optional and is
  not called.
- A local anchor catches rollback relative to the last local checkpoint, not an
  attacker with read/write access to the local anchor file. External anchoring
  is the Phase 5 hardening step.
- The TAK-signed manifest is a singleton containing identity and delegation
  state. `TownHead` is the separate mutable singleton; each anchor pins a
  manifest version and an ancestor entry head.
- `TownTrustPin` (repository DID, `vaultId`, and P-256 `did:key`) must come from
  trusted enrollment or caller configuration. The PDS manifest is not a trust
  source; a first read without a local anchor has no rollback protection.
- badge.blue content CIDs bind the repository DID. Phase 2 assumes the DID stays
  stable across PDS migration; re-registration under a new DID and historical
  DID/key epochs are out of scope.
- A Publisher can backdate its signed `issuedAt`. Delegation expiry blocks
  conforming new writes, but neither expiry nor revocation proves signing time.
  The local anchor records a checkpoint for its client; proving time to other
  clients needs an external timestamp or witness, deferred to Phase 5.
- Phase 2 does not support multiple writer processes for one repository.
  Serialize appends and quiesce writes before manifest updates; a future
  multi-writer design needs repository-revision compare-and-swap semantics.
- `@atproto/lex-json` and `hpke` issues filed on 2026-11-06 may change the
  reference behavior before Phase 3 relies on it; re-check the links in
  `plans/upstream-reports/`.
