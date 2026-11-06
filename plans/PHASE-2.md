# Phase 2: Storage Seam and the Town Gate

**Status:** Planned 2026-11-06. Not started.
**Base commit:** `0eb5324` (upstream issue links recorded).
**Seams under test:** Seam 1 (`keytog-core` Town model and verifier) and Seam 2
(`keytog-atproto` `StorageAdapter` implementations).

## Goal

Implement the storage seam and the public Town authenticity gate:

- `StorageAdapter` plus `LocalReplicaAdapter`, `HostilePdsAdapter`, and
  `PublicPdsAdapter`.
- The blocking upload/reseal gate: use the `mimeType` that `uploadBlob`
  returns, re-seal with a fresh nonce when it is not
  `application/octet-stream`, and write the record only with the returned
  `mimeType` and exact ciphertext size.
- Town `manifest`, hash-chained `entry`, TAK `badge.blue` signing, a local
  periodic anchor, and a client-side verifier.
- A live-PDS smoke test that uses an app password and is ignored by default.

The PDS remains an untrusted record and blob store. No server-side component is
introduced.

## Confirmed Phase 2 choices (2026-11-06)

| Choice | Decision |
| --- | --- |
| D2 NSID namespace | Keep the configurable `dev.keytog.*` placeholder for all Phase 2 tests and the live smoke test. Do not publish production Town records until the namespace is replaced. |
| Public PDS verification | A real-PDS smoke test is required but ignored by default. CI uses `HostilePdsAdapter` and a mock XRPC server. |
| PDS authentication | App password only. No OAuth/DPoP flow in Phase 2. |
| Anchor | Signed local anchor log behind an `AnchorPublisher` seam. Rekor, RFC 3161, and witness repos are deferred. |
| Local replica | Local directory only. S3 and multi-replica sync are Phase 5. |
| Work split | Two parallel tracks with a written split contract. |

## New dependencies and boundaries

Add to the workspace and `keytog-atproto`:

- `reqwest` 0.12 with `rustls-tls`, `json`, `http2`, `charset`, and
  `system-proxy`. Direct XRPC avoids `atproto-client` 0.14.5, which lacks
  `uploadBlob` and `sync.*` and pulls the OAuth/identity stack we do not use.
- `tokio` 1 with `rt-multi-thread`, `macros`, `fs`, `sync`, and `time`.
- `async-trait` 0.1 for the object-safe async `StorageAdapter`.
- `wiremock` 0.6 as a dev-dependency for the mock PDS.
- `serde`, `serde_json`, `thiserror`, `zeroize`, `atproto-dasl`, and
  `keytog-core` in `keytog-atproto`.

`keytog-core` needs no new dependency: `p256` already supplies signing and
verification, and `atproto-dasl` supplies record CIDs and CAR v1.

No `atproto-attestation` dependency. Town signing uses the core data-model
content CID and strict low-S P-256. This avoids the 0.14.5 raw-JSON CID defect
recorded in `plans/UPSTREAM-ISSUES.md`.

## Town wire shapes (Phase 2)

These are the fields the Phase 2 tests pin. Exact names are frozen when the first
Record CID vector lands; changing one is a format change.

- `dev.keytog.entry`:
  `vaultId`, `zone = "town"`, `rkey` (12-digit decimal `seq`), `seq`, `prev`
  (Record CID or `null`), `payload` (object), `createdAt`, `signatures[]`.
- `dev.keytog.manifest`:
  `vaultId`, `zone = "town"`, `tak` (`key` + SEC1 `publicKey` as `$bytes`),
  `publisher` (optional TAK-signed delegation), `town { head, seq }`,
  `createdAt`, `signatures[]`.
- `dev.keytog.publisherDelegation`:
  `key`, `scope = "town.entry"`, `notBefore` and `notAfter` (Unix seconds),
  `signatures[]` from the TAK.
- `dev.keytog.anchor`:
  `vaultId`, `manifestCid`, `manifestSeq`, `entryHead`, `entrySeq`,
  `anchoredAt` (Unix seconds), `signatures[]` from the TAK.
- `dev.keytog.signature`:
  `key` (`did:key`), `issuedAt`, `cid` (content CID), and `signature` as
  `$bytes` (64-byte low-S `r || s`).

`payload` is an object with its own `$type`; its bytes are opaque to the Town
gate. The first entry uses `prev = null`; the manifest is a singleton with
`rkey = "self"`.

## Track B — Town gate (`keytog-core`, Seam 1)

### Slice 2.B1 — Town record model and canonical CIDs

**Test (Red):**

- Define `TownManifest`, `TownEntry`, `InlineSignature`, `PublisherDelegation`,
  and `TownAnchor` with the JSON shapes in `plans/RESEARCH-atproto-keybase.md`
  §6.1, using `dev.keytog.entry`, `dev.keytog.manifest`, and
  `dev.keytog.signature` `$type` values.
- The manifest is a singleton record with `rkey = "self"`; entries use the
  zero-padded decimal `seq`.
- Signature bytes use a `Bytes` wire newtype that serializes as
  `{"$bytes": "<base64>"}`; a plain `Vec<u8>` would serialize as a number array
  and change every record CID.
- Assert a 12-digit zero-padded `rkey` equals the decimal `seq`
  (`"000000000042"` for 42), and anything else is rejected.
- Assert `entry.record_cid()` uses `datamodel::record_cid` over the complete
  entry including `signatures[]`, and changes when a signature is added.
- Assert `entry.content_cid(repository)` uses `attest::content_cid`, strips
  `signatures`, binds `$sig.repository`, and is unchanged by adding another
  signature.
- Pin known-answer CIDs for an unsigned entry, a signed entry, a manifest, and an
  anchor. These are regression pins, not sibling-implementation evidence.
- Reject floats, out-of-range integers, malformed `$bytes`, and CIDv0 `$link`
  through the existing data-model layer.

**Implementation (Green):** a new `keytog-core::town` module with borrowed
serialization helpers and `Cid` validation at the boundary. JSON fields that
hold CIDs stay strings in the wire types; parse them only when verifying.

### Slice 2.B2 — TAK signing and low-S enforcement

**Test (Red):**

- Add a zeroizing `TakSigningKey` and `TakPublicKey` wrapper over
  `p256::ecdsa::{SigningKey, VerifyingKey}`. `Debug` and `Display` must redact
  the private scalar.
- Sign a content CID and verify it with `attest::verify_low_s`.
- Assert signing normalizes to low-S, and a high-S encoding is rejected by the
  verifier.
- Pin the RFC 6979 A.2.5 P-256/SHA-256 vector already used by `attest` tests.
- Reject a signature over a different CID, a different repository DID, or a
  different key.

**Implementation (Green):** `TakSigningKey::generate`,
`TakSigningKey::from_seed`, `public_key_sec1`, and `sign_cid`. Wrap the
`SigningKey` in `Zeroizing` and keep error text free of key material.

### Slice 2.B3 — Town writer and chain construction

**Test (Red):**

- `TownWriter::new(vault_id, repository_did, now_unix, tak_signer, publisher_signer)`
  binds every signature to the account DID and gives deterministic time input.
- `TownWriter::append(payload)` over an empty chain creates `seq = 1`,
  `prev = null`, `rkey = "000000000001"`, and a TAK signature.
- Appending entry 2 sets `prev` to entry 1's Record CID and `rkey` to
  `"000000000002"`.
- The manifest built after entry N has `town.head` equal to entry N's Record
  CID and `town.seq = N`, and carries a TAK signature.
- A TAK-signed `PublisherDelegation` with `scope = "town.entry"` and a
  `notBefore`/`notAfter` Unix-second window lets the publisher sign entries; the
  same delegation with a different scope, an expired window, or a different
  vault is rejected.
- A publisher key cannot sign the manifest. A non-delegated key cannot sign an
  entry.
- `seq` overflow past `999999999999` and a payload that is not an object fail
  before a record is returned.

**Implementation (Green):** `TownWriter` holds the vault ID, TAK signer, and an
optional publisher signer/delegation. It never performs I/O.

### Slice 2.B4 — Town verifier and the six attacks

**Test (Red):**

`verify_town(manifest, entries, anchor, repository, now_unix, pinned_tak)`
accepts a valid chain and returns a summary (`vault_id`, `seq`, `head`, entry
count). It rejects:

1. **Flipped payload byte:** an entry payload changed after signing. The
   verifier recomputes the entry Record CID and sees the next `prev` or the
   manifest head no longer matches.
2. **PDS-forged entry without TAK:** an entry with no `signatures[]` or with a
   signature from a PDS-controlled key. Signature verification fails before the
   chain is accepted.
3. **Swapped manifest:** a manifest for another vault, another TAK, or a
   different head. Vault/TAK pinning or the head check fails.
4. **Deleted middle entry:** entry 2 removed from a chain of 3. The `seq` gap or
   `prev` mismatch fails.
5. **Truncated head:** the manifest says `seq = 2` while the anchor records
   `seq = 4`. The anchor check fails with `TruncatedHead`.
6. **Relocated `rkey`:** an entry moved to another `rkey` while its `seq` and
   value are unchanged. The `rkey == seq` invariant fails. Changing the in-record
   `rkey` instead changes the content CID and the TAK signature fails.

Additional assertions:

- Entry order must be strictly increasing by `seq`; duplicates and unsorted
  input fail.
- First entry has `prev = null`; later entries must name the previous entry's
  Record CID.
- Every signature's `key` is the pinned TAK or a publisher named in the
  manifest; its `cid` equals the computed content CID; and its `signature` bytes
  verify low-S against that key. A publisher delegation is valid only when
  `notBefore <= now_unix <= notAfter`.
- Every record has the expected `$type`, `zone = "town"`, and the pinned
  `vaultId`.
- The manifest TAK signature covers `town.head` and `town.seq`, and
  `manifest.town.seq` equals the last entry's `seq` with `manifest.town.head`
  equal to its Record CID.
- The anchor's `entry_seq <= manifest.seq`, and the entry at that sequence has
  the anchored Record CID. This proves the anchored chain is an ancestor of the
  current chain.
- If `anchor.manifest_seq == manifest.seq`, the anchored manifest Record CID
  must equal the current manifest Record CID.

**Implementation (Green):** `TownVerifier` or a free `verify_town` function in
`keytog-core::town`. It is pure, sorted-input, and returns a non-exhaustive
`TownError` whose variants are safe to log.

### Slice 2.B5 — Anchor model

**Test (Red):**

- `TownAnchor` carries `vault_id`, `manifest_cid`, `manifest_seq`,
  `entry_head`, `entry_seq`, `anchored_at` (Unix seconds), and a TAK signature.
- A newer anchor cannot have a lower `entry_seq` than the previous anchor for
  the same vault.
- A tampered anchor signature, a mismatched vault, or an anchor whose
  `entry_head` does not match the chain at `entry_seq` is rejected.
- An anchor is accepted when it is an ancestor of the current head; it does not
  have to match the current head.

**Implementation (Green):** anchor construction and verification in
`keytog-core::town::anchor`.

## Track A — Storage seam (`keytog-atproto`, Seam 2)

### Slice 2.A1 — `StorageAdapter`, errors, and in-memory adapter

**Test (Red):**

- Define `StorageAdapter` with:
  - `get_record(collection, rkey) -> Option<StoredRecord>`
  - `list_records(collection) -> Vec<StoredRecord>`
  - `create_record(collection, rkey, value) -> RecordRef`
  - `put_record(collection, rkey, value, swap_cid) -> RecordRef`
  - `delete_record(collection, rkey)`
  - `upload_blob(bytes, content_type) -> BlobRef`
  - `get_blob(cid) -> Vec<u8>`
  - `export_repo() -> RepoArchive`
- `StoredRecord` carries the AT-URI, the PDS-reported Record CID, and the record
  value. `RecordRef` carries the AT-URI and CID. `BlobRef` carries the CID, MIME
  type, and exact size.
- `MemoryAdapter` round-trips records and blobs and computes CIDs with
  `keytog_core::datamodel::record_cid` and `atproto_dasl::compute_raw_cid`.
- Missing records return `None`; duplicate `create_record` returns
  `AlreadyExists`; a stale `swap_cid` on `put_record` returns `Conflict`.
- `list_records` is ordered by `rkey`.

**Implementation (Green):** `keytog-atproto::storage` with an async trait,
non-exhaustive error enum, and an in-memory test adapter. Secrets and auth
tokens never appear in `Debug`.

### Slice 2.A2 — Blocking upload/reseal gate

**Test (Red):**

- A fake adapter returns `video/mp2t` for the first upload and
  `application/octet-stream` for the second.
- Calling the gate with a closure that re-seals the same plaintext under a fresh
  nonce uploads twice and returns the second `BlobRef`.
- A record write using the returned `BlobRef` succeeds with the returned
  `mimeType` and exact size.
- A persistent non-generic MIME stops after the configured attempt cap and
  returns `MimeNotGeneric`; no record is written.
- A returned size that differs from the uploaded ciphertext length returns
  `SizeMismatch` and is not retried.
- A MIME type with parameters (`video/mp2t; charset=binary`) is treated as
  non-generic.
- The gate never reuses a nonce: the two uploaded ciphertexts differ in their
  first 24 bytes.

**Implementation (Green):**

```rust
pub async fn store_blob_with_mime_gate<A: StorageAdapter>(
    adapter: &A,
    mut seal: impl FnMut() -> Result<Vec<u8>, StorageError>,
    max_attempts: usize,
) -> Result<BlobRef, StorageError>;
```

The caller supplies a sealer that draws fresh OS entropy. The gate checks the
returned `mimeType` and `size`, re-seals at most `max_attempts - 1` times, and
returns the blob ref that the record must use. The default cap is 3.

### Slice 2.A3 — `LocalReplicaAdapter`

**Test (Red):**

- Directory layout:

```text
<root>/
  replica.json              # format version, vault ID
  records/<nsid>/<rkey>.json  # {"cid": "...", "value": {...}}
  blobs/<cid>               # raw bytes
```

- Create, get, put, list, and delete survive a reopen.
- A record file whose value no longer hashes to its stored CID returns
  `CidMismatch`; a blob file whose bytes no longer hash to its CID returns
  `CidMismatch`.
- Writes are atomic: a failed write leaves the previous file intact.
- Files are created with owner-only permissions on Unix.
- `create_record` refuses an existing rkey; `put_record` replaces it and honors
  `swap_cid`.
- `export_repo` emits a CAR v1 whose blocks all verify against their CIDs;
  importing that CAR into a fresh directory reproduces the records and CIDs.
- Missing files return `NotFound`, not a panic.

**Implementation (Green):** `tokio::fs` plus `atproto-dasl` CAR reader/writer.
No S3 backend in Phase 2.

### Slice 2.A4 — `HostilePdsAdapter`

**Test (Red):**

- A generic wrapper over any `StorageAdapter` applies exactly one configured
  mutation:
  - `FlipPayload { collection, rkey }`
  - `StripSignatures { collection, rkey }`
  - `SwapManifest { value }`
  - `DeleteMiddleEntry { seq }`
  - `TruncateHead { seq }`
  - `RelocateRkey { from, to }`
  - `MimeOverride { mime_type }`
- Non-target records pass through unchanged.
- The wrapper records every byte returned to the caller so tests can assert the
  Town verifier rejects the mutation, not the wrapper itself.

**Implementation (Green):** `keytog-atproto::hostile`. The wrapper is public and
usable by Phase 3/4 tests; it is not a production adapter.

### Slice 2.A5 — `PublicPdsAdapter` and XRPC

**Test (Red):**

- App-password login calls `com.atproto.server.createSession` with the
  identifier and app password and stores `accessJwt` in a zeroizing value.
  The password and token never appear in `Debug`, errors, or logs.
- `get_record`, `list_records`, `create_record`, `put_record`, and
  `delete_record` send the expected XRPC paths, query parameters, and JSON
  bodies with `Authorization: Bearer`.
- `upload_blob` posts raw bytes to `com.atproto.repo.uploadBlob` with
  `Content-Type: application/octet-stream` and parses the returned `BlobRef`
  (`ref`, `mimeType`, `size`).
- `get_blob` fetches `com.atproto.sync.getBlob`; `export_repo` fetches
  `com.atproto.sync.getRepo` and returns the CAR bytes.
- XRPC errors map to `StorageError::Xrpc { status, code, message }` without
  leaking auth headers. A malformed BlobRef, a missing `cid`, or a size mismatch
  is an error.
- A `wiremock` server covers success, 401, 400 with an XRPC error body, and a
  truncated CAR.
- No default test performs network I/O.

**Implementation (Green):** a small `PdsClient` over `reqwest`. It implements
`StorageAdapter` for a configured base URL, DID, and app-password session.
`describeServer` is optional; if called, it records `blobUploadLimit` and the
1 MiB chunk must fit.

### Slice 2.A6 — Town repository integration

**Test (Red):**

- `TownRepository::load(adapter, repository_did)` reads `dev.keytog.manifest`
  and `dev.keytog.entry` records, converts them to core Town types, and calls
  `verify_town`.
- A valid memory-backed Town passes.
- Each of the six `HostilePdsAdapter` mutations makes `load` fail with the
  expected `TownError`/`StorageError`.
- The verifier rejects an entry whose PDS-reported CID does not match the
  recomputed Record CID, even when the next `prev` is consistent with the
  forged value.
- A live `PublicPdsAdapter` loaded Town passes the same verifier after the live
  smoke test writes it.

**Implementation (Green):** `keytog-atproto::town_repo`, a thin I/O-to-pure
adapter. Mapping and verification stay in `keytog-core`.

## Live PDS smoke test

`crates/keytog-atproto/tests/live_pds.rs` is `#[ignore]`. It runs only when the
operator asks for it:

```sh
KEYTOG_TEST_PDS_URL=https://bsky.social \
KEYTOG_TEST_PDS_IDENTIFIER=alice.example \
KEYTOG_TEST_PDS_APP_PASSWORD=xxxx-xxxx-xxxx-xxxx \
  cargo test -p keytog-atproto --test live_pds -- --ignored --nocapture
```

- Create a dedicated app password in the PDS web settings. Use the app password,
  not the account password. No OAuth client, DPoP key, or browser flow is
  needed.
- The app password is read from the environment, never from argv or a committed
  file, and is not printed.
- The session response supplies the DID. The test writes under
  `dev.keytog.test` with a unique `rkey`, uploads one sealed 1 MiB chunk,
  creates and reads back the record with `validate: false` (the test lexicon is
  not installed on the PDS), verifies the blob CID and decryption, then
  deletes the record.
- Blob deletion is best-effort: the PDS garbage-collects an unreferenced blob
  after its grace window. The test does not assume immediate deletion.
- If `KEYTOG_TEST_PDS_URL` is unset, the ignored test exits with a skip
  message.

## Completion criterion

All of the following pass:

1. `verify_town` accepts a valid Town export and rejects all six
   `HostilePdsAdapter` mutations:
   byte flip, PDS-forged entry without TAK, swapped manifest, deleted middle
   entry, truncated head against a newer anchor, and relocated `rkey`.
2. A BDAV-positive blob (`video/mp2t`) causes exactly one re-seal; the record
   write then succeeds with the returned `mimeType` and exact size.
3. Attested Town records and Record CIDs hash under the ATProto data model,
   using the pinned `datamodel` vectors and the new Town CID pins.
4. `LocalReplicaAdapter` round-trips records and blobs, detects tampering, and
   exports/imports a verified CAR v1.
5. `PublicPdsAdapter` passes the mock XRPC tests and the ignored live-PDS smoke
   test with an app password.
6. No default test performs network I/O.
7. The gates pass:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo check --workspace --all-targets --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo deny check
cargo +1.90.0 check --workspace --all-targets --locked
```

## Out of scope

- Rekor, RFC 3161, and witness-repo anchoring.
- S3-compatible local replicas and multi-replica sync.
- Spaces (`SpacePdsAdapter`), STAR-lite, and space credentials.
- Castle/Keep key wrapping, epochs, grants, and revocation.
- The final `keytog` CLI command surface and exit-code contract.
- Production `dev.keytog.*` replacement; the constant stays configurable.

## Risks and follow-ups

- `PublicPdsAdapter` against a real PDS depends on the operator's app-password
  policy and blob limits. `describeServer` reports the limit; the test checks
  that one 1 MiB chunk fits.
- A local anchor catches rollback relative to the last local checkpoint, not an
  attacker with read/write access to the local anchor file. External anchoring
  is the Phase 5 hardening step.
- The Town manifest is a singleton record whose Record CID changes when it is
  rewritten. The anchor pins a specific manifest version; the entry chain proves
  the anchored entry head is an ancestor of the current chain.
- `@atproto/lex-json` and `hpke` issues filed on 2026-11-06 may change the
  reference behavior before Phase 2 completes; re-check the links in
  `plans/upstream-reports/`.
