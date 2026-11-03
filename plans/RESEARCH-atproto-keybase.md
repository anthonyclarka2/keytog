# Assessment: ATProto “Town / Castle / Keep” and a Rust Path to Keybase-on-ATProto

**Date:** 2026-11-03
**Status:** Research and decision input. Not an implementation plan.
**Input:** `plans/SPEC-atproto-town-castle-keep-v0.1.md` (v0.1, 2026-11-03; a copy of the attached `atproto-town-castle-keep.md`), referred to below as **the Spec**.
**Purpose:** Test the Spec’s factual claims, find the documents it could not find, assess whether a Keybase server can be built from the open client plus API docs, and judge Rust viability for the end goal.

This is an assessment, not a revision of the Spec. Appendix B lists the edits a revision should make. The Spec’s central intuition is good; several load-bearing details are wrong or under-specified. Those details change the architecture, so they must be settled before code.

---

## 0. Verdicts at a glance

| Question | Verdict | Confidence |
|---|---|---|
| Is the town/castle/keep tiering worth building? | **Yes.** The confidentiality tiers, per-object keys, and cheap forward revocation are sound. | High |
| Is the Spec’s key hierarchy correct? | **No.** The castle-side wrap of the personal key either gives the keep to castle members or does nothing. It violates R2 as written. | High |
| Does the town gate detect hostile-PDS tampering? | **Partly.** It detects forged entries, but not deletion or truncation, because the manifest does not commit to the entry set. | High |
| Is the metadata-hygiene claim true? | **No, not in a public repo.** Record existence, collection names, counts, rkeys, and commit timing are public. Spaces can hide them from public scrapers, not from the PDS. | High |
| Does ATProto Spaces exist? | **Yes, as an alpha.** Proposal 0016, live since 2026-08-20, reference implementation PR #5187, Rust implementations. Still absent from the official specs index and explicitly not production-ready. | High |
| Does `com.atproto.repo.createSignedCommit` exist? | **No.** The closest paths are whole-repo `importRepo` and PDS-held signing keys via `reserveSigningKey`. | High |
| Does account migration change the DID? | **No.** The DID is immutable; migration changes the PDS and the signing key. Re-registration creates a new DID. | High |
| Can a full Keybase-compatible server be built from the client code and API docs? | **No, not realistically.** The public docs cover 13 v1.0 calls; the modern client references ~180 endpoint strings and ~505 Avro method declarations. The server source is closed. | High |
| Can a KBFS-only server be built? | **Yes, for a lab or single-user deployment.** The remote block/metadata interfaces are defined by the client, and server addresses are overridable. It is still a substantial reverse-engineering project. | Medium |
| Is Rust viable? | **Yes for an ATProto-native app.** Mature crypto crates and a growing Rust ATProto ecosystem. Two gaps: no maintained Saltpack crate, and the Rust ATProto/PDS crates are pre-1.0. | High |
| What should we build? | **An ATProto-native `keytog` app and service, not a Keybase server replacement.** Use an existing Rust PDS/space host; build the encryption, grants, manifest/anchor, backup, and CLI layers. | High |

**Bottom line:** build the app, not the Keybase server. Keep the Spec’s threat-model discipline and per-object-key design. Replace its keep/castle nesting, town manifest, metadata claims, nonce derivation, and DID binding. Treat Spaces as optional defence-in-depth, not as the confidentiality mechanism.

---

## 1. What the Spec gets right

These are real strengths and should survive the rewrite:

1. **Threat-model first.** Naming A1–A4 and stating what each adversary must not learn is the right way to start.
2. **The PDS is not the backup.** Blob GC, account deletion, and operator shutdown make this non-negotiable.
3. **No key material on the PDS.** This is a defensible divergence from Keybase’s server-assisted key model, and it removes a class of server-coercion risk.
4. **Per-object DEKs, wrapped to recipients.** This is the right primitive for cheap forward revocation. It is also the right shape for a PQ migration that rewraps rather than re-encrypts.
5. **AEAD with context binding.** Binding zone, object, epoch, and chunk index is correct. The exact fields need fixing, but the principle is right.
6. **Fixed-size chunks and padding.** Hiding exact plaintext length is worth doing; the arithmetic and bucket selection need correction.
7. **“Detectable, not preventable” for the town.** Against a PDS that holds the repo signing key, this is the honest guarantee. The Spec says it plainly.
8. **The vendor-death lesson.** KBFS public folders shutting down on 2026-12-01 is a concrete reminder that hosted designs die. Content-addressed, portable records are a better substrate.
9. **R1 and R2 from Tognazzini.** The adjustable-porosity and one-leak-in-a-lifetime requirements are the right design constraints. The Spec quotes them accurately enough.
10. **Phase 0 verification discipline.** Refusing to build on unverified protocol claims is correct. This document is largely Phase 0 output.

---

## 2. Factual corrections

All URLs were retrieved on **2026-11-03** unless noted.

| # | Spec claim | What is actually true | Source | Impact |
|---|---|---|---|---|
| 1 | Spaces is “not listed in the specs index”; treat as proposal/experimental. | The official specs index still has no Spaces entry, but Spaces shipped as an **alpha on 2026-08-20**. There is a detailed proposal (0016), a reference implementation branch/PR #5187, an alpha PDS image, and Rust implementations (`rsky-space`, `atproto-crates` PDS). It is access control, **not** confidentiality. | `atproto.com/blog/atproto-spaces-alpha`; `github.com/bluesky-social/proposals/tree/main/0016-permissioned-data`; `github.com/bluesky-social/atproto/pull/5187` | The Spec’s “Spaces may be used as optional defence in depth” is still the right posture, but the status text is stale and the access model is more nuanced. |
| 2 | A pre-signed commit path may exist (`createSignedCommit` or equivalent). | **No such method exists.** The `com.atproto.repo` lexicon set is `applyWrites`, `createRecord`, `deleteRecord`, `describeRepo`, `getRecord`, `importRepo`, `listMissingBlobs`, `listRecords`, `putRecord`, `strongRef`, `uploadBlob`. `importRepo` imports a whole CAR; `reserveSigningKey` reserves a PDS-held key for account creation/migration. | `github.com/bluesky-social/atproto/tree/main/lexicons/com/atproto/repo`; `com.atproto.server.reserveSigningKey` | The town gate’s Option A is unavailable. For a hosted PDS, Option C (detectable forgery) is the only standard path. Option B requires operating the PDS or a custom PDS. |
| 3 | Account migration does not preserve the DID; a new DID is generated. | The DID is **unique and immutable**. Migration updates the DID document to a new PDS and a new `#atproto` signing key. A new account gets a new DID; migration does not. | `atproto.com/specs/account` (“unique and immutable DID”); `atproto.com/specs/did`; `atproto.com/guides/account-migration` | The AAD binding to `accountDID` survives migration. It does **not** survive re-registration. The Spec’s Q3 premise is backwards. |
| 4 | The Keybase server source may be available. | `github.com/keybase/server` returns 404. Issue #24105, “Open source the server components of Keybase,” has been open since **2020-05-07**. Issue #6374 (“Server?”) has been open since 2017-03-27. Only the client, Saltpack, KBFS client, and auxiliary libraries are public. | GitHub API, 2026-11-03; `github.com/keybase/client/issues/24105`; `github.com/keybase/client/issues/6374` | Any Keybase-compatible server must be reverse-engineered from the client. The Spec’s §14 correction is right. |
| 5 | Keybase secret keys never leave the device. | Keybase’s `key/add` API accepts a **P3SKB** (passphrase-encrypted secret-key blob), and the client can store an encrypted key backup on the server. The server cannot decrypt it without the passphrase, but it can mount an offline dictionary attack against a weak passphrase. “Never leave the device” is therefore false as a general statement. | `keybase.io/docs/api/1.0/call/key/add`; `keybase.io/docs/api/1.0/p3skb_format`; keybase/client `go/libkb/delegatekey.go` | The Spec’s claim is false. The new design’s “no key material on the PDS” is a real divergence, and it creates the recovery problem the Spec tries to solve with Shamir. |
| 6 | The Keybase server holds half of every key; per device, a 32-byte half plus the client’s half. | Keybase splits the **per-TLF crypt key** into a server half (stored by the key server) and a client half (encrypted to each device in the metadata). The true TLF key is unmasked from both. It also stores server halves for block keys. It does not hold half of every key, and it does not hold a per-device secret half in the way described. | keybase/client `go/kbfs/libkbfs/key_manager.go` (`unmaskTLFCryptKey`); `go/kbfs/kbfscrypto/crypto_key_types.go` (`TLFCryptKeyServerHalf`); `protocol/avdl/keybase1/metadata.avdl` (`putKeys`, `getKey`) | The Spec’s critique of server-assisted keys is directionally right, but the factual description is wrong. Fix the inheritance table before using it to justify the new design. |
| 7 | KBFS has no single shared group key. | KBFS has a per-TLF crypt key, split into server and client halves. Per-block keys are separate. The “folder secret” is not a plain shared key; it is a split key. | Same as #6 | The Spec’s “no single shared group key” is imprecise. Its own design also has a shared castle secret (`S_castle`), so the contrast is not clean. |
| 8 | “The code was open the whole time.” | The **client** was open. The **server** was not. The public-folder design was documented; the server-side implementation was not. | Issue #24105; `keybase.io/docs/kbfs`; `book.keybase.io/docs/server` | The lesson (“open source is not the same as portable”) is right; the sentence is false. |
| 9 | Tognazzini proposed three tiers: Castle Keep, Ramparts, Town. | The article is **“On Walls and Mouse Holes: Security and privacy,” Ask Tog, November 1999.** It describes four boundaries: **Castle Keep**, **Ramparts**, **Town Wall**, and **Beyond the Town Wall**. The Spec’s “Castle” corresponds to the Ramparts, and its “Town” corresponds to the outside world, not the original Town. | `asktog.com/columns/031WallsAndMouseholes.html` | The naming is semantically inverted. This matters for the product metaphor, not just citation hygiene. See §7.1. |
| 10 | Blob backup is `listBlobs → listMissingBlobs → uploadBlob`. | `listMissingBlobs` is for import: the PDS tells the client which blobs are missing. Download is `com.atproto.sync.listBlobs` (paginated, max 1000) followed by `com.atproto.sync.getBlob`. Temporary, unreferenced blobs are excluded from `listBlobs`. | `com.atproto.sync.listBlobs`, `com.atproto.sync.getBlob`; `com.atproto.repo.listMissingBlobs`; `atproto.com/specs/blob` | The backup procedure as written is wrong. Fix it before Phase 5. |
| 11 | Every chunk is exactly 1 MiB; the record `size` is always 1 MiB. | AEAD adds a 16-byte tag (and any header), so the blob is larger than 1 MiB. The blob `size` field is the **actual blob size**; lying about it is not portable. | `atproto.com/specs/blob`; `com.atproto.repo.uploadBlob` | The padding rule and the size field contradict each other. Define a constant **ciphertext** chunk size, not a constant plaintext size plus an inconsistent size field. |
| 12 | A4 (quantum) must learn zero bits about the keep. | X25519/HPKE is not post-quantum. A harvest-now-decrypt-later adversary who captures wrapped DEKs can recover them with Shor’s algorithm. The Spec later admits this in §6.4, contradicting §2.3/§2.4. | `atproto.com/specs/cryptography` (curves); RFC 9180; NIST PQC | Either use a PQ/hybrid KEM for the keep from day one, or scope A4 out and say so in the manifest and docs. “Zero bits” is not achievable with X25519. |
| 13 | ATProto offers end-to-end encryption. | False. The Cryptography spec says: **“Data encryption is not used directly in the protocol, though many components use secure network transport based on TLS.”** Spaces is access control, not confidentiality. | `atproto.com/specs/cryptography`; Spaces proposal/blog | All confidentiality is application-level. The Spec’s correction is right. |
| 14 | ATProto requires low-S ECDSA for repo commits; Ed25519 is the default TAK. | ATProto supports **P-256 and K-256 only** for repo/commit/label signatures and requires low-S. Ed25519 is not an ATProto signing curve. It can be used for an application-level TAK, but then it is outside ATProto’s crypto profile and cannot be used in an `#atproto` verification method or a badge.blue-style attestation without a custom encoding. | `atproto.com/specs/cryptography`; `atproto.com/specs/did` | If the TAK is app-level, Ed25519 is acceptable. If the TAK should use ATProto attestations, use P-256/K-256. Do not cite low-S rules for Ed25519. |
| 15 | The town manifest must not enumerate castle/keep objects, so their existence is hidden. | The manifest may not enumerate them, but the **repo does**: collection names, record counts, rkeys (often TIDs), commit `rev` values, and blob refs are public. A public scraper sees the castle/keep object graph even if the payload is encrypted. | `atproto.com/specs/repository`; `atproto.com/specs/sync` | The metadata-hygiene claim is false for a public repo. Use a space or a separate account, or document the leak. |
| 16 | Space reads are all-or-nothing, so only encryption can subdivide a zone. | A **space credential** grants whole-space read/sync access. But multiple spaces (`skey`), space types, and `read_self` OAuth scopes create separate access boundaries. For a single space, read is all-or-nothing. For confidentiality against the PDS, encryption is still required. | Spaces proposal §“Read access”; §“OAuth scopes” | The Spec’s conclusion is too strong. Multiple spaces can subdivide access; encryption remains mandatory for confidentiality. |
| 17 | Saltpack is a viable Rust framing choice (implied by D4). | There is **no maintained Saltpack crate on crates.io** (`saltpack` does not exist). GitHub has several unfinished Rust implementations. The Go implementation and spec exist, but porting it is a project. | crates.io API; GitHub search `saltpack language:rust` | Rust’s language choice changes the framing decision. Either implement Saltpack and pass its vectors, or choose a documented alternative. |
| 18 | The PDS is a “dumb, public, content-addressed ciphertext bucket.” | For public repos, mostly. For space repos, the PDS enforces access control, issues credentials via the space authority, computes/verifies HMACs, and can read the data. It is not dumb. | Spaces proposal; `atproto.com/specs/blob` (quotas, MIME sniffing) | The model differs by zone. A single “dumb bucket” description will produce wrong security assumptions. |
| 19 | `did:web` is a stable alternative to `did:plc`. | `did:web` is supported, but it has **no migration or recovery mechanism** if the domain is lost, and it is tied to DNS/TLS. `did:plc` is the migratable identity. | `atproto.com/specs/did` | `did:web` is a trade-off, not a strict upgrade. The principal must control the domain and understand the loss mode. |
| 20 | Keybase public folders shut down on 2026-12-01. | Confirmed. `keybase.pub` shut down in March 2023. | Reddit r/Keybase announcement; search results | The vendor-death motivation is real. |

### 2.1 Documents the Spec said were unavailable — what now exists

| Document | Status on 2026-11-03 |
|---|---|
| Spaces specification | **Proposal 0016** at `github.com/bluesky-social/proposals/tree/main/0016-permissioned-data`; **alpha blog** at `atproto.com/blog/atproto-spaces-alpha`; **reference implementation** at `github.com/bluesky-social/atproto/pull/5187`; not in the official specs index; explicitly a proposal/alpha. |
| Delegated signing authority spec | **Still does not exist.** No `createSignedCommit`; no signing-authority entry in the specs index. `reserveSigningKey` and `importRepo` are the nearest supported mechanisms. |
| ATProto E2EE | **Still does not exist.** The Cryptography spec says data encryption is not used directly in the protocol. Spaces is access control, not confidentiality. |
| Keybase server source | **Still not public.** `github.com/keybase/server` 404; issue #24105 open since 2020-05-07. |
| Keybase API docs | **Exists but is v1.0-era and incomplete:** 13 documented calls at `keybase.io/docs/api/1.0`. The modern client references ~180 endpoint strings. |
| Keybase Book server/security docs | **Exists:** `book.keybase.io/docs/server` explains sigchains, merkle roots, and the threat model. It explicitly says the reference client would need modifications to handle a read-only server. |
| Tognazzini article | **Found:** `asktog.com/columns/031WallsAndMouseholes.html`, “On Walls and Mouse Holes: Security and privacy,” November 1999. Four boundaries, not three. |
| Saltpack Rust implementation | **No maintained crate.** GitHub: `Phaiax/rsaltpack` (unfinished), `jacklund/saltpack-rs` (0 stars), `drbh/saltpack-rs` (WIP), `kcchu/rust-saltpack`. |
| Rust ATProto PDS / Spaces | **Exists and is active:** `rsky` (Apache-2.0, `rsky-space`, `rsky-pds`, `rsky-space-host`, `rsky-daemon`), `atproto-crates` PDS (Tangled), `Tranquil PDS`, `adenosine-pds`; the atproto blog lists `rsky` and `atproto-crates` as spaces-capable. |

### 2.2 What this assessment did not verify

- **Operator-specific behavior:** whether the target PDS supports Spaces, its blob/record/account quotas, blob GC window, public `getBlob` behavior for space blobs, `importRepo` conditions, `createdAt`/TID rewriting, and PLC rotation-key policy. These are Phase 0 operator checks (Q5, Q7–Q15).
- **`atproto-crates` licensing/version:** the project is hosted on Tangled; the atproto blog lists it as spaces-capable, but its license and release cadence were not audited here.
- **badge.blue:** it is a community specification, not an official ATProto spec. The Rust crate exists; the spec should be pinned and tested before relying on it.
- **Rust PDS production readiness:** `rsky` is pre-1.0 and `rsky-pds` is not published; `atproto-crates` and `Tranquil PDS` were not benchmarked or audited.
- **Keybase server semantics:** this assessment reads the client and public docs; it did not attempt a full server implementation or a compatibility test against the client.
- **Legal/trademark:** running a Keybase-compatible service may raise trademark/impersonation issues; not assessed.

---

## 3. Critical design flaws and proposed fixes

### 3.1 The keep/castle gate is cryptographically inverted (Critical)

**The flaw.** The Spec says `$K_me` is wrapped “under `S_castle`” and stored in the castle, and also wrapped under the principal’s device keys and stored in the keep. It then claims a castle member with `S_castle` “recovers only the castle-side wrap of `$K_me`” and that the wrap is “unopenable” without a principal device key.

That is false if the wrap is an encryption under `S_castle`. Anyone with `S_castle` can decrypt it and recover `$K_me`. The castle gate then hands the keep to every castle member, violating R2. If the castle-side wrap is instead under a key the castle does not have, then it is not a castle-side wrap at all, and the castle contributes nothing to the keep’s gate.

There is also a category error: HPKE is public-key encryption, and `S_castle` is a symmetric secret. “HPKE under `S_castle`” is not a construction. If the intent is symmetric key wrapping, the conclusion is the same: whoever holds `S_castle` unwraps `$K_me`.

**Why it matters.** This is the one flaw that can silently destroy the keep. It is also the flaw most likely to survive into code because the prose sounds plausible.

**Fix.**

- Make the keep hierarchy **independent** of the castle. `K_root` is random; `K_keep_epoch = HKDF(K_root, "keytog/keep/epoch/" || epoch)`; keep objects use random per-object DEKs, wrapped to principal devices and/or `K_keep_epoch`.
- **Never** wrap `K_keep_epoch`, `K_root`, or a keep DEK under `S_castle`.
- If family-assisted recovery is wanted, give one **Shamir share** of `K_root` to a family member, not the keep key. With a 3-of-5 threshold, that member alone cannot recover the keep; this is a deliberate, documented trust-set overlap, not a cryptographic gate.
- Treat “first the town gate, then the castle gate” as **application authorization/UX**, not as a wrapping chain. A keep grant is authorized by a principal device signature; castle membership is irrelevant. If the product wants a “family admin approves keep access” flow, implement it as an explicit grant policy, not as key wrapping.
- Update the Spec’s §5.2, §12.1, §12.2, §17.2, and D2 to match.

### 3.2 The town manifest does not commit to the town entries (Critical)

**The flaw.** The manifest contains `authorityKeyIds`, `lexicons`, `policy`, and `createdAt`. It does not contain a commitment to the set of town entries. A hostile PDS can delete an entry, truncate the log, or serve a repo with fewer records. The deleted entry’s TAK signature does not help because the verifier never sees it. The Spec’s Phase 1 acceptance tests cover a flipped payload, a re-signed entry, a swapped manifest, and a tampered blob — but **not deletion**.

**Fix.** Make the town an append-only, hash-chained log with a signed head:

```json
{
  "$type": "app.keytog.manifest",
  "vaultId": "<random 128-bit>",
  "version": 1,
  "prev": "<previous manifest CID | null>",
  "authorityKeyIds": ["town-authority-1"],
  "town": {
    "head": "<CID of latest entry>",
    "entryCount": 42,
    "logId": "keytog-town-v1"
  },
  "lexicons": { "entry": "app.keytog.entry" },
  "policy": { "read": "public", "write": "authority-signature-required" },
  "createdAt": "2026-11-03T12:00:00.000Z"
}
```

Each entry:

```json
{
  "$type": "app.keytog.entry",
  "vaultId": "<same>",
  "zone": "town",
  "seq": 42,
  "prev": "<CID of entry 41 | null>",
  "payload": { "kind": "note", "text": "public town content" },
  "createdAt": "2026-11-03T12:00:00.000Z",
  "signatures": [ "..." ]
}
```

The entry CID is the DRISL-CBOR CID of the signed entry. `manifest.town.head` commits to the latest entry; `entryCount` and `prev` make truncation detectable. The verifier walks the chain from `head` back to genesis, checks every attestation, `prev`, `seq`, and `vaultId`, then recomputes the head and compares it with the manifest.

**Operation inversion does not close this gap.** It validates a stream of operations against the previous commit’s MST root, but the previous commit is self-signed by the PDS. It proves internal consistency, not authorship. The TAK attestations plus the signed head are the authorship layer.

**Freshness is still a problem.** A hostile PDS can withhold the latest manifest/head. The verifier must obtain the head from at least one independent source (Rekor/RFC 3161 anchor, a mirror on a different operator, or a second DID’s repo). If the head is stale beyond a configured window, the verifier should warn; “stale” is not the same as “forged,” but both are failures for the user.

**Operational consequence.** Updating the manifest on every entry requires the TAK or a delegated publisher key. If the TAK is offline, use a delegated online publisher key with a TAK-signed delegation certificate, or batch entries and sign a new head periodically. Do not pretend an offline key can sign every write without a workflow.

### 3.3 Metadata: the public repo is the leak the Spec says it isn’t (High)

**The flaw.** The Spec says the manifest must not enumerate the existence, count, or size of castle/keep objects. But if those objects are records in the same public repo, the repo itself enumerates them: collection NSIDs, record counts, rkeys (often TIDs), commit `rev` values, and blob refs are all public. Encryption hides the plaintext, not the object graph.

**Fix options.**

| Option | Hides existence/count from public scraper? | Hides from PDS? | Complexity | Notes |
|---|---|---|---|---|
| Public repo, encrypted records | No | No | Low | Simplest; document the metadata leak. |
| Space repo for castle/keep | Yes, without a credential | No | Medium | Spaces alpha; separate sync/backup; authority key risk. |
| Separate pseudonymous ATProto account | Partly | No | Medium | Correlation by timing/IP still possible; account migration/linkability issues. |
| Single opaque bundle per zone + dummy records | Partly | No | High | Updates still reveal changes; padding/dummy policy needed; poor incremental sync. |

**Recommendation.** Make content confidentiality mandatory and metadata minimization best-effort. If the principal cares about existence/count, use a space (or a separate account) for castle/keep. Do not claim the manifest hides what the repo exposes. Add the chosen leak profile to the manifest and docs.

Two further leaks are easy to miss:

- Non-TID rkeys do not hide timing. The commit `rev` and the firehose event `time` are still time-ordered; a scraper can correlate activity even with random rkeys.
- Filler records cost quota and do not hide the record count. They can blur activity cadence, but an observer still sees the repository size and the number of commits.

### 3.4 Nonce derivation contradicts the randomized-encryption rule (High)

**The flaw.** The Spec’s §3.6 says “Randomised encryption. Identical plaintext MUST NOT produce identical ciphertext. A fresh nonce per write; no deterministic or content-derived nonces.” The Spec’s §6.2 then derives the nonce deterministically:

```
nonce_i = HKDF-SHA256(ikm = chunkKey_i, salt = "", info = "tck/v1/nonce|" || objectID || i, len = 24)
```

This is a deterministic, key-derived nonce. It is safe only if the chunk key is never reused; the Spec does not prove that across crashes, retries, restores, or rewrap migrations.

**Fix.** Use a random 24-byte nonce per chunk, stored in the chunk header and authenticated as part of the AAD. The overhead is 24 bytes per 1 MiB chunk — negligible. If you prefer a counter construction, use a random per-object base nonce plus a counter, and forbid DEK reuse; but random per chunk is simpler and matches the stated rule.

### 3.5 Chunk sizing and padding have arithmetic and bucket leaks (Medium-High)

**The flaws.**

- A 1 MiB plaintext chunk + 16-byte Poly1305 tag is 1 MiB + 16 bytes, not 1 MiB. The record `size` cannot be both the actual blob size and exactly 1 MiB.
- “Next power of two” padding leaks the exact chunk count when the true count is already a power of two. A 4-chunk object stays 4 chunks; an observer learns the exact count, hence the size to within one chunk.
- The overhead of power-of-two padding can be 2× for large objects.

**Fix.**

- Define a constant **ciphertext chunk size** (e.g., 1 MiB total including tag and chunk header). The plaintext payload is `chunk_size - tag_len - header_len`.
- Pad the final plaintext chunk with random bytes to that constant; put the true plaintext length and true chunk count inside the encrypted header.
- Store the actual constant blob size in the record; do not lie.
- Use a strict bucket table, e.g. `1, 2, 4, 8, 16, 32, 64, 128, ...`, but pad to the **next bucket strictly greater** than the true count, or enforce a minimum of 2 chunks for any non-empty object. Document that bucket granularity leaks.
- Choose the chunk size from the target PDS’s `describeServer.blobUploadLimit` and account quota, not a hardcoded 1 MiB.

### 3.6 AAD binds DID/atURI, contradicting portability (High)

**The flaw.** The Spec’s §13.4 says the keep’s ciphertext is “fully portable: no dependency on the account DID, handle, or PDS for decryption,” but the Spec’s §6.2 binds `accountDID`, `atURI`, and `rkey` into the AAD. If the DID changes, decryption fails. The Spec’s Q3 assumes migration changes the DID; it does not. Re-registration does.

**Fix.**

- Bind to a stable **`vaultId`** (random, created at genesis, stored in the manifest and in every object header/AAD). This survives DID changes, PDS migration, handle changes, and re-registration.
- Separately bind the current `authorDID`/`spaceURI`/`collection`/`rkey` into the **grant record** or a signed **identity binding** record, not into the immutable payload AAD. The binding can be rotated without re-encrypting payloads.
- If anti-transfer is required, include `vaultId + zone + objectId + epoch + chunkIndex` in the payload AAD; include the AT-URI in the grant/envelope signature and in the object header’s authenticated metadata. A moved record fails the grant/header check even if the payload AAD is stable.
- For space records, remember the AT-URI authority is the **space DID**, not the account DID; the author DID is a separate segment. The current AAD format is public-repo-centric.

### 3.7 Quantum threat model is inconsistent (High)

**The flaw.** A4 (future quantum adversary) is in scope for the keep, with “zero bits” required. The design uses X25519/HPKE, which Shor breaks. The Spec’s §6.4 admits this, but the Spec’s §2.3/§2.4 still claim the stronger property. The overall system is computational, not information-theoretic.

**Fix.**

- Decide explicitly: is A4 in scope for the keep, or best-effort? If in scope, use a **hybrid PQ KEM** (X25519 + ML-KEM-768) for keep key wrapping from day one, with a versioned envelope and algorithm identifiers. Mark it experimental until the HPKE PQ construction is standardized and audited.
- If A4 is out of scope, say so in the threat model, the manifest, and the user docs. Do not claim “zero bits.”
- Keep the symmetric margin: ChaCha20-Poly1305 with 256-bit keys gives ~128-bit security under Grover. Good. But the Spec’s HPKE profile uses **AES-128-GCM**, which gives ~64-bit security under Grover. Use AES-256-GCM or ChaCha20-Poly1305 for the HPKE AEAD if the PQ margin matters.
- Fix the threat-model wording. “Unlimited classical compute” also breaks 256-bit AEAD by exhaustive search. Say “computationally bounded” or “no known attack below 2^128,” and keep the Shamir zero-bit claim scoped to the share distribution.
- For the TAK, if long-term verifiability matters, plan a hybrid P-256 + ML-DSA-65 signature or a PQ migration path. Do not claim ATProto compatibility for ML-DSA; it is app-level.

### 3.8 Spaces changes the access/confidentiality model (High)

**The status.** Spaces is an alpha extension for permissioned data. It is **access control, not confidentiality**. The PDS and authorized applications can read the data they handle. Space repos use a different repository format (LtHash set-hash, HMAC authenticity, STAR-lite serialization), a different sync protocol (no relay/firehose), and short-lived space credentials.

**What it changes.**

- **If castle/keep use spaces:** the records are not in the public repo, so a public scraper cannot list them without a credential. The PDS can still read the ciphertext (not plaintext if you encrypt). The space authority can issue credentials to apps; a malicious app with a credential can read the whole space. The PDS holds the `#atproto_kem` key and can forge space-repo MACs; AEAD tags are your only integrity/confidentiality against the PDS.
- **“No key material on the PDS” needs a qualifier.** It means no **content** key material (root/zone/DEK/wrapped-unwrapped keys). The PDS necessarily holds its own repo signing key and, for spaces, the `#atproto_kem` private key. The design must not confuse the two.
- **Space authority key control:** the authority’s `#atproto` key signs credentials. If the PDS holds it, the PDS can issue credentials and read the space. For a family space, use a dedicated authority DID whose keys you control; otherwise the PDS is the authority.
- **Space deletion:** deleting the authority account deletes all spaces under it; members’ records remain but become unreadable. This is an availability risk. Plan authority DID recovery.
- **Backup:** space repos are fetched via `com.atproto.space.getRepo` (STAR-lite), not the public CAR endpoint; blobs via `com.atproto.space.listBlobs/getBlob`. The public backup procedure does not cover them.
- **Alpha caveats:** breaking changes, no backups, the alpha PDS is deleted at the end, not for production. Do not put real secrets in it.

**Recommendation.** Use Spaces as optional defence-in-depth for castle/keep, not as the confidentiality guarantee. Encryption is mandatory regardless. If the target PDS does not support Spaces, use encrypted public records and document the metadata leak. Do not depend on alpha availability for the keep.

### 3.9 The town gate’s Option A does not exist (High)

**The finding.** There is no `com.atproto.repo.createSignedCommit` or equivalent. The `com.atproto.repo` lexicon set has no client-signed commit method. `importRepo` imports a whole CAR (used for account migration) and the reference PDS rewrites the commit `rev` and applies it; it is not an incremental client-signing API. `reserveSigningKey` reserves a PDS-held signing key for account creation/migration. The PDS holds the `#atproto` private key and signs normal commits.

**Consequences.**

- **Hosted PDS:** Option C is the only standard path. The town’s authorship guarantee is TAK attestations + a signed head/log + an external anchor. The PDS can forge repo commits, delete records, and rotate the DID if it holds the PLC rotation key. You can detect forgery/truncation only if you know the latest head; you cannot prevent it.
- **Self-hosted or custom PDS:** Option B. The principal (or a process they control) holds the repo signing key; the PDS can be a dumb store plus the custom keytog service. This is the strongest option, but it is operationally heavier and not a hosted-PDS feature.
- **Option A:** unavailable. Do not plan around it.

**Additional mitigation.** The principal should hold a **PLC rotation key** (ideally offline), separate from the PDS’s key. A hostile PDS that holds the only rotation key can rewrite the DID document and the handle. Monitoring is detection, not prevention. This is more important than the Spec’s “monitor the PLC directory” bullet.

**Recommendation.** For the MVP, use a **self-hosted Rust PDS** if the principal can operate it (Option B: strongest town integrity, control over Spaces), or a **trusted hosted PDS** with TAK + signed head + external anchor and a principal-held PLC rotation key (Option C). Do not wait for Option A.

### 3.10 Revocation cost and per-object grant scaling (Medium)

**The flaw.** The Spec says revocation costs “kilobytes of key rewrap.” That is true for the zone secret, but the design also uses per-object grants to each member device. For `M` objects, `N` members, and `D` devices per member, the number of grant records is `O(M × N × D)`. A 100k-object family archive with 6 members × 2 devices is 1.2M grant records. That is not kilobytes, and it is a lot of records for a PDS with quotas.

**Fix.**

- Clarify what revocation actually does: future objects are unreadable because you stop granting them; existing objects remain readable if the member already unwrapped the DEK (the Spec acknowledges this). No rewrap is needed for future objects.
- Reject the Spec’s own alternative of deriving object DEKs as `HKDF(S_castle_epoch, ...)`. It contradicts the recommendation to use independent random DEKs and would make a zone-secret compromise catastrophic for every object in the epoch. Keep independent random DEKs.
- For the castle, consider a per-member **grant key** (wrapped once per device) that wraps per-object DEKs for that member, plus per-object exceptions. This reduces records at the cost of coarser revocation (revoking the member invalidates the grant key; old objects still readable if already unwrapped).
- For the keep, principal devices are equally trusted; use `K_keep_epoch` wrapped per device and per-object DEKs wrapped under `K_keep_epoch`. This is simpler and has fewer records, but a compromised keep device can read **all** keep objects. If that is unacceptable, wrap each keep DEK directly to each device instead (more records).
- Add a scalability table and a quota budget to Phase 3.

### 3.11 Shamir operational and integrity gaps (Medium-High)

**The flaws.**

- Shamir’s “zero bits with fewer than `k` shares” is true for the secret distribution, but shares need **integrity**: a malicious or corrupted share can produce a wrong secret without detection. Use a verifiable scheme or a MAC over shares, and validate the reconstructed key against a known public commitment.
- The zero-bit claim is about the share distribution, not about the key in the presence of ciphertext. Given a ciphertext encrypted under a key derived from `K_root`, an adversary can test candidate keys; the guarantee becomes computational, not information-theoretic. State this precisely.
- Shares need **refresh/re-sharing** after a holder leaves or a share is suspected compromised. The Spec does not address this.
- The “or the shares must live on offline media held solely by the principal” clause weakens the disjointness rule. If all shares are offline with the principal, losing the devices and the offline media loses the keep; if the principal’s home is compromised, the shares are exposed. Define the threat model for the share set.
- The Spec says “destroying `$K_root` renders the keep permanently unrecoverable, including from backups.” That is true only if every wrapped copy, share, and device key is destroyed. A backup containing a wrapped `K_keep_epoch` under a surviving device key can still recover it. Specify the full destruction procedure.

**Fix.** Use a vetted Shamir implementation (`sharks`, `shamir`) with test vectors; add a public commitment to `K_root` (e.g., a hash in the manifest) to validate reconstruction; define share refresh; require a restore drill; document the residual risk.

### 3.12 Keybase reference facts are imprecise (Medium)

The Spec’s Keybase section is directionally useful but contains errors (see §2, rows 4–8). Fixing them matters because the Spec uses them to justify design choices:

- Keybase’s API accepts **P3SKB encrypted secret-key backups** on the server (`key/add`); “secret keys never leave the device” is false as a general statement.
- Keybase’s KBFS server holds **half of the per-TLF crypt key** and block-key server halves, not “half of every key.”
- The per-block derivation is `HMAC-SHA512(TLF crypt key, block-key server half)`; the first 32 bytes are the key, the next 24 the nonce, then SecretBox. The Spec’s “folder secret, block key” is imprecise.
- The public API docs cover 13 v1.0 calls, not the modern client’s surface. A server built from them will not satisfy the client.
- The merkle root is verified against **pinned KIDs** in `constants.go`; a custom server needs the client to trust its KID (config `keys.merkle`) and serve `key/special`. This is possible but is a client configuration/trust change, not a drop-in replacement.

### 3.13 Lexicon and record-shape issues (Medium)

- `rkey` is not a field in an ATProto record. It is part of the AT-URI and the MST key. The example `app.tck.entry` includes `"rkey"` inside the record; remove it and use the actual rkey in the signing input.
- `payload` needs a lexicon type. An arbitrary JSON object is not a valid Lexicon value unless declared as `unknown`/`json` or a union. Define a proper schema; otherwise the PDS may reject it or clients cannot validate it.
- The signing input covers `payload`, `did`, `rkey`, `anchor`, and `zone`, but not `$type`, `authorityKeyId`, `createdAt`, or other record fields. A hostile PDS could change an uncovered field. Sign the **entire record minus the signature field** (canonicalized), or use an attestation scheme that covers the record CID.
- The NSID `app.tck` is only valid if you control the `tck.app` domain. Choose a domain you control (e.g., `com.example.keytog.*`) and publish the lexicons as `com.atproto.lexicon.schema` records or bundle them in the client.
- `crypto_box_seal` is not a drop-in alternative for DEK wrapping: it has no AAD and no sender authentication. It cannot satisfy the Spec’s own context-binding requirement. Use HPKE with AAD, or a documented sealed-box construction plus a signed grant record.
- Reference PDS record writes have a JSON body limit (1,000,000 bytes in `createRecord`/`putRecord`/`applyWrites`); large payloads belong in blobs. Verify the target operator’s limit.

### 3.14 Backup and migration gaps (Medium-High)

- The public repo CAR export does **not** include blobs. `sync.listBlobs` + `sync.getBlob` is the download path; `listMissingBlobs` is for import. Handle pagination (max 1000).
- A second PDS is not a hot replica of the same DID. ATProto account migration moves the DID to one active PDS; a second account has a different DID and different AT-URIs. Use object storage or a second account with an explicit mapping, and do not assume the same AT-URI/AAD. This is another reason to bind payloads to `vaultId`, not `accountDID`.
- The town is plaintext. “All replicas hold ciphertext only” is true for castle/keep, not for town replicas.
- Relays are not a backup. A public relay may mirror public records, but it can prune, backfill, or omit blobs; do not count it as R-2. For space data there is no relay at all.
- Space repos use `com.atproto.space.getRepo` (STAR-lite) + `com.atproto.space.listBlobs/getBlob`; the public CAR procedure does not cover them. There is no relay for space data, so a PDS loss can lose a space repo unless you replicate it yourself.
- Account migration preserves the DID but changes the PDS and signing key. `importRepo` is a whole-repo CAR import; blobs must be transferred separately. Verify the target PDS accepts imports and what it does with the commit/rev.
- The signing key, PLC rotation key, space authority key, and `K_root` shares are not in the CAR. A backup that contains only records/blobs is not a full backup. Define key recovery separately and test it.
- PDS death does not automatically preserve castle/keep. The Spec’s zone table says castle/keep “survive”; they survive only if a ciphertext replica and the keys/shares exist. The table should say “survive if R-2/R-3 and key recovery are intact.”
- Restore drill: re-import records, re-upload blobs, re-derive CIDs, decrypt a random sample, compare plaintext hashes. Include a space-repo restore and a DID-migration restore.

### 3.15 Threat-model gaps (Medium)

Add these adversaries/actors:

| Actor | Capability | Must not learn/do | Mitigation |
|---|---|---|---|
| Compromised family device | Has its device key and ramparts grants; may hold the ramparts epoch marker | Keep plaintext; future ramparts objects after revocation | Independent keep hierarchy; per-object grants; epoch rotation |
| Malicious share holder | Holds <k Shamir shares | `K_root` | Threshold; share integrity; disjointness; audit |
| Malicious app with space credential | Whole-space read/sync; may exfiltrate | Plaintext of encrypted records | Encryption; separate spaces; scope minimization; revoke credentials |
| Malicious relay/AppView | Can omit/reorder public records | Undetected town forgery/truncation | TAK attestations; signed head; multiple anchors |
| Principal device loss | Loss of device keys | Permanent keep loss | Shamir; device wraps; recovery drill |
| Coercion/legal | Can compel PDS or principal | Plaintext | Out of scope; document |

---

## 4. ATProto reality check

### 4.1 Public repo vs space repo

| Property | Public repo | Space repo |
|---|---|---|
| Visibility | Public, firehose/relay | Gated by space credential |
| Commit authenticity | ECDSA signature by `#atproto` key | HMAC with ephemeral P-256 ECDH (`#atproto_kem`) |
| Repository format | MST + DRISL-CBOR + CAR | LtHash set hash + STAR-lite |
| Sync | Firehose, `com.atproto.sync.*` | Direct from repo hosts, `com.atproto.space.*`; no relay |
| Blobs | `com.atproto.sync.getBlob` | `com.atproto.space.getBlob` |
| Backup | `sync.getRepo` CAR + `sync.listBlobs/getBlob` | `space.getRepo` STAR + `space.listBlobs/getBlob` |
| Access control | None (public) | Space authority + credentials |
| Confidentiality | None | None by itself; application encryption required |
| Hostile PDS can | Forge/delete/replay, sign its own commits | Forge MACs, issue credentials if it holds the authority key, delete space |

### 4.2 Spaces alpha: the essentials

- **Status:** alpha, announced 2026-08-20; proposal 0016; reference implementation PR #5187; alpha PDS image `ghcr.io/bluesky-social/atproto:pds-spaces-alpha`; not in the specs index; breaking changes expected; alpha PDS deleted at the end; no backups; not for production.
- **Identity:** a space is `(authority DID, space type NSID, skey)`. The authority resolves like any ATProto account; its `#atproto_pds` service is the space host; its `#atproto` key signs credentials.
- **Access control:** a space credential is a short-lived JWT (default 10 min, max 60) signed by the authority, bound to a P-256 `did:key` via `cnf.kid`, and presented with an HTTP Message Signature (`ecdsa-p256-sha256`) over `Authorization` + `Atproto-Space-Audience`. A delegation token (60s) proves user-to-app delegation; a client attestation proves app identity. The authority’s policy decides whether to issue a credential.
- **Read granularity:** a space credential grants whole-space read/sync. OAuth `space:` scopes can restrict actions/collections for app sessions and include `read_self`, but read access to the space is all-or-nothing at the credential boundary. Multiple spaces (`skey`) and types create separate boundaries.
- **Space repos:** one per (user, space); commit digest is LtHash (2048-byte state, 1024 little-endian u16 lanes, BLAKE3-XOF, SHA-256 digest); authenticity is HMAC via an ephemeral P-256 ECDH shared secret derived from the author’s `#atproto_kem` key; MACs are in HTTP headers, not serialized. STAR-lite is the full-state archive format.
- **Sync:** `getLatestCommit`, `listRepoOps`, `getRepo`, `listRecords`, `getRecord`, `getBlob`, `listBlobs`; write notifications; no relay/firehose. The oplog is a transport optimization; full-state recovery is authoritative.
- **Deletion:** a space can be deleted by its authority; syncers delete their copies; if the authority account is deleted, all its spaces are deleted. Members’ records remain but become unreadable.
- **Implication:** Spaces can hide records from public scrapers, but not from the PDS or authorized apps. Encryption remains mandatory for confidentiality.

### 4.3 Signing and identity

- The account’s `#atproto` verification method is a `Multikey` (P-256 or K-256 compressed key, multibase `z...`), controller = DID. The first valid entry is used. Repo commits are DRISL-CBOR → SHA-256 → ECDSA low-S.
- The PDS holds the `#atproto` private key. `reserveSigningKey` returns the public key for account creation/migration; `importRepo` imports a CAR. There is no standard client-held signing key for incremental writes.
- The DID is immutable across PDS migration. A new account gets a new DID. `did:plc` supports migration via PLC rotation keys; `did:web` has no migration/recovery if the domain is lost.
- The principal should hold a PLC rotation key, separate from the PDS. A hostile PDS with the only rotation key can rewrite the DID document and handle; monitoring is detection, not prevention.

### 4.4 Blobs, records, and limits

- Upload blobs before creating the referencing record; unreferenced blobs sit in temporary storage and are GC’d after “several hours” (spec recommends at least one hour as a firm lower bound). Deleting the referencing record deletes the blob if unreferenced; deleting the account deletes hosted blobs.
- `sync.listBlobs` is paginated (limit 1–1000, default 500) and excludes temporary blobs; `sync.getBlob` returns the bytes. `sync.getRepo` returns a CAR with records, MST nodes, and the signed commit, but **no blobs**.
- Blob size limits and account quotas are operator-set. `com.atproto.server.describeServer` exposes `blobUploadLimit`; the reference PDS uses `PDS_BLOB_UPLOAD_LIMIT`; account quotas are operator policy. Do not hardcode the Spec’s 100 MiB example.
- Reference PDS record writes use `jsonLimit: 1_000_000` bytes for `createRecord`/`putRecord`/`applyWrites`; large payloads belong in blobs. Operator-specific.

### 4.5 Encryption posture

- ATProto does not encrypt data at the protocol level. TLS protects transport. Spaces is access control, not confidentiality.
- Application-level encryption is the correct answer, but it owns key management, metadata hygiene, backup, and recovery.
- ATProto **attestations** (badge.blue) are a community specification for signing records with ECDSA (inline or remote strongRef). They are a better fit for town authority signatures than a custom `sig` field, and there is a Rust crate (`atproto-attestation`). They are not an official ATProto spec; treat them as a documented community format and pin/test the implementation.
- PQ: no ATProto PQ support today. Hybrid X25519+ML-KEM and ML-DSA are application-level experiments.

---

## 5. Can we build a server component for the Keybase client?

### 5.1 What the client actually talks to

The open client is a Go CLI/daemon. If by “server component” you mean the **local `keybase service` daemon**, that is already in the client repository and is not the gap. The gap is the remote services the daemon calls; the client talks to at least six remote surfaces:

| Surface | Protocol | Default endpoint | Spec source |
|---|---|---|---|
| Keybase API (identity, sigchain, merkle, users, teams, chat, wallet) | HTTPS JSON `/_/api/1.0/...` | `api-1.core.keybaseapi.com` | Client call sites; old docs cover 13 calls |
| KBFS metadata (MD) server | TLS + framed msgpack-rpc, `keybase1.Metadata` | `mdserver-*.kbfs.keybaseapi.com:443` | `protocol/avdl/keybase1/metadata.avdl`; client interfaces |
| KBFS block server | TLS + framed msgpack-rpc, `keybase1.Block` | `bserver-*.kbfs.keybaseapi.com:443` | `protocol/avdl/keybase1/block.avdl`; client interfaces |
| Gregor push | TLS + framed msgpack-rpc, `gregor1` | `chat-1.core.keybaseapi.com:443` | `protocol/avdl/gregor1/*` |
| Kex2 provisioning router | HTTPS JSON (`kex2/send`, `kex2/receive`) | API server | `go/kex2`, `go/libkb/kex2_router.go` |
| Merkle root / key special | HTTPS JSON (`merkle/*`, `key/special`) | API server | `go/libkb/merkle_client.go`, `special_keys.go` |

### 5.2 What the open client gives you

- **Protocol definitions:** 155 `.avdl` files, 129 protocols, ~505 method declarations. Many are local UI RPCs, but the remote block/metadata/gregor interfaces are defined there.
- **Client-side verification:** sigchain playback, merkle root/path verification, KBFS MD verification, block key unmasking. This is a de facto specification for what a server must produce.
- **Reference server semantics for tests/offline:** `bserver_disk.go`, `mdserver_disk.go`, `bserver_memory.go`, `mdserver_memory.go` implement the `BlockServer`/`MDServer` interfaces locally. They are not remote multi-user servers, but they show the expected behavior.
- **Overrides:** `KEYBASE_SERVER_URI` for the API; `-bserver`/`-mdserver` flags for KBFS; `KEYBASE_PUSH_SERVER_URI` for Gregor; `KEYBASE_TEST_ROOT_CERT_PEM` for a custom CA; `keys.merkle` in the config for additional merkle KIDs.
- **Pinned trust:** `MerkleProdKIDs` contains two production KIDs. A custom server must be added to `keys.merkle` and serve its public key via `key/special`; otherwise the client rejects the merkle root. This is a trust configuration change, not a drop-in replacement.

### 5.3 What is missing

- **No server source.** The server is closed (issue #24105, open since 2020-05-07).
- **No server specification.** The public API docs cover 13 v1.0 calls; the modern client references ~180 `Endpoint:` strings (including tests/external URLs; the real API is on the order of 150+ calls). The docs do not describe teams, chat, wallet, modern key types, or KBFS.
- **Server-side semantics are implicit.** Permission enforcement, conflict detection, rekey scheduling, quota policy, lock expiry, and merkle tree shape are described only in interface comments, client tests, and reverse-engineering.
- **Go-specific RPC.** The KBFS remote protocol uses `go-framed-msgpack-rpc` over TLS. Generic Rust `rmp-rpc`/`msgpack-rpc` crates do not match its framing/error conventions; you would implement the framing and method dispatch.
- **PGP/merkle complications.** Production merkle roots are PGP-signed; the client’s `SpecialKeyRing` can also handle NaCl keys, but the exact signature encoding must be tested. A Rust server would need `sequoia-openpgp`/`pgp` or a carefully tested NaCl path.
- **Identity/auth dependency.** KBFS auth tokens are signed by the device key and include KID/UID/username. A standalone KBFS server needs a way to resolve KIDs to public keys (the Keybase API, a local allowlist, or a custom identity service). A full replacement needs the API server too.

### 5.4 Feasibility matrix

| Goal | Feasibility | Effort (rough) | Recommendation |
|---|---|---|---|
| **Full Keybase-compatible server** (API + merkle + KBFS + Gregor + teams/chat/wallet) | Low | 12–24+ person-months for a minimal subset; ongoing reverse-engineering | **Do not build.** It does not advance the ATProto goal, and the server is closed-source. |
| **KBFS-only server** (block + MD + key halves, single user/small team) | Medium | 3–6 person-months for a lab subset; 6–12 for multi-user | **Lab-only.** Useful for experiments, not a product foundation. |
| **Keybase client ↔ ATProto bridge** | Low–Medium | Full Keybase server + ATProto client; additive complexity | **Do not build.** The KBFS mutable MD/locks/server halves do not map cleanly to ATProto records. |
| **ATProto-native app server** (keytog service + existing PDS/space host) | High | 2–4 person-months for an MVP on top of existing crates | **Build this.** It is the end goal. |

**Smallest useful Keybase-server experiment.** Implement `keybase1.Block` and `keybase1.Metadata` with in-memory storage and a fixed user/key, point a development client at it with `-bserver`/`-mdserver` and `KEYBASE_TEST_ROOT_CERT_PEM`, and see whether the client mounts a folder. This validates the framing, method dispatch, and auth-token verification. It does **not** validate identity, sigchain, merkle, teams, or production semantics. Treat it as a protocol spike, not a product.

### 5.5 Rust angle for a Keybase server

Rust is **not** the blocker; protocol fidelity is. The Keybase server would require:

- A framed msgpack-rpc server matching `go-framed-msgpack-rpc` (length framing, method names, error encoding).
- Hand-written or generated Rust types for the subset of `keybase1` block/metadata/gregor protocols (18 + 28 + gregor methods).
- Ports of Keybase’s canonical JSON, KID, P3SKB, sigchain link types, merkle tree/path formats, and PGP or NaCl signature conventions.
- KBFS semantics: metadata revisions, branch IDs, merged/unmerged, key bundles, server halves, block references, quotas, locks, rekey notifications, `FindNextMD`.
- An identity/auth source (Keybase API or custom).

That is a large reverse-engineering project with no formal server spec. Rust’s strong typing helps, but it does not reduce the missing-spec risk.

### 5.6 Verdict

**A full Keybase server cannot be built from the client code and public API docs alone in any reasonable timeframe.** The docs cover a small v1.0 subset; the client code is the only complete spec; the server source is closed; the project’s long-term server direction is uncertain. A KBFS-only server is technically feasible for a lab, but it is not the right foundation for “Keybase on ATProto.”

Build the ATProto-native service instead.

---

## 6. Rust viability

### 6.1 Crates and maturity (as of 2026-11-03)

| Area | Crate | Version | Maturity/notes |
|---|---|---|---|
| ATProto client | `atproto-client` | 0.14.5 | OAuth, identity, HTTP client; ~16.8k downloads; updated 2026-04 |
| ATProto repo | `atproto-repo` | 0.14.5 | CAR v1, MST; ~3.9k downloads |
| ATProto lexicon | `atproto-lexicon` | 0.14.5 | Resolution/validation; ~633 downloads |
| ATProto attestation | `atproto-attestation` | 0.14.5 | badge.blue inline/remote attestations; ~152 downloads |
| ATProto PLC | `atproto-plc` | 0.2.0 | did:plc operations; WASM support |
| PDS / spaces | `rsky` workspace | Apache-2.0 | `rsky-space` 0.4.1, `rsky-oauth` 1.1.0, `rsky-repo` 0.1.4; `rsky-pds` not published; active (2026-10-30); pre-1.0 |
| PDS / spaces | `atproto-crates` PDS | Tangled | Rust PDS with spaces support per atproto blog; license/version to verify |
| PDS | `Tranquil PDS` | — | Rust PDS listed in atproto self-hosting guide |
| HPKE | `hpke` | 0.15.1 | RFC 9180; ~15.1M downloads; DHKEM X25519, HKDF-SHA256, ChaCha20-Poly1305/AES-GCM |
| AEAD | `chacha20poly1305` | 0.10.x | RustCrypto; mature |
| Curves | `x25519-dalek`, `ed25519-dalek`, `p256` | current | Mature |
| Shamir | `sharks` / `shamir` | 0.5.0 / 2.0.0 | `sharks` ~223k downloads but last updated 2021; `shamir` 2.0.0; evaluate/test vectors |
| Secrets | `zeroize`, `secrecy`, `subtle` | current | Mature |
| Container | `age` / `rage` | 0.12.1 | Documented STREAM format; ~7.4M / ~147k downloads; consider for payload framing |
| RPC | `rmp-rpc` / `msgpack-rpc` | 0.3.0 / 0.4.2 | Generic; does not match Keybase framing |
| PGP (Keybase only) | `sequoia-openpgp` / `pgp` | current | Heavy / pure Rust; avoid unless building a Keybase server |

### 6.2 Gaps and risks

1. **No maintained Saltpack crate.** If Saltpack interoperability is required, budget for a from-scratch Rust implementation and pass the official test vectors. Otherwise choose a documented container (age STREAM or a small `tck-frame/v1` with a spec and vectors).
2. **Rust ATProto crates are pre-1.0.** Pin versions, vendor, and budget for upstream fixes. `rsky` and `atproto-crates` are active but WIP; `rsky-pds` is not published.
3. **Spaces alpha.** The protocol and SDKs may break. Do not rely on Spaces for confidentiality or availability; encryption is the guarantee.
4. **PQ HPKE.** RFC 9180 does not standardize hybrid PQ KEMs. A hybrid X25519+ML-KEM envelope is application-level and experimental; design algorithm IDs and test vectors, and do not claim standardization.
5. **Shamir maintenance.** `sharks` is old; evaluate `shamir`/`shamir-zero` and write known-answer tests. A bug here loses the keep.
6. **PGP if building a Keybase server.** Avoid; it is a large dependency and not needed for the ATProto app.
7. **Licensing.** `rsky` is Apache-2.0. Verify `atproto-client`/`atproto-repo`/`atproto-crates`/`age`/`hpke` licenses before distribution. Choose a compatible project license.

### 6.3 Proposed workspace

```
keytog/
  Cargo.toml
  crates/
    keytog-core/        # pure crypto/format; no I/O, no terminal, no network
    keytog-lexicon/     # lexicon JSON + generated Rust types
    keytog-atproto/     # repo/blob/OAuth/identity adapters (atproto-client/repo)
    keytog-server/      # XRPC service: manifest/head, grants, anchor, backup
    keytog-cli/         # CLI: init, device, member, put/get, grant, revoke, verify
    keytog-backup/      # CAR/STAR/blob backup and restore
  tests/
    vectors/            # RFC 9180, ChaCha20-Poly1305, Shamir, ATProto interop
    adversary/          # simulation suite
```

Rules:

- `keytog-core` maps bytes to bytes. It never touches the terminal, filesystem prompts, or network.
- Secrets live in zeroizing types; never in `Debug`, logs, errors, argv, or shell history.
- Every crypto primitive is a vetted crate. No custom KDFs or ad-hoc wire formats. If `tck-frame/v1` is used, it gets a written spec, test vectors, and independent review.
- Known-answer tests before commands. ATProto interop tests (`atproto-interop-tests`) for repo/MST/CAR.
- The server never holds plaintext keys. It can hold wrapped grants, manifests, anchors, and ciphertext.

### 6.4 Testing strategy

1. **Known-answer vectors:** RFC 9180 HPKE, RFC 8439 ChaCha20-Poly1305, Shamir, DRISL-CBOR/CID, ATProto repo/MST/CAR.
2. **Interop:** run against a local Rust PDS (`rsky-pds` or `atproto-crates`) and the ATProto interop test suite.
3. **Property tests:** chunk reorder/duplicate/truncation; AAD mismatch; nonce uniqueness; padding bucket boundaries; grant replay.
4. **Adversary simulation:** full PDS export + firehose + blobs + DID + anchors; report plaintext bytes, exact sizes, equality classes, count buckets, timestamps, signature failures.
5. **Restore drills:** public CAR + blobs; space STAR + blobs; DID migration; key recovery from 3-of-5 shares.
6. **Negative tests:** 2-of-5 Shamir shares (zero information), non-low-S signatures, deleted town entry/truncated head, swapped manifest, corrupted blob CID, revoked member future access.

### 6.5 Effort estimate (rough, not a commitment)

| Phase | Scope | Estimate |
|---|---|---|
| 0 | Decisions + operator verification + Rust spike | 2–3 weeks |
| 1 | Crypto core, container, vectors, padding | 4–6 weeks |
| 2 | Town manifest/head/attestations/anchor/verifier | 4–6 weeks |
| 3 | Ramparts: grants, member directory, revocation, spaces | 6–8 weeks |
| 4 | Keep: independent hierarchy, device wraps, Shamir, recovery | 4–6 weeks |
| 5 | Backup/restore: public CAR + blobs, space STAR + blobs, keys | 3–4 weeks |
| 6 | Adversary simulation + audit fixes | 4–6 weeks |
| 7 | Docs/UX/polish | 2–3 weeks |
| **MVP** | 1–2 engineers | **~6–9 months** |

Add 3–6 months for PQ hybrid, independent audit, and production hardening. A full Keybase server is a separate multi-year effort; do not include it.

---

## 7. Revised reference architecture

### 7.1 Zone naming and mapping

The Spec’s names are semantically inverted relative to Tognazzini. Use this mapping in the product and docs:

| Tognazzini (1999) | Spec name | Product name | Who reads | Contents |
|---|---|---|---|---|
| Castle Keep | Keep | **Keep** | Principal only | Personal private data |
| Ramparts | Castle | **Ramparts** (or “Castle” with a mapping note) | Family/close friends | Family-shared data |
| Town Wall | Town | **Town** | Public (deliberate divergence) | Public, agent-consumable data |
| Beyond the Town Wall | Town | **Town** | Everyone | Same as above; the Spec collapses this into public Town |

The Spec’s divergence — making the Town fully public and dropping the “trusted businesses” tier — is a legitimate product choice. It should be stated as: “We are collapsing the original Town and Outside World into one public zone; there is no restricted business tier.” If a restricted business tier is later needed, create a separate **Guild**/`Market` zone with its own space/encryption, not an ACL inside the Town.

### 7.2 Key hierarchy

```
K_root (random 256-bit; never on PDS)
  ├─ Shamir 3-of-5 shares (offline media / trusted holders; disjoint from Ramparts if R2 strict)
  ├─ K_keep_epoch = HKDF(K_root, "keytog/keep/epoch/" || epoch)
  │    ├─ K_index_epoch = HKDF(K_keep_epoch, "keytog/keep/index/" || epoch)
  │    │    └─ encrypts the keep index (object list, metadata, epochs)
  │    └─ per-object DEK_i (random) wrapped under K_keep_epoch (or K_index_epoch)
  │         └─ optional direct device wraps for offline access

K_ramparts_epoch (random 256-bit; per epoch; NOT derived from K_root)
  ├─ wrapped to each family device (ramparts envelope)
  ├─ used only for the ramparts member directory/epoch marker (not content)
  └─ per-object DEK_j (random) wrapped directly to each authorized family device
       └─ no shared content key; revocation is future-only

Device keys (X25519 for HPKE; P-256 for ATProto/attestations; Ed25519 only for app-level signatures)
  └─ each device publishes its public keys in the member directory
```

Rules:

- **Never** wrap `K_keep_epoch`, `K_root`, or a keep DEK under a ramparts secret.
- Keep devices are equally trusted; `K_keep_epoch` per device is acceptable. Ramparts devices are less trusted; per-object grants are direct to each device.
- Rotating the keep epoch (device revocation) encrypts the keep index under the new epoch key and rewraps that key to the remaining devices; old objects remain readable if the revoked device had the old epoch key (documented limit). Rotating `K_ramparts_epoch` affects future grants and member-directory entries only; object revocation is handled by withholding future grants.
- If family-assisted keep recovery is wanted, it is one Shamir share, never the keep key.
- The “town → castle → keep” gate is an authorization/UX flow, not a wrapping chain. A keep grant is signed by a principal device; castle membership is irrelevant.

### 7.3 Town

- **Manifest** (signed by TAK or a TAK-delegated publisher key, anchored): `vaultId`, `version`, `prev`, `authorityKeyIds`, `town.head`, `town.entryCount`, `lexicons`, `policy`, `createdAt`.
- **Entry** (signed by TAK or a delegated publisher key, attested): `vaultId`, `zone`, `seq`, `prev`, `payload`, `createdAt`, `signatures`.
- **Head/log:** `town.head` is the latest entry CID; `entryCount` and `prev` make truncation detectable. The verifier walks the chain and compares to the anchored manifest.
- **Anchoring:** Rekor entry (UUID/index + SET + inclusion proof) and/or RFC 3161 timestamp; mirror the manifest/head on a second operator or a second DID. Verify the inclusion proof; do not trust the index alone.
- **Freshness:** fetch the head from at least one independent source; warn if stale beyond a configured window.
- **Pinning:** clients pin the TAK fingerprint at enrollment (config or QR code). The manifest and anchor are secondary sources; they should not be the only way to learn the TAK key.
- **Attestations:** use badge.blue inline/remote signatures (`signatures[]`) if acceptable (P-256/K-256, ECDSA); otherwise a custom signed envelope over the full record minus signature. Attestations cover the record CID, not the AT-URI; the signed head/log binds the path. Do not use Ed25519 for ATProto attestations.
- **Delegation:** if an agent writes town entries, use a delegated publisher key with a TAK-signed delegation certificate and a short validity window. Keep the TAK offline.

### 7.4 Ramparts

- **Storage choice:** space repo (if the PDS supports Spaces alpha) or encrypted public repo (accept metadata leak). The choice is per deployment, recorded in the manifest.
- **Member directory:** signed by the principal/ramparts admin, published in the space or encrypted in the public repo. It contains public keys, device IDs, epochs, and grants. Do not publish family membership in the town.
- **Grants:** one `grant` record per (object, recipient device), or a per-member grant key to reduce records. The grant is signed by the grantor and includes: `vaultId`, `zone`, `epoch`, `objectId`, `recipientKid`, `hpkeEnc`, `hpkeAlg`, `grantUri`, `createdAt`.
- **Authorship:** AEAD tags prove possession of a key, not who wrote a record. If family authorship matters, sign each ramparts record or grant with the author’s device key. A shared epoch key alone is not attribution.
- **Write authorization:** a space credential/OAuth scope controls who may write to the space, but the PDS can still forge. For stronger guarantees, require a device signature on every ramparts record and verify it against the member directory.
- **Revocation:** stop granting future objects; rotate the epoch; optionally delete the member’s grants. Document that retroactive revocation is impossible if the member already unwrapped the DEK.
- **Space authority:** if using Spaces, use a dedicated authority DID whose keys you control; do not let the PDS hold the only authority key. ATProto does not provide threshold signing for the `#atproto` key, so “held by multiple family members” requires a threshold signer or a shared service. Plan for authority account deletion.
- **Scaling:** estimate `M × N × D` grants; use per-member grant keys if the record count is too high. Record the chosen trade-off.

### 7.5 Keep

- **Hierarchy:** `K_root` → `K_keep_epoch` → `K_index_epoch` → per-object DEKs; device wraps for convenience; Shamir 3-of-5 for recovery.
- **Deletion detection:** the encrypted keep index lists the expected objects and CIDs. The principal can detect a deleted or replaced record by comparing the index to the repo; the PDS can still withhold the index or the object, which is an availability failure, not a confidentiality failure.
- **No castle dependency:** the keep is readable from any principal device with no PDS, no ramparts, and no family member. Test the “airplane seat” case.
- **Recovery:** 3-of-5 shares; public commitment to `K_root` in the manifest; share refresh; restore drill. If shares are held by family, document the trust-set overlap and the threshold protection.
- **Crypto-shredding:** destroy `K_root`, all shares, all device wraps, and all backups containing wrapped keep keys; verify with a recovery attempt. Do not claim “including backups” unless every backup copy is destroyed.
- **Leak assumption:** survive one family-member leak, one PDS compromise, or one malicious insider — not the principal’s device plus a share-holder compromise. Write it in the manifest and docs.

### 7.6 Container format

Choose one:

1. **`age` STREAM-style payload** (documented, mature Rust `age`/`rage`): ChaCha20-Poly1305, HKDF, chunked, final-chunk flag. Use a keytog header for `vaultId`/zone/epoch/objectId and HPKE-wrapped DEKs. Pros: documented construction; cons: age’s recipient model is different, so you are using it as a payload container, not a full age file.
2. **`tck-frame/v1`** (small custom spec): random 24-byte nonce per chunk, constant ciphertext chunk size, encrypted header with true length/count, AAD with `vaultId`/zone/epoch/objectId/chunkIndex. Pros: exact fit; cons: custom format needs a spec, vectors, and independent review.
3. **Saltpack v1** only if interoperability with Keybase tools is a requirement; budget for a Rust implementation and pass official vectors.

Recommendation: **age STREAM-style payload** if you value a documented construction; **`tck-frame/v1`** if you need exact metadata semantics and will fund review. Do not invent a format casually.

### 7.7 Backup and restore

- **Public repo:** `sync.getRepo` CAR (records/MST/commit) + `sync.listBlobs`/`sync.getBlob` (blobs, paginated). Verify commit signature, MST root, and each blob CID.
- **Space repo:** `space.getRepo` STAR-lite + `space.listBlobs`/`space.getBlob`. Verify LtHash digest, MAC, and blob CIDs.
- **Keys:** back up wrapped device keys, `K_root` shares, TAK/PLC/space authority key material (offline), and the manifest/head history. The CAR/STAR is not a key backup.
- **Index:** encrypt the backup manifest under the zone key; do not publish a plaintext catalogue.
- **Restore:** re-import records, re-upload blobs, re-derive CIDs, decrypt a random sample, compare plaintext hashes. Run a full restore drill; include a DID migration and a space-repo restore.

### 7.8 Threat model table (revised)

| Actor | Town | Ramparts | Keep |
|---|---|---|---|
| Anonymous scraper with full public PDS contents | read | none (ciphertext only) | none (ciphertext only) |
| PDS operator, honest | read | ciphertext only; metadata | ciphertext only; metadata |
| PDS operator, hostile | read + tamper detectable if head known | ciphertext only; can delete/withhold | ciphertext only; can delete/withhold |
| Ramparts member, compliant | read | read as granted | none |
| Ramparts member, device compromised | read | read as granted; future revoked | none (independent hierarchy) |
| Malicious app with space credential | read (if town is a space) | read whole space; cannot decrypt | n/a |
| Principal, own device | read/write | read/write | read/write |
| Principal, all other devices offline | read/write | read/write if device has epoch key; otherwise none | read/write |
| Holder of 2 of 5 shares | read | none | none (zero bits) |
| Holder of 3 of 5 shares | read | none | read (by design) |

Fix the Spec’s §17.2 row “Principal, all other devices offline | castle: none” — if the principal’s device has the ramparts epoch key, they can read the ramparts; if it does not, the row is correct. State which.

---

## 8. Phase 0 verification log

### 8.1 The Spec’s questions

| ID | Question | Answer (2026-11-03) | Source | Status |
|---|---|---|---|---|
| Q1 | Does the target PDS expose a pre-signed commit path (`createSignedCommit`)? | **No.** No such lexicon. `importRepo` is a whole-repo CAR import; `reserveSigningKey` reserves a PDS-held key. Hosted PDS = Option C; self-host/custom PDS = Option B. | `lexicons/com/atproto/repo/*`; `com.atproto.server.reserveSigningKey`; `atproto.com/specs/repository` | **Answered; selects B/C** |
| Q2 | What is the status of Spaces? Which operators implement it? Does the operator restrict `getBlob`/`listBlobs` for space blobs? | Alpha live 2026-08-20; proposal 0016; reference PR #5187; Rust implementations; not in specs index; access control not confidentiality; separate repo/sync. Operator support and blob restriction are **operator-specific and must be verified**; do not assume public `getBlob` is restricted. | `atproto.com/blog/atproto-spaces-alpha`; proposal 0016; PR #5187 | **Partly answered; operator checks remain** |
| Q3 | If the DID changes, how are AAD bindings updated without re-encrypting? | **Premise wrong for migration:** migration preserves the DID. Re-registration creates a new DID. Use a stable `vaultId` in the payload AAD and a rotatable identity binding for the DID/AT-URI; or accept re-encryption on re-registration. | `atproto.com/specs/account`; `atproto.com/specs/did` | **Answered; design change required** |
| Q4 | Saltpack vs `tck-frame/v1`? | No maintained Rust Saltpack crate. Use a documented container (age STREAM-style or `tck-frame/v1` with spec/vectors) unless Saltpack interop is required; if required, implement Saltpack and pass official vectors. | crates.io; GitHub search; `github.com/keybase/saltpack` | **Answered; choose container** |
| Q5 | Target PDS per-blob limits and account quotas? | Operator-set. `describeServer.blobUploadLimit`; reference PDS `PDS_BLOB_UPLOAD_LIMIT`; account quotas are policy. Do not hardcode 100 MiB. | `com.atproto.server.describeServer`; PDS config; `atproto.com/specs/blob` | **Needs operator verification** |
| Q6 | Existing encrypted ATProto implementations? | Rust PDSes with Spaces (`rsky`, `atproto-crates`, `Tranquil PDS`, `adenosine-pds`); badge.blue attestations; no mature encrypted personal-data app found. Read `rsky-space` and the Spaces sample app (`bulletin`). | `github.com/blacksky-algorithms/rsky`; atproto blog; `github.com/bluesky-social/bulletin` | **Answered; informs design** |
| Q7 | Blob GC window? | Spec recommends “several hours,” at least one hour firm lower bound; operator-specific. Verify the target PDS. | `atproto.com/specs/blob` | **Needs operator verification** |

### 8.2 Additional Phase 0 questions the Spec missed

| ID | Question | Why it matters | Where to check |
|---|---|---|---|
| Q8 | Does the target PDS support Spaces alpha, and which `com.atproto.space.*` methods? | Decides whether the ramparts/keep can use space repos. | PDS `describeServer`/docs; `rsky`/`atproto-crates` versions; operator |
| Q9 | Does the target PDS accept `importRepo` for migration, and under what conditions? | Backup/restore and DID migration. | PDS docs/source; `com.atproto.repo.importRepo`; account migration guide |
| Q10 | What is the record JSON body limit on the target PDS? | Town entries and manifest size. | `createRecord`/`putRecord`/`applyWrites`; operator |
| Q11 | Does the target PDS serve space-only blobs via public `getBlob`? | Privacy: if yes, a CID leak exposes ciphertext (still encrypted, but metadata). | Operator; test with a space blob CID |
| Q12 | Does the target PDS support `did:web`, custom handles, and PLC rotation key changes? | Identity choice and hijack resistance. | `atproto.com/specs/did`; PLC directory; operator |
| Q13 | Can the principal hold a PLC rotation key separate from the PDS? | Prevents a hostile PDS from rewriting the DID. | PLC directory docs; account migration guide; operator |
| Q14 | What OAuth scopes/permissions does the target PDS support for spaces? | App authorization and least privilege. | Spaces proposal; PDS OAuth implementation |
| Q15 | Does the PDS rewrite `createdAt`/TIDs or expose `indexedAt`? | Timing metadata. | Operator; test records |

---

## 9. Questions for the principal

These are written here because the principal cannot answer immediately. Each has a **provisional default** so planning can continue. Answering a question changes the architecture; the defaults are not commitments.

### 9.1 Scope and product

| ID | Question | Provisional default | Why/blocking |
|---|---|---|---|
| P1 | Is the goal a **new ATProto-native app** (recommended) or a **drop-in server for the existing Keybase client**? | New ATProto-native app; Keybase client compatibility out of scope. | Determines the entire architecture. The Keybase server path is not viable from docs alone. |
| P2 | What is the MVP: encrypted files/objects + family sharing + personal keep, or also chat/git/wallet/identity proofs? | Files/objects + sharing + keep; no chat/git/wallet. | Chat/git/wallet multiply scope and require Keybase protocol compatibility. |
| P3 | Is interoperability with Keybase/Saltpack required? | No. Use a documented container; add Saltpack only if needed. | Saltpack has no maintained Rust crate; interop is a separate project. |
| P4 | Is this personal/family use, or a distributed product? | Personal/family first; design for distribution later. | Affects threat model, UX, operations, and legal. |

### 9.2 Threat model

| ID | Question | Provisional default | Why/blocking |
|---|---|---|---|
| P5 | Is the PDS hostile or merely curious? | Hostile. | Determines whether per-object HPKE grants are mandatory (they are, under hostile). |
| P6 | Is the quantum adversary in scope for the keep? | Yes; implement a hybrid PQ KEM before real data. If that is not acceptable, explicitly scope A4 out. | X25519 is not PQ; “zero bits” is impossible today. |
| P7 | Is metadata hiding (existence/count/timing) required, or only content confidentiality? | Content confidentiality mandatory; metadata best-effort. Use a space/separate account if existence matters. | Public repo leaks the object graph; Spaces hides it from public scrapers, not the PDS. |
| P8 | Must the keep survive a compromised family member **and** a hostile PDS simultaneously? | Yes (strict R2). | Then the ramparts cannot hold a keep key/share; remove the castle-side wrap; shares must be disjoint or threshold-only. |
| P9 | Is family membership public? | No. Keep the member directory in the ramparts space or encrypted. | Membership is sensitive metadata; publishing it in the town leaks the family graph. |

### 9.3 Zones and metaphor

| ID | Question | Provisional default | Why/blocking |
|---|---|---|---|
| P10 | Is the town fully public, or should a restricted business tier exist (the original Town)? | Fully public for MVP; add a separate “Guild/Market” zone later if needed. | The original Town was a restricted business zone; the Spec collapses it into public. |
| P11 | Does “Castle” mean the original **Ramparts** (family/intimates)? | Yes; rename to Ramparts in docs, or keep “Castle” with a mapping note. | Avoids semantic confusion with the original metaphor. |
| P12 | Should the keep be legible to family (D2)? | No; keep is principal-only. If yes, define a family-shared subset, not the whole keep. | Changes the Spec’s §5.2/§12; the current castle wrap is unsafe. |
| P13 | Who can write to the town (D3): principal only, or agents/third parties? | Principal only for MVP; delegated publisher keys later. | Offline TAK cannot sign every agent write; delegation needs a design. |
| P14 | Is a family-held recovery share of `K_root` allowed? | No for strict R2; if availability matters, use 3-of-5 with a mix of principal devices and trusted non-family holders. | Availability vs. confidentiality; the current “or offline with principal” clause weakens R2. |

### 9.4 Keys and operations

| ID | Question | Provisional default | Why/blocking |
|---|---|---|---|
| P15 | Who holds the PLC rotation key? | Principal holds an offline rotation key; PDS holds a separate rotation key; no single PDS control. | Prevents hostile-PDS DID hijack; stronger than monitoring. |
| P16 | Is the TAK offline? | Yes; use a delegated online publisher key with a TAK-signed certificate for day-to-day writes. | Offline TAK + per-entry signing is operationally heavy. |
| P17 | How many family members/devices (D5)? | 2–6 members, 1–3 devices each. | Sets grant fan-out and Shamir threshold; size the record counts. |
| P18 | What is the Shamir threshold/share set? | 3-of-5; shares on offline media with principal + trusted non-family holders; no PDS share. | The most important operational process; see risk R10. |
| P19 | Is passphrase-derived key backup allowed (Keybase P3SKB style)? | No; random `K_root` + Shamir only. If yes, document the offline dictionary risk. | Keybase’s server-side encrypted backup is a dictionary-attack surface. |
| P20 | What is the key-loss recovery procedure? | 3-of-5 shares + device wraps; quarterly drill; written procedure. | An untested recovery is not a recovery. |

### 9.5 ATProto and infrastructure

| ID | Question | Provisional default | Why/blocking |
|---|---|---|---|
| P21 | Use Spaces alpha for ramparts/keep? | Optional defence-in-depth; encryption mandatory; do not rely on alpha availability. | Alpha may break; PDS can read; authority key control matters. |
| P22 | Which PDS/operator? | Self-host a Rust PDS (`rsky`/`atproto-crates`) or use a trusted hosted PDS; verify blob/record quotas and Spaces support. | Limits and features are operator-specific. |
| P23 | `did:plc` or `did:web`? | `did:plc` with a principal-held rotation key; `did:web` only with strong domain control. | did:web has no migration/recovery if the domain is lost. |
| P24 | Is account migration/restore required? | Yes; test `importRepo` + blob transfer + new signing key; document the procedure. | The DID is stable, but the PDS/key change; backups must cover keys. |
| P25 | What blob/record limits apply? | Query `describeServer`; choose chunk size from the operator’s limits; do not hardcode 1 MiB/100 MiB. | The Spec’s constants may not fit the target PDS. |

### 9.6 Format and cryptography

| ID | Question | Provisional default | Why/blocking |
|---|---|---|---|
| P26 | Saltpack vs documented container? | Documented container (age STREAM-style or `tck-frame/v1` with spec/vectors); Saltpack only for interop. | No maintained Rust Saltpack crate. |
| P27 | Use badge.blue attestations for town authority signatures? | Yes if the principal accepts a community spec; otherwise a custom signed envelope with P-256/K-256. | Attestations are ECDSA; Ed25519 is not ATProto-compatible. |
| P28 | PQ migration: hybrid from day one, or rewrap later? | Design algorithm IDs; implement hybrid X25519+ML-KEM for the keep before real data; mark experimental. | Harvest-now-decrypt-later; rewrapping is cheap but only if the envelope supports it. |
| P29 | Is an independent crypto audit required before keep data? | Yes; budget for it. | The keep’s failure mode is permanent disclosure. |

### 9.7 Rust and operations

| ID | Question | Provisional default | Why/blocking |
|---|---|---|---|
| P30 | Accept WIP Rust ATProto crates, or build on the TypeScript reference via sidecar? | Rust crates; pin/vendor; budget for upstream fixes. | The Rust ecosystem is the reason this is viable; a sidecar adds a language and a process. |
| P31 | Single binary/CLI + optional server? | Yes; workspace with `lib` + `bin`; server optional. | Matches the `keytog` CLI posture and deployment simplicity. |
| P32 | Platforms? | macOS/Linux first; Windows later. | Affects keychain, file locking, and packaging. |
| P33 | License? | Apache-2.0 or MIT/Apache-2.0 dual; verify compatibility with `rsky` (Apache-2.0). | Distribution and contribution. |
| P34 | Is running a Keybase-compatible server (trademark/impersonation) acceptable? | No; use a new name and marks. | The full-server path is not recommended anyway. |

**If no answers arrive:** proceed with the provisional defaults, but do not start Phase 3/4 (ramparts/keep key material) until P5, P8, P12, P18, and P21 are answered. Those are the decisions that can invalidate the key hierarchy or the threat model.

---

## 10. Recommended plan

### Phase 0 — Verification and decisions (2–3 weeks)

- Answer P1–P34 or accept the provisional defaults.
- Verify Q5, Q7–Q15 against the target PDS/operator.
- Build a small Rust spike: `atproto-client` login, `atproto-repo` CAR parse, `hpke` wrap/unwrap, `chacha20poly1305` chunk round-trip.
- Write the threat model and leak profile; review the keep/castle fix.

**Exit:** no open question blocks Phase 1; the key hierarchy and town log design are approved.

### Phase 1 — Crypto core and container (4–6 weeks)

- `keytog-core`: HPKE wrapping, AEAD, HKDF, nonce handling, padding, AAD, container spec.
- Known-answer vectors; property tests for chunk reorder/truncation; no custom primitives.
- Choose `tck-frame/v1` or age STREAM-style; write the spec and vectors.

**Exit:** container round-trips; tampering/truncation detected; vectors pass.

### Phase 2 — Town (4–6 weeks)

- Lexicons for `manifest`/`entry`; TAK generation/offline storage; delegated publisher key.
- Manifest/head/log; attestations; Rekor/RFC 3161 anchor; verifier.
- Tests: flipped payload, re-signed entry, swapped manifest, deleted entry, truncated head, tampered blob.

**Exit:** the verifier rejects a hostile-PDS export without the TAK and detects deletion/truncation when the head is known.

### Phase 3 — Ramparts (6–8 weeks)

- Member directory; per-object grants; epoch rotation; revocation; space integration (optional).
- Grant record schema/signatures; scaling analysis; quota budget.
- Tests: revoked member future access; compromised device; space credential revocation; metadata leak profile.

**Exit:** future objects unreadable to revoked members; retroactive limit documented/tested; ramparts cannot open the keep.

### Phase 4 — Keep (4–6 weeks)

- Independent hierarchy; device wraps; Shamir 3-of-5; `K_root` commitment; recovery drill.
- Tests: castle member with full ramparts access cannot open keep; principal opens keep with PDS/ramparts/family offline; 2-of-5 shares zero information; 3-of-5 reconstructs.

**Exit:** the gate-chain drill passes under the corrected hierarchy; recovery drill succeeds.

### Phase 5 — Backup/restore (3–4 weeks)

- Public CAR + blobs; space STAR + blobs; encrypted index; key backup.
- Restore drill: records, blobs, CIDs, sample decrypt, DID migration, space repo.
- **Exit:** a full restore has been run end-to-end; an un-restored backup does not count.

### Phase 6 — Adversary simulation and audit (4–6 weeks)

- Full PDS export + firehose + blobs + DID + anchors.
- Report plaintext bytes, sizes, equality classes, count buckets, timestamps, signature failures.
- Run each countermeasure individually; identify security theatre.
- Independent crypto review of the container/AAD/key hierarchy.

**Exit:** every claim has a passing test or an explicit “not guaranteed” statement.

### Phase 7 — Docs/UX (2–3 weeks)

- User-facing zone descriptions; leak assumptions; retroactive revocation limit; crypto-shredding warning; recovery procedure.
- A non-implementer can answer “who can read this?” and “what happens if my family member’s phone is stolen?”

### Out of scope (explicit)

- Full Keybase-compatible server.
- Keybase client bridge.
- Chat, git, wallet, Stellar, PGP, sigchain.
- Full Saltpack unless P3 says otherwise.
- Production Spaces reliance (alpha).
- PQ certification (experimental only).

---

## 11. References

### ATProto

- Specs index: https://atproto.com/specs
- Repository: https://atproto.com/specs/repository
- Cryptography: https://atproto.com/specs/cryptography
- DID: https://atproto.com/specs/did
- Accounts: https://atproto.com/specs/account
- Media blobs: https://atproto.com/specs/blob
- Sync: https://atproto.com/specs/sync
- XRPC: https://atproto.com/specs/xrpc
- OAuth: https://atproto.com/specs/oauth
- Lexicon: https://atproto.com/specs/lexicon
- Account migration guide: https://atproto.com/guides/account-migration
- Spaces alpha announcement (2026-08-20): https://atproto.com/blog/atproto-spaces-alpha
- Spaces proposal 0016: https://github.com/bluesky-social/proposals/tree/main/0016-permissioned-data
- Spaces reference implementation PR: https://github.com/bluesky-social/atproto/pull/5187
- Repo lexicons: https://github.com/bluesky-social/atproto/tree/main/lexicons/com/atproto/repo
- `importRepo` lexicon: https://github.com/bluesky-social/atproto/blob/main/lexicons/com/atproto/repo/importRepo.json
- `reserveSigningKey` lexicon: https://github.com/bluesky-social/atproto/blob/main/lexicons/com/atproto/server/reserveSigningKey.json
- `listBlobs` lexicon: https://github.com/bluesky-social/atproto/blob/main/lexicons/com/atproto/sync/listBlobs.json
- `getBlob` lexicon: https://github.com/bluesky-social/atproto/blob/main/lexicons/com/atproto/sync/getBlob.json
- `getRepo` lexicon: https://github.com/bluesky-social/atproto/blob/main/lexicons/com/atproto/sync/getRepo.json
- Interop tests: https://github.com/bluesky-social/atproto-interop-tests
- PLC directory: https://web.plc.directory
- Rust PDS `rsky`: https://github.com/blacksky-algorithms/rsky
- `rsky-space`: https://github.com/blacksky-algorithms/rsky/tree/main/rsky-space
- `atproto-crates`: https://tangled.org/ngerakines.me/atproto-crates
- `atproto-client` crate: https://crates.io/crates/atproto-client
- `atproto-repo` crate: https://crates.io/crates/atproto-repo
- `atproto-attestation` crate: https://crates.io/crates/atproto-attestation
- badge.blue attestation spec: https://badge.blue/

### Keybase

- Client: https://github.com/keybase/client
- Saltpack: https://github.com/keybase/saltpack
- KBFS docs: https://keybase.io/docs/kbfs
- Keybase Book server/security: https://book.keybase.io/docs/server
- API docs (v1.0): https://keybase.io/docs/api/1.0
- `key/add` (P3SKB): https://keybase.io/docs/api/1.0/call/key/add
- P3SKB format: https://keybase.io/docs/api/1.0/p3skb_format
- Server source request (open since 2020-05-07): https://github.com/keybase/client/issues/24105
- Self-hosted server question (open since 2017-03-27): https://github.com/keybase/client/issues/6374
- Public folders shutdown (2026-12-01): https://www.reddit.com/r/Keybase/comments/1x0atlu/kbfs_public_folders_shutting_down/
- keybase.pub shutdown (2023-03): https://www.reddit.com/r/Keybase/comments/10xeqbw/keybasepub_shutting_down_on_short_notice/

### Cryptography and standards

- HPKE RFC 9180: https://www.rfc-editor.org/rfc/rfc9180
- XChaCha20-Poly1305: https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305
- RFC 3161: https://www.rfc-editor.org/rfc/rfc3161
- Sigstore Rekor: https://docs.sigstore.dev/
- Shamir, “How to Share a Secret” (CACM 1979): https://dl.acm.org/doi/10.1145/359168.359352
- NIST PQC: https://csrc.nist.gov/projects/post-quantum-cryptography
- age format: https://age-encryption.org/v1

### Foundational

- Tognazzini, “On Walls and Mouse Holes: Security and privacy,” Ask Tog, November 1999: https://www.asktog.com/columns/031WallsAndMouseholes.html
- HashiCorp Vault key sharing/seal wrap: https://developer.hashicorp.com/vault/docs/secrets/keys

---

## Appendix A — Keybase endpoint surface (evidence for §5)

The client’s `Endpoint:` strings group roughly as follows (counts from `grep -rho 'Endpoint: *"..."' go`; includes test and external URLs):

| Prefix/group | Count |
|---|---|
| `stellar` | 37 |
| `user` | 21 |
| `test` | 12 |
| `team` | 11 |
| `kbfs` | 10 |
| `sig` | 8 |
| `key` | 6 |
| `autoreset` | 6 |
| `email` | 5 |
| `account` | 5 |
| `teambot` | 4 |
| `merkle` | 4 |
| `device` | 4 |
| `downgrade` | 4 |
| other | ~43 |
| **Total** | **~180** |

The public API docs list 13 calls. The gap is the point: the docs are not a server specification.

---

## Appendix B — Corrections checklist for the Spec

If the Spec is revised, apply these edits:

- [ ] Replace the keep/castle nesting in §5.2/§12.1/§12.2 with an independent keep hierarchy; remove the castle-side wrap of `$K_me`.
- [ ] Add a signed town head/log and `entryCount`/`prev` to §10; add deletion/truncation tests.
- [ ] Replace the metadata claim in §9 with the actual public-repo leak; add space/separate-account options.
- [ ] Replace the deterministic nonce in §6.2 with random per-chunk nonces.
- [ ] Fix §7.2 P1/P5 chunk-size arithmetic; use a constant ciphertext size and strict buckets.
- [ ] Replace `accountDID`/`atURI` AAD binding with `vaultId` + a rotatable identity binding; fix Q3.
- [ ] Resolve the A4 contradiction: PQ hybrid for keep or scope A4 out.
- [ ] Update §11.1/§15 Q2 with Spaces alpha status and the space-repo model.
- [ ] Replace §10.3 Option A with the actual `importRepo`/`reserveSigningKey` situation.
- [ ] Fix Keybase facts: P3SKB, TLF key halves, pinned merkle KIDs, server source.
- [ ] Rename/mapping the metaphor: Castle → Ramparts; Town → public/outside; add the original four tiers.
- [ ] Fix the blob backup path (`sync.listBlobs`/`getBlob`, not `listMissingBlobs`).
- [ ] Add space-repo backup (`space.getRepo` STAR + blobs) and key backup.
- [ ] Add the missing adversaries (compromised member, malicious share holder, malicious app, relay, device loss).
- [ ] Add the record-shape/lexicon fixes (`rkey`, `payload`, signature coverage, NSID ownership).
- [ ] Add the PLC rotation key requirement and the principal-held rotation key.
- [ ] Update D4/D5/D7 with Rust, grant fan-out, and multiple-space options.

---

## Appendix C — What “Keybase on ATProto” should mean for the MVP

A concrete product definition, so the project does not drift into a Keybase reimplementation:

1. **Identity:** ATProto DID + OAuth. No Keybase sigchain; the DID/repo is the identity layer. Device keys for encryption/signing; a device directory.
2. **Town:** public `<your-ns>.*` records (placeholder; use an NSID you control), TAK-attested, signed head, anchored; readable by any ATProto client. Optional public AppView.
3. **Ramparts:** family-shared encrypted objects; space repo (optional) or encrypted public records; per-object grants; member directory; revocation; family devices.
4. **Keep:** personal encrypted objects; independent hierarchy; Shamir 3-of-5; device wraps; airplane-seat access.
5. **CLI:** `keytog init`, `device add/revoke`, `member add/revoke`, `put/get/ls`, `grant/revoke`, `verify`, `backup/restore`, `anchor`.
6. **Server:** `keytog-server` for manifest/head, grants, anchor verification, backup; optionally a space host; use an existing PDS for storage. No plaintext keys on the server.
7. **Out of scope:** Keybase compatibility, chat, git, wallet, Stellar, PGP, full Saltpack, production Spaces reliance.

This is a coherent “Keybase on ATProto”: Keybase-like encrypted objects and device/member grants, built on ATProto identity/repos/blobs, with the town/ramparts/keep security metaphors. It is not a Keybase server, and it should not pretend to be one.
