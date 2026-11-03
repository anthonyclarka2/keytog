# ATProto "Town / Castle / Keep" — Design & Implementation Specification

**Status:** Draft for planning · **Date:** 2026-11-03 · **Version:** 0.1
**Audience:** An agent harness responsible for planning and implementation.
**Owner:** Human principal (specifies intent; does not need to implement).

---

## 0. Errata — corrections to assumptions made during design discussion

Read this first. The harness MUST NOT build on any of the superseded claims.

| Prior assumption | Correction | Consequence |
|---|---|---|
| ATProto has a delegated "signing authority" spec at `atproto.com/specs/signing-authority` | **No such spec is listed** in the official specs index. Delegated/hosted signing is *not* a protocol guarantee. | Treat offline repo signing as **operator-specific**. Phase 0 must verify whether the target PDS exposes `com.atproto.repo.createSignedCommit` or an equivalent pre-signed-commit path. If absent, fall back to §10.3 (anchored manifest + application-level authority signatures). |
| "Spaces" is a shipped ATProto feature providing access control | **Not listed in the specs index.** Treat as a proposal / experimental feature, operator-dependent. | Spaces may be used as *optional defence in depth* for the access-control layer. They MUST NOT be relied upon for confidentiality — the proposal itself states spaces provide access control, not confidentiality, and that services can read the data they handle. |
| ATProto offers end-to-end encryption | The protocol's own Cryptography spec states **data encryption is not used directly in the protocol**; TLS secures transport. | All encryption in this design is **application-level** and is the harness's full responsibility. |
| The Keybase server source is available | `github.com/keybase/server` is not public. An open issue requesting its release dates from May 2020. | Only the Keybase **client** and **Saltpack** are harvestable. See §14. |

**Protocol currency note:** the KBFS *public folder* service shuts down **1 December 2026** (announced Oct 2026; private and team folders unaffected). `keybase.pub` static hosting shut down in March 2023. This is the reference incident that motivates §13 and §18-R1.

---

## 1. Context and goal

The principal wants a personal data system that is:

1. **Portable** — stored on one or more ATProto PDS instances, which are publicly accessible.
2. **Confidential** — a third party who downloads everything the PDS exposes MUST be unable to decrypt the private material.
3. **Tiered** — three concentric zones with different access rules, modelled on a medieval town:

| Zone | Semantics | Who may read | Who may write |
|---|---|---|---|
| 🏘️ **Town** | Public, agent-consumable, authoritative-but-immutable | Everyone | The principal (or explicitly authorised writers) only |
| 🏰 **Castle** | Family-shared | Named family members | Family members |
| 🏯 **Keep** | Personal private | The principal only | The principal only |

The metaphor is inherited from Tognazzini's *Ask Tog* column "On Walls and Mouseholes" (1999), which proposed three tiers — **Castle Keep** (owner's realm alone), **Ramparts** (close friends and family), and **Town** (a *sharply limited* connection to trusted businesses: employers, e-commerce, healthcare). Two of its requirements are adopted verbatim as design constraints:

- **R1 — Adjustable porosity.** Access must be grantable and revocable "without raising the ire of those being further restricted." Revocation must cost kilobytes of key rewrap, not a re-encryption of the family archive.
- **R2 — The keep assumes a leak.** A single leak in a lifetime can destroy a person. The keep must survive one family member eventually talking, and must not be reachable from the castle's key material.

**Deliberate divergence from the original:** this design's Town is **fully public**, not "sharply limited." The consequence is that the family/work boundary is gone, and — because ATProto space reads are all-or-nothing at the space boundary — **only encryption can subdivide a zone.** Any future request for scoped public access (e.g. "town-public" vs "town-business") MUST be answered with encryption, not with ACLs.

---

## 2. Threat model

### 2.1 Adversaries in scope

| # | Adversary | Capability | Goal |
|---|---|---|---|
| A1 | **Passive scraper** | Downloads the full repo (CAR export), the firehose, `listBlobs` + `getBlob` for every blob | Read the keep and castle plaintext |
| A2 | **PDS operator (curious but honest)** | Controls repo contents, signing key, blob bytes, retention | Read plaintext; learn content/size/timing metadata |
| A3 | **PDS operator (hostile)** | Same, plus can delete records, delete the account, refuse service, lie | Destroy availability; forge town records undetected |
| A4 | **Future cryptographic adversary** | Quantum computer | Break the confidentiality of archived data |

### 2.2 Explicitly OUT of scope

- Traffic analysis (IP, timing of network requests) beyond repository-level metadata.
- Compromise of the principal's own devices.
- Traffic analysis against a co-resident tenant on the same PDS.
- Denial of service as a *confidentiality* failure (availability is handled separately, §13).

### 2.3 Assets and the requirement for each

| Asset | Requirement | Enforced by |
|---|---|---|
| Keep plaintext | A1, A2, A4 must learn **zero bits** | AEAD under a key the PDS never possesses (§5, §12) |
| Castle plaintext | A1, A2 must learn zero bits; A4 may reduce to ~128-bit | AEAD + per-recipient wrapping (§5, §11) |
| Town plaintext | Public by design | None — that is the point |
| Town authenticity | A3 must not alter it **undetectably** | Commit signatures + anchored manifest + per-entry authority signatures (§10) |
| Metadata (size, count, timestamps, types) | Minimise leakage | Fixed-size padding, jitter, generic MIME (§9) |

### 2.4 The adversarial goal, stated precisely

> Given the complete contents of every PDS the principal uses — every record, every blob, every signed commit, every DID document — and given unlimited classical compute, the adversary MUST NOT be able to recover any keep or castle plaintext, and MUST NOT learn the plaintext size of any object.

This is **information-theoretic**, not computational, for the key separation (via Shamir sharing, §5.3) and computational for the AEAD.

---

## 3. Constraints and governing principles

1. **The PDS is a dumb, public, content-addressed ciphertext bucket.** It is NOT the backup (§13).
2. **No key material is ever uploaded to a PDS.** Not the root key, not a zone secret, not a per-object DEK in unwrapped form, not a Shamir share.
3. **Every protocol capability used MUST be cited to a URL in the official specs index.** If it is not listed there, it goes in the Risks register (§18) and the harness treats it as experimental.
4. **Confidentiality is provided by encryption, never by access control.** Spaces/ACLs are defence in depth only.
5. **No key co-located with the ciphertext it protects** when the co-locator is untrusted. (Directly borrowed from, and a deliberate divergence from, Keybase — §14.2.)
6. **Randomised encryption.** Identical plaintext MUST NOT produce identical ciphertext. A fresh nonce per write; no deterministic or content-derived nonces.
7. **Context binding.** AAD MUST bind the zone, the account DID, the AT-URI, the record key, the epoch, and the chunk index, so ciphertext is non-transferable between records, zones, accounts, and epochs.
8. **PQC-aware.** Symmetric primitives are chosen for a ≥128-bit post-quantum margin; key exchange must have a documented PQC migration path (§6.4).

---

## 4. Zone model and trust boundaries

| | 🏘️ Town | 🏰 Castle | 🏯 Keep |
|---|---|---|---|
| Repository | Public broadcast repo | Own repo or space-scoped repo | Own repo or space-scoped repo |
| Record payload | **Plaintext** | AEAD ciphertext | AEAD ciphertext |
| Object key | n/a (public) | Per-object DEK, wrapped to each member | Per-object DEK, wrapped to principal's devices only |
| Confidentiality | None (intended) | Encryption + optional space | Encryption + optional space |
| Integrity | Commit sigs + anchored manifest + authority sigs | AEAD tag | AEAD tag |
| Revocation granularity | N/A | Per-member, forward-only (R1) | Principal-only |
| Post-compromise recovery | N/A | Epoch rotation (§11.4) | Independent trust set (§12.2) |
| Failure if PDS dies | Town lost but reconstructible; castle/keep **survive** | | |

**Trust boundary summary:** the PDS is inside A2/A3. Every zone boundary is a cryptographic boundary, not a network boundary.

---

## 5. Key hierarchy and the gate chain

### 5.1 Overview

```
                    ┌─────────────────────────────────────────┐
                    │  Town Authority Key  (TAK)              │
                    │  Ed25519 or P-256, OFFLINE               │
                    │  signs town entries + town manifest      │
                    │  anchored in a public transparency log   │
                    └─────────────────────────────────────────┘
                                    │ signs
                                    ▼
   ┌──────────────────────────────────────────────────────────────┐
   │ TOWN RECORDS (plaintext, public)                             │
   └──────────────────────────────────────────────────────────────┘

   ┌──────────────────────────────────────────────────────────────┐
   │ Castle Zone Secret  S_castle = random 256-bit, per epoch    │
   │  wrapped (HPKE) to each member device key  ──► castle envelopes│
   └──────────────────────────────────────────────────────────────┘
                 │ wraps
                 ▼
   ┌──────────────────────────────────────────────────────────────┐
   │ Personal Key  K_me = random 256-bit, on principal's devices  │
   │  wrapped (HPKE) under S_castle  ──► keep envelope (in castle)│
   │  wrapped (HPKE) under device keys ──► keep envelope (in keep)│
   └──────────────────────────────────────────────────────────────┘
                 │ wraps
                 ▼
   ┌──────────────────────────────────────────────────────────────┐
   │ KEEP OBJECTS: AEAD under per-object DEK                      │
   │  DEK wrapped (HPKE) to each authorised grantee                │
   └──────────────────────────────────────────────────────────────┘
```

### 5.2 Why the keep is *nested* rather than merely separate

The requirement is "to gain access to the keep, you must first pass the town gate, then the castle gate." A castle member who obtains the castle secret must still be unable to open the keep.

- `$K_me` (the personal key) is wrapped **twice**: once under `S_castle` (stored in the castle repo) and once directly under the principal's device keys (stored in the keep repo).
- A castle member with `S_castle` recovers only the castle-side wrap of `$K_me`. Without a principal device key, that wrap is unopenable — they hit a locked inner door.
- The principal, holding `$K_me` via their own devices, can open the keep **from any device with no dependency on any other family's availability** (the "free and easy access from an airplane seat" requirement from the original metaphor).
- This gives a **fourth** gate: the castle gate and the personal gate are independent, so a compromised family device does not open the keep.

### 5.3 Root key distribution — R2 and the "no offline dictionary attack" requirement

The personal root key `$K_root` MUST be a **random 256-bit value**, never derived from a passphrase. (A passphrase-derived key stored as a wrapped blob on the PDS permits an **unlimited offline dictionary attack**, which destroys the "impossible to decrypt" property in the most likely scenario.)

`$K_root` is protected by **Shamir secret sharing** with a threshold `k` of `n` shares:

- Recommended: **3-of-5**. Shares distributed across a trust set that is **disjoint from the castle membership** (see §12.2, R2).
- Each share stored on separate offline media and/or held by different trusted parties.
- The PDS holds **no shares** — or at most one, which it cannot use without the others.

**Property relied upon:** Shamir's scheme is information-theoretically secure. With fewer than `k` shares, *every* candidate secret remains exactly equally likely — the adversary learns **zero bits** about the key. This is a stronger and more honest guarantee than "brute force is infeasible."

The shares are an implementation of the same primitive the harness will need for the "large part + several small parts" distribution pattern; keep the implementation shared with §5.2.

### 5.4 Key lifecycle rules

| Rule | Requirement |
|---|---|
| K1 | Zone secrets are **rotated by epoch**. Each epoch has a distinct random secret. Old envelopes remain valid for old epochs until explicitly destroyed. |
| K2 | Every key identifier in a record names its **epoch**. A reader MUST reject an object whose epoch is unknown or revoked. |
| K3 | Key destruction MUST be possible and MUST be documented as **irreversible** (crypto-shredding). Destroying an epoch's secret permanently destroys all objects encrypted solely under it. |
| K4 | The principal MUST be able to decrypt the keep using **any one** of their own devices, with no dependency on the castle or the PDS. |
| K5 | No key, wrapped or unwrapped, may appear in a record whose payload is readable by a party not authorised to receive that key. |

---

## 6. Cryptographic primitives

### 6.1 Algorithms

| Purpose | Algorithm | Parameters |
|---|---|---|
| Symmetric encryption | **XChaCha20-Poly1305** | 32-byte key, 24-byte random nonce, 16-byte tag |
| Key wrapping | **HPKE (RFC 9180)** DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM | Recipient public key must be X25519 (or ML-KEM hybrid, §6.4) |
| Alternative wrapping | libsodium `crypto_box_seal` (X25519 + XSalsa20-Poly1305 + BLAKE2b) | Simplest; interoperable with Keybase-style designs |
| Town signatures | **Ed25519** (default) or **P-256 with low-S** (HSM/TPM/WebCrypto-friendly) | See §6.3 |
| Key derivation | **HKDF-SHA256** | `info` MUST be zone- and epoch-scoped and MUST include the object ID and chunk index |
| Secret sharing | **Shamir over GF(2^8)** or GF(p) with a documented field | Threshold 3-of-5 |
| Randomness | OS CSPRNG (`getrandom` / `SecRandomCopyBytes` / `crypto.getRandomValues`) | Never a seeded PRNG |
| Anchoring | **Sigstore Rekor** (public append-only transparency log) | Optional RFC 3161 timestamp as fallback |

**Why XChaCha20-Poly1305 over AES-GCM:** 24-byte nonces make random nonce generation safe at this scale, removing an entire class of implementation error.

### 6.2 Chunk key derivation

```
chunkKey_i   = HKDF-SHA256(ikm = DEK,
                           salt = epochSalt,
                           info = "tck/v1/chunk|" || zone || epoch || objectID || i,
                           len  = 32)
nonce_i      = HKDF-SHA256(ikm = chunkKey_i,
                           salt = "",
                           info = "tck/v1/nonce|" || objectID || i,
                           len  = 24)
```

`DEK` is a random 256-bit **per-object** data encryption key, generated fresh for every object write. AAD for chunk `i`:

```
aad = "tck/v1/aad|" || zone || "|" || accountDID || "|" || atURI || "|" || rkey
      || "|" || epoch || "|" || objectID || "|" || i
```

Binding `atURI` and `rkey` makes ciphertext **non-transferable**: an attacker cannot move a valid ciphertext blob from one record to another and have it decrypt.

### 6.3 Signature algorithm and low-S

ATProto **requires** low-S ECDSA signatures and mandates that receivers **MUST** reject non-low-S signatures for repository commits, labels, and other CBOR-signed data. The signing pattern is: serialise to DRISL CBOR → SHA-256 → sign the raw hash bytes; signatures are 64 bytes compact.

For the town authority key:
- **Ed25519** is the default — no malleability concerns, simplest to implement correctly.
- **P-256 with low-S** is the alternative if the principal wants the key in a **TPM, Secure Enclave, or cloud HSM**. P-256 is in WebCrypto and is supported by TPMs and mobile enclaves; P-256 keys are also the option most compatible with ATProto's own curves.
- Multikey encoding: `p256-pub` codec `0x1200` (33-byte compressed key), `secp256k1-pub` codec `0xE7` (32-byte compressed key), base58btc with a `z` prefix.

### 6.4 Post-quantum posture

- **Symmetric:** ChaCha20-Poly1305 with a 256-bit key retains ~128-bit security under Grover. Acceptable. **No action required.**
- **Asymmetric:** X25519 and Ed25519 are **not** post-quantum. A harvest-now-decrypt-later adversary who captures wrapped keys today could decrypt in future.
- **Mitigation:** design the wrapping layer so the KEM is swappable. Plan for **X25519MLKEM768** (draft hybrid) for HPKE DHKEM, and consider a **ML-DSA-65** town authority key for data that must remain verifiable for decades.
- **Migration:** because the design wraps *per-object DEKs* rather than encrypting under a long-lived group key, a KEM migration is a **rewrap-only** operation: unwrap each DEK with the old KEM, rewrap with the new KEM. **No data re-encryption is required.** This is a deliberate benefit of the Keybase-style hierarchy (§14.1).

---

## 7. Data format

### 7.1 Framing

The harness MUST implement a self-describing, chunked, authenticated container. Two acceptable paths:

- **(Preferred, if Go)** Implement **Saltpack v1** framing: MessagePack-encoded, 1 MB chunks, NaCl operations. Saltpack's stated properties map exactly onto the requirements: only authenticated data is output; chunks cannot be reordered or combined with other transmissions; sender and recipient public keys can be hidden; message truncation is detectable; repudiable authentication is used wherever possible. Saltpack deliberately makes few crypto decisions of its own, delegating heavy lifting to NaCl.
- **(Alternative)** Define `tck-frame/v1`: a minimal container with a header (magic, version, zone, epoch, objectID, chunkCount, plaintext length), then fixed-size chunks each independently AEAD-sealed with the AAD of §6.2.

**Decision deferred to Phase 0** — see §15-Q4. Saltpack's NaCl basis means no PQ margin, but PQ migration is cheap here because per-chunk keys derive from a single DEK (§6.4).

### 7.2 Fixed-size chunking and padding (the anti-metadata-leak rule)

| Rule | Requirement |
|---|---|
| P1 | Every chunk MUST be **exactly 1 MiB** (1,048,576 bytes). The final chunk is padded with random bytes to 1 MiB. |
| P2 | The true plaintext length MUST be stored **inside the encrypted header**, never in the record or blob metadata. |
| P3 | The **number of chunks** MUST be padded to a bucket (recommended: next power of two, minimum 1) so an observer cannot compute the exact plaintext size. The true chunk count lives in the encrypted header. |
| P4 | Every blob MUST have `mimeType` exactly `application/octet-stream`. Note that servers may sniff and override the MIME type — therefore the ciphertext MUST have **no recognisable magic bytes** at its start. Use a randomised container header or ensure the first bytes are indistinguishable from random. |
| P5 | The `size` field in the record MUST be the padded size (always 1 MiB), never the plaintext size. |
| P6 | Chunk count padding MUST apply per object, and objects with the same plaintext but different padding buckets MUST NOT collide. (Randomised encryption guarantees distinct CIDs regardless.) |

---

## 8. ATProto layout

### 8.1 Lexicons

All records MUST use the principal's **own NSID namespace** (`app.<something>.*`). Third-party AppViews, feed generators, and labelers will ignore unknown NSIDs, and `app.bsky.*` schemas are not appropriate for general data.

Harness action: the principal must register/select their own NSID and substitute it throughout. Placeholder below: `app.tck`.

| Record type | Zone | Purpose |
|---|---|---|
| `app.tck.manifest` | Town | Zone config, authority key IDs, lexicon pointers, policy, current epoch |
| `app.tck.entry` | Town | A signed public item |
| `app.tck.citem` | Castle | An encrypted family item (metadata only; ciphertext in blob) |
| `app.tck.cenvelope` | Castle | Zone secret wrapped to one member |
| `app.tck.grant` | Castle | A per-object DEK wrapped to one grantee |
| `app.tck.kitem` | Keep | An encrypted personal item |
| `app.tck.kenvelope` | Keep | Keep/DEK wrapping material |

### 8.2 Record shapes

```json
{
  "$type": "app.tck.manifest",
  "zone": "town",
  "version": 1,
  "authorityKeyIds": ["town-authority-1"],
  "lexicons": { "entry": "app.tck.entry" },
  "policy": {
    "read": "public",
    "write": "authority-signature-required",
    "anchoredAt": { "log": "rekor.sigstore.dev", "entryIndex": 12345678 }
  },
  "createdAt": "2026-11-03T12:00:00.000Z"
}
```

```json
{
  "$type": "app.tck.entry",
  "rkey": "3k2mfqzs7td2c",
  "payload": { "kind": "note", "text": "public town content" },
  "authorityKeyId": "town-authority-1",
  "sig": "<base64url Ed25519 signature>"
}
```

Signature input for `app.tck.entry` (MUST be a canonical, unambiguous encoding):

```
signingInput = DRISL-CBOR({
  "zone": "town",
  "did": "<accountDID>",
  "rkey": "<rkey>",
  "payload": <exact record payload object>,
  "anchor": "<manifest hash at time of signing>"
})
```

Including the anchor binds the entry to a specific manifest version, so a PDS cannot replay an old signed entry against a new manifest.

```json
{
  "$type": "app.tck.citem",
  "zone": "castle",
  "epoch": 7,
  "objectId": "<uuid v4>",
  "chunk": 0,
  "chunkCountPadded": 8,
  "blob": {
    "ref": { "$link": "<blob CID>" },
    "mimeType": "application/octet-stream",
    "size": 1048576
  },
  "createdAt": "2026-11-03T12:00:00.000Z"
}
```

Note `chunkCountPadded` leaks only the bucket, not the true count (P3).

### 8.3 Blob lifecycle rules — operationally critical

| Rule | Requirement | Rationale |
|---|---|---|
| B1 | **Upload the blob, then immediately create the referencing record.** Never batch. | Blobs sit in temporary storage after upload and are garbage-collected after several hours. A blob uploaded but never referenced may be reaped. |
| B2 | Chunk at 1 MiB. | Blob size limits are **operator-set, not protocol-set**. Chunking at 1 MiB is portable across operators with small per-blob caps. |
| B3 | Assume **modest account-wide quotas** (one implementation caps accounts at 100 MiB of blobs). | The town/castle/keep split should be spread across replicas if quotas bite. |
| B4 | Deleting the referencing record deletes the blob if unreferenced. Deleting the account deletes all hosted blobs. | Confirms the PDS is not a backup (§13). |
| B5 | Verify on restore: re-hash every blob and compare to its CID. | CIDs are content hashes — corruption and tampering are detected mechanically, with no trust in the PDS. |

---

## 9. Metadata hygiene

Encryption alone does not hide the *size* of data. The following leaks remain unless explicitly addressed:

| Leak | Countermeasure |
|---|---|
| Exact object size | Fixed 1 MiB chunks + padding (P1, P3) |
| Object count / update cadence | Update a **fixed number of chunks per session**, including no-op rewrites (rewriting identical plaintext under a fresh nonce produces a distinct blob and CID) |
| Wall-clock timing | Jitter upload times; keep **logical** timestamps inside the encrypted header |
| MIME type | Always `application/octet-stream`; ensure no recognisable magic bytes (P4) |
| Record `createdAt` / TID `rkey` | TIDs are time-ordered and therefore leak timing. Consider client-side generated, non-time-ordered record keys if the lexicon permits; otherwise accept and document the leak |
| Index/manifest structure | The manifest is public in the town. It MUST NOT enumerate the existence, count, or size of castle/keep objects |
| Plaintext media metadata (GPS, EXIF) | Moot for encrypted objects. If any plaintext media is ever uploaded to the town, scrub EXIF — it leaks location |

**Interleaving note:** the town SHOULD carry plausible non-sensitive filler so that the *pattern* of public activity does not itself signal when private activity occurred.

---

## 10. The Town gate — authenticity against a hostile PDS

### 10.1 The core problem

ATProto public broadcast repositories assume the **PDS holds the repo signing key**. A PDS can therefore write, modify, or delete anything, and can also rotate the account's signing key via the DID document — the signing key is read from the DID document's `verificationMethod` (first valid entry with id ending `#atproto`, controller matching the DID, type `Multikey`). A valid signing key is required for most atproto functionality.

**Therefore: "the town cannot be changed unless authorised" cannot be enforced by ATProto alone against a hostile PDS. It can only be made *detectable*.** This is the strongest guarantee the design space offers, and the harness MUST state it as such rather than overclaiming.

### 10.2 The three-layer defence

1. **Repo-level integrity (protocol-provided).** Commits are signed; the MST is deterministic from its key/value content; the firehose's *operation inversion* recomputes the MST root from the inverted operations and MUST match the previous revision's `data` CID. A consumer can therefore verify that a stream of operations is a faithful, ordered history. Records are **untrusted input** — always validate size, depth, and node-count limits when parsing.

2. **Application-level authority signatures (harness-provided).** Every town entry carries a signature from the **Town Authority Key (TAK)**, which is held **offline** and is **separate from the ATProto repo signing key**. A PDS can forge repo commits but cannot forge TAK signatures. The TAK MUST NOT be the account's `#atproto` key.

3. **Anchoring (harness-provided).** The town manifest — including its authority key IDs and content hash — is published to an **external, independent, append-only** location: a Sigstore Rekor entry, an RFC 3161 timestamp, and/or a second DID's repo on a different operator. The anchor pins the authoritative manifest. If a hostile PDS rewrites the manifest to insert a new TAK, the mismatch against the anchor is detectable by any consumer.

### 10.3 The signing-key problem, and how to solve it

Three options, in descending order of preference. **Phase 0 MUST determine which is available** (§15-Q1).

| Option | Mechanism | Outcome |
|---|---|---|
| **A — Pre-signed commit path** | The PDS exposes an endpoint accepting a client-signed commit (e.g. `com.atproto.repo.createSignedCommit`). | **Best.** The repo signing key never leaves the principal's machine; the PDS physically cannot author records. |
| **B — Offline publisher service** | The principal runs a local process holding the repo signing key; it exports the repo (CAR) and re-imports it via the repo-import path, or the PDS is operated by the principal. | Strong but operationally heavy; a hosted PDS cannot accept commits signed by a key it does not hold. |
| **C — Detectable forgery only** | The PDS holds the repo key. The town relies on TAK signatures + anchoring to make unauthorised writes *detectable*. | Weakest, but still meaningful: **integrity of published entries is independently verifiable by anyone**, and deletion of the anchor is detectable. |

Under all three options the town remains usable by ordinary ATProto consumers (they read the repo normally); only the **authorisation** guarantee differs.

### 10.4 DID/handle hijack risk

A hostile PDS holding the account's `did:plc` credentials can rotate the DID document's keys and the handle. This is an **identity-layer** risk that the town gate cannot solve. Mitigations:

- Monitor the PLC directory for verification-method changes; alert on change.
- Consider `did:web` for a stable, domain-controlled identity where the use case permits (ATProto supports `did:plc` and `did:web`; the DID method set is deliberately small).
- The TAK's public key MUST be resolvable from **multiple** independent locations (manifest + anchor + optionally the `did:web` document), so a DID hijack alone does not let an attacker impersonate the town.
- Record the account's expected DID and signing-key fingerprint in the anchored manifest, so a hijack is visible to consumers.

---

## 11. The Castle gate — family sharing

### 11.1 Access-control layer (optional)

If the target operator supports Spaces, the castle MAY live in a space for defence in depth. Constraints:

- Spaces give **access control, not confidentiality**; services can read the data they handle.
- Space reads are **all-or-nothing at the space boundary** — there is no partial, per-record, per-collection, or per-author read grant. Finer granularity is impossible via ACLs and MUST come from encryption.
- A space's authority SHOULD be a **dedicated DID** held by multiple family members, so the shared space can be transferred between users independently of any one individual's account.
- **Do not** rely on spaces to hide the existence of blobs. Public `getBlob`/`listBlobs` have historically served space-only blobs to anyone who knew the CID. At least one operator now restricts these to blobs reachable from current public records, but this is operator-specific and MUST be verified, not assumed.

### 11.2 Content layer (mandatory)

Per-object DEK, wrapped independently to each member device:

```
For each authorised member device m:
    (enc, tag) = HPKE-Encrypt(pk_m, DEK, aad = "tck/v1/wrap|castle|" || epoch || objectId || "|" || m)
    record app.tck.grant { epoch, objectId, to: did_of_m, hpkeEnc, hpkeAlg }
```

There is **no single shared group key** for the castle. This is the single most valuable inheritance from Keybase (§14.1): revoking a member requires rewrapping a handful of DEKs, not re-encrypting the family archive.

### 11.3 Key material for the member set

Each member device has:
- an **X25519 keypair** for HPKE wrapping (public key published in the member directory);
- optionally a **signing keypair** for authenticating membership changes.

The member directory SHOULD itself be a signed town artefact (so an attacker cannot add a member without the TAK's signature) and SHOULD be published in the town — it contains only public keys, so publishing it leaks no confidentiality.

### 11.4 Revocation (R1)

**On revoking member M:**

1. Increment the castle **epoch**; generate a new random `S_castle` for the new epoch.
2. Re-wrap `S_castle` to the remaining members. Cost: kilobytes.
3. All **new** objects are encrypted under the new epoch. M cannot read them.
4. Old objects remain readable by M **if M already obtained their DEKs**. This is a fundamental limit of any scheme without re-encryption.

**To make revocation of *existing* objects possible, use per-object grants and withhold future grants** — i.e. objects whose DEKs M has already unwrapped cannot be revoked retroactively. The harness MUST document this limit plainly rather than implying stronger guarantees.

**Post-compromise recovery:** if M's device is compromised, the attacker may have unwrapped DEKs for objects shared with M. Rotating the epoch does not fix that. Two mitigations:
- **Epoch-scoped DEKs:** derive the object DEK as `HKDF(S_castle_epoch, info="object/"||objectId)` so a future epoch yields different DEKs — but this still does not protect objects shared in the compromised epoch.
- **Forward secrecy via per-object randomness:** because each object has an independent random DEK, a compromise of the *zone secret* alone does not reveal the DEK of objects whose DEK was never unwrapped by the attacker. This is the practical mitigation and MUST be preferred over deriving DEKs from the zone secret.

**Recommendation:** keep `S_castle` as a *wrapping* secret only, and give every object an independent random DEK. This is the Keybase TLF model, and it is the reason revocation is cheap.

### 11.5 Per-item grants (fine-grained access)

To let one family member see **one** castle object, publish that object's DEK wrapped to that member only. Access granularity becomes per-object, satisfying R1 without a full re-encryption. This mechanism is shared by the castle and keep.

---

## 12. The Keep gate — personal private data

### 12.1 Structure

- Objects live in the principal's own repo (optionally in a personal space).
- Each object has a random DEK, wrapped (HPKE) to the principal's own device keys, and stored as `app.tck.kenvelope`.
- `$K_me` (the personal key) is wrapped under `S_castle` and stored in the **castle** repo, AND wrapped under the principal's device keys and stored in the **keep** repo. Either wrap alone suffices for the principal; the castle-side wrap is what makes the keep *nested* rather than merely separate (§5.2).

### 12.2 Independence of the keep from the castle (R2)

**The keep's trust set MUST be disjoint from the castle's membership.**

If `$K_me`'s security depended on the castle's key material, then a single castle-member leak (the "one leak in a lifetime" scenario) would eventually expose the keep. Concretely:

- `$K_root` (the root of the keep's key hierarchy) is Shamir-shared 3-of-5 (§5.3).
- The five share holders MUST include at least one person who is **not** a castle member — or the shares must live on offline media held solely by the principal.
- The castle-side wrap of `$K_me` MUST be **destroyable**: revoking castle access can include destroying that wrap, which permanently forecloses the castle's ability to reach the keep.
- The keep MUST NOT depend on the castle for **availability** — the principal can always open it from their own devices, with the castle offline, the PDS offline, and no family member reachable (the "airplane seat" requirement).

### 12.3 Leak assumptions

The keep is designed to survive **one** leak (a family member's device compromised, a PDS fully compromised, a single malicious insider). It is **not** designed to survive the principal's own device compromise, nor a simultaneous compromise of the share set. This assumption MUST be written into the manifest and the documentation.

### 12.4 Crypto-shredding

Destroying `$K_root` (and its shares) renders the keep **permanently unrecoverable, including from backups**. For some keep contents this is the desired property. The harness MUST offer this as an explicit, deliberate user action with a clear warning — never as an automatic behaviour.

---

## 13. Resilience, backup, and portability

### 13.1 The PDS is not a backup

Deleting the referencing record deletes an unreferenced blob; deleting the account deletes all hosted blobs; an operator shutting down is permanent from the account's side. The PDS is **one replica among three**, and it is the least trusted one.

### 13.2 The three-replica model

| Replica | Mechanism | Protects against | Notes |
|---|---|---|---|
| R-1 | The primary PDS | Convenience, app integration, public verifiability | Least trusted; may vanish |
| R-2 | A second PDS (different operator, ideally different jurisdiction), or object storage (S3 / Backblaze / Cloudflare R2) | PDS death, operator malice, account deletion | Ciphertext is portable and self-verifying |
| R-3 | The principal's own mirror (script or service) | Provider outage, silent corruption | Small; can be a local disk plus an encrypted off-site copy |

All replicas hold **ciphertext only**. Because CIDs are content hashes, a restore is verifiable by re-hashing — corruption and tampering are detected mechanically, with no trust in any replica.

### 13.3 Backup procedure

**Records:**
- The public repo-export endpoint returns a CAR file containing all records, all MST nodes, and the signed commit, unauthenticated.

**Blobs — a critical gap:**
- **The CAR contains no binary blobs.** Blobs are transferred individually via `listBlobs` → `listMissingBlobs` → `uploadBlob`.
- A backup script MUST therefore handle blobs as a separate pass. A records-only backup is an incomplete backup, and the harness MUST implement and test this.
- If a PDS disappears, a public relay may still hold a mirrored CAR: **records survive; blobs need replica R-2.**

**Backup script requirements:**
1. Export CAR of the repo → verify commit signature and MST root.
2. Enumerate blobs via `listBlobs`; fetch each; verify each blob's CID by re-hashing.
3. Write a manifest of `{rkey, cid, epoch, objectId}` — **encrypted** under the zone DEK, so the backup index is not a plaintext catalogue of the principal's private data.
4. Store under R-2 and R-3.
5. **Restore drill on a schedule:** re-import records, re-upload blobs, re-derive CIDs, decrypt a random sample, and compare against a stored hash of the plaintext. A backup that has never been restored is not a backup.

### 13.4 Portability and account migration

ATProto's account-migration and repo-import mechanisms exist precisely so that data outlives its host. The harness MUST ensure:
- The keep's ciphertext is fully portable: no dependency on the account DID, handle, or PDS for *decryption* (the DID is bound into the AAD for anti-transfer purposes — see §15-Q3 for how to handle re-registration).
- A documented procedure exists for re-keying (rewrapping DEKs under a new DID) without re-encrypting object payloads.

---

## 14. Reference harvest from Keybase and Saltpack

### 14.1 What to take

| Mechanism | Source | Use in this design |
|---|---|---|
| **Folder-secret model**: random folder secret, wrapped per device; no single shared group key | `keybase/client` → `go/kbfs` (KBFS moved into the client repo; the standalone `keybase/kbfs` repo is archived read-only since Feb 2019) | §11.2 — the core of cheap revocation (R1) |
| **Revocation semantics**: on device revocation, a new folder secret is generated and used for all future data; old data is not re-encrypted; the server stops serving it to revoked devices | KBFS TLF keying | §11.4 |
| **Two-tier key hierarchy**: folder secret → per-block random key → block | KBFS block keying | §6.2 — DEK → chunk key → chunk |
| **Per-block key derivation**: `HMAC-SHA512(folder secret, block key)`, first 32 bytes = key, next 24 = nonce, then SecretBox | KBFS | Model for §6.2 (replaced by HKDF-SHA256 + XChaCha20-Poly1305) |
| **Sigchain**: per-device signing + encryption keypairs; secret keys never leave the device; signing keys are siblings, the eldest revocable without affecting the others; revocations recorded in a signed chain | Keybase device keys | §10.2 — the town authority key and the signed revocation chain |
| **Client-verified authorship**: public folders are *signed, not encrypted*; the client verifies writers' signatures against their public keys | KBFS folder semantics | §10.2 — the town's "readable by all, writable by few" model, achieved by reader-side verification rather than a server ACL |
| **Saltpack framing**: MessagePack, 1 MB chunks, NaCl; only authenticated data output; chunks cannot be reordered or combined; sender/recipient public keys hidden; truncation detectable; repudiable authentication where possible | `keybase/saltpack` (BSD-3-Clause) | §7.1 — the chunked authenticated container |
| **Merkle tree implementation** | `keybase/go-merkle-tree` | Optional; ATProto's MST already provides the tree layer |
| **Identity proofs** | `keybase/proofs` | Optional — binding the ATProto DID to a signing key |

### 14.2 What NOT to copy — and why

| Keybase mechanism | Why it is wrong for this design |
|---|---|
| **The server holds half of every key.** Per device, the server stores a 32-byte half and the client holds the other half; the true key is the XOR of the two. | The server becomes a **required participant**: it cannot decrypt, but it can withhold — and it holds half the material. This violates Constraint C2 (no key material on the PDS) and destroys the "PDS is useless if stolen" property. **Replace with full HPKE wrapping to each member's public key**, so the store is genuinely inert. |
| **Per-block key stored alongside the block.** | Co-locates a key with its ciphertext in an untrusted store. Acceptable inside a zone where a stronger key protects it; fatal as the *only* protection. **Never** co-locate the key with the data it protects when the co-locator is untrusted. |
| **Flat, parallel zones.** | KBFS gives parallel TLFs, not *nested* gates. The nesting required by §5.2 must be added explicitly. |
| **NaCl / Curve25519 without PQ margin.** | Keep XChaCha20-Poly1305 (symmetric margin is fine) but plan X25519MLKEM768 for wrapping (§6.4). |

### 14.3 The architectural lesson

**The code was open the whole time. The public-folder *design* was open. What was missing was a protocol that outlived a vendor.** Keybase's public folders shut down on 1 December 2026; `keybase.pub` shut down in March 2023; the server source is still not public.

The countermeasure is §13: **the design must survive the loss of every vendor.** ATProto provides content addressing, portable records, signed repositories, and a firehose that any relay can mirror — none of which Keybase's public folders had. Keybase's public folders died because they were vendor-hosted with no portable addressing. **Your town lives in records with content-addressed blobs on a protocol any relay can mirror.** That is the difference between "open source" and "portable."

---

## 15. Open questions — Phase 0 verification tasks

Each task names the exact source to read and the question to answer. **The harness MUST NOT proceed past Phase 0 with any of these unresolved**, and MUST record the answer (with URL and date) in the design log.

| ID | Question | Source to check | Blocking? |
|---|---|---|---|
| **Q1** | Does the target PDS expose a **pre-signed commit** path (`com.atproto.repo.createSignedCommit` or equivalent) allowing a client to submit a commit signed with a key the server does not hold? | The target PDS's XRPC method list; `atproto.com/specs/xrpc`; `atproto.com/specs/repository` | **Yes** — selects Option A/B/C in §10.3 |
| **Q2** | What is the **current status** of ATProto "Spaces"? Is there a published proposal, and which operators implement it? Does the operator restrict `getBlob`/`listBlobs` for space-only blobs? | `atproto.com/specs` index (as of 2026-11-03, **no Spaces spec is listed**); operator-specific documentation; the ATProto changelog | Yes — decides §11.1 |
| **Q3** | If the account DID changes (re-registration, migration), how are the AAD bindings updated **without re-encrypting** payloads? | Harness design decision; verify whether ATProto account migration preserves the DID (it does not, by default — a new DID is generated) | **Yes** — affects AAD design in §6.2 |
| **Q4** | Implement Saltpack framing, or define `tck-frame/v1`? Considerations: language choice, NaCl-vs-PQC posture, licence compatibility. | `github.com/keybase/saltpack`; the harness's target language ecosystem | Yes — selects §7.1 |
| **Q5** | What are the target PDS's **per-blob size limits** and **account-wide blob quotas**? | Operator documentation (limits are operator-set, not protocol-set) | No — but sets the chunk size and replica strategy |
| **Q6** | Is there an existing implementation of encrypted ATProto applications worth interoperating with or reading? | GitHub search; `atproto` lexicon search | No — informs, does not block |
| **Q7** | Confirm the **blob garbage-collection window** on the target operator. | Operator documentation | No — sets the B1 upload-then-record urgency |

**Note on the ATProto team's own position:** the ATProto specification material advises against "simply bolting on" encryption or private content using existing protocol primitives. That caution concerns *protocol-level* privacy — the design of the network itself. Encrypting an application's own payload client-side is a different activity, remains the correct answer for this use case, and carries with it full ownership of key management, metadata hygiene, and backup (§13).

---

## 16. Work breakdown

### Phase 0 — Verification sprint
**Deliverable:** a design log with the answer, URL, and retrieval date for every question in §15.
**Acceptance:** Q1, Q2, Q3 answered. The town gate mechanism is chosen (§10.3 Option A/B/C). The framing approach is chosen (§7.1). The AAD binding survives DID change (§15-Q3).
**DoD:** no open question in §15 lacks a recorded, sourced answer.

### Phase 1 — Repo skeleton and the town
**Deliverables:**
- Lexicon definitions for `app.tck.manifest` and `app.tck.entry`.
- Town-authority key generation, offline storage, and signing.
- A **verifier** that, given a repo export, checks: commit signature validity and low-S compliance, MST root consistency, per-entry TAK signature validity, and manifest/anchor agreement.
- Anchor publication to Rekor (and a mirror).
**Acceptance:** the verifier accepts a genuine export and rejects (a) a flipped payload byte, (b) a re-signed entry under a PDS-controlled key with no TAK signature, (c) a swapped manifest, (d) a tampered blob.
**DoD:** a hostile-PDS simulation cannot produce an export that passes the verifier without the TAK.

### Phase 2 — Encryption core
**Deliverables:** chunk container (§7.1), key derivation (§6.2), AAD binding, fixed-size padding (§7.2), blob upload discipline (B1).
**Acceptance:** the adversary simulation (§17.1) reports **zero** plaintext bytes, **zero** exact object sizes, and no equality classes across two writes of identical plaintext.
**DoD:** the container round-trips; chunk order tampering and truncation are both detected.

### Phase 3 — Castle
**Deliverables:** member directory, HPKE per-object grants, epoch rotation, revocation flow, castle-side wrap of `$K_me`.
**Acceptance:** revoking a member renders *future* objects unreadable to them at a cost of kilobytes of rewrap; **the retroactive-revocation limit is documented and tested** (§11.4).
**DoD:** a castle member's device is fully compromised in a simulation; the attacker gains nothing from objects they were not already granted.

### Phase 4 — Keep
**Deliverables:** keep repo, per-object DEKs, device wraps, Shamir share generation/reconstruction (3-of-5), the double-wrap of `$K_me`.
**Acceptance:** a castle member with full castle access **cannot** open the keep; the principal can open the keep with the PDS, the castle, and all family members unavailable.
**DoD:** reconstruct `$K_root` from 3 of 5 shares in a drill; confirm 2 of 5 yield **zero bits** of information (demonstrable: every candidate secret remains equally likely).

### Phase 5 — Resilience
**Deliverables:** backup script (CAR + separate blob pass, §13.3), restore script, encrypted backup manifest, R-2/R-3 replication.
**Acceptance:** a full restore into a clean account reproduces every object with matching CIDs and decrypts a random sample to matching plaintext hashes.
**DoD:** a restore drill has been run **at least once** end-to-end. An un-restored backup does not count as a backup.

### Phase 6 — Adversarial test harness
**Deliverables:** the simulation suite in §17.
**Acceptance:** the suite runs in CI and passes.
**DoD:** every claim in this document has a corresponding passing test or an explicit statement that it is *not* guaranteed.

### Phase 7 — Documentation
**Deliverables:** a user-facing description of each zone, the exact leak assumptions (§12.3), the retroactive-revocation limit (§11.4), the crypto-shredding warning (§12.4), and the recovery procedure if the principal loses a device.
**Acceptance:** a non-implementer can answer "who can read this?" and "what happens if my family member's phone is stolen?" correctly from the document alone.
**DoD:** reviewed by the principal, not only by the harness.

---

## 17. Test and adversary-simulation plan

### 17.1 The primary adversary simulation

Build a harness that:

1. Generates a realistic town/castle/keep deployment against a local PDS (or a mock implementing the relevant XRPC endpoints).
2. Assumes the attacker has downloaded **everything**: the CAR export, the full firehose history, every blob via `listBlobs` + `getBlob`, the DID document, and the Rekor anchors.
3. Reports, in a single summary:
   - plaintext bytes recovered (target: **0** for castle and keep);
   - exact object sizes recovered (target: **0**);
   - **equality classes** — groups of objects an attacker can prove are identical (target: **0**, guaranteed by randomised encryption);
   - **count buckets** recovered (target: bucket granularity only);
   - the timestamp of every operation (target: jittered within the configured window);
   - any record that fails signature verification.
4. Runs against **each** countermeasure individually, so the harness can show which countermeasures change the outcome and which are security theatre.

### 17.2 The gate-chain drill

Assert the full truth table:

| Actor | Town | Castle | Keep |
|---|---|---|---|
| Anonymous scraper with full PDS contents | read | none | none |
| PDS operator, honest | read (as public) | none | none |
| PDS operator, hostile | read + tamper *detectable* | none | none |
| Castle member, compliant | read | read | none |
| Castle member, device compromised | read | read (as granted) | **none** |
| Principal, own device | read/write | read/write | read/write |
| Principal, all other devices offline | read/write | none | **read/write** |
| Holder of 2 of 5 key shares | read | none | none |

### 17.3 Cryptographic negative tests

- 2 of 5 Shamir shares → demonstrate **zero** information (all candidate secrets equally likely), not merely "decryption fails".
- Missing/incorrect AAD → decryption fails (anti-transfer).
- Swapped chunk order, duplicated chunk, truncated stream → all detected.
- Non-low-S signature → **rejected**, per ATProto's requirement.
- Replayed old town entry against a new manifest → rejected (anchor binding).
- Blob whose CID does not match its content → rejected on restore.

### 17.4 Resilience tests

- Delete the referencing record → blob is gone; restore from R-2 succeeds.
- Delete the entire account → restore from R-2 succeeds, all CIDs match, sample decrypts.
- Corrupt one blob in R-2 → detected by CID re-hash; correct copy fetched from R-3.
- PDS unavailable → the principal can still decrypt the keep (the "airplane seat" test).

---

## 18. Risks register

| ID | Risk | Impact | Mitigation |
|---|---|---|---|
| **R1** | **Vendor/service death.** The KBFS public folders shut down 1 Dec 2026; `keybase.pub` in March 2023. Any hosted component of this system can vanish. | Total loss if replicas are not maintained | §13 — three replicas, encrypted backup, tested restores. **The keep and castle are designed to be reconstructible with no vendor at all.** |
| **R2** | **Keep reachable from the castle** if the trust sets overlap | Catastrophic for the keep | §12.2 — disjoint share holders; destroyable castle-side wrap; independence test in §17.2 |
| **R3** | **Retroactive revocation is impossible.** A member who unwrapped a DEK keeps access to that object forever. | Stated limitation, not a bug | Per-object grants; §11.4 documents the limit; users are told before granting |
| **R4** | **Hostile PDS rotates the DID**, forging identity | Town impersonation, handle hijack | §10.4 — anchor the manifest, pin the expected DID/fingerprint, monitor the PLC directory |
| **R5** | **Metadata leakage via size, count, or timing** | Partial plaintext disclosure | §9 — fixed-size chunks, padded counts, jitter, generic MIME; verified by §17.1 |
| **R6** | **Implementation error in the crypto layer** | Total loss of confidentiality | Reuse Saltpack/libsodium rather than hand-rolling; publish test vectors; independent audit of the container and AAD binding before the keep holds real data |
| **R7** | **Harvest-now-decrypt-later** on X25519/Ed25519 | Future decryption of archived data | §6.4 — PQ migration is rewrap-only; plan X25519MLKEM768 and ML-DSA-65 |
| **R8** | **No native ATProto support for any of this** — the spec index lists neither a signing-authority spec nor a spaces spec | Every design choice is application-level and unsupported long-term | §3.3 verification discipline; §15 Phase 0; track upstream proposals; keep the system **portable at the data level** so a future native primitive can replace a custom one without data loss |
| **R9** | **Quota exhaustion** — blob quotas are operator-set and modest | Write failures | §8.3 B3 — spread zones across replicas; monitor usage; alert on quota thresholds |
| **R10** | **Key loss** — principal loses devices, or shares are mislaid | Permanent loss of the keep | §5.3 — 3-of-5 shares on separate offline media; §16 Phase 4 drill; **the single most important operational process in the system** |

---

## 19. References

**ATProto specifications** (verify each still exists and is current before relying on it):
- Spec index: https://atproto.com/specs
- Repository (commits, MST, CAR, operation inversion): https://atproto.com/specs/repository
- Cryptography (curves, low-S, multikey encoding): https://atproto.com/specs/cryptography
- DID (verification methods, `did:plc` / `did:web`): https://atproto.com/specs/did
- Media blobs: https://atproto.com/specs/blob
- Sync / firehose: https://atproto.com/specs/sync
- OAuth (client authorisation to a PDS): https://atproto.com/specs/oauth
- Permissions: https://atproto.com/specs/permission
- Accounts: https://atproto.com/specs/account
- Lexicon: https://atproto.com/specs/lexicon
- XRPC: https://atproto.com/specs/xrpc
- Protocol overview: https://atproto.com/specs/atp
- Test vectors for repo sync: https://github.com/bluesky-social/atproto-interop-tests
- PLC directory: https://web.plc.directory

**Keybase (design reference — client and Saltpack only; the server is not open source):**
- Client: https://github.com/keybase/client (BSD-3-Clause; contains `go/kbfs`, `go/` crypto libraries, `protocol/` Avro definitions)
- Saltpack: https://github.com/keybase/saltpack (BSD-3-Clause; MessagePack, 1 MB chunks)
- KBFS documentation and folder semantics: https://keybase.io/docs/kbfs
- Archived KBFS repository (read-only since Feb 2019): https://github.com/keybase/kbfs
- Identity proofs: https://github.com/keybase/proofs
- Merkle tree: https://github.com/keybase/go-merkle-tree
- Public-folder shutdown announcement (1 Dec 2026): https://www.reddit.com/r/Keybase/comments/1x0atlu/kbfs_public_folders_shutting_down/

**Cryptography standards:**
- HPKE (RFC 9180): https://www.rfc-editor.org/rfc/rfc9180
- XChaCha20-Poly1305 (libsodium): https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305
- X25519 / box sealing (libsodium): https://doc.libsodium.org/key_exchange
- RFC 3161 timestamps: https://www.rfc-editor.org/rfc/rfc3161
- Sigstore Rekor (public transparency log): https://docs.sigstore.dev/

**Foundational:**
- Shamir, "How to Share a Secret" (CACM, 1979): https://dl.acm.org/doi/10.1145/359168.359352
- NIST threshold cryptography project — see https://csrc.nist.gov (in particular the threshold-cryptography project pages; includes the SplitKey two-party scheme)
- Tognazzini, "On Walls and Mouseholes," *Ask Tog* (1999) — the town/castle/keep metaphor; locate via archived copies of asktog.com

**Reference implementations of related patterns** (for design comparison, not dependency):
- HashiCorp Vault root key and seal wrap: see https://developer.hashicorp.com/vault/docs/secrets/keys (Shamir 3-of-5 by default; Enterprise seal wrap layers further encryption inside a FIPS-certified HSM)
- Threshold public-key encryption and re-splittable threshold encryption (Ohata et al.) — academic literature

---

## 20. Open decisions for the human principal

These are **not** for the harness to resolve alone. Each changes the architecture, and the harness MUST receive an answer before the affected phase begins.

| # | Decision | Why it matters | Blocking phase |
|---|---|---|---|
| **D1** | **Is the PDS hostile, or merely untrusted-but-curious?** | Determines whether the castle/keep use full HPKE wrapping to each member (hostile) or a simpler shared group secret (curious). The hostile answer is strongly recommended and is what this document specifies. | Phase 3 |
| **D2** | **Should the keep be legible to the family at all?** If yes, `$K_me` must additionally be wrapped to a family sub-key, and the keep becomes "keep with a family-shared subset" — a materially different design. | Changes §5.2 and §12. | Phase 4 |
| **D3** | **Who else must be able to WRITE to the town** — only the principal, or authorised third parties/agents? | Determines whether delegated signing (§15-Q1) is essential or optional, and whether a town-authority-key hierarchy is needed. | Phase 1 |
| **D4** | **Implementation language?** Go enables direct use of `keybase/client/go/kbfs` and `saltpack`. TypeScript requires implementing Saltpack framing from its spec, or choosing `tck-frame/v1`. | §7.1 and §15-Q4 | Phase 0/2 |
| **D5** | **How many family members, and how many devices each?** | Sets the threshold `n` for Shamir sharing, the wrap fan-out, and the feasibility of per-object grants. | Phase 3 |
| **D6** | **What is the acceptable leak exposure?** The design survives one leak (§12.3). If the principal needs to survive a compromised family member *plus* a hostile PDS simultaneously, the design must change. | Validates or invalidates §12.2's disjointness rule. | Phase 4 |
| **D7** | **Is the town fully public, or should a scoped public tier exist?** The original metaphor's town was "sharply limited"; this design's is fully public. If a scoped tier is wanted, it must be built with encryption, not ACLs, because space reads are all-or-nothing. | Scope of §11 and §9. | Phase 1 |

---

## Appendix A — Glossary

| Term | Meaning |
|---|---|
| **PDS** | Personal Data Server — the ATProto service hosting an account's repo and blobs |
| **Repo** | An ATProto account's signed, content-addressed record store (MST + signed commits) |
| **CAR** | Content Addressable aRchive — the repo export format |
| **MST** | Merkle Search Tree — the repo's key/value structure |
| **Space** | An ATProto access-control boundary (proposal/experimental). Access control only, **not** confidentiality |
| **TAK** | Town Authority Key — offline signing key for town entries (§10.2) |
| **Epoch** | Integer versioning a zone secret; a new epoch = new secret = cheap revocation |
| **DEK** | Data Encryption Key — random per-object symmetric key |
| **HPKE** | Hybrid Public Key Encryption (RFC 9180) — used to wrap DEKs to each recipient's public key |
| **Shamir share** | One of `n` shares of a secret; any `k` reconstruct it, any `k-1` reveal zero bits |
| **AAD** | Additional Authenticated Data — bound into the AEAD, not encrypted; binds ciphertext to context |
| **Low-S** | The canonical form of an ECDSA signature; ATProto **requires** receivers to reject non-low-S signatures |
| **R1 / R2** | Design requirements inherited from the *Ask Tog* metaphor: adjustable porosity; the keep assumes a leak (§1) |
