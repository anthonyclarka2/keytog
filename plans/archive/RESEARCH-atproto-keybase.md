# Assessment & Architecture Review: ATProto “Town / Castle / Keep” (`keytog`)

**Date:** 2026-11-03 · **Revision:** 2.1 (errata; supersedes `bf7a323` and Revision 2.0 where listed in the errata)
**Status:** Research, adversarial review of both the v0.1 Spec and the prior model’s plan (`bf7a323`), and revised reference architecture.
**Inputs reviewed:**
1. `plans/archive/SPEC-atproto-town-castle-keep-v0.1.md` (the attached `atproto-town-castle-keep.md`, referred to as **the Spec**).
2. Prior planning commit `bf7a323` (`plans/archive/RESEARCH-atproto-keybase.md`, `plans/archive/ROADMAP.md`, `CONTEXT.md`, referred to as **the Prior Plan**).
3. Local sibling repositories: `../client`, `../saltpack`, `../kbpgp`, `../triplesec`, and `../book-content` (Keybase Book & crypto specs).
4. Upstream ATProto sources (`bluesky-social/atproto` `main` and `permissioned-data` PR #5187, `bluesky-social/proposals` 0016) and Rust crate sources (`rozbb/rust-hpke`, `blacksky-algorithms/rsky`, `ngerakines.me/atproto-crates`, `mikelodder7/vsss-rs`).

---

## Revision 2.1 errata (2026-11-03)

A post-review fix pass checked the claims below against code and sources. The
code, tests, and `CONTEXT.md` follow these corrections.

- **MIME sniffing (§1.8, §2 row 3, §5.2, §7.2, §8 Q4 and Q7, §10 Phase 1 exit).**
  The first-byte sampler is dropped. It fixed the range of byte 0 in every blob,
  which fingerprints the blob (SPEC P4 requires ciphertext indistinguishable from
  random). It also left the MPEG-TS pattern open. Measured without it: about 4.2
  in 10,000 uniform blobs match some `file-type` 22.3.0 signature (2^22 samples,
  300-byte prefixes). The sampler had excluded most of that class, so dropping it
  before an upload check existed raised the rate. Phase 2 therefore has a
  blocking upload gate: use the `mimeType` that `uploadBlob` returns, and re-seal
  with a fresh nonce on any value other than `application/octet-stream`. No blob
  may be uploaded before that gate exists. The "mathematically guaranteeing"
  wording was wrong.
- **MP3 example (§1.8 item 3).** The MP3 example stands. Uniform nonces allow
  offset-0 MP3 and AAC matches, about 2.4 in 10,000 blobs, and the sampler had
  excluded them.
- **MPEG-TS (§1.8, §5.2).** `0x47` at offsets 0 and 188, or at 4 and 196, matches
  about one random blob in 65,536 for each pattern. The sampler never constrained
  offsets 4 or 196.
- **badge.blue key types (§1.6 item 3).** badge.blue §9 lists P-256, P-384, and
  K-256. The Rust reference `atproto-attestation` 0.14.5 rejects P-384 in
  `normalize_signature`. The "P-256 and K-256 only" claim was wrong.
- **Attested-record hashing (§1.6 item 2, §2 row 7).** Records hash under the
  ATProto data model (`datamodel.rs`): `$link` becomes CID tag 42, and floats are
  rejected. The reference crate hashes raw JSON, so its CIDs differ for `$link`
  records. Reproduction values are in `plans/archive/PHASE-0.md`. `$bytes` is decoded (base64,
  padding optional), and `crates/keytog-core/tests/vectors/atproto_record_cids.json`
  pins the record CIDs to `@atproto/lex-cbor` 0.1.7.
- **Shamir recovery (§1.3, D8).** Shares carry k, n, and a set ID. `combine` takes
  exactly k shares and returns an error unless the seed derives `pk_recovery`.
  Before this, mixed or forged shares returned a wrong seed.
- **Dummy chunk flag (§5.2).** `is_dummy_chunk = 0x01` (§5.4 and the code). The
  `chunk_type = 0x00` label in §5.2 was wrong.
- **Sender authentication (§4.2).** Base-mode HPKE authenticates no sender, and
  `hpke 0.15.1` cannot authenticate an X-Wing sender: `OpModeS::Auth` panics.
  Each key-wrap envelope needs a sender signature, checked before unwrap
  (ROADMAP Phase 3 gates).
- **Rollback (SPEC §11).** A signed entry does not stop a hostile PDS from serving
  an older valid version. Castle state needs a signed head with a sequence number,
  and readers reject any head older than the last one they verified.
- **AAD epoch (§5.4).** The AAD carries the epoch of object creation. Rotation
  re-wraps the DEK and leaves the body alone (CONTEXT.md, epoch row).
- **X-Wing revision (§1.5).** `hpke 0.15.1` cites draft-ietf-hpke-pq-03 in
  `xwing.rs`, and draft-ietf-hpke-pq-04 with draft-connolly-cfrg-xwing-kem-10 in
  its README and `kem.rs`. The KAT is pq-03 and comes from the crate's own test
  fixtures. Re-check before any interop claim or `hpke` bump.
- **Record keys (SPEC §8, §9).** SPEC §9 leaves record keys open. Castle and Keep
  per-object records now use random keys (CONTEXT.md). The SPEC §8 `app.tck.entry`
  example uses a TID key, but Town keys are zero-padded `seq` (§6.1).
- **Superseded text.** §2 row 3, §7.2, §8 Q4 and Q7, and §10 Phase 1 exit still
  describe the sampler. Read them under the first bullet.

## 0. Executive Summary & Verdicts

| Question | Verdict | Confidence |
|---|---|---|
| Is the Town / Castle (Ramparts) / Keep model sound on ATProto? | **Yes**, once key hierarchies and record schemas are corrected. | High |
| Did the Prior Plan (`bf7a323`) catch real bugs in the Spec? | **Yes** — it rightly caught the broken `$K_me` wrap under `S_castle`, missing Town deletion detection, public-repo metadata leaks, deterministic nonces, chunk-size arithmetic, and `vaultId` vs. DID binding. | High |
| Did the Prior Plan (`bf7a323`) introduce new flaws of its own? | **Yes — 14 material flaws** (detailed in §1), including a broken replacement Keep key hierarchy (`K_keep_epoch = HKDF(K_root, ...)`), an unscalable $O(M \times N \times D)$ Castle grant model, false “corrections” of Keybase’s device-key and server-half specs, a public commitment leak that weakens Shamir’s information-theoretic guarantee, a `badge.blue` `rkey`-relocation bug, a missed PDS MIME-sniffing failure mode, and an unnecessary `keytog-server` that reintroduces vendor lock-in. The replacement public `pk_recovery` is a computational check, not a zero-bit commitment (§1.3). | High |
| Does ATProto Spaces exist, and how does it handle blobs? | **Yes (Alpha, 2026-08-20, Proposal 0016, PR #5187).** Verified directly from the `permissioned-data` branch of `bluesky-social/atproto`: public `sync.getBlob` and `sync.listBlobs` query `record_blob` only and **reject** space-only blobs (`space_record_blob`), which require `com.atproto.space.getBlob` with a space credential. Blobs are uploaded via `com.atproto.repo.uploadBlob` (default limit **5 MiB**). | High |
| Does `com.atproto.repo.createSignedCommit` exist, or does `importRepo` work for client-signed commits? | **Neither works on a standard PDS.** `createSignedCommit` does not exist. In `importRepo.ts`, `verifyDiff` is called with `did = undefined, signingKey = undefined` (skipping signature verification), rewrites `diff.commit.rev`, emits no firehose `#commit` event, and relies on `activateAccount` calling `resignCommit` with the PDS’s held key. Both Option A and the CAR-import form of Option B in Spec §10.3 fail on a hosted PDS. | High |
| Can we build a full Keybase server in Rust from `../client` and `../book-content`? | **No for a full Keybase server; Yes for a lab KBFS-only server; Unnecessary for `keytog`.** `../book-content` documents the crypto protocols (LKS, KBFS v2, PUK, PTK, CLKR, FTL, Box Auditor), and `../client` defines 155 `.avdl` files (~505 RPC methods) and ~180 HTTP endpoints, but server state machines and DB schemas for the ~180 HTTP endpoints are closed-source. | High |
| Is Rust viable for `keytog`? | **Yes, stronger than the Prior Plan realized.** `hpke 0.15.1` already ships hybrid post-quantum `XWing` (`MLKEM768-X25519`) + `ChaCha20Poly1305` by default; `vsss-rs 6.0.1` provides verifiable secret sharing with `zeroize`; `atproto-client` / `atproto-repo` / `atproto-attestation` `0.14.5` (MIT) and `rsky-space` `0.4.1` (Apache-2.0) exist today. | High |

---

## 1. Audit of the Prior Plan (`bf7a323`) — 14 Flaws Fixed in This Revision

### 1.1 Broken replacement Keep key hierarchy: `K_keep_epoch = HKDF(K_root, "keytog/keep/epoch/" || epoch)`
The Prior Plan (§3.1, §7.2, §7.5) replaced the Spec’s broken castle-side wrap with:
```text
K_root (random 256-bit; never on PDS)
  ├─ Shamir 3-of-5 shares
  └─ K_keep_epoch = HKDF(K_root, "keytog/keep/epoch/" || epoch)
```
**Why this fails:**
- **Case A — Principal devices store `K_root`:** Then a stolen or compromised device can compute `HKDF(K_root, "keytog/keep/epoch/" || next_epoch)` for **every future epoch forever**. Device revocation is impossible without replacing `K_root` and re-issuing all 5 Shamir shares.
- **Case B — Principal devices store only `K_keep_epoch` (not `K_root`):** Then when the principal loses a phone and wants to rotate to `epoch + 1` from their laptop, **the laptop cannot compute `K_keep_{epoch+1}` without reconstructing `K_root` from 3-of-5 offline Shamir shares.** Every epoch rotation requires an offline Shamir ceremony, violating K4 (“airplane seat” / no external dependency).

**The Fix (Keybase PUK chain + Shamir-split `XWing` Recovery Keypair, §7.2):**
- At genesis, `K_root` (32 random bytes) deterministically derives a post-quantum hybrid **Recovery Keypair** `(sk_recovery, pk_recovery)` via `hpke::kem::XWing::derive_keypair(&k_root)` (`MLKEM768-X25519` in `hpke 0.15.1`, where `PrivateKey::OutputSize == U32`).
- `K_root` is split 3-of-5 via Shamir and **immediately zeroized** on the genesis device. Only `pk_recovery` is stored publicly.
- Each Keep epoch `e` generates a **fresh random 256-bit key** `K_keep_e` from the OS CSPRNG on whichever active device performs the rotation (matching Keybase’s Per-User Key seed `s_i` in `../book-content/D-docs/03-teams/03-puk.md`).
- `K_keep_e` is HPKE-wrapped (`XWing` + `ChaCha20Poly1305`) to:
  1. Each active principal device’s public key `pk_device`, and
  2. `pk_recovery` (stored in a `kenvelope` record).
- Additionally, `K_keep_{e-1}` is AEAD-wrapped under `K_keep_e` (a backwards secretbox chain, identical to Keybase’s `newPerUserKeyPrev` in `03-puk.md`).
- **Result:** Any surviving device can revoke a lost device and rotate to a random `K_keep_{e+1}` offline with **zero** Shamir shares. The revoked device knows `K_keep_e` and learns **0 bits** about `K_keep_{e+1}`. Adding a new device requires wrapping only the latest `K_keep_e` (1 wrap) to unlock all historical epochs. Total loss of all devices reconstructs `K_root` -> `sk_recovery` from 3-of-5 Shamir shares, unwraps the latest `K_keep_e`, and walks the chain backward.

### 1.2 Unscalable $O(M \times N \times D)$ Castle grants and an unused `K_ramparts_epoch`
In §3.10, the Prior Plan noted that per-object per-device grants create $O(M \times N \times D)$ records (1.2M grant records for 100k objects × 6 members × 2 devices), yet in §7.2 it still specified:
- `K_ramparts_epoch`: *“used only for the ramparts member directory/epoch marker (not content)”*
- `per-object DEK_j`: *“wrapped directly to each authorized family device”*

**Why this fails:**
1. If `K_ramparts_epoch` does not wrap content DEKs, rotating `K_ramparts_epoch` on member removal does nothing for content!
2. If every Castle object writes $N \times D$ grant records, adding a family member—or an existing family member buying a new phone—requires $O(M)$ new grant records across the entire archive.
3. The Prior Plan missed how Keybase solved this exact problem in `../book-content/D-docs/03-teams/03-puk.md` (Per-User Keys) and `06-crypto.md` (Per-Team Keys).

**The Fix (Member PUKs + Two-Tier Castle Wrapping, §7.2 & §7.4):**
- **Member Per-User Key (`PUK_m`):** Each family member $m$ has a Per-User Keypair `(pk_puk_m, sk_puk_m)` wrapped to their own devices (with backwards chain across PUK generations). When a member adds or replaces a phone, they update **1 envelope** for their own `PUK_m`; zero Castle objects are touched.
- **Whole-Castle objects (default):** Each Castle object $j$ has a fresh random 256-bit `DEK_j`. `DEK_j` is AEAD-wrapped **inline inside the `citem` record** under `K_castle_epoch` ($O(1)$ per object, zero separate `grant` records). `K_castle_epoch` is HPKE-wrapped via `cenvelope` to each active member’s `pk_puk_m` ($N$ records per epoch, independent of device count $D$ and object count $M$).
- **Selective / “Mousehole” grants (R1 adjustable porosity):** When sharing a specific object with a subset of family members (e.g., Tognazzini’s Christmas gifts exclusion) or an external party, `DEK_j` is wrapped via `app.keytog.grant` to only those target recipients’ `pk_puk` (or a named sub-group key).
- **Epoch rotation cost:** Removing a member increments the Castle epoch and writes $N-1$ `cenvelope` records (literally kilobytes, fulfilling Spec R1).

### 1.3 Publishing `H(K_root)` in the public manifest breaks Shamir’s information-theoretic guarantee
In §3.11 and §7.5, the Prior Plan proposed:
> *“add a public commitment to `K_root` (e.g., a hash in the manifest) to validate reconstruction”*

**Why this fails:**
- Spec §2.4, §5.3, and §17.3 require that with $<k$ Shamir shares, **information-theoretically** every 256-bit candidate secret remains equally likely (0 bits learned even with unlimited compute).
- Publishing `SHA-256(K_root)` in the public manifest reduces the candidate space to preimages of that hash, leaking ~256 bits of Shannon information to an unbounded adversary and falsifying §2.4 / §17.3.
- **The Fix:** Do not publish a raw hash of `K_root`. Because `K_root` is the 32-byte seed of the `XWing` (`MLKEM768-X25519`) recovery keypair (`hpke::kem::XWing::derive_keypair(&k_root)`), reconstruction is verified during recovery by checking that the derived encapsulation key equals `pk_recovery` (and unwraps the latest `kenvelope`), while each offline share carries a local CRC32/BCH checksum to catch media bitrot before combining.
- **Residual leak (review 2026-11-04):** `pk_recovery` is public and is a deterministic function of `K_root`. With fewer than `k` shares, the shares *alone* still satisfy the information-theoretic property: every 256-bit candidate remains equally likely. Adding `pk_recovery` lets an unbounded adversary identify the one candidate that derives the published key, so the claim for the full public view is computational, not information-theoretic. Concretely, recovery security is about 128-bit post-quantum against inverting the XWing key derivation; it is not "0 bits even with unlimited compute." The project accepts this tradeoff because the public key is the recovery check that catches a forged or mis-transcribed share before a wrong seed is used. Do not describe `pk_recovery` as a zero-bit commitment.

### 1.4 False “corrections” of Keybase’s device keys, P3SKB, and server key-halves
The Prior Plan did not inspect `../book-content` (`02-local-key-security.md`, `03-kbfs.md`, `03-puk.md`, `06-crypto.md`) and consequently made three false claims in §2 (rows 5–7) and §3.12:
1. **Device keys vs. P3SKB:** The Prior Plan claimed the Spec was wrong to say *“per-device signing + encryption keypairs; secret keys never leave the device,”* citing `key/add` (`P3SKB`). In fact, the Spec was quoting `../book-content/D-docs/08-crypto/03-kbfs.md` §2 verbatim (*“Each user in Keybase keeps two keypairs per device; one keypair for signing, and one pair for encryption. Secret keys never leave the device”*) and `02-local-key-security.md` (*“device keys are never exposed to the server, even in encrypted form”*). `P3SKB` in `key/add` was only for optional legacy server-synced PGP keys (disabled for passphrase-less accounts since client v3.2).
2. **Per-device server halves:** The Prior Plan claimed Keybase *“does not hold a per-device secret half in the way described.”* In fact, both **Local Key Security** (`02-local-key-security.md`: server stores 32-byte per-device mask $s^d_A = k^d_A \oplus \text{Scrypt}(p_A)$) and **classic KBFS** (`03-kbfs.md` §4.1.1: server stores a 32-byte random half $s^{f,0,i}_u$ **per user $u$, per device $i$**, XORed with $s^{f,0}$ to form the client half $t^{f,0,i}_u$) work exactly as the Spec’s §14.2 described!
3. **Missed Keybase mechanisms worth harvesting:** Because the Prior Plan skipped `../book-content`, it missed **Per-User Keys (`03-puk.md`)**, **Per-Team Keys (`06-crypto.md`)**, **Fast Team Loader (`11-ftl.md`)**, and the **Team Box Auditor (`12-box-auditor.md`)**—which prevents a hostile server from hiding a member’s device revocation so admins keep encrypting to a compromised key. `keytog` needs that exact audit check when rotating Castle epochs on an untrusted PDS!

### 1.5 `hpke 0.15.1` already ships hybrid post-quantum `XWing` (`MLKEM768-X25519`) by default
In §2 row 12, §3.7, §6.2, and P6, the Prior Plan claimed:
> *“X25519 is not PQ; ‘zero bits’ is impossible today... RFC 9180 does not standardize hybrid PQ KEMs. A hybrid X25519+ML-KEM envelope is application-level and experimental; design algorithm IDs and test vectors.”*

**What is actually in `hpke 0.15.1` (`rozbb/rust-hpke`):**
- `hpke 0.15.1` enables `default = ["getrandom", "alloc", "x25519", "mlkem", "chacha"]` out of the box.
- It ships `hpke::kem::XWing` (`MLKEM768-X25519` per `draft-ietf-hpke-pq` / `draft-connolly-cfrg-xwing-kem`, `KEM_ID = 0x647a`), `MlKem768P256`, `MlKem768`, and `MlKem1024`, backed by RustCrypto’s `ml-kem 0.3` and `x-wing 0.1`, alongside `hpke::aead::ChaCha20Poly1305` (256-bit key) and official KAT vectors (`feature = "kat"`).
- **Consequence:** `keytog` does **not** need to invent a custom hybrid PQ envelope or wait for a future migration to protect the Keep and Castle against harvest-now-decrypt-later (A4). It can use `hpke::kem::XWing` + `hpke::kdf::HkdfSha256` + `hpke::aead::ChaCha20Poly1305` from Day 1, while keeping classical `X25519HkdfSha256` as an agility enum variant.

### 1.6 Misunderstanding `badge.blue` (`atproto-attestation`) and opening an `rkey`-relocation hole
In §3.2, §3.13, and §7.3, the Prior Plan advised removing `"rkey"` from `app.keytog.entry` (*“remove it and use the actual rkey in the signing input”*) while simultaneously recommending `badge.blue` (`atproto-attestation`) for Town entry signatures.
**Three flaws in that combination:**
1. **`badge.blue` does not bind `rkey` automatically:** Per the `badge.blue` specification (`atproto-attestation`), the content CID is computed over `(record − signatures) ∪ { "$sig": meta_without_cid_sig ∪ { "repository": did } }`. Neither the record nor `$sig` includes the AT-URI’s `rkey` unless you explicitly put `rkey` (or `seq` with rule `rkey == seq`) into the record or `$sig` metadata! Removing `rkey` from the record while using standard `badge.blue` allows a hostile PDS to move a valid signed entry to a different `rkey` undetected on single-record lookups.
2. **Two CIDs on inline-attested records:** `badge.blue` produces a **Content CID** (`signatures[i].cid`, signed by ECDSA) that differs from the **Record CID** (the DAG-CBOR hash of the complete record including `signatures[]`). If `entry.prev` and `manifest.town.head` reference the Record CID, appending a second attestation later mutates the Record CID and invalidates the hash chain. The spec must state whether `prev`/`head` reference the full **Record CID** (simplest; all signatures attached before commit) or the **Content CID**.
3. **`badge.blue` binds `repository` (DID) and requires P-256 or K-256:** Because `$sig.repository` is injected into the content CID, `badge.blue` signatures are bound to the account DID at signing time. If an account re-registers under a new DID, verifiers must read the historical `did` from the manifest epoch to verify older entries. Also, `badge.blue` §9 lists P-256, P-384, and K-256 as supported curves (Ed25519 is not listed). The Rust reference `atproto-attestation` 0.14.5 rejects P-384 in `normalize_signature`, and keytog uses P-256 only.

### 1.7 Recommending `age` STREAM / Saltpack without checking magic bytes, chunk random-access, or Saltpack v2 Signcryption
1. **Magic bytes vs. P4:** `age` files start with ASCII `age-encryption.org/v1\n-> ...` and Saltpack starts with MessagePack `["saltpack", [2, 0], ...]`. Both violate Spec §7.2 P4 (*“ciphertext MUST have no recognisable magic bytes at its start”*).
2. **Stream vs. per-blob content addressing:** Both `age` STREAM and Saltpack put a single header at the start of chunk 0 and concatenate chunks into one stream. In ATProto, each 1 MiB chunk is a separate blob fetched by CID (`getBlob`). A verifier or reader must be able to authenticate each 1 MiB blob independently against `(vaultId, zone, epoch, objectId, chunkIndex, paddedChunkCount)`.
3. **Saltpack v1 vs. v2 Signcryption (`../saltpack/specs/`):** The Prior Plan did not inspect `../saltpack/specs/`. Saltpack v1 is legacy; Saltpack v2 (`saltpack_encryption_v2.md`, `saltpack_signcryption_v2.md`) added **Signcryption mode (`mode = 3`)** specifically because Encryption mode (`mode = 0`) uses repudiable pairwise MACs that are insecure when recipient keys are shared (`saltpack_signcryption_v2.md` lines 6–10 & 48–50). Even so, a minimal purpose-built `tck-frame/v1` per-blob format (with a written spec and KAT vectors) fits ATProto’s per-blob model far better than either `age` or Saltpack.

### 1.8 Missing the PDS MIME-sniffing (`file-type`) trap on random leading bytes
Neither the Spec (§7.2 P4) nor the Prior Plan checked how the reference PDS (`packages/pds/src/actor-store/blob/transactor.ts` on `main` and `permissioned-data`) actually handles `uploadBlob` and `createRecord`:
1. `BlobTransactor.uploadBlobAndGetMetadata` pipes every uploaded blob through `FileTypePassThrough` (using the `file-type` npm package) and sets `mimeType = typeDuplex.fileTypeResult?.mime || fallbackMime`.
2. When `createRecord` / `putRecord` / `applyWrites` is called, `verifyBlob(blob, found)` checks:
   ```ts
   if (blob.mimeType !== found.mimeType) throw new InvalidRequestError(..., 'InvalidMimeType')
   if (blob.size !== found.size) throw new InvalidRequestError(..., 'InvalidSize')
   ```
3. **The trap:** If a ciphertext blob starts with uniformly random bytes (such as a 24-byte random nonce, as recommended in Spec §7.2 P4 and Prior Plan §3.4), `file-type` will periodically match short magic signatures by chance (measured 2026-11-03 over 2^22 uniform 300-byte samples: about 4.2 in 10,000 blobs match some `file-type` signature. MP3 and AAC sync at offset 0 are about 2.4 in 10,000; MZ, BM, AC-3, and other two-byte magics supply most of the rest; MPEG-TS at offsets 0/188 or 4/196 is about 0.3 in 10,000.). When that happens, `uploadBlob` stores `audio/mpeg`, and when the client submits `createRecord` with `mimeType: "application/octet-stream"`, **the PDS rejects the write with `InvalidMimeType`!**
4. **The Fix (revised in Revision 2.1; the sampler was dropped):** nonces are uniform. The storage adapter takes the `mimeType` that `uploadBlob` returns, and if it is not `application/octet-stream` (SPEC P4) it re-seals the chunk with a fresh nonce and uploads again. This is a blocking Phase 2 gate.

### 1.9 Leaving Spaces `getBlob`/`listBlobs` and `blobUploadLimit` “unverified” when PR #5187’s branch (`permissioned-data`) has the answers
The Prior Plan tried to fetch `bluesky-social/atproto/spaces` (404) and left Q2/Q5/Q11 marked “unverified / operator-specific.” Inspecting PR #5187’s actual branch (`permissioned-data`) in `bluesky-social/atproto` establishes the reference behavior:
- **Public `com.atproto.sync.getBlob` (`packages/pds/src/api/com/atproto/sync/getBlob.ts`):** Calls `store.repo.blob.hasRecordsForBlob(cid)`, which queries `record_blob` (public repo records only). A blob referenced only in a Space (`space_record_blob`) returns **`BlobNotFound`** on public `sync.getBlob`!
- **Public `com.atproto.sync.listBlobs` (`actor-store/blob/reader.ts`):** Queries `record_blob` only; space-only blobs are **excluded**.
- **Space blobs (`packages/pds/src/api/com/atproto/space/getBlob.ts`):** Served only via `com.atproto.space.getBlob` (requiring OAuth or `Atproto-Space-Credential` + HTTP Message Signature) after checking `store.space.isBlobInSpace(space, cid)`.
- **Uploading blobs to a Space:** There is no `com.atproto.space.uploadBlob`. Blobs are uploaded via `com.atproto.repo.uploadBlob` into temporary storage (`blob.tempKey != null`) and then associated with a space record via `associateSpaceBlob` when `com.atproto.space.createRecord` / `putRecord` / `applyWrites` runs.
- **Cross-table GC (`deleteBlobsIfUnreferenced` in `actor-store/blob/transactor.ts`):** Checks both `record_blob` and `space_record_blob` before deleting a blob.
- **Default `blobUploadLimit` (`packages/pds/src/config/config.ts` line 41):** `5 * 1024 * 1024` (**5 MiB**), overridable via `PDS_BLOB_UPLOAD_LIMIT`.

### 1.10 Failing to rule out Spec §10.3 Option B’s “CAR export + `importRepo`” path on a standard PDS
The Prior Plan ruled out Option A (`createSignedCommit`) but left Option B ambiguous. Inspecting `packages/pds/src/api/com/atproto/repo/importRepo.ts` and `packages/repo/src/sync/consumer.ts` shows why the Spec’s “local process signs CAR and re-imports via `importRepo`” fails on a standard PDS:
- `importRepo.ts` calls `verifyDiff(currRepo, blockMap, roots[0], undefined, undefined, { ensureLeaves: false })` — passing `undefined` for `did` and `signingKey`, so it **does not verify the client’s commit signature**.
- It then overwrites `diff.commit.rev = TID.nextStr()` without re-signing the commit block, and **emits no firehose `#commit` or `#sync` event** (in the migration flow, `activateAccount` later re-signs the commit using the **PDS’s** held keypair!).
- Therefore, on any unmodified PDS, **the PDS must hold the `#atproto` repo signing key**. Client-held repo signing (Option B) works **only** if you self-host the PDS or modify the PDS.

### 1.11 Misstating `did:plc` `rotationKeys` as “no single PDS control”
In §3.9 and P15, the Prior Plan proposed:
> *“Principal holds an offline rotation key; PDS holds a separate rotation key; no single PDS control.”*

**How `did:plc` actually works:**
- `rotationKeys` in a `did:plc` operation is an ordered priority list of 1–5 keys (`rotationKeys[0]` highest priority), **not** a threshold multi-sig.
- Any single key in `rotationKeys` can unilaterally sign and submit a PLC update! A higher-priority key (`rotationKeys[0]`) has a **72-hour recovery window** to fork over and revert an operation signed by a lower-priority key (`rotationKeys[1]`).
- **The Fix:** After account creation, the principal should sign a PLC operation with `rotationKeys[0]` (held offline) that **removes the PDS’s key from `rotationKeys` entirely** (leaving only the principal’s offline primary and backup rotation keys in `rotationKeys`, while the PDS holds only the `#atproto` repo signing key and `#atproto_kem` key in `verificationMethods`). Then a hostile PDS **cannot** modify the DID document, change `#atproto`, or hijack the handle at all!

### 1.12 Misunderstanding Space Authority key custody vs. Space Host
In §3.8 and §7.4, the Prior Plan said: *“use a dedicated authority DID whose keys you control; do not let the PDS hold the only authority key.”*
- Per Proposal 0016 (`0016-permissioned-data`), the Space Authority’s `#atproto` key must be **online inside the Space Host** (`#atproto_pds` service of the authority DID) because it mints and signs 10-minute `atproto-space-credential+jwt` tokens on every `com.atproto.space.getSpaceCredential` call!
- You cannot keep the Space Authority’s `#atproto` signing key offline.
- Instead, you have two clean options:
  1. **Zero custom infrastructure:** Anchor the Castle Space on the principal’s DID using baseline `com.atproto.memberspace.policy` (`publicRead: false`, `publishMembers: false`), keep `rotationKeys` offline with the principal, and rely on **client-side AEAD + `XWing` HPKE** so that even if the PDS mints a space credential to an attacker, the attacker gets only padded ciphertext.
  2. **Self-hosted Space Host (`rsky-space-host` / `rsky-pds`):** Run the Space Host for the authority DID on infrastructure you control (or use `com.atproto.managedspace.policy` to gate access decisions via `checkUserAccess`), while family members can still host their own Space Repos on any spaces-capable PDS.

### 1.13 Introducing an unnecessary `keytog-server` crate that violates the vendor-survival principle
In §6.3 and Appendix C, the Prior Plan proposed `keytog-server` for *“manifest/head, grants, anchor verification, backup.”*
- Putting manifest/head management, grants, and anchor verification in a custom server violates Constraint C1 and Spec §14.3 (*“the design must survive the loss of every vendor”*) and fails the `codebase-design` **deletion test**.
- Manifests, Town entries, Castle items/envelopes/grants, and Keep items/envelopes are **standard ATProto records** stored in the repository on the PDS (and replicated to R-2/R-3).
- Verification of manifests, hash chains, `badge.blue` attestations, and Rekor/RFC 3161 anchors **must execute inside `keytog-core` on the client**, because any remote server is untrusted.
- The workspace should have **no mandatory `keytog-server`**. An optional `keytog-mirror` command inside `keytog-cli` (run via cron/systemd) handles R-2/R-3 backup sync and PLC monitoring.

### 1.14 Outdated/incomplete Rust crate audit (`vsss-rs`, `atproto-crates`, `chacha20poly1305`)
- The Prior Plan suggested `shamir 2.0.0` (unmaintained since 2020-01-21) and `sharks 0.5.0` (unmaintained since 2021-03-14), missing **`vsss-rs 6.0.1`** (`Apache-2.0 OR MIT`, 2.08M downloads, updated 2026-07-31, `zeroize` + `subtle`, Shamir + Feldman/Pedersen VSS) and **`shamirs 0.7.0`** (updated 2026-04-11).
- The Prior Plan wrote that `atproto-crates`’s license and versions were “not audited here,” failing to notice that `atproto-client 0.14.5`, `atproto-repo 0.14.5`, `atproto-lexicon 0.14.5`, and `atproto-attestation 0.14.5` on crates.io **are** `tangled.org/ngerakines.me/atproto-crates` and are licensed **MIT**.
- `chacha20poly1305` is at **`0.11.0`** (`Apache-2.0 OR MIT`, updated 2026-08-05), and `ml-kem` (`0.3.4`) and `ml-dsa` (`0.1.2`) are published by RustCrypto.

---

## 2. Corrected Fact Table (All Claims Verified 2026-11-03)

| # | Topic | Verified Fact | Primary Source | Architectural Consequence |
|---|---|---|---|---|
| 1 | **ATProto Spaces status** | Shipped as an **alpha on 2026-08-20** (Proposal 0016, `bluesky-social/atproto` PR #5187 branch `permissioned-data`, Docker `ghcr.io/bluesky-social/atproto:pds-spaces-alpha`, Rust `rsky-space 0.4.1`). Still absent from `atproto.com/specs`. Provides **access control, not confidentiality**. | `atproto.com/blog/atproto-spaces-alpha`; `proposals/0016-permissioned-data` | Use Spaces as optional defence-in-depth to hide record/blob metadata from public scrapers (A1); never rely on it for confidentiality against A2/A3. |
| 2 | **Spaces blob isolation & upload** | In the `permissioned-data` reference PDS, public `sync.getBlob` and `sync.listBlobs` query `record_blob` only and **do not serve or list** space-only blobs (`space_record_blob`). Space blobs are uploaded via `com.atproto.repo.uploadBlob` (default limit **5 MiB**) and fetched via `com.atproto.space.getBlob`. | `bluesky-social/atproto` (`permissioned-data` branch): `sync/getBlob.ts`, `space/getBlob.ts`, `blob/transactor.ts` | Space blobs are hidden from unauthenticated public `getBlob`/`listBlobs` on compliant PDSes. Still encrypt every blob so PDS/app compromise learns 0 plaintext bits. |
| 3 | **PDS MIME sniffing (`file-type`)** | `uploadBlob` pipes bytes through `FileTypePassThrough` (`file-type`) and overrides `mimeType` if magic bytes match; `createRecord` then calls `verifyBlob` and throws `InvalidMimeType` if the record’s `mimeType` differs from the stored `mimeType`, or `InvalidSize` if `size` differs. | `bluesky-social/atproto`: `packages/pds/src/actor-store/blob/transactor.ts` lines 76–106, 503–518 | Do not constrain nonce bytes: a first-byte sampler fingerprints every blob. Set `blob.size` to the exact ciphertext byte length (`1,048,576`), use the `mimeType` that `uploadBlob` returns, and re-seal with a fresh nonce when it is not `application/octet-stream` (Phase 2 blocking gate). Uniform blobs match some signature about 4.2 in 10,000, so upload-time checking is the only sound guarantee. |
| 4 | **Pre-signed commits & `importRepo`** | `createSignedCommit` does not exist. `importRepo` skips signature verification (`verifyDiff(..., undefined, undefined)`), overwrites `rev`, emits no firehose `#commit`, and relies on `activateAccount` re-signing with the PDS’s held key. | `packages/pds/src/api/com/atproto/repo/importRepo.ts`; `packages/repo/src/sync/consumer.ts` | On any hosted PDS, only **Option C** (PDS holds `#atproto` key; Town relies on TAK attestations + hash-chained head + anchor) works. Option B requires self-hosting/modifying the PDS. |
| 5 | **DID mutability & `did:plc` `rotationKeys`** | DIDs are immutable across PDS migration (`atproto.com/specs/account`). In `did:plc`, `rotationKeys` is an ordered priority list (1–5 keys) with a 72-hour recovery window for higher-priority keys—**not** multi-sig. | `atproto.com/specs/account`; `atproto.com/specs/did`; `web.plc.directory` | After account creation, remove the PDS from `rotationKeys` so only the principal’s offline keys can update the `did:plc` document. Bind payload AAD to a stable `vaultId` so even re-registration under a new DID never requires payload re-encryption. |
| 6 | **Post-quantum HPKE in Rust** | `hpke 0.15.1` enables `XWing` (`MLKEM768-X25519`, `KEM_ID = 0x647a`, 32-byte private key seed, 1216-byte public key, 1120-byte encapped key) and `ChaCha20Poly1305` (256-bit key) by default. | `crates.io/crates/hpke` (`0.15.1`); `rozbb/rust-hpke` `src/kem/xwing.rs` | Use `hpke::kem::XWing` + `HkdfSha256` + `ChaCha20Poly1305` from Day 1 for both Keep and Castle envelopes. Resolves the Spec’s A4 quantum contradiction cleanly. |
| 7 | **`badge.blue` attestations** | `atproto-attestation 0.14.5` (MIT) signs the 36-byte binary `content_cid` of `(record − signatures) ∪ { "$sig": meta ∪ { "repository": did } }` using P-256 or K-256 low-S ECDSA. It does **not** inject `rkey` unless added to the record or `$sig` metadata. | `badge.blue`; `atproto-attestation 0.14.5` (`ngerakines.me/atproto-crates`) | Include `rkey` (or `seq` with invariant `rkey == seq`) and `prev` in the record so entries cannot be relocated or truncated. Use P-256 or K-256 for TAK. |
| 8 | **Keybase device keys, LKS, KBFS, PUK, PTK** | Per-device Ed25519/Curve25519 secret keys **never leave the device** (protected by LKS server-side XOR mask $s^d_A$). `P3SKB` (`key/add`) is only for legacy PGP keys. Classic KBFS used per-device server halves $s^{f,0,i}_u$; modern KBFS uses **PUKs** (`03-puk.md`), **PTKs** (`06-crypto.md`), and **Box Auditor** (`12-box-auditor.md`). | `../book-content/D-docs/08-crypto/02-local-key-security.md`, `03-kbfs.md`; `03-teams/03-puk.md`, `06-crypto.md`, `12-box-auditor.md` | Adopt Keybase’s **PUK + PTK + Box Auditor** architecture (without server-held XOR halves) to get $O(1)$ per-object wrapping, $O(N)$ member revocation, and $O(1)$ device addition. |
| 9 | **Saltpack v1/v2 & Rust support** | `../saltpack/specs/` defines v2 Encryption (`mode = 0`, repudiable pairwise MACs) and v2 Signcryption (`mode = 3`, Curve25519/symmetric recipients + Ed25519 sender sig). No maintained Rust crate exists on crates.io, and Saltpack headers have recognizable magic bytes (`"saltpack"`). | `../saltpack/specs/saltpack_encryption_v2.md`, `saltpack_signcryption_v2.md`; crates.io | Define `tck-frame/v1` for per-blob chunk encryption (no magic bytes, per-chunk random-access verification, `XChaCha20-Poly1305`). Add Saltpack v2 import/export only if CLI interop with existing `keybase` messages is desired. |
| 10 | **Tognazzini’s 1999 column** | *“On Walls and Mouse Holes: Security and privacy,”* Ask Tog, Nov 1999 (`asktog.com/columns/031WallsAndMouseholes.html`, column **031**, not 059) defines four concentric boundaries: **Castle Keep** (owner alone), **Ramparts** (family/friends), **Town Wall** (trusted businesses), **Beyond the Town Wall** (outside world). | `asktog.com/columns/031WallsAndMouseholes.html` | Keep the user-facing names **Town / Castle / Keep** if preferred, and document the explicit mapping to Tognazzini’s four boundaries (plus how a scoped “Guild/Town-Business” tier is just another encrypted Castle-style sub-zone). |

---

## 3. Can We Create a Keybase Server Component from Client Code & Docs?

### 3.1 Clarifying “Server Component”
In the Keybase architecture (`../client` and `../book-content`), there are two very different things people call “the server”:
1. **The local background daemon (`keybase service` + `kbfsd`):** Runs on the user’s machine, holds unlocked device keys in memory, mounts `/keybase` via FUSE/Dokan, and exposes local framed-msgpack-rpc over a Unix domain socket / named pipe to the `keybase` CLI and GUI. **This code is 100% open source in `../client/go/service` and `../client/go/kbfs`.**
2. **The remote Keybase servers hosted by Keybase/Zoom (`github.com/keybase/server`):** Closed-source (GitHub 404; issue `#24105` open since 2020-05-07; issue `#6374` open since 2017-03-27).

### 3.2 What the Remote Server Surface Actually Looks Like
From `../client/go/` and `../client/protocol/avdl/`, the open client talks to five distinct remote backend services:

| Remote Service | Transport & Wire Format | Scope in `../client` & `../book-content` | Feasibility of Clean-Room Rust Reimplementation |
|---|---|---|---|
| **1. Core HTTP API (`api-1.core.keybaseapi.com`)** | HTTPS REST (`/_/api/1.0/...`), JSON responses wrapped in `status`, NIST / session tokens (`X-Keybase-Session`, `X-CSRF-Token`) | **~180 `Endpoint:` strings** across `go/libkb`, `go/teams`, `go/chat`, `go/ephemeral`, etc. Public `../book-content/api/` documents **only 13 v1.0 endpoints** (`signup`, `getsalt`, `login`, `user/lookup`, `pgp_keys.asc`, `key/add`, `key/fetch`, `session/killall`, `sig/next_seqno`, `sig/post`, `sig/post_auth`, `merkle/root`, `merkle/block`). | **Low (12–24+ person-months).** Every request/response schema, error code (`SC*` in `constants.go`), sigchain link validator, team CLKR scheduler, and blind merkle tree builder would have to be reverse-engineered from Go client call sites. |
| **2. Global & Blind Merkle Trees** | Served via `merkle/root`, `merkle/path`, `merkle/block`, `key/special` | Verified by `go/libkb/merkle_client.go` against pinned `MerkleProdKIDs` (overridable via `keys.merkle` in `config.json`) and skip-sequences (`computeLogPatternMerkleSkips`). Includes main tree, KBFS public/private/team trees, and blind team tree. | **Medium (2–3 person-months)** if scoped only to user/team sigchains, because `go-merkle-tree` and `merkle_client.go` specify verification exactly. |
| **3. KBFS Block Server (`bserver`)** | TLS + `go-framed-msgpack-rpc`, Avro protocol `keybase1.block` (`protocol/avdl/keybase1/block.avdl`) | **18 RPC methods** (`getSessionChallenge`, `authenticateSession`, `putBlock`, `putBlockAgain`, `getBlock`, `getBlockSizes`, `addReference`, `delReference`, `archiveReference`, `delReferenceWithCount`, `archiveReferenceWithCount`, `getReferenceCount`, `getUserQuotaInfo`, `getTeamQuotaInfo`, `blockPing`, etc.). Full local disk/memory reference implementations exist in `go/kbfs/libkbfs/bserver_disk.go` and `bserver_memory.go`! | **High (3–5 weeks in Rust).** The interface is small (18 methods), self-contained, content-addressed, and has a working reference implementation in `bserver_disk.go`. |
| **4. KBFS Metadata & Key Server (`mdserver`)** | TLS + `go-framed-msgpack-rpc`, Avro protocol `keybase1.metadata` (`protocol/avdl/keybase1/metadata.avdl`) | **28 RPC methods** (`getChallenge`, `authenticate`, `putMetadata`, `getMetadata`, `getMetadataByTimestamp`, `registerForUpdates`, `pruneBranch`, `putKeys`, `getKey`, `deleteKey`, `truncateLock`, `truncateUnlock`, `getFolderHandle`, `getFoldersForRekey`, `lock`, `releaseLock`, `startImplicitTeamMigration`, `getKeyBundles`, `getMerkleRoot*`, `findNextMD`, etc.). Local disk/memory implementations exist in `mdserver_disk.go`, `mdserver_memory.go`, and `mdserver_tlf_storage.go`! | **Medium-High (2–3 person-months in Rust).** `mdserver_disk.go` and `mdserver_tlf_storage.go` give complete local semantics, though multi-user ACLs depend on user/team lookups (KBPKI). |
| **5. Gregor Push / Notification Server (`gregord`)** | TLS + `go-framed-msgpack-rpc`, `gregor1` (`protocol/avdl/gregor1/`) | State-sync and push notification bus used for chat, badge counts, CLKR prompts, and reachability checks. | **Low-Medium.** Tightly coupled to chat and team state machines. |

### 3.3 Verdict on Building a Keybase Server vs. Building “Keybase on ATProto”
1. **Do not build a drop-in server for the legacy Go Keybase client.** Even though `bserver` and `mdserver` have local reference implementations in `go/kbfs/libkbfs/`, the Go `keybase` daemon cannot boot a user or resolve a TLF without `merkle/*`, `user/lookup`, `sig/*`, `team/*`, LKS, and Gregor. Reimplementing ~180 undocumented HTTP endpoints to keep a legacy Go/Electron client alive does not put data on ATProto.
2. **Instead, harvest Keybase’s best cryptographic mechanisms (`03-puk.md`, `06-crypto.md`, `03-kbfs.md`, `12-box-auditor.md`) directly into a native Rust ATProto application (`keytog`):**
   - ATProto **DID + PLC + DID Document + Repo MST** replaces Keybase’s UID + Sigchain + Global Merkle Tree.
   - ATProto **PDS (`com.atproto.repo.*` / `com.atproto.sync.*` / `com.atproto.space.*`)** replaces Keybase’s `mdserver` and `bserver`.
   - `keytog` (in Rust) provides the **client-side cryptographic engine, CLI, local cache/mount, and backup/verification tools**—requiring **zero custom server** to run against any standard PDS!

---

## 4. Corrected Reference Architecture for `keytog` (Town / Castle / Keep on ATProto)

### 4.1 Mapping Tognazzini’s “On Walls and Mouse Holes” (1999) to `keytog`

In *Ask Tog* column 031 (`https://www.asktog.com/columns/031WallsAndMouseholes.html`, Nov 1999), Bruce Tognazzini defines four concentric zones and two core laws (**adjustable porosity** for walls, and **plugging mouseholes** because a single leak in a lifetime can destroy a person):

| Ask Tog (1999) | `keytog` Zone | Access Semantics | ATProto Substrate | Cryptographic Enforcement |
|---|---|---|---|---|
| **Beyond the Town Wall** (Outside world) | 🏘️ **Town** (`zone = "town"`) | Public read; principal (or TAK-delegated agent) write | Public ATProto broadcast repo (`com.atproto.repo.*`) | Plaintext payload; **hash-chained entries** (`seq`, `prev`) + **TAK signature (`badge.blue`)** + **manifest head** + **periodic external anchor**. |
| **The Town Wall** (Sharply limited connection to businesses, employers, healthcare) | 🏛️ **Scoped Grant / Guild** (optional sub-zone of Castle) | Selective read per counterparty or sub-group; revocable mousehole | Public repo (encrypted) or dedicated Space (`skey = "<guild>"`) | Per-object `DEK` (or sub-zone epoch key) wrapped via `XWing` HPKE to the counterparty’s `PUK` (`app.keytog.grant`). |
| **The Ramparts** (Home/Castle grounds shared with family & close friends) | 🏰 **Castle** (`zone = "castle"`, alias `ramparts`) | Family read/write with **R1 adjustable porosity** (e.g., hiding Christmas gifts from Oct–Dec) | Space repo (`com.atproto.space.*`, preferred to hide metadata from A1) or Public repo (encrypted) | Each member has a **Member `PUK_m`**. Whole-Castle objects wrap `DEK_j` inline under `K_castle_epoch` ($O(1)$); mousehole objects wrap `DEK_j` to selected `PUK_m`s. |
| **The Castle Keep** (Owner’s private refuge; “airplane seat in Nairobi” access) | 🏯 **Keep** (`zone = "keep"`) | Principal’s devices only (**R2 strict independence** from Castle) | Personal Space repo (`personalspace`) or Public repo (encrypted) + local offline replica (R-3) | Independent `K_keep_epoch` chain wrapped to **principal’s devices** + **`pk_recovery`** (`XWing` hybrid PQ KEM). Recovery key seed `K_root` is split **3-of-5 via Shamir** and zeroized. |

### 4.2 Corrected Key Hierarchy (Fixing Spec §5 & Prior Plan §7.2)

```text
═══════════════════════════════════════════════════════════════════════════════
1. TOWN AUTHORITY HIERARCHY (Public Authenticity & Non-Truncation, Zone: "town")
═══════════════════════════════════════════════════════════════════════════════
  Town Authority Key (TAK): P-256 or K-256 keypair, OFFLINE
    ├─ Pinned at client enrollment + published in anchored `manifest` + optional `did:web`
    ├─ Signs `manifest` updates and (optionally) short-lived Publisher Delegation Certs
    └─ Online Publisher Key (optional, P-256/K-256): signs daily `entry` attestations
         └─ Every `entry` has `{ vaultId, seq, prev, rkey, payload, signatures[] }`
         └─ `manifest.town` commits to `{ head: <latest entry CID>, seq: N }`

═══════════════════════════════════════════════════════════════════════════════
2. CASTLE / RAMPARTS HIERARCHY (Family Sharing & R1 Porosity, Zone: "castle")
═══════════════════════════════════════════════════════════════════════════════
  Each Family Member m has:
    ├─ Per-Device Keypairs (d = 1..D): XWing (MLKEM768-X25519) + P-256 signing
    └─ Member Per-User Key (PUK_{m,g}) at generation g:
         ├─ XWing keypair (pk_puk_{m,g}, sk_puk_{m,g}) + P-256 signing keypair
         ├─ sk_puk_{m,g} is HPKE-wrapped to each active device d of member m
         └─ sk_puk_{m,g-1} is AEAD-wrapped under sk_puk_{m,g} (Keybase PUK chain)
              (Adding a phone = 1 wrap to PUK_{m,g}; 0 Castle objects touched!)

  Castle Epoch Key (K_castle_e): random 256-bit symmetric key at Castle epoch e
    ├─ HPKE-wrapped (XWing) to each active member's current pk_puk_{m,g} -> `cenvelope`
    ├─ K_castle_{e-1} optionally AEAD-wrapped under K_castle_e for historical reads
    └─ Wraps per-object DEK_j (random 256-bit) INLINE inside `citem.wrappedDek` (O(1)!)
         └─ (For R1 selective "mousehole" items: `citem.wrappedDek = null`, and
             `DEK_j` is HPKE-wrapped via `grant` records only to chosen `pk_puk`s)

═══════════════════════════════════════════════════════════════════════════════
3. KEEP HIERARCHY (Personal Refuge & R2 Disjointness, Zone: "keep")
   *** ZERO cryptographic link to K_castle_e or any family PUK ***
═══════════════════════════════════════════════════════════════════════════════
  Genesis Root Seed (K_root): random 256-bit seed, NEVER stored on any device or PDS
    ├─ Split 3-of-5 via Shamir (GF(2^8)) -> 5 offline shares (with local CRC/BCH)
    │    (Share holders MUST be disjoint from Castle members, or held offline by principal)
    └─ Deterministically derives Recovery Keypair:
         (sk_recovery, pk_recovery) = XWing::derive_keypair(K_root)
         sk_recovery & K_root are ZEROIZED immediately after genesis.
         pk_recovery (1216 bytes) is stored in the Keep manifest.

  Keep Epoch Key (K_keep_e): independent random 256-bit key at Keep epoch e
    ├─ Generated fresh by CSPRNG on any active principal device during init/rotation
    ├─ HPKE-wrapped (XWing) to each active principal device's pk_device -> `kenvelope`
    ├─ HPKE-wrapped (XWing) to `pk_recovery` -> `kenvelope` (for 3-of-5 disaster recovery)
    ├─ Wraps previous epoch key `K_keep_{e-1}` via XChaCha20-Poly1305 (backwards chain)
    ├─ Derives `K_keep_index_e = HKDF-SHA256(K_keep_e, vaultId, "keytog/v1/keep-index")`
    │    └─ Encrypts the Keep catalog/index (true filenames, tags, CIDs, sizes)
    └─ Wraps per-object `DEK_i` (random 256-bit) inline in `kitem.wrappedDek`
```

**Why this key hierarchy is strictly superior to both the Spec and the Prior Plan:**
1. **True R2 Independence:** Knowing `K_castle_e` and every family member’s `PUK_m` yields no practical advantage in learning `K_keep_e`; `K_root` stays protected to the XWing security level. The only public function of `K_root` is `pk_recovery`, which is a computational check, not a zero-bit commitment.
2. **Zero-Shamir Online Device Revocation:** If the principal loses a laptop, their phone generates a fresh random `K_keep_{e+1}`, wraps `K_keep_e` under `K_keep_{e+1}`, and wraps `K_keep_{e+1}` to the phone’s key and `pk_recovery`. No Shamir shares are gathered; the lost laptop cannot read future Keep objects (`e + 1`).
3. **Post-Quantum by Default (A4):** Every asymmetric wrap (`PUK`, `cenvelope`, `kenvelope`, `pk_recovery`, `grant`) uses `hpke::kem::XWing` (`MLKEM768-X25519`) + `ChaCha20Poly1305` (256-bit key), achieving ~128-bit post-quantum security against harvest-now-decrypt-later adversaries on the PDS from Day 1.
4. **Share-Set Security Is Information-Theoretic; Recovery Is Computational:** Fewer than 3 Shamir shares *alone* reveal **0 bits** of information about `K_root`: no public `SHA-256(K_root)` hash is published. Because `pk_recovery` is public and deterministic in `K_root`, the full public view lets an unbounded adversary test candidates; recovery security is therefore about 128-bit PQ against XWing inversion, not 0 bits with unlimited compute. This distinction is deliberate and is recorded in `CONTEXT.md` D8.
5. **$O(1)$ Object Writes & $O(N)$ Revocations:** Writing a whole-Castle object writes **1 record** (`citem` with inline `wrappedDek` and `blobs[]`). Adding a family device writes **1 record** (`PUK` envelope). Revoking a family member writes **$N - 1$ records** (`cenvelope` for the new epoch).

### 4.3 How the “Town → Castle → Keep” Gate Chain Works Without Nesting Keys
The Spec (§5.2) tried to express *“to gain access to the keep, you must first pass the town gate, then the castle gate”* by wrapping `$K_me` under `S_castle`, which broke R2.
The right way to model concentric gates without coupling their secret keys is **Cryptographic Bootstrapping & Verification Order**:
1. **Outer Gate (Town Gate — Authenticity & Root of Trust):** Before a client opens *any* Castle or Keep record, it must verify the **Town Manifest** (`vaultId`, pinned TAK signature, hash-chain continuity, and active principal/member `PUK` directory). If the Town Gate fails verification, the client halts before touching Castle or Keep ciphertexts.
2. **Middle Gate (Castle Gate — Shared Context & Box Audit):** Authenticated family members pass into the Castle (`K_castle_e` via `PUK_m`), where shared family records and the **Box Auditor** run (verifying that no member device revocations have been suppressed by the PDS).
3. **Inner Gate (Keep Gate — Principal-Only Bastion):** Verified against the principal’s own device key (or 3-of-5 recovery key `pk_recovery`), completely unreachable from `K_castle_e`. Even if the Castle is overrun (all family devices and the PDS compromised), the Keep’s walls hold.

---

## 5. Container Framing (`tck-frame/v1`), Chunking, AAD, and Anti-MIME-Sniffing

### 5.1 Why `tck-frame/v1` Over Raw Saltpack or `age`
As shown in §1.7, both `age` and Saltpack start with recognizable plaintext headers (`age-encryption.org/v1` / `"saltpack"`) that violate Spec §7.2 P4, and both are single-stream formats rather than independently verifiable 1 MiB content-addressed blobs.

Instead, `tck-frame/v1` makes **every blob** an independently authenticated **exactly 1,048,576-byte (1 MiB) ciphertext chunk**:

```text
┌────────────────────────────────────────────────────────────────────────────┐
│ Blob Chunk i (Total size on PDS = EXACTLY 1,048,576 bytes = 1 MiB)         │
├──────────────────────┬─────────────────────────────────────┬───────────────┤
│ Nonce (24 bytes)     │ AEAD Ciphertext (1,048,536 bytes)   │ Tag (16 bytes)│
│ bytes 0..24          │ bytes 24..1048560                   │ 1048560..576  │
└──────────────────────┴─────────────────────────────────────┴───────────────┘
```

### 5.2 Exact Byte Layout & Anti-MIME-Sniffing Rule
1. **Nonce (`24 bytes`, offset `0..24`):** Uniform OS CSPRNG output (`getrandom`) for each chunk write. Revision 2.1 dropped the first-byte sampler that this section originally specified (see the errata). Entropy stays at 192 bits.
   - No nonce rule prevents PDS sniffing. The blob's MIME type is checked at upload (see §1.8 item 4 as revised).
2. **Plaintext inside Chunk `0` (`1,048,536 bytes`):**
   - Bytes `0..24` of Chunk `0` plaintext is the **Encrypted Object Header**:
     - `magic`: `b"TCK1"` (`4 bytes`, inside the encrypted payload so never visible on the wire!)
     - `true_plaintext_len`: `u64` big-endian (`8 bytes`)
     - `true_chunk_count`: `u32` big-endian (`4 bytes`, `>= 1`)
     - `padded_chunk_count`: `u32` big-endian (`4 bytes`, bucketed count)
     - `flags`: `u32` big-endian (`4 bytes`, reserved = `0`)
   - Bytes `24..1048536` of Chunk `0` plaintext carry up to `1,048,512 bytes` of payload data (padded with CSPRNG bytes if `true_plaintext_len < 1,048,512`).
3. **Plaintext inside Chunk `i > 0` (`1,048,536 bytes`):**
   - For `1 <= i < true_chunk_count`: carries up to `1,048,536 bytes` of payload data (final true chunk padded with CSPRNG bytes to `1,048,536`).
   - For dummy padding chunks (`true_chunk_count <= i < padded_chunk_count`): `1,048,536` CSPRNG bytes, encrypted under the **same `DEK`** with `is_dummy_chunk = 0x01` in the AAD (§5.4; the earlier `chunk_type = 0x00` label was wrong) so dummy chunks are indistinguishable on the wire and still authenticated by `DEK`.

### 5.3 Bucket Padding: What Is Hidden and What Is Not
“Next power of two” does **not** reveal the exact chunk count at every boundary. If the observed padded count is $N > 2$, the true count lies in $(N/2, N]$, so an observed `4` is compatible with a true count of `3` or `4`. The exact count is encrypted in chunk 0; the bucket reveals only a range. The singleton buckets are `1` and `2`: an observed `1` means true `1`, and an observed `2` means true `2` (because true `1` maps to bucket `1`).
- **Rule:** Buckets $B = [1, 2, 4, 8, 16, 32, 64]$. Chunk `0` has a 24-byte encrypted header, so any object up to `1,048,512` bytes fits in `1` chunk. Pad to the smallest bucket $b \in B$ such that $b \ge \text{true\_chunk\_count}$.
- **Goal:** hide the exact plaintext byte length and the exact true chunk count. The bucket itself is public: `padded_chunk_count` appears in the AAD and the blob count is visible. The design does not hide that an object is in the `1`- or `2`-chunk singleton bucket.
- **Not implemented:** an optional randomized $+1$ bucket jump (`50%` probability). It would smear boundary observations probabilistically but is not a strict guarantee and is not part of `tck-frame/v1`.
- The per-blob adversary inspector cannot test object-level bucket inference; `container::tests::bucket_padding_uses_powers_of_two` pins the mapping, and the range property above is the claim to test if bucket inference is added to the threat model.

### 5.4 Canonical Binary AAD (Fixing Spec §6.2 Delimiter & DID-Portability Bugs)
Instead of fragile string concatenation without length prefixes, construct AAD as a fixed-layout binary structure (`90 bytes` fixed; the field widths below sum to 90, not the earlier 86):

```text
aad = "tck/v1/chunk-aad"       (16 bytes ASCII)
   || vault_id                 (16 bytes UUID/random)
   || zone_id                  (1 byte: 0x01 = Castle, 0x02 = Keep, 0x03 = Guild)
   || epoch                    (8 bytes u64 big-endian)
   || object_id                (16 bytes UUID v4)
   || chunk_index              (4 bytes u32 big-endian, 0..padded_chunk_count-1)
   || padded_chunk_count       (4 bytes u32 big-endian)
   || is_dummy_chunk           (1 byte: 0x00 = real chunk, 0x01 = dummy padding chunk)
   || nonce                    (24 bytes: binds nonce explicitly into AAD)
```
- **Why this works:**
  1. Zero delimiter ambiguity: every field is fixed-width.
  2. Portable across DID changes, handle changes, PDS migrations, and S3/local backups because it binds `vault_id` rather than `accountDID` or `atURI`.
  3. Non-transferable across zones, epochs, objects, or chunk positions; truncating or swapping chunks or changing `padded_chunk_count` fails AEAD verification immediately.
- **Record-locator limitation (review 2026-11-04):** the AAD binds `object_id`, not the AT-URI or `rkey`. This is deliberate: the portability choice allows a record to move between repos and keeps the AAD independent of the account DID. The cost is that a hostile PDS can move an intact Castle/Keep record to another `rkey` and it still decrypts. That is a replay/relocation attack, not a confidentiality break. Clients must treat `rkey` as an opaque locator and the decrypted `object_id` as identity; detecting relocation needs a record-layer authenticated `rkey` mapping or a future `tck-frame` version. The original SPEC §3.7 binding is explicitly narrowed here, not silently claimed as satisfied.

### 5.5 Grouping Chunks in a Single Record (`blobs[]` Array)
In Spec §8.2, `app.tck.citem` had `"chunk": 0` and a single `"blob"`, requiring 8 separate ATProto records for an 8-chunk object.
- **Fix:** Replace `"chunk"` and `"blob"` in `citem` and `kitem` with an ordered array `"blobs": [ <blobRef_0>, ..., <blobRef_{k-1}> ]` (up to 64 chunks = 64 MiB per record; larger objects chain via an optional `nextPartCid` inside the encrypted header).
- All chunks of an object are uploaded first (`uploadBlob`) and then referenced **atomically in a single `createRecord` call**, satisfying Spec Rule B1 without multi-record race conditions.

---

## 6. Town Authenticity, `badge.blue`, and Anti-Truncation

### 6.1 Fixing the Town Deletion / Truncation & `rkey`-Relocation Flaws
A hostile PDS (A3) holds the `#atproto` repo signing key and can delete records, reorder `rkey`s, or serve a stale snapshot. To make every such action cryptographically detectable:

1. **Hash-Chained Town Entries (`<ns>.entry`):**
   ```json
   {
     "$type": "org.example.keytog.entry",
     "vaultId": "0192f03a-7c8b-7000-8000-112233445566",
     "zone": "town",
     "rkey": "000000000042",
     "seq": 42,
     "prev": "bafyreihda...",
     "payload": {
       "$type": "org.example.keytog.note",
       "text": "public town content"
     },
     "createdAt": "2026-11-03T12:00:00.000Z",
     "signatures": [
       {
         "$type": "org.example.keytog.inlineSignature",
         "key": "did:key:zDnaembg...",
         "issuedAt": "2026-11-03T12:00:00.000Z",
         "cid": "bafyreicontent...",
         "signature": { "$bytes": "<base64 64-byte low-S ECDSA r||s>" }
       }
     ]
   }
   ```
2. **Invariants enforced by the Verifier (`keytog verify`):**
   - `rkey` inside the record **must equal** the AT-URI’s `rkey` (and is zero-padded decimal `seq`, e.g., `"000000000042"`, so MST lexicographic order equals chronological `seq` order!). Because `rkey` is a top-level field of the record, `badge.blue`’s `content_cid` covers it, preventing `rkey` relocation.
   - `seq` starts at `1` (`prev = null`) and increments by `1` with no gaps.
   - `prev` is the **ATProto Record CID** (`CIDv1(dag-cbor, sha256(DAG-CBOR(entry_with_signatures)))`) of entry `seq - 1`. (All TAK/publisher signatures on entry `seq - 1` are attached before publishing, so its Record CID is immutable.)
   - Each entry in `signatures[]` is verified per the `badge.blue` (`atproto-attestation`) specification against the TAK (or a TAK-delegated online publisher key whose delegation cert is in the manifest).
   - `manifest.town` contains `{ "head": "<Record CID of latest entry>", "seq": 42 }` and is signed by the TAK.
   - **Result:** Deleting *any* entry `1..42`, modifying any payload or `rkey`, or truncating the repo below `manifest.town.seq` fails verification immediately.

3. **Freshness & Periodic Anchoring (Preventing Whole-Repo Rollback):**
   - To prevent a hostile PDS from serving an older `(manifest_k, entries_1..k)` pair, the manifest’s Record CID and `seq` are anchored periodically (on manifest changes and scheduled checkpoints, not on every social post) to:
     1. A **witness repository** on a second independent PDS (or `did:web` endpoint controlled by the principal), and/or
     2. **Sigstore Rekor** / an **RFC 3161 Timestamp Authority**.

---

## 7. Deep Module & Seam Design (`codebase-design` + `tdd`)

Per the `codebase-design` and `tdd` skills, we avoid premature crate sprawl and design **deep modules** with small interfaces at real seams—where at least two concrete adapters exist—and test exclusively through those seams.

### 7.1 Workspace Layout (Lean, No Unnecessary `keytog-server`)

```text
keytog/
  Cargo.toml                 # workspace root (Rust 2024, MSRV 1.90+ for atproto-* 0.14.5)
  crates/
    keytog-core/             # Deep Module 1: pure crypto, containers, gates, verifiers
    keytog-atproto/          # Deep Module 2: StorageAdapter trait + PDS/Space/Local/Hostile adapters
    keytog-cli/              # Thin CLI adapter (`keytog` binary)
```
*(Why 3 crates instead of the Prior Plan’s 6? `keytog-lexicon` types belong in `keytog-core`/`keytog-atproto`; `keytog-backup` is simply `sync_replica(source: &impl StorageAdapter, dest: &mut impl StorageAdapter)` across Seam 2; and `keytog-server` failed the deletion test.)*

### 7.2 Seam 1 — `keytog-core` (Pure Cryptographic & Gate Interface)
- **What it hides (Deep Implementation):** `XWing` (`MLKEM768-X25519`) HPKE key encapsulation, `XChaCha20-Poly1305` chunk sealing/opening, uniform 24-byte nonces with upload-time MIME re-sealing, bucket padding and dummy chunk generation, binary AAD construction, `PUK` / `K_keep_e` / `K_castle_e` backwards key-chain derivation, Shamir 3-of-5 splitting/combining (`vsss-rs`), `badge.blue` content-CID computation and low-S ECDSA verification, and Town hash-chain verification.
- **Interface (`keytog-core` public surface):**
  - Pure functions and value types; **zero I/O, zero network, zero filesystem, zero global clock/RNG**. Public functions draw nonces and ephemeral keys from OS entropy; crate-private `*_with_rng` helpers accept `&mut impl CryptoRng` for deterministic tests only.
  - Secret keys wrapped in `zeroize::Zeroizing` / `secrecy::SecretBox` with redacted `Debug`.
- **What testing at Seam 1 catches:** Every cryptographic KAT (RFC 9180 / `XWing`, `XChaCha20-Poly1305`, Shamir 2-of-5 candidate consistency and share-format vector, `badge.blue` CID determinism, low-S enforcement), chunk reorder/truncation/AAD mismatch, deterministic-fixture `file-type` magic absence, and the full §17.2 Gate-Chain Truth Table (proving Castle keys cannot open Keep ciphertexts). MIME privacy on OS-entropy blobs is a Phase 2 upload gate.
- **What Seam 1 misses:** HTTP/XRPC wire serialization, PDS blob lifecycle (`uploadBlob` -> `createRecord`), and CAR/STAR archive parsing (caught at Seam 2).

### 7.3 Seam 2 — `StorageAdapter` (Repository & Blob Storage Seam in `keytog-atproto`)
- **Why this is a real seam:** Four concrete adapters implement `StorageAdapter`:
  1. **`PublicPdsAdapter`:** Talks to an ATProto PDS via `com.atproto.repo.*` and `com.atproto.sync.*` (CAR export/import, `uploadBlob`, `getBlob`, `listBlobs`).
  2. **`SpacePdsAdapter`:** Talks to an ATProto Spaces host via `com.atproto.space.*` (STAR-lite export/import, `Atproto-Space-Credential` + RFC 9421 HTTP Message Signatures, `#atproto_kem` ECDH MAC verification, `space.getBlob` / `listBlobs`) + `repo.uploadBlob`.
  3. **`LocalReplicaAdapter`:** Reads and writes records (CAR / STAR-lite) and content-addressed blobs on a local directory or S3-compatible bucket (R-2 / R-3 backup, restore, and **“airplane seat” offline Keep access**).
  4. **`HostilePdsAdapter` (Adversarial Fault-Injection Wrapper):** Wraps any `StorageAdapter` in tests to simulate Adversary A1/A2/A3: records every byte exposed to the scraper, injects flipped payload bytes, strips TAK signatures and re-signs commits with a forged PDS key, deletes or truncates Town entries, swaps manifests, relocates `rkey`s, corrupts blob bytes against their CID, and runs `file-type` MIME sniffing.
- **Leverage:** Because backup/restore, verification, and Keep/Castle reads/writes all program against `StorageAdapter`, **`backup` and `restore` are the exact same function** copying between `PublicPdsAdapter`/`SpacePdsAdapter` and `LocalReplicaAdapter`, and “airplane seat” offline Keep decryption simply points the reader at `LocalReplicaAdapter`!

---

## 8. Phase 0 Verification Log (Updated with Primary-Source Answers)

| ID | Question | Verified Answer (2026-11-03) | Source | Status |
|---|---|---|---|---|
| **Q1** | Does the target PDS expose a pre-signed commit path (`createSignedCommit`)? | **No.** Neither `createSignedCommit` nor client-signed `importRepo` works on a standard PDS (`importRepo.ts` skips sig verification, rewrites `rev`, and emits no firehose `#commit`). Hosted PDS = **Option C**; self-hosted/modified PDS = **Option B**. | `bluesky-social/atproto`: `lexicons/com/atproto/repo/*`, `importRepo.ts`, `consumer.ts` | **Closed (Option C on hosted PDS; Option B if self-hosted)** |
| **Q2** | Current status of ATProto Spaces & blob restriction? | **Alpha live 2026-08-20** (Proposal 0016, PR #5187 `permissioned-data`). Reference PDS **does** restrict space-only blobs from public `sync.getBlob` and `sync.listBlobs` (queries `record_blob` vs. `space_record_blob`). Access control only, not confidentiality. | `atproto.com/blog/atproto-spaces-alpha`; `proposals/0016-permissioned-data`; `permissioned-data` branch `sync/getBlob.ts` & `space/getBlob.ts` | **Closed for reference PDS; verify on target operator** |
| **Q3** | How do AAD bindings survive DID change without payload re-encryption? | Migration preserves the DID (`atproto.com/specs/account`). Re-registration changes the DID. Bind chunk AAD to an immutable 16-byte **`vaultId`** (not `accountDID`/`atURI`), and bind the current DID in the signed manifest. | `atproto.com/specs/account`; §5.4 above | **Closed (use `vaultId` in AAD)** |
| **Q4** | Saltpack framing vs. `tck-frame/v1`? | Use **`tck-frame/v1`** (fixed 1 MiB blobs, uniform 24-byte nonce prefix, `XChaCha20-Poly1305`, 90-byte binary AAD). Saltpack and `age` have magic headers and single-stream framing unsuitable for per-blob CIDs. | `../saltpack/specs/`; `age-encryption.org/v1`; §5 above | **Closed (`tck-frame/v1` for blobs; optional Saltpack v2 CLI subcommand later)** |
| **Q5** | Per-blob size limits and account quotas? | Reference PDS default `blobUploadLimit` is **5 MiB** (`5 * 1024 * 1024` in `packages/pds/src/config/config.ts` line 41), queried dynamically via `com.atproto.server.describeServer`. 1 MiB (`1,048,576` B) chunks fit with $5\times$ margin. | `packages/pds/src/config/config.ts`; `describeServer.json` | **Closed for reference PDS (5 MiB); check target host `describeServer`** |
| **Q6** | Existing Rust ATProto / encryption implementations? | `atproto-client` / `atproto-repo` / `atproto-lexicon` / `atproto-attestation` `0.14.5` (MIT, `ngerakines.me/atproto-crates`), `rsky-space 0.4.1` & `rsky-pds` (Apache-2.0, `blacksky-algorithms/rsky`), `hpke 0.15.1` (MIT/Apache-2.0, ships `XWing` PQ KEM), `vsss-rs 6.0.1` (Apache-2.0/MIT). | crates.io; GitHub; Tangled | **Closed** |
| **Q7** | Blob GC window and MIME sniffing? | Spec mandates $\ge 1$ hour grace window for temporary blobs (`tempKey != null`). Reference PDS runs `file-type` on upload and enforces `verifyBlob` (`InvalidMimeType` / `InvalidSize`) on record creation. | `atproto.com/specs/blob`; `actor-store/blob/transactor.ts` | **Closed (upload immediately before record creation; use the returned `mimeType` and re-seal with a fresh nonce on mismatch; do not sample nonce bytes)** |

---

## 9. Decisions & Questions for the Principal (With Safe Defaults)

**Status: all ten decisions confirmed 2026-11-03 using the recommended defaults.**
D6 is flagged as a security warning in `README.md` and `CONTEXT.md`; D10's MSRV
is corrected to 1.90 for `atproto-attestation` / `atproto-dasl` 0.14.5. D2
remains the `dev.keytog.*` placeholder until Phase 2.

You do not need to answer these before reading; each question carries a **recommended default** used in `plans/archive/ROADMAP.md` and `plans/archive/PHASE-0.md` / `plans/archive/PHASE-1.md`. Override any default when ready.

### 9.1 Blocking Architecture Decisions (Confirmed 2026-11-03)

| ID | Question for Principal | Recommended Default | Impact if Changed |
|---|---|---|---|
| **D1** | **Scope of `keytog`:** Build the **ATProto-native Town/Castle/Keep CLI & library** (with no legacy Keybase server), and optionally add a standalone `keytog saltpack` subcommand only if you want local Saltpack file compatibility? | **Confirmed: ATProto-native Town/Castle/Keep app** (`tck-frame/v1` + `XWing` HPKE); no legacy Keybase server; Saltpack deferred. | Building a Keybase server would divert 12–24 months into legacy RPC reverse-engineering. |
| **D2** | **NSID Namespace:** Which domain do you control for the Lexicon NSIDs (replacing placeholder `app.tck.*`)? | **Confirmed: placeholder `dev.keytog.*`** (parameterized in config so substituting your reverse-DNS domain is a one-line constant change). | Lexicon `$type` strings are baked into Town signatures and record paths; settle the real domain before publishing production Town records. |
| **D3** | **Keep Independence (R2):** Confirm that the Keep has **zero** Castle-side key wrap (the Keep’s `K_keep_e` is wrapped only to your own devices and `pk_recovery`, and never to `K_castle_e`)? | **Strict R2 independence.** Do not add a “family emergency recovery” tier that wraps the Keep key under Castle keys; that destroys R2. A 1-of-5 Shamir share alone has the information-theoretic share property, but with the public `pk_recovery` recovery is a computational search, so do not describe a single share as a zero-bit recovery tier. | Wrapping Keep keys under Castle keys destroys R2 (as proved in §1.1 / §3.1). The public `pk_recovery` changes the recovery claim from information-theoretic to computational. |
| **D4** | **Post-Quantum KEM from Day 1:** Use `hpke::kem::XWing` (`MLKEM768-X25519` hybrid PQ KEM in `hpke 0.15.1`) as the default KEM for Keep and Castle envelopes? | **Yes (`XWing` + `ChaCha20Poly1305` default).** Public keys are 1,216 bytes and ciphertexts are 1,120 bytes (easily fitting in JSON/CBOR records), giving immediate A4 protection. | Using classical `X25519` reduces envelope size to 32 bytes but leaves archivedPDS data vulnerable to harvest-now-decrypt-later until rewrapped. |
| **D5** | **Town Signing Curve & Format:** Use **P-256 (or K-256) with `badge.blue` inline attestations (`atproto-attestation`)** for the Town Authority Key (TAK), rather than Ed25519? | **P-256 with low-S (`badge.blue` inline signature).** Works with hardware enclaves (Secure Enclave / TPM / YubiKey / WebCrypto) AND interoperates with the ATProto attestation ecosystem. | Ed25519 is simpler in pure software but is not a supported ATProto or `badge.blue` curve. |
| **D6** | **`did:plc` Rotation Key Custody:** After creating the ATProto account, should `keytog` remove the PDS’s key from `did:plc` `rotationKeys` so only your offline key(s) can update the DID document? | **Confirmed: yes.** Hold `rotationKeys[0..1]` offline; remove the PDS from `rotationKeys`. Flag this as a security warning in `README.md` and `CONTEXT.md`. | If the PDS remains in `rotationKeys`, it can hijack the DID/handle unless detected and reverted within 72 hours. |
| **D7** | **Castle & Keep Repository Placement (Public Repo vs. Spaces Alpha):** Should Castle and Keep support **both** encrypted records in a standard public repo (works on every PDS today, leaks record count/timing to A1) **and** ATProto Spaces repos (hides record count/blobs from A1 on Spaces-capable PDSes)? | **Support both behind `StorageAdapter`** (`PublicPdsAdapter` in Phase 2–4; `SpacePdsAdapter` as an adapter option). | Spaces is still alpha (`permissioned-data` branch); supporting `PublicPdsAdapter` + `LocalReplicaAdapter` ensures `keytog` works on production PDSes today and offline. |
| **D8** | **Shamir Threshold & Share Custody (`K_root`):** Is **3-of-5** over $GF(2^8)$ (via `vsss-rs`, encoding shares as human-transcribable words/hex with checksums, held on offline media / non-Castle trustees) the right recovery threshold? | **3-of-5**, with `K_root` deriving the public `XWing` `(sk_recovery, pk_recovery)` and immediately zeroized. Shares alone retain the information-theoretic property; because `pk_recovery` is public, overall recovery is computational (~128-bit PQ), not information-theoretic. | Threshold `(k, n)` is configurable at `keytog init` (`2 <= k <= n <= 10`). |
| **D9** | **Town Write Delegation:** Will only you write to the Town initially (via an online Publisher Key delegated by your offline TAK), or do third-party agents need scoped Town write certs in MVP? | **Principal’s TAK + 1 TAK-signed online Publisher Key** (with expiration and scope in the manifest). | Multi-agent delegation uses the exact same TAK-signed delegation cert structure and can be extended to $K$ agents without schema changes. |
| **D10** | **Project License & MSRV:** Dual **MIT OR Apache-2.0**, Rust **2024 edition** (MSRV **1.90**, required by `atproto-attestation` / `atproto-dasl` 0.14.5)? | **Confirmed: `MIT OR Apache-2.0`, Rust 2024, MSRV 1.90.** `hpke 0.15.1` needs 1.87, but the ATProto 0.14.5 crates need 1.90. | None unless an older compiler must be supported. |

---

## 10. Revised Phased Implementation Plan (Vertical TDD Slices)

Unlike the Spec and the Prior Plan—which deferred the adversarial test harness to “Phase 6” (horizontal slicing)—every phase below builds its **positive and adversarial tests first at Seam 1 (`keytog-core`) and Seam 2 (`StorageAdapter` + `HostilePdsAdapter`)**. Details for the initial phases live in `plans/archive/ROADMAP.md`, `plans/archive/PHASE-0.md`, and `plans/archive/PHASE-1.md`.

| Phase | Vertical Slice | Primary Seam | Exit Criterion (Checkable & Exhaustive) |
|---|---|---|---|
| **Phase 0** | **Scaffold & KAT Harness** (`keytog-core` skeleton, `XWing` HPKE, `XChaCha20-Poly1305`, `vsss-rs` Shamir, `badge.blue` CID/low-S KATs) | Seam 1 | `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` pass; KAT vectors for RFC 9180/`XWing`, `XChaCha20-Poly1305`, share-alone 2-of-5 candidate consistency, and low-S ECDSA pass. |
| **Phase 1** | **Encrypted Container (`tck-frame/v1`) & Anti-Metadata Engine** (1 MiB chunker, uniform nonces, bucket padding, binary AAD, multi-chunk tampering/truncation tests) | Seam 1 | Adversary inspector on `tck-frame/v1` outputs reports **0** plaintext bytes, **0** exact sizes, **0** equality classes across identical plaintexts, and **0** declared non-generic MIME labels; deterministic fixtures report **0** `file-type` magic matches; bit-flips, chunk swaps, truncations, and AAD mismatches are rejected. MIME privacy on OS-entropy blobs is the Phase 2 upload/reseal gate, not a Phase 1 assertion. |
| **Phase 2** | **Storage Seam & The Town Gate** (`StorageAdapter`, `LocalReplicaAdapter`, `HostilePdsAdapter`, `PublicPdsAdapter`; Town `manifest` + hash-chained `entry` + TAK `badge.blue` signing + verifier + anchor) | Seam 1 & Seam 2 | Verifier accepts valid Town export and rejects all 6 `HostilePdsAdapter` attacks: (a) flipped payload byte, (b) PDS-forged entry without TAK sig, (c) swapped manifest, (d) deleted middle entry, (e) truncated head (`seq < anchored seq`), (f) relocated `rkey`. |
| **Phase 3** | **The Castle / Ramparts Gate** (Member `PUK` chain, `K_castle_epoch` `cenvelope`, inline `citem` DEK wrap, selective `grant` mouseholes, epoch rotation, Box/Epoch Auditor) | Seam 1 & Seam 2 | Revoking a member costs $N-1$ `cenvelope` records (<10 KiB); compromised member device cannot decrypt future epochs or ungranted mouseholes; Box Auditor detects PDS serving a stale member `PUK`. |
| **Phase 4** | **The Keep Gate & Shamir Disaster Recovery** (Genesis `K_root` -> `XWing` `pk_recovery` + 3-of-5 Shamir split + zeroization; independent `K_keep_e` chain; encrypted Keep index; offline “airplane seat” access; crypto-shredding) | Seam 1 & Seam 2 | Full §17.2 Gate-Chain Truth Table passes: Castle member + hostile PDS combined learn **0 bits** of Keep plaintext and key material (session timing remains visible and is an accepted leak); principal reads/writes Keep via `LocalReplicaAdapter` with PDS & Castle offline; 3-of-5 shares recover all Keep epochs; fewer than 3 shares *alone* leak 0 bits, while the public `pk_recovery` makes recovery security computational (~128-bit PQ). |
| **Phase 5** | **Multi-Replica Resilience (`R-1 / R-2 / R-3`), Spaces Adapter & CLI** (`SpacePdsAdapter`, CAR/STAR + paginated blob sync, scheduled restore drill, `keytog` CLI commands & exit-code contract) | Seam 2 & CLI | End-to-end restore drill from `LocalReplicaAdapter` (R-2/R-3) into a clean `PublicPdsAdapter` / `SpacePdsAdapter` account verifies every record CID and blob CID and decrypts random sample to matching plaintext hashes; all CLI commands enforce non-TTY / stdout / stderr / zeroize rules. |
