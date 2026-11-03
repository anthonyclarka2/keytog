# Roadmap: `keytog` (ATProto Town / Castle / Keep)

**Status:** Active. Principal decisions D1–D10 confirmed 2026-11-03. Phase 0
(scaffold + KAT harness) and Phase 1 (`tck-frame/v1` + adversary inspector) are
complete. Phase 2 is next and starts with the blocking upload gate. Post-review
fixes (2026-11-03) are recorded in `plans/RESEARCH-atproto-keybase.md` Revision
2.1 and in each phase file. D2 remains the `dev.keytog.*` placeholder until
Phase 2.
**Architecture & Evidence:** `plans/RESEARCH-atproto-keybase.md`.
**Original Input Spec:** `plans/SPEC-atproto-town-castle-keep-v0.1.md`.

## Seams Under Test (`codebase-design` & `tdd`)

Every phase writes failing tests first at one of two seams before writing implementation code:

1. **Seam 1 — `keytog-core` (Pure Cryptographic & Gate Interface):**
   - **Catches:** KAT mismatches (`XWing` HPKE, `XChaCha20-Poly1305`, Shamir 2-of-5 zero-bit property, `badge.blue` CID and low-S ECDSA), `tck-frame/v1` framing/padding/AAD bugs, `file-type` magic-prefix collisions, Town hash-chain/truncation/relocation attacks, Castle `PUK`/epoch rotation and Box Audit failures, and Keep/Castle key-isolation (R2) violations.
   - **Misses:** HTTP/XRPC transport, PDS SQLite/blobstore lifecycle, and CLI argument/stdio handling.
2. **Seam 2 — `StorageAdapter` (`keytog-atproto`):**
   - **Adapters:** `LocalReplicaAdapter` (CAR/STAR + local/S3 blobs), `HostilePdsAdapter` (fault-injecting wrapper for A1/A2/A3 simulation), `PublicPdsAdapter` (`com.atproto.repo.*` / `sync.*`), `SpacePdsAdapter` (`com.atproto.space.*`).
   - **Catches:** Blob upload-then-record ordering (Rule B1), MIME/size verification mismatches (`InvalidMimeType` / `InvalidSize`), missing-blob backups, CAR/STAR verification failures, and hostile-PDS record deletion/truncation/replay.
   - **Misses:** Interactive terminal formatting (tested via CLI integration tests).

## Phases

| Phase | Plan File | Summary | Completion Criterion |
|---|---|---|---|
| **Phase 0** | `plans/PHASE-0.md` | Workspace scaffold & cryptographic KAT harness (`hpke` `XWing`, `chacha20poly1305`, `vsss-rs`, `atproto-attestation` low-S & CID). | `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` pass on all 4 KAT suites; zero secrets in `Debug`. |
| **Phase 1** | `plans/PHASE-1.md` | `tck-frame/v1` 1 MiB chunk container, uniform 24-byte nonces, bucket padding, 90-byte binary AAD, and adversary byte inspector (incl. MPEG-TS sync). | Adversary inspector reports 0 plaintext bytes, 0 exact sizes, 0 equality classes on full 1 MiB blobs; `dump_blobs` through `file-type` reports no matches except the BDAV positive control; all tamper/reorder/truncation tests pass. |
| **Phase 2** | *(Next)* | `StorageAdapter` (`LocalReplicaAdapter`, `HostilePdsAdapter`, `PublicPdsAdapter`) + blocking upload gate (use the `mimeType` that `uploadBlob` returns; re-seal on mismatch; measured sniff rate about 4.2 in 10,000 uniform blobs) + Town `manifest`, hash-chained `entry`, TAK `badge.blue` signing, periodic anchor, and verifier. | Verifier passes valid Town repo and rejects all 6 `HostilePdsAdapter` mutations (byte flip, PDS-forged commit without TAK, swapped manifest, deleted middle entry, truncated head, relocated `rkey`); a BDAV-positive blob causes exactly one re-seal and the record write then succeeds; attested records and Record CIDs hash under the ATProto data model (`datamodel.rs`, pinned to `@atproto/lex-cbor` by `tests/vectors/atproto_record_cids.json`). |
| **Phase 3** | *(After Phase 2)* | Castle / Ramparts gate: Member `PUK` chain, `K_castle_epoch` `cenvelope`, inline `citem` DEK wrap, selective `grant` mouseholes, revocation, and Box/Epoch Auditor. | Member revocation writes $N-1$ `cenvelope` records (<10 KiB); compromised member device fails to open future epochs or ungranted mouseholes; Box Auditor catches stale-`PUK` injection. |
| **Phase 4** | *(After Phase 3)* | Keep gate: Genesis `K_root` -> `XWing` `pk_recovery` + 3-of-5 Shamir split + zeroization; independent `K_keep_e` chain; encrypted Keep index; offline `LocalReplicaAdapter` access; crypto-shredding. | Full §17.2 Gate-Chain Truth Table passes; Castle + hostile PDS learn 0 bits of Keep; offline Keep read/write works without PDS; 3-of-5 shares recover all Keep epochs, and recovery fails unless the seed matches `pk_recovery`; 2-of-5 shares leak 0 bits. |
| **Phase 5** | *(After Phase 4)* | Multi-replica sync (`R-1 / R-2 / R-3`), `SpacePdsAdapter`, end-to-end restore drill, and `keytog` CLI commands with exit-code contract. | Full account deletion + restore drill from `LocalReplicaAdapter` reproduces all record/blob CIDs and decrypts sample to matching hashes; CLI passes non-TTY/stdout/stderr/zeroize tests. |

## Gates added by the 2026-11-03 review

Each gate must pass before the phase it names is complete. They come from the
review in `plans/RESEARCH-atproto-keybase.md` Revision 2.1 and from SPEC §9
(metadata hygiene).

### Phase 2 gates

- **Manifest contents (SPEC §9):** the public Town manifest never enumerates
  Castle or Keep objects, and never states their count or size.
- **Plaintext media (SPEC §9):** any plaintext media written to the Town has its
  EXIF and location metadata removed first.
- **Upload timing (SPEC §9):** upload times are jittered. Logical timestamps go
  inside the encrypted header, never in public records.

### Phase 3 gates

- **Sender authentication:** every key-wrap envelope carries a signature by the
  sending device key, and the signature is verified before `open_key` runs.
  `hpke 0.15.1` has no authenticated mode for X-Wing: it panics on
  `OpModeS::Auth`, and `xwing_panics_on_authenticated_encapsulation` pins that.
  HPKE alone never authenticates a sender.
- **Freshness:** Castle membership and epoch state live in a signed head that
  holds the epoch, a sequence number, and the hash of the previous head. A
  reader accepts a head only if it is not older than the newest head it has
  already verified. Without this, a hostile PDS can roll back a revocation.
- **Epoch semantics:** an object's AAD epoch is its creation epoch. Rotation
  re-wraps the object DEK under the new epoch key and never re-encrypts the body
  (CONTEXT.md, epoch row).
- **Write cadence (SPEC §9):** a session writes a fixed number of chunks,
  including no-op rewrites under fresh nonces.
- **Write timing (SPEC §9):** Castle upload times are jittered. Logical timestamps
  go inside the encrypted header, never in public records. This is the Phase 2
  upload-timing rule, applied to Castle.
- **Record keys (SPEC §9, decided 2026-11-03):** Castle per-object records use
  random keys, not TIDs (CONTEXT.md). The generator takes 16 bytes from the OS
  CSPRNG and encodes them as 26 lowercase base32 characters. Known-answer tests
  fix the encoding (16 zero bytes give 26 lowercase `a` characters), and a
  syntax test checks the ATProto record-key rule. Each Castle record lexicon
  declares `key: "any"`. A test rejects any Castle write that leaves `rkey`
  unset. No Castle record carries a plaintext `createdAt`. Commit `rev` and the
  firehose `time` stay visible, so the write-cadence gate still applies.

### Phase 4 gates

- **Record keys (SPEC §9, decided 2026-11-03):** Keep per-object records follow
  the Castle rule (CONTEXT.md). Keys are 16 bytes from the OS CSPRNG, encoded as
  26 lowercase base32 characters (16 zero bytes give 26 lowercase `a`
  characters), and each Keep record lexicon declares `key: "any"`. A test rejects
  any Keep write that leaves `rkey` unset. No Keep record carries a plaintext
  `createdAt`. The Phase 4 criterion that Castle and a hostile PDS learn 0 bits of
  Keep rules out TID keys, which would give the PDS each object's creation time.
  The generator is shared with Castle and lands once, in Phase 3.
- **Write cadence (SPEC §9):** a Keep session writes a fixed number of chunks,
  including no-op rewrites under fresh nonces. This is the Keep counterpart of
  the Phase 3 gate.
- **Write timing (SPEC §9):** Keep upload times are jittered. Logical timestamps
  go inside the encrypted header, never in public records. This is the Phase 2
  upload-timing rule, applied to Keep.
