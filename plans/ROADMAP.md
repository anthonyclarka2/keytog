# Roadmap: `keytog` (ATProto Town / Castle / Keep)

**Status:** Active. Principal decisions D1–D10 confirmed 2026-11-03. Phase 0
complete (workspace scaffold + KAT harness). Phase 1 runs as two parallel
tracks; see `plans/PHASE-1-SPLIT.md`. D2 remains the `dev.keytog.*` placeholder
until Phase 2.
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
| **Phase 1** | `plans/PHASE-1.md` | `tck-frame/v1` 1 MiB chunk container, non-magic nonce rejection sampler, bucket padding, 86-byte binary AAD, and adversary byte inspector. | Adversary inspector reports 0 plaintext bytes, 0 exact sizes, 0 equality classes, 0 magic-byte matches across 10,000 nonces; all tamper/reorder/truncation tests pass. |
| **Phase 2** | *(After Phase 1)* | `StorageAdapter` (`LocalReplicaAdapter`, `HostilePdsAdapter`, `PublicPdsAdapter`) + Town `manifest`, hash-chained `entry`, TAK `badge.blue` signing, periodic anchor, and verifier. | Verifier passes valid Town repo and rejects all 6 `HostilePdsAdapter` mutations (byte flip, PDS-forged commit without TAK, swapped manifest, deleted middle entry, truncated head, relocated `rkey`). |
| **Phase 3** | *(After Phase 2)* | Castle / Ramparts gate: Member `PUK` chain, `K_castle_epoch` `cenvelope`, inline `citem` DEK wrap, selective `grant` mouseholes, revocation, and Box/Epoch Auditor. | Member revocation writes $N-1$ `cenvelope` records (<10 KiB); compromised member device fails to open future epochs or ungranted mouseholes; Box Auditor catches stale-`PUK` injection. |
| **Phase 4** | *(After Phase 3)* | Keep gate: Genesis `K_root` -> `XWing` `pk_recovery` + 3-of-5 Shamir split + zeroization; independent `K_keep_e` chain; encrypted Keep index; offline `LocalReplicaAdapter` access; crypto-shredding. | Full §17.2 Gate-Chain Truth Table passes; Castle + hostile PDS learn 0 bits of Keep; offline Keep read/write works without PDS; 3-of-5 shares recover all Keep epochs; 2-of-5 shares leak 0 bits. |
| **Phase 5** | *(After Phase 4)* | Multi-replica sync (`R-1 / R-2 / R-3`), `SpacePdsAdapter`, end-to-end restore drill, and `keytog` CLI commands with exit-code contract. | Full account deletion + restore drill from `LocalReplicaAdapter` reproduces all record/blob CIDs and decrypts sample to matching hashes; CLI passes non-TTY/stdout/stderr/zeroize tests. |
