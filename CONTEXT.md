# Context: keytog

`keytog` is a Rust CLI and library for cryptographic personal data management
and sharing on ATProto, modelled on Tognazzini's **Town / Castle (Ramparts) /
Keep** security architecture and harvesting Keybase's best client-side
cryptographic patterns (Per-User Keys, Per-Team/Zone Keys, Box Auditing, and
chunked authenticated containers).

## Context pointers

- **Adversarial review, protocol findings, corrected key hierarchy, and D1–D10
  principal decisions:** read `plans/RESEARCH-atproto-keybase.md` before
  changing cryptographic designs, record schemas, or scope.
- **Original input specification (v0.1, with known errata):** read
  `plans/SPEC-atproto-town-castle-keep-v0.1.md` when checking original
  requirements (R1, R2, B1–B5, P1–P6).
- **Phased vertical-slice plan and seams under test:** read `plans/ROADMAP.md`,
  `plans/PHASE-0.md`, and `plans/PHASE-1.md` before scaffolding or writing code.

## Status

- Pre-scaffold. No `Cargo.toml`, source tree, tests, or releases yet.
- Research & architecture review completed (2026-11-03, rev 2.0):
  `plans/RESEARCH-atproto-keybase.md` audits both the v0.1 Spec and the prior
  planning pass (`bf7a323`), correcting 14 flaws across the Keep/Castle key
  hierarchy, `hpke 0.15.1` (`XWing` PQ KEM), `badge.blue` attestations, PDS
  MIME-sniffing (`file-type`), Spaces blob isolation, and Keybase server
  feasibility.
- Principal decisions **D1–D10** (`plans/RESEARCH-atproto-keybase.md` §9) carry
  documented defaults and await principal confirmation.

## Non-negotiables

| Area | Rule |
| --- | --- |
| Language | Rust 2024 edition (MSRV 1.87+ for `hpke 0.15.1`). |
| Cryptography | Vetted crates only (`hpke`, `chacha20poly1305`, `vsss-rs`, `p256`/`k256`, `atproto-attestation`). Zero custom primitives or KDFs. |
| Compatibility | Claim a format only after passing known-answer test vectors from the spec or reference implementation. |
| Secrets | Wrap secrets in `zeroize` types; never expose secret bytes in `Debug`, `Display`, logs, error text, argv, or shell history. |
| CLI contract | Machine-readable data on stdout, diagnostics on stderr, documented exit codes, no prompt when stdin is not a TTY. |
| Vendor survival | The PDS is an untrusted ciphertext/record store, never a required custom server or key holder. |

## Ecosystem terms

- **Town / Castle (Ramparts) / Keep**: concentric zones from Tognazzini's *Ask
  Tog* column 031 (*"On Walls and Mouse Holes"*, Nov 1999): public signed
  broadcast (**Town**), family-shared with R1 adjustable porosity (**Castle**),
  and principal-only refuge with R2 strict independence (**Keep**).
- **PUK / PTK / Box Auditor**: Keybase's Per-User Key (`03-puk.md`),
  Per-Team Key (`06-crypto.md`), and Box Auditor (`12-box-auditor.md`) in
  `../book-content/D-docs/03-teams/`, adapted in `keytog` so adding a device is
  $O(1)$, whole-Castle object writes are $O(1)$, and member revocation is
  $O(N)$.
- **`XWing` (`MLKEM768-X25519`)**: hybrid post-quantum HPKE KEM shipped by
  default in `hpke 0.15.1` (`KEM_ID = 0x647a`), used with `ChaCha20Poly1305` to
  protect Keep and Castle envelopes against harvest-now-decrypt-later (A4).
- **`tck-frame/v1`**: `keytog`'s per-blob chunk container (exact 1 MiB
  ciphertext blobs, 24-byte non-magic random nonce prefix that never triggers
  PDS `file-type` MIME sniffing, 86-byte binary AAD bound to `vaultId`).
- **`badge.blue`**: CID-first ECDSA (P-256 / K-256 low-S) record attestation
  spec (`atproto-attestation 0.14.5`), used with a hash-chained `prev`/`seq` log
  for Town authenticity and truncation detection.
- **Spaces**: ATProto permissioned-data alpha (Proposal 0016, PR #5187 branch
  `permissioned-data`). Provides access control (not confidentiality) and
  isolates `space_record_blob` from public `sync.getBlob`/`listBlobs`.

## Shape (Deep Modules & Seams)

1. **`keytog-core` (Seam 1 — Pure Cryptographic & Gate Module):** maps bytes to
   bytes (`tck-frame/v1` seal/open, `XWing` HPKE wrap/unwrap, `PUK`/Keep/Castle
   epoch chains, Shamir 3-of-5 recovery, `badge.blue` + Town hash-chain
   verifier, Adversary Byte Inspector). Zero I/O, zero network, zero terminal.
2. **`keytog-atproto` (Seam 2 — `StorageAdapter` Module):** abstracts repo and
   blob persistence across four adapters: `LocalReplicaAdapter` (offline Keep &
   R-2/R-3 backups), `HostilePdsAdapter` (fault-injecting adversary simulator),
   `PublicPdsAdapter`, and `SpacePdsAdapter`.
3. **`keytog-cli` (Thin CLI Adapter):** parses args, reads inputs, invokes
   `keytog-core` and `StorageAdapter`, and formats output and exit codes.

## Decisions

| Decision | Choice | Why |
| --- | --- | --- |
| Language | Rust | Portable single-binary CLI, strong memory/type safety, mature crypto and ATProto crates. |
| Keybase server replacement | **Rejected** (pending D1 confirmation) | Full Keybase server requires reverse-engineering ~180 undocumented HTTP endpoints and ~505 Avro RPCs (`plans/RESEARCH-atproto-keybase.md` §3); building native ATProto `keytog` achieves the goal directly. |
| Custom `keytog-server` | **Rejected** | Manifests, entries, items, and grants are standard ATProto records; verification is client-side. A required custom server violates the vendor-survival rule. |
| Scope authority | This file & `plans/RESEARCH-atproto-keybase.md` §9 | Agents must not invent commands or wire formats outside settled decisions. |
| Interop evidence | Spec KAT vectors or sibling implementation | Round-tripping against our own code proves consistency, not compatibility. |

## Open questions (Principal Decisions D1–D10)

See `plans/RESEARCH-atproto-keybase.md` §9 for full context and recommended
defaults:

1. **D1 (Scope):** Confirm ATProto-native Town/Castle/Keep app (no legacy
   Keybase server), and whether optional Saltpack v2 CLI file encrypt/decrypt is
   wanted.
2. **D2 (NSID domain):** Which domain do you control for Lexicon NSIDs (default
   placeholder `dev.keytog.*`)?
3. **D3 (Keep R2 independence):** Confirm zero Castle-side wrap of Keep keys.
4. **D4 (PQ KEM):** Confirm `hpke::kem::XWing` (`MLKEM768-X25519`) +
   `ChaCha20Poly1305` as default KEM from Day 1.
5. **D5 (Town TAK curve):** Confirm P-256 low-S with `badge.blue` inline
   attestations.
6. **D6 (`did:plc` rotationKeys):** Confirm removing the PDS from `rotationKeys`
   after account creation so only your offline key(s) control the DID document.
7. **D7 (Castle/Keep repo placement):** Confirm supporting both
   `PublicPdsAdapter` and `SpacePdsAdapter` behind `StorageAdapter`.
8. **D8 (Shamir threshold):** Confirm 3-of-5 Shamir over $GF(2^8)$ (`vsss-rs`)
   for `K_root` -> `XWing` `pk_recovery`.
9. **D9 (Town write delegation):** Principal TAK + 1 online Publisher Key for
   MVP, or multi-agent delegation certs immediately?
10. **D10 (License & MSRV):** Confirm `MIT OR Apache-2.0`, Rust 2024, MSRV 1.87.

## Near-term sequence

1. Principal reviews `plans/RESEARCH-atproto-keybase.md` §9 and confirms or
   overrides D1–D10.
2. Execute `plans/PHASE-0.md` (workspace scaffold + 4 KAT slices at Seam 1).
3. Execute `plans/PHASE-1.md` (`tck-frame/v1` chunk container + Adversary Byte
   Inspector at Seam 1).
