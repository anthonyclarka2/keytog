# Phase 0: Workspace Scaffold & Cryptographic Known-Answer Harness

**Status:** Ready once principal confirms or accepts defaults for D1, D4, D5, D8, D10 in `plans/RESEARCH-atproto-keybase.md` §9.
**Seam under test:** Seam 1 (`keytog-core` public cryptographic primitive wrappers and zeroizing key types).

## Goal

Scaffold the Rust 2024 workspace (`crates/keytog-core`, `crates/keytog-atproto`, `crates/keytog-cli`) and prove via Known-Answer Tests (KATs) and property tests that every underlying cryptographic primitive (`hpke` `XWing`, `chacha20poly1305` `XChaCha20Poly1305`, `vsss-rs` Shamir over $GF(2^8)$, and `atproto-attestation` / `p256` low-S ECDSA + DAG-CBOR content CID) behaves according to specification and never leaks secret bytes through `Debug`, `Display`, or error strings.

## Vertical Slices (Red → Green)

1. **Slice 0.1 — Zeroizing Secret Newtypes (`keytog-core::keys`):**
   - **Test (Red):** Construct `RootSeed`, `EpochKey`, `ObjectDek`, and `XWingPrivateKey`; format each with `{:?}` and `{}` and assert the output contains `[REDACTED]` and zero bytes of the secret; verify `ZeroizeOnDrop` clears backing memory.
   - **Implementation (Green):** Newtypes wrapping `zeroize::Zeroizing<[u8; 32]>` and `hpke::kem::xwing::PrivateKey` with custom `Debug` impls.
2. **Slice 0.2 — Hybrid Post-Quantum HPKE (`XWing` = `MLKEM768-X25519` + `ChaCha20Poly1305`):**
   - **Test (Red):** Deterministic keypair derivation `XWing::derive_keypair(&seed)` KAT; seal/open 32-byte `ObjectDek` with context AAD; assert modified AAD, modified ciphertext, or wrong recipient key returns `Err`.
   - **Implementation (Green):** `keytog-core::wrap::{seal_key, open_key}` over `hpke 0.15.1` (`Kem = XWing`, `Kdf = HkdfSha256`, `Aead = ChaCha20Poly1305`).
3. **Slice 0.3 — Shamir 3-of-5 Secret Sharing & Information-Theoretic Zero-Bit Test (`keytog-core::shamir`):**
   - **Test (Red):** Split a 32-byte `RootSeed` into 5 shares with threshold 3:
     - Any 3 shares reconstruct the exact `RootSeed` and derive the expected `XWing` `pk_recovery`.
     - Corrupting a share’s checksum byte is rejected before interpolation.
     - **Information-theoretic 2-of-5 test (§17.3):** Given any 2 shares, for every candidate 32-byte secret $S'$, explicitly construct the unique valid 3rd share that interpolates to $S'$, demonstrating a 1-to-1 bijection over $GF(2^8)^{32}$ (every candidate secret is equally likely).
   - **Implementation (Green):** Shamir split/combine over $GF(2^8)$ (`vsss-rs`) with per-share CRC32 integrity tag.
4. **Slice 0.4 — `badge.blue` Content CID & Low-S P-256 Signature Verification (`keytog-core::attest`):**
   - **Test (Red):** Compute `badge.blue` content CID over a canonical Town entry + `$sig(repository)` and verify P-256 low-S signature; assert high-S (`s > n/2`) signature is **rejected** (`atproto.com/specs/cryptography`), and changing `repository`, `rkey`, or `seq` invalidates verification.
   - **Implementation (Green):** Content-CID calculation (`serde_ipld_dagcbor` + `cid`) and strict low-S P-256/K-256 verification (`p256` / `k256`).

## Completion Criterion

All four slices pass `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and `cargo check` with zero warnings and zero network calls.
