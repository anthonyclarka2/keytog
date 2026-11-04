# Phase 0: Workspace Scaffold & Cryptographic Known-Answer Harness

**Status:** Complete 2026-11-03. D1–D10 confirmed; all four slices and the
verification suite pass.
**Seam under test:** Seam 1 (`keytog-core` public cryptographic primitive wrappers and zeroizing key types).

## Goal

Scaffold the Rust 2024 workspace (`crates/keytog-core`, `crates/keytog-atproto`, `crates/keytog-cli`) and prove via Known-Answer Tests (KATs) and property tests that every underlying cryptographic primitive (`hpke` `XWing`, `chacha20poly1305` `XChaCha20Poly1305`, `vsss-rs` Shamir over $GF(2^8)$, and `p256` low-S ECDSA + `atproto-dasl` DRISL content CID) behaves according to specification and never leaks secret bytes through `Debug`, `Display`, or error strings.

## Vertical Slices (Red → Green)

1. **Slice 0.1 — Zeroizing Secret Newtypes (`keytog-core::keys`):**
   - **Test (Red):** Construct `RootSeed`, `EpochKey`, `ObjectDek`, and `XWingPrivateKey`; format each with `{:?}` and `{}` and assert the output contains `[REDACTED]` and zero bytes of the secret. Verify the `ZeroizeOnDrop` contract structurally with a compile-time bound and verify backing memory is cleared by calling `zeroize()` explicitly before drop; reading freed memory after drop is undefined behavior and is not a valid test.
   - **Implementation (Green):** Newtypes wrapping `zeroize::Zeroizing<[u8; 32]>` and `hpke::kem::xwing::PrivateKey` with custom `Debug` impls.
2. **Slice 0.2 — Hybrid Post-Quantum HPKE (`XWing` = `MLKEM768-X25519` + `ChaCha20Poly1305`):**
   - **Test (Red):** Deterministic keypair derivation `XWing::derive_keypair(&seed)` KAT, plus one HPKE base-mode vector for `XWing` / `HkdfSha256` / `ChaCha20Poly1305` from the upstream `draft-ietf-hpke-pq` test vectors (vendored fixture); seal/open 32-byte `ObjectDek` with context AAD; assert modified AAD, modified ciphertext, or wrong recipient key returns `Err`.
   - **Implementation (Green):** `keytog-core::wrap::{seal_key, open_key}` over `hpke 0.15.1` (`Kem = XWing`, `Kdf = HkdfSha256`, `Aead = ChaCha20Poly1305`).
3. **Slice 0.3 — Shamir 3-of-5 Secret Sharing & Candidate-Consistency Test (`keytog-core::shamir`):**
   - **Test (Red):** Split a 32-byte `RootSeed` into 5 shares with threshold 3:
     - Any 3 shares reconstruct the exact `RootSeed` and derive the expected `XWing` `pk_recovery`.
     - Corrupting a share’s checksum byte is rejected before interpolation.
     - **Share-alone 2-of-5 test (§17.3):** Given any 2 shares, for a candidate 32-byte secret $S'$, explicitly construct the unique valid 3rd share that interpolates to $S'$, demonstrating the 1-to-1 bijection $S' \leftrightarrow \text{share}_3$ over $GF(2^8)^{32}$. Exhaust all 256 candidates for a 1-byte secret and sample fixed 32-byte candidates (zero, all-ones, and seeded pseudorandom values); the bijection itself is algebraic, so a 32-byte exhaustive loop over $2^{256}$ values is neither necessary nor executable. This establishes the share-alone property only: because `pk_recovery` is public, overall recovery is computational, not information-theoretic (CONTEXT D8).
   - **Implementation (Green):** Shamir split/combine over $GF(2^8)$ (`vsss-rs`). Share format v1 is 44 bytes: version, k, n, a random 4-byte set ID, participant ID, secret, and CRC32. `combine` takes exactly k shares, rejects mixed set IDs, and returns an error unless the seed derives the expected `pk_recovery`. (Post-review 2026-11-03: the earlier 37-byte format let `combine` return a wrong seed silently.)
4. **Slice 0.4 — `badge.blue` Content CID & Low-S P-256 Signature Verification (`keytog-core::attest`):**
   - **Test (Red):** Compute `badge.blue` content CID over a canonical Town entry + `$sig(repository)` and verify P-256 low-S signature; assert high-S (`s > n/2`) signature is **rejected** (`atproto.com/specs/cryptography`), and changing `repository`, `rkey`, or `seq` invalidates verification.
   - **Implementation (Green):** Content-CID calculation under the ATProto data model (`datamodel.rs`: `$link` becomes CID tag 42, floats are rejected, `$bytes` becomes a byte string, base64 with padding optional), encoded with `atproto-dasl` DRISL. (Post-review 2026-11-03: the reference `atproto-attestation` encodes raw JSON, so its CIDs differ for `$link` records.) Strict low-S P-256 verification with `p256`. The low-S check is ours: `atproto_identity::key::validate` accepts high-S signatures, and `atproto-attestation` normalizes before signing. Keep `atproto-attestation` out of `keytog-core`; test interop from `keytog-atproto` or a dev-dependency in Phase 2.

## Completion Criterion

All four slices pass `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and `cargo check` with zero warnings and no network calls at test runtime. MSRV is 1.90 (D10). `keytog-core` has no dependency on `atproto-attestation`, `atproto-client`, or any network stack.

## Verification (2026-11-03)

```text
cargo fmt --all -- --check                      # clean
cargo clippy --all-targets -- -D warnings       # clean
cargo test                                      # 34 passed (4 suites)
cargo check                                     # clean
```

Known-answer sources:

- `tests/kat_hpke.rs`: XWing / HkdfSha256 / ChaCha20Poly1305 base-mode vector
  from `draft-ietf-hpke-pq-03` (vendored fixture, `rozbb/rust-hpke`
  `test-vectors/pq-6433c8f.json`). The mode, KEM, KDF, and AEAD IDs are asserted,
  and `xwing_panics_on_authenticated_encapsulation` pins the upstream auth panic.
- `tests/kat_xchacha.rs`: `draft-irtf-cfrg-xchacha` Appendix A.1.
- `attest` unit test: RFC 6979 A.2.5 P-256/SHA-256 vector; high-S rejected and
  the equivalent low-S encoding accepted.
- `attest` unit test: `badge.blue` content CID matches `atproto-attestation`
  0.14.5 `create_attestation_cid` for the same record (scratch crate,
  2026-11-03). The earlier Python cross-check was never committed; it is
  withdrawn in favour of the sibling vector. For the KAT record with `payload = {"kind": "post", "ref": {"$link": cid}}`
  with `cid = bafyreiezfiv2kquv52fyefq2eqg7fwbybo2dfkkjbrho72mwh5mm44u7zq`,
  `create_attestation_cid` (reference) gives
  `bafyreidmut4tg3dzrv3usvypa4abizq24d76cp7l5rvxh5w62aooj2ypkq` and keytog
  gives `bafyreigxtbrxcv3ee4anj4esm7zspelt564my5wtgombdrawt7p23kctkm`.
- `datamodel` unit tests: `$link` as CBOR tag 42 (hand-built bytes), raw-codec
  links, length-first key order, floats, `$bytes`, mixed reserved keys, and
  non-blessed CIDs. `tests/kat_datamodel.rs` checks 13 records against
  `@atproto/lex-cbor` 0.1.7 in strict mode: 9 CIDs and 4 rejections, all
  matching. The vectors come from `scripts/lex_cbor_vectors.mjs`.
- `shamir` unit tests: any 3-of-5 reconstruction, checksum rejection, the
  share-alone 2-of-5 bijection construction (exhaustive 1-byte candidates plus
  sampled 32-byte candidates), and a pinned share-format v1 vector.

## Post-review corrections (2026-11-03)

- Slice 0.3: share format v1 (44 bytes). `combine` takes exactly k shares and
  checks the seed against `pk_recovery`. Mixed split sets, a wrong key, and a
  forged share with a valid CRC are rejected (tests in `shamir`).
- Slice 0.4: content CIDs use the ATProto data model. Reference agreement is
  recorded under Known-answer sources.
- `seal_key` returns `WrapError::Entropy` when the OS CSPRNG fails, instead of
  panicking. `open_key` and `combine` fill zeroizing buffers directly.
- `tests/kat_hpke.rs` asserts the suite IDs and pins the X-Wing auth panic.

```text
cargo fmt --all -- --check                      # clean
cargo clippy --all-targets -- -D warnings       # clean
cargo test --workspace                          # 80 passed (63 lib, 14 adversary, 1 HPKE, 2 XChaCha)
cargo check                                     # clean
cargo +1.90.0 check --workspace --all-targets   # clean
```

Fresh verification (2026-11-03, after the fixes above):

```text
cargo fmt --all -- --check                      # clean
cargo clippy --all-targets -- -D warnings       # clean
cargo test --workspace                          # 103 passed (83 lib, 15 adversary, 1 datamodel KAT, 2 HPKE KAT, 2 XChaCha KAT)
cargo check                                     # clean
cargo +1.90.0 check --workspace --all-targets   # clean
```
