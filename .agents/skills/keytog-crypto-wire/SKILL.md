---
name: keytog-crypto-wire
description: Cryptographic invariants, secret hygiene, and sibling-repo wire-format rules for keytog. Use when editing keytog-core or cryptographic/wire code in keytog-atproto.
---

# `keytog` Crypto & Wire Guardrails

## Secret Hygiene

- Keep secret material (`DeviceSigningKey`, `DeviceWrapKey`, `EpochKey`, decrypted plaintext, bearer tokens) in `zeroize::Zeroizing` or `ZeroizeOnDrop` types.
- **Never** `#[derive(Debug)]` on a struct holding secret material or plaintext. Implement `fmt::Debug` manually and print `[redacted]` (see `RedactedPlaintextBase64`, `AppSession`, `AppApiServer`, `EpochKey`).
- Never place secrets in `Display`, error text, logs, URLs, argv, or SSE payloads.
- Compare authenticators and bearer tokens strictly in constant time (`subtle::ConstantTimeEq`).
- `unsafe_code = "forbid"` is enforced workspace-wide; never bypass it. Never use `.unwrap()` or `.expect("...")` in non-test production code.

## Wire Formats & Sibling Specs

- **Read sibling specs before implementing an interop format:** `../saltpack` (Go implementation and specs), `../kbpgp`, `../triplesec`, and `../client`.
- **Known-answer vectors required:** every cryptographic primitive or wire codec needs an independent KAT vector (`crates/keytog-core/tests/kat_*.rs`, `*_vectors.rs`); a self-round-trip proves consistency, not compatibility.
- **No custom primitives or KDFs:** use vetted workspace crates (`p256`, `hpke`, `chacha20poly1305`, `blake3`, `sha2`, `hkdf`, `hmac`, `vsss-rs`, `x-wing`, `atproto-dasl`). Note new dependencies and rationale in `CONTEXT.md`.
- **P-256 only for `#atproto` CAR commits:** `0x1200` only; `0xe7` fails closed on `RUSTSEC-2026-0387`.
- **State-machine invariants:** consult `plans/STATE-MACHINES.md` (`SM-*`) and use the `state-machine-review` skill before changing head continuity, epochs, journals, checkpoints, or commit points.
