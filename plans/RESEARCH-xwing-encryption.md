# Keytog encryption and independent X-Wing interoperability

**Research snapshot:** 2026-12-03. Implementation reviewed at
`574c6e8a8a500e5ca55c452f3fe4a16ab9733009` on Apple silicon
(`aarch64-apple-darwin`), macOS 26.7.3 (25G342), Rust 1.100.1.

Keytog exchanged fresh, fixed-width X-Wing HPKE envelopes **in both
directions** with Go's standard library, Cloudflare CIRCL, and Apple
CryptoKit. The checked-in dependency fixture also matches all 12 data fields
of the IETF PQ HPKE draft `-05` Appendix A.5 at sequence zero. The old
fixture description said `-03`. The interoperability claim is for the
tested profile, key encoding, and toolchain versions.

## What Keytog puts on the wire

| Layer | Exact profile | Evidence |
| --- | --- | --- |
| Device and recovery public keys | X-Wing `0x647a` with ML-KEM-768 and X25519, 1,216-byte public key and 32-byte serialized private seed. A Keytog root seed is input to HPKE `DeriveKeyPair`, which derives the serialized seed through labeled SHAKE256. | [Key types](../crates/keytog-core/src/keys.rs) · [Pinned X-Wing implementation](https://docs.rs/hpke/0.15.1/src/hpke/kem/xwing.rs.html) |
| HPKE wrap | Base mode `0`, HKDF-SHA256 `0x0001`, ChaCha20-Poly1305 `0x0003`, one seal/open per wrapper. `info` is ASCII `keytog/v1/key-wrap`; callers supply context-specific AAD. The wire is the 1,120-byte encapsulation followed by 32 bytes of encrypted secret and a 16-byte tag, 1,168 bytes total. | [Wrap implementation](../crates/keytog-core/src/wrap.rs) · [IANA HPKE registry](https://www.iana.org/assignments/hpke/hpke.xhtml) · [IETF example suite](https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.html#appendix-A.5) |
| Writer authority | The HPKE recipient key provides confidentiality, and the surrounding signed records or manifests establish writer authority. Beta verifies the current policy and signature alongside context, recipient list, and ciphertext hashes. | [Beta manifest and wrap](../crates/keytog-core/src/beta_item.rs) · [Beta authority and cutover](../crates/keytog-atproto/src/beta_content.rs) · [HPKE Base mode](https://www.rfc-editor.org/rfc/rfc9180.html#section-5.1) |
| Payload | `tck-frame/v1`, XChaCha20-Poly1305, 24-byte random nonce, 16-byte tag, 1 MiB fixed ciphertext chunks, power-of-two padding up to 64 chunks. A 90-byte AAD binds the vault, zone, epoch or revision, object, position, count, dummy flag and nonce. The encrypted first header carries actual length and counts. Opening authenticates the entire bucket, including dummy chunks, before handing plaintext back. | [Container](../crates/keytog-core/src/container.rs) · [XChaCha primitive KAT](../crates/keytog-core/tests/kat_xchacha.rs) |
| Space STAR export | A separate P-256 HPKE ExportOnly profile derives a MAC key for the ATProto Space response signature. Its application context and proofs have separate test coverage. | [STAR implementation](../crates/keytog-core/src/star.rs) · [STAR KAT and negative tests](../crates/keytog-core/tests/space_star.rs) |

The runtime lock resolves `hpke 0.15.1` and `x-wing 0.1.1`; the direct
X-Wing edge enables zeroization. The one-shot Base-mode wrapper is part of a
signed application protocol. RFC 9180 describes Base mode's lack of sender
authentication, lack of forward secrecy against recipient-key compromise,
and the application's responsibilities for replay and downgrade handling.
Keytog's classical P-256 signing authority, where applicable, sets a
separate bound on authentication. [Workspace lock](../Cargo.lock) ·
[HPKE security considerations](https://www.rfc-editor.org/rfc/rfc9180.html#section-9)

## Independent evidence

| Peer | Observed result | Scope |
| --- | --- | --- |
| Go 1.27.4 `crypto/hpke` | Accepted a fresh envelope from Keytog's public `seal_key`. Keytog's public `open_key` accepted a fresh Go envelope. Go's HPKE derivation produced the same public key from the same Keytog test root, and Go matched both serialized keys in A.5. Go also matched all ten A.5 sequential opens and all five exporter values. | Uses the exact HKDF/ChaCha suite. Go rejected wrong `info`, wrong AAD, and modified tag and encapsulation. Keytog rejected altered AAD, wrong recipient, tag and encapsulation changes, and a shortened envelope. [Go HPKE API](https://pkg.go.dev/crypto/hpke@go1.27.4) · [Go X-Wing source](https://github.com/golang/go/blob/go1.27.4/src/crypto/hpke/pq.go) |
| CIRCL 1.6.3, commit `24ae53c5d6f7fe18203adc125ba3ed76a38703e1` | Recreated the A.5 public key from the serialized seed, matched the published bare-KEM shared secret, and opened the A.5 ciphertext. Using the imported test seed, CIRCL and Keytog exchanged fresh envelopes both ways. | CIRCL's generic KEM `DeriveKeyPair` uses a different input expansion. The same application IKM yields a different key there. Importing the serialized seed resolves that specific mismatch. [Pinned HPKE suite](https://github.com/cloudflare/circl/blob/v1.6.3/hpke/algs.go) · [Pinned derivation code](https://github.com/cloudflare/circl/blob/v1.6.3/hpke/genericnoauthkem.go) |
| Apple CryptoKit, Swift 6.4, macOS 26.7.3 | The explicit X-Wing/HKDF-SHA256/ChaChaPoly suite imported the same serialized seed, opened a fresh Keytog wrap, and produced a wrap that Keytog opened. CryptoKit and an independent run of pinned Rust HPKE each matched the ten sequential opens and five exporter values in A.5. | CryptoKit rejected changed `info` and AAD. CryptoKit and pinned Rust also rejected ordering and replay errors inside a live HPKE context. Keytog creates a new context for each envelope, so its record replay rules come from the application. [CryptoKit X-Wing API](https://developer.apple.com/documentation/cryptokit/xwingmlkem768x25519) · [CryptoKit HPKE API](https://developer.apple.com/documentation/cryptokit/hpke) |
| libsodium 1.0.22 | A Python probe built the documented frame bytes using libsodium's XChaCha20-Poly1305, separately from Keytog's encoder. The public Keytog seal/open APIs and the probe exchanged frames both ways for 0, 1,048,512, 1,048,513, and 2,098,048 bytes. The last case used three real chunks plus a dummy. Keytog rejected a modified final dummy tag. | Independent evidence for the frame construction and AEAD integration at four boundary sizes. [libsodium construction](https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction) |
| BoringSSL source and local OpenSSL 4.1.0 | BoringSSL exposes standalone X-Wing APIs. OpenSSL's provider listed TLS-style `X25519MLKEM768`, while its installed HPKE header exposed the classical HPKE KEM set. | Source or capability observations. These backends were outside the tested full-suite exchange. [BoringSSL X-Wing header](https://boringssl.googlesource.com/boringssl/+/refs/heads/main/include/openssl/xwing.h) · [BoringSSL HPKE header](https://boringssl.googlesource.com/boringssl/+/refs/heads/main/include/openssl/hpke.h) · [OpenSSL HPKE API](https://docs.openssl.org/4.1/man3/OSSL_HPKE_CTX_new/) |

### Provenance and the derivation distinction

A mechanical extraction from Appendix A.5 matched `mode`, `kem_id`,
`kdf_id`, `aead_id`, `ikmR`, `skRm`, `pkRm`, `enc`, `info`, `aad`,
`pt`, and `ct` in Keytog's existing fixture. Appendix A.5 is a published
IETF draft artifact. Shared bytes and upstream relay through
`rozbb/rust-hpke` do not establish separate generation histories. The
independent implementations opening it, and their fresh exchanges with
the production wrapper, provide separate runtime evidence. Keep one
fixture and cite both its IETF location and its upstream relay.
[Checked-in fixture](../crates/keytog-core/tests/vectors/hpke_xwing_chacha.json) ·
[PQ -03 appendix](https://www.ietf.org/archive/id/draft-ietf-hpke-pq-03.html#appendix-A) ·
[PQ -05 Appendix A.5](https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.html#appendix-A.5)

A 32-byte serialized decapsulation seed and 32 bytes of arbitrary input
keying material (IKM) have different meanings. PQ HPKE `-05` uses
HPKE-labeled SHAKE256 with the KEM suite identifier and `DeriveKeyPair`
label before constructing a KEM key. Standalone X-Wing `-11` §5.6
defines its own unlabeled SHAKE256 `DeriveKeyPair` from IKM. An
independent hash check verified the labeled derivation reproduces A.5
`skRm` and the standalone one yields a different value. CIRCL's generic
derivation reproduced the distinction. The key bytes, KEM ID, and
HPKE suite can interoperate even though the seed derivation API differs.
Use Keytog's existing HPKE derivation to recover existing keys from
recovery shares; changing it can make the wrapped data inaccessible.
[PQ HPKE -05 §4](https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.html#section-4) ·
[Standalone X-Wing -11 §5.6](https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11#section-5.6)

### Specification status on the research date

- [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html) documents the
  published HPKE base construction as an Informational RFC. The IETF
  Standards Track successor [HPKE -06](https://datatracker.ietf.org/doc/draft-ietf-hpke-hpke/)
  was in the RFC Editor queue, awaiting editor assignment.
- [PQ HPKE -05](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/) was an
  active working-group draft. The [standalone X-Wing -11 draft](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)
  was an Independent Submission with status Submission Received. The
  [IANA registry](https://www.iana.org/assignments/hpke/hpke.xhtml) assigned
  `0x647a` to X-Wing and cited standalone revision `-06`. The application
  fixture pins the exact tested draft profile independently of registry
  references.
- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) standardizes
  ML-KEM. [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final)
  gives KEM implementation and usage guidance. Use these as component
  evidence. Claims about the composed Keytog protocol, platform module,
  and deployment need separate evidence.
- The [XChaCha Internet-Draft](https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/)
  is expired. [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439.html)
  specifies the IETF ChaCha20-Poly1305 variant, and libsodium independently
  implements the extended-nonce construction used in the frame tests.

## Encryption checks and local experiments

- `cargo test --workspace --locked --offline` passed **1,270 tests**,
  including doctests, with 6 explicitly ignored live profiles. The first
  sandboxed run failed to bind local sockets. The successful rerun allowed
  loopback. The suite exercised HPKE and XChaCha KATs, container sizes and
  malformed envelopes, ATProto Space export/MAC verification, Castle and
  Keep history and rotation, CLI and HTTPS content, signed manifests,
  quorums and re-splits, backup verification and restore, and app/API/TUI
  access-denial and plaintext-handling tests.
- Command-line smoke: `target/debug/keytog --version` printed
  `keytog 0.1.0`; `keytog beta --help` and `keytog beta content --help`
  showed the expected operations. The existing end-to-end CLI test issued
  five recovery files, required the fifth distinct confirmation, activated
  the generation after a three-share drill, and recovered the exact
  plaintext to a mode-`0600` output.
  [CLI recovery scenario](../crates/keytog-cli/tests/beta.rs)
- A separate synthetic CLI run published and read Castle and Keep objects
  of 0, 1,048,512, 1,048,513, 4,194,120, 4,194,121, and 67,106,280 bytes
  through a temporary authority and local ciphertext replica. Exact
  SHA-256 digests and output mode `0600` matched for all six. The next byte
  beyond the 64-chunk maximum was rejected with exit code 6. The synthetic
  plaintext canary was absent from all 82 files in the ciphertext replica.
- A real-TLS test with the signed beta content client returned exact
  plaintext at 4,194,120 bytes. At 4,194,121 bytes the server-side bound
  rejected the publish and the client reported `http transport error`.
  The same larger item published locally in eight chunks, but a remote
  read returned `resource limit exceeded`. This distinguishes local core
  capacity from the current remote transport capacity.
- Nightly AddressSanitizer/libFuzzer used scratch copies of the committed
  seeds and regressions. `encrypted_headers` and `backup_manifest`
  completed 25,000 runs each. `star_headers`, `record_json`, `repo_car`,
  and `space_oauth_json` completed 10,000 each. `local_archive` completed
  3,354 runs at its time bound. All seven exited successfully without a
  crash artifact. The host needed explicit native LLVM tools because its
  installed cargo-fuzz executable was x86-64.
  The fuzz workspace's locked `hpke` is 0.15.2, separate from the
  production workspace's 0.15.1. The default workspace's stable corpus
  replay exercises its production dependency graph.
  [Fuzz target inventory](../fuzz/README.md) · [Fuzz lock](../fuzz/Cargo.lock)

## Current practice applied to Keytog

1. **Version the profile and the application bindings.** Keep the exact
   suite, seed derivation, `info`, AAD schema and envelope lengths in the
   compatibility contract. Before any dependency or draft migration, check
   old authorized ciphertext on the new build and new ciphertext on an
   independent peer. A wire change needs an authenticated version boundary,
   old-data rules, and an explicit retirement path. A numeric KEM ID alone
   captures only one part of the contract.
   [RFC 9958, cryptographic agility](https://www.rfc-editor.org/rfc/rfc9958.html) ·
   [RFC 9794, hybrid terminology](https://www.rfc-editor.org/rfc/rfc9794.html)
2. **Keep content decryption behind checked authority and object identity.**
   The beta path uses a fresh DEK for each protected revision, authenticates
   framing and ciphertext hashes, and verifies a signed manifest and the
   current policy before use. Preserve the distinctions between
   confidentiality, sender authority, freshness, and availability. A
   revoked reader can retain old plaintext or keys. A classical signing
   layer and long-lived recipient keys have their own compromise model.
   [Keytog leakage and revocation model](../docs/posture/leaks.md) ·
   [RFC 9180 §§9.5–9.7](https://www.rfc-editor.org/rfc/rfc9180.html#section-9.5)
3. **Keep the nonce and completion contracts visible.** A fresh DEK per
   beta revision and independent 192-bit nonces match the XChaCha
   construction's assumptions. Continue rejecting missing, duplicated,
   reordered, context-transferred and damaged dummy chunks. If streaming is
   added, decide when plaintext can be consumed relative to final
   authentication, especially when a file will be exported to disk.
   [RFC 5116 nonce requirements](https://www.rfc-editor.org/rfc/rfc5116.html#section-3.1) ·
   [libsodium authenticated stream contract](https://doc.libsodium.org/secret-key_cryptography/secretstream) ·
   [Keytog failure cases](../crates/keytog-core/src/container.rs)
4. **Test key custody and post-compromise behavior independently of AEAD.**
   Keytog's local device seeds are base64-encoded inside owner-only files.
   Unix mode bits restrict file access. A stolen readable copy still contains
   the original seeds. A future storage profile could protect device seeds
   with the platform key store and use hardware-backed P-256 where suitable.
   Preserve a portable recovery mode and plan re-enrollment for
   non-exportable keys. Hardware P-256 support does not imply X-Wing
   hardware residency. [Keytog device state](../crates/keytog-cli/src/beta_cmd.rs) ·
   [NIST SP 800-57 Part 1 Rev. 5](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final) ·
   [Apple Keychain](https://developer.apple.com/documentation/cryptokit/storing-cryptokit-keys-in-the-keychain) ·
   [Apple Secure Enclave](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave) ·
   [Windows DPAPI](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)

## Follow-up checks on adjacent boundaries

These came from source review unless a runtime result is named. They are
candidates for separate changes and acceptance tests.

| Area | Finding and verification proposal |
| --- | --- |
| **Restore snapshots** | In-place beta restore checks the source policy revision and authority CID before staging, then reads authority, recovery, and item records again. The test suite covers stale pins, valid current pins, and fresh-vault rekey. Check behavior if a legitimate update occurs while restore is in progress. An immutable manifest of authority, recovery, inventory and blob digests would bind a single snapshot. Specify a quiescent source until concurrent restore semantics are established. Keep independently observed freshness separate from local rollback resistance. [Restore path](../crates/keytog-atproto/src/beta_restore.rs) · [Restore tests](../crates/keytog-atproto/tests/beta_restore.rs) · [TUF snapshot/version guidance](https://theupdateframework.github.io/specification/v1.0.37/) |
| **Remote object sizes** | The signed HTTPS transport uses JSON/base64 and caps request and client response bodies at 8 MiB. Four fixed chunks encode to roughly 5.59 MB, while eight encode to roughly 11.18 MB before JSON. The local real-TLS probe verified the four-chunk limit with one enrolled owner. Larger padding or other field overhead can reduce the effective limit. A preflight size error or bounded authenticated chunk transport would give callers a clearer contract. [HTTPS transport](../crates/keytog-atproto/src/beta_content_https.rs) · [Core framing limits](../crates/keytog-core/src/container.rs) |
| **Client response lifetime** | The web client clears open-item state on an SSE session event, but the item-open handler also assigns state after awaiting a response. Tie responses to the session/account generation, cancel requests where possible, and exercise the late-response case. Browser strings and view clearing have different guarantees from zeroized Rust buffers. [Web item and event handlers](../apps/web/src/app.ts) · [Beta session/anti-oracle contract](archive/PHASE-BETA-UI.md#shared-behavioral-invariants) |
| **Interop release gate** | Keep the existing one-message vector in default offline CI. Add an opt-in Go peer gate pinned to a version that exposes this suite, checking both production wrap directions plus context mismatches. Track independent serialized-seed import and IKM derivation as distinct checks. Run this before updating `hpke`, and record whether the fuzz and production graphs converge. [Existing KAT](../crates/keytog-core/tests/kat_hpke.rs) · [Workspace lock](../Cargo.lock) · [Fuzz lock](../fuzz/Cargo.lock) |

## Reproduction recipe

1. Take the Base Setup Information and the first encryption from
   [A.5](https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.html#appendix-A.5).
   Concatenate wrapped hex lines within each field and compare decoded bytes
   (numeric comparison for IDs) with the checked-in JSON. Keep sequence
   numbers when reading the remaining encryption examples. Start a new
   receiver for an altered-input trial.
2. Build Keytog's core from its locked workspace. In a scratch probe use its
   public `XWingPrivateKey::from_root_seed`, `seal_key`,
   `KeyEnvelope::to_bytes`, `KeyEnvelope::from_bytes` and `open_key`.
   Use the public **test-only** root seed consisting of 32 bytes of
   `0x42`, 32 plaintext bytes `TEST ONLY: thirty-two-byte value`, and
   ASCII AAD `keytog/research/xwing-associated-data`. Write the encoded
   public key and one fresh wrap to the scratch directory.
3. With Go 1.27.4 choose `NewKEM(0x647a)`, `NewKDF(1)` and `NewAEAD(3)`.
   Use `kem.DeriveKeyPair` on the same application test root. Compare
   `priv.PublicKey().Bytes()` to Keytog's public key. Open Keytog's bytes
   with `hpke.NewRecipient(wire[:1120], priv, kdf, aead, info)` and
   `receiver.Open(aad, wire[1120:])`. For the reverse path, use
   `hpke.NewSender(priv.PublicKey(), kdf, aead, info)` and
   `sender.Seal(aad, pt)`. Concatenate encapsulation and ciphertext and
   give it to Keytog. Change `info`, AAD, recipient, tag and encapsulation
   individually. Keep any serialized test seed local.
4. For CIRCL use `KEM_XWING.Scheme().UnmarshalBinaryPrivateKey` with the
   serialized seed returned by Go's `PrivateKey.Bytes()`. Use
   `NewSuite(KEM_XWING, KDF_HKDF_SHA256, AEAD_ChaCha20Poly1305)`.
   For Apple import `XWingMLKEM768X25519.PrivateKey(seedRepresentation:)`
   and pass `HPKE.Ciphersuite(kem: .XWingMLKEM768X25519, kdf: .HKDF_SHA256,
   aead: .chaChaPoly)`. New senders use fresh randomness. Compare
   recovered plaintext and expected field sizes across peers.

This investigation used synthetic fixtures, local replicas and loopback
services. The six ignored live PDS/Spaces/S3/sulaco tests, production
deployment, independent security audit, constant-time behavior, and full
external interoperability for Keytog's application records remain outside
the measured evidence.
