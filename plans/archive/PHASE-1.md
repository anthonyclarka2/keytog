# Phase 1: `tck-frame/v1` Container, Padding, and Adversary Byte Inspector

**Status:** Complete 2026-11-03. Both parallel tracks merged: macOS nonce +
container (PR #1) and Linux adversary inspector + `file-type` oracle (PR #2).
The split contract is recorded in `plans/archive/PHASE-1-SPLIT.md`.
**Seam under test:** Seam 1 (`keytog-core::container` and `keytog-core::adversary`).

## Goal

Implement the `tck-frame/v1` chunked authenticated container (§5 of `plans/archive/RESEARCH-atproto-keybase.md`) so that any plaintext object is transformed into a bucketed sequence of **exact 1,048,576-byte (1 MiB) ciphertext blobs** with uniform random 24-byte nonce prefixes, 90-byte binary AAD binding, and encrypted header metadata (`true_plaintext_len`, `true_chunk_count`, `padded_chunk_count`).

## Vertical Slices (Red → Green)

1. **Slice 1.1 — Uniform Nonce Generator (`keytog-core::nonce`):** (corrected 2026-11-03)
   - **Test (Red):** Generate 10,000 nonces; assert every nonce is unique and that first-byte values above `0x1E` occur. The second check guards against a re-introduced first-byte sampler (SPEC P4).
   - **Implementation (Green):** 24 bytes from the OS CSPRNG, no rejection sampling.
   - **Superseded:** the original slice rejection-sampled `nonce[0] in 0x01..=0x1E` and checked 24-byte nonces with `infer`. The sampler fingerprinted every blob, and a 24-byte input cannot show signatures at offsets 4 and 196 (BDAV). MIME handling moved to upload; see `plans/archive/ROADMAP.md` Phase 2.
2. **Slice 1.2 — Fixed 1 MiB Chunk Sealer & Opener (`keytog-core::container`):**
   - **Test (Red):** Round-trip plaintexts of `0 B`, `1 B`, `1,048,512 B` (exact 1-chunk boundary), `1,048,513 B` (2 chunks), and `5 MiB` (padded to 8 chunks):
     - Assert every emitted chunk is **exactly `1,048,576` bytes**.
     - Assert chunk count is padded to the configured bucket.
     - Assert dummy chunks (`i >= true_chunk_count`) decrypt under `DEK` with `is_dummy_chunk = 1` in AAD and are discarded on reassembly.
   - **Implementation (Green):** `seal_object` and `open_object` using `XChaCha20Poly1305` and the 90-byte binary AAD (§5.4).
3. **Slice 1.3 — Tamper, Reorder, Truncation, and Context-Transfer Rejection:**
   - **Test (Red):** Verify `open_object` fails with a specific error when:
     - Any byte in nonce, ciphertext, or tag is flipped.
     - Chunk `0` and Chunk `1` are swapped or duplicated.
     - The final chunk (or a dummy padding chunk) is dropped (`chunks.len() != padded_chunk_count`).
     - Any AAD field (`vault_id`, `zone_id`, `epoch`, `object_id`, `chunk_index`, `padded_chunk_count`) is altered.
   - **Implementation (Green):** Header cross-check (`header.padded_chunk_count == chunks.len()`) and per-chunk AAD verification. Chunk 0's AAD contains `padded_chunk_count`, which is itself encrypted in chunk 0; the opener therefore uses the externally observed `chunks.len()` for chunk 0's AAD, decrypts the header, and rejects the object unless `header.padded_chunk_count == chunks.len()`. Truncation or appended chunks therefore fail chunk 0 authentication.
4. **Slice 1.4 — Seam 1 Adversary Byte Inspector (`keytog-core::adversary`):**
   - **Test (Red):** Encrypt two identical plaintexts and two different plaintexts of the same bucket size; pass only the resulting blobs and record metadata to `AdversaryInspector::analyze`:
     - Assert `plaintext_bytes_recovered == 0`.
     - Assert `exact_sizes_recovered == 0`.
     - Assert `equality_classes_found == 0` (distinct CIDs and nonces for identical plaintexts).
     - Assert `mime_sniff_matches == 0` only on deterministic synthetic fixtures. Do not assert it on OS-entropy blobs: a uniform 1 MiB blob matches some `file-type` signature about 4.2 times in 10,000, so that assertion would be flaky. The Phase 2 upload/reseal gate is the authoritative MIME guarantee.
     - Assert `mime_label_leaks == 0` when the metadata declares `application/octet-stream` or no MIME type.
   - **Implementation (Green):** `AdversaryInspector` analyzer in `keytog-core`.

## Completion Criterion

All four slices pass `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and `cargo check`.

## Verification (2026-11-03)

```text
cargo fmt --all -- --check                      # clean
cargo clippy --all-targets -- -D warnings       # clean
cargo test                                      # 64 passed
cargo check                                     # clean
```

Test breakdown: 50 library tests (Phase 0 KATs, nonce, container), 11 adversary
integration tests, 1 HPKE KAT, 2 XChaCha20-Poly1305 KATs.

Independent Linux verification:

- Node `file-type` 22.3.0: **0 matches** across 6 real sealed full blobs. The
  earlier 10,000-input run used 24-byte nonces, could not exercise offsets past
  23, and is not evidence for full blobs. This sample is not a guarantee:
  uniform blobs match some signature about 4.2 times in 10,000, so the Phase 2
  upload/reseal gate owns MIME privacy.
- Real-blob black-box analysis over two identical plaintexts re-sealed under
  different nonces plus one different plaintext of the same bucket: all four
  counters `0`. The 2026-11-04 review added `mime_label_leaks`; this fixture
  declares no MIME, so it remains `0`.
- The oracle resolves `file-type` through `FILE_TYPE_MODULE`; `node_modules`
  is not committed. `--fail-on-match` makes a match exit non-zero for manual
  sealed-blob checks.

The macOS branch was rebased onto the Linux merge and the full suite re-ran
before merging. Merge commits: Linux `5ee6396`, macOS `6a55848` / `bf63005`.

## Post-review corrections (2026-11-03)

Review found that three claims in this phase were wrong. Each is fixed in code
and docs:

- Nonces are uniform. The first-byte sampler and `infer` check are removed
  (Slice 1.1). The "0 magic-byte matches across 10,000 nonces" result above
  checked 24-byte inputs and could not see offsets past 23.
- The MIME check flags MPEG-TS sync (`0x47` at offsets 0 and 188, or 4 and 196).
  Full-blob positive-control tests were added to `tests/adversary.rs`.
- The `file-type` oracle runs on full blobs. `dump_blobs` replaces
  `dump_nonces`.

Fresh verification (2026-11-03):

```text
cargo fmt --all -- --check                      # clean
cargo clippy --all-targets -- -D warnings       # clean
cargo test --workspace                          # 66 passed (49 lib, 14 adversary, 1 HPKE KAT, 2 XChaCha KAT)
cargo check                                     # clean
cargo run -q -p keytog-core --example dump_blobs -- 2 --control > blobs.hex
node scripts/file_type_oracle.mjs < blobs.hex   # scanned 17 blobs, 1 matches
```

The one match is line 17, the BDAV control blob, reported as `video/mp2t`. The
16 sealed chunks are clean. That is a sample result, not a rate: the per-blob
BDAV rate is about 2^-16, so most samples show zero.

Sniff rate without the sampler (2^22 uniform 300-byte samples): about 4.2 in
10,000 blobs match some `file-type` signature. MP3 and AAC sync dominate, and
MPEG-TS is about 0.3 in 10,000. Phase 2's upload gate is therefore blocking; see
`plans/archive/RESEARCH-atproto-keybase.md` Revision 2.1.

Review fixes after the sampler change (2026-11-03):

- Seal and split return an `Entropy` error instead of panicking when the OS
  CSPRNG fails. The `*_with_rng` helpers are crate-private.
- `open_object` returns `Zeroizing<Vec<u8>>`, so partial plaintext is wiped when
  a later chunk fails authentication.
- `sealed_bytes_match_the_frozen_digest` pins a seeded seal to a SHA-256. It is a
  regression pin: no sibling implements `tck-frame/v1`.
- `real_sealed_objects_leak_no_plaintext_size_or_equality` runs the adversary on
  two real sealings of a 2.8 MB object (8 blobs).

Fresh verification (2026-11-03, after the fixes above):

```text
cargo fmt --all -- --check                      # clean
cargo clippy --all-targets -- -D warnings       # clean
cargo test --workspace                          # 103 passed (83 lib, 15 adversary, 1 datamodel KAT, 2 HPKE KAT, 2 XChaCha KAT)
cargo check                                     # clean
cargo +1.90.0 check --workspace --all-targets   # clean
```

Review fixes (2026-11-04):

- `mime_sniff_matches` is no longer a Phase 1 release criterion for
  OS-entropy blobs. The adversary inspector reports `mime_label_leaks` for a
  public non-generic MIME declaration, and deterministic fixtures still assert
  zero sniff matches. The Phase 2 upload/reseal gate is authoritative.
- `<scripts/file_type_oracle.mjs>` accepts `--fail-on-match` and its usage
  example reads full 1 MiB blobs, not nonces.
- The per-blob inspector does not test object-level chunk-count buckets. Bucket
  inference is defined in `plans/archive/RESEARCH-atproto-keybase.md` §5.3.
- `ObjectHeader`'s `Debug` redacts `true_plaintext_len`; `SealedObject` no
  longer exposes the header through a public getter.
- `mime_label_leaks` was added to the non-exhaustive `InspectionReport`.

Fresh verification (2026-11-04):

```text
cargo fmt --all -- --check                      # clean
cargo clippy --all-targets -- -D warnings       # clean
cargo test --workspace                          # 107 passed (85 lib, 17 adversary, 1 datamodel KAT, 2 HPKE KAT, 2 XChaCha KAT)
cargo check                                     # clean
cargo +1.90.0 check --workspace --all-targets   # clean
```
