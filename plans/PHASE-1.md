# Phase 1: `tck-frame/v1` Container, Padding, and Adversary Byte Inspector

**Status:** Complete 2026-11-03. Both parallel tracks merged: macOS nonce +
container (PR #1) and Linux adversary inspector + `file-type` oracle (PR #2).
The split contract is recorded in `plans/PHASE-1-SPLIT.md`.
**Seam under test:** Seam 1 (`keytog-core::container` and `keytog-core::adversary`).

## Goal

Implement the `tck-frame/v1` chunked authenticated container (§5 of `plans/RESEARCH-atproto-keybase.md`) so that any plaintext object is transformed into a bucketed sequence of **exact 1,048,576-byte (1 MiB) ciphertext blobs** with non-magic leading nonce bytes, 90-byte binary AAD binding, and encrypted header metadata (`true_plaintext_len`, `true_chunk_count`, `padded_chunk_count`).

## Vertical Slices (Red → Green)

1. **Slice 1.1 — Non-Magic Nonce Generator (`keytog-core::nonce`):**
   - **Test (Red):** Generate 10,000 nonces; assert every nonce has `nonce[0] in 0x01..=0x1E`, matches zero `file-type` / IANA magic signatures (`infer` crate check returns `None` for all 10,000), and has zero duplicates. `infer` is only a proxy for the PDS's JS `file-type` table, so also vendor the `file-type` signature list (or run a Node oracle) and assert zero matches against it; do not claim a mathematical guarantee from `infer` alone. Known low-byte magic starts such as LZ4 (`04 22 4D 18`) and MXF (`06 0E 2B 34`) must be checked explicitly.
   - **Implementation (Green):** CSPRNG 24-byte nonce generator with rejection sampling on `nonce[0..4]`.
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
     - Assert `mime_sniff_matches == 0`.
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

- Node `file-type` 22.3.0: **0 matches** across 10,000 generated nonces and
  6 real sealed chunks.
- Real-blob black-box analysis over two identical plaintexts re-sealed under
  different nonces plus one different plaintext of the same bucket: all four
  counters `0`.
- The oracle resolves `file-type` through `FILE_TYPE_MODULE`; `node_modules`
  is not committed.

The macOS branch was rebased onto the Linux merge and the full suite re-ran
before merging. Merge commits: Linux `5ee6396`, macOS `6a55848` / `bf63005`.
