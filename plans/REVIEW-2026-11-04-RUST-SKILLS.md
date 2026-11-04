# Rust Skills Review: `keytog` Rust Code

**Date:** 2026-11-04
**Scope:** All Rust under `crates/` (about 4,100 lines), workspace
manifests, CI, examples, and integration tests.
**Skill:** `rust-skills` (265 rules across 26 categories).
**Status:** Review only; no code changes. Findings are a code-quality backlog,
not a phase gate unless stated.

## Verdict

No critical or high-severity rule violations. The code is idiomatic,
security-aware, and well tested. Two medium findings are worth addressing before
the Phase 2 storage API hardens: raw identifier primitives/unvalidated DIDs and
unchecked container arithmetic. The remaining findings are low-priority API,
performance, documentation, and lint debt.

Baseline gates pass:

```text
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked        # 107 passed
```

A stricter pass reports 38 warnings in `keytog-core`:

```text
cargo clippy --workspace --all-targets --locked \
  -- -W clippy::pedantic -W clippy::nursery
```

Most of those are `doc_markdown`; the substantive ones are called out below.

## Findings

| ID | Severity | Rule(s) | Location | Finding |
|---|---|---|---|---|
| P2-1 | Medium | `api-newtype-safety`, `type-newtype-ids`, `type-no-stringly`, `api-parse-dont-validate` | `container.rs:66-74`, `attest.rs:60-64`, `adversary.rs:40-44` | Raw IDs and unvalidated DID strings |
| P2-2 | Medium | `num-overflow-explicit`, `err-result-over-panic`, `perf-iter-over-index` | `container.rs:339-364`, `container.rs:416-430` | Unchecked arithmetic and indexing rely on debug-only assertions |
| P3-1 | Low | `api-non-exhaustive` | `adversary.rs:39-55`, `container.rs:47-55`, `container.rs:65-75` | Public input structs/enums are not forward-compatible |
| P3-2 | Low | `conv-tryfrom-fallible`, `err-custom-type` | `keys.rs:18-63`, `keys.rs:117-121`, `shamir.rs:141`, `wrap.rs:57` | Ad-hoc fallible constructors; `KeyError` leaks `getrandom::Error` |
| P3-3 | Low | `err-source-chain` | `datamodel.rs:38-40`, `container.rs:184-197`, `wrap.rs:27-41`, `shamir.rs:80-94`, `keys.rs:18-24` | Backend error causes are discarded |
| P3-4 | Low | `own-borrow-over-clone`, `mem-zero-copy`, `anti-clone-excessive` | `datamodel.rs:77-115`, `attest.rs:65-88` | Deep JSON cloning on every CID computation |
| P3-5 | Low | `api-common-traits`, `lint-pedantic-selective` (`clippy::missing_fields_in_debug`) | `shamir.rs:195-201` | `Share`'s manual `Debug` omits non-secret fields |
| P3-6 | Low | `mem-boxed-slice`, `mem-reuse-collections`, `perf` | `wrap.rs:43-68`, `keys.rs:125-127`, `container.rs:332-357` | Fixed-size `Vec`s and per-chunk 1 MiB buffer allocation |
| P3-7 | Low | `lint-pedantic-selective`, `doc-cargo-metadata`, `doc-examples-section` | `Cargo.toml:5-11`, crate manifests, public API docs | Pedantic lint debt, missing Cargo metadata, no doc examples |
| P3-8 | Low | `test-proptest-properties`, `test-criterion-bench` | `crates/keytog-core/tests/` | No property-based or benchmark tests |
| P3-9 | Low | `err-no-unwrap-prod`, `err-result-over-panic` | `examples/dump_blobs.rs:22,37-49` | Example panics on user input and I/O |

## Detailed Findings

### P2-1 — Raw identifier primitives and an unvalidated DID

`ObjectContext` stores `vault_id` and `object_id` as indistinguishable
`[u8; 16]` values and `epoch` as a raw `u64` (`container.rs:66-74`). A caller can
accidentally swap the two IDs; the compiler cannot catch it, and the resulting
AAD binds the wrong context. `attest::content_cid` accepts
`repository: &str` without checking that it is a DID (`attest.rs:60-64`), and
`BlobInput.cid` is an unvalidated `&str` (`adversary.rs:40-44`).

Recommendation:

- Add `VaultId`, `ObjectId`, `Epoch`, and `Did` (or `Repository`) newtypes.
- Parse/validate at the API boundary; keep raw bytes private to `build_aad`.
- Add constructors so callers cannot mix the fields by position.

### P2-2 — Unchecked arithmetic and indexing in the container

`seal_object_with_rng` relies on invariants for unchecked subtraction and slice
indexing (`container.rs:339-350`):

```rust
let remaining = true_plaintext_len - offset as u64;
buffer[HEADER_LEN..HEADER_LEN + take]
    .copy_from_slice(&plaintext[offset..offset + take]);
```

`open_object` repeats the pattern (`container.rs:416-430`), and the only final
consistency check is `debug_assert_eq!(offset, plaintext.len())` at
`container.rs:364`. The current `chunk_count_for_len` and `MAX_CHUNKS` checks
make the code safe today, but a future change to bucket or loop logic turns this
into a release-mode underflow or panic.

Recommendation:

- Use `checked_sub`/`checked_add` and `split_at`/`get_mut` instead of raw
  indexing.
- Return `ContainerError::TooLarge` or `InvalidHeader` on an invariant break.
- Replace the `debug_assert_eq!` with a real check.

### P3-1 — Public input structs are not forward-compatible

`BlobInput` (`adversary.rs:39-55`) and `ObjectContext` (`container.rs:65-75`)
have all-public fields and no constructors. Adding a field is a breaking change.
`ZoneId` (`container.rs:47-55`) is an exhaustive public enum. `ObjectHeader`
still exposes `true_plaintext_len` as a public field even though `Debug` redacts
it; if a public accessor is ever added, this should become private first.

Recommendation: add constructors/builders and `#[non_exhaustive]`, or document
that these structs are version-locked.

### P3-2 — Ad-hoc fallible constructors and `KeyError` leaking `getrandom`

Several conversions use named functions rather than `TryFrom`:

- `RootSeed::from_slice` returns `Option` (`keys.rs:42-49`).
- `XWingPublicKey::from_bytes` returns `Result` (`keys.rs:117-121`).
- `Share::decode` returns `Result` (`shamir.rs:141`).
- `KeyEnvelope::from_parts` returns `Result` (`wrap.rs:57`).

`RootSeed::generate` and the other secret newtypes return `getrandom::Error`
directly (`keys.rs:59-63`), while the other modules map entropy failures to
their own error types.

Recommendation: implement `TryFrom` alongside the named constructors, add
`KeyError::Entropy`, and return `Result<Self, KeyError>` from `generate`.

### P3-3 — Backend error causes are discarded

`DataModelError::Encoding` collapses any `atproto_dasl` error
(`datamodel.rs:38-40`). `ContainerError::Encrypt`/`Decrypt`,
`WrapError::Seal`/`Open`, `ShamirError::Split`/`Combine`, and
`KeyError::InvalidPublicKey` do the same. This makes local debugging harder.

Recommendation: preserve the source with `#[source]` or an internal cause field
where the underlying type implements `std::error::Error`; keep public messages
generic where crypto detail should not escape. `AttestError::DataModel` already
does this correctly.

### P3-4 — Deep JSON cloning on the attestation path

`DataModel::from_json` clones every number, string, and map key into a parallel
tree (`datamodel.rs:77-115`). `content_cid` also clones the entire record and
metadata maps before removing fields (`attest.rs:65-88`). This doubles memory and
allocation count for large records.

Recommendation: consider a borrowed `DataModelRef<'a>` using `&'a str` and
`&'a [Value]`, or a serializer adapter over `&Value`; at minimum, document the
cost and add a size-sensitive benchmark.

### P3-5 — `Share`'s manual `Debug` omits fields

`shamir.rs:195-201` prints only `id` and the redacted value. `threshold`,
`count`, and `set_id` are non-secret and useful for diagnostics. Use
`finish_non_exhaustive()` to make the omission explicit, or include those
fields. Clippy's pedantic pass flags this as `missing_fields_in_debug`.

### P3-6 — Fixed-size `Vec`s and per-chunk allocation

`KeyEnvelope` stores exact-size fields as `Vec<u8>` (1120 and 48 bytes,
`wrap.rs:43-68`), `XWingPublicKey::to_bytes` returns a `Vec` (1216 bytes,
`keys.rs:125-127`), and `Share::encode` returns a `Vec` for exactly 44 bytes.
`Box<[u8]>` or fixed arrays would express the invariants better and avoid spare
capacity. Separately, `seal_object_with_rng` allocates and zeroizes a fresh
1 MiB `Zeroizing<Vec<u8>>` per chunk (`container.rs:332-357`); reuse one buffer
outside the loop.

### P3-7 — Lint, documentation, and Cargo metadata debt

The default CI is clean, but the strict pass shows:

- `doc_markdown` warnings for `ATProto`, `XWing`, `CIDv1`,
  `ChaCha20Poly1305`, and similar names.
- `single_match_else` in `adversary.rs:225`.
- `use_self` in `datamodel.rs:72-73`.
- `similar_names` for `seen`/`seed` in `shamir.rs:331-349`.
- `missing_const_for_fn` for `is_clean`, `padded_chunk_count`, `Share::id`,
  `Entropy::new`, and the `inner` accessors.

`Cargo.toml:5-11` and the crate manifests omit `repository`, `readme`,
`keywords`, `categories`, and `documentation`. Public APIs also have no
`# Examples` or doctests.

Recommendation: enable selected lints at workspace level rather than the whole
pedantic group, for example:

```toml
[workspace.lints.clippy]
correctness = "deny"
missing_fields_in_debug = "warn"
redundant_clone = "warn"
needless_pass_by_value = "warn"
```

Add the missing package metadata and runnable examples for the core public
functions.

### P3-8 — No property-based or benchmark tests

The KATs and adversarial tests are strong. `DataModel` encoding,
`chunk_count_for_len`, and `padded_chunk_count` are good proptest targets,
especially map ordering, float rejection, optional base64 padding, and
chunk-count boundaries. A small criterion benchmark for 1 MiB seal/open would
make the per-chunk allocation and zeroization cost visible.

### P3-9 — Example panics on user input

`examples/dump_blobs.rs:22` parses the object count with `expect`, and the I/O
path uses `expect` (`37-49`). This is acceptable for a developer verification
aid, but if it becomes user-facing, return `Result`/`ExitCode` per
`err-result-over-panic`.

## Rule Coverage

| Area | Result |
|---|---|
| Ownership/borrowing | Good: slices and borrows in public APIs; no `&Vec<T>`/`&String`; clones are confined to the JSON model and tests. |
| Error handling | Good: `thiserror`, `# Errors` sections, no `unwrap`/`expect` in production; source-chain and `KeyError` gaps noted. |
| Memory | Mostly good: `with_capacity` where sizes are known; deep JSON clones and fixed-size `Vec`s noted. |
| Unsafe | Pass: `#![forbid(unsafe_code)]` plus workspace `unsafe_code = "forbid"`; no unsafe blocks. |
| API design | Good `must_use`, `#[non_exhaustive]` on error enums and `InspectionReport`; newtype and input-struct gaps noted. |
| Async/concurrency | Not applicable: synchronous, single-threaded, pure crate. |
| Numeric/arithmetic | Mostly widening casts; container arithmetic should be checked. |
| Type safety | Newtypes used for secrets and keys; raw context IDs and DID strings remain. |
| Trait/generics | No custom trait hierarchy; generic bounds are appropriate. |
| Serde | Hard dependency is justified by the public `serde_json::Value` API; no feature-gating opportunity without a typed record API. |
| Pattern matching | Good use of `matches!`, `let ... else`, and exhaustive matches; one `single_match_else` style warning. |
| Collections | Good choices: `BTreeMap` for canonical map data, `HashMap` for CRC buckets, `Vec` for sequences. |
| Naming | Consistent with the skill's conventions. |
| Testing | Strong KAT and adversarial coverage; property and benchmark tests missing. |
| Documentation | All public items documented with `# Errors`; examples and Cargo metadata missing. |
| Observability | Not applicable: no logging in the pure crate; secret `Debug`/`Display` redaction is good. |
| Performance | Release profile is tuned (`LTO`, `codegen-units = 1`); deep clones and per-chunk allocation are the main costs. |
| Linting | Format/clippy/test CI gates pass; selective pedantic lints are not enabled. |
| Project structure | Workspace, MSRV, CI, and module layout are sound; package metadata needs completion. |
| Anti-patterns | No production `unwrap`/panic, no `&Vec`/`&String`, no over-abstraction, no type erasure. |

## Recommended Order

1. **P2-1 and P2-2 before Phase 2** hardens the context/AAD API and the
   container arithmetic while the storage layer is still being built.
2. **P3-1 and P3-2** next, because they change the public API surface.
3. **P3-5, P3-7, and P3-9** are cheap and can land opportunistically.
4. **P3-4 and P3-6** after profiling or when large-record performance matters.
5. **P3-8** alongside the Phase 2 test expansion.

Each fix should carry a regression test: a swapped-context test for P2-1, a
boundary/overflow test for P2-2, `TryFrom`/error tests for P3-2, source-chain
assertions for P3-3, and a property test for the data model and chunk math.
