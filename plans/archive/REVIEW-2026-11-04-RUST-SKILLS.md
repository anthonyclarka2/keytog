# Rust Skills Review: `keytog` Rust Code

**Date:** 2026-11-04
**Updated:** 2026-11-05 (pass 2 folded in; `N-*` IDs are new in pass 2)
**Resolved:** 2026-11-05. All findings are fixed and `O-1` is closed; see
Resolution.
**Scope:** All Rust under `crates/` (about 4,100 lines), workspace
manifests, CI, examples, and integration tests.
**Skill:** `rust-skills` (265 rules across 26 categories).
**Status:** The review is complete. `N-1` landed in `015a445`; the pass-2 fixes
landed in the 2026-11-05 pass-2 commit.

## Verdict

No critical or high-severity rule violations were found. The code was
idiomatic, security-aware, and well tested.

Pass 2 added one medium finding and downgraded the two pass-1 medium findings to
low. All findings are fixed:

- **N-1:** shares are written in place, so no freed block holds share bytes.
- **P2-1 and P2-2:** typed context IDs; explicit container invariants.
- **P3-*:** API, error, memory, performance, lint, metadata, and test debt.
- **N-2 through N-6:** marker, surface, equality count, entropy bound, and
  CI/dependency hygiene.
- **O-1:** integers outside ±(2^53 - 1) are rejected, matching the reference.

Baseline gates, re-run 2026-11-05:

```text
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked        # 122 passed
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

Benchmark baseline, `cargo bench -p keytog-core --bench keytog -- --quick`:

```text
tck-frame/seal_1_mib       5.04 ms
tck-frame/open_1_mib       2.29 ms
record_cid_1k_fields      70.1 us
content_cid_1k_fields     72.4 us
```

A stricter pass reported 38 warnings in `keytog-core` before the fixes:

```text
cargo clippy --workspace --all-targets --locked \
  -W clippy::pedantic -W clippy::nursery
```

Most of those were `doc_markdown`; the substantive ones are called out below.

## Findings

`P2-*` and `P3-*` come from pass 1 and keep their IDs, so references still
resolve. `N-*` are new in pass 2. `O-1` was an open question and is now closed.
A severity marked `was` changed in pass 2.

| ID | Status | Severity | Rule(s) | Location (pre-fix) | Finding |
|---|---|---|---|---|---|
| N-1 | Fixed (`015a445`) | Medium (new) | `mem-with-capacity`; AGENTS.md zeroizing rule | `shamir.rs:101`, `:262-266`, `:291` | Secret share bytes survived in freed heap blocks during `split` |
| P2-1 | Fixed | Low (was Medium) | `api-newtype-safety`, `type-newtype-ids`, `api-parse-dont-validate` | `container.rs:66-74`, `attest.rs:60-64`, `adversary.rs:40-44` | Raw context IDs and an unvalidated DID string |
| P2-2 | Fixed | Low (was Medium) | `num-overflow-explicit`, `err-result-over-panic`, `const-block` | `container.rs:24-40`, `:339-364`, `:416-430`, `:451-453`, `:490-492` | Container invariants are implicit: arithmetic, constants, dead error branches |
| P3-1 | Fixed | Low | `api-non-exhaustive`, `pat-exhaustive-enum` | `adversary.rs:39-56`, `container.rs:46-75`, `:225` | Public input structs lack constructors; AAD-bound types stay exhaustive |
| P3-2 | Fixed | Low | `conv-tryfrom-fallible`, `api-parse-dont-validate`, `err-custom-type` | `keys.rs:42-49`, `:59-63`, `:117-121`, `shamir.rs:141`, `container.rs:118-137` | Ad-hoc fallible constructors; fixed-size input parsed late |
| P3-3 | Fixed | Low | `err-source-chain` | `datamodel.rs:51`, `:61`, `shamir.rs:270-348` | Backend error causes discarded where a source would help |
| P3-4 | Fixed | Low | `own-borrow-over-clone`, `mem-zero-copy`, `anti-clone-excessive` | `datamodel.rs:77-115`, `attest.rs:65-88` | Deep JSON cloning on every CID computation |
| P3-5 | Fixed | Low | `api-common-traits`, `lint-pedantic-selective` | `shamir.rs:195-201` | `Share` manual `Debug` omits non-secret fields |
| P3-6 | Fixed | Low | `mem-boxed-slice`, `mem-reuse-collections`, `perf-profile-first` | `wrap.rs:43-68`, `keys.rs:125-127`, `shamir.rs:118-129`, `container.rs:334`, `:454-466`, `:493-503` | Fixed-size `Vec`s; three 1 MiB allocations and two copies per sealed chunk |
| P3-7 | Fixed | Low | `lint-workspace-lints`, `lint-pedantic-selective`, `doc-cargo-metadata`, `doc-examples-section` | `Cargo.toml`, `keytog-core/src/lib.rs:6-7`, crate manifests | Lint, metadata, and example debt |
| P3-8 | Fixed | Low | `test-proptest-properties`, `test-criterion-bench` | `crates/keytog-core/tests/` | No property or benchmark tests |
| P3-9 | Fixed | Low | `err-no-unwrap-prod`, `err-result-over-panic` | `examples/dump_blobs.rs:22`, `:37-49` | Example panics on user input and I/O |
| N-2 | Fixed | Low (new) | none direct; closest `unsafe-send-sync-manual` | `keys.rs:184-186`, `:222` | `ZeroizeOnDrop` marker depends on a transitive feature |
| N-3 | Fixed | Low (new) | `proj-pub-crate-internal`, `api-common-traits` | `container.rs:82-90`, `nonce.rs:17-40`, `adversary.rs:116-120` | Public surface wider than callers need; stale nonce doc |
| N-4 | Fixed | Low (new) | `coll-map-choice`, `perf-entry-api` | `adversary.rs:199-236` | Equality classes use a hand-rolled CRC partition |
| N-5 | Fixed | Low (new) | `trait-blanket-impl`, `type-generic-bounds` | `entropy.rs:33,67,94`, `container.rs:294`, `shamir.rs:223`, `wrap.rs:104` | Entropy bound repeated six times |
| N-6 | Fixed | Low (new) | none; AGENTS.md dependency rule | `Cargo.toml`, `Cargo.lock`, `.github/workflows/ci.yml` | 12 duplicate crate majors; no audit, deny, or doc gate; redundant serde request |
| O-1 | Closed | Open | none | `datamodel.rs:81-82` | Integers beyond ±(2^53 - 1) were encoded; no vector covered them |

## Resolution

`N-1` landed in `015a445`. The rest landed in the 2026-11-05 pass-2 commit.

- **N-1:** `split_with_rng` creates the shares first and writes each evaluated
  byte into `share.value[index]`, a `Zeroizing<[u8; 32]>`. No intermediate buffer
  exists. `Share` keeps `Clone`; each copy is `ZeroizeOnDrop`.
- **P2-1:** `VaultId` and `ObjectId` newtypes. `ZoneId` keeps an exhaustive wire
  map. A swapped-pair test asserts `Authentication`. `repository` stays `&str`:
  a stricter parser could reject what the reference accepts.
- **P2-2:** `seal` and `open` walk input with `split_at` and bounds-checked
  `get_mut`, `MAX_CHUNKS` is a compile-time power-of-two assertion, `AAD_LEN` is
  derived from its fields, `TAG_LEN` is named, `padded_chunk_count` checks the
  padded bound, and the key/nonce conversions use typed arrays. The unreachable
  `ContainerError::Decrypt` variant is gone.
- **P3-1:** `BlobInput` has `new`/`with_*` builders and is `#[non_exhaustive]`.
  `ZoneId::wire_byte` is an exhaustive `match`. `ObjectContext` is documented as
  version-locked and stays exhaustive.
- **P3-2:** `TryFrom<&[u8]>` for the secret newtypes, `XWingPublicKey`, and
  `Share`; `KeyError::InvalidLength` and `KeyError::Entropy`; `generate` returns
  `KeyError`; fixed-size headers and shares parse with `split_first_chunk`.
- **P3-3:** `DataModelError::Encoding` keeps its `atproto_dasl` source.
  `vsss-rs::Error` implements `Display` but not `std::error::Error`, so
  `ShamirError` stays coarse, as do the AEAD and HPKE errors.
- **P3-4:** `DataModelRef` borrows strings, numbers, and keys.
  `record_cid_from_object` lets `content_cid` strip `signatures` without cloning
  the record; only the small metadata object is copied. The bench covers both.
- **P3-5:** `Share`'s `Debug` includes `threshold`, `count`, `set_id`, and `id`,
  and redacts only `value`.
- **P3-6:** `KeyEnvelope` holds arrays, `XWingPublicKey::to_bytes` returns
  `[u8; 1216]`, and `Share::encode` returns `Zeroizing<[u8; 44]>`. Sealing
  encrypts in place with `AeadInOut`, and opening reuses one scratch buffer.
- **P3-7:** the workspace sets `publish = false`, so package metadata is not
  required. Selected lints are enabled at workspace level, duplicate crate
  attributes are gone, and the core APIs have doctests.
- **P3-8:** proptest properties cover chunk math and integer ranges; criterion
  covers 1 MiB seal/open and record/content CIDs.
- **P3-9:** the example returns `Result` and propagates parse, crypto, and I/O
  errors.
- **N-2:** `x-wing` is a direct dependency with the `zeroize` feature, so the
  manual marker's premise is stated in this workspace.
- **N-3:** `ObjectHeader` is `pub(crate)`, the `nonce` module is private, and
  `AdversaryInspector` derives `Debug, Clone, Copy`.
- **N-4:** equality classes use `HashMap<&[u8], u64>`; a multi-group test covers
  groups of three, two, and one.
- **N-5:** a crate-private `ByteSource` trait replaces the six repeated bounds.
- **N-6:** CI runs `cargo deny check` (advisories, licenses, bans, and sources)
  and a `cargo doc -D warnings` step, and a daily workflow rechecks advisories;
  the redundant serde `derive` request is removed. `p256` 0.14 removes the
  duplicate RustCrypto generations and the affected `crypto-bigint 0.5` line
  (RUSTSEC-2026-0387; see below).
- **O-1:** `datamodel` rejects integers outside ±(2^53 - 1) with
  `DataModelError::IntegerOutOfRange`. Four reference vectors and unit/property
  tests cover the boundary.

### RUSTSEC-2026-0387

`cargo deny` flagged `crypto-bigint < 0.7.6` (secret-dependent timing variability
in subtraction, zero counting, division, and Montgomery multiplication). The tree
reached it only through `p256` 0.13. `p256` 0.14.0 uses `elliptic-curve` 0.14.3
and `crypto-bigint` 0.7.10, so the affected line is gone and the tree resolves one
RustCrypto generation.

`ecdsa` 0.17 changed `Signature::normalize_s` to always return a normalized
signature. `verify_low_s` now detects high-S by comparing the normalized value
with the original instead of testing `Option::is_some`. The RFC 6979 and
high-S tests pass unchanged. MSRV 1.90 still builds.

## Pass 2 comparison

Confirmed: P3-4, P3-5, P3-8, P3-9, and the lint list in P3-7. P3-6 holds for
fixed-size `Vec`s; its per-chunk cost is larger than pass 1 said. The
production-code check holds: no `unwrap`, `expect`, `panic!`, or `assert!`
appears outside `#[cfg(test)]`. The only production assertion is
`debug_assert_eq!` at `container.rs:364`.

Severity changed: P2-1 and P2-2 from medium to low. The reasons are in their
sections.

Corrected:

- The `KeyError` row in P3-2. `KeyError` has one variant. The `getrandom` leak
  is the return type of `RootSeed::generate` and the other secret newtypes.
- `correctness = "deny"` in P3-7. Clippy already denies that group by default,
  so the line changes nothing.
- The package-metadata advice in P3-7. Metadata matters only if the crates are
  published. CONTEXT.md does not decide that; D2 covers the NSID namespace.
- `ObjectHeader` in P3-1. No public function exposes it, so it can become
  `pub(crate)` now (N-3). Pass 1 treated it as a future problem.

Narrowed:

- P3-1. `ObjectContext` and `ZoneId` feed the frozen AAD. Changing their shape is
  a format change, so `#[non_exhaustive]` adds no compatibility protection.
- P3-2. `KeyEnvelope::from_parts` takes two fields and stays a named constructor.
- P3-3. AEAD and HPKE errors stay coarse on purpose.

Added: N-1 through N-6, and O-1.

Cross-document: CONTEXT.md's recovery-shares row (line 114) said "Zeroizing the
polynomial closes the last heap copy of split material." N-1 showed that was false
for `split_with_rng`. The N-1 change corrected the row. `plans/archive/ROADMAP.md`
(code-quality backlog) matches this review.

## Detailed Findings

The sections below record the pre-fix analysis. Line references may be stale
after the fixes; Resolution lists what changed.

### N-1 — Secret share bytes survived reallocation in `split_with_rng` (Medium, new; fixed)

**Status:** fixed 2026-11-05. `split_with_rng` creates the `Share` values first
and writes each evaluated byte straight into `share.value[index]`, a
`Zeroizing<[u8; 32]>`. No intermediate buffer exists, so nothing can reallocate
and free a block holding share bytes. The share value length is the named
constant `SHARE_VALUE_LEN`. `Share` keeps `Clone`: each copy is `ZeroizeOnDrop`,
and `combine` takes `&[Share]`, so callers must be able to build a threshold
subset. CONTEXT.md's recovery-shares row now says the same.

Before the fix, `split_with_rng` started each share as `vec![id]` (capacity 1)
and pushed its 32 value bytes one at a time. A standalone check of that growth
path reallocates at lengths 2, 9, 17, and 33 (capacities 8, 16, 32, 64). Each
reallocation freed a block holding partial share bytes, and nothing zeroed that
memory. The `Zeroizing` wrapper on the outer `Vec` wiped only the final buffers. The freed 32-capacity block held 31 of each share's
32 value bytes, so an attacker who read freed heap after a split could recover 31
of the 32 seed bytes from any three shares. Impact needs memory disclosure, but
the break was direct: it violated AGENTS.md's rule to keep secret material in
zeroizing types. Found by inspection; the freed-memory leak was not reproduced.

The related backend problem was fixed for the vsss-rs polynomial in commit
`1337657` (`plans/archive/REVIEW-2026-11-04.md`, item 1). The polynomial itself is fine:
`Polynomial::create` for `Vec` allocates exact size, and `fill` writes in place
(`vsss-rs-6.0.1/src/polynomial.rs:119-122`, `:16-42`).

Verification: `share_encoding_v1_is_pinned` and the 2-of-5 candidate tests still
pass, so the RNG draw order and share bytes are unchanged. Wiping freed memory
cannot be tested in safe Rust under `forbid(unsafe_code)`, so the guard is the
structural change plus the comment at the site.

### P2-1 — Raw identifier primitives and an unvalidated DID (Low; was Medium)

`ObjectContext` stores `vault_id` and `object_id` as `[u8; 16]` and `epoch` as
`u64` (`container.rs:66-74`). Swapping the two IDs at one call site does not
corrupt data silently: the AAD mismatch fails closed with
`ContainerError::Authentication`. `rejects_context_transfer_and_wrong_dek`
(`container.rs:814-847`) changes one field at a time and never swaps a pair. The
risk is a caller bug that shows up at open time, so the severity is low. The
newtypes are still cheapest before Phase 2 adds callers.

`attest::content_cid` takes `repository: &str` unchecked (`attest.rs:60-64`). A
DID type helps only if it follows the ATProto DID grammar. A stricter local
parser could reject inputs the reference accepts, so validate only against a
grammar that `atproto-dasl` or the reference supplies. `BlobInput.cid`
(`adversary.rs:40-44`) is an opaque store label that the analyzer checks only for
emptiness. Leave it as `&str`.

Recommendation:

- Add `VaultId([u8; 16])` and `ObjectId([u8; 16])` newtypes. Add `Epoch(u64)`
  only if it earns its keep. Keep raw bytes private to `build_aad`.
- Add a regression test: sealing with (vault A, object B) and opening with
  (vault B, object A) returns `Authentication`. The newtypes stop the positional
  mix-up at compile time; the test still pins the AAD binding for values.

### P2-2 — Container invariants are implicit (Low; was Medium)

`seal_object_with_rng` computes `true_plaintext_len - offset as u64` and slices
`plaintext[offset..offset + take]` (`container.rs:339-350`). `open_object`
repeats the pattern (`container.rs:416-430`). Both are safe today. `offset`
only advances by amounts bounded by the remaining length, and
`chunk_count_for_len` and `MAX_CHUNKS` bound the loop. The only final check is
`debug_assert_eq!(offset, plaintext.len())` (`container.rs:364`), which release
builds drop. A later loop change would wrap the `u64` subtraction silently
(overflow checks are off in release) and then panic on the slice.

Pass 2 adds three points:

- Constants state their invariants only in comments. `padded_chunk_count`
  (`container.rs:262-270`) rounds up with `next_power_of_two()` and checks only
  the input against `MAX_CHUNKS`. With a non-power-of-two `MAX_CHUNKS` such as
  100, sealing would emit 128-chunk objects that `open_object` rejects
  (`container.rs:387-392`). `CHUNK_PLAINTEXT_LEN` (`container.rs:24`) hides the
  tag length as a bare `16`, and `AAD_LEN` (`container.rs:33`) is a literal `90`
  that equals the sum of its fields.
- Some error branches cannot fire. `XChaCha20Poly1305::new_from_slice` and
  `XNonce::try_from` (`container.rs:451-453`, `:490-492`) take a `&[u8; 32]` and
  a `&[u8; 24]`. `hybrid-array` implements `From<[T; N]>` for its `Array`
  (`hybrid-array-0.4.15/src/lib.rs:747`), so the nonce conversion can be
  infallible. The length checks in `seal_chunk` (`container.rs:447-449`,
  `:467-469`) and `open_chunk` (`:482-484`) repeat checks their callers already
  make.

Recommendation:

- Walk the input with `split_at`. Each step takes `min(rest.len(), capacity)`,
  so no offset can go wrong. A non-empty `rest` after the loop returns an error.
  This replaces the `debug_assert_eq!` with a check that release builds keep.
- Add `const { assert!(MAX_CHUNKS.is_power_of_two()) }` and check the padded count
  against `MAX_CHUNKS`. Name the tag length, and derive `AAD_LEN` from its parts
  or assert it.
- Use typed array conversions for the key and nonce. Delete the unreachable
  branches, or keep them as `debug_assert!`.
- Regression tests are listed under Recommended Order.

### P3-1 — Public input structs and version-locked AAD types (Low)

`BlobInput` (`adversary.rs:39-56`) has public fields and no constructor, so adding
a field breaks callers. The integration tests build it with a struct literal
(`tests/adversary.rs`).

`ObjectContext` and `ZoneId` (`container.rs:46-75`) are different. Their fields
feed the frozen 90-byte AAD. Adding a field or changing a wire value changes the
format, not just the API, so `#[non_exhaustive]` adds no compatibility protection
for them. `build_aad` also maps `zone_id as u8` (`container.rs:225`), so a new
variant compiles without a wire byte.

`ObjectHeader` is covered in N-3.

Recommendation:

- `BlobInput`: add `BlobInput::new(bytes, cid)` with setters for the optional
  fields, and mark the struct `#[non_exhaustive]`. Update the test helper.
- `ZoneId`: move the wire mapping into a `match` (`pat-exhaustive-enum`), so a
  new variant fails to compile until it has a byte.
- `ObjectContext`: keep the fields public and exhaustive, and record them as
  version-locked in `CONTEXT.md` once the team accepts that.

### P3-2 — Ad-hoc fallible constructors and late fixed-size parsing (Low)

Three named constructors return `Option` or `Result` where `TryFrom` fits
(`conv-tryfrom-fallible`):

- `RootSeed::from_slice` returns `Option` (`keys.rs:42-49`).
- `XWingPublicKey::from_bytes` returns `Result` (`keys.rs:117-121`).
- `Share::decode` returns `Result` (`shamir.rs:141`).

`KeyEnvelope::from_parts` (`wrap.rs:57`) takes two fields. A named constructor is
the right shape for it.

Pass 1 said `KeyError` leaks `getrandom::Error`. That is wrong. `KeyError` has one
variant, `InvalidPublicKey` (`keys.rs:18-24`). The leak is the return type of
`RootSeed::generate` and the other secret newtypes (`keys.rs:59-63`), while the
other modules map entropy failures to their own error types.

Fixed-size input is also parsed late. `ObjectHeader::decode` checks the length,
then calls `try_into().map_err(...)` four times (`container.rs:118-137`), and
`Share::decode` does the same for the checksum (`shamir.rs:147-151`). After the
length check, none of those error arms can fire. `open_chunk` repeats the pattern
for the nonce (`container.rs:486-488`). Parse once into a fixed-size array at the
boundary (`api-parse-dont-validate`), or use `split_first_chunk` and
`split_last_chunk`.

Recommendation:

- Implement `TryFrom<&[u8]>` alongside `RootSeed::from_slice`,
  `XWingPublicKey::from_bytes`, and `Share::decode`. Add `KeyError::InvalidLength`
  for the secret newtypes, add `KeyError::Entropy`, and return
  `Result<Self, KeyError>` from `generate`.
- Parse fixed-size inputs into arrays at the boundary.

### P3-3 — Backend error causes are discarded (Low)

`DataModelError::Encoding` discards the `atproto_dasl` error (`datamodel.rs:51`,
`:61`). `ShamirError::Split` and `Combine` discard `vsss-rs` errors
(`shamir.rs:270`, `:273`, `:287`, `:348`). These are the sites where a cause
would help debugging.

The AEAD and HPKE sites are coarse on purpose: `ContainerError::Encrypt` and
`Decrypt`, and `WrapError::Seal` and `Open`. `aead::Error` carries no detail, and
`Authentication` and `Open` should not say which check failed. Keep them coarse.
`AttestError::DataModel` already keeps its source (`attest.rs:32-33`).

Recommendation: preserve the source with `#[source]` where the backend error type
implements `std::error::Error` and carries no secret-dependent detail. Check
`atproto-dasl`'s encode error and the `vsss-rs` error type before adding it.

### P3-4 — Deep JSON cloning on the attestation path (Low)

`DataModel::from_json` clones every number, string, and map key into a parallel
tree (`datamodel.rs:77-115`). `content_cid` also clones the entire record and
metadata maps before removing fields (`attest.rs:65-88`). This doubles memory and
allocation count for large records.

Recommendation: consider a borrowed `DataModelRef<'a>` using `&'a str` and
`&'a [Value]`, or a serializer adapter over `&Value`; at minimum, document the
cost and add a size-sensitive benchmark.

### P3-5 — `Share`'s manual `Debug` omits fields (Low)

`shamir.rs:195-201` prints only `id` and the redacted value. `threshold`,
`count`, and `set_id` are non-secret and useful for diagnostics. Use
`finish_non_exhaustive()` to make the omission explicit, or include those
fields. Clippy's pedantic pass flags this as `missing_fields_in_debug`.

### P3-6 — Fixed-size `Vec`s and per-chunk copies (Low)

Fixed-size `Vec`s: `KeyEnvelope` stores 1120 and 48 bytes as `Vec<u8>`
(`wrap.rs:43-68`). `XWingPublicKey::to_bytes` returns a `Vec` for 1216 bytes
(`keys.rs:125-127`). `Share::encode` returns a `Zeroizing<Vec<u8>>` for 44 bytes
(`shamir.rs:118-129`). Arrays or `Box<[u8]>` state the length in the type.

Per-chunk cost (from reading the code, not profiling): `seal_object_with_rng`
allocates a zeroed 1 MiB buffer per chunk (`container.rs:334`). `seal_chunk`
then builds a second 1 MiB ciphertext `Vec` (`:454-462`) and copies it into a
third buffer (`:464-466`). `open_chunk` allocates the decrypted output per chunk
(`:493-503`). A sealed chunk therefore costs three 1 MiB allocations and two
extra 1 MiB copies. The cipher is also rebuilt for every chunk (`:451`, `:490`);
that cost is small.

Recommendation: keep one `CHUNK_TOTAL_LEN` buffer per object for sealing. Write
the nonce and plaintext into it, encrypt the body in place with
`AeadInPlace::encrypt_in_place_detached` (aead 0.6.1, `aead-0.6.1/src/lib.rs:339`),
and append the tag. For opening, reuse one scratch buffer and decrypt in place.
That costs one copy in and no allocation per chunk, because `open_object` takes
`&[Vec<u8>]`. Build the cipher once per object. Measure with the P3-8 benchmark
before and after (`perf-profile-first`).

### P3-7 — Lint, documentation, and Cargo metadata debt (Low)

The default CI is clean. The strict pass shows:

- `doc_markdown` on names such as `ATProto`, `XWing`, `CIDv1`, and
  `ChaCha20Poly1305`.
- `single_match_else` at `adversary.rs:225`. N-4 removes it.
- `use_self` at `datamodel.rs:72-73`.
- `similar_names` for `seen` and `seed` at `shamir.rs:331-349`.
- `missing_const_for_fn` (nursery) for `is_clean`, `padded_chunk_count`,
  `Share::id`, `Entropy::new`, and the `inner` accessors. Adding `const` to a
  public function is cheap but permanent: removing it later breaks callers. Take
  it only on private functions.

Workspace lints already exist. The root `Cargo.toml` sets
`[workspace.lints.rust]` `unsafe_code = "forbid"` and `missing_docs = "warn"`,
and `[workspace.lints.clippy]` `all = "warn"`. `keytog-core/src/lib.rs:6-7`
repeats the first two. Keep one source (`lint-workspace-lints`).

`correctness = "deny"`, proposed in pass 1, is already clippy's default, so it
changes nothing. Drop it.

Package metadata (`repository`, `readme`, `keywords`, `categories`,
`documentation`) matters only if the crates are published. CONTEXT.md does not
decide that, and D2 covers the NSID namespace, not crate publication. Decide
first. If the crates stay private, set `publish = false` and skip the metadata
(`doc-cargo-metadata`).

Public APIs have no `# Examples` sections or doctests (`doc-examples-section`).

Recommendation: enable these lints at workspace level, selected rather than the
whole pedantic group:

```toml
[workspace.lints.clippy]
missing_fields_in_debug = "warn"
redundant_clone = "warn"
needless_pass_by_value = "warn"
```

Add `# Examples` to the core public functions. Add package metadata only if the
crates are published.

### P3-8 — No property-based or benchmark tests (Low)

The KATs and adversarial tests are strong. `DataModel` encoding,
`chunk_count_for_len`, and `padded_chunk_count` are good proptest targets,
especially map ordering, float rejection, optional base64 padding, and
chunk-count boundaries. A small criterion benchmark for 1 MiB seal and open gives
the baseline for P3-6 and makes the per-chunk allocation and zeroization cost
visible. New dev-dependencies (`proptest`, `criterion`) need a `CONTEXT.md` note
under AGENTS.md's dependency rule.

### P3-9 — Example panics on user input (Low)

`examples/dump_blobs.rs:22` parses the object count with `expect`, and the I/O
path uses `expect` (`37-49`). This is acceptable for a developer verification
aid, but if it becomes user-facing, return `Result`/`ExitCode` per
`err-result-over-panic`.

### N-2 — `ZeroizeOnDrop` marker depends on a transitive feature (Low, new)

`keys.rs:184-186` declares `impl ZeroizeOnDrop for XWingPrivateKey {}` by hand.
The claim holds only because the inner `x_wing::DecapsulationKey` has a `Drop`
impl that zeroizes (`x-wing-0.1.1/src/lib.rs:245-248`), and that impl exists only
with x-wing's `zeroize` feature. `cargo tree -e features -i x-wing` shows the
feature enabled today. If a future `hpke` stops enabling it, the marker still
compiles and states a guarantee the code no longer has. The test at
`keys.rs:222` checks only that the impl exists, so it cannot catch that change.

Recommendation: either pin the feature in `keytog-core`'s manifest
(`x-wing = { version = "0.1.1", features = ["zeroize"] }`; the crate is already in
the tree, and the new edge goes in `CONTEXT.md` under AGENTS.md's dependency rule),
or drop the marker. Keep the comment at `keys.rs:184-185` either way, since it
names the dependency the claim relies on. No skill rule covers this directly.
`unsafe-send-sync-manual` is the closest: a manual marker impl needs its invariant
written down, and this invariant lives in another crate's feature set.

### N-3 — Public surface wider than callers need (Low, new)

- `container::ObjectHeader` (`container.rs:82-90`) is `pub` with public fields. No
  public function takes, returns, or exposes it: `SealedObject` keeps it private,
  and `open_object` returns only plaintext. Make it `pub(crate)`
  (`proj-pub-crate-internal`).
- `nonce::generate_nonce` and `NonceError` (`nonce.rs:17-35`) are public and used
  only by the module's own tests. Sealing draws nonces through
  `generate_nonce_with_rng` and `OsEntropy`. The doc on
  `generate_nonce_with_rng` (`nonce.rs:39-40`) says public sealing uses
  `generate_nonce`, which is wrong. Remove both, or make them `pub(crate)` and move
  the tests to `OsEntropy`. Fix the doc either way.
- `adversary::AdversaryInspector` (`adversary.rs:116-120`) is a unit struct used as
  a namespace, and it has no `Debug` (`api-common-traits`). Make `analyze` a free
  function, or derive `Debug, Clone, Copy` and keep the type. No skill rule decides
  between them.

Recommendation: make these changes in the same change as P3-1, since they touch
the same public surface.

### N-4 — Equality classes use a hand-rolled CRC partition (Low, new)

`count_equality_classes` (`adversary.rs:202-236`) buckets blobs by CRC-32 and then
partitions each bucket with nested comparisons. Its doc (`adversary.rs:199-201`)
says the CRC key keeps 1 MiB blobs from being held twice. A `HashMap<&[u8], u64>`
keyed by the input slices copies nothing either, so that justification does not
need the CRC step. The nested loop also triggers `single_match_else`
(`adversary.rs:225`).

Recommendation: count with a `HashMap<&[u8], u64>` and `entry`, then count values
of 2 or more (`coll-map-choice`, `perf-entry-api`). Cost: one hash pass over each
blob, linear in total bytes. The existing tests cover one duplicate pair
(`duplicate_blobs_form_one_equality_class`, `tests/adversary.rs:143-155`) but no
case with several groups of different sizes. Add one: three copies of A, two of
B, and one C should report two classes.

### N-5 — Entropy bound repeated six times (Low, new)

The bound `S: FnMut(&mut [u8]) -> Result<(), getrandom::Error>` appears at
`entropy.rs:33`, `:67`, and `:94`, `container.rs:294`, `shamir.rs:223`, and
`wrap.rs:104`. The `Source` alias (`entropy.rs:13`) is a fn pointer, so it cannot
take the capturing test closures and does not replace the bound.

Recommendation: define a crate-private trait with a blanket impl:

```rust
pub(crate) trait ByteSource: FnMut(&mut [u8]) -> Result<(), getrandom::Error> {}

impl<F> ByteSource for F where F: FnMut(&mut [u8]) -> Result<(), getrandom::Error> {}
```

Then write `S: ByteSource` at each site (`trait-blanket-impl`,
`type-generic-bounds`). The error type then changes in one place.

### N-6 — Dependency duplicates and CI gaps (Low, new)

`cargo tree -d` lists 12 crates that resolve to two majors: `block-buffer`,
`const-oid`, `cpufeatures`, `crypto-common`, `digest`, `ff`, `generic-array`,
`getrandom`, `hmac`, `rand_core`, `sha2`, and `syn`. The split follows two
RustCrypto generations. `p256` 0.13 pulls the digest 0.10, sha2 0.10, rand_core
0.6, and getrandom 0.2 line. `hpke` 0.15 and `chacha20poly1305` 0.11 pull digest
0.11, sha2 0.11, rand_core 0.10, and getrandom 0.4. Each duplicate adds compile
time and audit surface. Removing them means upgrading or replacing `p256`, which
is a decision, not a cleanup.

CI (`.github/workflows/ci.yml`) runs fmt, clippy, test, check, and MSRV. It has
no `cargo audit` or `cargo deny` step and no `cargo doc` step with
`-D warnings`. The doc build passes today.

The workspace `serde` entry requests `derive`, and `keytog-core` inherits it. No
derive macro for serde appears in `crates/` (grep, 2026-11-05). `atproto-dasl`
also enables `derive` (`cargo tree -e features -i serde`), so removing the request
from keytog changes nothing in the build. Remove it only so the manifest states
the real need.

Recommendation:

- Add an advisory check to CI: `cargo deny` (advisories; duplicate versions as
  informational) or `cargo audit`. A crypto repo should gate advisories.
- Add `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` to CI.
- Treat the duplicate majors as a dependency decision, not churn. Record the
  outcome in `CONTEXT.md`.

## Open Questions

### O-1 — Integers beyond the JS safe range (open; closed 2026-11-05)

**Resolution:** `@atproto/lex-json` and `@atproto/lex-cbor` 0.1.7 in strict mode
reject 2^53 and -2^53 with `Invalid non-integer number`, and accept ±(2^53 - 1).
`datamodel` now rejects magnitudes above 2^53 - 1 with
`DataModelError::IntegerOutOfRange`. The pinned vectors `integer-safe-max`,
`integer-safe-min`, `integer-unsafe`, and `integer-unsafe-negative` come from the
regenerated script output, and unit plus property tests cover the boundary.
`atproto-dasl`'s `int64_range_only` stays false because the data-model check runs
before the encoder.

`datamodel.rs:81-82` passes every JSON number that is not a float to the encoder.
`serde_json` holds values up to `u64::MAX` and down to `i64::MIN`, so values beyond
±(2^53 - 1) are encoded. `atproto-dasl`'s `to_vec` takes no config and uses the
default, where `int64_range_only` is `false` (`atproto-dasl-0.14.5/src/drisl/config.rs:145`).
No vector covers integers beyond ±(2^53 - 1) (`tests/vectors/atproto_record_cids.json`),
and `scripts/lex_cbor_vectors.mjs` does not mention integer range.

Question: does the ATProto data model, or `@atproto/lex-cbor` in strict mode,
accept those integers? Settle it before Phase 2 signs record CIDs. Then add
vectors for the accepted boundary (2^53 - 1, 2^53, and `u64::MAX`) and for any
rejection, and set `int64_range_only` or an explicit range check to match.

Answered 2026-11-05; see Resolution.

## Rule Coverage

| Area | Result |
|---|---|
| Ownership/borrowing | Good: slices and borrows in public APIs; no `&Vec<T>`/`&String`. `Share` is the only secret type that derives `Clone`; each copy is `ZeroizeOnDrop`. |
| Error handling | Good: `thiserror`, `# Errors` sections, no `unwrap`/`expect`/`panic!` outside tests. `TryFrom` at the boundary, sources where the backend implements `Error`, and deliberately coarse AEAD/HPKE errors. |
| Memory | Good: shares are written in place; the data model borrows its input; the record is not cloned for content CIDs; sealing encrypts in place and opening reuses one scratch buffer. |
| Unsafe | Pass: no unsafe blocks. Workspace `unsafe_code = "forbid"`. `x-wing`'s `zeroize` feature is pinned, so the manual `ZeroizeOnDrop` marker has a stated premise. |
| API design | Good: `must_use`, `#[non_exhaustive]` on error enums, `InspectionReport`, and `BlobInput`; builders; typed context IDs. |
| Async/concurrency | Not applicable: synchronous, single-threaded, pure crate. |
| Numeric/arithmetic | Container invariants are explicit (`split_at` walk, final non-empty check, compile-time power-of-two assert, padded bound). The data model enforces ±(2^53 - 1). |
| Type safety | Newtypes for secrets, keys, and context IDs. `ZoneId` maps to its wire byte with an exhaustive `match`. `repository` stays `&str` on purpose. |
| Trait/generics | One crate-private `ByteSource` blanket trait replaces six repeated bounds. |
| Serde | Hard dependency justified by the public `serde_json::Value` API. keytog no longer requests `derive`; `atproto-dasl` enables it. |
| Pattern matching | Good: `matches!`, `let ... else`, exhaustive matches, including `ZoneId::wire_byte`. |
| Collections | Good: `Vec` for data-model entries, `HashMap` for equality classes. |
| Naming | Consistent with the skill's conventions. |
| Testing | KATs, adversarial tests, property tests for chunk math and integer ranges, and criterion benchmarks. |
| Documentation | Public items documented with `# Errors`; core flows have doctests. `publish = false` means package metadata is not required. |
| Observability | Not applicable: no logging in the pure crate; secret `Debug`/`Display` redaction is good. |
| Performance | Release profile tuned (`LTO`, `codegen-units = 1`). Baseline: seal 1 MiB 5.04 ms, open 2.29 ms, record CID 70.1 us. |
| Linting | Format, clippy, test, check, and doc gates pass. Selected lints are enabled at workspace level; duplicate crate attributes are gone. |
| Project structure | Workspace, MSRV, CI, and module layout are sound. `publish = false`; CI has advisories and doc gates. |
| Anti-patterns | No production `unwrap`/`expect`/`panic!`, no `&Vec`/`&String`, no over-abstraction, no type erasure. |

## Completed Order

1. **N-1** (`015a445`) with the CONTEXT.md correction.
2. **P2-1, P2-2, N-3, and P3-1**, before Phase 2 adds callers.
3. **N-2, N-5, and N-6.**
4. **P3-2, P3-3, and N-4.**
5. **P3-5, P3-7, and P3-9.**
6. **P3-8**, then **P3-4 and P3-6**.
7. **O-1**, before Phase 2 signs record CIDs.

Regression tests and guards:

- N-1: `share_encoding_v1_is_pinned` and `any_three_of_five_reconstruct_the_seed`
  guard output. Freed-memory wiping is structural and not testable in safe Rust.
- P2-1: `swapped_context_ids_are_rejected`.
- P2-2: `every_valid_chunk_count_pads_within_the_limit` and the property test
  `chunk_count_covers_every_supported_length`.
- P3-2: `try_from_accepts_only_thirty_two_bytes` and the fixed-size decode paths.
- P3-5: `Share`'s `Debug` output is covered by the existing redaction test.
- N-4: `multiple_equality_classes_are_counted_once_per_group`.
- O-1: `integers_outside_the_safe_range_are_rejected`,
  `safe_integer_boundaries_encode`, the proptest integer properties, and four
  reference vectors.

## Follow-ups

- **`p256` floor (N-6, RUSTSEC-2026-0387):** keep `p256 >= 0.14.0`. It uses
  `crypto-bigint 0.7.10`; 0.13 pulled the affected 0.5 line. CI's advisory gate
  enforces this.
- **`content_cid` metadata copy (P3-4):** the record is borrowed; the small
  metadata object is still copied. Revisit only if metadata grows.
- **Reference vectors (O-1):** regenerate with `scripts/lex_cbor_vectors.mjs`
  when the pinned `@atproto/lex-*` version changes.
