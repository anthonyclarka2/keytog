# Rust Skills Review: `keytog` Rust Code

**Date:** 2026-11-04
**Updated:** 2026-11-05 (pass 2 folded in; `N-*` IDs are new in pass 2)
**Scope:** All Rust under `crates/` (about 4,100 lines), workspace
manifests, CI, examples, and integration tests.
**Skill:** `rust-skills` (265 rules across 26 categories).
**Status:** Review only; no code changes. Findings are a code-quality backlog,
not a phase gate unless stated.

## Verdict

No critical or high-severity rule violations. The code is idiomatic,
security-aware, and well tested.

Pass 2 adds one medium finding and downgrades the two pass-1 medium findings:

- **N-1 (medium, new):** `split_with_rng` leaves secret share bytes in freed
  heap blocks. This breaks the zeroizing rule in `AGENTS.md` and contradicts the
  recovery-shares row in `CONTEXT.md`. Fix it first; the change is small.
- **P2-1 and P2-2 (low, was medium):** swapped context IDs fail closed, and the
  container arithmetic is safe today. Both fixes are still cheapest before
  Phase 2 adds callers.

The rest is low-priority API, performance, documentation, dependency, and lint
debt.

Baseline gates, re-run 2026-11-05:

```text
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked        # 107 passed
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

A stricter pass reports 38 warnings in `keytog-core`:

```text
cargo clippy --workspace --all-targets --locked \
  -- -W clippy::pedantic -W clippy::nursery
```

Most of those are `doc_markdown`; the substantive ones are called out below.

## Findings

`P2-*` and `P3-*` come from pass 1 and keep their IDs, so references still
resolve. `N-*` are new in pass 2. `O-1` is an open question. A severity marked
`was` changed in pass 2.

| ID | Severity | Rule(s) | Location | Finding |
|---|---|---|---|---|
| N-1 | Medium (new) | `mem-with-capacity`; AGENTS.md zeroizing rule | `shamir.rs:98`, `:255-258`, `:280` | Secret share bytes survive in freed heap blocks during `split`; `Share` derives `Clone` |
| P2-1 | Low (was Medium) | `api-newtype-safety`, `type-newtype-ids`, `api-parse-dont-validate` | `container.rs:66-74`, `attest.rs:60-64`, `adversary.rs:40-44` | Raw context IDs and an unvalidated DID string |
| P2-2 | Low (was Medium) | `num-overflow-explicit`, `err-result-over-panic`, `const-block` | `container.rs:24-40`, `:339-364`, `:416-430`, `:451-453`, `:490-492` | Container invariants are implicit: arithmetic, constants, dead error branches |
| P3-1 | Low | `api-non-exhaustive`, `pat-exhaustive-enum` | `adversary.rs:39-56`, `container.rs:46-75`, `:225` | Public input structs lack constructors; AAD-bound types stay exhaustive |
| P3-2 | Low | `conv-tryfrom-fallible`, `api-parse-dont-validate`, `err-custom-type` | `keys.rs:42-49`, `:59-63`, `:117-121`, `shamir.rs:141`, `container.rs:118-137` | Ad-hoc fallible constructors; fixed-size input parsed late |
| P3-3 | Low | `err-source-chain` | `datamodel.rs:51`, `:61`, `shamir.rs:270-348` | Backend error causes discarded where a source would help |
| P3-4 | Low | `own-borrow-over-clone`, `mem-zero-copy`, `anti-clone-excessive` | `datamodel.rs:77-115`, `attest.rs:65-88` | Deep JSON cloning on every CID computation |
| P3-5 | Low | `api-common-traits`, `lint-pedantic-selective` | `shamir.rs:195-201` | `Share` manual `Debug` omits non-secret fields |
| P3-6 | Low | `mem-boxed-slice`, `mem-reuse-collections`, `perf-profile-first` | `wrap.rs:43-68`, `keys.rs:125-127`, `shamir.rs:118-129`, `container.rs:334`, `:454-466`, `:493-503` | Fixed-size `Vec`s; three 1 MiB allocations and two copies per sealed chunk |
| P3-7 | Low | `lint-workspace-lints`, `lint-pedantic-selective`, `doc-cargo-metadata`, `doc-examples-section` | `Cargo.toml`, `keytog-core/src/lib.rs:6-7`, crate manifests | Lint, metadata, and example debt |
| P3-8 | Low | `test-proptest-properties`, `test-criterion-bench` | `crates/keytog-core/tests/` | No property or benchmark tests |
| P3-9 | Low | `err-no-unwrap-prod`, `err-result-over-panic` | `examples/dump_blobs.rs:22`, `:37-49` | Example panics on user input and I/O |
| N-2 | Low (new) | none direct; closest `unsafe-send-sync-manual` | `keys.rs:184-186`, `:222` | `ZeroizeOnDrop` marker depends on a transitive feature |
| N-3 | Low (new) | `proj-pub-crate-internal`, `api-common-traits` | `container.rs:82-90`, `nonce.rs:17-40`, `adversary.rs:116-120` | Public surface wider than callers need; stale nonce doc |
| N-4 | Low (new) | `coll-map-choice`, `perf-entry-api` | `adversary.rs:199-236` | Equality classes use a hand-rolled CRC partition |
| N-5 | Low (new) | `trait-blanket-impl`, `type-generic-bounds` | `entropy.rs:33,67,94`, `container.rs:294`, `shamir.rs:223`, `wrap.rs:104` | Entropy bound repeated six times |
| N-6 | Low (new) | none; AGENTS.md dependency rule | `Cargo.toml`, `Cargo.lock`, `.github/workflows/ci.yml` | 12 duplicate crate majors; no audit, deny, or doc gate; redundant serde request |
| O-1 | Open | none | `datamodel.rs:81-82` | Integers beyond ±(2^53 - 1) are encoded; no vector covers them |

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

Cross-document: CONTEXT.md's recovery-shares row (line 114) says "Zeroizing the
polynomial closes the last heap copy of split material." N-1 shows that is false
for `split_with_rng`. This review does not edit CONTEXT.md; correct it in the N-1
change. `plans/ROADMAP.md` (code-quality backlog) now matches this review.

## Detailed Findings

### N-1 — Secret share bytes survive reallocation in `split_with_rng` (Medium, new)

`split_with_rng` starts each share as `vec![id]` (capacity 1) and pushes its 32
value bytes one at a time (`shamir.rs:257`, `:280`). A standalone check of this
growth path reallocates at lengths 2, 9, 17, and 33 (capacities 8, 16, 32, 64).
Each reallocation frees a block that holds partial share bytes, and nothing
zeroes that memory. `Zeroizing<Vec<Vec<u8>>>` (`shamir.rs:255`) wipes only the
final buffers. The freed 32-capacity block holds 31 of each share's 32 value
bytes, so an attacker who reads freed heap after a split can recover 31 of the
32 seed bytes from any three shares. Impact needs memory disclosure, but the
break is direct: it violates AGENTS.md's rule to keep secret material in
zeroizing types. Found by inspection; the freed-memory leak is not reproduced.

`to_vsss_share` already reserves 33 bytes (`shamir.rs:183`); `split_with_rng`
does not. The same class of problem was fixed for the vsss-rs polynomial in
commit `1337657` (`plans/REVIEW-2026-11-04.md`, item 1). The share buffers were
outside that fix. The polynomial itself is fine: `Polynomial::create` for `Vec`
allocates exact size, and `fill` writes in place (`vsss-rs-6.0.1/src/polynomial.rs:119-122`,
`:16-42`).

Recommendation:

- Build each share in a buffer that never grows: `Vec::with_capacity(33)` per
  share, or fixed `Zeroizing<[u8; 33]>` values (`mem-with-capacity`). The fixed
  form also removes the length check at `shamir.rs:286` and the literal `33`.
- Pin with the existing `share_encoding_v1_is_pinned` and
  `any_three_of_five_reconstruct_the_seed`. They check output, not memory.
  Wiping freed memory cannot be tested in safe Rust under `forbid(unsafe_code)`,
  so the guard is the structural change plus a comment at the site.
- `Share` derives `Clone` (`shamir.rs:98`). `RootSeed`, `EpochKey`, `ObjectDek`,
  and `XWingPrivateKey` do not. Each clone is wiped on drop, so this limits
  copies rather than leaking them. Dropping `Clone` means `combine` must borrow
  shares (for example `impl Borrow<Share>`), because the tests clone shares to
  build subsets. Decide before changing it.
- Correct CONTEXT.md's recovery-shares row in the same change.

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

### O-1 — Integers beyond the JS safe range (open)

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

## Rule Coverage

| Area | Result |
|---|---|
| Ownership/borrowing | Good: slices and borrows in public APIs; no `&Vec<T>`/`&String`. `Share` is the only secret type that derives `Clone` (N-1). |
| Error handling | Good: `thiserror`, `# Errors` sections, no `unwrap`/`expect`/`panic!` outside tests. Dead error branches (P2-2), named-constructor errors (P3-2), and coarse AEAD/HPKE errors (P3-3) noted. |
| Memory | One medium gap: `split_with_rng` does not reserve its share buffers, so freed blocks keep secret bytes (N-1). Deep JSON clones and per-chunk copies noted (P3-4, P3-6). |
| Unsafe | Pass: `#![forbid(unsafe_code)]` plus workspace `unsafe_code = "forbid"`; no unsafe blocks. A manual `ZeroizeOnDrop` marker depends on a feature flag (N-2). |
| API design | Good `must_use` and `#[non_exhaustive]` on error enums and `InspectionReport`. Newtype gaps (P2-1), input-struct gaps (P3-1), and surface wider than needed (N-3). |
| Async/concurrency | Not applicable: synchronous, single-threaded, pure crate. |
| Numeric/arithmetic | Container arithmetic is correct today but implicit (P2-2). Integer range across the data model is open (O-1). |
| Type safety | Newtypes for secrets and keys. Raw context IDs and DID strings remain (P2-1). `ZoneId` maps to its wire byte with `as` (P3-1). |
| Trait/generics | No custom trait hierarchy. The entropy bound is repeated six times (N-5). |
| Serde | Hard dependency justified by the public `serde_json::Value` API. keytog requests `derive` but uses no derive macros; `atproto-dasl` enables it anyway (N-6). |
| Pattern matching | Good: `matches!`, `let ... else`, exhaustive matches. The `ZoneId` wire mapping uses `as` rather than an exhaustive match (P3-1). |
| Collections | Good: `BTreeMap` for data-model maps, `Vec` for sequences. The CRC-bucketed equality count is more complex than needed (N-4). |
| Naming | Consistent with the skill's conventions. |
| Testing | Strong KAT and adversarial coverage; property and benchmark tests missing (P3-8). The `ZeroizeOnDrop` test checks only that the impl exists (N-2). |
| Documentation | Public items documented with `# Errors`. Stale nonce doc (N-3). No examples or Cargo metadata (P3-7). |
| Observability | Not applicable: no logging in the pure crate; secret `Debug`/`Display` redaction is good. |
| Performance | Release profile tuned (`LTO`, `codegen-units = 1`). Per-chunk copies and allocations are the main cost (P3-6). Measure before changing (P3-8). |
| Linting | Format, clippy, test, and check gates pass. Workspace lints exist; selective pedantic lints are not enabled (P3-7). |
| Project structure | Workspace, MSRV, CI, and module layout are sound. Package metadata is incomplete (P3-7). CI lacks audit, deny, and doc gates (N-6). |
| Anti-patterns | No production `unwrap`/`expect`/`panic!`, no `&Vec`/`&String`, no over-abstraction, no type erasure. |

## Recommended Order

1. **N-1 first.** It is the only medium finding, the change is small and
   self-contained, and it breaks a rule the repo says it meets. Land it with the
   CONTEXT.md correction. It must land before Phase 4 creates real shares.
2. **P2-1 and P2-2 before Phase 2**, together with **N-3 and P3-1**. All four
   change public or near-public surface, which is cheapest to change before
   callers exist.
3. **N-2, N-5, and N-6.** Cheap hygiene: pin or drop the marker, one blanket-bound
   trait, and the CI gates.
4. **P3-2, P3-3, and N-4.** Constructors, error sources, and the adversary
   simplification.
5. **P3-5, P3-7, and P3-9.** Cheap; land opportunistically.
6. **P3-8** alongside the Phase 2 test expansion, then **P3-4 and P3-6** against
   the benchmark it provides.
7. **O-1** before Phase 2 signs record CIDs.

Each fix should carry a regression test, or say why it cannot:

- N-1: the KAT pins (`share_encoding_v1_is_pinned`,
  `any_three_of_five_reconstruct_the_seed`) guard output. Freed-memory wiping is
  structural and not testable in safe Rust.
- P2-1: a swapped-pair test that returns `Authentication`.
- P2-2: a bound test that every accepted input pads to at most `MAX_CHUNKS`, and a
  64-chunk seal and open round trip (mark it `#[ignore]` if the default run is
  too slow).
- P3-2: `TryFrom` and length-boundary tests at 31, 32, and 33 bytes.
  `from_slice_accepts_only_thirty_two_bytes` moves to `TryFrom`.
- P3-3: source-chain assertions wherever a source is kept.
- N-4: a count test with groups of different sizes, as above.
- O-1: vectors at the integer boundaries, once the reference behaviour is known.
- P3-8: a property test for the data model and chunk math.
