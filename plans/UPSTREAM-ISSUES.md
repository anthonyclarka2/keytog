# Upstream issues found by keytog

Defects in dependencies, found while building keytog. Each entry gives the
component, the evidence, the impact, and a proposed fix. Posted reports and
their issue links live in `plans/upstream-reports/`.

**Submitted.** On 2026-11-06 the principal posted all five reports. Each status
below links the filed issue; `plans/upstream-reports/` keeps the posted bodies.
The reports contain no AI-assistance line. Update these entries when upstream
responds or a release fixes a finding.

## 1. `atproto-attestation` 0.14.5 hashes raw JSON, not the ATProto data model

- **Component:** `atproto-attestation` 0.14.5 (`ngerakines.me/atproto-crates`).
- **Problem:** `create_attestation_cid` hashes the record's JSON form. A
  `{"$link": cid}` object is hashed as an ordinary map instead of CBOR tag 42.
  A `{"$bytes": base64}` object is hashed as a map instead of a byte string.
  The ATProto data model defines both mappings.
- **Evidence:** for the PHASE-0 KAT payload
  `{"kind": "post", "ref": {"$link": "bafyreiezfiv2kquv52fyefq2eqg7fwbybo2dfkkjbrho72mwh5mm44u7zq"}}`,
  the reference gives `bafyreidmut4tg3dzrv3usvypa4abizq24d76cp7l5rvxh5w62aooj2ypkq`,
  and keytog gives `bafyreigxtbrxcv3ee4anj4esm7zspelt564my5wtgombdrawt7p23kctkm`.
  Records without `$link`, `$bytes`, or floats match.
- **Impact:** attestations over such records do not verify across
  implementations. keytog follows the data model, so it will not match 0.14.5
  on these records.
- **Proposed fix:** encode the record with the data-model mapping before hashing,
  and add these records to the crate's tests.
- **Status:** Fixed upstream on `main` in the 0.15.0-rc.7 line:
  `create_attestation_cid` now uses `create_dagcbor_cid`, and the old structural
  encoding is kept only to verify existing attestations. The published 0.14.5
  still has the old behavior. No report drafted; keytog stays on its data-model
  path and can move to 0.15 when it is released.

## 2. `@atproto/lex-json` 0.1.9 accepts CIDv0 `$link` in strict mode

- **Evidence:** `{"$link": "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"}`
  yields a CID in strict mode. The data model blesses CIDv1 only. keytog rejects
  it (`links_must_be_supported_cidv1` in `datamodel.rs`).
- **Proposed fix:** reject CIDv0 `$link` in strict mode.
- **Status:** Submitted as
  [atproto#5833](https://github.com/bluesky-social/atproto/issues/5833). Open
  upstream fix PR
  [atproto#5982](https://github.com/bluesky-social/atproto/pull/5982)
  (2026-11-21) updates `parseSpecialJsonObject` so strict mode rejects CIDv0
  `$link` values (`cid.version === 1`). Once `#5982` merges and ships in
  `@atproto/lex-json`, regenerate `atproto_record_cids.json` to assert 13/13
  strict-mode agreement. Body: `plans/upstream-reports/lex-json-cidv0-strict.md`.

## 3. `@atproto/lex-json` 0.1.9 parses malformed `$bytes` as a map in non-strict mode

- **Evidence:** in the default (non-strict) mode, `{"sig": {"$bytes": "AAEC!w=="}}`
  and `{"sig": {"$bytes": "AAECAw="}}` both parse as ordinary maps. A consumer
  that encodes the result then hashes the literal map. Strict mode rejects both
  with `Invalid $bytes object`.
- **Impact:** a record with a corrupt byte string gets a valid-looking CID by
  default, so the corruption is silent.
- **Proposed fix:** throw in non-strict mode too, or make strict mode the default.
- **Status:** Submitted as
  [atproto#5832](https://github.com/bluesky-social/atproto/issues/5832).
  Present in `@atproto/lex-json` 0.1.9 and `main`; the default `jsonToLex` is
  non-strict, so a malformed `$bytes` object is left as a map. The report asks
  for the intended contract as well as a fix. Body:
  `plans/upstream-reports/lex-json-bytes-nonstrict.md`.

## 4. `hpke` 0.15.1 panics on authenticated X-Wing encapsulation

- **Component:** `hpke` 0.15.1, `src/kem/xwing.rs` (`encap_with_rng` and `decap`).
- **Problem:** both functions `assert!` that the sender key is `None` and panic
  otherwise. Both return `Result<_, HpkeError>`, so a caller should get an error.
- **Evidence:** `keytog-core/tests/kat_hpke.rs::xwing_panics_on_authenticated_encapsulation`.
- **Impact:** keytog uses Base mode only and never selects Auth mode, so keytog's
  API cannot reach this path. Other callers can crash the process.
- **Proposed fix:** return `HpkeError` for `OpModeS::Auth` and `OpModeR::Auth`.
- **Status:** Submitted as
  [rust-hpke#127](https://github.com/rozbb/rust-hpke/issues/127). Present in
  `hpke` 0.15.1 and `main`; `decap` and `encap_with_rng` still assert. Body:
  `plans/upstream-reports/hpke-xwing-auth-panic.md`.

## 5. `hpke` 0.15.1 cites conflicting X-Wing drafts

- **Problem:** `xwing.rs` cites draft-ietf-hpke-pq-03. The crate README cites
  draft-ietf-hpke-pq-04 and draft-connolly-cfrg-xwing-kem-10, and `kem.rs` cites
  xwing-kem-10 §5.2. No module names the revision it implements.
- **Impact:** a KAT cannot be tied to one revision without the vector's note.
  keytog's vector is pq-03 (CONTEXT.md, XWing draft revisions row).
- **Proposed fix:** name the implemented revision and keep the citations in step.
- **Status:** Submitted as
  [rust-hpke#126](https://github.com/rozbb/rust-hpke/issues/126). Present in
  `hpke` 0.15.1 and `main`; `xwing.rs` cites pq-03 while `README.md` and
  `kem.rs` cite pq-04. Body:
  `plans/upstream-reports/hpke-draft-citations.md`.

## 6. `vsss-rs` 6.0.1 drops the split polynomial without zeroizing it

- **Component:** `vsss-rs` 6.0.1, `src/gf256.rs`
  (`split_bytes_with_participant_ids_iter`, ~lines 667–677) and
  `src/polynomial.rs` (`Polynomial::fill`, ~lines 27–40).
- **Problem:** the split helper allocates a `Vec<GfShare>` polynomial whose
  intercept is each secret byte. `Polynomial::fill` writes the secret into that
  Vec. The `zeroize` feature is enabled, but the Vec is dropped normally, so the
  secret-derived coefficients are not wiped.
- **Evidence:** reading the 6.0.1 sources; `crates/keytog-core/src/shamir.rs`
  now drives `Polynomial` directly and keeps it in `Zeroizing` as a workaround.
- **Impact:** a process that splits a root seed can leave it in freed heap
  memory. keytog's own path no longer uses the helper.
- **Proposed fix:** zeroize the polynomial before returning from every
  `split_bytes_*` helper, or expose a caller-owned polynomial API.
- **Status:** Commented on
  [vsss-rs #26](https://github.com/mikelodder7/vsss-rs/issues/26#issuecomment-6680342549),
  opened 2026-07-07. Present in 6.0.1 and `main`; the GF(256) `split_bytes_*`
  paths use the same unwiped polynomial. Body:
  `plans/upstream-reports/vsss-issue-26-comment.md`.

## 7. `atproto-attestation` 0.14.5 rejects P-384, which badge.blue §9 lists

- **Problem:** `normalize_signature` rejects P-384. The research document says
  badge.blue §9 lists P-256, P-384, and K-256 (`plans/archive/RESEARCH-atproto-keybase.md`
  §1.6 item 3).
- **Impact:** a P-384 TAK signed by another implementation fails verification in
  this crate. keytog uses P-256 only, so its own records are not affected.
- **Caveat:** this review did not re-check the badge.blue §9 wording. Check it
  before any filing.
- **Status:** `atproto-attestation` on `main` intentionally supports only P-256
  and K-256 and documents that subset in `signature.rs`. No report drafted. If
  badge.blue §9 is confirmed to require P-384 acceptance from conforming
  verifiers, file this as a spec-compliance issue with that citation; until
  then it is a documented limitation, not a defect.
