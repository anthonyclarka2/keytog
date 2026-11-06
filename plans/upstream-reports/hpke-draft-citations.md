SUBMITTED https://github.com/rozbb/rust-hpke/issues/126

RESULT: Repository owner does not accept LLM reports.

# X-Wing implementation cites conflicting draft revisions

**Target:** `rozbb/rust-hpke`
**Version:** `hpke` 0.15.1
**Checked against:** published 0.15.1 and `main` on 2026-11-06
**Type:** New issue

---

## Body

### Summary

The crate cites different revisions of the HPKE post-quantum draft in different
places. A reader cannot tell which revision the X-Wing implementation and its
known-answer vectors target.

### Version

`hpke` 0.15.1 (also present on `main`).

### Evidence

- `README.md` says the crate implements the pure PQ KEMs in
  `draft-ietf-hpke-pq-04` and the hybrid PQ KEMs in
  `draft-connolly-cfrg-xwing-kem-10`.
- `src/kem.rs` cites `draft-ietf-hpke-pq-04` §3.7 and
  `draft-connolly-cfrg-xwing-kem-10` §5.2 for `GenerateKeyPair`.
- `src/kem/xwing.rs` module docs cite
  `draft-ietf-hpke-pq-03`, and its KEM constants cite pq-03 §4.5 and
  §4.6.3.2.1.1. One comment also cites
  `draft-irtf-cfrg-concrete-hybrid-kems-02`.
- The X-Wing KAT fixture used by downstream users is
  `test-vectors/pq-6433c8f.json` from this repository. keytog records that the
  fixture is pq-03, because `hpke 0.15.1` cites pq-03 in `xwing.rs` but pq-04 in
  its README and `kem.rs`.

### Impact

A KAT can pass while the implementation targets a different revision than the
documentation claims. For keytog this blocks an interop claim: we can prove
agreement with the vendored fixture, but not with a named draft revision. This
is a documentation and traceability issue, not a runtime bug.

### Proposed fix

Name the implemented revision in one place (module docs and README), align the
citations, and state which draft the vendored vectors come from. If the
implementation is pq-03, update the README and `kem.rs`; if it is pq-04, update
`xwing.rs` and regenerate or re-label the KAT fixture.
