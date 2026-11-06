# Upstream reports

**Status:** Submitted 2026-11-06. These files are archived copies of the posted
reports; do not re-post. The issue links in the table are canonical.

The posted reports contain no AI-assistance line. If the principal later decides
to disclose, edit the live issue rather than these copies. Re-check a report
before citing it in later work; upstream may have fixed the finding.

## Reports

| File | Target | Type | Upstream state at submission | Link |
| --- | --- | --- | --- | --- |
| `lex-json-cidv0-strict.md` | `bluesky-social/atproto` | New issue | Present in `@atproto/lex-json` 0.1.9 and `main` | [#5833](https://github.com/bluesky-social/atproto/issues/5833) |
| `lex-json-bytes-nonstrict.md` | `bluesky-social/atproto` | New issue | Present in `@atproto/lex-json` 0.1.9 and `main` | [#5832](https://github.com/bluesky-social/atproto/issues/5832) |
| `hpke-xwing-auth-panic.md` | `rozbb/rust-hpke` | New issue | Present in `hpke` 0.15.1 and `main` | [#127](https://github.com/rozbb/rust-hpke/issues/127) |
| `hpke-draft-citations.md` | `rozbb/rust-hpke` | New issue | Present in `hpke` 0.15.1 and `main` | [#126](https://github.com/rozbb/rust-hpke/issues/126) |
| `vsss-issue-26-comment.md` | `mikelodder7/vsss-rs` | Comment on #26 | #26 is open; 6.0.1 still drops the polynomial unwiped | [#26 comment](https://github.com/mikelodder7/vsss-rs/issues/26#issuecomment-6680342549) |

No report is drafted for `atproto-attestation`'s raw-JSON hashing: upstream
fixed it on `main` (`create_dagcbor_cid` in 0.15.0-rc.7). The 0.14.5 release
still has the old behavior, which is why keytog stays on the data-model path.

No report is drafted for `atproto-attestation`'s P-384 refusal: the crate
documents P-256/K-256 as its supported subset, and the badge.blue §9 wording
still needs a fresh check before calling it a defect.

## How the reports were checked

On 2026-11-06:

- Installed `@atproto/lex-json` 0.1.9 and `@atproto/lex-data` 0.1.10, then ran
  the reproductions against the published packages.
- Read `hpke` 0.15.1 and `rozbb/rust-hpke` `main`; the XWing `assert!` calls
  and the conflicting draft citations are still present.
- Read `vsss-rs` 6.0.1 and `mikelodder7/vsss-rs` `main`; the GF(256)
  `split_bytes_*` helpers still drop the polynomial unwiped.
- Read `ngerakines.me/atproto-crates` `main`; `atproto-attestation` now hashes
  through the data model and keeps the old encoding only for verification.
- Searched the three GitHub trackers for duplicate issues. `vsss-rs` #26 is the
  only match; the other four findings had no existing report.
