# Upstream report drafts

**Status:** Drafts only. Do not post. The principal decided on 2026-11-06 to
submit these personally, so every file here is written to be pasted into the
upstream issue tracker by hand.

The drafts contain no AI-assistance line. Add one only if the principal decides
to disclose it. Re-check the named version and the upstream default branch
before posting; upstream may have fixed a finding after 2026-11-06.

## Drafts

| File | Target | Type | Upstream state at draft time |
| --- | --- | --- | --- |
| `lex-json-cidv0-strict.md` | `bluesky-social/atproto` | New issue | Present in `@atproto/lex-json` 0.1.9 and `main` |
| `lex-json-bytes-nonstrict.md` | `bluesky-social/atproto` | New issue | Present in `@atproto/lex-json` 0.1.9 and `main` |
| `hpke-xwing-auth-panic.md` | `rozbb/rust-hpke` | New issue | Present in `hpke` 0.15.1 and `main` |
| `hpke-draft-citations.md` | `rozbb/rust-hpke` | New issue | Present in `hpke` 0.15.1 and `main` |
| `vsss-issue-26-comment.md` | `mikelodder7/vsss-rs` | Comment on #26 | #26 is open; 6.0.1 still drops the polynomial unwiped |

No report is drafted for `atproto-attestation`'s raw-JSON hashing: upstream
fixed it on `main` (`create_dagcbor_cid` in 0.15.0-rc.7). The 0.14.5 release
still has the old behavior, which is why keytog stays on the data-model path.

No report is drafted for `atproto-attestation`'s P-384 refusal: the crate
documents P-256/K-256 as its supported subset, and the badge.blue §9 wording
still needs a fresh check before calling it a defect.

## How the drafts were checked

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
