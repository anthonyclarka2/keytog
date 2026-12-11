# Beta live testing remainder on sulaco (Phase 7)

Track the remainder in [issue #182](https://github.com/anthonyclarka2/keytog/issues/182), which is open and blocked upstream. Issue [#183](https://github.com/anthonyclarka2/keytog/issues/183) is closed. Use [the isolated ATProto lab runbook](ATPROTO-TEST-LAB.md) and [the Cocoon qualification runbook](COCOON-TEST-LAB.md).

**Status:** PROPOSED. Remaining work only.
**Approval:** pending. Approve with `a` in the agent dashboard after review.

## Completed

Landed 2026-12-02. The full record is in git history for this file.

- Spaces Public Beta: `at:space/` URI migration (#110) and runtime capability checks for `@atproto/pds@0.6.1` (#101). Both closed.
- Unified beta live matrix on `sulaco`: all 10 red-team cases, source-loss PDS restore, and a zero-plaintext canary scan over `pds2`.
- Cocoon: CoreDNS lexicon delegation and concrete Keytog Space OAuth scopes passed against `ec9eb180`.
- S3 live probe against RustFS (#103).

## Tasks

- [ ] LIVE-T1 Cocoon full Keytog compatibility (#182)
  - `live_space_star` through `SpacePdsAdapter` is blocked. Cocoon `ec9eb180` emits `at://{did}/space/{type}/{skey}` and omits `spacesMigration` from `/xrpc/_health`.
  - Done when `live_space_star` passes against Cocoon, or when the gap is recorded with an upstream reference in [COCOON-TEST-LAB.md](COCOON-TEST-LAB.md).
- [ ] LIVE-T2 S3 live probe on B2 and R2 (#103 follow-up)
  - Blocked on provider credentials. The RustFS profile passed on 2026-12-02.
  - Done when `scripts/lab/test-s3` passes on the B2 and R2 profiles and the results are recorded in [S3-LIVE-COMPATIBILITY.md](S3-LIVE-COMPATIBILITY.md).

## Acceptance criteria

- Another operator can replay each tested scenario on `sulaco` from [ATPROTO-TEST-LAB.md](ATPROTO-TEST-LAB.md) and [COCOON-TEST-LAB.md](COCOON-TEST-LAB.md).
- Each scenario and profile reports `pass`, `fail`, or `blocked`, with expected and observed results. Each gap has a tracking issue.
- No live path is claimed as supported without a passing live run.
- `cargo test --workspace --locked` stays offline. Live probes remain `#[ignore]` or under `scripts/lab/`.
