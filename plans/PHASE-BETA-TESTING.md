# Beta live testing on sulaco

Track this stream in [issue #183](https://github.com/anthonyclarka2/keytog/issues/183). Use [the isolated ATProto lab runbook](ATPROTO-TEST-LAB.md) and [the Cocoon qualification runbook](COCOON-TEST-LAB.md).

## Topology and scope

- **Unified beta model:** The owner-operated authority (`AccessStore` / `beta serve`) owns policy, fences, freshness, and signed protected item manifests. PDSes (`PublicPdsAdapter`), Spaces (`SpacePdsAdapter`), and S3 (`S3ReplicaAdapter`) act strictly as untrusted ciphertext replicas behind `ProtectedContent`. Public Town uses `TownRepository` directly against the public PDS.
- **Spaces Public Beta (`@atproto/pds@0.6.1`, `fe4a2fe44c68`):** Migrate Space references and URIs to `at:space/{spaceDid}/{spaceType}/{skey}[/{authorDid}/{collection}/{rkey}]` (#110) and replace the static `SPACE_PUBLIC_BETA_HOSTS` list with runtime capability verification (`#atproto_kem` in DID doc + `/xrpc/_health` `spacesMigration` + HTTPS/non-loopback + `--ca-file` opt-in for private labs), keeping `SPACE_RETIRED_ALPHA_HOSTS` blocked and `StaleMatrix` fail-closed (#101).
- **Offline default:** Ordinary `cargo test --workspace --locked` runs remain completely offline; live probes stay `#[ignore]` or under `scripts/lab/`.

## Milestones

### Milestone 1 — Spaces Public Beta unblockers (parallel with #176)

1. **[Issue #110](https://github.com/anthonyclarka2/keytog/issues/110) (`at:space/` URI migration):** Updated `SpaceRef`, `RecordRoute::Space`, `keytog-core::star`, `space_cmd`, vectors, and tests to `at:space/{did}/{type}/{skey}` (PR #186), and passed the `sulaco` `KEYTOG_LAB_STAR_TEST` live STAR verification gate on 2026-12-02 against the pinned reference Spaces fixture (`1f510f8e`).
2. **[Issue #101](https://github.com/anthonyclarka2/keytog/issues/101) (Capability host check & `@atproto/pds@0.6.1` matrix):** Done and closed in PR #186 (`fe4a2fe44c68` matrix, runtime `#atproto_kem` + `/xrpc/_health` `spacesMigration` capability checks).

### Milestone 2 — Unified beta live matrix on `sulaco` (branches from `#176` merge commit)

1. Reproduce the isolated public baseline on `sulaco` with fresh synthetic accounts, recording source revision, image digests, and profile.
2. Exercise owner, member, delegate, successor, and outsider against the merged `keytog-app` + `beta serve` + PDS/Space replica stack across all 10 [access red-team cases](ACCESS-RED-TEAM.md):
   - Public Town anonymous read vs. restricted Town admitted-only read.
   - Revocation of Town entry invalidating retained Castle credentials against live ciphertext.
   - Authority-unreachable fail-closed behavior for protected zones while Public Town stays readable.
   - OAuth identity-only enrollment, delegate admission without historical DEK escrow, principal handover + former-owner revocation, and 3-of-5 recovery + 5-confirmation replacement.
   - Source-loss restore (current-state pin in place, `--new-vault` for older backups), verifying destination bytes/records and confirming denied reads emit zero plaintext.

### Milestone 3 — Independent storage providers

1. **[Issue #182](https://github.com/anthonyclarka2/keytog/issues/182) (Cocoon full Keytog compatibility):** On 2026-12-02, CoreDNS private DNS lexicon delegation (`_lexicon.keytog.dev` TXT -> 8 `dev.keytog.*` schemas) and concrete Keytog Space OAuth scopes (`dev.keytog.castleSpace`, `dev.keytog.keepSpace`) passed on `sulaco` against Cocoon `ec9eb180`. `live_space_star` via `SpacePdsAdapter` remains blocked by Cocoon `ec9eb180` emitting `at://{did}/space/{type}/{skey}` and omitting `spacesMigration` in `/xrpc/_health` (see [COCOON-TEST-LAB.md](COCOON-TEST-LAB.md)).
2. **[Issue #103](https://github.com/anthonyclarka2/keytog/issues/103) (S3 live-profile probe):** Added `crates/keytog-atproto/tests/live_s3.rs` (`KEYTOG_TEST_S3_CONFIG_FILE`), `S3ReplicaConfig::with_ca_trust`, `scripts/lab/test-s3`, and [S3-LIVE-COMPATIBILITY.md](S3-LIVE-COMPATIBILITY.md). Passed live on `sulaco` (2026-12-02) against RustFS (`ghcr.io/rustfs/rustfs@sha256:69bd3c4d8d79b74723bfd68c9fbd9085155d4d4b44a5a136d87502f3075cc68c`); B2 and R2 await provider credentials.

## Acceptance criteria

- Another operator can replay all tested scenarios on `sulaco` from [ATPROTO-TEST-LAB.md](ATPROTO-TEST-LAB.md) and [COCOON-TEST-LAB.md](COCOON-TEST-LAB.md).
- Each scenario and profile reports `pass`, `fail`, or `blocked` with expected and observed results, and every gap has a tracking issue.
- No live path is claimed supported without a passing live run.

## Parallelization

- Milestone 1 (`#110` then `#101`) lands on `dev` ahead of `#176`.
- Milestone 3 (`#182` and `#103`) can run in separate worktrees in parallel with Milestone 2 once `#110` and `#101` are on `dev`.
