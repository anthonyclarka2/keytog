# Beta encryption and permissions

The goal is to ship fresh beta vaults through the shared Rust application boundary (`crates/keytog-app`), localhost TCP API (`crates/keytog-api`), and CLI. Start with the local replica and owner-operated authority, then add authenticated remote delivery over `beta serve`. The private PDS testing ([issue #183](https://github.com/anthonyclarka2/keytog/issues/183)) and UI ([issue #184](https://github.com/anthonyclarka2/keytog/issues/184)) streams cut from the verified merge commit. Track this stream in [issue #176](https://github.com/anthonyclarka2/keytog/issues/176) and draft PR #177.

## Implementation status (2026-12-02)

- **Drafted in PR #177 (`codex/beta-encryption`, not yet merged to `dev`):** core policy (`beta_access`), versioned local authority journal and fencing (`beta_access_store`), replacement-share verification (`beta_recovery`, `beta_recovery_store`), identity-only OAuth and HTTPS browser enrollment (`beta_identity`, `beta_enrollment`, `beta_enrollment_sessions`, `beta_enrollment_https`), protected item framing (`beta_item`), local protected content delivery and cutover (`beta_content`), and `keytog beta` / `keytog beta content` CLI commands.
- **Remaining before merging PR #177 to `dev`:**
  1. Rebase `codex/beta-encryption` onto `dev` after #110 (`at:space/` URI migration) and #101 (`@atproto/pds@0.6.1` capability matrix) land.
  2. Add `crates/keytog-app` (shared application boundary, Public Town via `TownRepository`, two-tier anti-oracle `DenialReason`, single-active-session zeroization) and `crates/keytog-api` (`hyper` loopback TCP API + metadata-only SSE `GET /v1/events`), and route `keytog beta` CLI commands through `keytog-app`.
  3. Implement authenticated remote content transport on `beta serve` (per-request P-256 device signatures proxying protected ciphertext to/from `StorageAdapter`).
  4. Implement alpha-vault detection before mutation, offline/unreachable-authority fail-closed handling, and current-reference restore (`--new-vault` for older backups).
  5. Verify all 10 [access red-team cases](ACCESS-RED-TEAM.md), checked-in offline parity fixtures (`tests/fixtures/beta-access/`), workspace gates, and CLI startup.

## Decisions

- **Unified authority + replica topology:** The owner-operated authority (`AccessStore` / `beta serve`) owns policy, fences, freshness, and signed protected item manifests. PDSes (`PublicPdsAdapter`), Spaces (`SpacePdsAdapter`), S3 (`S3ReplicaAdapter`), and local directories plug into `ProtectedContent` strictly as untrusted ciphertext replicas.
- **Public Town reuse:** Public Town reads work anonymously and reuse the audited alpha `TownRepository` format directly against the public PDS, remaining readable with an explicit `"Authority unreachable — public Town only"` state when the private authority is offline. Restricted Town reads require active admission. A separately delegated `publisher` writes Town, and restricted publishing also requires Town admission.
- **Castle and Keep eligibility:** Castle eligibility requires an approved account and an issued Castle permission, which includes Town admission. Active Castle members can write. New members can read current group items. Narrow grants preserve their audience and permit a full principal to read and rotate the item.
- **Delegated custody boundary:** Verify account ownership using AT Protocol OAuth with the identity-only scope, then approve the verified DID and device keys. A delegated principal can verify and issue forward Town or Castle admission immediately, without holding or escrowing historical item DEKs. Granting access to historical items requires an actor already holding those wraps (a full principal / owner device or recovery quorum). Full principals manage revocation, delegation, publisher authority, and succession.
- **Authenticated remote content transport:** Contact the pinned, owner-operated authority (`beta serve`) for each protected operation. Remote devices authenticate every content/policy request with a per-request P-256 device signature (bound to `vaultId`, HTTP method, path, body digest, and a replay-protected timestamp/nonce; OAuth remains identity-only at enrollment). The authority enforces permission freshness and proxies protected ciphertext chunks to/from the configured `StorageAdapter`.
- **Fenced revocation and cutover:** Revoke Town and Castle access together on loss of Town admission. Fence reads and writes in affected protected zones, re-encrypt live items with fresh keys, then publish the new inventory and permissions atomically. The old key must fail against the current revision. Copies already delivered stay readable with their old keys.
- **Succession and recovery:** A successor joins as a full principal before removing the former owner's account, devices, publisher, and protected grants. A current recovery quorum can perform every principal action without an account. A replacement recovery generation requires proof from a three-share drill and five distinct per-file confirmations. Only a successful activation retires the previous generation.
- **Alpha detection and restore:** Detect alpha vaults before mutation and direct operators to alpha tools. Restore a beta vault in place only against an independently preserved current-state reference (`vaultId`, `revision`, `authorityStateCid`). Restore older beta data into a fresh vault (`--new-vault`) with fresh keys and an explicitly reviewed roster.
- **Shared app boundary and anti-oracle denials:** All clients (`keytog-cli`, `crates/keytog-tui`, `apps/web`, `apps/keytog-gui`) go through `crates/keytog-app`. `keytog-app` maintains strictly one active session at a time, zeroizing keys and plaintext on account switch or revocation. `DenialReason` gives explicit account/zone reasons (`UnverifiedAccount`, `MissingCastleKey`, `TownAdmissionRevoked`, `AuthorityUnreachable`, `RevocationFenceActive`, `InsufficientRecoveryShares`, `WrongAccountForDevice`) and collapses unauthorized per-item lookups uniformly to `ItemUnavailableOrDenied`.

## Milestones

1. Model approval, permission issuance, and authorized operations in core. Establish transition tests at the pure policy boundary. *(Drafted in PR #177.)*
2. Implement owner authority persistence, OAuth enrollment, protected framing, and local protected content operations. *(Drafted in PR #177.)*
3. Add `crates/keytog-app` (routing `TownRepository` for Public Town, `DenialReason`, single-active-session zeroization, and offline/alpha/restore guards) and `crates/keytog-api` (`hyper` loopback TCP API + metadata-only SSE `GET /v1/events`), and route `keytog beta` CLI commands through `keytog-app`.
4. Add per-request P-256 signed remote HTTPS content transport on `beta serve`, current-reference restore, and alpha-vault detection.
5. Verify all 10 [access red-team cases](ACCESS-RED-TEAM.md), checked-in offline fixtures (`tests/fixtures/beta-access/`), the four workspace checks, and CLI startup. Record the merge commit, fixture versions, and expected outcomes in [issue #183](https://github.com/anthonyclarka2/keytog/issues/183) and [issue #184](https://github.com/anthonyclarka2/keytog/issues/184).

## Durable transitions

| State owner | Transition | Commit and restart acceptance |
| --- | --- | --- |
| Vault authority | Approve device, then issue role or admission | Recheck actor and recipient at the committed revision. Crash or denial leaves no partial admission. |
| Protected delivery | Open or publish current item | Check the actor, revision, zone, and item scope at delivery or commit. Account switch and loss of authority deny further access and wipe open buffers. |
| Vault authority | Active to fenced to rekeyed | Commit the fence before staging. Atomically publish the checked inventory and new grants. Resume a fence after interruption. |
| Vault authority | One owner to overlap to former owner revoked | Verify successor credentials before overlap. Use a fenced key cutover to remove the former owner. |
| Recovery authority | Current to pending to replaced | Keep the old quorum active while collecting proof. Switch generations in one conditional commit after the drill and five confirmations. |
| Restore tooling | Verify replacement state before activation | Refuse stale state for same-vault restore. Require `--new-vault` for older data. |

## Local authority state format

The owner-only authority directory uses the local adapter's durable journal and interprocess lock. It is separate from the data replica. Its singleton record is `dev.keytog.betaAuthorityState/self`. Version 1 binds the policy to the repository DID and vault ID, with a positive decimal revision string. The policy contains per-DID device approvals, admission, privileged roles, and any active revocation fence. None of these records are for publication. Policy edits use the stored revision as a precondition. A policy-only edit cannot remove a fence. Ciphertext cutover needs an inventory-aware commit.

The recovery verifier tracks verification of replacement share files and counts a three-share reconstruction separately from five distinct confirmations. Private verification data uses SHA-256 over the existing versioned Shamir share encoding and binds to a durable pending record (`dev.keytog.betaRecoveryState/self`) and an account-independent principal credential.

## Identity-only OAuth & device enrollment

The login library accepts an independently resolved DID document and an operator-approved PDS and issuer pair. Before sending PAR, it verifies that the DID document identifies the approved PDS and that the PDS metadata identifies the approved issuer. The callback checks the redirect, issuer, original DPoP key, PKCE, expected subject, and explicit `atproto` scope, then returns the verified DID and drops the OAuth tokens.

`beta serve` exposes `/enrollment`, `POST /enrollment/begin`, and `GET /enrollment/callback` on its configured HTTPS origin, binding a signed `keytog/beta-device-enrollment/v1` request through a `__Host-keytog-enrollment` cookie and bounded one-use callback state. Approval advances the authority revision in one journaled write so replaying a request cannot approve another device.

## Protected item framing & content delivery

Use a fresh 32-byte data key for each protected item revision, reusing `tck-frame/v1` with Castle, Keep, and beta Restricted Town (zone byte `4`). Sign the DRISL-CBOR manifest with `keytog/beta-protected-item/v1` and wrap the data key per authorized device using `XWing` HPKE (`keytog/beta-protected-wrap/v1`).

The private authority stores `dev.keytog.betaProtectedItem/<hex object ID>` and owns inventory publication. Replicas store only encrypted chunks. Publication checks current authority, verifies recipient identities and encrypted chunk hashes, and reads back staged bytes before committing the inventory and revision.
