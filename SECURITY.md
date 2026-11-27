# Security policy

## Status

`keytog` is a pre-alpha research prototype. It has not been independently
audited. **Do not use it to protect real secrets, production accounts, or other
people's data.**

Phases 0 through 4 are complete. The Phase 5 implementation has landed with
live-profile drills still open. Phase 6 is implemented as of 2026-11-26: the
adversarial harness, fuzz-corpus replay, S3 replica, `pk_recovery` re-split,
Space compatibility default, task-based usability suite, and release gate have
landed. The workspace suite is 927 passed plus 3 ignored live-profile tests. The
CLI reads and writes a local replica for Town, Castle, and Keep; PDS and Space
publication paths exist in `keytog-atproto` but are not wired through those zone
commands. Known-answer tests (KATs) show format compatibility with the named
references; they do not prove the absence of implementation flaws. Live-profile
and follow-up gaps are tracked in issues #101–#105; #106 and #107 are addressed.

## Production readiness

No version is production-ready. The release workflow
(`.github/workflows/release.yml`) blocks `v*` tags while the CLI compiles the
`dev.keytog` placeholder namespace and runs the full gates, `cargo deny`, MSRV
1.90, and a release build. The current CLI refuses `--production` while the
placeholder is compiled in. Writes are blocked by default unless the vault was
initialized with `--allow-placeholder-namespace`; every such write warns, and
read-only commands still work on a blocked-write vault.

Read the detail pages before deploying anything:

- [`docs/posture/production-readiness.md`](docs/posture/production-readiness.md)
  — release gate, reproducible-build note, and the pre-production checklist.
- [`docs/posture/leaks.md`](docs/posture/leaks.md) — timing, forward-only
  revocation, crypto-shred limits, computational recovery, and
  placeholder-namespace posture.
- [`docs/reference/town.md`](docs/reference/town.md),
  [`docs/reference/castle.md`](docs/reference/castle.md), and
  [`docs/reference/keep.md`](docs/reference/keep.md) — per-zone readers,
  writers, host visibility, pins, epochs, grants, recovery, and device-loss
  behavior.
- [`docs/runbooks/README.md`](docs/runbooks/README.md) — incident response for
  lost device, lost recovery share, compromised Publisher, compromised TAK,
  and a PDS in `rotationKeys`.

## Supported versions

No released version is supported. Security fixes land on `main`. Report against
the commit you tested and state whether the issue affects a published artifact.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on this repository: **Security** tab
→ **Report a vulnerability**. If that is unavailable, open a minimal public issue
asking for a private channel; do not put exploit details, credentials, or user
data in a public issue.

Include the affected crate and commit, the impact, reproduction steps, and any
test vector. Do not send real app passwords, JWTs, recovery shares, or private
keys. Use the test vectors in the repository or generate throwaway values.

Reports are handled on a best-effort basis. We will acknowledge a complete report,
investigate, and coordinate disclosure after a fix is available. There is no bug
bounty.

## Security model

- The PDS is untrusted. It can read, withhold, reorder, replay, or delete public
  records and ciphertext. It is never a key holder or a trust root.
- Town authenticity is client-side: a pinned repository DID, vault ID, and TAK
  P-256 `did:key`; TAK-signed manifests and Publisher delegations; Publisher
  signatures over entries and `TownHead`; and an optional local anchor.
- The CLI stores the TAK seed in a separate owner-only authority file, not in
  the online signer. Sessions load it on demand only for TAK-authored
  transitions, Town checkpoints, and backup evidence. The authority file is
  unencrypted at rest, and the default sibling location must be moved offline
  by the operator. Version-1 signer files may still colocate a legacy seed until
  migrated; that fallback emits a warning.
- Without a local anchor, verification proves signatures and chain integrity,
  not rollback resistance.
- The local anchor log detects rollback relative to the last local checkpoint.
  It does not resist an attacker who can rewrite the local file.
- The PDS URL must use HTTPS outside loopback. Credential-bearing requests do not
  follow redirects. Responses are byte-bounded, and XRPC calls have connect and
  request timeouts.
- Phase 2 public-repository access uses app-password Bearer sessions. Phase 5
  adds OAuth 2.1 with RFC 9449 DPoP for Space access: access tokens are opaque,
  every DPoP response must carry `DPoP-Nonce`, a `4xx use_dpop_nonce` challenge
  updates that origin's nonce and is retried once, and a non-nonce `401` on an
  idempotent read refreshes once at the token endpoint. A `400`/`401`/`403`
  refresh failure marks the session dead; `429`/`5xx` leaves it active. There is
  no automatic downgrade to Bearer or app-password auth.

## Known limitations

- No external security audit, fuzzing campaign, or formal verification. Treat
  every parser and network response as untrusted input.
- No external anchoring (Rekor, RFC 3161, or witness repos). External anchoring
  is a Phase 5 hardening step.
- `tck-frame/v1` AAD binds `object_id`, not `rkey` or the AT-URI. A relocated
  intact Castle/Keep record still decrypts; `rkey` is an opaque locator.
- One Town writer process per repository. `TownRepository` uses an adapter
  revision token and PDS `swapCommit` for append/manifest batches; the local
  replica and in-memory revisions are per adapter instance, so two local
  adapters or processes sharing one root are unsupported.
- A TAK can sign a `TownHead` that binds a stale entry tip
  (`TownHead::for_manifest`). Only an anchor at the newest sequence detects the
  resulting truncation.
- There is no trusted time. A Publisher can call `TownWriter::append` with a
  backdated `now_unix` inside an old delegation window, and the verifier checks
  delegation validity at the signature's `issuedAt`. Append-time writes from one
  `TownWriter` instance are sequential; cross-instance backdating remains an
  accepted limit.
- The Castle head checkpoint detects rollback relative to the last local
  checkpoint only when continuity is proven. A sequence gap is unchecked and is
  not checkpointed; local write access can rewrite the log.
- Castle `senderHeadSeq` is self-asserted. A removed device can create a new
  envelope or citem claiming an older sequence and still verify as a historical
  sender. The same historical-sender limitation applies to Keep records that
  claim an earlier `senderHeadSeq`. Readers must display the author, claimed
  sequence, and current membership; preventing old-key writes needs
  re-encryption or a trusted append-only log.
- Castle and Keep revocation is forward-only. A removed member or device keeps
  the epoch keys and objects it already held. `keep resplit` protects epochs
  `>= e + 1`; it does not re-encrypt or revoke epochs `<= e`, and old shares can
  still decrypt historical ciphertext if the attacker has it. The command
  requires the typed phrase `resplit keep recovery` and does not read the old
  share set, so it works when every old share is lost. `docs/posture/leaks.md`
  records the exact claim.
- Commit `rev` and firehose `time` remain visible for every write. Fixed write
  cadence and jitter blur when a session happened, not whether it happened.
  There is no constant-rate cover traffic. Phase 3/4 "zero bits" claims cover
  plaintext and key material, not timing. Castle heads expose membership,
  device public keys, PUK generations, and epochs; Keep heads expose the device
  set, `pkRecovery`, and superseded recovery keys. Envelopes and grants expose
  recipient IDs.
- Crypto-shredding is a library operation. `keep shred` is refused by the Phase
  5 CLI until terminal replication fencing is implemented. A shred removes the
  key path in the repository it operates on; it does not reach PDS copies,
  Space host copies, S3 replicas, backups, snapshots, or keys and plaintext
  held elsewhere. It is not secure erase.
- Keep recovery is computational against a public-key attacker. `pk_recovery`
  is public; the intended XWing margin is about 128-bit post-quantum and
  about 128-bit classical, not a formal proof. Fewer than the threshold shares
  reveal nothing information-theoretically. A sub-threshold share holder is not
  a computational attacker.
- The current CLI has no clean-device Keep recovery path. `keep recover`
  verifies a share subset and reports recovered epochs, but it needs the
  existing vault. A fresh signer can open a session but is not authorized by
  any zone until a signed head names it, and no command enrolls a new device
  from shares alone. Keep a protected offline copy of the signer material and
  test the recovery plan.
- Device enrollment uses a public, self-signed bundle bound to the current zone
  head. The self-signature proves possession of the new device signing key, not
  that the key belongs to the intended person or physical device; confirm the
  device ID and public keys out of band. A captured bundle remains replayable
  while its head is current and the device is not yet enrolled. New-member
  requests carry a device-generated PUK public key and a device-signed self-wrap
  bound to the successor head sequence and current epoch; the enrolling device
  verifies that self-wrap against the actual successor before publishing it.
- The CLI operates on the local replica for Town, Castle, and Keep. The PDS and
  Space adapters exist in `keytog-atproto`, but the zone commands do not upload
  to them in Phase 5. A local write is not a remote publication.
- `keep resplit` and `supersededPkRecovery` are implemented. The re-split is
  forward-only and replaces the recovery share set; it does not change the
  principal device set. Old shares remain useful only for historical epochs.
- Castle sender authentication, fixed write cadence, and timing jitter landed in
  Phase 3. Keep sender authentication, fixed write cadence, and timing jitter
  landed in Phase 4. Town timestamps are public by design.
- The local replica and the anchor/Castle/Keep checkpoint files take an
  exclusive advisory interprocess lock for the lifetime of the open adapter or
  store (`<root>/.keytog-lock` and `<path>.lock`, owner-only, `O_NOFOLLOW`). A
  second open in the same process or another process fails with a conflict
  instead of interleaving writes. The anchor log also repairs a crash-partial
  trailing line. Lock identity is the inode: deleting or replacing a lock file
  while it may be held breaks mutual exclusion, and filesystems without
  reliable advisory locks are unsupported.
- `PublicPdsAdapter::export_repo` still returns untrusted bytes. Call
  `export_repo_verified` with an independently resolved `#atproto` key to verify
  the v3 commit signature and the strict pruned MST (`verify_repo_car`). A
  `K-256` (`0xe7`) repository key returns `UnsupportedRepoKeyCurve` while
  `k256 0.13` remains blocked by RUSTSEC-2026-0387; those exports stay
  unverified.
- `S3ReplicaAdapter` coordinates writers with a bounded `lease.json` before any
  journal claim. The default lease TTL is 30 seconds and the maximum clock skew
  is 5 seconds; a lease is active until `expiresAt + max_skew`. An active lease
  makes `open()` and mutations fail `Conflict` without rolling back or deleting
  anything. An absent or expired lease is taken over with a strictly higher
  fencing token, persisted in `replica.json` so its ETag changes. Commit and
  rollback revalidate the owner, expiry, and token; long batches refresh by
  conditional `If-Match` and abort before the next record write if refresh
  fails. Recovery rewrites the journal under the takeover token and deletes it
  conditionally, so a stale writer cannot commit, roll back, or delete the new
  journal. S3 has no cross-object transaction: a non-cooperating process that
  ignores the lease can still race the interval between a lease check and the
  following conditional write. The lease owner token is random and redacted from
  `Debug`; it is not a secret and grants no authority without the S3
  credentials.
- Backup and restore write only to an empty destination and stage blobs before
  records. A manifest is an inventory, not a completeness or freshness proof:
  the caller must pin the vault, repository, namespace, trust pins, and sample
  evidence. A fresh destination has no local checkpoint, so restore reports
  `rollbackChecked` only when the restored signed heads and index CID equal the
  CIDs pinned by the backup manifest. That is generation equivalence, not an
  external freshness witness.
- Verified backup and drill results are recorded in an owner-only, vault-bound
  `<vault>.health.json` sidecar with an atomic replacement. It contains public
  paths, CIDs, counts, timestamps, and missing-blob results only. `doctor` and
  `status` print an explicit `ok`/`failed`/`absent` state and exit `verification`
  when a zone, recorded generation, or drill fails. The sidecar is local
  evidence, not an external witness: an attacker with owner-file access can
  roll it back or replace it, and it does not prove that the recorded backup
  replica still exists.
- `sync_replica` copies missing paths and refuses a conflicting non-singleton
  rewrite; it never infers deletion from absence. Same-rkey Castle/Keep item
  rewrites are accepted only when the source zone head is newer than the
  destination's, and a destination with a `keepHead` but no `keepIndex`
  (post-shred shape) is refused.
- Space records are served with a server-side CAS gap: the 2026-11-12
  `com.atproto.space.{putRecord,deleteRecord,applyWrites}` Lexicons have no
  `swapRecord` or `swapCommit`. Per-object creates are atomic through
  `createRecord` and `RecordAlreadyExists`. Mutable Space singletons
  (`rkey == "self"`) rely on the adapter's exclusive `FileLock` (SM-25), a
  pre-write `getLatestCommit` check, and a post-write record CID read-back.
  A second writer on another host, or a Space host that ignores single-writer
  discipline, can still race between the check and the write. `apply_writes_at`
  checks the commit revision before the batch but cannot make the batch itself
  conditional.
- `SpacePdsAdapter` accesses only Space endpoints and fails closed on an absent
  or incompatible Space profile. It never falls back to the public repository.
  Town records must stay in the public broadcast repo; the adapter rejects
  Space types outside `dev.keytog.castleSpace` and `dev.keytog.keepSpace`.
- Space access control is not confidentiality from the Space host. The host can
  read every record and blob it stores. The CLI must print
  `"Access control only. The Space host can still read the bytes."`
- `SpacePdsAdapter::authorize_space_sync` stores the Space credential JWT in a
  zeroizing buffer and enforces its expiry, `iss`, `sub`, and `cnf.kid` binding.
  It does not verify the Space host's JWT signature, and it does not implement
  revocation notification or credential rotation. Readers obtain a fresh
  credential when the stored one expires.
- `SpacePdsAdapter::export_repo` takes an independently resolved author
  `#atproto_kem` key, derives a per-request `SpaceMacContext`, and sends the
  matching `Accept-Signature` key share; it returns raw `getRepo` STAR bytes and
  unverified `Atproto-Space-Commit`/`Signature-Input`/`Signature` headers.
  `export_repo_verified` feeds exactly those values and the context secret to
  `keytog-core::star` (STAR framing, DRISL metadata, HPKE Secret Export MAC, and
  LtHash digest), rejects a present response `keyid` that differs from the
  request, and accepts an absent optional `keyid`. Do not claim a verified
  restore from raw bytes before that check runs; the adapter does not perform a
  DID-document refresh retry, and the owner PDS/Space host remains trusted for
  the bytes it serves.
- Town payloads are public and caller-supplied. There is no EXIF or location
  scrubber; a future media writer must add one.
- `dev.keytog.*` NSIDs are placeholders. The CLI refuses `--production` and
  refuses any namespace other than the compiled placeholder. Writes are blocked
  by default with exit code `2` unless the vault is initialized with
  `--allow-placeholder-namespace`, and `.github/workflows/release.yml` blocks
  `v*` tags while the constant is `"dev.keytog"`. Do not publish placeholder
  records as production data.
- `hpke 0.15.1` X-Wing is used in Base mode. HPKE alone does not authenticate the
  sender; Castle/Keep must add a signature over the envelope before accepting a
  key wrap.
- `MemoryAdapter` and `HostilePdsAdapter` are test tools, not production stores.

## Tracked Phase 6 limitations

These are open engineering gaps with tracking issues, not accepted design
choices.

- **Space host matrix.** The allowlist is `bsky.social` on the default HTTPS
  port, and the matrix still needs the published Public Beta fleet and release
  tag. Other hosts fail closed as `UnsupportedHost`; the default falls back to
  public with a doctor-visible reason. See #101.
- **OAuth issuer binding.** Login validates `sub`, the configured token
  endpoint, and DPoP key possession, but does not fetch and pin the
  authorization-server `issuer` metadata or prove the token/PAR origins belong
  to it. See #102.
- **S3 live probe.** `S3ReplicaAdapter` is validated against a stateful mock S3.
  Provider differences in `If-Match`/`If-None-Match`, ETag quoting, ListObjectsV2
  pagination, and SigV4 path-style/session-token canonicalization are not yet
  exercised against a live B2/R2/MinIO bucket. See #103.
- **S3 full-vault batch cap.** `sync_replica` can exceed the adapter's
  per-batch write cap or 64 MiB journal bound, failing after blobs are staged.
  There is no chunked or resumable path. See #104.
- **Harness CAR fidelity.** The adversarial harness uses a local
  `LocalRecordArchiveV1` record CAR, not a full PDS MST/commit CAR. Commit times
  come from a simulated firehose transcript. Exact-size and MIME metrics are
  analyzer-sensitivity axes, not claims that the deployment exposes them. See
  #105.
- **OAuth fuzz seam.** Only Space policy/member JSON is fuzzed; the private
  token-response parser has no public seam for the fuzz target. See #106.

## Dependency policy

Dependencies are vetted, locked, and checked with `cargo deny check` in CI; a
daily job rechecks advisories. Report a dependency issue through the same private
channel. The workspace keeps `publish = false` until the command surface and wire
formats are stable.
