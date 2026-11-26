# Security policy

## Status

`keytog` is a pre-alpha research prototype. It has not been independently
audited. **Do not use it to protect real secrets, production accounts, or other
people's data.**

Phase 2 implements public Town records and local Town storage. Phase 3
implements the Castle head, envelopes, PUK and epoch chains, items, grants,
auditor, repository, and fixed-cadence session executor; Keep (the
principal-only zone) is not implemented. Known-answer tests (KATs) show format
compatibility with the named references; they do not prove the absence of
implementation flaws.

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
  sender. Readers must display the author, claimed sequence, and current
  membership; preventing old-key writes needs re-encryption or a trusted
  append-only log.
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
- Backup and restore write only to an empty destination and stage blobs before
  records. A manifest is an inventory, not a completeness or freshness proof:
  the caller must pin the vault, repository, namespace, trust pins, and sample
  evidence. A fresh destination has no local checkpoint, so restore reports
  `rollbackChecked` only when the restored signed heads and index CID equal the
  CIDs pinned by the backup manifest. That is generation equivalence, not an
  external freshness witness.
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
- `SpacePdsAdapter::export_repo` returns raw `com.atproto.space.getRepo` STAR
  bytes and unverified `Atproto-Space-Commit`/`Signature-Input`/`Signature`
  headers. `export_repo_verified` feeds exactly those values to
  `keytog-core::star` (STAR framing, DRISL metadata, HPKE Secret Export MAC, and
  LtHash digest). Do not claim a verified restore from raw bytes before that
  check runs; the adapter does not request `Accept-Signature` or perform a
  DID-document refresh retry.
- Castle sender authentication, fixed write cadence, and timing jitter landed in
  Phase 3. Keep sender authentication, fixed write cadence, and timing jitter are
  Phase 4. Town timestamps are public by design.
- Town payloads are public and caller-supplied. There is no EXIF or location
  scrubber; a future media writer must add one.
- `dev.keytog.*` NSIDs are placeholders. Production Town writes are blocked by
  convention until the namespace is replaced; do not publish them.
- `hpke 0.15.1` X-Wing is used in Base mode. HPKE alone does not authenticate the
  sender; Castle/Keep must add a signature over the envelope before accepting a
  key wrap.
- `MemoryAdapter` and `HostilePdsAdapter` are test tools, not production stores.

## Dependency policy

Dependencies are vetted, locked, and checked with `cargo deny check` in CI; a
daily job rechecks advisories. Report a dependency issue through the same private
channel. The workspace keeps `publish = false` until the command surface and wire
formats are stable.
