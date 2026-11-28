# Alpha roadmap for keytog

**Status:** Archived. See the [phase inventory and beta carry-forward](README.md). Principal decisions D1–D10 confirmed 2026-11-03.
**Phase status:** Phases 0–4 complete; Phase 5 implementation landed with
live-profile drills still open; Phase 6 is implemented (2026-11-26: adversarial
harness, fuzz-corpus replay, OAuth/DPoP hardening, `S3ReplicaAdapter`,
`pk_recovery` re-split, Space-preferred default, seven-task usability suite,
and release gate). Residual live-profile and follow-up items are tracked by
issues #101–#105; issue #106 is addressed by the bounded production
token-response parser and fuzz-corpus replay, and issue #107 by the S3 lease
and fencing protocol. Phase 0 built the scaffold
and KAT harness; Phase 1 added
`tck-frame/v1` and the adversary inspector; Phase 2 added the storage seam, MIME
gate, Town gate, local anchor log, and `TownRepository`; Phase 3 completed
Castle/Ramparts on 2026-11-08 (Track A: head, envelopes, epoch links, items,
grants, auditor, cadence, vectors, and gate-chain tests; Track B: fixed MIME
gate, checkpoint, hostile mutations, repository, object/grant path, and session
executor); Phase 4 completed Keep on 2026-11-19 (genesis, Shamir recovery, pinned
head authority and epoch chain, `KIP1` index with trailing session CAS and
`rebuild_index` recovery, checkpoint stores, offline local-replica access,
Lexicon declarations, the §17.2 truth table, and whole-Keep shred; 25 review
findings fixed with regressions, 3 rejected as coverage gaps folded into them).
The 2026-11-17 Phase 2/3 review fixes closed the pre-Phase-4 window
(see `plans/archive/REVIEW-2026-11-08-PHASE-2-3.md` §11). Phase 2 post-completion
hardening (2026-11-06) added upload CID verification, XRPC timeouts, error
redaction, append/update verification, and anchor `O_NOFOLLOW`; `SECURITY.md`
records the pre-alpha posture and known limitations. Post-review fixes
(2026-11-03) are recorded in `plans/archive/RESEARCH-atproto-keybase.md` Revision 2.1
and in each phase file. D2 remains the `dev.keytog.*` placeholder; production
Town records remain blocked until it is replaced.
**Architecture & Evidence:** `plans/archive/RESEARCH-atproto-keybase.md`.
**User Safety Input:** `plans/USER-MISTAKES.md`. Apply the CLI foundation
guardrails before the first user-facing CLI flow, and the phase-specific
guardrails in the matching phase.
**Original Input Spec:** `plans/archive/SPEC-atproto-town-castle-keep-v0.1.md`.

## Seams Under Test (`codebase-design` & `tdd`)

Every phase writes failing tests first at one of two seams before writing implementation code:

1. **Seam 1 — `keytog-core` (Pure Cryptographic & Gate Interface):**
   - **Catches:** KAT mismatches (`XWing` HPKE, `XChaCha20-Poly1305`, Shamir 2-of-5 candidate consistency and share-vector compatibility, `badge.blue` CID and low-S ECDSA), `tck-frame/v1` framing/padding/AAD bugs, `file-type` magic-prefix collisions, Town hash-chain/truncation/relocation attacks, Castle `PUK`/epoch rotation and Box Audit failures, and Keep/Castle key-isolation (R2) violations.
   - **Misses:** HTTP/XRPC transport, PDS SQLite/blobstore lifecycle, and CLI argument/stdio handling.
2. **Seam 2 — `StorageAdapter` (`keytog-atproto`):**
   - **Adapters:** `LocalReplicaAdapter` (CAR/STAR + local/S3 blobs), `HostilePdsAdapter` (fault-injecting wrapper for A1/A2/A3 simulation), `PublicPdsAdapter` (`com.atproto.repo.*` / `sync.*`), `SpacePdsAdapter` (`com.atproto.space.*`).
   - **Catches:** Blob upload-then-record ordering (Rule B1), MIME/size verification mismatches (`InvalidMimeType` / `InvalidSize`), missing-blob backups, CAR/STAR verification failures, and hostile-PDS record deletion/truncation/replay.
   - **Misses:** Interactive terminal formatting (tested via CLI integration tests).

## Private upload/read metadata

Protected Castle and Keep reads emit only their caller-supplied public `rkey`
in the stdout JSON result. Decrypted content remains raw bytes at the
protected `--output` path; decrypted metadata and exact plaintext size are not
printed or persisted separately.

## Phases

| Phase | Plan File | Summary | Completion Criterion |
|---|---|---|---|
| **Phase 0** | `plans/archive/PHASE-0.md` | Workspace scaffold & cryptographic KAT harness (`hpke` `XWing`, `chacha20poly1305`, `vsss-rs`, `atproto-attestation` low-S & CID). | `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` pass on all 4 KAT suites; zero secrets in `Debug`. |
| **Phase 1** | `plans/archive/PHASE-1.md` | `tck-frame/v1` 1 MiB chunk container, uniform 24-byte nonces, bucket padding, 90-byte binary AAD, and adversary byte inspector (incl. MPEG-TS sync and declared-MIME leaks). | Adversary inspector reports 0 plaintext bytes, 0 exact sizes, 0 equality classes, and 0 declared non-generic MIME labels on full 1 MiB blobs; deterministic fixtures assert 0 sniff matches; all tamper/reorder/truncation tests pass. MIME privacy on OS-entropy blobs is the Phase 2 upload/reseal gate, not a Phase 1 criterion. |
| **Phase 2** | `plans/archive/PHASE-2.md`, `plans/archive/PHASE-2-SPLIT.md` | `StorageAdapter` (`LocalReplicaAdapter`, `HostilePdsAdapter`, `PublicPdsAdapter`), atomic entry/`TownHead` writes, blocking upload gate, TAK-signed manifest, delegated Publisher-signed entries and head, local anchor log, and verifier. Local record CARs are distinct from full PDS repo CARs. | Verifier rejects all 6 hostile mutations, including path-only `rkey` relocation and head rollback against a local anchor; entry/head batches are atomic; MIME gate writes only returned metadata; Town CIDs/signatures match independent ATProto/badge.blue vectors; local record archive round-trips; cursor pagination reaches the full collection; ignored live-PDS test verifies a valid Town. |
| **Phase 3** | `plans/archive/PHASE-3.md`, `plans/archive/PHASE-3-SPLIT.md` | Castle / Ramparts gate: TAK-signed Castle head with bounded member/device history, member PUK chain, `cenvelope`, backward `castleEpochLink` history, inline `citem` DEK wrap, member-only `grant` mouseholes with bounded lookup, device/member revocation, verify-before-open sender authentication, Box/Epoch Auditor, strict local head continuity, encrypted logical metadata, and fixed upload-attempt cadence plus jitter. | Member revocation stages $N-1$ `cenvelope` records plus one epoch link before one head CAS commit; device revocation rotates the member PUK and Castle epoch. Removed holders cannot open future epochs but retain previously accessible objects and grants. New members read historical whole-Castle items through epoch links; mouseholes still require a grant. The auditor rejects stale PUK injection, broken epoch/head continuity, missing or revoked-recipient envelopes, duplicate keys, and unknown senders. Every HPKE or symmetric unwrap follows signature verification. Each successful session emits exactly the configured blob-upload requests, including every MIME attempt, and citem writes; jitter is bounded. Relocated Castle records fail; no Castle record carries plaintext `createdAt` or `issuedAt`; rkeys are random 26-character base32. |
| **Phase 4** | `plans/archive/PHASE-4.md`, `plans/archive/PHASE-4-SPLIT.md` | Keep gate: Genesis `K_root` -> `XWing` `pk_recovery` + 3-of-5 Shamir split + zeroization; pinned principal-device `KeepTrustPin` and prior-head active-signer transitions; independent epoch-bound `K_keep_e` chain; encrypted `KIP1` Keep index with mandatory trailing session index CAS and `rebuild_index` crash recovery; offline `LocalReplicaAdapter` access; whole-Keep terminal crypto-shredding. | Full 8-row §17.2 Gate-Chain Truth Table passes; Castle + hostile PDS learn 0 bits of Keep plaintext and key material (session timing is the accepted leak below); offline Keep read/write and `rebuild_index` work without PDS; 3-of-5 shares recover all Keep epochs, and recovery fails unless the seed matches `pk_recovery`; fewer than 3 shares alone leak 0 bits, while the public `pk_recovery` makes recovery security computational (~128-bit PQ), not information-theoretic; whole-Keep `shred` deletes all `kenvelope`s, `keepEpochLink`s, and `keepIndex` and zeroizes `KeepKeyring`. |
| **Phase 5** | [Phase plan](PHASE-5.md), [track split](PHASE-5-SPLIT.md), [integrity review](REVIEW-2026-11-22-PHASE-5-INTEGRITY.md), [Spaces spec updates](RESEARCH-atproto-spaces-updates.md) | Verified single-snapshot backup, isolated restore, guarded replica sync (`R-1 / R-2 / R-3`, Rule B1), ATProto OAuth 2.1 + RFC 9449 DPoP (`SessionV2`, `SM-33`, `space:` + standalone `blob:` scopes, moved from Phase 6 per OD-1), `SpacePdsAdapter` over 2026-11-12 `com.atproto.space.*` / `memberspace.*` / `personalspace` Lexicons (`authorizeSpaceSync`, RFC 9421, non-CAS singleton lock/verify per OD-2/OD-3/OD-5), CAR v3 commit/MST verifier (repository signing keys extracted from DID documents are bound to the independently resolved repository DID, and `verify_repo_car` requires TID `rev` and explicit nullable `prev`, with `atproto#5975` pruned-tree invariants), STAR + BLAKE3-XOF LtHash + HPKE-MAC verifier (`keytog-core::star`, `SM-47`, OD-4), local durability (`SM-25`), and full zone CRUD CLI. | An isolated source-loss drill restores an exact durable generation with the original identity, independent recovery evidence, all record/blob CIDs, and protected sample checks; failure injection covers crashes, races, rollback, private output, and post-shred replication; `verify_repo_car` verifies v3 commits and pruned strictly ordered MSTs; `keytog-core::star` verifies STAR archives, LtHash digests, HPKE P-256 exported secrets, and RFC 9421 signatures/MACs; OAuth 2.1 / DPoP handles structured `4xx` nonce challenges and rejects missing `DPoP-Nonce` headers; each remote adapter demonstrates its actual auth, placement, snapshot, and publication guarantees before use. |
| **Phase 6** | `plans/archive/PHASE-6.md`, `plans/archive/PHASE-6-SPLIT.md` | Adversarial test harness (SPEC §17 in CI, split across Seam 1 `analyze_view` and Seam 2 `simulate_deployment`), fuzz/chaos hardening (including STAR/RFC 9421 parsers) with deterministic stable-CI corpus replay, production hardening (`S3ReplicaAdapter` over `reqwest` + AWS SigV4 with a leased, fenced conditional-PUT journal + CAS, `pk_recovery` re-split with fresh `RootSeed` and mandatory epoch rotation to `e + 1`, Space-preferred default with `SpaceCompatStatus` staleness check pinned to the 2026-12-01 Spaces Public Beta PDS release, live/adversarial OAuth hardening), and documentation + usability validation + `--allow-placeholder-namespace` release gate. | `AdversaryReport` shows 0 plaintext bytes / 0 exact sizes / 0 equality classes / 0 MIME label leaks / 0 non-power-of-two object chunk counts / 0 plaintext private timestamps for Castle/Keep and flips each metric under single-countermeasure ablation; fuzz corpora replay in `cargo test --workspace --locked`; S3 lease/fencing + journal + `sync_replica`, live OAuth/DPoP hardening, and `pk_recovery` re-split (`e -> e + 1`) pass; Space-preferred `vault init` selects `space` on `Supported`, fails closed on `StaleMatrix`, and warns on `UnsupportedHost`; docs and runbooks answer "who can read this?" and "what happens if a phone is stolen?" without code. **Implemented 2026-11-26; lease/fencing and residual live-profile items #101–#105 tracked separately.** |

Space KEM key extraction for Phase 5 binds the DID document ID and
verification method controller to the independently authenticated author DID.
Space record reads verify content CIDs, and individual writes check returned
CIDs against the intended values. Space OAuth binds the owner PDS and the
explicitly supplied Space authority separately (#94): `authorizeSpaceSync`
goes only to the authority, while delegation and record/blob/list/export
Lexicons stay on the owner PDS. Installed Space credentials authenticate record,
list, and blob reads with DPoP fallback.

The [isolated AT Protocol test lab](../ATPROTO-TEST-LAB.md) tracks the reference
PDS, Spaces preview, CLI scenarios and independent PDS checks for Phase 6.

Phase 5 transfers pin the destination revision before preflight and publish
records with that same atomic guard (#51). The Space record write API lacks
this guard, so generic transfer publication to a Space remains disabled.

Backup, restore, and sync bracket inventory, zone verification, and blob
reads with one source revision. Publication uses the retained records and
verified ciphertext from that capture (#55).

Trusted zone completeness is enforced before staging (#56): every source zone
head requires its matching pin, every supplied pin requires its head, and a
trusted transfer (any pin supplied) rejects dependent records without a head.
Castle preflight verifies every `citem` and links every `grant` to a matching
item; Keep preflight verifies every `kitem`. A pinless, headless transfer is
an unverified structural copy and cannot claim zone trust.

Protected CLI reads (#78) open with `O_NOFOLLOW | O_NONBLOCK`, validate the
descriptor as an effective-user-owned regular file with no group/world bits,
and read through a `limit + 1` take so oversize input returns `resource-limit`
instead of exhausting memory. Private Castle/Keep payloads use the same gate;
public Town payloads keep the regular-file contract.

Protected outputs (#65) stage complete bytes in an owner-only temporary file,
`fsync` the file, and publish with `hard_link` so an existing final path is
never replaced. A failed or abandoned stage removes its temporary file, and
bare relative names resolve to the current directory.

OAuth sessions bind the PDS and authorization server separately (#93, #102).
Login and session creation fetch the AS metadata once over HTTPS, require its
`issuer` to match the pin and its token endpoint to match the configured one,
and reject cross-origin authorization/PAR endpoints; refresh re-checks the
issuer binding and any token-response `iss`. The CLI requires `--issuer`.

OAuth sessions preserve the client ID and can persist rotating credentials
through `--session-store` (#84). The owner-only store holds the issuer, token
endpoint, client, tokens, and nonces, is replaced atomically after a refresh,
and serializes refreshes with a cross-process lock so a second session adopts
the rotated access token instead of reusing a stale refresh token.

OAuth login is a PAR begin/callback flow (#83): begin pins the AS issuer,
requests `atproto` plus the Space and blob scopes with PKCE and callback state,
and returns the authorization URL plus opaque pending state; complete validates
callback state and `iss`, exchanges the code with the original verifier, and
enforces the expected DID and granted scope set.

## Account access prototype

Use the [three-column sketch](../../docs/prototypes/containment/account-levels.svg)
as the working design. Reading across a person's row answers which levels they
can enter. Reading down a column answers who has access. Town has public
readership, including people outside the displayed roster.

| Account on the shared tablet | Town | Castle | Keep |
| --- | --- | --- | --- |
| @river.example | Public entry | Member | Principal, subject to Keep checks |
| @ash.example | Public entry | Member | No ordinary access |

**Castle sharing.** When River shares an item with the whole Castle, Ash's view
of who can read it includes both River and Ash, along with every other active
member. Show River even though River shared the item and also has Keep access.
For an item with a narrower grant, show its actual access scope separately from
the Castle roster. A person viewing the list should be able to tell whether it
describes the group or the item.

**Revocation and recovery.** In the planned ordinary flow, revoking River's Castle
membership blocks ordinary Keep entry. Keep offers a separate recovery route
using three of five shares. Possession of the quorum unlocks every principal
function independently of an account. Recovery itself leaves River's Castle
membership revoked. The [next roadmap planning document](../UI-AND-TESTING-ROADMAP-PLANNING.md)
defines delegated Castle admission, overlapping principals during handover,
public and restricted Town readership, and verification of replacement shares
with all five confirmations before retiring a recovery set.

This milestone covers SVG prototypes. Enforcing the Castle prerequisite across
clients and binding displayed handles to verified member identities are future
implementation work.

## Metadata and security gates

Each gate must pass before the phase it names is complete. They come from the
review in `plans/archive/RESEARCH-atproto-keybase.md` Revision 2.1 and from SPEC §9
(metadata hygiene).

### Phase 2 gates

- **Manifest contents (SPEC §9):** the public Town manifest never enumerates
  Castle or Keep objects, and never states their count or size.
- **Media scope:** Phase 2 has no media-specific ingestion or EXIF scrubber and
  makes no media-hygiene claim for arbitrary caller-supplied Town payloads. The
  EXIF gate is deferred to the phase that adds a media writer.
- Town `createdAt` and signature `issuedAt` values are public by design. Phase 2
  does not write Castle/Keep objects or claim private-upload timing protection.

### Deferred metadata gates

- **Plaintext Town media (SPEC §9):** the phase that adds plaintext media
  ingestion must remove EXIF and location metadata before upload.
- **Private upload timing (SPEC §9):** Phases 3/4 own jitter and fixed write
  cadence for Castle/Keep objects. Logical timestamps stay inside encrypted
  headers; Town's public timestamps are not private logical timestamps.

### Phase 3 gates

- **Sender authentication:** every key-wrap envelope carries a signature by the
  sending device key, and the signature is verified before `open_key` or
  `open_secret` runs. PUK rotation links are TAK-signed and verified before the
  previous seed is opened. `castleEpochLink` records are principal-device-signed
  and verified before symmetric unwrap.
  `hpke 0.15.1` has no authenticated mode for X-Wing: it panics on
  `OpModeS::Auth`, and `xwing_panics_on_authenticated_encapsulation` pins that.
  HPKE alone never authenticates a sender.
- **Freshness:** Castle membership and epoch state live in a TAK-signed head that
  holds the epoch, a sequence number, and the previous head CID. The head retains
  bounded member/device history. A reader accepts a head only if it is not older
  than the newest head it has already verified. A direct successor must point to
  the local checkpoint CID; a sequence gap is unchecked and does not advance the
  checkpoint. Membership changes and grants require a checked checkpoint.
  Without a checkpoint, a hostile PDS can roll back a revocation.
- **Castle authority:** the pinned offline TAK signs the Castle head, PUK
  rotations, and every head transition that changes membership, devices, PUK
  generation, or current epoch. Principal devices sign `cenvelope` and
  `castleEpochLink`; member devices sign their own envelopes and object writes.
  Removed members and devices stay in bounded head history so old senders remain
  verifiable. There is no CAK in Phase 3. Routine object writes stay online;
  Castle state changes require the TAK.
- **Castle records and metadata:** `castleHead` is singleton `self`; per-object
  records use random 26-character base32 rkeys and IDs. No Castle record carries
  a plaintext `createdAt` or `issuedAt`; a timestamp-free `castleSignature`
  covers public records, and a `CKP1` header inside ciphertext carries logical
  timestamps, name, media type, and part links. Mousehole grants target active
  Castle members only; external counterparty grants are deferred. New members
  can read historical whole-Castle items through signed backward epoch links.
  The auditor checks current-epoch coverage, epoch-link continuity, stale
  PUK/head injection, duplicate keys, removed-recipient envelopes, and sender
  authorization.
- **Epoch semantics:** an object's AAD epoch and DEK wrap remain at its creation
  epoch. Rotation wraps the previous epoch key under the new key in a signed
  `castleEpochLink`; it does not rewrite citems or re-encrypt bodies (CONTEXT.md,
  epoch row).
- **Write cadence (SPEC §9):** `upload_chunks_per_session` counts actual blob
  upload calls. Every object consumes its padded chunk count for a fixed number
  of full MIME attempts, even after an earlier attempt passes. Each successful
  session writes the configured upload and citem counts, including no-op
  rewrites under fresh nonces. Failed transport or validation aborts the session
  without a citem.
- **Write timing (SPEC §9):** Castle upload times are jittered. Logical timestamps
  go inside the encrypted header, never in public records. Jitter blurs when in
  a window a session happened; it does not hide that one happened. Constant-rate
  cover traffic independent of user activity is not implemented, so commit `rev`
  and firehose `time` remain an accepted timing leak (CONTEXT.md).
- **Record relocation (SPEC §3.7):** `tck-frame/v1` AAD binds `object_id`, not
  `rkey` or the AT-URI. Phase 3 adds a signed `rkey` to every per-object Castle
  record; the repository rejects an AT-URI/rkey mismatch, so a relocated Castle
  record is rejected. The chunk AAD still treats `object_id` as identity. Keep
  follows the same signed-rkey rule in Phase 4.
- **Record keys (SPEC §9, decided 2026-11-03):** Castle per-object records use
  random keys, not TIDs (CONTEXT.md). The generator takes 16 bytes from the OS
  CSPRNG and encodes them as 26 lowercase base32 characters. Known-answer tests
  fix the encoding (16 zero bytes give 26 lowercase `a` characters), and a
  syntax test checks the ATProto record-key rule. Each Castle record lexicon
  declares `key: "any"`. A test rejects any Castle write that leaves `rkey`
  unset. No Castle record carries a plaintext `createdAt` or `issuedAt`. Commit
  `rev` and the firehose `time` stay visible, so the write-cadence gate still
  applies.

### Phase 4 gates

- **Record keys (SPEC §9, decided 2026-11-03):** Keep per-object records follow
  the Castle rule (CONTEXT.md). Keys are 16 bytes from the OS CSPRNG, encoded as
  26 lowercase base32 characters (16 zero bytes give 26 lowercase `a`
  characters), and each Keep record lexicon declares `key: "any"`. A test rejects
  any Keep write that leaves `rkey` unset. No Keep record carries a plaintext
  `createdAt`. The Phase 4 criterion that Castle and a hostile PDS learn 0 bits of
  Keep plaintext and key material rules out TID keys, which would give the PDS
  each object's creation time. Session timing remains the accepted leak stated
  above. The generator is shared with Castle and lands once, in Phase 3.
- **Write cadence (SPEC §9):** a Keep session writes a fixed number of chunks,
  including no-op rewrites under fresh nonces. This is the Keep counterpart of
  the Phase 3 gate.
- **Write timing (SPEC §9):** Keep upload times are jittered. Logical timestamps
  go inside the encrypted header, never in public records. As with Castle,
  jitter does not hide session existence; constant-rate cover traffic is not
  implemented, so commit `rev` and firehose `time` remain an accepted timing
  leak. The Phase 4 0-bit criterion excludes timing.
- **Record relocation (SPEC §3.7):** the Castle rule applies to Keep: the chunk
  AAD binds `object_id`, not `rkey`, but per-object Keep records carry a signed
  `rkey` and a relocated record is rejected. Test the Keep relocation case in
  Phase 4.

## State-machine review gate

`plans/STATE-MACHINES.md` is the living registry of cross-call state and its
enforcement status. `plans/archive/REVIEW-2026-11-07-STATE-MACHINES.md` records the
2026-11-07 audit and rationale. The reusable workflow is the
`state-machine-review` skill.

Apply the gate at four points:

1. **Phase planning:** run `state-machine-review` once per seam, before writing
   implementation code. Feed the transition rows into the phase plan.
2. **Diff review:** when a change touches a stateful module, run the skill as
   the **State** axis beside Standards and Spec. Block on:
   - a new cross-call field with no named transition function;
   - a public function that takes a value whose verification precondition is not
     encoded in its type;
   - a check-then-write across an await without CAS or a lock;
   - a new sequence, chain, journal, or checkpoint without gap, replay, and
     fork tests.
3. **PR body:** add a **State delta** section naming the state tuple, transitions
   added or removed, the bypass considered, and the test names.
4. **Phase completion:** update `plans/STATE-MACHINES.md`, confirm every new
   machine has one commit point and one recovery path, and land the transition
   and bypass tests.

Standard test patterns: one test per legal and rejected transition edge, one
concrete bypass test per accepted risk, one stateful/model-based sequence test
over a set of operations with the invariant checked after each step, barrier or
crash-point tests for concurrent batches and journals, and `trybuild`
compile-fail tests only for security-critical typestates such as
`VerifiedCastleHead` and checked checkpoints.

Status from the registry (2026-11-17):

1. **Fixed:** `SM-1` through `SM-6`, `SM-10`, and `SM-16`. Storage batches are
   guarded, Castle records require a pin-bound `VerifiedCastleHead`, Town writes
   use a writer cursor and store revision, PDS sessions separate transient from
   permanent refresh failures, and Town manifests require genesis sequence 1
   and `+1` revisions. Castle item/grant writes are head-pinned and CAS
   committed; `update_head` audits before writing; the checkpoint verifies the
   TAK and repairs torn lines.
2. **Partially fixed:** `SM-7` (same-instance reader/writer lock) and `SM-8`
   (partial-line repair). Interprocess locks remain before multi-process use.
3. **Documented:** `SM-11` through `SM-13` in `SECURITY.md`. No local check can
   substitute for trusted time or a trusted append-only log.

## Code-quality backlog

The `rust-skills` review in `plans/archive/REVIEW-2026-11-04-RUST-SKILLS.md` (pass 2
folded in 2026-11-05) is closed: one medium and sixteen low findings are fixed,
and O-1 is settled against the reference (integers outside ±(2^53 - 1) are
rejected). N-1 landed in `015a445`; the pass-2 fixes landed with the review
update. Follow-ups are keeping `p256 >= 0.14.0` (RUSTSEC-2026-0387; 0.14 removes
the affected `crypto-bigint` 0.5 line) and regenerating the reference vectors on
a `@atproto/lex-*` bump.
