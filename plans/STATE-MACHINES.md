# State Machines: Registry and Enforcement Status

**Created:** 2026-11-07
**Updated:** 2026-11-08
**Source review:** `plans/REVIEW-2026-11-07-STATE-MACHINES.md`
**Scope:** Cross-call state in `keytog-core`, `keytog-atproto`, the local
journals/checkpoints, and the planned Castle lifecycle.

This is the living registry. When a phase adds or changes a sequence, chain,
journal, checkpoint, session, or retry loop, update the affected row in the same
change. A state machine is **encoded** when one named transition function or a
type prevents illegal states; it is **open** when callers must remember a check.

## Status legend

| Status | Meaning |
|---|---|
| `Fix now` | Small, high-impact gap. Land before the next feature slice. |
| `Before A4` | Must land before the item/grant APIs take the unverified type. |
| `Before Phase 5` | Required before multi-writer, multi-process, or CLI use. |
| `Planned` | The machine is specified but not implemented; encode it in the named slice. |
| `Encoded` | Enforcement is centralized and tested. Keep it that way. |
| `Documented` | Accepted limitation; no code fix without a new trust input. |
| `No action` | Contained or test-only. |

## Registry

| ID | Machine / commit point | State tuple | Legal transitions and enforcement | Status |
|---|---|---|---|---|
| SM-1 | `MemoryAdapter::apply_writes` batch commit (`keytog-atproto/src/storage.rs:400-445`) | committed record map + pending batch | validate all → mutate snapshot → replace map under one write guard. | **Fixed 2026-11-08.** Concurrent-batch and failed-batch tests. |
| SM-2 | Castle head verification before record use (`castle/envelope.rs` verify/open; `castle/head.rs:604`) | `(trust_pin, CastleHead, record)` | every Castle record verify/open/seal and chain resolver takes `VerifiedCastleHead`, produced only by `CastleHead::verified`. The type binds the TAK `did:key`, and every consumer checks the presented pin. | **Fixed 2026-11-08; pin binding added 2026-11-17.** Typestate, forged-head, and pin-mismatch tests. |
| SM-3 | Castle head successor (`castle/head.rs:656-735`) | `(headSeq, prev, epoch, principal, members, devices, PUK id/generation/key)` | `next` builds only `headSeq+1` with `prev = previous CID`; `check_successor` checks retained history, removals, epoch steps, PUK generation steps, principal continuity, and PUK-key equality when id/generation are unchanged. | **Fixed 2026-11-08.** Negative tests for principal and key substitution. |
| SM-4 | Town writer append (`town/writer.rs:149-155, 212-240`) | `(manifest, pin, signer, previous_head, last_head_cid)` | `append` verifies the previous head through `validate_head` and tracks the last returned head. Reusing an earlier head returns `WriterFork`. | **Fixed 2026-11-08.** Forged-head and reused-head regression test. |
| SM-5 | `TownRepository::update_manifest` (`keytog-atproto/src/town_repo.rs:130-167`) | `(revision, manifest seq/CID, head entrySeq/entryHead, entries)` | read revision → verify → check sequence/head preservation → `apply_writes_at`. PDS sends `swapCommit`; memory/local compare a revision under the store lock. | **Fixed 2026-11-08.** Stale-revision and PDS swapCommit tests. |
| SM-6 | PDS session (`keytog-atproto/src/pds.rs:201-204, 378-399, 470-496, 774-780`) | `(Active/Dead, access JWT, refresh JWT, server generation)` | login → validate non-empty tokens → install Active; 401 on idempotent calls → refresh once → retry; 400/401/403 refresh marks Dead, while 429/5xx leave Active and retryable. Writes on 401 return the error without retry. | **Fixed 2026-11-08; transient refresh fixed 2026-11-17.** Empty-token, dead-session, transient-refresh, and write-401 tests. |
| SM-7 | `LocalReplicaAdapter` journal (`keytog-atproto/src/local.rs:185-190, 596-613, 757, 773-842`) | `(metadata, journal, records, blobs, revision)` | validate → durable journal → apply records → delete journal; recovery rolls back. Readers and writers share one instance lock. Directory fsync errors propagate (2026-11-17). | **Partially fixed 2026-11-08; fsync propagation 2026-11-17.** Same-instance readers lock; cross-process remains an explicit single-process contract. |
| SM-8 | `FileAnchorPublisher` append log (`keytog-atproto/src/anchor_store.rs:83-177`) | append-only JSONL + last anchor per vault | read latest → `check_monotonic` → append line → fsync. Reads ignore a trailing partial line; append truncates it before writing. Directory fsync errors propagate (2026-11-17). | **Partially fixed 2026-11-08; fsync propagation 2026-11-17.** Partial-line repair test; interprocess lock remains open. |
| SM-9 | Castle epoch/PUK chains (`castle/envelope.rs:868-962`) | `(head epoch/PUK, epoch links, PUK rotations, current key)` | walk backward one step per link; verify signature before unwrap; reject gaps, branches, cycles, generation gaps. | **Encoded.** Optional `EpochChain`/`PukChain` deep module to shrink caller setup. |
| SM-10 | Town manifest revision (`town/manifest.rs:29-42, 86-132`) | `(manifestSeq, ordered delegations, createdAt, signature)` | `new` requires genesis seq 1; `revise` advances by one. Same-sequence forks are rejected by the SM-5 revision CAS and detected by anchors. | **Fixed 2026-11-08.** Genesis-sequence test. |
| SM-11 | Town head reissue (`town/head.rs:65-105`) | `(manifest CID/seq, entryHead, entrySeq)` | TAK signs a head binding a caller-supplied entry tip. A stale tip truncates the chain; anchors catch rollback only when present. | **Documented 2026-11-08** in `SECURITY.md`; a `VerifiedChainTip` remains optional. |
| SM-12 | Town transition clock (`town/writer.rs:149-168`; `town/validate.rs:339-411`) | `(caller now, delegation interval/revocation, entry createdAt, signature issuedAt)` | writer checks publisher validity at `now`; verifier checks at `issuedAt`. A revoked publisher can backdate into an old window. | **Documented 2026-11-08** in `SECURITY.md`. No trusted time; a writer instance is sequential but cross-instance backdating remains accepted. |
| SM-13 | Castle envelope freshness (`castle/envelope.rs:975-1002`) | `(senderDeviceId, senderHeadSeq, head history)` | sender must be active at the claimed sequence; historical senders remain valid. `senderHeadSeq` is self-asserted. | **Documented 2026-11-08** in `SECURITY.md` and `PHASE-3.md`; readers surface author, sequence, and membership. |
| SM-14 | MIME attempt/reseal gate (`keytog-atproto/src/mime.rs`, `castle_session.rs`) | `(attempt count, sealer, last BlobRef, delay)` | seal → upload every chunk → check size/CID → require generic MIME → retain first all-generic attempt; all fixed attempts run. Fresh nonces are enforced by re-sealing each attempt. | **Encoded 2026-11-08; observed-count fix 2026-11-17.** `CastleSessionExecutor` counts observed `upload_blob` calls, runs the fixed attempts and jitter, and tests pin counts and bounds. |
| SM-15 | Hostile wrapper observation log (`keytog-atproto/src/hostile.rs:93-229`) | `(mutation, observed heads, recorded bytes)` | `TruncateHead` depends on prior observations; `observe_head` trusts shape; logs grow without bound. | **Test-only.** Cap history; not production risk. |
| SM-16 | Castle checkpoint, staged revocation, cadence (`plans/PHASE-3.md:520-616, 855-893`) | `(head, checkpoint, rollback_checked, staged records, session plan)` | `compare_checkpoint` rejects rollback and equal-sequence equivocation, accepts only a direct successor as checked, and leaves a gap unchecked. `FileCastleHeadStore` enforces monotonic sequence, equal-sequence CID equality, direct `prev` linkage, and non-decreasing epochs. Rotation plans bind the successor to the old head CID and stage link/envelopes before the head CAS. `CastleCadence::plan_session` fixes upload/record counts or fails before I/O. `CastleState::require_checked` is the only path to mutation APIs. Item/grant writes re-check the head CID and commit with a store-revision CAS; `update_head` audits the merged record set; the checkpoint verifies the TAK and repairs torn lines. | **Encoded 2026-11-08; repository commit guards 2026-11-17.** Core has `compare_checkpoint`, rotation plans, the auditor, validated `SessionPlan`, and `CheckedCastleState`; the repository has head-pinned CAS writes, pre-commit audit, TAK-verified checkpoint reads, and torn-line repair. |
| SM-17 | Container header, Shamir share set, archive tags | `(true/padded chunk counts, share set fields, format tag)` | all checks live inside one open/decode/import transition; fail closed. | **No action.** Contained and well tested. |
| SM-18 | Castle item/grant authorization (`castle/item.rs`) | `(VerifiedCastleHead, citem, grant, recipient PUK generation)` | citem verifies blob profile, sender history, and signature; grant requires a mousehole citem, a sender from the citem sender's member or the principal, an active recipient at `senderHeadSeq`, the current-generation PUK when the grant claims the current head, and signature verification before HPKE unwrap. | **Encoded 2026-11-08.** Tests cover unauthorized senders, removed recipients, superseded generations, and wrong object/epoch. |

## Reserved and planned IDs

`SM-19`–`SM-24` are reserved for Phase 4 (Keep), `SM-25`–`SM-30` for Phase 5,
and `SM-31`–`SM-36` for Phase 6. The 2026-11-17 review delta uses `SM-37`–
`SM-46` so it does not collide with those planned rows.

| ID | Machine / commit point | State tuple | Legal transitions and enforcement | Status |
|---|---|---|---|---|
| SM-19 | Keep head and device history (`keep/head.rs`, `keep/rotation.rs`, `keep_checkpoint.rs`) | `(KeepTrustPin, pkRecovery, headSeq, prev, epoch, devices, signatures)` | pinned `principal_device_did_key` signs genesis `keepHead`; every `headSeq+1` transition is built on `VerifiedKeepHead` and must be signed by a device active in the previous verified head; `VerifiedKeepHead` binds `KeepTrustPin`; `pkRecovery` is immutable after genesis; at least one active device and `MAX_HISTORY_DEVICES` ceiling enforced; `update_head` audits the merged record set before writing (`SM-39`). | **Encoded 2026-11-19.** `keytog-core/tests/keep.rs` (self-enrolling signer, contiguous non-principal proof, backdated history), `keep_rotation.rs`, `keytog-atproto/tests/keep_repo.rs` (checkpoint replay, stale-state conflict). |
| SM-20 | Keep envelope and epoch link (`keep/envelope.rs`, `keep/recovery.rs`) | `(VerifiedKeepHead, kenvelope, keepEpochLink, EpochKey)` | `kenvelope` carries `deviceId: Option<KeepId>` (device vs recovery); verify the device signature before HPKE or symmetric unwrap; validate `EpochKey` epoch binding and reject all-zero keys; follow backward links one epoch at a time; reject gaps and branches. | **Encoded 2026-11-19.** `tests/keep_envelopes.rs`, `tests/keep_recovery.rs`, `tests/keep_gates.rs` (AAD swaps, wrong kind/key, forged signatures before unwrap, 3-of-5 chain). |
| SM-21 | Keep index and `kitem`/index commit pair (`keep/index.rs`, `keep_repo.rs`) | `(head CID, index CID, indexSeq, epoch, KIP1 ciphertext, blobs, wrapped DEK)` | `append_item`, `replace_item`, and `put_index` re-check both singleton CIDs and commit with a store-revision CAS (`SM-38`); `put_index` advances `indexSeq + 1` and updates `KeepIndexStore`; a crash between `append_item` and `put_index` is recovered by `KeepRepository::rebuild_index` with the revision captured before the scan; a missing index is not an empty Keep. | **Encoded 2026-11-19.** `keytog-core/tests/keep_items.rs` (KIP1, object ID, historical epoch); `keytog-atproto/tests/keep_repo.rs` (item/index round trip, stale sequence, crash + rebuild, missing index). |
| SM-22 | Keep head and index checkpoints (`keep_checkpoint.rs`, `keep/auditor.rs`) | `(head, index, head_checkpoint, index_checkpoint, rollback_checked)` | verify head/index signatures and Record CIDs on construction, before append, and on read; replay every complete head line from the statically verified baseline and every index line against the supplied verified head; ignore and repair torn trailing bytes before UTF-8 decoding; propagate file and directory `fsync` errors; a direct `+1` successor is checked; a gap is unchecked and does not advance that checkpoint; `rollback_checked` requires both. | **Encoded 2026-11-19.** `tests/keep_repo.rs` (reopen, torn UTF-8 tail, forged line, forged index epoch), `tests/keep_audit.rs` (independent statuses, rollback/equivocation/gap). |
| SM-23 | Keep session cadence and jitter (`keep/cadence.rs`, `keep_session.rs`) | `(plan, observed uploads, kitem writes, trailing index write, delay)` | reserve 1 record slot and `index_chunks * mime_attempts` upload slots for the mandatory trailing `keepIndex` CAS write (`indexSeq + 1` under a fresh DEK, real or no-op); preflight projected entry uniqueness and payload size before writes; verify no-op plaintext against the authenticated existing object; run every fixed MIME attempt, count observed `upload_blob` calls, apply bounded jitter, and abort before the failing object's record. | **Encoded 2026-11-19.** `keytog-core/tests/keep_audit.rs` cadence bounds and `keytog-atproto/tests/keep_repo.rs::a_session_executes_the_fixed_cadence` (real, no-op, mismatch, index-only). |
| SM-24 | Keep whole-Keep terminal shred (`keep/shred.rs`, `keep_repo.rs`) | `(CheckedKeepState, KeepShredPlan, kenvelopes, keepEpochLinks, keepIndex, KeepKeyring)` | require `confirmed = true` and `&CheckedKeepState<'_>`; re-check the head and index CIDs and the live key-record rkey sets against the plan; delete all `kenvelope`s, all `keepEpochLink`s, and `keepIndex` in a store-revision CAS batch; zeroize all in-memory epoch keys in `KeepKeyring` only after the commit; irreversible by design. | **Encoded 2026-11-19.** `keytog-core/tests/keep_audit.rs` (confirmation, inventory, bounded epoch range), `keytog-atproto/tests/keep_repo.rs::shred_deletes_key_records_and_zeroizes_the_keyring`. |
| SM-25 | Local lock and journal domain (`lock.rs`, local replica and checkpoints) | (resource identity, stable lock inode, journal, affected directories) | Validate and lock before mutation → durably write journal → apply and flush affected entries and directories → durably retire journal. An unresolved I/O error fences further writes until recovery. Read-only checks use a stable view without repair. | **Planned (Phase 5).** Inject failure at every durable step and reject alias/lock contention. |
| SM-26 | Backup generation (`backup_vault`) | (pinned source identity and revision, exact inventory, staged generation, verified published generation) | Capture and authorize source view → stage blobs first then records → verify readback and flush generation → atomically and durably publish. Failure preserves the prior verified generation. | **Planned (Phase 5).** Interrupt a second backup at each publication step and restore the committed generation. |
| SM-27 | Restore (`restore_vault`) | (original identity, trusted inventory, isolated destination and revision, verification evidence) | Verify source → fence empty operation-owned destination → stage/import → verify destination view and expected samples with disposable checkpoint state → publish verified result. Partial or ambiguous outcomes require guarded recovery. | **Planned (Phase 5).** Interrupt and retry without touching unrelated data; drill with the source offline and fresh recovery state. |
| SM-28 | Space credentials and placement (`SpacePdsAdapter`) | (pinned origin, auth profile, subject, Space/repo, scoped credentials, effective policy) | Validate compatible profile and private policy → authorize scoped operation → refresh only against the bound profile → disable on binding/policy failure. Publication stays on the selected placement. | **Planned (Phase 5), gated on Q2.** Test incompatible profiles, wrong scope and isolation. |
| SM-29 | Repository CAR verifier (`verify_repo_car`) | (exact block bytes and CIDs, independently bound repository key, signed root, canonical MST) | Bound parse and recompute consumed CIDs → verify v3 signature → walk canonical MST and verify record CIDs. Output proves one commit only. Zone authority and freshness are separate inputs to transfer. | **Planned (Phase 5).** Reference vectors and bounded malformed-input tests. |
| SM-30 | Vault CLI (`keytog-cli`) | (pinned config, read-only preflight, protected staged output, operation outcome) | Preflight without persistent side effects → validate explicit destination/sharing scope → execute one guarded transition → publish fully verified output or recover safely. | **Planned (Phase 5).** Check byte-identical files on dry run, no-clobber output and no widened grants. |
| SM-31 | Adversarial harness (`adversary::analyze_view`, `chaos::simulate_deployment`, planned) | `(seed, Countermeasures, TestDeployment, AttackerView, AdversaryReport)` | build deterministic deployment across Seam 1 and Seam 2 → run countermeasure-enabled baseline + single-countermeasure ablations + §17.2/17.3/17.4 drills → emit `AdversaryReport` (fail CI if Castle/Keep baseline leaks > 0); cap `HostilePdsAdapter` logs (`SM-15`). | **Planned (Phase 6).** |
| SM-32 | Fuzz/corpus frame (`fuzz/`, `tests/fuzz_corpus.rs`, planned) | `(target, seed corpus, regression corpus)` | isolate `fuzz/` (`exclude = ["fuzz"]` in root `Cargo.toml`) → nightly `cargo-fuzz` exploration → check crashes into `fuzz/regressions/<target>/` → deterministic replay in `cargo test --workspace --locked` on every PR. | **Planned (Phase 6).** |
| SM-33 | OAuth 2.1 / DPoP session (`pds::SessionV2`, planned) | `(ActiveBearer \| ActiveDpop \| Dead, tokens, DpopKey, as_nonce, pds_nonce, server_generation)` | login/exchange (`sub == expected_did`) → XRPC with `Authorization: DPoP` + ES256 `DPoP` proof (`ath`, query-stripped `htu`, `jti`, `iat`, `nonce`) → on `400/401 use_dpop_nonce`, update origin nonce and retry once (budget = 1, incl. writes/refresh) without marking `Dead` → on token `401` (reads), refresh once via `/oauth/token` and increment `server_generation` → `400/401/403` refresh failure marks `Dead`, `429/5xx` stays `ActiveDpop`; no automatic downgrade to Bearer. | **Planned (Phase 6).** |
| SM-34 | S3 conditional-write journal (`S3ReplicaAdapter`, planned) | `(replica.json + ETag, journal.json, records, blobs)` | validate batch & `StoreRevision` → `PUT journal.json` (`If-None-Match: "*"`) → apply record `PUT`/`DELETE`s → commit `PUT replica.json` (`revision + 1`, `If-Match: "<old_etag>"`) → `DELETE journal.json`; `open()` rolls back any surviving `journal.json`. | **Planned (Phase 6).** |
| SM-35 | `pk_recovery` re-split (`plan_resplit`, `KeepRepository::resplit_recovery`, planned) | `(CheckedKeepState, old/new KeepTrustPin, new RootSeed, next EpochKey, supersededPkRecovery)` | active device generates fresh `RootSeed` (`pk_recovery' != pk_recovery`) & `K_keep_{e+1}` (`epoch + 1`) → split shares → build `KeepEpochLink` (`e -> e+1`), device/recovery `Kenvelope`s, and `keepHead` (`headSeq+1`, `epoch+1`, `supersededPkRecovery` appended) → pre-commit audit → head-pinned CAS batch (creating new records, deleting old `deviceId == None` recovery envelopes, updating `keepHead`) → checkpoint & `VaultConfig` update. | **Planned (Phase 6).** |
| SM-36 | Space-preferred default (`space_compat_for`, `vault init`, planned) | `(pds_url, now_unix, SpaceCompatStatus, --storage flag)` | evaluate `space_compat_for` → `Supported` selects `space` (with confidentiality caveat); `StaleMatrix` fails closed (exit `2` `config`); `UnsupportedHost` fails exit `2` on explicit `--storage space` or falls back to `public` with warning when `--storage` was omitted. | **Planned (Phase 6).** |

## Review delta (2026-11-17)

The Phase 2/3 review plan named ten underspecified machines (M-a–M-j). These
rows make each explicit.

| ID | Machine / commit point | State tuple | Legal transitions and enforcement | Status |
|---|---|---|---|---|
| SM-37 | M-a Castle checkpoint store (`castle_checkpoint.rs`) | `(append log, last head, trust pin)` | read complete lines only → verify CID and TAK → append direct successor → fsync; a torn final line is ignored and repaired before append; cap 16 MiB. | **Encoded 2026-11-17.** Torn-line, forged-head, CID, sequence, and cap tests. |
| SM-38 | M-b `CheckedCastleState` lifecycle (`castle_repo.rs`) | `(VerifiedCastleHead, head CID, store revision)` | a mutation re-reads the head CID and commits with a revision CAS; a head transition invalidates stale states with `Conflict`; multiple record writes at one head remain valid. | **Encoded 2026-11-17.** Stale-state rejection test. |
| SM-39 | M-c `update_head` staged set (`castle_repo.rs`) | `(old records, new records, new head)` | merge old and new by rkey → audit coverage → write staged records → CAS head → append checkpoint; the audit runs before the first write. | **Encoded 2026-11-17.** Missing-cenvelope rejection test. |
| SM-40 | M-d plan-to-`CastleUpdate` assembly (`castle/rotation.rs`, `castle_repo.rs`) | `(plan, caller CastleUpdate)` | a plan carries the successor head and staged records, but the caller assembles `CastleUpdate`; `update_head` rejects missing coverage via the auditor, not by matching plan identity. | **Open.** Callers must pass the plan's records; a typed bundle would close the gap. |
| SM-41 | M-e session executor (`castle_session.rs`) | `(plan, observed uploads, records)` | every fixed MIME attempt runs → each `upload_blob` increments the observed count → the final counts must equal the plan; a failure aborts without a citem. | **Encoded 2026-11-17.** Count tests. |
| SM-42 | M-f PDS session (`pds.rs`) | `(Active/Dead, tokens, refresh lock)` | 400/401/403 refresh → `Dead`; 429/5xx → stay `Active` and retry; one refresh attempt per used access token. | **Encoded 2026-11-17.** Dead and transient-refresh tests. |
| SM-43 | M-g Town manifest revision (`town_repo.rs`, `town/manifest.rs`) | `(manifestSeq, revision, head)` | require `current + 1` → verify both sides → `apply_writes_at`; PDS sends `swapCommit`. | **Encoded 2026-11-17.** Sequence-skip test. |
| SM-44 | M-h Town writer/verifier cursors (`town/writer.rs`, `town/verify.rs`) | `(last head, expected seq, previous CID, anchor)` | writer rejects a reused head; verifier consumes `self` at `finish`; neither cursor is caller-assembled. | **Encoded.** Existing writer/verifier tests. |
| SM-45 | M-i local replica journal (`local.rs`) | `(metadata, journal, records, blobs, revision)` | validate → durable journal → apply → delete journal; recovery rolls back; directory fsync errors propagate. | **Encoded (single-process).** Cross-process lock remains Phase 5. |
| SM-46 | M-j anchor log (`anchor_store.rs`) | `(append log, last anchor)` | check monotonic → append line → fsync; read ignores a torn final line; append repairs it; no interprocess lock. | **Encoded (single-process).** Cross-process lock remains Phase 5. |

## Phase 5 integrity review delta (2026-11-22)

| ID | Machine / code seam | State tuple | Legal transitions / enforcement | Status |
| --- | --- | --- | --- | --- |
| SM-48 | Replica sync publication (`sync_replica`) | (trusted source view, expected destination revision, per-record continuity, staged dependencies and related pointers) | Validate identity and authorization → reject divergence, ambiguous revisions, unsafe placement or terminal Keep → stage blob/record dependencies → commit pointers through one CAS boundary → reconcile ambiguous acknowledgement by exact readback. | **Planned (Phase 5).** Exercise same-rkey replacements, stale CAS, response loss, and two-replica post-shred sync. |

## Encoded reference machines

These are already explicit and should stay the pattern for new state:

- **Town entry chain:** `TownVerifier` owns `expected_seq`, `previous_cid`, and
  `anchor_matched`; `finish` consumes `self`.
- **Town delegation lifecycle:** active/expired/revoked intervals and
  non-overlap are validated in `town/validate.rs`.
- **Castle head transitions:** genesis and `next` derive sequence and `prev`;
  `check_successor` checks retained history.
- **Castle epoch/PUK chains:** SM-9.
- **Castle item/grant authorization:** SM-18.
- **Local replica journal:** SM-7 after locking is fixed.
- **Anchor log:** SM-8 after locking is fixed.
- **Container object header:** SM-17.

## Update rule

For each change that adds state:

1. Name the commit point (the single write/check that makes the transition
   durable).
2. Name the recovery path after a crash, timeout, or conflict.
3. Add a transition-matrix test, one bypass test (skip, replay, or race), and a
   stateful sequence test where operations compose.
4. Update this row and the phase plan in the same commit.

The full review rationale and fix order live in
`plans/REVIEW-2026-11-07-STATE-MACHINES.md`.
