# Phase 5 adversarial review of file integrity and security

**Review base** `f66a6e4` on `dev`, after the Phase 4 Keep merge.

## Verdict

Phase 5 needs explicit commit points for backup, restore and sync before it
can safely handle files. A successful CID comparison could previously accept
an old or incomplete inventory, the drill could erase its source, and the
existing Castle session path could give every member access to a
recipient-only write. The revised plan makes these conditions testable
implementation gates. This review changes planning documents. The
implementation tests below are acceptance requirements.

## Findings and acceptance tests

| ID | Severity and owner | Verified gap at the review base | Enforcement and required test |
| --- | --- | --- | --- |
| P5-I01 | Critical · restore (SM-27) | The CLI and harness described wiping the source before proving restore. The empty-target check and final report were separated by persistent writes, with no recovery procedure. | Drill against an isolated same-identity destination with the original intact and unreachable from the restore process. Fence target emptiness. Interrupt after each batch, lose the final response, and fail final verification. Retry only on the identified operation-owned destination or start fresh. Preserve the original and unrelated destination data. |
| P5-I02 | Critical · Castle CLI/session (SM-30) | The planned recipient path used an executor that calls `Citem::seal` for all real writes. That constructor adds a Castle epoch wrap. [Executor](../../crates/keytog-atproto/src/castle_session.rs#L157) · [Sealing paths](../../crates/keytog-core/src/castle/item.rs#L66) | Bind the sharing choice to sealing. Assert the epoch wrap is absent, the selected member decrypts, another current member with the epoch key cannot, and failure never broadens access. |
| P5-I03 | High · backup and sync (SM-26, SM-48) | The plan captured the destination revision but could collect source pages from different revisions. Matching source-supplied CIDs did not prove authorization, completeness or freshness. | Require a single source view, exact authenticated coverage and independent freshness. Interleave a source update during paging. Reject omitted zones/dependencies, replay, duplicate paths, an invalid unsampled private item or grant beside a good sample, and aggregate-limit overflow before publishing. |
| P5-I04 | High · publication (SM-25, SM-26, SM-48) | A second backup could overwrite singleton record files before committing the new inventory. A local delete batch unlinks collection entries and retires the journal without a collection-directory flush on that path. [Local write and journal operations](../../crates/keytog-atproto/src/local.rs#L699) | Stage a separate generation and durably publish it. Inject failure around file, directory, journal and pointer commits. Verify that either the previous generation or its complete replacement restores, that recovery is repeatable, and that acknowledged deletions remain deleted. Reject lock aliasing or unsupported durability. |
| P5-I05 | High · restore evidence (SM-27) | Digest comparisons were optional. Backup did not preserve the signed history needed to authorize a valid later-enrolled Keep signer on a replacement machine. [Keep head loading](../../crates/keytog-atproto/src/keep_repo.rs#L1185) | Recover with fresh local state, independent pins and checkpoints, protected history, a quorum and historical data. Require matching independent samples for each populated private zone. Reject missing evidence, a bad expected digest, or unchecked freshness for verified acceptance. Assert reports cannot disclose digests. |
| P5-I06 | High · sync (SM-48) | Higher singleton sequences alone could not establish continuity. Keep index has no prior CID, and ordinary sessions reseal items at the same rkey. [Keep index](../../crates/keytog-core/src/keep/index.rs#L153) · [Castle rewrite](../../crates/keytog-atproto/src/castle_session.rs#L194) | Specify per-type authority and continuity. Test honest same-rkey replacement, equal-sequence differing CIDs, two-sided rewrites, missed updates and an interleaved destination commit. Keep related active pointers atomic or refuse the capability. |
| P5-I07 | High · Keep lifecycle (SM-48, SM-30) | The CLI promised destruction across backups. The library removes key records from one adapter and clears one keyring. An intact backup and surviving recovery shares may still decrypt. [Library scope](../../crates/keytog-atproto/src/keep_repo.rs#L1053) | Gate the command on durable terminal handling. Test an interrupted shred and sync from an older replica to a known terminal destination. Verify that ordinary sync cannot resurrect access and that the CLI accurately states the scope and surviving-copy risk. |
| P5-I08 | High · CLI and verification (SM-25, SM-30) | Normal local opens can initialize and recover state. Castle and Keep state loads can advance checkpoints. No protected output contract covered private reads and enrollment. [Local open](../../crates/keytog-atproto/src/local.rs#L222) · [Castle load](../../crates/keytog-atproto/src/castle_repo.rs#L549) · [Keep load](../../crates/keytog-atproto/src/keep_repo.rs#L589) | Use read-only views in preflight and candidate verification. Assert byte-identical persistent state after dry run with a damaged tail and after failed verification. Test symlink/existing output, write failure, interrupted init, no plaintext on captured stdout/stderr, and durable no-clobber publication. |
| P5-I09 | High · Spaces (SM-28) | The plan assumed a bearer refresh and a repository CAR path. The upstream alpha has breaking changes and a new archive format. A same-DID Space and public repo are distinct disclosure scopes. | Pin the exact supported protocol profile and verify the signed export, credential scope, effective policy and blob isolation. Test unavailable endpoints, wrong scope, origin changes and attempted Space-to-public transfer. Keep unsupported paths disabled. [AT Protocol beta announcement](https://atproto.com/blog/getting-ready-for-the-spaces-public-beta) |
| P5-I10 | High · CAR proof (SM-29) | The numbered algorithm omitted recomputing the exact bytes of consumed commit and MST blocks and required only key ordering, without checking canonical MST layers. A repo signature has the authority of the repository signer. | Check all consumed block CIDs before traversing links, enforce canonical topology and bound parsing and work. Test reference vectors, altered consumed blocks, invalid layers and a valid repo signature over stale vault state. [AT Protocol repository spec](https://atproto.com/specs/repository) |

## Trust limits and decisions needed

- **Recovery and publication (5.A3, 5.B2, 5.B4).** Record the supported
  filesystems and backend capabilities, evidence that survives a replacement
  machine, and the exact commit and recovery boundary. A compromised host can
  withhold data or misreport its storage status. A local checkpoint detects
  rollback only relative to the checkpoint that survived independently.
- **Identity and hosting (5.B4, 5.B6).** Restore preserves Keytog’s original
  repository identity. Require a documented same-DID provisioning path before
  making a remote recovery claim. Different-DID restore is a separate format
  and trust decision. [AT Protocol account spec](https://atproto.com/specs/account)
- **Spaces (5.B1)** needs a pinned reference auth and export profile. Resolve
  any scope conflict with the current app-password-only phase before accepting
  it. Provider-controlled metadata and eventual removal from caches remain
  outside Keytog’s guarantees.
- **Shred (before CLI exposure).** Define authenticated terminal evidence,
  retention and retry semantics. Historical ciphertext and independently
  copied recovery material may survive. Check every supported sync path
  against this lifecycle before enabling the CLI command.

SM-25–SM-30 are updated in the [registry](../STATE-MACHINES.md). SM-48 records the
sync publication transition and its destination revision fence.
