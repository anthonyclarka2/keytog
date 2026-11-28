# User Mistake Model: keytog

**Status:** Design research, 2026-11-06; usability validation added 2026-11-26.
This is not a command reference.
**Scope:** The current library and CLI surface and the Town, Castle, Keep,
Spaces, backup, recovery, and release flows.
**Audience:** CLI and UX designers, operators, security reviewers, docs writers,
and test authors.

## Why this document exists

`keytog` protects data with keys, signatures, and careful storage rules. Most
real-world failures will still be user mistakes: publishing the wrong object to
Town, sharing the whole Castle for one file, losing the recovery quorum,
revoking a member and assuming old objects became unreadable, or treating the
PDS as a backup.

This document catalogs plausible user mistakes, the harm each causes, the
guardrail that should catch it, and whether that guardrail exists today. It is
about **mistakes**, not adversaries. A hostile PDS, a compromised host, and a
stolen device are covered by `SECURITY.md` and `plans/archive/RESEARCH-atproto-keybase.md`.
A user mistake can make those attacks much worse.

The list is broad, not mathematically exhaustive. The categories are intended
to cover every distinct failure mode in the planned product.

## Method

Walk each user journey end to end: account setup, zone selection, encryption,
publishing, sharing, revocation, recovery, backup, restore, migration, and
incident response. At each step ask:

- What can be confused with what?
- What can be skipped, or done in the wrong order?
- What can be over-shared, under-backed-up, or deleted too early?
- What does the user believe the action does, and what does the mechanism
  actually do?
- What happens if the PDS, the device, the network, or the user is unreliable?

Then map each answer to a guardrail and a status. A guardrail that exists only
in library code is marked `API`; a guardrail that exists only in prose is marked
`Docs`. The gap between them is the product work.

## Contents

- [Method](#method)
- [Current surface](#current-surface)
- [How to read the register](#how-to-read-the-register)
- [Out of scope](#out-of-scope)
- [Top mistakes to design against first](#top-mistakes-to-design-against-first)
- [Mistake register](#mistake-register)
- [Cross-cutting guardrails](#cross-cutting-guardrails)
- [Guardrails by phase](#guardrails-by-phase)
- [Test requirements](#test-requirements)
- [Usability validation](#usability-validation)
- [Open questions](#open-questions)
- [Sources](#sources)

## Current surface

"User" here includes the principal operating the CLI, a Castle member, a
counterparty, a recovery share holder, and a library integrator.

The Phase 5/6 CLI is the user surface (`crates/keytog-cli`). It exposes
`vault init` and `vault checkpoint`; `doctor` and `status`; Town
`publish`/`verify`/`list`; Castle `write`/`add-member`/`add-device`/
`revoke-member`/`revoke-device`/`rotate`/`grant`/`verify`/`list`/`read`; Keep
`write`/`add-device`/`revoke-device`/`rotate`/`verify`/`list`/`read`/`recover`/
`resplit`/`rebuild-index`/`shred`; `backup create`/`verify`; `restore` and
`restore drill`; Space `create`/`policy`/`members`/`delete`; and `sync`.

What exists today:

- Town, Castle, and Keep records, keys, envelopes, grants, encrypted indexes,
  auditors, fixed write cadence, and jitter.
- Local, memory, hostile, public-PDS, Space, and S3 storage adapters.
- Backup and restore over records plus content-addressed blobs, with manifests,
  CID checks, sample decryption, and a restore drill.
- Recovery-share generation, `keep recover`, and `keep resplit` for a lost or
  compromised share set. Re-split does not require any old share.
- OAuth 2.1 + DPoP, the Space compatibility matrix, the adversarial harness,
  fuzz-corpus replay, and the release gate.
- Frozen exit codes `0`–`9`, typed confirmation phrases, owner-only key and
  share files, and a non-TTY refusal path that never prompts.

Current limits that matter to the guardrails below:

- Town, Castle, and Keep CLI commands read and write the local replica. PDS and
  Space publication paths exist in `keytog-atproto` but are not yet wired
  through those zone commands.
- `dev.keytog.*` remains a placeholder. Writes are blocked by default unless
  the vault was initialized with `--allow-placeholder-namespace`, and every
  write then prints a prominent warning.
- `keep shred` is refused until terminal replication fencing is defined.
- A fresh device with a new signer still cannot be enrolled from shares alone.

The register uses status labels such as `API`, `P3`, `P4`, `P5`, `CLI`, `Docs`,
and `Accepted`, sometimes in combination. `API` means the library refuses the
bad state. `CLI` means the command path itself refuses or warns; it does not
mean the refusal has been validated with human participants.

## Out of scope

- Deliberate misuse against another person.
- Malware, a compromised OS, a keylogger, or a stolen unlocked device.
- Physical coercion of the principal or a share holder.
- Dependency vulnerabilities; see `SECURITY.md` and `plans/UPSTREAM-ISSUES.md`.
- A hostile PDS or Space host as the primary actor; the user mistakes that make
  those attacks worse are in scope, the attacks themselves are not.
- Proving that a user followed the recovery or backup instructions. The product
  can warn and test, not inspect the physical world.

## How to read the register

**Risk** combines severity and likelihood.

| Code | Meaning |
| --- | --- |
| `S1` | Permanent data loss, public disclosure, identity takeover, or irreversible crypto-shredding. |
| `S2` | Wrong recipient, over-sharing, recoverable loss, broken verification, or wasted writes. |
| `S3` | Failed or confusing operation with a clear recovery path. |
| `H/M/L` | Likely, plausible, or unlikely for a normal user. |

**Status** means the guardrail's current state, not whether the mistake is
documented.

The register below has 160 entries across 12 categories. Entries can repeat
across categories because the same mistake can appear at setup, operation, and
incident response; the ID is the canonical reference. The top 15 and the
cross-cutting guardrails are the actionable summary; the register is the
reference.

## Top mistakes to design against first

These are the failures that most deserve explicit UX, tests, and confirmation
flow before a public beta.

| Rank | ID | Mistake | Why it is dangerous | First guardrail |
| --- | --- | --- | --- | --- |
| 1 | B1 | Putting private data in Town | Public disclosure cannot be undone; the PDS, relays, and scrapers may copy it immediately. | Zone choice is explicit; show "readable by anyone" before every Town write. |
| 2 | E1 | Losing all principal devices without recovery shares | The Keep becomes permanently unrecoverable. | Require a recovery ceremony and a restore/decrypt drill before enabling Keep writes. |
| 3 | E9 | Crypto-shredding the Keep by accident | Destroying `K_root` and its shares is irreversible, including backups. | Separate command, typed confirmation, list affected shares/backups, no default. |
| 4 | F1 | Uploading a plaintext file through a private-zone command | The server stores readable bytes; encryption is bypassed. | Private-zone commands accept only sealed chunks or a sealed-object builder. |
| 5 | D3 | Assuming revocation unshares existing objects | A removed member keeps objects they already decrypted. | Say "stops future access" in the command, prompt, and docs; never say "revokes all access". |
| 6 | A4 | Leaving the PDS in `did:plc` rotation keys | The PDS can rewrite the DID document and hijack the account. | Post-signup check, prominent warning, and a setup step that removes the PDS key. |
| 7 | E2/E3 | Storing recovery shares online or all together | One cloud compromise or one house fire defeats the threshold. | Share ceremony, distribution checklist, no screenshots, no cloud paths, no Castle members. |
| 8 | G1/G2 | Treating the PDS or a records-only CAR as a backup | Records survive; blobs do not. Account deletion removes hosted blobs. | Backup wizard includes blobs, keys, shares, anchor, and a verified restore drill. |
| 9 | A6 | Passing an app password in argv, shell history, or an environment variable | Account takeover from a transcript or process list. | Read from a protected file or stdin; redact; refuse secret-bearing argv. |
| 10 | C9/C10 | Verifying Town with no local anchor | Signatures and chain integrity pass, but rollback is undetected. | Surface `rollback_checked = false`; offer an explicit checkpoint before high-assurance use. |
| 11 | D1 | Sharing the whole Castle for one object | Every Castle member gets access to a one-off share. | Default to a mousehole grant; whole-Castle sharing is a separate explicit choice. |
| 12 | I6 | Treating a Space as confidentiality | The Space host still sees the bytes it serves. | Say "access control, not encryption" at the choice point; encrypt before upload. |
| 13 | H1/H3 | Secret in argv or a prompt that hangs when stdin is not a TTY | Leaks credentials or breaks automation. | No secret argv; no prompt when stdin is not a TTY; documented `--yes` and exit codes. |
| 14 | C4 | Two writers or a manifest update while the writer is running | Lost updates, duplicate entry keys, or a broken head. | One writer per repo; quiesce on manifest change; explicit lock and compare-and-swap. |
| 15 | K1/K2 | Using the pre-alpha build or `dev.keytog.*` on real data | Formats may change and the placeholder namespace is not production. | Hard block production writes; banner; version and namespace preflight. |

## Mistake register

### A. Identity, account, and trust bootstrap

| ID | Mistake | Consequence | Guardrail / detection | Risk | Status |
| --- | --- | --- | --- | --- | --- |
| A1 | Logging in to the wrong ATProto account | Writes land in the wrong repo; private data is mislabeled. | Show DID, handle, and PDS before writes; compare the session DID to the expected DID. | S1/M | API |
| A2 | Taking the TAK, manifest, or DID from the PDS response | The PDS becomes the trust root; a hostile host can substitute its own Town. | Build `TownTrustPin` from enrollment or caller config, never from a PDS response. | S1/M | API rule; CLI missing |
| A3 | Confusing a handle with a DID | A reassigned or lookalike handle points at the wrong person. | Display the DID; resolve and check the handle; warn that handles can change. | S1/M | Docs |
| A4 | Leaving the PDS key in `did:plc` `rotationKeys` | The PDS can rewrite the DID document and hijack the account. | Post-signup check; remove the PDS key; keep rotation keys offline (D6). | S1/H | Docs |
| A5 | Losing the offline rotation keys | The account can no longer be recovered or migrated cleanly. | Two offline rotation keys, protected backups, documented recovery test. | S1/M | Docs |
| A6 | Typing an app password into argv, a shell profile, or a chat | Credential leak and account takeover. | Protected file or stdin; no argv/env secret; redact tokens and passwords. | S1/H | API config; CLI missing |
| A7 | Using HTTP or allowing redirects for a non-loopback PDS | Credentials or session tokens travel in clear text or to the wrong host. | HTTPS outside loopback; no redirects on credential-bearing requests. | S1/M | API |
| A8 | Pointing at the wrong PDS URL | Login fails, or a different account is used. | Expected DID check; display host and DID; refuse session mismatch. | S2/H | API |
| A9 | Reusing one `vaultId` across repos or creating two Towns in one repo | Cross-vault replay and ambiguous verification. | One Town per repository; pin the vault; refuse mismatch. | S2/M | Phase 2 rule |
| A10 | Copying a pin or fingerprint from an untrusted message | Attacker-supplied trust root. | Compare a short fingerprint out of band; show the full DID; no "trust on first use" as the only check. | S1/M | Docs |
| A11 | Reusing one TAK for unrelated Towns or vaults | Cross-vault trust confusion; a compromise or mistake in one Town affects the other's authority story. | One TAK per vault; display the vault ID and TAK fingerprint together; document the binding. | S2/M | Docs |
| A12 | Treating `did:plc` `rotationKeys` as threshold multisig, or treating the 72-hour window as a guarantee | One key can rotate the DID; a higher-priority key has a limited recovery window, not a veto. | Explain the ordered priority list; keep every rotation key offline and separate; monitor PLC changes. | S1/M | Docs |

### B. Zone and data classification

| ID | Mistake | Consequence | Guardrail / detection | Risk | Status |
| --- | --- | --- | --- | --- | --- |
| B1 | Publishing private data to Town | Public, permanent disclosure. | Explicit zone argument; a "readable by anyone" preview; no silent default. | S1/H | CLI: required `--zone town` + warning |
| B2 | Assuming a zone name means encryption | Plaintext in Town, or a Castle/Keep write that never encrypts. | Show "encrypted / not encrypted" before the write; private zones accept sealed objects only. | S1/M | P3/P4 |
| B3 | Assuming a Space is confidential | The Space host and anyone with a credential can read the bytes. | Copy says "access control, not confidentiality"; encryption happens before upload. | S1/M | CLI + Docs |
| B4 | Putting Castle/Keep records in the public repo with plaintext metadata | Filenames, sizes, recipients, or timing leak even when the body is encrypted. | Random rkey, no public `createdAt`, encrypted index, no filename in the record. | S2/M | P3/P4 |
| B5 | Mixing work, family, and principal data in one vault | The wrong audience gets a key or a grant. | Separate vault/repo per context; show the vault name and DID on every write. | S2/M | Docs |
| B6 | Putting an object in the wrong zone | Over-sharing or self-lockout; the AAD binds the zone. | Zone is part of the sealed object context; reject cross-zone opens; show the zone in the prompt. | S2/M | API |
| B7 | Expecting per-record access inside a Space | Space reads are all-or-nothing at the segment boundary. | Explain the boundary; use mousehole grants for per-object sharing. | S2/M | Docs |
| B8 | Treating `rkey` as object identity | A hostile PDS can relocate an intact record; the object still decrypts. | Treat `object_id` as identity; document relocation as an accepted limitation. | S2/M | Accepted |
| B9 | Uploading Town media with EXIF or GPS | Location and device metadata leak. | Media scrubber at the Town media writer; warning for arbitrary caller-supplied bytes. | S1/M | P5/Docs |

### C. Town publishing and verification

| ID | Mistake | Consequence | Guardrail / detection | Risk | Status |
| --- | --- | --- | --- | --- | --- |
| C1 | Publishing an entry before the manifest and genesis head exist | Failed or partial initialization. | Atomic `initialize`; preflight manifest and head; refuse append without a verified head. | S2/H | API |
| C2 | Publishing with the `dev.keytog.*` placeholder namespace | Records are not production data and may be ignored or invalid later. | Hard block production writes while the namespace is a placeholder; banner in `--status`. | S2/H | CLI hard block (exit `2`) |
| C3 | Using the wrong TAK or a Publisher that is not delegated | Write rejected; or a false belief that the Publisher can sign the manifest. | Writer checks the signer role; Publisher cannot sign a manifest. | S3/M | API |
| C4 | Two writers, or a manifest update while a writer is running | Lost update, duplicate entry rkey, or a head that no longer matches. | One writer per repo; quiesce on manifest changes; lock and compare-and-swap. | S2/M | Phase 2 rule |
| C5 | Backdating `issuedAt` or assuming it proves signing time | Historical signatures can be made to look earlier than they were. | Do not claim trusted time; external timestamp or witness in Phase 5. | S2/M | Docs; P5 |
| C6 | Editing a signed Town entry after publishing | The record CID changes and every later `prev` fails. | Entries are immutable; refuse edits; publish a new entry instead. | S2/M | API |
| C7 | Adding a signature after publishing | The entry CID changes and descendants become invalid. | Attach all signers before publish; show the final CID before the write. | S2/M | API |
| C8 | Deleting, reordering, or truncating Town records | Data loss and a broken or detected chain; a hostile PDS can do this. | Verifier, signed head, and anchor; backups. | S1/M | API |
| C9 | Treating a valid signature check as rollback-proof | A hostile PDS can serve an older valid snapshot. | Surface `rollback_checked`; require a local anchor for rollback resistance. | S2/M | API summary |
| C10 | Never checkpointing, or checkpointing once and never again | The rollback window grows without bound. | Show anchor age; explicit checkpoint command; recommend a cadence. | S2/M | P5/CLI |
| C11 | Treating the local anchor as tamper-proof | An attacker with write access to the anchor file can rewrite history. | Owner-only file, `O_NOFOLLOW`, backup; external anchoring in Phase 5. | S2/M | API/ Docs |
| C12 | Using `importRepo` or a CAR import as a client-signed migration | The PDS re-signs commits and historical signatures are not preserved. | Do not promise client-signed migration on a hosted PDS; use the documented export/restore path. | S2/M | Docs |
| C13 | Using local time or a timezone for `createdAt`/`issuedAt` | Wrong timestamps, failed delegation windows, confusing history. | UTC RFC 3339; reject invalid times; display UTC or the local equivalent clearly. | S3/M | API |
| C14 | Publishing a payload with nested ATProto blob objects | Town writer rejects it; media workflow is not supported yet. | Reject at the CLI boundary with a clear "Town media is not implemented" message. | S3/M | CLI/API (exit `4`) |
| C15 | Overwriting the manifest or head with `put_record` when a create was intended | Lost history or a head/manifest mismatch. | Use atomic writes; require explicit replacement; compare the current CID. | S1/L | API partly |
| C16 | Reusing one Publisher key across unrelated Towns | A delegated write for one vault can be attempted against another; the vault binding catches it, but the key's blast radius is wider. | One Publisher per Town; display the vault and Publisher fingerprint; rotate on context change. | S2/M | API/Docs |

### D. Castle membership and grants

| ID | Mistake | Consequence | Guardrail / detection | Risk | Status |
| --- | --- | --- | --- | --- | --- |
| D1 | Sharing the whole Castle for a one-off object | Every Castle member can read it. | Default to a mousehole grant; whole-Castle is a separate explicit choice. | S1/H | P3 |
| D2 | Granting to the wrong member, DID, or device | Wrong person can decrypt the object. | Recipient picker with DID and key fingerprint; no free-text handles; confirm the object and zone. | S1/M | P3 |
| D3 | Assuming revoking a member unshares existing objects | The removed member keeps what they already decrypted. | Say "stops future access"; show the forward-only warning; record what was shared. | S1/H | P3 |
| D4 | Revoking the wrong member or rotating the wrong epoch | The intended member keeps access, or a legitimate member is locked out. | Show member, devices, epoch, and affected objects; dry-run before rotate. | S2/M | P3 |
| D5 | Adding a device to the wrong member or PUK generation | The wrong device can decrypt, or the right device cannot. | Enrollment flow with device key fingerprint and member confirmation. | S1/M | P3 |
| D6 | Exporting or sharing a PUK or device private key "to help" | Bypasses the device and member model; no auditable revocation. | Do not expose private keys; recovery is via shares only. | S1/L | P3/P4 |
| D7 | Giving recovery shares to Castle members | Violates R2: one Castle leak helps reach the Keep. | Share ceremony warns; require a trust set disjoint from Castle; no automatic shares. | S1/M | P4 |
| D8 | Treating Space membership as cryptographic access | Removing a member from the Space does not rekey existing ciphertext. | Encrypt first; explain that Space membership is access control, not decryption. | S1/M | P5/Docs |
| D9 | Granting to an expired or revoked member | Write rejected, or an old key remains usable for old objects. | Show delegation/PUK status; check active epoch and revocation time. | S2/M | P3 |
| D10 | Using a shared counterparty account | Several people may hold the same key or login. | Prefer per-person or per-agent keys; show the recipient identity, not just a label. | S2/M | Docs |
| D11 | Assuming a Castle member can read Keep | The Castle path stops at the Keep wall. | Role matrix and copy: "Castle members cannot read Keep." | S2/M | Docs |
| D12 | Assuming a grant record hides the recipient or object | Grant metadata is visible to the host and may be public. | Minimize grant metadata; use a Space if metadata isolation matters; warn. | S2/M | P3 |
| D13 | Ignoring a stale PUK or stale Castle head | A revoked member may appear current, or a rollback may go unnoticed. | Box Auditor, signed head with sequence, anchor freshness. | S1/M | P3 |
| D14 | Updating membership while a writer is offline | A stale head can be accepted or a write can race. | Freshness check; single writer; quiesce; conflict error. | S2/M | P3 |
| D15 | Copying one member's PUK or device key to another member | Two people share one identity and one revocation path; access becomes unauditable. | Do not export PUKs or device keys; enroll each member/device separately; warn on duplicate public keys. | S1/L | P3/Docs |

### E. Keep keys, devices, and recovery

| ID | Mistake | Consequence | Guardrail / detection | Risk | Status |
| --- | --- | --- | --- | --- | --- |
| E1 | Losing all principal devices without recovery shares | Permanent Keep loss. | Mandatory recovery ceremony and a decrypt drill before Keep writes. | S1/M | P4 |
| E2 | Storing shares in cloud storage, email, photos, or chat | One account compromise defeats the threshold. | Offline media or paper; no screenshots; no cloud paths; warn on setup. | S1/H | P4/Docs |
| E3 | Keeping all shares in one place | The threshold is meaningless. | Distribution checklist; require distinct holders/locations; record who holds what. | S1/H | P4/Docs |
| E4 | Giving shares to Castle members | R2 violation; Castle compromise helps recover Keep. | Disjoint trust-set warning; principal-held offline shares preferred. | S1/M | P4 |
| E5 | Mixing shares from different splits | Combine fails with a set mismatch. | Set ID in every share; `combine` rejects mixed sets. | S3/M | API |
| E6 | Supplying all shares when the threshold is 3 | `combine` requires exactly the threshold, so 5 shares fail. | CLI says "provide exactly k shares"; accept a chosen subset; explain. | S3/H | API behavior |
| E7 | Using the wrong `pk_recovery` or skipping the check | A forged or mistyped share can yield a wrong seed. | `combine` checks the reconstructed seed against `pk_recovery`. | S1/L | API |
| E8 | Assuming rotating the Keep epoch invalidates old shares | Shares recover `K_root`, not one epoch; a compromised share set is still a problem. | Explain recovery-key rotation and re-split; do not imply epoch rotation revokes shares. | S1/M | CLI re-split + Docs |
| E9 | Crypto-shredding `K_root` by accident | Permanent, including backups. | Separate command; typed confirmation; list affected shares and backups; no silent default. | S1/L | P4; shred disabled |
| E10 | Recovering on a compromised device | The reconstructed seed or decrypted Keep leaks. | Recommend a clean offline device; warn; do not auto-open the Keep after recovery. | S1/M | P4/Docs |
| E11 | Assuming a recovery quorum can read every Keep object | Recovery unlocks the epoch; it does not mean the shares hold plaintext. | Explain the key path; show "recovery only" in the role matrix. | S2/M | Docs |
| E12 | Assuming a lost device loses access to old objects | It keeps what it already decrypted. | Rotate the epoch; say "future objects only". | S1/M | P4 |
| E13 | Adding a new device but wrapping to a stale device key | The new device cannot open the Keep; the old one may still. | Device enrollment with key fingerprint; verify the new device opens a test object. | S2/M | P4 |
| E14 | Not telling heirs or share holders how recovery works | The quorum exists but cannot be used when needed. | Printed recovery instructions, holder list, scheduled drill. | S1/M | Docs |
| E15 | Deriving `K_root` from a passphrase | Offline dictionary attack against the public `pk_recovery`. | Only a random 256-bit seed; the CLI never accepts a passphrase as the root. | S1/L | API |
| E16 | Printing a share to a network printer or terminal scrollback | Secret exposure. | File output with owner-only permissions; no stdout; explicit "this is secret" warning. | S1/M | CLI: 0600 files, 0700 directory |
| E17 | Reusing one `K_root` or recovery key across vaults | One recovery compromise or mistaken share set affects every vault. | One root and one `pk_recovery` per vault; display the vault ID with every share set. | S1/L | P4/Docs |

### F. Encryption, files, and blobs

| ID | Mistake | Consequence | Guardrail / detection | Risk | Status |
| --- | --- | --- | --- | --- | --- |
| F1 | Uploading plaintext through a generic private-zone adapter | The host stores readable bytes. | Private-zone commands accept only sealed chunks or a sealed-object builder; no generic upload verb. | S1/H | P3/P4 |
| F2 | Supplying `mimeType` or size manually | The PDS may reject the record or the client may misdescribe the blob. | Use the `BlobRef` returned by upload; the MIME gate owns both fields. | S2/M | API |
| F3 | Writing a custom cipher, KDF, or nonce rule | Catastrophic crypto failure. | Only vetted crates and `keytog-core` functions; no custom primitives. | S1/L | Policy |
| F4 | Truncating, reordering, or mixing chunks | Open fails; a partial object may be mistaken for a complete one. | AAD binds chunk index, count, dummy flag, object, zone, epoch, and nonce. | S2/M | API |
| F5 | Uploading a blob and waiting before creating the record | Temporary blobs are garbage-collected. | Upload-then-reference helper; no delay; retry from the start. | S2/M | API helper |
| F6 | Creating a record before the blob exists | Missing blob; broken object. | Enforce upload-then-record order; verify the blob CID before the record. | S2/M | API helper |
| F7 | Backing up records only | Every ciphertext blob is missing on restore. | Backup copies and inventories blobs before records; restore drills verify CIDs. | S1/H | CLI/API |
| F8 | Treating `export_repo` as a verified CAR | The bytes are untrusted until commit/MST verification lands. | Do not claim verification; Phase 5 restore drill verifies. | S2/M | API/ Docs |
| F9 | Assuming the exact file size is hidden | The padded bucket reveals a range; a bucket of 4 means 3 or 4. | Show the bucket range, not "size hidden"; docs. | S2/H | Docs |
| F10 | Assuming write timing is hidden | Commit `rev` and firehose `time` remain visible; jitter does not hide a session. | Fixed cadence and jitter are Phase 3/4; document the accepted leak. | S2/M | P3/P4 |
| F11 | Putting a filename, size, or `createdAt` in a private record | Metadata leaks to the host. | Random rkey, no plaintext `createdAt`, encrypted index, no filename in records. | S1/M | P3/P4 |
| F12 | Treating `rkey` or the AT-URI as object identity | A relocated intact record still decrypts. | Object identity is `object_id`; document relocation as accepted. | S2/M | Accepted |
| F13 | Mixing `tck-frame/v1` versions or chunk sizes | Open fails or data is misread. | Versioned AAD and format; reject unknown versions. | S2/M | API |
| F14 | Exceeding a PDS blob limit or using a non-1 MiB chunk | Upload fails; the object cannot be assembled. | Chunk at 1 MiB; preflight limits; report the operator limit. | S3/M | API/CLI |
| F15 | Re-sealing after a MIME sniff with the same nonce | Fingerprints the blob or reuses a nonce. | The MIME gate calls the sealer for a fresh nonce on every attempt. | S1/L | API |
| F16 | Using `MemoryAdapter` or `HostilePdsAdapter` in production | Data is not durable or is intentionally mutated. | Type/config guard; docs state they are test tools. | S2/L | Docs |
| F17 | Reusing an `object_id` for a different object or version | Identity collision; clients can confuse records or overwrite the wrong object's story. | Fresh random `ObjectId` per object; version inside the encrypted header; test uniqueness. | S2/M | Docs |
| F18 | Supplying a caller RNG or reusing a nonce | Nonce reuse breaks confidentiality; predictable keys break everything. | `*_with_rng` stays crate-private; sealing draws OS entropy; no nonce flag. | S1/L | API |

### G. Backup, restore, and migration

| ID | Mistake | Consequence | Guardrail / detection | Risk | Status |
| --- | --- | --- | --- | --- | --- |
| G1 | Treating the PDS as a backup | Account deletion or operator loss removes the only copy. | Three-replica model; backup command; docs. | S1/H | Docs |
| G2 | Taking a records-only CAR backup | Blobs are not in the CAR. | Backup inventories records and blobs and copies both; a records-only CAR is not a backup. | S1/H | CLI/API |
| G3 | Never testing a restore | A backup that has never been restored is not a backup. | Scheduled restore drill; random-sample decrypt and hash compare. | S1/M | P5 |
| G4 | Restoring into the wrong repo DID or vault | Refused, or data is placed in the wrong identity. | Local adapter metadata check; CLI preflight and explicit destination. | S2/M | API/CLI |
| G5 | Importing a PDS CAR as a local record archive, or the reverse | The formats are not interchangeable. | Distinct types and commands; docs. | S3/M | API/Docs |
| G6 | Restoring a stale snapshot without checking the head | Rollback to an older valid state. | Anchor/head check; display the snapshot sequence and age. | S1/M | API |
| G7 | Losing the local anchor log | Rollback detection is lost. | Back up the anchor; show its age; external anchoring later. | S2/M | P5/Docs |
| G8 | Trusting `sync.getRepo` bytes without commit/MST verification | A hostile PDS can serve a malformed or forged history. | Phase 5 restore verification; do not claim it today. | S1/M | P5 |
| G9 | Deleting the account or source replica before a verified restore | Irreversible loss. | Verify restore and decrypt samples first; no delete-before-verify. | S1/M | CLI missing |
| G10 | Moving to a new PDS and assuming the DID, signatures, and key epochs are unchanged | Historical badge.blue CIDs bind the repository DID; re-registration is out of scope. | Document migration limits; keep the DID stable; test before moving. | S1/M | Docs |
| G11 | Backing up keys or shares with default permissions | Local secret exposure. | Owner-only files; encrypted backup container; no cloud sync by default. | S1/M | P5/Docs |
| G12 | Restoring over a live replica or concurrent writer | Corruption or a lost update. | Restore into a fresh directory; lock; quiesce writers. | S2/M | P5 |
| G13 | Putting recovery shares and encrypted data in the same backup | One compromise defeats both. | Separate trust domains; warn during backup setup. | S1/M | P4/P5 |
| G14 | Missing blobs added after the last backup | Silent partial restore. | CID diff and `listMissingBlobs`; report missing objects. | S2/M | P5 |

### H. CLI, secrets, and local operations

| ID | Mistake | Consequence | Guardrail / detection | Risk | Status |
| --- | --- | --- | --- | --- | --- |
| H1 | Passing a secret in argv | Shell history, process list, or CI logs expose it. | Secret from a protected file or stdin; reject secret flags; redact. | S1/H | CLI missing |
| H2 | Putting a secret in an environment variable or committed `.env` | Leaks through process environments, backups, or git. | Protected file with owner-only permissions; no secret env by default. | S1/M | CLI missing |
| H3 | Prompting when stdin is not a TTY | Hangs automation or consumes the next input line. | No prompt when stdin is not a TTY; require `--yes` or explicit flags. | S2/H | CLI (typed phrase, no prompt) |
| H4 | Ignoring the exit code or parsing stderr as data | Automation reports success on a failed or partial write. | Documented exit codes; data on stdout, diagnostics on stderr. | S2/H | CLI missing |
| H5 | Printing plaintext or secret material to stdout | Logs, scrollback, and pipes capture it. | No plaintext/secret on stdout; output to a file or TTY with warning. | S1/M | CLI missing |
| H6 | Running from the wrong directory with relative paths | Overwrites the wrong replica, anchor, or output file. | Resolve and show absolute paths; refuse ambiguous defaults. | S2/M | CLI missing |
| H7 | Running as root or the wrong user | Files become unreadable or over-privileged. | Warn on root; owner-only files; explicit service user. | S2/M | Docs |
| H8 | Following a symlink for the anchor or local replica | Redirects a write to an attacker path. | `O_NOFOLLOW`; reject symlink roots and parent dirs. | S2/L | API |
| H9 | Running two commands against the same writer | Duplicate rkey, lost update, or partial state. | Lock file; one writer; compare-and-swap. | S2/M | Phase 2 rule |
| H10 | Habitually passing `--force` or `--yes` | Destructive actions become muscle memory. | No global force; high-risk commands require a typed phrase or a separate step. | S1/M | CLI typed phrases |
| H11 | Too many confirmations, so the user stops reading | A dangerous action is accepted blindly. | Reserve confirmations for irreversible or public actions; make the consequence specific. | S2/H | UX |
| H12 | Copy-pasting the wrong DID, key, rkey, or share | Wrong recipient or unrecoverable data. | Show fingerprints/checksums; validate syntax; select from a verified list. | S1/M | CLI missing |
| H13 | Using test keys or fixtures against real data | Fake records, failed verification, or a false sense of security. | Environment banner; refuse test keys for production namespaces. | S2/L | Docs |
| H14 | Interrupting a multi-record write | Partial state if the adapter is not atomic. | Atomic batches and journals; resume or roll back cleanly. | S2/M | API |
| H15 | Running an old binary against a new format | Misparse or an invalid write. | Version min/max; `--version`; explicit format migration. | S2/M | P5 |
| H16 | Posting a log or error report containing a token | Credential exposure. | Redact known tokens; strip control characters; length-bound messages. | S1/M | API |
| H17 | Disabling write validation for the placeholder namespace in production | Invalid records or writes the PDS will not serve. | Production config guard; hard block `dev.keytog.*`. | S2/M | CLI hard block |

### I. Mental-model and permission errors

| ID | Mistake | Consequence | Guardrail / detection | Risk | Status |
| --- | --- | --- | --- | --- | --- |
| I1 | Believing a server-side role or ACL enforces access | The PDS is not the authority; keys are. | Role matrix; copy: "permissions are keys and signatures". | S1/M | Docs |
| I2 | Confusing "can read" with "can decrypt" | A user may think a Castle member can read Keep because they can log in. | Show the key path, not just the account role. | S1/M | Docs |
| I3 | Assuming the Town Publisher can read Castle or Keep | The Publisher signs public entries only. | Role matrix and command boundaries. | S2/M | Docs |
| I4 | Assuming the TAK can read Castle or Keep | The TAK is a Town authority key, not a zone key. | Role matrix; separate keys in the CLI. | S2/M | Docs |
| I5 | Treating "Castle member" as "family" for every object | Over-sharing. | Object-level access list; whole-Castle is explicit. | S1/M | P3 |
| I6 | Treating a Space as encryption | The host still sees the bytes it serves. | Copy and UI: "access control, not confidentiality". | S1/M | CLI + Docs |
| I7 | Treating recovery shares as a Castle vote | Recovery is a 3-of-5 key quorum, not a membership policy. | Explain R2; separate recovery command. | S2/M | Docs |
| I8 | Treating revocation as deletion | Revocation is forward-only; old data remains readable by whoever already has it. | Say "future access"; show the old-object limit. | S1/H | P3/P4 |
| I9 | Confusing "delete record" with "crypto-shred" | Deleting a record may remove a blob; crypto-shredding destroys keys permanently. | Separate commands and warnings; different confirmation levels. | S1/M | P4 |
| I10 | Treating a local anchor as an external witness | It only protects against rollback relative to the last local checkpoint. | Surface "local anchor / not externally witnessed"; Phase 5. | S2/M | Docs |
| I11 | Saying "the PDS holds no keys" without qualification | A hosted PDS holds the ATProto repo signing key, though not keytog zone keys. | Say "no usable zone keys"; distinguish repo key from zone keys. | S3/M | Docs |
| I12 | Assuming the DID or handle is stable under a hostile PDS | The PDS can rewrite the DID document if it remains in `rotationKeys`. | D6 warning; rotation keys offline; monitor PLC. | S1/M | Docs |
| I13 | Assuming the PDS cannot read Town | Town is public plaintext by design. | Say "public" on every Town surface. | S1/M | Docs |

### J. Metadata, timing, and social leakage

| ID | Mistake | Consequence | Guardrail / detection | Risk | Status |
| --- | --- | --- | --- | --- | --- |
| J1 | Uploading Town media with EXIF or GPS | Location and device leak. | Media scrubber; warn on unsupported media. | S1/M | P5/Docs |
| J2 | Putting a filename in a public record or blob label | Reveals the object's subject. | Random rkey; encrypted index; no filename in private records. | S1/M | P3/P4 |
| J3 | Publishing `createdAt` or `issuedAt` on a private object | Public timing leak. | No plaintext timestamps in Castle/Keep; logical time inside the encrypted header. | S2/H | P3/P4 |
| J4 | Publishing a TID rkey or relying on commit `rev` | Reveals creation time. | Random rkey; document `rev` and firehose time as accepted leaks. | S2/M | P3/P4 |
| J5 | Assuming jitter hides that a session happened | The session pattern remains visible. | Copy: jitter blurs when, not whether; fixed cadence; no cover traffic yet. | S2/M | Docs |
| J6 | Screenshotting a share, key, or decrypted Keep | Leaks through camera roll, clipboard, or sync. | No secret display by default; share cards; warning. | S1/H | CLI missing |
| J7 | Publishing a manifest that enumerates private objects | Leaks count, names, or sizes. | Manifest content gate; no private object inventory. | S1/M | Phase 2 gate |
| J8 | Publishing a Space member list | Leaks the social graph. | `publishMembers: false`; explain the setting. | S2/M | P5/Docs |
| J9 | Emailing or messaging recovery shares | The provider and recipients keep copies. | Offline handoff; no digital copies; checklist. | S1/H | P4/Docs |
| J10 | Sending a log or error with a filename or token | Leaks private metadata or credentials. | Redaction; no filenames in errors; length-bounded messages. | S1/M | API/CLI |
| J11 | Leaving an unencrypted backup or share file on a laptop | Theft exposes secrets. | Owner-only files; encrypted backup; no plaintext shares on disk. | S1/M | P5 |
| J12 | Publishing the local anchor log | Leaks vault activity and checkpoint history. | Keep the anchor local; owner-only; never upload it as a record. | S2/M | Docs |
| J13 | Showing sensitive filenames in desktop notifications | Leaks to a lock screen or bystander. | Generic notification text; no filenames. | S3/M | P5 |

### K. Versioning, environment, and production readiness

| ID | Mistake | Consequence | Guardrail / detection | Risk | Status |
| --- | --- | --- | --- | --- | --- |
| K1 | Using the pre-alpha build for real secrets | Data loss or disclosure; no audit. | Prominent banner; refuse production mode until a release flag is set. | S1/H | Docs |
| K2 | Using `dev.keytog.*` NSIDs in production | Non-production namespace; records may be ignored or invalid. | Hard block; production namespace configuration check. | S2/H | CLI hard block (exit `2`) |
| K3 | Using `MemoryAdapter` or `HostilePdsAdapter` as production storage | Data is not durable or is intentionally mutated. | Type/config guard; explicit test-only flag. | S2/L | Docs |
| K4 | Mixing binary, format, or schema versions | Misparse or invalid records. | Version negotiation; min/max format; migration command. | S2/M | P5 |
| K5 | Assuming Spaces is stable, audited, or confidential | Alpha behavior changes; the host reads bytes. | Status chip, docs, encryption before upload. | S1/M | CLI + Docs |
| K6 | Trusting stale documentation or old examples | Wrong commands or wrong assumptions. | Versioned docs; `--version`; examples tested in CI. | S3/M | Docs |
| K7 | Ignoring dependency advisories | Known vulnerability. | `cargo deny`; daily advisory job; release notes. | S1/L | CI |
| K8 | Assuming a self-hosted PDS is trusted | A self-hosted PDS is still a host; keys stay client-side. | Same threat model; no key custody on the PDS. | S2/M | Docs |

### L. Incident response and reporting

| ID | Mistake | Consequence | Guardrail / detection | Risk | Status |
| --- | --- | --- | --- | --- | --- |
| L1 | Filing a public issue with credentials, shares, or user data | Permanent exposure. | `SECURITY.md` private reporting; minimal public issue if unavailable. | S1/M | Docs |
| L2 | Pasting a share or key into a chat or AI assistant | Secret leaves the trust boundary. | Warning in recovery/share UI; no secret display. | S1/M | CLI missing |
| L3 | Having no revocation plan after device loss | The lost device keeps future access. | Runbook: rotate epoch, revoke publisher, rewrap devices. | S1/M | P3/P4 |
| L4 | Revoking after an attacker already copied data and assuming it is safe | Old objects remain readable. | State the forward-only limit; rotate keys; assess exposure. | S1/M | Docs |
| L5 | Wiping a device before preserving evidence | Loses the ability to investigate. | Incident runbook: image or export before wipe, if safe. | S2/M | Docs |
| L6 | Rotating the TAK or Publisher without quiescing and re-anchoring | Broken chain or an unverifiable Town. | Runbook with sequence, quiesce, new manifest, new anchor. | S2/M | P5 |
| L7 | Deleting the anchor or local replica to "clean up" | Rollback detection or offline access is lost. | Separate archive/cleanup command; backup first. | S2/M | CLI missing |
| L8 | Not telling members or counterparties after a compromise | They cannot rotate or protect themselves. | Incident communication template; scope the disclosure. | S2/M | Docs |

## Cross-cutting guardrails

These are product requirements, not per-mistake patches.

### 1. Safe defaults and explicit danger

- No command writes to Town by default. Zone is an explicit, required choice.
- No whole-Castle share by default. The default is one object to one member.
- No delete, revoke, rotate, or crypto-shred is the default action of a generic
  `remove` or `delete` verb.
- `--dry-run` is available for every write, grant, revoke, restore, and
  crypto-shred. The output names the zone, vault, object, recipient, and effect.
- Irreversible actions require a typed phrase or a separate confirmation step,
  not a `[y/N]` prompt that can be automated away.

### 2. Show the consequence, not the verb

The CLI and docs should say what happens, in the user's terms:

- "Readable by anyone on the network" for Town.
- "Encrypted, readable by Castle members" for Castle.
- "Encrypted, readable only by your devices" for Keep.
- "Stops future access. Objects this member already decrypted stay readable."
- "Destroys the key material permanently, including backups."
- "Access control only. The Space host can still read the bytes."
- "Records and content-addressed blobs are copied and CID-verified. Keep the manifest, signer file, trust pins, checkpoints, and recovery shares separately."
- "Local checkpoint. Not an external witness."

Avoid words that imply more than the mechanism provides: "private" for a Space,
"revoke" without "future", "delete" for both record removal and crypto-shredding,
"backup" for the PDS, and "trusted" for a self-hosted PDS.

### 3. Preflight before the first write

A `keytog doctor` or equivalent should check:

- Expected DID, handle, PDS URL, and HTTPS policy.
- Whether the PDS key is still in `did:plc` `rotationKeys` (when a PLC query is
  available).
- Namespace: `dev.keytog.*` versus production.
- Vault ID and repository binding.
- Manifest, head, and anchor state; `rollback_checked` status.
- Recovery shares: count, set ID, holder list, last drill.
- Backup: last verified restore, missing blobs, anchor age.
- Binary version and format version.

### 4. Verify after the write

- Re-read the record and compare the PDS-reported CID with the locally computed
  CID.
- For Town, verify the new entry and `TownHead` before returning success.
- For blobs, compare the returned CID and size with the local ciphertext.
- For local replicas, re-hash records and blobs on open and export.
- Never report success from a write that was only queued.

### 5. Recovery and backup are ceremonies, not settings

- Generate recovery shares, verify `pk_recovery`, print share cards, record
  holders, and require a threshold reconstruction test before Keep writes.
- Warn if shares are held by Castle members or stored in the same location.
- Do not let the user continue with a single device and no recovery shares
  without an explicit "I accept permanent loss" acknowledgement.
- Require a restore drill before declaring a backup valid.
- Show the last drill date and the last anchor checkpoint in `status`.

### 6. One writer, one vault, one zone

- One Town writer process per repository. Manifest or delegation changes
  quiesce the writer.
- One vault per repository. A second Town or a reused `vaultId` is refused.
- A sealed object is bound to vault, zone, epoch, object, chunk, and nonce. Do
  not let a CLI flag override those bindings.

### 7. Secrets never travel in ordinary interfaces

- No secret in argv, environment variables, logs, error messages, stdout, or
  the process title.
- Read app passwords, root seeds, shares, and private keys from a protected
  file or stdin.
- Use owner-only files and zeroizing buffers.
- If a command must print a share, write it to a new owner-only file, never to
  the terminal by default.

### 8. Exit codes and non-TTY behavior

Define the contract before Phase 5 code:

- `0`: requested operation completed and verified.
- Non-zero: distinct classes for usage, config, auth, verification, conflict,
  resource limit, and internal error.
- Data on stdout; diagnostics on stderr.
- No prompt when stdin is not a TTY.
- `--yes` only skips a confirmation, never a verification step.
- A dry run exits `0` only when the real operation would pass preflight;
  preflight failures stay non-zero.

## Guardrails by phase

### CLI foundation (before the first user-facing flow)

- Command surface with explicit zone and `--dry-run`.
- Secret input from file/stdin; no secret flags.
- `doctor` and `status` with DID, PDS, namespace, vault, anchor, recovery, and
  backup state.
- Exit-code contract and non-TTY behavior.
- Destructive-action confirmation framework.
- Error redaction and secret-free logs.

### Phase 3 Castle

- Recipient picker with DID and key fingerprint.
- Default mousehole; explicit whole-Castle share.
- Forward-only revocation warning and a list of objects already shared.
- Device enrollment verification.
- Box Auditor and signed-head freshness.
- One-writer lock and quiesce workflow.
- Castle metadata checklist: random rkey, no public `createdAt`, encrypted index.

### Phase 4 Keep

- Recovery ceremony with share cards, holder list, set ID, and reconstruction
  test.
- Disjoint trust-set warning.
- Crypto-shredding command with typed confirmation and backup inventory.
- Device loss/rotation workflow.
- Offline Keep read/write test.
- No plaintext or filename in public records.

### Phase 5 Backup, Spaces, and migration

- Backup wizard: records, blobs, keys, shares, anchor, and manifest.
- Restore drill with CID and plaintext hash checks.
- Space-versus-public choice with the confidentiality caveat.
- Migration preflight: stable DID, rotation keys, namespace, format version.
- External anchor/witness option.
- `sync.getRepo` commit/MST verification before claiming a verified restore.

## Test requirements

At minimum, add integration tests for these user-failure paths:

- Wrong expected DID at login; wrong PDS URL; HTTP outside loopback; redirect.
- Wrong vault ID, repository DID, or local replica metadata.
- Missing anchor, stale anchor, equal-sequence equivocation, truncated head.
- Two writers, concurrent append, manifest update while writing.
- Wrong TAK, undelegated Publisher, revoked Publisher, expired Publisher.
- Entry edit after publish; added signature after publish; deleted middle entry.
- Wrong zone, wrong object ID, wrong chunk order, truncated chunk, mixed
  `tck-frame` version.
- MIME sniff on every attempt; size mismatch; missing blob; record-before-blob.
- Backup with no blobs; restore into wrong vault; local archive vs PDS CAR.
- Mixed share sets; wrong share count (more and fewer than k); wrong
  `pk_recovery`; corrupted share; duplicate share ID.
- Secret in argv (must be rejected), secret in error text (must be redacted),
  non-TTY prompt (must not hang), ignored exit code (documented code must be
  stable).
- Dry run for every destructive command; verification failure returns non-zero.

## Usability validation

### Automated task suite (6.C4, 2026-11-26)

`crates/keytog-cli/tests/usability.rs` drives the real binary as a subprocess.
It is seven tasks, one for each guardrail cluster in the top 15. Every
assertion is observable CLI behavior: exit code, stdout/stderr text, JSON
fields, file modes, and post-command state. Run it with:

```sh
cargo test -p keytog-cli --locked --test usability
```

| Task | Command path | Observed result (2026-11-26) | Finding |
| --- | --- | --- | --- |
| T1 Town disclosure | `town publish` | Missing `--zone` and `--zone keep` exit `1`; `--zone town` prints "Readable by anyone on the network"; a nested blob payload exits `4`. | Zone was optional on a public write. Fixed: `town publish` now requires `--zone town`. |
| T2 Space choice | `vault init --storage space --pds-url https://bsky.social --space-did <did>` | Selects `space`, prints the exact caveat, records `spaceDid`; `--storage space` on an unsupported host exits `2` with no vault. | None. |
| T3 Placeholder gate | `vault init` and six write paths | Init without `--allow-placeholder-namespace` exits `2`; flagged init, Town/Castle/Keep writes, Keep rotate, checkpoint, and backup create each print the prominent warning. Read-only commands stay silent. | Write warning had also appeared on reads. Fixed with the read-only session path. |
| T4 Non-TTY confirmation | `keep rotate` | Missing phrase exits `1` in under 10 s with stdin null and no prompt; the exact phrase rotates to epoch 2. | None. |
| T5 Owner-only recovery | `vault init`, `keep recover` | Share directory `0700`, shares `0600`, stdout/stderr contain no share payload or root seed; recovery from three shares reports one epoch. | None. |
| T6 Lost-share re-split | `keep resplit ... --confirm "resplit keep recovery"` | After deleting every old share, the re-split succeeds, writes a new `0700` generation with `0600` shares, updates the vault pin, leaves `keep verify` at epoch 2 with `rollbackChecked: true`, and two new shares recover both epochs. | None; the old shares are not read. |
| T7 Backup completeness | `backup create`, `backup verify` | Reports nonzero `records` and `blobs`, writes a `0600` manifest with both inventories, prints the CID-verified contract, and verify returns `true`. | Consequence text wrongly said records-only (#99). Fixed; see `docs/reference/keep.md` and issue #99. |

The integration also fixed the `castle verify` summary that labelled the grant
count as `items` (#100). It now reports `grants` and does not claim a citem
count; tests cover one citem with zero grants and zero citems with one grant.

### Moderated human sessions (future)

Run task-based tests with technical non-experts when the PDS/Space write paths
are wired through the zone commands. Do not ask "is this clear?" Ask the
participant to complete the task, then observe. Cover the manual recovery and
rotation-key tasks that the automated suite cannot exercise:

1. Set up a vault and remove the PDS from `rotationKeys`.
2. Generate five recovery shares, distribute three, and destroy the working
   device's key material. Recover on a clean device.
3. Publish a note to Town, then verify it without a local anchor and with one.
4. Share one Castle object with one new member, then revoke that member and
   explain what remains readable.
5. Add a second principal device, then remove the first.
6. Back up, delete the local replica, and restore. Verify a random object.
7. Choose between a public repo and a Space for a Castle object. Explain what
   the host can read in each case.

Success means the participant can state the consequence before acting, not just
complete the command. Record where they say "private", "revoke", "delete",
"backup", or "Space" in a way that the mechanism does not support.

## Open questions

1. Should the CLI be flag-only for destructive actions, or allow interactive
   prompts when stdin is a TTY?
2. Does the first production write require a completed recovery ceremony and a
   verified restore drill, or only warn?
3. How should `rollback_checked = false` be surfaced without making every
   normal read feel broken?
4. Can the product verify that recovery shares are held by disjoint people, or
   only warn about the trust set?
5. Should `combine` ever accept more than `k` shares? The current API requires
   exactly `k`; a CLI could select a subset, but the user needs to understand
   why all five fail.
6. Should "delete object" and "crypto-shred key" be separate commands with
   separate exit codes and confirmation levels? Current design says yes.
7. How should multiple vaults per repo be represented, if at all? Phase 2
   allows one Town per repository.
8. How should the product detect that the PDS is still in `did:plc`
   `rotationKeys`? This needs a PLC query and a clear remediation path.
9. Should a Space be offered as a default for Castle, or only as an explicit
   "metadata isolation" option after encryption?
10. What is the minimum viable incident runbook for a lost device, a lost share,
    a compromised Publisher, and a compromised TAK?

## Sources

- `ONTOLOGY.md`: canonical term definitions and key hierarchy.
- `CONTEXT.md`: scope, D1–D10, epoch and key decisions.
- `SECURITY.md`: threat model, known limitations, reporting.
- `plans/archive/RESEARCH-atproto-keybase.md`: corrected key hierarchy, Spaces behavior,
  PDS MIME sniffing, D6 rotation keys.
- `plans/archive/SPEC-atproto-town-castle-keep-v0.1.md`: zone model, R1/R2, backup,
  metadata hygiene, crypto-shredding.
- `plans/archive/PHASE-2.md`: Town writer/verifier, six hostile mutations, anchor log,
  local replica, PDS adapter, current limits.
- `plans/archive/ROADMAP.md`: Phase 3/4/5 gates.
- `docs/`: the selected concept diagrams and user-facing explanations.
- Code: `crates/keytog-core/src/{container,keys,shamir,wrap}.rs`,
  `crates/keytog-core/src/town/{pin,writer,verifier,manifest,head,anchor}.rs`,
  `crates/keytog-atproto/src/{anchor_store,local,pds,mime,town_repo}.rs`,
  and `crates/keytog-cli/src/{main,commands,session}.rs`.
