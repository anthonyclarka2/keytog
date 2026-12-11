# Beta feature expansion (Phase 8, Phase B2)

**Status:** PROPOSED.
**Approval:** pending. Approve with `a` in the agent dashboard after review. The dispatcher then stamps `APPROVED` on this phase in `~/Org/dispatch.org`.

Track Phase B2 in [issue #211](https://github.com/anthonyclarka2/keytog/issues/211). Tracks `#206`–`#209` are the tasks below. The worktree table and merge order are in [PHASE-8-SPLIT.md](PHASE-8-SPLIT.md). Phase B3 is [Phase 9](PHASE-9.md).

## Prerequisites

Cut Phase B2 worktrees only from the verified Phase B1 merge commit on `dev`, `cd75c57` (PR #214, issue #210 closed). Its modularized seams are present: `crates/keytog-app/src/commands/` and `apps/web/src/panels/`. Phase B1 detail is archived in [PHASE-BETA-HARDENING.md](archive/PHASE-BETA-HARDENING.md).

## Triage of `plans/RESEARCH-crypto-projects.md` Findings

| Source in Research Doc | Verdict | Phase / Track | Rationale |
| --- | --- | --- | --- |
| Hardening Gate #2 (Observable verification, OAuth fuzz doc fix, release feature check) | Adopt Now | Phase B1 / Track B1-C | Workflows are `.disabled`; `fuzz/Cargo.lock` drifted; posture docs are stale. |
| Hardening Gate #3 (Bind checked `(vault, account, device, revision)` state to action) | Adopt Now | Phase B1 / Track B1-A | Previews are unbound bools; fence oracle & nonce-cache bugs are live. |
| Hardening Gate #4 (Trace decoded content flow, late-response wipe, custody inventory) | Adopt Now + B2 | B1-B + B2-A | Fix Web/TUI/SSE races in B1-B; write 6-surface custody doc in B2-A. |
| `#1` Vaultwarden (Dual visible-affordance + backend-decision E2E assertions) | Adopt Now | Phase B1 / Track B1-B | Current Playwright tests check DOM text only and skip denied backend responses & keyboard flows. |
| `#3` OpenSSL (AEAD verify-before-deliver + unified chunk cap) | Adopt Now | Phase B1 / Track B1-A | Switch `beta_content_https` & `keytog-api` to per-chunk binary transfer (64 chunks) + disk-hygiene tests. |
| `#12` libsodium & `#17` BLAKE3 (Framing boundary tests & checked-in vectors) | Adopt Now + B2 | B1-A + B2-A | Close `container.rs` blind spots in B1-A; check in independent libsodium vector in B2-A. |
| `#13` Tink (Current-write vs historical-read epoch tests) | Adopt Now | Phase B1 / Track B1-A | Add Castle repo post-rotation old-epoch write-rejection test (mirroring Keep). |
| `#15` shadowsocks-rust & `#24` AWS-LC-RS (Feature-gate test/lab code, release feature audit) | Adopt Now (Narrowed) | Phase B1 / Track B1-C | Gate `adversary`/`chaos`/`hostile`/`MemoryAdapter` under `test-support`, drop dev `aws-lc-rs`, add `cargo tree` release gate. Defer micro-splitting every adapter into separate features. |
| `#18` libsignal (Thin UI adapters over shared Rust app boundary) | Adopt Now + B2 | B1-B + B2 | Route `beta_content_cmd` through `AppSession` and fix `app-serve` read-only mount. |
| `#22` curve25519-dalek (Move-consumed one-shot enrollment approval) | Adopt Now | Phase B1 / Track B1-A | Change `PolicyChange::ApproveVerifiedDevice` from borrow to owned value + redaction tests. |
| Hardening Gate #1 & `#16` rustls (Independent BoGo-style wire interop + negative fixtures) | Adopt Next | Phase B2 / Track B2-A | Opt-in Go (`crypto/hpke`) + libsodium bidirectional driver, negative wire fixtures, and `beta_restore` snapshot binding. |
| `#21` RustCrypto/hashes & `#23` RustCrypto/AEADs (Crypto inventory + backend/target assumptions) | Adopt Next | Phase B2 / Track B2-A | Create `docs/posture/crypto-inventory.md` scoped to pinned versions and audit limits. |
| `#2` Tailscale (Owner allow/deny assertions, signer provenance, file vs zone scope) | Adopt Next | Phase B2 / Track B2-B | Deduplicate recipient evaluator, add allow/deny preview assertions, separate **Share this file** vs **Add a member to Castle**, add 3-state revocation UX. |
| `#14` iroh (Separate authority vs storage/replica route diagnostics) | Adopt Next | Phase B2 / Track B2-B | Separate authority & replica reachability, stop swallowing `list_for` errors, add `keytog beta doctor`. |
| `#6` Signal, `#9` Magic Wormhole, `#5` KeePassXC (Device approval UI, bound SAS, history grant, visible device, single-device revocation) | Adopt Next (Narrowed) | Phase B2 / Track B2-C | Add `Revocation::Device`, enrolled-device approval with bound short comparison code (SAS), separate history-grant step, and active device badge. Skip PAKE/Wormhole relay; defer OS Quick Unlock / biometrics. |
| `#4` Ente, `#10` Cryptomator, `#11` Bitwarden, `#7` age, `#8` SOPS, `#20` rage (3-step Keep recovery triage, explicit export/inspect verbs, disclosure cards) | Adopt Next (Narrowed) | Phase B2 / Track B2-D | 3-step recovery triage, explicit vault ID prompt, `2 of 3` vs `2 of 5` counters, interactive TUI shares, `ExportItemCommand` + native Tauri save dialog, `InspectMetadataCommand`, SOPS-style disclosure cards. Skip field-level partial JSON/YAML encryption. |
| Paired-User Validation (`RESEARCH-crypto-projects.md:84-101`) | Adopt in B3 | Phase 9 | Two-person sender/recipient handoff & fresh-device recovery with 1 unusable share in `plans/USER-MISTAKES.md`, plus `60x20` narrow TUI & keyboard-only gates. |
| `#19` ring (Non-cloneable fail-closed RNG/nonce) | Already Done | None | `nonce.rs` (random 24-byte, `pub(crate)` RNG hook) and `Entropy<S>` already enforce this. |
| Deferred (Platform keystore / hardware P-256, streaming chunk decryption, `#182` Cocoon upstream) | Defer | Post-B3 | Wait until export custody, `Revocation::Device`, and Cocoon `at:space/` stabilize. |

## Tasks

Each task is one track and one worktree. Dispatch runs one task per `./.worktrees/<harness>-<task-id>`.

- [ ] B2-T1 Wire interop gate, crypto inventory, trust-boundary inventory, and restore snapshot binding (#206)
  - Track B2-A. Owns `scripts/interop/**`, `crates/keytog-core/tests/vectors/**`, `crates/keytog-core/tests/integration/kat_*.rs`, `crates/keytog-atproto/src/beta_restore.rs`, and `docs/posture/{crypto-inventory.md,trust-boundaries.md}`.
  - Opt-in Go (`crypto/hpke`) and libsodium bidirectional driver: `scripts/interop/xwing_go_interop.go`, `scripts/interop/tck_frame_libsodium.py`, and `just interop-gate`. The gate exercises Go <-> Keytog X-Wing Base HPKE (`0x647a`/`0x0001`/`0x0003`, `info = "keytog/v1/key-wrap"`) and pins the 32-byte serialized seed against PQ HPKE `-05` IKM derivation.
  - Negative wire fixtures are rejected through Keytog's production path. Checked-in libsodium `tck-frame/v1` vectors live in `crates/keytog-core/tests/vectors/tck_frame_libsodium.json`.
  - `docs/posture/crypto-inventory.md` records primitive, pinned crate version, Keytog usage, KAT/interop evidence, CPU/SIMD/C-asm assumptions, and audit and constant-time boundaries. `docs/posture/trust-boundaries.md` records plaintext and key custody across Browser DOM, Tauri WebView/Rust host, TUI, CLI, loopback `keytog-api`, and authority HTTPS `beta serve`.
  - `beta_restore.rs` binds authority state, recovery state, inventory pointers, and blob digests to one pinned source revision across the restore capture window.
- [ ] B2-T2 Owner allow/deny assertions, separate file vs Castle sharing, 3-state revocation, and route diagnostics (#207)
  - Track B2-B. Owns `crates/keytog-app/src/{commands/publish.rs,commands/revoke.rs,commands/admission.rs,diagnostics.rs}`, `crates/keytog-api/src/routes/{publish,revoke,diagnostics}.rs`, `apps/web/src/panels/{publish,revoke,zone}.ts`, and `crates/keytog-tui/src/panels/{publish,revoke,zone}.rs`.
  - Deduplicate `authorized_readers`, `compute_recipients`, and `protected_device_recipients` into one pure evaluator. Extend `PublishPreviewView` (owners and principals only) with `expectedAllowed` and `expectedDenied` assertions computed against the same `AccessSnapshot` and `PreviewBinding.authority_revision` used at commit. Surface signer provenance in `ItemDetailView` and verify it in `RemoteBetaClient::read_item`.
  - Add `GrantAdmissionCommand` (`AuthorizedCommand`, `Permission::Administer`) and `POST /v1/members/admit`. Render two workflows in Web and TUI: **Share this file** and **Add a member to Castle**.
  - Revocation UX has three states: preview with forward-only warning, active fence (`"Updating access. Protected actions are paused."`), and confirmed cutover verified from fresh committed state with a retained-history reminder.
  - Separate `RouteStatus` for `authority` and `storageReplica` in `AccountMatrixView`, `ZoneView`, and `RemoteVaultState`. Stop swallowing `list_for` errors. Distinguish `502 replica_read_failed`, `413 payload_too_large`, and authority-offline in `RemoteBetaClient::send_signed`. Add `keytog beta doctor`.
- [ ] B2-T3 Device approval ceremony, bound SAS comparison code, and single-device revocation (#208)
  - Track B2-C. Owns `crates/keytog-core/src/{beta_access.rs,beta_enrollment.rs}`, `crates/keytog-app/src/commands/device.rs`, `crates/keytog-api/src/routes/device.rs`, `apps/web/src/panels/device.ts`, and `crates/keytog-tui/src/panels/device.rs`.
  - Add `Revocation::Device { account, device }` in `crates/keytog-core/src/beta_access.rs`, so one lost or stolen device can be revoked without revoking the whole account. Update [STATE-MACHINES.md](STATE-MACHINES.md) and the transition-matrix tests.
  - Derive a deterministic comparison code (6-digit numeric plus 3-word phrase) from `SHA-256("keytog/beta-device-sas/v1" || vault_id || revision || account_did || device_signing_key || device_wrap_key)`, bound to the signed enrollment request.
  - Add `ListPendingDevices`, `ApproveDeviceCommand`, and a separate optional `GrantHistoricalItemsCommand` in `keytog-app` and `keytog-api`. Render `"Approve <device label> for <vault>?"` with account, vault ID, pending device, and SAS together, then a separate history-access decision. Show the active vault, account, and device together in Web and TUI headers.
- [ ] B2-T4 Keep recovery triage, explicit export and inspect, and disclosure cards (#209)
  - Track B2-D. Owns `crates/keytog-app/src/commands/{recovery.rs,export.rs}`, `crates/keytog-api/src/routes/{recovery,export}.rs`, `apps/web/src/panels/{recovery,export}.ts`, `apps/keytog-gui/src/export.rs`, `crates/keytog-tui/src/panels/{recovery,export}.rs`, and `crates/keytog-cli/src/beta_export_cmd.rs`.
  - Structure Recovery UI (Web and TUI) and `RecoveryTriageView` into three steps: **Find encrypted copies**, **Recover vault access** (signed-in device or 3-of-5 recovery shares, with explicit vault identification before shares are accepted), and **Check files on this device**. Show distinct `"2 of 3 current recovery shares verified"` and `"2 of 5 replacement shares confirmed"` counters. Enable interactive share entry and share display in TUI. Add `keytog beta content recovery-status` to the CLI.
  - Add `ExportItemCommand` (destination path plus custody acknowledgement) and a native Tauri save-file dialog in `apps/keytog-gui`. Name the exact destination (for example `"Export decrypted copy to Downloads"`), write atomically with `0o600`, and show a custody warning. Plain browser `apps/web` stays view-only unless explicitly confirmed.
  - Add `InspectMetadataCommand` (`keytog beta inspect`) and `keytog beta export`. Normalize CLI `--recipient` versus `--identity` and `--signer-file`. Separate `"Stores encrypted copies"` from `"Who can open the original"` on storage cards. Refine offline and item-unavailable copy (`"Authority unreachable. Public Town is available."`, `"Item unavailable"`).

## Acceptance criteria

- Each track merges to `dev` only after the verification set in `AGENTS.md` passes on fresh output: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, and `cargo check --workspace --all-targets --locked`. Add the track's own gates, such as `just interop-gate` for B2-T1 and the `apps/web` Playwright suite for B2-T2 and B2-T4.
- Every behavior change starts with a failing test. Crypto formats get a known-answer vector from a spec or sibling implementation.
- Tracks merge in the order in [PHASE-8-SPLIT.md](PHASE-8-SPLIT.md). Phase 9 starts after all four tracks merge.
