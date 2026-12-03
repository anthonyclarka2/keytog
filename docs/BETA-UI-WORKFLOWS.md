# Beta UI Workflows (CLI, TUI, API, Web, and Tauri GUI)

All Slice 1 & Slice 2 clients share the [`crates/keytog-app`](../crates/keytog-app/src/lib.rs) application boundary and are verified against [`tests/fixtures/beta-access/slice1_parity.json`](../tests/fixtures/beta-access/slice1_parity.json) and [`tests/fixtures/beta-access/slice2_mutations.json`](../tests/fixtures/beta-access/slice2_mutations.json).

## 1. Account-level matrix & shared-device switching

- **CLI:**
  ```sh
  keytog beta matrix --state-dir <dir> --replica-dir <dir> --owner <did> --vault-id <uuid> [--account <did>]
  ```
- **TUI (`keytog-tui`):**
  Launch in-process or against `--api-url` (`http://127.0.0.1:<port>`). Use `Tab` / arrow keys to select an account row and `Enter` to switch the active session. Switching immediately drops and zeroizes prior keys and any open item buffer.
- **Loopback API (`keytog beta app-serve`):**
  - `GET /v1/matrix` returns `AccountMatrixView` (`rows`, `selectedAccount`, `authorityReachable`, `offlineBanner`).
  - `POST /v1/session/select` with `{"account": "<did>"}` drops prior keys/open item, verifies device binding, and emits `AppEvent::SessionSwitched`.
  - `POST /v1/session/clear` clears and zeroizes the active session.
- **Web (`apps/web`) & Tauri GUI (`apps/keytog-gui`):**
  Click or press `Enter` on an account button (`aria-pressed`) in the Account Access Matrix table, or click **Clear Session**. Any open plaintext is wiped synchronously from DOM and state, and a `role="alert"` notice is announced.

## 2. Zone inspection & storage location

- **CLI:**
  ```sh
  keytog beta zone --state-dir <dir> --replica-dir <dir> --owner <did> --vault-id <uuid> --zone <public-town|restricted-town|castle|keep> [--account <did>]
  ```
- **TUI:**
  Select a zone column (`Public Town`, `Restricted Town`, `Castle`, `Keep`) to inspect `StorageLocationView`, `fenced` status, `allowedActions`, visible items, and any `DenialReason`.
- **Loopback API:**
  `GET /v1/zones/{public-town|restricted-town|castle|keep}` returns `ZoneView`.
- **Web & Tauri GUI:**
  Use the **Inspect Public Town / Restricted Town / Castle / Keep** buttons to view actual storage location (`Local replica`, `Public PDS`, `Space PDS`, `S3 replica`, or `Authority proxied`), fenced status, allowed actions, and structured denial alerts.

## 3. Item viewing & two-tier anti-oracle denials

- **CLI:**
  ```sh
  keytog beta item --state-dir <dir> --replica-dir <dir> --owner <did> --vault-id <uuid> --id <hex-or-cid> [--account <did>]
  ```
- **Loopback API:**
  - `GET /v1/zones/public-town/items/{cid}` returns `ApiItemResponse` (`detail` + `contentBase64`).
  - `GET /v1/items/{hex_id}` returns `ApiItemResponse` for authorized protected items, or HTTP `403` `{"denial": "itemUnavailableOrDenied"}` for both missing and unauthorized items.
- **Web & Tauri GUI:**
  Click an item in the Zone Inspector list or submit a 32-char hex ID in **Direct Item ID (hex)**. Authorized readers are shown only when present; pressing `Escape` or clicking **Close (Esc)** wipes decrypted DOM text immediately.

## 4. Mid-session revocation & offline mode

- **Metadata-only SSE (`GET /v1/events`):**
  Emits `revisionChanged`, `sessionSwitched`, and `sessionRevoked` frames (never plaintext or keys). When `sessionRevoked` arrives, `apps/web` and `keytog-tui` immediately wipe any open item view and render the `DenialReason` alert.
- **Offline mode:**
  When the private authority is unreachable (`--state-dir` omitted or authority offline), all clients display `"Authority unreachable — public Town only"`, keep Public Town readable, and fail closed on protected zones with `authorityUnreachable`.

## 5. Desktop bootstrap (`apps/keytog-gui`)

`apps/keytog-gui` spawns `keytog beta app-serve --listen 127.0.0.1:0 --allow-origin tauri://localhost --allow-origin http://tauri.localhost --allow-origin http://127.0.0.1:5173 --token-out <owner-only-temp-file>`, parses `{ listen, tokenFile }` from stdout, validates loopback, reads the 256-bit bearer token into `Zeroizing<String>`, immediately unlinks the token file, and exposes `get_api_bootstrap` to `apps/web` in memory only.

## 6. Slice 2 — Publishing & sharing with pre-commit audience preview

Every mutating command in `keytog-app` implements the sealed `AuthorizedCommand` trait (`crates/keytog-app/src/commands.rs`), binding its required `Permission` and `FreshnessPolicy` at compile time.

- **CLI:**
  ```sh
  keytog beta content publish --state-dir <dir> --replica-dir <dir> --owner <did> --vault-id <uuid> --zone <restricted-town|castle|keep> [--recipient <did>...] --in <file>
  ```
- **Loopback API:**
  - `POST /v1/publish/preview` with `{"audience": ...}` returns `PublishPreviewView` (`vaultId`, `repositoryDid`, `zone`, `audienceLabel`, `storageLocation`, `recipients`, `isPublicPlaintext`, `warnings`).
  - `POST /v1/publish` with `{"audience": ..., "plaintextBase64": "...", "acknowledgedPreview": true}` executes `PublishItemCommand` (`Permission::Write(zone)`, `FreshnessPolicy::RequireLiveAuthorityUnfenced`) and returns `PublishResultView`. Unacknowledged publishes fail with HTTP `400` `{"error": "precondition_required", "message": ...}`.
- **Web (`apps/web`) & Tauri GUI (`apps/keytog-gui`):**
  In **Publish & Share**, choose the target zone (`public-town`, `restricted-town`, `castle`, or `keep`), optionally supply comma-separated Castle narrow recipient DIDs, enter plaintext, and click **Preview Audience**. Review the audience label, storage location, recipients, and `USER-MISTAKES` warnings, check `"I reviewed the audience and storage location"`, and click **Confirm & Publish**. Publishing clears the plaintext textarea and preview panel and refreshes the Zone Inspector.
- **TUI (`keytog-tui`):**
  Uses the same `AppSession::preview_publish` and `AppSession::execute(PublishItemCommand { ... })` boundary (or `--api-url` endpoints).

## 7. Slice 2 — Revocation with explicit D3 consequence prompt

- **CLI:**
  ```sh
  keytog beta content revoke --state-dir <dir> --replica-dir <dir> --owner <did> --vault-id <uuid> --to <did> [--castle-only]
  ```
- **Loopback API:**
  - `POST /v1/revoke/preview` with `{"targetAccount": "<did>", "scope": "account" | "castleOnly"}` returns `RevocationPreviewView` with the canonical D3 headline `"Stops future access — does not erase historical copies"`, affected zones, and consequence list.
  - `POST /v1/revoke` with `{"targetAccount": "<did>", "scope": ..., "acknowledgedConsequences": true}` executes `RevokeAccessCommand` (`Permission::Administer`, `FreshnessPolicy::RequireLiveAuthorityAllowFence`), fences protected zones, rekeys live inventory, and emits `AppEvent::SessionRevoked` / `RevisionChanged`.
- **Web & Tauri GUI:**
  In **Revocation**, select the target account and scope, click **Preview Consequences**, inspect the `role="alert"` D3 consequence panel, check `"I understand revocation stops future access and does not erase historical copies"`, and click **Confirm Revocation**. Non-principal accounts are denied with a structured `DenialReason` alert (`unverifiedAccount`).

## 8. Slice 2 — 5-confirmation replacement ceremony & 3-of-5 account-free recovery

- **CLI:**
  ```sh
  keytog beta content recovery-issue ... --out-dir <dir>
  keytog beta content recovery-confirm ... --share <file>
  keytog beta content recovery-drill ... --share <file1> --share <file2> --share <file3>
  keytog beta content recovery-activate ...
  keytog beta content recovery-cancel ...
  ```
- **Loopback API:**
  - `GET /v1/recovery/status` returns `RecoveryCeremonyView` (active generation, pending generation, confirmed share IDs `X / 5`, `drilled`, `canActivate`, `canAdminister`, `distributionWarnings`).
  - `POST /v1/recovery/issue` (`IssueRecoveryCommand`) stages a fresh 5-share generation and returns `IssuedRecoveryView` with shares wrapped in `RedactedShare`.
  - `POST /v1/recovery/confirm` (`ConfirmRecoveryShareCommand`) records each of the 5 share confirmations.
  - `POST /v1/recovery/drill` (`DrillRecoveryCommand`) verifies a 3-of-5 recovery drill against the pending generation.
  - `POST /v1/recovery/activate` (`ActivateRecoveryCommand`) activates the replacement set only after all 5 confirmations AND the 3-of-5 drill pass (otherwise HTTP `400` `precondition_required`).
  - `POST /v1/recovery/cancel` (`CancelRecoveryCommand`) discards a pending generation.
  - `POST /v1/recovery/recover` (`RecoverQuorumCommand`, `CommandAuth::RecoveryQuorum`, `FreshnessPolicy::RequireRecoveryQuorum`) unlocks principal authority without an active account when 3 distinct valid shares are supplied (returning `RecoveryUnlockView` with the E10 clean-device warning), or HTTP `403` `{"denial": "insufficientRecoveryShares"}` for fewer than 3 valid shares.
- **Web & Tauri GUI:**
  In **Recovery & Replacement Ceremony**, principals can issue 5 shares (kept in memory only with **Hide & Clear Shares**), confirm all 5 shares, run the 3-of-5 drill, and activate or cancel the pending set. Independently, **3-of-5 Account-Free Recovery** verifies 3 shares and displays the recovered `did:key:` identity and E10 clean-device warning without persisting shares to URLs or browser storage.
