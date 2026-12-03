# Beta UI Slice 1 Workflows (CLI, TUI, API, Web, and Tauri GUI)

All Slice 1 clients share the [`crates/keytog-app`](../crates/keytog-app/src/lib.rs) application boundary and are verified against [`tests/fixtures/beta-access/`](../tests/fixtures/beta-access/slice1_parity.json).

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
