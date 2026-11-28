# Research & Integration Plan: ATProto Core & Spaces Specification Updates

**Date:** 2026-11-22  
**Baseline compared against:** `plans/archive/RESEARCH-atproto-keybase.md` (2026-11-03), `plans/archive/PHASE-5.md` (2026-11-18), `plans/archive/PHASE-6.md` (2026-11-18), `plans/STATE-MACHINES.md` (2026-11-19), `CONTEXT.md`.\
**Primary sources audited:**
- `bluesky-social/proposals` (`0016-permissioned-data/README.md` at `b54ec685`, 2026-11-12; PRs `#118`, `#131`–`#145`)
- `bluesky-social/atproto` (`permissioned-data` branch at `9ded2074`, 2026-11-20; PRs `#5187`, `#5953`, `#5961`, `#5974`, `#5975`, `#5981`, `#5982`; `lexicons/com/atproto/{space,personalspace,memberspace,managedspace}/*`; `packages/pds/src/auth-scope.ts` & `packages/pds/src/api/com/atproto/space/*`)
- `bluesky-social/atproto-website` (`atproto.com/specs/*` and `atproto.com/blog/getting-ready-for-the-spaces-public-beta`, PR `#825`, 2026-11-13)

---

## Executive Summary

Since `keytog`'s initial protocol audit on **2026-11-03**, ATProto Spaces (`Proposal 0016`) completed its November 12 release (`proposals#143`, 53 commits since `7a82fcac`) and **announced its Public Beta for December 1, 2026** (`atproto-website#825`), rolling out to the reference PDS and Bluesky PDS fleet with automatic background `#atproto_kem` PLC migration (`atproto#5981`).

Seven findings directly affect `keytog`'s planned Phase 5 (`SpacePdsAdapter`, `verify_repo_car`, backup/restore) and Phase 6 (`OAuthDpop`, `SpaceCompatStatus`) designs:

1. **App passwords are rejected on all `com.atproto.space.*` endpoints (`ACCESS_FULL` only).** In the reference PDS (`packages/pds/src/auth-scope.ts`), `ACCESS_FULL` is `[AuthScope.Access]` and excludes `AppPass` and `AppPassPrivileged`. Every `com.atproto.space.*` write and owner read requires **OAuth 2.1 + DPoP** (with `space:` scopes) or an `Atproto-Space-Credential` (reads/sync only). **Impact:** `OAuth 2.1 + DPoP` (`6.B2`) cannot stay deferred to Phase 6 if Phase 5 `SpacePdsAdapter` (`5.B3`) is to operate against a real Spaces Public Beta PDS.
2. **Space write endpoints have no `swapCommit` or `swapRecord` CAS.** Unlike `com.atproto.repo.{putRecord,deleteRecord,applyWrites}`, `com.atproto.space.{putRecord,deleteRecord,applyWrites}` do not accept `swapRecord` or `swapCommit`. **Impact:** Server-side CAS for singleton heads/manifests/indexes (`SM-5`, `SM-16`) is unavailable on Spaces; `keytog` must adapt its Space write/lock contract.
3. **Space repos use DASL STAR + LtHash + HPKE Secret Export + RFC 9421 HTTP Message Signatures—not CAR/MST/ECDSA commits.** `com.atproto.space.getRepo` returns a **STAR** file (`0x2A 0x6C 0x01 0x00` with `0x01`/`0x00` control bytes), committed with a 2048-byte **BLAKE3-XOF LtHash** set-hash digest and authenticated via **HPKE Secret Export** (`DHKEM(P-256, HKDF-SHA256)`, `info="atproto-mac"`) against `#atproto_kem` and **RFC 9421 `hmac-sha256` HTTP Message Signatures**. **Impact:** `SpacePdsAdapter::export_repo_verified` cannot reuse `keytog-core::car::verify_repo_car`; it requires a STAR + LtHash + HPKE-MAC verifier.
4. **XRPC endpoints, policy namespaces, and credential exchange changed significantly on 2026-11-12.**
   - `getSpaceCredential` → `POST com.atproto.space.authorizeSpaceSync` (`{ space, credentialKey, delegationToken?, clientAttestation?, notify? }` → `{ credential, spaceRev }`).
   - Space credentials are presented via `Authorization: Atproto-Space-Credential <jwt>` + `Atproto-Space-Audience: <did>` + RFC 9421 `ecdsa-p256-sha256` HTTP Message Signature (both low-S and high-S accepted).
   - Lifecycle methods are `createSpace` (`spaceType`, `skey?`, `policy`), `getSpace`, `updateSpace`, `deleteSpace`, `listSpaces`, `clearRecords`, `exportSpaceMeta`, `importSpaceMeta`, `importRepo`.
   - Member management lives in `com.atproto.memberspace.{putMembers,removeMembers,listMembers}` (not `com.atproto.space.members`).
   - `com.atproto.space.listRecords` returns `{ collection, rkey, cid, value }` (not `{ uri, cid, value }`), and `collection` is optional.
5. **Space Type Lexicons (`"type": "space"`) and `space:` OAuth scopes are required.** Every space type NSID must resolve to a `"type": "space"` Lexicon declaring `key`, `collections`, and optional `title`/`title:lang`. Note: `proposals#145` and `atproto#5953` (renaming `authority` → `spaceDid` in `space:` scopes) were **closed unmerged** on 2026-11-20; the scope parameter remains `authority`.
6. **Blob staging and isolation are confirmed intact.** Blobs are still staged via `com.atproto.repo.uploadBlob` (requiring `blob:*/*` or `blob:application/octet-stream` OAuth scope), bound to `space_record_blob` on space record write, isolated from public `com.atproto.sync.{getBlob,listBlobs}`, and served only via `com.atproto.space.{getBlob,listBlobs}`.
7. **Core ATProto spec clarifications and upstream PRs tighten `keytog`'s verification surface.**
   - `atproto#5982` (open, 2026-11-21) fixes `@atproto/lex-json` strict mode to reject CIDv0 `$link` values, closing `keytog`'s 12/13 vector divergence (`CONTEXT.md`, `plans/UPSTREAM-ISSUES.md`).
   - `atproto#5975` (open, 2026-11-20) formalizes strict MST structure validation (height `>= 0`, pruned tree, canonical prefix encoding, cycle detection), directly informing `keytog-core::car::verify_repo_car` (`5.A4`).
   - `atproto.com/specs/oauth` (`e09d0a89`, 2026-10-08) clarifies that DPoP nonce errors may use any HTTP `4xx` status, clients **must reject responses missing `DPoP-Nonce`** when DPoP was sent, and OAuth access tokens are opaque (`atproto-website#606`).
   - `atproto.com/specs/cryptography` (`b389b84e`, 2026-10-08) clarifies that low-S enforcement applies to CBOR data signatures (commits, labels) and **not** to JWTs.

---

## 1. ATProto Spaces Specification Updates (Proposal 0016 & `permissioned-data`)

### 1.1 Status and Public Beta Rollout

| Item | Status | Primary Source |
|---|---|---|
| Specification | Draft Proposal `0016-permissioned-data` (`b54ec685`, 2026-11-12); no proposals `0017+` exist | [`bluesky-social/proposals/0016-permissioned-data`](https://github.com/bluesky-social/proposals/blob/main/0016-permissioned-data/README.md) |
| Reference PDS implementation | Open PR `#5187` (`permissioned-data` → `main`, synced `9ded2074` on 2026-11-20) | [`bluesky-social/atproto#5187`](https://github.com/bluesky-social/atproto/pull/5187) |
| Public Beta launch | **December 1, 2026** on reference PDS, Bluesky fleet, Blacksky, Eurosky, Northsky, selfhosted.social | [`atproto.com/blog/getting-ready-for-the-spaces-public-beta`](https://atproto.com/blog/getting-ready-for-the-spaces-public-beta) (`atproto-website#825`, 2026-11-13) |
| Account KEM migration | Background PDS migration publishes `#atproto_kem` to `did:plc`; exposes `spacesMigration` on `/xrpc/_health`; `reserveKemKey` for entryways/migrations | [`bluesky-social/atproto#5981`](https://github.com/bluesky-social/atproto/pull/5981) (open, 2026-11-22), [`#5974`](https://github.com/bluesky-social/atproto/pull/5974) (open, 2026-11-21) |
| Alpha PDS deprecation | Hosted alpha PDS (`spaces-alpha.host.bsky.network`) will be shut down; alpha PDS data will **not** migrate smoothly | `atproto-website#825` |

### 1.2 Chronological Changes Since Keytog's 2026-11-03 Audit

Between `7a82fcac` (2026-11-03) and `b54ec685` (2026-11-12), Proposal 0016 received 53 commits (`+224/-141` lines in `README.md`):

| Date | PR / Commit | Change |
|---|---|---|
| 2026-11-05 | `proposals#131` | **STAR file control bytes:** Aligned with DASL STAR (`https://dasl.ing/star.html`): magic `0x2A 0x6C 0x01 0x00`, `0x01` before each K/V pair, `0x00` end byte, plus profile size limits (metadata ≤ 64 KiB, key ≤ 4 KiB, value ≤ 1 MiB). |
| 2026-11-05 | `proposals#118` | Renamed `name:lang` → `title:lang` in `"type": "space"` Lexicons. |
| 2026-11-05–06 | `proposals#132`, `#134` | **Space label records & takedowns:** Defined `com.atproto.label.record` (`uri`, `cid?`, `val`, `cts`, `exp?`, same-space only, deduped by `cts`) and takedown/deactivation error alignment (`RepoTakendown`, `RepoDeactivated`). |
| 2026-11-11 | `proposals#139` | **Access control in applications:** Codified protocol-level rules (author account status, space authority account status, deleted records, space deletion). |
| 2026-11-11 | `proposals#136` | **Lexicon refactor** (matching `atproto#5800`): Consolidated `com.atproto.space.*` and baseline policy schemas. |
| 2026-11-12 | `proposals#137` | **SDK refactor tweaks** (matching `atproto#5812`): `name` → optional `title` in space type Lexicons. |
| 2026-11-12 | `proposals#144` | **Repo lifecycle:** Clarified `clearRecords` (leaves published policy/member records intact), 72-hour GC wait for empty/removed repos, and `removeWriter` semantics (writer set is necessary but not sufficient). |
| 2026-11-12 | `proposals#140` | **Webhook notifications:** Replaced syncer DID + service auth with webhook `endpoint` + opaque `token` + `confirmRegistration` challenge echo + `notifySpaceUpdate`. |
| 2026-11-12 | `proposals#141` | **MACs moved to RFC 9421 HTTP Message Signatures:** Unified commit/record MACs under `Accept-Signature` / `Signature-Input` / `Signature` (`hmac-sha256`, `sf` normalized `Atproto-Space-Commit` / `Atproto-Space-Record` headers); simplified credential signature label to `sig` and omitted optional `alg`. |
| 2026-11-12 | `proposals#142` | **HPKE Secret Export (RFC 9180 §6.2):** Replaced hand-rolled ECDH + HKDF with `SendExportBase` / `ReceiveExportBase` (`DHKEM(P-256, HKDF-SHA256)`, `HKDF-SHA256`, Export-only AEAD `0xFFFF`, `info="atproto-mac"`, `exporter_context=""`, `L=32`). |
| 2026-11-12 | `proposals#138`, `9270f9be` | **Continuous notification registration & rename:** Renamed `getSpaceCredential` → `POST com.atproto.space.authorizeSpaceSync`, folding optional `notify` registration into credential issuance and returning `{ credential, spaceRev }`. |
| 2026-11-12 | `proposals#143` | **11/12 Release** merging `#136`, `#137`, `#138`, `#141`, `#142`, `#144`. |
| 2026-11-20 | `proposals#145`, `atproto#5953` | **Closed unmerged:** Proposed renaming `space:` OAuth scope parameter `authority` → `spaceDid`. **Parameter remains `authority`.** |

### 1.3 Technical Reference (Proposal 0016 rev `b54ec685` & `permissioned-data` Lexicons)

#### Addressing & Space Type Declarations
- **Space URI (`space-ref` Lexicon string format):** `at://{spaceDid}/space/{spaceType}/{skey}`
- **Space Record URI:** `at://{spaceDid}/space/{spaceType}/{skey}/{authorDid}/{collection}/{rkey}`
- `skey`: max 512 bytes, `rkey` syntax rules; `createSpace` generates a TID if `skey` is omitted.
- **Space Type Declaration** (`"type": "space"` as `main` def):
  - Required: `type: "space"`, `key` (recommended `skey` type, e.g. `"any"` or `"literal:self"`), `collections` (array of concrete NSIDs, no `*`).
  - Optional: `description`, `title`, `title:lang`.
  - `collections` is the dynamic default collection set for bare `space:<spaceType>` OAuth grants.

#### Access Control, OAuth Scopes, and Credential Exchange
- **PDS Auth Enforcement (`packages/pds/src/auth-scope.ts`):**
  - `ACCESS_FULL = [AuthScope.Access]` — excludes `AuthScope.AppPass` and `AuthScope.AppPassPrivileged`.
  - Every `com.atproto.space.*` handler uses `authVerifier.authorization({ scopes: ACCESS_FULL, ... })` (writes & management) or `authVerifier.authorizationOrSpaceCredential({ scopes: ACCESS_FULL, ... })` (reads & sync).
- **OAuth `space:` Scope Syntax:**
  ```text
  space:<spaceType>[?authority=<did|self|*>][&skey=<skey|*>][&collection=<nsid|*>...][&action=<read_self|read|create|update|delete>...][&manage=<create|update|delete>...]
  ```
  - Defaults: `authority=self`, `skey=*`, `collection=<declared collections>`, `action=read,create,update,delete`, `manage=<none>`.
  - `read` grants local repo reads + `getDelegationToken` (whole-space read); `read_self` grants only the user's own repo reads and **not** `getDelegationToken`. Read is all-or-nothing (ignores `collection`).
  - `manage=create|update|delete` authorizes `createSpace`/`updateSpace`/`deleteSpace`, `removeWriter`, and policy management (`com.atproto.memberspace.{putMembers,removeMembers}`).
  - Uploading blobs via `com.atproto.repo.uploadBlob` additionally requires a `blob:` OAuth scope (e.g., `blob:application/octet-stream` or `blob:*/*`).
- **Delegation Token (`com.atproto.space.getDelegationToken`):**
  - JWT: `typ: "atproto-space-delegation+jwt"`, `alg: "ES256K"|"ES256"`, `kid: "#atproto"`, `iss: <userDid>`, `sub: <space-ref>`, `aud: "<spaceDid>#atproto_pds"`, `iat`, `exp` (60s), `jti`. No `lxm`.
- **Space Credential (`POST com.atproto.space.authorizeSpaceSync`):**
  - Input: `{ space, credentialKey (P-256 did:key), delegationToken?, clientAttestation?, notify?: { endpoint, token } }`.
  - Output: `{ credential, spaceRev }`.
  - Errors: `SpaceNotFound`, `SpaceDeleted`, `AccountNotAuthorized`, `AppNotAuthorized`, `NotAuthorized`, `InvalidDelegationToken`, `InvalidClientAttestation`, `RegistrationNotConfirmed`, `RepoTakendown`, `RepoDeactivated`.
  - JWT: `typ: "atproto-space-credential+jwt"`, `alg: "ES256K"|"ES256"`, `kid: "#atproto"`, `iss: <spaceDid>`, `sub: <space-ref>`, `cnf: { kid: "did:key:zDna..." }`, `iat`, `exp` (default 10m, max 60m), `jti`. No `aud`.
- **Presenting a Space Credential (RFC 9421 HTTP Message Signatures):**
  ```http
  Authorization: Atproto-Space-Credential <space-credential>
  Atproto-Space-Audience: <repoOwnerDid-or-spaceAuthorityDid>
  Signature-Input: sig=("authorization" "atproto-space-audience");tag="atproto-space-credential"
  Signature: sig=:<64-byte-r||s-base64>:
  ```
  - Algorithm: `ecdsa-p256-sha256` (64-byte `r || s`; **both low-S and high-S MUST be accepted**).
  - Revocation: short expiry + optional `com.atproto.space.notifyCredentialsRevoked` (repo hosts retain revoked `jti` ≥ 60 min).

#### Space Repos, LtHash, HPKE Secret Export & HTTP MACs
- **Commit (`com.atproto.space.defs#commit`):** `{ ver: 1, repo (DID), space (space-ref), rev (TID), data (32-byte SHA-256 of LtHash state) }`.
- **LtHash Commit Digest:**
  - 2048-byte state = 1024 little-endian `uint16` lanes (empty state = all zeros; empty `data` = `e5a00aa9991ac8a5ee3109844d84a55583bd20572ad3ffcd42792f3c36b183ad`).
  - Element = UTF-8 `{collection}/{rkey}/{record_cid}` (DASL DRISL CID string).
  - Add/remove: expand element to 2048 bytes via **BLAKE3 XOF**, add/subtract 1024 LE `u16` lanes mod `2^16`.
- **KEM Key (`#atproto_kem`):** Account DID document `verificationMethod` with `id: "{authorDid}#atproto_kem"`, `type: "Multikey"`, compressed P-256 `publicKeyMultibase`. Dedicated keypair (not `#atproto`).
- **HPKE Secret Export (RFC 9180 §6.2):**
  - Base mode (`0x00`), `DHKEM(P-256, HKDF-SHA256)` (`0x0010`), `HKDF-SHA256` (`0x0001`), Export-only AEAD (`0xFFFF`).
  - `enc, shared_secret = SendExportBase(author_kem_pub, info="atproto-mac", exporter_context="", L=32)`.
  - `enc` is uncompressed `0x04 || x || y` inside HPKE, but sent as a compressed P-256 `did:key` in `Accept-Signature`'s `keyid`.
- **HTTP Message Signature MACs (`hmac-sha256`, RFC 9421 §3.3.3):**
  - Required when calling `getLatestCommit`, `getRepo`, `listRepoOps` (`tag="atproto-space-commit"`, covers `Atproto-Space-Commit`) or `getRecord` (`tag="atproto-space-record"`, covers `Atproto-Space-Record`) with a space credential.
  - Covered headers are RFC 9651 Structured Field Dictionaries normalized with `;sf`.

#### STAR Serialization (`getRepo`, `importRepo`, `exportSpaceMeta`, `importSpaceMeta`)
- Magic: `0x2A 0x6C 0x01 0x00`, unsigned varint lengths, `0x01` prefix per `(key, value)` pair, `0x00` EOF byte.
- Limits: metadata ≤ 64 KiB, key ≤ 4 KiB, value ≤ 1 MiB.
- `atproto-space-repo` profile: DRISL metadata `{ $type: "atproto-space-repo", ver: 1, repo, space, rev, data }`; pairs `{collection}/{rkey}` (strict lexicographic byte order, no duplicates) → canonical DRISL record bytes. Verifier streams pairs into LtHash and compares `sha256(state) == data`.
- `atproto-space-meta` profile: DRISL metadata `{ $type: "atproto-space-meta", ver: 1, space }`; 3 ordered sections (`policy`, policy state `{NSID}/{rkey}`, `writer/{did}`).

#### Baseline Policies & Exact XRPC Surface (`permissioned-data` Lexicons)
- **Baseline policies (every PDS MUST support):**
  - `com.atproto.personalspace.policy`: owner-only, no config, no methods.
  - `com.atproto.memberspace.policy`: `{ publicRead?, publicWrite?, allowedApps?, publishPolicy?, publishMembers? }` (all booleans default `false`). Methods: `com.atproto.memberspace.{putMembers, removeMembers, listMembers}`.
  - `com.atproto.managedspace.policy`: `{ managingApp ("did#serviceId"), publishPolicy? }`. Method: `com.atproto.managedspace.checkAccess`.
- **Key `com.atproto.space.*` schemas verified from `lexicons/com/atproto/space/*.json`:**

| Method | Type | Required Inputs / Params | Notable Details vs. `com.atproto.repo.*` |
|---|---|---|---|
| `createSpace` | proc | `spaceType`, `policy` (+ opt `skey`) | Returns `{ space }`; errors `SpaceAlreadyExists`, `UnsupportedPolicy` |
| `getSpace` | query | `space` | Returns `{ space, policy }`; requires `read_self` |
| `updateSpace` | proc | `space`, `policy` | Replaces policy wholesale; requires `manage=update` |
| `deleteSpace` | proc | `space` | Deletes authority's records & notifies syncers; requires `manage=delete` |
| `listSpaces` | query | _(opt `limit`, `cursor`)_ | Spaces where caller holds a repo or is authority |
| `createRecord` | proc | `space`, `repo`, `collection`, `record` (+ opt `rkey`, `validate`) | Returns `{ uri, cid, validationStatus }`; errors `SpaceNotFound`, `RecordAlreadyExists` |
| `putRecord` | proc | `space`, `repo`, `collection`, `rkey`, `record` (+ opt `validate`) | **No `swapRecord` or `swapCommit`** |
| `deleteRecord` | proc | `space`, `repo`, `collection`, `rkey` | **No `swapRecord` or `swapCommit`** |
| `applyWrites` | proc | `space`, `repo`, `writes` (+ opt `validate`) | **No `swapCommit`**; atomic batch of `#create`/`#update`/`#delete` |
| `clearRecords` | proc | `space`, `repo` | Clears all non-policy records, advances `rev`, resets LtHash |
| `getRecord` | query | `space`, `repo`, `collection`, `rkey` | Returns `{ uri, cid, value }` + Record MAC header when using space credential |
| `listRecords` | query | `space`, `repo` (+ opt `collection`, `limit` ≤ 1000, `cursor`, `excludeValues`) | **Returns `{ collection, rkey, cid, value? }` (not `uri`)**; `collection` optional; no `reverse` |
| `getBlob` | query | `space`, `repo`, `cid` | Isolated to `space_record_blob`; `BlobNotFound` if not referenced in `space` |
| `listBlobs` | query | `space`, `repo` (+ opt `limit`, `cursor`) | Lists CIDs referenced in `space` only |
| `getLatestCommit` | query | `space`, `repo` | Returns `#commit` + Commit MAC header |
| `getRepo` | query | `space`, `repo` | Returns **STAR** archive (`atproto-space-repo`) + Commit MAC header |
| `importRepo` | proc | STAR body | Imports `atproto-space-repo` STAR archive; errors `InvalidRepoFile`, `RepoMismatch` |
| `listRepoOps` | query | `space`, `repo` (+ opt `since`, `limit`, `cursor`, `excludeValues`) | Incremental sync oplog + current `#commit` + Commit MAC header |
| `getDelegationToken` | query | `space` | Returns `{ token }` (60s JWT); requires `space:` `read` grant |
| `authorizeSpaceSync` | proc | `space`, `credentialKey` (+ opt `delegationToken`, `clientAttestation`, `notify`) | Replaces `getSpaceCredential`; returns `{ credential, spaceRev }` |
| `listWriters` | query | `space` (+ opt `since`, `limit`, `cursor`) | Lists active writer repos with `{ repoRev, data }`; requires space credential |
| `removeWriter` | proc | `space`, `repo` | Removes writer from writer set; requires `manage=update` |
| `exportSpaceMeta` / `importSpaceMeta` | query / proc | `space` / STAR body | Exports/imports `atproto-space-meta` STAR archive for account migration |

---

## 2. General ATProto Core Specification Updates (2025–2026)

All items below are settled in [`atproto.com/specs`](https://atproto.com/specs) unless marked open/draft.

| Area | Update & Primary Source | Impact on `keytog` |
|---|---|---|
| **OAuth 2.1 & DPoP** | `atproto-website` `e09d0a89` (2026-10-08): DPoP nonce retry applies to **any HTTP `4xx`** (not just `400`), and **clients MUST reject responses missing a `DPoP-Nonce` header** (case-insensitive) when DPoP was sent. `#606` (2026-06-11): OAuth access tokens are **opaque**, not JWTs. | Update `6.B2` (`SM-33`) to check `DPoP-Nonce` presence on all DPoP responses (reject if missing), handle `use_dpop_nonce` on any `4xx`, and never parse access tokens as JWTs. |
| **Permission Sets** | `atproto.com/specs/permission` (Nov 2025 – Oct 2026, `5a64fdd`, `c047f7f`, `2c0b5ac8`): Granular `repo`, `rpc`, `blob`, `account`, `identity`, `include` scopes; `blob` is **disallowed inside permission sets** (must be requested as a standalone scope). | When `keytog` defines an OAuth permission set for Town/Castle/Keep, `blob:application/octet-stream` (or `blob:*/*`) must be requested outside the permission set. |
| **XRPC Service Auth** | `atproto-website#616` (2026-04-21, Proposals 0013/0014) & `atproto#5961` (2026-11-19): `aud` MUST include `#serviceId`; `iss` is strictly bare DID; `kid` header defaults to `#atproto`; `lxm` is required on authenticated XRPC endpoints. | Applies if `keytog` ever verifies or mints service auth JWTs; confirms delegation tokens intentionally omit `lxm` and use `typ: "atproto-space-delegation+jwt"`. |
| **Repository / MST / CAR** | `atproto.com/specs/repository` (`3d46387f`, `f462b20d`, 2026-10-08) & open PR [`atproto#5975`](https://github.com/bluesky-social/atproto/pull/5975) (2026-11-20): MST height can be `0`; tree must be **pruned** (no empty non-root nodes; top node may not be a lone subtree link); **canonical prefix encoding** required; arbitrary CAR block ordering tolerated; cycle/diamond reuse rejected (`VisitedCidError`). | Directly strengthens `keytog-core::car::verify_repo_car` (`5.A4`, `SM-29`): add pruned-tree, height `>= 0`, and canonical prefix-length checks to match `#5975`'s 5 verification vectors. |
| **Data Model / DASL / CIDs** | `atproto-website#496` (2026-02-06): DASL / DRISL-CBOR / DASL-CID terminology adopted. `25c54e26` (2026-10-08): `$bytes` is JSON-only. `fc83cff` (2026-10-08): **Zero-byte blobs are valid** (`size >= 0`). Open PR [`atproto#5982`](https://github.com/bluesky-social/atproto/pull/5982) (2026-11-21): `@atproto/lex-json` strict mode now rejects CIDv0 `$link` values. | Once `#5982` merges and `@atproto/lex-json` releases, `keytog`'s `atproto_record_cids.json` vector suite will match 13/13 (closing `plans/UPSTREAM-ISSUES.md` §1). Ensure `BlobRef` validation permits `size == 0` where generic ATProto records appear (`tck-frame/v1` blobs remain exact 1 MiB). |
| **Cryptography** | `atproto.com/specs/cryptography` (`b389b84e`, 2026-10-08): Compact 64-byte encoding for both P-256 and K-256; **low-S required for CBOR signatures** (commits, labels) and **not** for JWTs. | Confirms `keytog-core::car` must enforce low-S on commit signatures, while RFC 9421 Space Credential signatures MUST accept both low-S and high-S. |
| **Sync v1.1** | `atproto-website#510` (2026-02-28): `getHead` deprecated; `getRepoStatus` and hosting statuses (`active`, `takendown`, `suspended`, `deactivated`, `deleted`) formalized. | Already aligned with `keytog`'s `getLatestCommit` usage; Space error mapping should map `RepoTakendown`/`RepoSuspended`/`RepoDeactivated`/`SpaceDeleted` cleanly. |
| **Record Key & AT-URI** | `fe42d8f` (2026-10-08): `:` allowed in `rkey`; `atproto-website#480`/`50a2e88`: AT-URIs are not strict RFC 3986 URLs and use JSON Pointer fragments. | `keytog`'s own base32 `rkey` generator is unaffected; `LocalReplicaAdapter` path-component validation should remain strict against `:` on Windows/macOS paths if ever ingesting foreign records. |

---

## 3. Gap Analysis: Keytog Baseline vs. Latest Specs

| Area | Current `keytog` Assumption | Latest Primary-Source Spec | Severity |
|---|---|---|---|
| **Spaces Auth** (`PHASE-5.md:237`, `PHASE-6.md:152`) | Phase 5 `SpacePdsAdapter` assumes login/session auth (app-password Bearer) and defers OAuth 2.1 + DPoP to Phase 6 (`6.B2`). | `com.atproto.space.*` requires `ACCESS_FULL` (`[AuthScope.Access]`), **rejecting app passwords**. Real PDS access requires OAuth 2.1 + DPoP (`space:` + `blob:` scopes) or `Atproto-Space-Credential` (read-only). | **Blocker** |
| **Spaces CAS** (`PHASE-5.md:208`, `SM-5`, `SM-16`) | `StorageAdapter` expects `swapCommit`/`swapRecord` CAS on `put_record`, `delete_record`, and `apply_writes`. | `com.atproto.space.{putRecord,deleteRecord,applyWrites}` have **no `swapCommit` or `swapRecord`** fields. Only `createRecord` offers atomic conflict (`RecordAlreadyExists`). | **Blocker** |
| **Space Repo Export / Verification** (`PHASE-5.md:248-254`, `SM-29`) | `SpacePdsAdapter::export_repo_verified` planned to reuse `keytog-core::car::verify_repo_car` (CAR v1 + v3 commit + MST). | `com.atproto.space.getRepo` returns a **DASL STAR** archive committed with **BLAKE3-XOF LtHash** and authenticated with **HPKE Secret Export** (`#atproto_kem`) + **RFC 9421 `hmac-sha256` MAC**. | **Blocker** |
| **Credential Exchange & Presentation** (`PHASE-5.md:237`, `SM-28`) | Assumes `com.atproto.space.getSpaceCredential` returning a Bearer-style JWT. | Renamed to `POST com.atproto.space.authorizeSpaceSync` (`{ space, credentialKey, delegationToken?, clientAttestation?, notify? }`); presented with `Authorization: Atproto-Space-Credential <jwt>` + `Atproto-Space-Audience` + **RFC 9421 `ecdsa-p256-sha256` HTTP Message Signature** (high-S & low-S accepted). | **High** |
| **Space Lifecycle & Member XRPCs** (`PHASE-5.md:237`) | Lists placeholder names `space.create`, `space.policy`, `space.members`, `space.delete`. | Actual NSIDs: `com.atproto.space.{createSpace,getSpace,updateSpace,deleteSpace,listSpaces,clearRecords,exportSpaceMeta,importSpaceMeta,importRepo,removeWriter,listWriters}` + `com.atproto.memberspace.{putMembers,removeMembers,listMembers}` + `com.atproto.personalspace.policy`. | **High** |
| **`listRecords` Wire Shape** (`PHASE-5.md:237`) | Assumes `com.atproto.repo.listRecords` shape (`{ uri, cid, value }`). | `com.atproto.space.listRecords` returns `{ collection, rkey, cid, value? }` (no `uri` field; `collection` param optional; `excludeValues` supported; max `limit` 1000). | **Medium** |
| **Space Type Lexicons** (`lexicons/dev/keytog/`) | Only 6 Keep record Lexicons exist; no `"type": "space"` Lexicons exist yet. | Required for `createSpace` (`spaceType`) and OAuth consent/default `collections`. | **Medium** |
| **OAuth `DPoP-Nonce` Validation** (`PHASE-6.md:175-196`, `SM-33`) | Retries `use_dpop_nonce` on HTTP `400`/`401`; does not explicitly reject responses missing `DPoP-Nonce`. | Spec (`e09d0a89`) requires retry on any `4xx` nonce error AND rejecting DPoP responses missing `DPoP-Nonce`. | **Medium** |
| **MST Verification Strictness** (`PHASE-5.md:241-267`, `SM-29`) | Checks cycle detection, depth, `entry[0].p == 0`, strict global ascending key order, record CIDs. | `atproto#5975` also enforces pruned-tree invariants (no empty non-root node, root cannot be a lone subtree link), height `>= 0`, and canonical prefix compression. | **Medium** |
| **Spaces Compatibility Matrix** (`PHASE-6.md:124-150`, `SM-36`) | Targets alpha branch `permissioned-data` (`spaces-alpha.host.bsky.network`). | Public Beta rolls out **2026-12-01** on reference PDS + Bluesky fleet; `/xrpc/_health` exposes `spacesMigration` (`atproto#5981`). Alpha PDS is being retired. | **Medium** |
| **Blob Staging & Isolation** (`RESEARCH:169-177`) | `com.atproto.repo.uploadBlob` staging + `space_record_blob` isolation from `sync.{getBlob,listBlobs}`. | **Confirmed unchanged** in `packages/pds/src/api/com/atproto/{space,sync}/getBlob.ts` (`9ded2074`). | **Confirmed** |
| **`space:` Scope `authority` Param** | Not yet implemented. | **Confirmed `authority`** (`proposals#145` / `atproto#5953` closed unmerged 2026-11-20). | **Confirmed** |

---

## 4. Integration Plan for Keytog

### 4.1 Confirmed Decisions (`OD-1`–`OD-5`, Confirmed 2026-11-22, Issue #13)

The principal confirmed all five recommended decisions on 2026-11-22 (recorded in GitHub Issue `#13`, `CONTEXT.md`, `plans/archive/ROADMAP.md`, `plans/archive/PHASE-5.md`, `plans/archive/PHASE-6.md`, and `plans/STATE-MACHINES.md`):

| ID | Decision Question | Confirmed Choice | Alternative (Rejected) |
|---|---|---|---|
| **OD-1** | **Phase 5/6 OAuth Sequencing:** Because `com.atproto.space.*` rejects app passwords (`ACCESS_FULL`), should `OAuth 2.1 + DPoP` (`6.B2`, `SM-33`, extended with `space:` + `blob:` scopes) move into **Phase 5** before `SpacePdsAdapter` (`5.B3`)? | **Confirmed — pull `OAuth 2.1 + DPoP` into Phase 5 (`5.B2b`)** so `SpacePdsAdapter` can authenticate against real Dec 1 Public Beta PDSes without ever asking for a raw account password. | Keep Phase 5 `SpacePdsAdapter` wiremock-only and defer live Spaces integration to Phase 6. |
| **OD-2** | **Spaces CAS Semantics (`SM-5`/`SM-16`):** Because `com.atproto.space.{putRecord,deleteRecord,applyWrites}` lack `swapCommit`/`swapRecord`, how should `SpacePdsAdapter` handle CAS? | **Confirmed — explicit capability split:** Keep `createRecord` atomic via `RecordAlreadyExists` for per-object records; for Space singletons (`castleHead`, `keepHead`, `keepIndex`), enforce single-writer discipline via local interprocess lock (`SM-25`) + pre-write `getLatestCommit` check + post-write read-back CID verification, and document the server-side CAS gap in `SECURITY.md` and `SM-28`. | Reject `swap_cid` writes on `SpacePdsAdapter` (blocking Space-hosted mutable singletons) or store mutable heads in the public repo (leaking head update cadence publicly — violates Space privacy goals). |
| **OD-3** | **Zone-to-Space-Policy Mapping:** How should Keytog zones map onto Proposal 0016's baseline policies and Space Type Lexicons? | **Confirmed:** **Keep** → `com.atproto.personalspace.policy` (`dev.keytog.keepSpace`, `key: "literal:self"`); **Castle** → `com.atproto.memberspace.policy` (`publicRead: false`, `publicWrite: false`, `publishPolicy: false`, `publishMembers: false`, `dev.keytog.castleSpace`, `key: "any"`); **Town** stays in the public broadcast repo. | Use `com.atproto.memberspace.policy` for both Keep and Castle. |
| **OD-4** | **STAR + LtHash + HPKE-MAC Verifier (`keytog-core::star`):** Should Phase 5 add a pure-Rust STAR + BLAKE3-XOF LtHash + HPKE P-256 Secret Export + RFC 9421 verifier in `keytog-core` (adding `blake3` and `hmac`; `hpke`, `p256`, `sha2` are already in the workspace)? | **Confirmed — implement `keytog-core::star` in Phase 5 (`5.A4b`, `SM-47`)** alongside `keytog-core::car` so `SpacePdsAdapter::export_repo_verified` delivers the same cryptographic verification guarantee on Spaces that `verify_repo_car` delivers on public repos. | Leave Space export unverified until Phase 6. |
| **OD-5** | **Single-Repo vs. Multi-Author Space Scope in Phase 5:** Proposal 0016 partitions a Space into one repo per `(authorDid, space)` across members' PDSes. Should Phase 5 `SpacePdsAdapter` support single-owner Space repos + reader-side `authorizeSpaceSync` (`Atproto-Space-Credential` + RFC 9421), while deferring multi-PDS `listWriters` fan-in and webhook syncers? | **Confirmed — Phase 5 targets single-repo vault storage + reader-side `authorizeSpaceSync` + RFC 9421 presentation + STAR verification**, preserving the existing `StorageAdapter` seam; multi-PDS Castle member-repo fan-in becomes a dedicated post-Phase-6 milestone if needed. | Redesign `StorageAdapter` in Phase 5 to aggregate multiple remote PDSes per Castle. |

### 4.2 Workstream A — `keytog-core` Updates (Seam 1, Pure Crypto & Verification)

1. **Add `keytog-core::star` (New Slice `5.A5`, subject to OD-4):**
   - **STAR parser/serializer (`dasl.ing/star.html`):** Verify magic `0x2A 0x6C 0x01 0x00`, unsigned varint framing, `0x01` record markers, `0x00` terminator, profile limits (64 KiB metadata, 4 KiB key, 1 MiB value), canonical DRISL metadata (`$type: "atproto-space-repo"` or `"atproto-space-meta"`), strict lexicographic key order with no duplicates.
   - **LtHash verifier:** 2048-byte state (`[u16; 1024]` LE), BLAKE3-XOF expansion of `{collection}/{rkey}/{record_cid}`, wrapping `u16` addition/subtraction, final `SHA-256(state) == commit.data`. Pin KAT for empty repo digest `e5a00aa9991ac8a5ee3109844d84a55583bd20572ad3ffcd42792f3c36b183ad` and multi-record commutativity.
   - **HPKE Secret Export (`DHKEM(P-256, HKDF-SHA256)`):** Use existing `hpke 0.15.1` (`p256` feature) with `info = b"atproto-mac"`, `exporter_context = b""`, `L = 32`; pin KAT against RFC 9180 / `draft-irtf-cfrg-hpke` export-only P-256 test vector (cited in Proposal 0016 Appendix). Handle compressed `did:key` ↔ uncompressed SEC1 `0x04 || x || y` conversion cleanly.
   - **RFC 9421 HTTP Message Signatures helper:** Pure signing/verification of:
     - `atproto-space-credential` (`ecdsa-p256-sha256`, covering `("authorization" "atproto-space-audience")`, accepting both low-S and high-S).
     - `atproto-space-commit` and `atproto-space-record` (`hmac-sha256`, covering RFC 9651 `;sf`-normalized `Atproto-Space-Commit` / `Atproto-Space-Record` headers).
   - **Dependency impact (per `AGENTS.md` Crypto rules):** Add `blake3` (vetted, widely audited, no unsafe required with `pure` or standard build; record in `CONTEXT.md` and `deny.toml`) and `hmac` (RustCrypto, same generation as `sha2` already in workspace). Reuse existing `hpke 0.15.1` + `p256 0.14.0` for `DHKEM(P-256, HKDF-SHA256)`.
2. **Strengthen `keytog-core::car::verify_repo_car` (`5.A4`, `SM-29`):**
   - Incorporate `atproto#5975` invariants: MST height `>= 0`, pruned tree (reject empty non-root nodes and top nodes that are solely a subtree link), canonical prefix-length encoding, cycle/diamond rejection (`VisitedCidError`), and tolerance of arbitrary CAR block order.
   - Keep `RepoVerifyingKey` low-S enforcement for CBOR commits (`b389b84e`), and add a helper `extract_atproto_kem_key` for `#atproto_kem` P-256 `Multikey` entries.
3. **Add Space Type Lexicons under `lexicons/dev/keytog/`:**
   - `lexicons/dev/keytog/castle_space.json` (`"type": "space"`, `key: "any"`, `title: "Keytog Castle"`, `collections: [dev.keytog.castleHead, dev.keytog.cenvelope, dev.keytog.deviceEnvelope, dev.keytog.pukRotation, dev.keytog.castleEpochLink, dev.keytog.citem, dev.keytog.grant]`).
   - `lexicons/dev/keytog/keep_space.json` (`"type": "space"`, `key: "literal:self"`, `title: "Keytog Keep"`, `collections: [dev.keytog.keepHead, dev.keytog.keepIndex, dev.keytog.kenvelope, dev.keytog.keepEpochLink, dev.keytog.kitem]`).
4. **Upstream vector tracking:**
   - Monitor `bluesky-social/atproto#5982`; once merged and released in `@atproto/lex-json`, regenerate `crates/keytog-core/tests/vectors/atproto_record_cids.json` to assert 13/13 strict-mode agreement and close `plans/UPSTREAM-ISSUES.md` §1.

### 4.3 Workstream B — `keytog-atproto` Updates (Seam 2, Storage & Transport)

1. **Pull `OAuth 2.1 + DPoP` (`6.B2` → `5.B2`, `SM-33`, subject to OD-1):**
   - Implement `PdsAuth::OAuthDpop` (`SessionV2::ActiveDpop`) before `SpacePdsAdapter` so Spaces can run against Public Beta PDSes.
   - Support requesting `space:` scopes (using `authority`, `skey`, `collection`, `action`, `manage`) plus standalone `blob:application/octet-stream` (not inside a permission set, per `5a64fdd`).
   - Enforce `atproto.com/specs/oauth` (`e09d0a89`, `#606`): treat access tokens as opaque, retry `use_dpop_nonce` once on **any HTTP `4xx`** with `DPoP-Nonce`, and **reject responses missing a `DPoP-Nonce` header** when DPoP was sent.
2. **Update `SpacePdsAdapter` (`5.B3`, `SM-28`):**
   - **Record `5.B1` Q2 Verification Log** in `plans/archive/PHASE-5.md` using the verified `permissioned-data` commit `9ded2074` (2026-11-20) and Proposal 0016 commit `b54ec685` (2026-11-12), then re-verify on the **2026-12-01 Public Beta tag**.
   - **Wire methods to exact 2026-11-12 Lexicons:**
     - Lifecycle: `com.atproto.space.{createSpace, getSpace, updateSpace, deleteSpace, listSpaces, clearRecords, exportSpaceMeta, importSpaceMeta, importRepo}`.
     - Membership (`memberspace`): `com.atproto.memberspace.{putMembers, removeMembers, listMembers}`; `removeMembers` also cleans up the writer set (plus explicit `com.atproto.space.removeWriter` if needed).
     - Record CRUD: `com.atproto.space.{createRecord, putRecord, deleteRecord, applyWrites, getRecord, listRecords}`. Map `listRecords`'s `{ collection, rkey, cid, value }` into `StorageAdapter`'s `RecordEntry` (reconstructing the space record URI `at://{spaceDid}/space/{spaceType}/{skey}/{repo}/{collection}/{rkey}`).
     - Blobs: `com.atproto.repo.uploadBlob` (with raw CID & MIME verification gate) + `com.atproto.space.{getBlob, listBlobs}`.
     - Sync / Credential: `com.atproto.space.getDelegationToken` → `POST com.atproto.space.authorizeSpaceSync` (fresh ephemeral P-256 `credentialKey` per credential, zeroized on drop/expiry) → present via `Authorization: Atproto-Space-Credential <jwt>` + `Atproto-Space-Audience` + RFC 9421 `ecdsa-p256-sha256` signature.
     - MAC verification on credential-authenticated reads (`getRecord`, `getLatestCommit`, `getRepo`, `listRepoOps`): send `Accept-Signature` with fresh ephemeral P-256 `did:key`, verify `Atproto-Space-Record` / `Atproto-Space-Commit` + `hmac-sha256` signature against `#atproto_kem` HPKE exported secret; on MAC mismatch, refresh author DID document once and retry with a fresh keypair.
     - Error mapping: map `SpaceDeleted`, `RepoTakendown`, `RepoSuspended`, `RepoDeactivated`, `InvalidSpaceMac`, `UnsupportedPolicy`, `RecordAlreadyExists`, `SpaceAlreadyExists` to typed `StorageError` variants.
   - **Export & Backup/Restore (`5.B4`, `5.B5`):**
     - `SpacePdsAdapter::export_repo` fetches `atproto-space-repo` STAR bytes; `export_repo_verified` verifies STAR + LtHash + Commit MAC via `keytog-core::star`.
     - Optionally export `atproto-space-meta` via `exportSpaceMeta` during `backup_vault` so `memberspace` policy/member state survives account migration (`importSpaceMeta` before `importRepo` / record writes).
     - Preserve Rule B1 (upload blobs via `com.atproto.repo.uploadBlob` before writing referencing space records).
3. **Update `SpaceCompatStatus` (`6.B1`, `SM-36`):**
   - Pin compatibility matrix to the **2026-12-01 Public Beta** reference PDS release (replacing the retired `spaces-alpha.host.bsky.network` target).
   - Optionally probe `/xrpc/_health` (`spacesMigration` status from `atproto#5981`) and `getSpace`/`listSpaces` capability checks without ever silently falling back from explicit `--storage space` to public.

### 4.4 Workstream C — Planning Documents, State Machines, & Verification

Once OD-1 through OD-5 are confirmed:
1. Update `CONTEXT.md` (decisions table for Spaces policy mapping, OAuth-in-Phase-5, `blake3`/`hmac` dependency rationale, and Spaces CAS contract).
2. Update `plans/archive/ROADMAP.md`, `plans/archive/PHASE-5.md`, `plans/archive/PHASE-5-SPLIT.md`, `plans/archive/PHASE-6.md`, and `plans/archive/PHASE-6-SPLIT.md` to reflect moved `OAuthDpop`, new `5.A5` (`keytog-core::star`), updated `5.B1`/`5.B3` Lexicon table, and `atproto#5975` MST checks.
3. Update `plans/STATE-MACHINES.md`:
   - Revise `SM-28` (`SpacePdsAdapter`: `authorizeSpaceSync` + ephemeral `credentialKey` lifecycle + RFC 9421 + non-CAS singleton lock contract).
   - Revise `SM-29` (`verify_repo_car`: add `#5975` pruned-tree & canonical-prefix invariants).
   - Revise `SM-33` (`SessionV2` OAuth/DPoP: move to Phase 5, add `4xx` nonce retry + mandatory `DPoP-Nonce` header presence check).
   - Add **`SM-47` (Space STAR & HPKE-MAC Verification)**: STAR framing → DRISL metadata → Commit MAC verification against `#atproto_kem` (single DID refresh retry on mismatch) → strict lexicographic key streaming → LtHash `SHA-256(state) == commit.data`.
4. Add TDD test suites & KAT vectors:
   - `crates/keytog-core/tests/vectors/spaces_vectors.json`: RFC 9180 HPKE P-256 export-only vector, empty & multi-record LtHash vectors, STAR v1 (`atproto-space-repo` & `atproto-space-meta`) fixtures, RFC 9421 `ecdsa-p256-sha256` (including high-S acceptance) and `hmac-sha256` (`;sf` normalized) vectors.
   - `crates/keytog-atproto/tests/space_pds.rs`: `wiremock` tests for `authorizeSpaceSync`, RFC 9421 headers, `memberspace` vs `personalspace`, `listRecords` shape, `SpaceDeleted`/`InvalidSpaceMac`, `blob` isolation, and OAuth `4xx` `use_dpop_nonce` / missing `DPoP-Nonce` rejection.
   - Live-PDS ignored test targeting a Dec 1 Public Beta PDS (once live).

---

## 5. Primary Source Index

| Source | Ref / Commit / PR | Date | URL |
|---|---|---|---|
| Proposal 0016: Atproto Spaces | `b54ec685` (`#143` release) | 2026-11-12 | https://github.com/bluesky-social/proposals/blob/main/0016-permissioned-data/README.md |
| Proposal 0016 PRs (`#118`, `#131`, `#132`, `#136`–`#144`) | Merged to `main` | 2026-11-05 – 2026-11-12 | https://github.com/bluesky-social/proposals/pull/143 |
| Proposal 0016 `#145` & `atproto#5953` (`authority` → `spaceDid`) | Closed unmerged | 2026-11-20 | https://github.com/bluesky-social/proposals/pull/145 |
| Spaces Public Beta Announcement | `atproto-website#825` | 2026-11-13 | https://atproto.com/blog/getting-ready-for-the-spaces-public-beta |
| Reference PDS Spaces Implementation | `atproto#5187` (`permissioned-data` `9ded2074`) | 2026-11-20 | https://github.com/bluesky-social/atproto/pull/5187 |
| PDS Spaces Account Migration (`#atproto_kem`, `/xrpc/_health`) | `atproto#5981` (open) | 2026-11-22 | https://github.com/bluesky-social/atproto/pull/5981 |
| `reserveKemKey` Endpoint | `atproto#5974` (open) | 2026-11-21 | https://github.com/bluesky-social/atproto/pull/5974 |
| Strict MST Structure Verification | `atproto#5975` (open) | 2026-11-20 | https://github.com/bluesky-social/atproto/pull/5975 |
| Strict `lex-json` CIDv0 `$link` Rejection | `atproto#5982` (open) | 2026-11-21 | https://github.com/bluesky-social/atproto/pull/5982 |
| PDS `ACCESS_FULL` Auth Scopes | `permissioned-data` `auth-scope.ts` | 2026-11-20 | https://github.com/bluesky-social/atproto/blob/permissioned-data/packages/pds/src/auth-scope.ts |
| Space Lexicons (`com.atproto.{space,personalspace,memberspace,managedspace}.*`) | `permissioned-data` `9ded2074` | 2026-11-20 | https://github.com/bluesky-social/atproto/tree/permissioned-data/lexicons/com/atproto/space |
| ATProto OAuth Spec (DPoP `4xx` & opaque tokens) | `e09d0a89`, `#606` | 2026-06-11 / 2026-10-08 | https://atproto.com/specs/oauth |
| ATProto Permission Sets Spec | `5a64fdd`, `2c0b5ac8` | 2025-11-24 / 2026-10-08 | https://atproto.com/specs/permission |
| ATProto Cryptography Spec (low-S scope) | `b389b84e` | 2026-10-08 | https://atproto.com/specs/cryptography |
| ATProto Repository & Sync v1.1 Specs | `#510`, `3d46387f`, `f462b20d` | 2026-02-28 / 2026-10-08 | https://atproto.com/specs/repository |
| ATProto Data Model & Blob Specs (DASL/DRISL, 0-byte blobs) | `#496`, `25c54e26`, `fc83cff` | 2026-02-06 / 2026-10-08 | https://atproto.com/specs/data-model |
| ATProto XRPC Service Auth Spec | `#616`, `atproto#5961` | 2026-04-21 / 2026-11-19 | https://atproto.com/specs/xrpc |
| DASL STAR Specification | `dasl.ing/star.html` | 2026-11-05 | https://dasl.ing/star.html |
