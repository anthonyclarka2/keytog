# keytog ontology

**Status:** Living terminology reference, Phase 6 implemented 2026-11-26.
**Purpose:** One place to answer: what is this term, who holds it, what does it
protect, and what is it often confused with?
**Canonical sources:** `CONTEXT.md`, `plans/archive/RESEARCH-atproto-keybase.md`,
`plans/archive/SPEC-atproto-town-castle-keep-v0.1.md`, `SECURITY.md`, and the code.
Where this document and a settled decision disagree, the decision wins.

## Contents

1. [Actors, authorities, and devices](#1-actors-authorities-and-devices)
2. [Zones and containers](#2-zones-and-containers)
3. [Keys and wrapping](#3-keys-and-wrapping)
4. [Records and proofs](#4-records-and-proofs)
5. [Storage and formats](#5-storage-and-formats)
6. [Processes and states](#6-processes-and-states)
7. [Terms that are easy to confuse](#7-terms-that-are-easy-to-confuse)
8. [Labels and IDs you may see](#8-labels-and-ids-you-may-see)
9. [Naming rules](#9-naming-rules)
10. [Keybase and ATProto terms you may see](#10-keybase-and-atproto-terms-you-may-see)
11. [Common acronyms](#11-common-acronyms)
12. [Where to go next](#12-where-to-go-next)
13. [Quick index](#13-quick-index)

## The model in one screen

```text
IDENTITY AND AUTHORITY
  DID ──> PDS URL
  TAK (offline) ──signs──> manifest, publisher delegations, anchors
  Publisher (online) ──signs──> Town entries, TownHead
  Principal devices ──sign──> Castle/Keep key-wrap envelopes

ZONES
  Town    public, plaintext, signed, hash-chained
  Castle  shared, encrypted: member device -> PUK -> Castle epoch -> DEK
  Keep    principal-only, encrypted: device/recovery -> Keep epoch -> DEK

STORAGE
  Public repo or Space: records + content-addressed blobs
  Local replica: records + blobs for offline access and backup
  Local anchor log: signed Town checkpoints, never a PDS record
```

The important shape is:

```text
Vault
├── Town zone   -> public repo (plaintext, signed)
├── Castle zone -> public repo (encrypted) or a Space (encrypted)
└── Keep zone   -> personal Space or public repo (encrypted) + local replica
```

A **zone** is a cryptographic trust boundary. A **repo**, **Space**, **PDS**, or
**local replica** is a storage location. Do not use them interchangeably.

## 1. Actors, authorities, and devices

| Term | Canonical meaning | Holds | Can | Cannot |
| --- | --- | --- | --- | --- |
| **Principal** | The person or entity that owns the vault. | Offline TAK, at least one device, and access to the recovery quorum. | Read/write Town, Castle, and Keep; grant and revoke; recover. | Be replaced by sharing a password; a person is not a key. |
| **Device** | One enrolled endpoint with its own XWing and P-256 keypairs. | Device private keys. | Unlock the member PUK; unlock the Keep epoch; sign key-wrap envelopes. | Act as the principal without a device key. A device is not a person. |
| **Castle member** | A person or entity with a member PUK at a generation. | Member PUK secret and their own devices. | Read/write Castle objects allowed to that PUK; receive mousehole grants. | Read Keep; sign the Town manifest. |
| **Counterparty / Guild** | An external person or group intended for selective sharing. | A future external PUK or per-object DEK grant. | Read only explicitly granted object(s), once external grants are implemented. | Read the whole Castle or Keep. Phase 3 grants target active Castle members only. |
| **Town Authority Key (TAK)** | Offline P-256 key that signs the Town trust root. | TAK private key, offline. | Sign the manifest, publisher delegations, and anchors; sign entries only when explicitly used as the writer. | Read Castle/Keep; act as the ATProto repo key. Routine publishing is delegated to a Publisher. |
| **Publisher** | Online P-256 key delegated by the TAK for `town.write`. | Publisher private key. | Sign Town entries and `TownHead`. | Sign a manifest; read Castle/Keep. |
| **Recovery share holder** | A person or offline location holding one Shamir share. | One share of `K_root`. | Contribute to the default 3-of-5 recovery quorum. | Read Keep without the other shares and the ciphertext. A holder is not automatically a Castle member. |
| **PDS** | Personal Data Server. Hosts an ATProto repo and blobs. | Repo records, blobs, and on a hosted PDS the ATProto `#atproto` repo signing key. | Read Town; withhold, reorder, delete, or serve stale data; sniff MIME. | Read Castle/Keep plaintext; hold usable keytog zone keys; act as the Town trust root; serve as a backup. |
| **Space Host** | Server hosting a permissioned Space repo. | Space records and blobs, plus the Space Authority's online `#atproto` key. | Enforce Space access; read the bytes it serves. | Read Castle/Keep plaintext when keytog encrypted them first. |
| **Space Authority** | DID that controls a Space. | Its `#atproto` key must be online in the Space Host. | Mint space credentials; control Space membership. | Provide confidentiality; replace encryption. |
| **Relay / AppView** | ATProto services that consume public repo data. | Public records and public blobs. | Mirror, index, and scrape Town. | Read encrypted Castle/Keep plaintext. |

### Identity and session terms

| Term | What it is | Mutable? | Do not confuse with |
| --- | --- | --- | --- |
| **DID** | Stable account identifier, e.g. `did:plc:...` or `did:web:...`. | No, but the DID document can be updated. | A handle, a PDS URL, or a `did:key` public key. |
| **Handle** | Human-readable name, e.g. `alice.example.com`. | Yes. | Identity. A reassigned handle points at a different account. |
| **PDS URL** | Service endpoint from the DID document. | Yes, with migration. | The DID or the handle. |
| **`did:key`** | A public key encoded as a DID, e.g. a TAK or Publisher key. | No. | A person's account DID. |
| **App password** | ATProto session credential for a specific app. | Rotatable. | The account password, a keytog key, or a device key. Read it from a protected file or stdin. |
| **OAuth session (`SessionV2`)** | ATProto OAuth 2.1 access/refresh session with optional RFC 9449 DPoP binding. | Tokens rotate and can expire; the session can transition to `Dead`. | An app password, a DPoP key, or a zone key. Never accepted in argv. |
| **`DpopKey`** | P-256 signing key used to mint ES256 DPoP proofs for one client and origin. | Rotatable with a new authorization. | A TAK, Publisher, or device signing key. |
| **`as_nonce` / `pds_nonce`** | Per-origin DPoP nonces supplied by the authorization server and the PDS. | Yes, on a `use_dpop_nonce` challenge. | Access tokens or refresh tokens. |

`did:plc` `rotationKeys` is an ordered priority list of 1–5 keys, **not** a
threshold multisig. Any one listed key can update the DID document. A
higher-priority key gets a 72-hour window to reverse a lower-priority update.
D6 says: after signup, remove the PDS key from `rotationKeys` and keep the
remaining keys offline.

## 2. Zones and containers

| Term | Definition | Not |
| --- | --- | --- |
| **Zone** | A cryptographic trust boundary with its own access rules and keys. | A folder, server, repo, or Space. |
| **Town** | The public zone. Plaintext records, signed and hash-chained. | A private place; a server; the whole vault. |
| **Castle** | The shared zone, also called **Ramparts**. Encrypted; member PUKs unwrap the Castle epoch key. | A Space. A Space is one place Castle records may live. |
| **Keep** | The principal-only zone, also called **Castle Keep**. Encrypted; device keys or recovery unwrap the Keep epoch key. | A Castle subfolder; a backup; a server. |
| **Guild / Scoped Grant** | Future selective sharing with an external counterparty. Phase 3 mousehole grants are restricted to active Castle members; external recipients are deferred. | A Space ACL. |
| **Vault** | The logical keytog container: one `vaultId`, one Town manifest, one Castle, one Keep. Phase 2 allows one Town per repository. | A directory, PDS, repo, or Space. It can span storage locations. |
| **`vaultId`** | A 16-byte stable identifier for one vault, bound into the AAD and pinned with the manifest. | The DID, repo, handle, or `objectId`. It survives DID/handle/PDS changes. |
| **Object** | One logical encrypted item: plaintext plus metadata, split into sealed chunks. | A record or a blob; one object may span many blobs. |
| **`objectId`** | A 16-byte per-object identity bound into the AAD. | The `rkey`, AT-URI, record CID, or vault ID. |
| **Record** | A JSON/CBOR value stored in a repo at a collection and rkey; the repo commit is signed. | A blob or a file; not every record has its own inline signature. |
| **`rkey`** | ATProto record key. Town uses zero-padded `seq`; Castle/Keep use random 26-character base32 keys. | Object identity; a CID; a creation timestamp. |
| **AT-URI** | `at://<repo-did>/<collection>/<rkey>`. | A web URL, a DID, or a CID. |
| **NSID / collection** | ATProto record type namespace, e.g. `dev.keytog.entry`. | A MIME type or a file extension. |
| **BlobRef** | Record reference to a blob: `ref`, `mimeType`, `size`. | The blob bytes; the local ciphertext; a CID alone. |
| **Repo** | ATProto signed record store: records in an MST plus signed commits. | A vault or a zone. |
| **Public repo** | The repo your DID points at, readable by anyone. | A Space. |
| **Space** | ATProto permissioned repo with its own authority, members, and credential. Access control only, not confidentiality. | A zone; a folder; encryption. |
| **Space repo** | The permissioned repo inside a Space. | A public repo. |
| **Local replica** | A local directory store (`LocalReplicaAdapter`) for offline access and backup. | Not PDS-importable; not a full backup by itself. |

### Tognazzini mapping

| Ask Tog boundary (1999) | keytog term | Current shape |
| --- | --- | --- |
| Beyond the Town Wall (outside world) | **Town** | Fully public, not "sharply limited". |
| The Town Wall (business / trusted outsiders) | **Guild / Scoped Grant** | Future external mousehole or scoped sub-zone; external grants are not in Phase 3. |
| The Ramparts (family / close friends) | **Castle** | Shared member zone. |
| The Castle Keep (owner alone) | **Keep** | Principal-only zone. |

## 3. Keys and wrapping

Town records and `tck-frame/v1` are implemented. Castle and Keep keys,
envelopes, items, grants, recovery, and the encrypted index are implemented.
Phase 6 adds the `pk_recovery` re-split with `supersededPkRecovery`, the S3 R-2
replica, and the Space compatibility default. All three are implemented in the
current tree; their live-profile gaps are tracked in issues #101, #103, #104,
and #107.

### Key hierarchy

```text
TOWN
  TAK (offline) ──signs──> manifest, delegations, anchors
  Publisher (online) ──signs──> entries, TownHead

CASTLE
  member device key ──unlocks──> PUK_m,g
  PUK_m,g ──unlocks──> K_castle_e
  K_castle_e ──opens signed castleEpochLink──> K_castle_{e-1} ──…──> K_castle_1
  K_castle_e ──wraps──> object DEK
  object DEK ──seals──> 1 MiB chunks
  mousehole: object DEK ──wrapped to one active member PUK──> grant record

KEEP
  principal device key ──unlocks──> K_keep_e
  recovery: 3-of-5 shares ──> K_root ──derives──> sk_recovery ──unlocks──> K_keep_e
                                    └──derives──> pk_recovery (public check)
  K_keep_e ──wraps──> object DEK
  object DEK ──seals──> 1 MiB chunks

R2: there is no arrow from any Castle key to any Keep key.
```

### Key terms

| Term | Type and scope | What it does | Where it lives | Do not confuse with |
| --- | --- | --- | --- | --- |
| **`K_root` / RootSeed** | Random 256-bit seed, per vault. | Derives the recovery keypair; is split into Shamir shares. | Never stored on a device or the PDS; shares are offline. | A password, a share, or a zone key. |
| **TAK** | P-256 low-S signing keypair, per vault, offline. | Signs manifest, Publisher delegations, and anchors. | Offline; public key pinned in `TownTrustPin`. | The ATProto `#atproto` repo key; a Publisher; a zone key. |
| **Publisher** | P-256 low-S signing keypair, online, delegated. | Signs entries and `TownHead` under `town.write`. | Online signer; public key in a TAK-signed delegation. | The TAK; a principal device; a Castle member. |
| **Device key** | XWing keypair for HPKE + P-256 signing keypair, per device. | Unlocks the member PUK and/or Keep epoch; signs key-wrap envelopes. | On the device. | A PUK; a person; a member identity. |
| **PUK / Per-User Key** | XWing keypair, per Castle member generation `g`. | Unlocks the current `K_castle_e`; receives member-specific mousehole grants. | Secret wrapped to each active member device. | A device key, a password, a Castle epoch key, or a signing key. |
| **PUK chain** | The previous PUK secret wrapped under the current PUK secret. | Lets a current PUK open envelopes addressed to older PUK generations. | With the member's PUK material. | A Castle epoch chain; a blockchain; a hash chain. |
| **`K_castle_e` / Castle epoch key** | Random 256-bit symmetric key, per Castle epoch `e`. | Wraps whole-Castle object DEKs; is wrapped to member PUKs in `cenvelope` records; opens the signed link to the previous epoch key. | Ciphertext in `cenvelope` and `castleEpochLink` records. | A PUK; a per-object DEK; a Keep epoch key. |
| **`castleEpochLink`** | Signed record wrapping `K_castle_{e-1}` under `K_castle_e`. | Lets current members and new members read earlier whole-Castle objects. | Castle records. | A `pukRotation`; it never derives a future epoch key. |
| **`K_keep_e` / Keep epoch key** | Random 256-bit symmetric key, per Keep epoch `e`. | Wraps object DEKs; is wrapped to principal devices and `pk_recovery` in `kenvelope` records. | Ciphertext in `kenvelope` records. | A Castle epoch key; a recovery share; a device key. |
| **DEK / ObjectDek** | Random 256-bit symmetric key, per object. | Seals all chunks of one object. | Inline in the item record (whole-Castle) or in a `grant` record (mousehole). | An epoch key; a PUK; a file. |
| **`wrappedDek`** | Ciphertext of a DEK under an epoch key or PUK. | Lets an authorized holder recover the DEK. | Inline in a `citem`/`kitem`, or in a `grant` record. | The DEK itself; a signature. |
| **`pk_recovery` / `sk_recovery`** | XWing recovery keypair derived from `K_root`. | `sk_recovery` unwraps Keep epoch envelopes; `pk_recovery` is public and checks recovery. | `pk_recovery` in the Keep manifest; `sk_recovery` zeroized after use. | A share; a TAK; a device key. |
| **`supersededPkRecovery`** | Optional history array on `keepHead`: `SupersededRecoveryKey { pk_recovery, supersededAtSeq, supersededAtEpoch }`. | Records old recovery public keys after a re-split so clients can audit the transition and reject key reuse. | Phase 6 `keepHead`; omitted when empty so Phase 4 vectors stay byte-identical. | The current `pk_recovery`; a share; a recovery envelope. |
| **Recovery share** | 44-byte Shamir share of `K_root`. | Contributes to reconstructing `K_root`. | Offline media or paper, held by the quorum. | A backup code, a password, or the Keep epoch key. |
| **Share set** | All shares from one split, identified by a random 4-byte set ID. | Prevents mixing shares from different splits. | With the shares. | A single share; a vault. |
| **KeyEnvelope** | Raw HPKE ciphertext of a key to a recipient public key. | Carries a wrapped PUK or epoch key. | Inside `cenvelope`/`kenvelope` records. | A signed record; an item. |
| **`cenvelope`** | Castle record wrapping `K_castle_e` to one member PUK. | Grants Castle epoch access to one member. | Castle records. | A `grant` (per-object). |
| **`kenvelope`** | Keep record wrapping `K_keep_e` to one device key or `pk_recovery`. | Grants Keep epoch access to one device or the recovery quorum. | Keep records. | A `cenvelope`. |
| **`grant`** | Phase 3 Castle record wrapping one object DEK to an active Castle member PUK. | Implements a member-specific mousehole. | Castle records. | An external counterparty grant, a whole-Castle wrap, or a Space ACL. |

**PUK is per member, not per device.** Adding a device wraps the same member PUK
to the new device. **TAK is not an admin password.** It is an offline signing
key with a narrow job.

## 4. Records and proofs

| Term | What it is | Signed by | Not |
| --- | --- | --- | --- |
| **Manifest** (`dev.keytog.manifest`) | Town trust root: `vaultId`, TAK key, publisher delegations, `manifestSeq`. | TAK. | A list of private objects; the head; an anchor. |
| **Entry** (`dev.keytog.entry`) | One public Town item: `seq`, `prev`, `rkey`, payload, signatures. | TAK or delegated Publisher. | A Castle item; a blob; a file. |
| **`TownHead`** (`dev.keytog.townHead`) | Pointer to the latest entry plus manifest CID/sequence. Singleton `rkey=self`. | Publisher. | The manifest; the full history; an anchor. |
| **PublisherDelegation** | TAK-signed authorization for a Publisher key, scope `town.write`, validity interval, optional `revokedAt`. | TAK. | A Space credential; a capability token; a permanent appointment. |
| **TownAnchor** | TAK-signed local checkpoint of manifest and entry head. | TAK. | A PDS record; an external witness; a backup. |
| **`castleEpochLink`** | One backward Castle epoch-key link; the current head supplies the terminal epoch. | Principal device. | A membership change; a `cenvelope`; a forward key derivation. |
| **InlineSignature** | `key`, `issuedAt`, content CID, 64-byte P-256 signature. | The named key. | A certificate; an account DID. |
| **`citem` / `kitem`** | Castle/Keep encrypted item record with a random `rkey`: `blobs[]` (1-64 one-MiB chunks), `objectId`, creation `epoch`, `wrappedDek`, sender device, `senderHeadSeq`, and signatures. A Castle `citem` is whole-Castle or a mousehole (`wrappedDek = null`); a Keep `kitem` has no grants and carries its `KBP1` header inside ciphertext. | The item's authorized writer: an active Castle member device for `citem`; an active Keep device for `kitem`. | A plaintext record; a blob; a PDS commit; a `grant`, which carries the mousehole DEK. |
| **CID** | Content identifier. A record CID hashes DAG-CBOR; a blob CID hashes raw bytes. | Nobody; it is a hash. | A signature; an rkey; an identity. |
| **Content CID** | CID over a record plus signature metadata, used by `badge.blue`. | The signer signs it. | The same as the ATProto Record CID. |
| **`badge.blue`** | ATProto attestation format for CID-first ECDSA signatures. | TAK and Publisher for Town records. | A certificate authority; a DID method; a device envelope signature. |
| **Low-S** | Canonical ECDSA signature form; non-low-S is rejected. | The signer. | A separate key or algorithm. |

### Town record fields

| Field | Meaning |
| --- | --- |
| `vaultId` | The vault binding; must match the trust pin and every record. |
| `manifestSeq` | Manifest revision number; increments on each TAK-signed manifest update. |
| `seq` / `entrySeq` | Town entry order; starts at 1 and increments by 1. |
| `prev` | The previous entry's ATProto Record CID; `null` at genesis. |
| `rkey` | The record key; Town uses a zero-padded `seq` such as `000000000042`. |
| `payload` | The public Town object; no nested ATProto blob objects in Phase 2. |
| `createdAt` | Public Town timestamp; private zones do not use it. |
| `signatures[]` | Inline `badge.blue` attestations over the content CID. |
| `manifestCid` / `manifestSeq` | The manifest version a `TownHead` is bound to. |
| `entryHead` / `entrySeq` | The latest entry CID and sequence in a `TownHead` or anchor. |
| `anchoredAt` | Local anchor timestamp; not a trusted external time. |

### What signs what

| Signer | Signs | Does not sign |
| --- | --- | --- |
| TAK | Manifest, publisher delegations, TownAnchor. | Routine entries, heads, Castle/Keep objects. |
| Publisher | TownEntry, TownHead. | Manifest, delegations, anchors. |
| Device | Key-wrap envelopes (Phase 3 sender authentication). | The TAK manifest; another member's PUK. |
| PDS `#atproto` repo key | ATProto repo commits, when hosted by the PDS. | TAK manifest, Publisher delegation, anchors. |

`badge.blue` signs a **content CID** computed from the record and the signer's
metadata. That is not the same value as the ATProto **Record CID** used in
`prev`, `TownHead`, and anchors. The verifier checks both.

## 5. Storage and formats

| Term | Definition | Important detail |
| --- | --- | --- |
| **PDS** | Personal Data Server: repo + blob storage. | Untrusted. Town is plaintext. It holds no usable keytog zone keys. |
| **Repo** | Signed ATProto record store. | Records and MST nodes; a CAR export does not contain blobs. |
| **MST** | Merkle Search Tree. | The repo's key/value structure; not a keytog key tree. |
| **CAR** | Content Addressable aRchive. | Repo export: records, MST, signed commit. No binary blobs. |
| **Blob** | Content-addressed bytes, uploaded separately. | Referenced by `blobs[]`; unreferenced blobs may be garbage-collected. |
| **Space** | Permissioned repo plus credential checks. | Access control, not encryption. Public sync endpoints may exclude space-only blobs on compliant hosts. |
| **Space credential** | Short-lived JWT minted by a Space Authority. | Used with `com.atproto.space.getBlob` / Space XRPC; not a keytog key. |
| **`tck-frame/v1`** | keytog's sealed-chunk format. | One blob = exactly 1 MiB = 24-byte nonce + 1,048,536-byte ciphertext + 16-byte tag. |
| **Chunk** | One sealed 1 MiB blob. | Chunk 0 carries a 24-byte encrypted header; later chunks carry payload. |
| **AAD** | Additional Authenticated Data. | 90-byte binary context: magic, `vaultId`, zone, epoch, `objectId`, chunk index, padded count, dummy flag, nonce. |
| **Bucket padding** | Pad the true chunk count to a power of two. | Buckets `[1, 2, 4, 8, 16, 32, 64]`; the host sees the bucket, not the exact count. |
| **Dummy chunk** | A padding chunk encrypted under the same DEK. | Marked in AAD; indistinguishable on the wire. |
| **MIME gate** | Upload-time `file-type` defense. | If the PDS returns a non-generic MIME, re-seal with a fresh nonce; max 3 attempts. |
| **LocalRecordArchiveV1** | Local record archive rooted at `dev.keytog.localReplicaIndex`. | Not a PDS `getRepo` CAR; not PDS-importable. |
| **Backup** | A verified copy of records, blobs, keys, shares, and anchor, sufficient to restore and decrypt. | The PDS is not a backup; a records-only CAR is incomplete. |
| **`StorageAdapter`** | Seam over PDS, Space, local, memory, hostile adapters. | `MemoryAdapter` and `HostilePdsAdapter` are test tools, not production stores. |
| **S3 replica (R-2)** | `S3ReplicaAdapter` over `reqwest` + AWS SigV4. Stores `replica.json`, `journal.json`, `records/`, and `blobs/` under one bucket prefix. | Implemented Phase 6. Conditional writes: `If-None-Match: "*"` on `journal.json` and `create_record`; `If-Match: "<etag>"` on `replica.json` and `put_record`. `open()` rolls back a surviving journal before serving. The contract is single-writer per prefix; the open-versus-writer lease gap is issue #107. |
| **S3 journal** | `journal.json` with `version`, `baseRevision`, and an operations list. | The crash-recovery record for an in-flight batch. It is not a backup manifest or a zone record. |

### What the host can read

| Location | Town | Castle | Keep |
| --- | --- | --- | --- |
| Public repo | Plaintext records and blobs | Ciphertext + metadata | Ciphertext + metadata |
| Space repo | Not the usual place | Ciphertext + metadata | Ciphertext + metadata |
| PDS / Space host | Reads Town | Cannot decrypt | Cannot decrypt |
| S3 object store (R-2) | Plaintext records and blobs if replicated | Ciphertext + metadata | Ciphertext + metadata |
| Relay / AppView | Reads Town | Cannot decrypt | Cannot decrypt |

## 6. Processes and states

| Process | What happens | Common confusion |
| --- | --- | --- |
| **Enrollment** | Establish the DID, PDS, `vaultId`, TAK pin, and first device. | "Login" is not enrollment; the pin must not come from the PDS. |
| **Device enrollment** | Generate a device key; wrap the member PUK or Keep epoch to it; sign the envelope. | Adding a device is not the same as adding a member. |
| **Member invite** | Create a PUK generation; wrap current `K_castle_e` to it; record membership. The member can follow epoch links to earlier whole-Castle keys. | A Castle member is not a Keep device. |
| **Whole-Castle write** | Seal chunks with a DEK; wrap the DEK under `K_castle_e`; write the item. | One wrap covers all members; this is the default O(1) path. |
| **Mousehole grant** | Wrap one object DEK to a selected active Castle member PUK; write a grant record. External counterparties are deferred. | Not a new zone; not a Space ACL. |
| **Castle revoke** | Rotate `K_castle_e`; wrap the prior epoch key under the new key; send the new key to remaining members; leave old objects. | Forward-only: removed holders keep old keys; epoch links only go backward. |
| **Keep rotate** | Generate a new `K_keep_e`; wrap it to active devices and `pk_recovery`; chain old epochs. | Does not revoke a leaked recovery share. |
| **`pk_recovery` re-split** | Active device generates a fresh `RootSeed` and `K_keep_{e+1}`; new shares; new recovery envelope; old recovery envelopes deleted; old key appended to `supersededPkRecovery`. Requires the typed phrase `resplit keep recovery`; old shares are not read. | Implemented Phase 6. Not the same as `keep rotate`; rotating alone does not change shares or `pk_recovery`. Forward-only for epochs `>= e + 1`. |
| **Recovery** | Combine exactly `k` shares; derive `K_root`; check `pk_recovery`; unwrap Keep epochs. | Shares are not passwords; more than `k` shares is an error in the current API. |
| **Crypto-shredding** | Destroy `K_root`, shares, and/or epoch keys. | Irreversible. Not the same as deleting a record. |
| **Anchoring** | TAK-sign a checkpoint of manifest + entry head; append locally. | Local only; not an external witness. |
| **Backup / restore** | Copy records, blobs, keys, shares, and anchor; verify CIDs and decrypt samples. | A records-only CAR is incomplete. |
| **Migration** | Move storage to a new PDS while preserving the DID and signatures. | `badge.blue` binds the repository DID; re-registration under a new DID is out of scope. |
| **OAuth/DPoP session** | Exchange or refresh an OAuth 2.1 token; send `Authorization: DPoP` with an ES256 proof; retry a `use_dpop_nonce` challenge once. | Implemented in Phase 5 (`SessionV2`). Not an app password and never an automatic downgrade. |
| **S3 replica sync** | Copy records and blobs to an S3-compatible bucket; commit through `journal.json` and ETag compare-and-swap. | Implemented Phase 6 R-2. Not a backup generation and not a zone. A full-vault sync can hit the batch cap (#104); the contract is single-writer per prefix (#107). |
| **Space placement default** | `space_compat_for` returns `Supported`, `StaleMatrix`, or `UnsupportedHost`; `vault init` selects Space on `Supported`, fails closed on `StaleMatrix`, and falls back to public with a doctor-visible reason on `UnsupportedHost`. | Implemented Phase 6. The host allowlist and live Public Beta matrix remain issue #101. |

### States and flags

| Term | Meaning |
| --- | --- |
| **Sealed / opened** | A `tck-frame/v1` object is encrypted / successfully decrypted and authenticated. |
| **Published / temporary** | A blob or record is referenced by a repo / still in temporary upload storage. |
| **Active / expired / revoked delegation** | Current time is inside the interval / outside it / at or after `revokedAt`. Historical signatures remain valid if issued inside the window. |
| **Current / old epoch** | The epoch used for new wraps / an earlier epoch still needed for old objects. |
| **`ActiveBearer` / `ActiveDpop` / `Dead`** | App-password session / OAuth 2.1 + DPoP session / a session whose refresh failed or whose token was rejected. `Dead` never silently downgrades. |
| **Superseded recovery key** | An old `pk_recovery` recorded in `keepHead.supersededPkRecovery` after a re-split. It is audit history, not the current recovery key. |
| **S3 journaled / committed** | `journal.json` exists for an in-flight batch / the batch updated `replica.json` and deleted the journal. `open()` rolls a journaled batch back before serving. |
| **Verified** | Signatures, hashes, sequence, `rkey`, and manifest/head bindings check out. |
| **Anchored** | A local TAK-signed checkpoint matched the chain. |
| **`rollback_checked`** | True only when an anchor was supplied and matched; not a global freshness proof. |
| **Referenced / unreferenced blob** | A record points at it / it may be garbage-collected. |
| **Shredded** | Key material destroyed; data encrypted solely under those keys is permanently unrecoverable. |
| **Pinned** | Expected identity taken from enrollment or configuration, not from the PDS. |

### Lifecycle entries (Phase 5/6)

**OAuth/DPoP session (`SessionV2`, `SM-33`)**

| State | Entered by | Legal next states |
| --- | --- | --- |
| `ActiveBearer` | App-password `createSession`/`refreshSession`. | `Dead` on a failed refresh or rejected token; no automatic switch to DPoP. |
| `ActiveDpop` | OAuth 2.1 exchange with a `DpopKey` and a `space:` plus standalone `blob:` scope set. | `ActiveDpop` on a valid refresh or a `use_dpop_nonce` challenge (one retry, update the origin nonce); `Dead` on a `400`/`401`/`403` refresh failure. `429`/`5xx` keeps it active. |
| `Dead` | Refresh failure, invalid token, or policy rejection. | Terminal for that session; a new authorization is required. |

The commit point is the token-endpoint response: a refresh increments
`server_generation`, and a nonce challenge updates `as_nonce` or `pds_nonce`
only for that origin. There is no downgrade from `ActiveDpop` to Bearer or app
password.

**`pk_recovery` re-split (`SM-35`, Phase 6)**

| State | Entered by | Legal next states |
| --- | --- | --- |
| Current recovery key | Genesis or a committed re-split. | Re-split plan under an active device holding `K_keep_e`. |
| Resplit pending | `plan_resplit` builds new shares, `K_keep_{e+1}`, a `keepEpochLink`, device/recovery envelopes, and a successor head. | Abort leaves the old head current; commit applies the head-pinned CAS batch. |
| Superseded | `KeepRepository::resplit_recovery` commits the batch and checkpoints the head. | Current recovery key is now `new_pk_recovery`; the old key is in `supersededPkRecovery`. |

A re-split always increments the head sequence and the Keep epoch by one. It
does not change the device set. It never uses the old `RootSeed`. Epochs below
the new one remain forward-only history.

**S3 replica (`SM-34`, Phase 6)**

| State | Entered by | Legal next states |
| --- | --- | --- |
| No replica | No `replica.json`. | Create it with `If-None-Match: "*"` and validate `formatVersion`, `vaultId`, and `repositoryDid`. |
| Journaled | `journal.json` written with `If-None-Match: "*"`. | Apply record `PUT`/`DELETE`s, commit `replica.json` with `If-Match`, then delete the journal. A surviving journal at `open()` is rolled back before serving. |
| Committed | `replica.json` revision advanced and journal deleted. | Next batch, read, or sync. A `412` precondition failure is `StorageError::Conflict`. |

The single-writer rule is enforced by conditional writes, not by a distributed
lock. A concurrent writer gets a conflict; it must re-read and retry at the
application layer. A separate process that opens while a writer is mid-batch
cannot distinguish a live journal from a crashed one; the lease/fencing gap is
issue #107.

## 7. Terms that are easy to confuse

| Pair | The distinction |
| --- | --- |
| **PUK vs device key** | PUK is per member generation; a device key is per device. Devices unlock the PUK; the PUK does not replace a device. |
| **TAK vs Publisher** | TAK is offline and signs the manifest/delegations/anchors. Publisher is online and signs entries/head. |
| **TAK vs ATProto `#atproto` repo key** | TAK is keytog's Town authority. The `#atproto` key signs repo commits and may be held by a hosted PDS. |
| **Castle epoch key vs Keep epoch key** | Different zones, different key chains. No Castle key wraps a Keep key (R2). |
| **DEK vs epoch key** | DEK is per object; epoch key wraps DEKs for a zone generation. |
| **`wrappedDek` vs DEK** | `wrappedDek` is ciphertext of a DEK; the DEK is the usable key. |
| **Envelope vs item** | An envelope carries a wrapped zone/member key. An item carries object content references and a wrapped DEK. |
| **Manifest vs `TownHead` vs anchor** | Manifest is the authority/delegation record; head is the latest entry pointer; anchor is a local checkpoint. |
| **Pin vs anchor** | Pin is expected identity from enrollment (DID, `vaultId`, TAK). Anchor is a signed checkpoint of chain state. Pin bootstraps trust; anchor checks freshness. |
| **Record CID vs content CID vs blob CID** | Record CID hashes the record; content CID is the signed projection; blob CID hashes raw bytes. |
| **`vaultId` vs `objectId` vs `rkey` vs AT-URI** | Vault is the whole context; object is one encrypted item; rkey is a record locator; AT-URI is repo + collection + rkey. |
| **Vault vs repo vs zone vs Space** | Vault is logical; repo/Space is storage; zone is a key boundary. |
| **Space vs Castle** | Space is an access-controlled repo. Castle is a key boundary that may be stored in a Space. |
| **PDS vs Space** | PDS is a server. Space is a permissioned repo. One PDS can host a public repo and one or more Space repos. |
| **Recovery share vs recovery key** | A share is one piece of `K_root`; the recovery keypair is derived from the reconstructed root. |
| **Revoke vs rotate vs delete vs crypto-shred** | Revoke stops future access; rotate changes a key; delete removes a record or blob; crypto-shred destroys key material. |
| **Re-split vs Keep rotate** | Rotate changes `K_keep_e` but keeps the same `RootSeed`/shares/`pk_recovery`. Re-split changes all three and is the only response to a compromised share set. |
| **Superseded `pk_recovery` vs current `pk_recovery`** | The current key is in `keepHead.pkRecovery`; superseded keys are audit history and must not be used for new wraps. |
| **OAuth/DPoP session vs app password** | OAuth uses opaque access/refresh tokens and a DPoP proof; an app password uses a Bearer session. There is no automatic downgrade from DPoP. |
| **S3 replica vs backup** | A replica is a live convergence target with a journal and ETag CAS. A backup is an immutable generation with a manifest and restore evidence. |
| **R1/R2 vs R-1/R-2/R-3** | R1/R2 are Tognazzini design requirements. R-1/R-2/R-3 are replica tiers (primary PDS, second store, principal mirror). |
| **A1–A4 vs D1–D10** | A1–A4 are adversary classes. D1–D10 are principal decisions in `CONTEXT.md`. |
| **`did:plc` vs `did:key` vs handle** | Account identity vs public key identity vs mutable human name. |
| **CAR vs `LocalRecordArchiveV1`** | PDS repo export vs keytog local record archive. Neither contains blobs; they are not interchangeable. |
| **MIME type vs record type/NSID** | Blob media label vs ATProto record schema name. |
| **`tck-frame/v1` vs ATProto record** | Encrypted chunk format vs the signed index record that points at the chunks. |
| **`seq` vs `epoch` vs `rev` vs TID** | Entry order vs zone key generation vs ATProto commit revision vs timestamp identifier. |
| **Verified vs anchored vs trusted** | Signature/chain check vs local checkpoint match vs out-of-band identity pin. |
| **"Private" in prose vs Space/Keep** | Keep is principal-only encrypted. A Space is access control, not confidentiality. Do not use "private" for a Space. |

## 8. Labels and IDs you may see

| Label family | Meaning |
| --- | --- |
| **A1–A4** | Adversary classes: passive scraper; curious PDS; hostile PDS; future quantum adversary. |
| **R1 / R2** | Tognazzini requirements: adjustable porosity; the Keep assumes one leak and must stay independent. |
| **R-1 / R-2 / R-3** | Replica tiers: primary PDS; second PDS or object store; principal's local mirror. |
| **D1–D10** | Principal decisions in `CONTEXT.md`. D2 is the placeholder `dev.keytog.*` NSID; D6 is PDS rotation-key removal. |
| **P1–P6** | Metadata rules in the SPEC (fixed 1 MiB chunks, hidden length, bucket padding, generic MIME, padded size, per-object padding). |
| **B1–B5** | Blob lifecycle rules in the SPEC: upload then reference, 1 MiB chunks, quotas, delete semantics, CID verification. |
| **Phase 0–6** | KAT harness; container; storage + Town; Castle; Keep; backup, Spaces, and CLI; Phase 6 harness, S3, re-split, and usability (implemented 2026-11-26). Live-profile gaps are tracked in issues #101–#107. |

## 9. Naming rules

Use these in docs, CLI help, errors, and UI:

- **Town / Castle / Keep** for zones. Capitalize them as proper names.
- **PDS**, **Space**, **Space Host**, **Space Authority** for storage roles.
- **Vault** for the logical container; never "folder" or "account".
- **Principal** for the owner; **member** for a Castle participant; **device**
  for a key-bearing endpoint; **counterparty** for a selective external grant.
- **TAK**, **Publisher**, **device key**, **PUK**, **Castle epoch key**,
  **Keep epoch key**, **object DEK**, **recovery share** for keys.
- **Manifest**, **entry**, **`TownHead`**, **anchor**, **delegation** for Town
  records.
- **Envelope**, **grant**, **item** for Castle/Keep key/object records.
- **Sealed** for `tck-frame/v1` ciphertext; **encrypted** for the broader claim.
- **Verified**, **anchored**, **pinned** as defined above.
- **Revoke future access**; never just "revoke" when old objects may stay
  readable.
- **Crypto-shred** only for destroying key material. Use **delete** for records
  and blobs.
- **Access control, not confidentiality** for Spaces.
- **Local checkpoint, not an external witness** for the anchor.
- **No usable zone keys** for the PDS, not "no keys". A hosted PDS may hold the
  ATProto repo key.

## 10. Keybase and ATProto terms you may see

| Term | In keytog |
| --- | --- |
| **PUK** | Adopted: member per-user key. |
| **PTK** | Keybase Per-Team Key; keytog uses the Castle epoch key instead. |
| **Box Auditor** | Adopted as the Castle Box/Epoch Auditor (Phase 3). |
| **P3SKB** | Legacy Keybase private-key block; not used. |
| **LKS** | Keybase Local Key Security server-side XOR mask; not copied. |
| **KBFS** | Keybase filesystem; design inspiration, not a dependency. |
| **Saltpack** | Deferred; `tck-frame/v1` is the container. |
| **PDS** | ATProto Personal Data Server; untrusted storage. |
| **Repo / MST / CAR** | ATProto record store, tree, and export format. |
| **XRPC** | ATProto HTTP RPC. |
| **TID** | Timestamp identifier; Town uses zero-padded `seq`; Castle/Keep use random rkeys. |
| **`rev`** | ATProto commit revision; visible timing leak. |
| **Firehose** | ATProto event stream; exposes commit `rev` and time. |
| **DAG-CBOR / DRISL** | Data encoding used for content CIDs. |
| **Low-S** | Canonical ECDSA signature form required by ATProto. |

## 11. Common acronyms

| Acronym | Expansion |
| --- | --- |
| **AEAD** | Authenticated Encryption with Associated Data. |
| **AAD** | Additional Authenticated Data. |
| **CAR** | Content Addressable aRchive. |
| **CID** | Content Identifier. |
| **CSPRNG** | Cryptographically Secure Pseudorandom Number Generator. |
| **DEK** | Data Encryption Key. |
| **DID** | Decentralized Identifier. |
| **HPKE** | Hybrid Public Key Encryption (RFC 9180). |
| **KAT** | Known-Answer Test. |
| **KEM** | Key Encapsulation Mechanism. |
| **MIME** | Multipurpose Internet Mail Extensions; here, the blob media label. |
| **MST** | Merkle Search Tree. |
| **NSID** | Namespace Identifier (ATProto record schema name). |
| **PDS** | Personal Data Server. |
| **PUK** | Per-User Key. |
| **TAK** | Town Authority Key. |
| **TID** | Timestamp Identifier. |
| **XRPC** | ATProto HTTP RPC. |

## 12. Where to go next

- **Zones and diagrams:** `docs/index.html`, `docs/zones.html`.
- **Zone reference:** `docs/reference/town.md`, `docs/reference/castle.md`,
  `docs/reference/keep.md`.
- **Leak assumptions and production posture:** `docs/posture/leaks.md`,
  `docs/posture/production-readiness.md`.
- **Incident runbooks:** `docs/runbooks/`.
- **ATProto storage and Spaces:** `docs/atproto.html`.
- **Encryption and chunk layout:** `docs/encryption.html`.
- **Permissions and key paths:** `docs/permissions.html`.
- **User mistakes and guardrails:** `plans/USER-MISTAKES.md`.
- **Threat model and limitations:** `SECURITY.md`.
- **Architecture and corrected key hierarchy:** `plans/archive/RESEARCH-atproto-keybase.md`.
- **Original requirements and glossary:** `plans/archive/SPEC-atproto-town-castle-keep-v0.1.md`.
- **Settled decisions:** `CONTEXT.md`.

## 13. Quick index

| If you see... | Read |
| --- | --- |
| PUK, device key, PUK chain | Section 3 |
| TAK, Publisher, delegation | Sections 1 and 4 |
| Castle epoch, Keep epoch, DEK, wrappedDek | Section 3 |
| Manifest, entry, `TownHead`, anchor | Section 4 |
| Space, repo, CAR, blob, `tck-frame/v1` | Section 5 |
| OAuth, DPoP, `SessionV2`, `as_nonce`, `pds_nonce` | Sections 1, 6 |
| re-split, `supersededPkRecovery`, `pk_recovery` | Sections 3, 6 |
| S3 replica, `journal.json`, ETag CAS, R-2 | Sections 5, 6 |
| revoke, rotate, crypto-shred, recover | Section 6 |
| a term that sounds like another term | Section 7 |
| A1, R1, R-2, D6, P4, B1 | Section 8 |
