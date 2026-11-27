# Backup Keys Research (`6.B5`)

**Status:** Research complete 2026-11-26. Recommendation recorded below; no
backup-key code change is made in Phase 6.
**Scope:** How a `keytog` principal should keep the key material needed to
recover a vault when devices are lost, while preserving the Town / Castle /
Keep threat model in `CONTEXT.md` and `SECURITY.md`.
**Non-goal:** Choosing or inventing a new key-derivation function (KDF). No new
KDF is decided here.

## 1. What has to survive

A usable recovery must reconstruct enough of the following. The first group is
not recoverable from ATProto records alone; the second group is.

| Material | Where it lives | Consequence of loss |
| --- | --- | --- |
| `RootSeed` / `pk_recovery` (XWing `MLKEM768-X25519`) | 3-of-5 Shamir shares plus a recovery `kenvelope` in the Keep | Without `k` shares, historical and future Keep epochs cannot be opened; the recovery envelope alone is not a quorum. |
| Signer file: TAK P-256, Publisher P-256, principal device signing P-256, device wrap XWing, Castle/Keep principal IDs | Owner-only `keytog.signer.json` | Losing the TAK blocks Castle/Keep authority operations in place; losing the principal device key stops that device's writes. The TAK cannot be rotated within the same `vaultId`; the documented path is vault supersession to `vaultId'`. |
| Recovery share set | Owner-only files or offline media, one per holder | Fewer than `k` usable shares stop direct Keep recovery. `keep resplit` from an active device holding `K_keep_e` is the lost-share path. |
| `vault.json` pins and local replica/checkpoints | Owner-only vault plus replica directory | Pins and checkpoints are needed for rollback-checked restore; the replica alone does not recreate the pins. |
| Town/Castle/Keep records and ciphertext blobs | Public repo, Space, local replica, backup generation, S3-compatible R-2 | Records are reproducible from a verified backup; they do not contain the plaintext keys. |

Space credentials (`Atproto-Space-Credential`) and OAuth tokens are short-lived
session material, not backup material. The `#atproto_kem` key is a DID-document
identity key; it is not the `pk_recovery` key and does not replace shares.

## 2. Common comparison matrix

| Axis | Shamir 3-of-5 on offline media / non-Castle trustees | Encrypted containers (`age`, passphrase, hardware-wrapped) | Hardware-backed keys (TPM 2.0 / Secure Enclave / YubiKey) | Network-synced vaults |
| --- | --- | --- | --- | --- |
| **Key material** | 44-byte v1 share per holder, derived from `RootSeed`; no single holder has the seed. | One ciphertext archive holding the signer file, shares, pins, and checkpoints; content key derived from a passphrase or wrapped by a hardware key. | Non-exportable P-256 (or platform) private key inside the TPM, Secure Enclave, or YubiKey PIV/OpenPGP slot; keytog data is wrapped to that key or the key signs an unlock assertion. | Vendor-managed vault synchronizes encrypted items and, in most designs, device-held keys; server stores ciphertext or opaque blobs. |
| **Quorum** | Explicit `k`-of-`n` (3-of-5 by default); any `k` shares reconstruct. | Single secret (passphrase or hardware key) unless the archive is itself split; no built-in threshold. | Usually one hardware device per holder; threshold requires combining hardware signatures or wrapping shares under separate hardware keys. | Vendor account recovery, often 1-of-1 plus email/2FA or a vendor-held recovery key; threshold is rare. |
| **Holder set** | Five independent people or offline media locations; deliberately not all Castle members, so a Castle compromise or membership change does not equal recovery loss. | The principal plus anyone given the passphrase/container; hardware variants bind to specific machines or tokens. | Device owner(s) with the physical token or platform; a YubiKey can be carried, a TPM/Secure Enclave is tied to one machine. | The vendor account and every signed-in device; the provider is an additional trusted party. |
| **Loss modes** | Fewer than `k` shares; lost media; holder death or unavailability; transcription errors (CRC detects, does not correct). | Forgotten passphrase (irrecoverable without a second copy); destroyed hardware token; lost container; corrupted archive. | Lost/stolen token, dead TPM or logic board, OS reset that clears the Secure Enclave, revoked PIV certificate, lost PIN. | Account lockout, provider shutdown or policy change, billing lapse, sync deletion propagating to all devices, lost 2FA. |
| **Compromise modes** | `k` shares stolen or coerced; a holder photographs a share; shares stored together defeat independence; a compromised device that can reconstruct. | Passphrase phishing/keylogging; passphrase reuse; container copied and attacked offline; weak passphrase KDF parameters; hardware unlock while the host is compromised. | Malicious code using the unlocked key; PIN/touch bypass; firmware or supply-chain compromise; token theft with PIN; TPM PCR policy too permissive. | Provider breach, malicious insider, account takeover, subpoena, sync client compromise, metadata leakage, vendor-side key escrow. |
| **UX cost** | High at setup (five holders, offline media, labels, verification); low at recovery if holders are reachable; requires periodic share audits and a re-split path. | Low to medium: one archive and one passphrase; passphrase strength and separate storage matter; hardware variants add enrollment and machine binding. | Medium to high: enrollment, PIN/touch, platform-specific support, no export, re-enrollment after device loss; poor fit for cross-platform recovery alone. | Lowest: sign in and sync; recovery is vendor-mediated; the user must still trust the provider and keep account credentials. |
| **ATProto portability** | High: shares are keytog-format bytes; they do not depend on a PDS, Space, DID method, or vendor. Restoring them plus the signer file reconstructs the same `pk_recovery` and `vaultId`. | High if the archive is a documented, tool-independent format (`age` v1 is a public spec; tar/zip layout is keytog-defined). Passphrase containers are portable; hardware-wrapped containers are only portable with the same hardware class. | Low to medium: private keys generally cannot be exported; a new device needs a new key and a re-wrap or re-enrollment. DID `did:key` values change when the device key changes, so the vault must already authorize the new device. | Low: export is vendor-specific, may omit keys or history, and may require the vendor to stay available. ATProto records are not a substitute for an exported signer/recovery set. |

## 3. Method notes

### 3.1 Shamir 3-of-5 over offline media / non-Castle trustees

- `keytog` already uses Shamir secret sharing over GF(256) through `vsss-rs`,
  with a pinned 44-byte v1 share encoding and a CRC32 that detects
  transcription errors only. The scheme is Shamir's 1979 threshold scheme.
- Holders should be independent of Castle membership. A Castle member who is
  revoked still holds Castle history and may be coerced; recovery trustees
  should be chosen for durability and independence, not for day-to-day access.
- Offline media (paper, metal, USB in a safe) avoid a network compromise path.
  The cost is holder coordination, physical security, and periodic audits.
- The failure mode that matters for `keytog` is "three shares lost". The Phase 6
  `keep resplit` ceremony (`SM-35`) exists precisely because an active principal
  device can rotate the Keep epoch and issue a fresh share set without the old
  `RootSeed`.
- `pk_recovery` is an XWing public key; shares protect the `RootSeed` that
  derives it. A share set is therefore bound to one vault generation. A
  re-split produces a new `pk_recovery` and appends the old key to
  `supersededPkRecovery`.

### 3.2 Encrypted containers (`age`, passphrase, hardware-wrapped)

- `age` v1 (`age-encryption.org/v1`) is a public, small, composable file
  encryption format. Recipients can be X25519 public keys; a passphrase
  recipient uses `scrypt` as specified by age, and the payload uses
  ChaCha20-Poly1305 with an HMAC-SHA-256 header MAC. It is a good fit for a
  user-own archive because it needs no keytog-specific cryptography.
- A passphrase-only container moves the security budget to passphrase entropy
  and the KDF. If keytog ever defines its own passphrase container, the
  reviewed choice would be a memory-hard KDF (Argon2id, RFC 9106; scrypt,
  RFC 7914, is the age-compatible alternative). **That decision is not made
  here.** Phase 6 uses existing tools and documents the archive layout only.
- Hardware-wrapped containers bind the archive to a TPM, Secure Enclave, or
  PIV key. They improve resistance to offline disk theft but create a
  single-device dependency and a hardware-loss recovery problem. They are an
  additional wrap, not a quorum.
- An encrypted archive should contain the signer file, the vault pins, all
  recovery shares the principal holds, and the replica/checkpoint directories
  needed for a rollback-checked restore. Keeping the passphrase in the same
  archive or on the same medium defeats the container.

### 3.3 Hardware-backed keys

- **TPM 2.0** (ISO/IEC 11889) can seal a key to platform state (PCR policy) and
  refuse export. It protects against offline disk extraction on that machine;
  it does not survive a motherboard replacement and does not provide a quorum.
- **Apple Secure Enclave** holds a P-256 key that can sign or perform ECDH and
  is designed not to export private material. It is per-machine and is erased
  by some resets; it is not a portable recovery token.
- **YubiKey PIV** (NIST SP 800-73 / FIPS 201) stores P-256 keys in slots with
  PIN and touch policies; the OpenPGP applet (RFC 9580, formerly RFC 4880) is
  an alternative. A YubiKey is portable and copy-resistant, but it is still one
  holder and can be lost, stolen, or destroyed. FIDO2/CTAP2 `hmac-secret` is a
  different, WebAuthn-oriented capability and is not a general-purpose backup
  key without a defined wrapping protocol.
- Hardware keys are strongest as a *device* key protector: the device signing
  or wrap seed never appears in a file. They are weak as the *only* recovery
  path because they cannot be exported and usually cannot be thresholded.
- Supporting hardware-backed device keys requires a platform abstraction and
  enrollment/rotation rules. That is beyond Phase 6 and is not required for the
  current threat model.

### 3.4 Network-synced vaults

- Password managers and synced key vaults optimize availability and UX: one
  account, many devices, vendor-mediated recovery. Most claim end-to-end
  encryption, but the user cannot independently verify the client, the key
  schedule, or the absence of a recovery escrow without an audit and a
  reproducible client.
- They add a trusted party and a new account-takeover path. A provider breach,
  policy change, or shutdown can remove access to the only copy. Sync can also
  propagate a deletion or a malicious re-wrap to every device.
- They are reasonable as *transport* for an archive that is already encrypted
  with age or split into shares. They are not a substitute for an independent
  quorum or for an offline copy.
- ATProto portability is poor: exports are vendor-specific, may omit wrapped
  keys, and do not preserve the keytog `vaultId`, DID bindings, or checkpoint
  continuity unless the user exports the full keytog material separately.

## 4. Recommendation for Phase 6

1. **Keep Shamir 3-of-5 as the primary `pk_recovery` quorum.** It is the only
   method that gives an explicit threshold, independent holders, offline
   operation, and full ATProto portability with the existing share format. No
   new dependency or primitive is needed.
2. **Use `keep resplit` for lost shares and epoch rotation.** Do not weaken the
   threshold or reconstruct from fewer shares. The active-device re-split is
   the designed recovery path and keeps old shares from opening future epochs.
3. **Document a user-own encrypted archive.** The supported recipe is an
   `age`-encrypted archive of `vault.json`, the signer file, the recovery
   shares the principal holds, and the replica/checkpoint directories, with the
   passphrase stored separately. This is a documentation and UX change, not a
   new keytog container format.
4. **Treat hardware-backed keys as an optional device-key protector, not a
   recovery quorum.** Defer platform keystore integration; it needs an
   abstraction, enrollment/rotation semantics, and cross-platform tests.
5. **Allow network-synced storage only as transport for an already encrypted
   archive or as one copy among independent copies.** Never as the sole
   recovery path.
6. **Decide no new KDF in Phase 6.** The age passphrase recipient uses the age
   spec's scrypt construction. If keytog later defines a native passphrase
   container, evaluate Argon2id (RFC 9106) first, then scrypt (RFC 7914), with
   explicit parameter and versioning rules. That is a separate reviewed design.
7. **Add no backup-key code in Phase 6.** The existing `backup create` /
   `restore drill` path, the share files, and `keep resplit` cover the code
   surface. The missing piece is documented procedure and user education.

## 5. Residual risks and follow-ups

- Share holders can collude; 3-of-5 tolerates two colluders, not three.
- A compromised principal device can reconstruct `RootSeed` shares it can
  reach and can authorize a re-split. Device compromise is the dominant risk,
  not the share encoding.
- `age` passphrase containers inherit passphrase strength. A weak passphrase
  makes offline attack cheap regardless of the archive format.
- Hardware tokens and platform keystores fail closed on device loss; a recovery
  quorum must exist independently.
- Network vaults can silently change terms. Record the provider and export
  date in the user's backup notes, and keep at least one offline copy.
- A future native keytog backup container needs a versioned header, an explicit
  KDF identifier and parameters, and known-answer tests. No such format is
  decided here.
