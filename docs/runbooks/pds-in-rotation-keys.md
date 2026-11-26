# Runbook: PDS key in `did:plc` rotation keys

## Scope

A `did:plc` identity has an ordered `rotationKeys` list of one to five keys.
Any listed key can update the DID document, subject to PLC priority and a
72-hour reversal window for lower-priority operations. This is not a threshold
multisig.

If the PDS operator's key remains in `rotationKeys`, the PDS can rewrite the
DID document, change the handle or PDS endpoint, or redirect the account. That
is an identity takeover path, not just a storage problem.

D6 in `CONTEXT.md` says: after account creation, remove the PDS key from
`rotationKeys` and keep the remaining rotation keys offline.

## Symptoms

- The DID document's `rotationKeys` contains the PDS repository signing key
  (the `#atproto` key) or another key the PDS operator controls.
- The handle, PDS service endpoint, or `alsoKnownAs` changed without your
  action.
- The PLC audit log shows an operation you did not submit.
- The provider's default setup left the PDS key in `rotationKeys`.
- You cannot account for every entry in `rotationKeys`.

## Immediate containment

1. **Do not change the PDS or handle first.** Establish which keys are in
   `rotationKeys` and which ones you control offline.
2. **Remove the PDS key with a higher-priority offline key.** If the PDS key
   is the highest-priority key and you do not control it, you cannot reliably
   remove it with a lower-priority key; the PDS can reverse the update. Treat
   the identity as at risk and follow the provider's account-recovery process.
3. **Keep at least two independent offline rotation keys.** Do not leave one
   key as the only recovery path. Do not store them with the PDS or in the same
   location.
4. **Revoke app passwords and OAuth sessions** after the rotation-key change.
   Removing a key from `rotationKeys` does not revoke existing sessions.
5. **Rotate the repo signing key if needed.** Removing a key from
   `rotationKeys` does not rotate the `#atproto` repo key. A PDS that still
   holds the repo key can rewrite repository bytes; Town signatures make that
   detectable, but they do not stop it.
6. **Preserve the old DID document and audit log** before and after the
   operation. The 72-hour window is part of the evidence.

## Commands

### Detection

Fetch the DID document from the PLC directory and print the rotation keys,
verification methods, and services. This is read-only; it sends no secret.

```sh
DID=did:plc:xxxxxxxxxxxxxxxxxxxxxxxx
DID_DOC=/absolute/path/did-document.json

curl -fsS "https://plc.directory/${DID}" -o "$DID_DOC"
python3 - "$DID_DOC" <<'PY'
import json
import sys

doc = json.load(open(sys.argv[1], encoding="utf-8"))
print("rotationKeys:")
for key in doc.get("rotationKeys", []):
    print(" ", key)
print("verificationMethod:")
for method in doc.get("verificationMethod", []):
    print(
        " ",
        method.get("id"),
        method.get("type"),
        method.get("publicKeyMultibase") or method.get("publicKeyJwk"),
    )
print("services:")
print(json.dumps(doc.get("services"), indent=2))
print("alsoKnownAs:")
print(json.dumps(doc.get("alsoKnownAs"), indent=2))
PY
```

Identify the PDS repo key. It is normally the `#atproto` verification method.
If that exact key appears in `rotationKeys`, the PDS controls DID rotation.
A provider may also hold a separate rotation key that does not appear as
`#atproto`; compare the list against the provider's documented account keys.

Optionally inspect the PLC audit log for operations you did not submit.

```sh
DID=did:plc:xxxxxxxxxxxxxxxxxxxxxxxx
DID_AUDIT=/absolute/path/did-audit.json
curl -fsS "https://plc.directory/${DID}/log/audit" -o "$DID_AUDIT"
python3 - "$DID_AUDIT" <<'PY'
import json
import sys

log = json.load(open(sys.argv[1], encoding="utf-8"))
for entry in log:
    operation = entry.get("operation", {})
    print(entry.get("createdAt"), entry.get("cid"), operation.get("type"))
PY
```

### Remediation

There is no `keytog` command that edits a DID document. Use PLC tooling or the
provider's reviewed recovery flow.

1. Prepare a `did:plc` operation that removes the PDS key from `rotationKeys`
   and sets the intended offline keys, in priority order. Keep at least two
   offline keys with independent storage.
2. Sign the operation with a higher-priority offline key. A higher-priority
   operation is not subject to the lower-priority 72-hour reversal by the PDS
   key. If the PDS key is higher priority than every offline key, stop: the
   PDS can reverse your update.
3. Submit the operation through the PLC directory.
4. Watch the audit log and re-fetch the DID document for at least 72 hours.
   Verify the PDS key is gone and no new operation appears.
5. Revoke app passwords and OAuth sessions, then re-authenticate with the
   intended account.
6. If the PDS repo key must be replaced, perform the provider's repo-key
   rotation or migrate to a new PDS. Re-verify Town signatures and anchors
   afterward.

If the account's only rotation keys are controlled by the PDS or are otherwise
lost, `did:plc` has no global administrator. Treat the account as
unrecoverable and plan a new identity, as in
[`compromised-tak.md`](compromised-tak.md).

## Verification

- Re-fetch the DID document and confirm the PDS key is absent from
  `rotationKeys`.
- Confirm the remaining rotation keys are offline, independent, and under your
  control. Check their `did:key` values out of band.
- Confirm the DID document still points to the intended PDS service and handle.
  If either changed, investigate before using the account.
- Confirm the PLC audit log shows your removal operation and no later
  unexpected operation.
- Revoke and re-issue app passwords or OAuth sessions, then confirm the old
  credentials fail.
- Run `keytog doctor` and `keytog town verify` against the pinned repository
  DID and TAK. A DID document change does not change the TAK pin; it can change
  where the bytes are served.
- Re-anchor the Town after the investigation if records changed.

```sh
VAULT=/absolute/path/keytog.vault.json
SIGNER=/absolute/path/keytog.signer.json

keytog --vault "$VAULT" --signer-file "$SIGNER" doctor
keytog --vault "$VAULT" --signer-file "$SIGNER" town verify --zone town
keytog --vault "$VAULT" --signer-file "$SIGNER" vault checkpoint --zone town
```

## Residual risk

- **72-hour window.** A lower-priority PDS operation can be reversed by a
  higher-priority key during the window. If the PDS key is higher priority, you
  cannot reverse it.
- **Repo key separation.** `rotationKeys` controls the DID document, not the
  repository commit key. A PDS can still rewrite repo bytes while it holds the
  `#atproto` key; Town verification detects forged entries, but availability and
  copies are not restored.
- **Existing sessions.** Removing a rotation key does not revoke app passwords,
  OAuth tokens, or DPoP keys. Revoke them separately.
- **Copies.** The PDS may have copied records, blobs, tokens, and logs. Removing
  a key does not delete those copies.
- **DID method scope.** This runbook is for `did:plc`. `did:web` has different
  key and hosting semantics and is not covered.
- **Lost rotation keys.** Losing the offline rotation keys is as serious as
  leaving the PDS key in place. Keep protected, independent backups and test
  them.
- **No keytog automation.** Detection is a manual PLC query, and remediation is
  a manual PLC operation. The Phase 5 CLI does not inspect or edit
  `rotationKeys`; the usability question about automatic detection remains
  open in `plans/USER-MISTAKES.md`.
