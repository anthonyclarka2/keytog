# Beta encryption and permissions

The goal is to ship fresh beta vaults through the Rust application API and CLI.
Start with the local replica and owner-operated authority. The private PDS and
UI streams use the verified merge. Track the work in [issue #176](https://github.com/anthonyclarka2/keytog/issues/176).

## Decisions

- Public Town reads work anonymously. Restricted Town reads require active
  admission. A separately delegated publisher writes Town, and restricted
  publishing also requires Town admission.
- Castle eligibility requires an approved account and an issued Castle
  permission, which includes Town admission. Active Castle members can write.
  New members can read current group items. Narrow grants preserve their
  audience and permit a full principal to read and rotate the item.
- Verify account ownership using AT Protocol OAuth with the identity-only
  scope, then approve the verified DID and device keys. A delegated principal
  can verify and issue Town or Castle admission. Full principals manage
  revocation, delegation, publisher authority and succession.
- Contact the pinned, owner-operated authority for each protected operation.
  It serves current protected ciphertext and enforces permission freshness.
  Replicas hold encrypted artifacts. The public feed stays available when
  the authority is unreachable.
- Revoke Town and Castle access together on loss of Town admission. Fence reads
  and writes in affected protected zones, re-encrypt live items with fresh keys,
  then publish the new inventory and permissions atomically. The old key must
  fail against the current revision. Copies already delivered stay readable
  with their old keys.
- A successor joins as a full principal before removing the former owner's
  account, devices, publisher, and protected grants. A current recovery quorum
  can perform every principal action without an account.
- A replacement recovery generation requires proof from a three-share drill
  and five distinct per-file confirmations. Only a successful activation
  retires the previous generation. The CLI records explicit confirmations after
  local validation. Later ceremony work can add backup-copy comparisons.
- Detect alpha vaults before mutation and direct operators to alpha tools.
  Restore a beta vault in place only against an independently preserved current
  state reference. Restore older beta data into a fresh vault with fresh keys
  and an explicitly reviewed roster.

## Milestones

1. Model approval, permission issuance and authorized operations in core.
   Establish transition tests at the pure policy boundary.
2. Implement owner authority persistence and authenticated transport, OAuth
   enrollment, and CLI-backed public and protected data operations. Specify the
   versioned records before publishing or persisting them. Preserve the public
   Town authority and Keep key separation.
3. Integrate durable fencing, ciphertext cutover, principal handover and
   account-independent recovery. Keep proofs and keys out of redacted results.
4. Verify all [access red-team cases](ACCESS-RED-TEAM.md), the four workspace
   checks and CLI startup. Record the merge, fixtures and expected outcomes for
   the two downstream streams.

## Durable transitions

| State owner | Transition | Commit and restart acceptance |
| --- | --- | --- |
| Vault authority | Approve device, then issue role or admission | Recheck actor and recipient at the committed revision. Crash or denial leaves no partial admission. |
| Protected delivery | Open or publish current item | Check the actor, revision, zone and item scope at delivery or commit. Account switch and loss of authority deny further access. |
| Vault authority | Active to fenced to rekeyed | Commit the fence before staging. Atomically publish the checked inventory and new grants. Resume a fence after interruption. |
| Vault authority | One owner to overlap to former owner revoked | Verify successor credentials before overlap. Use a fenced key cutover to remove the former owner. |
| Recovery authority | Current to pending to replaced | Keep the old quorum active while collecting proof. Switch generations in one conditional commit after the drill and five confirmations. |
| Restore tooling | Verify replacement state before activation | Refuse stale state for same-vault restore. Use a new vault for older data. |

The pure policy boundary receives identity facts from its caller. The
authority must verify OAuth, device proof, and recovery evidence before
using them. Protected storage and CLI acceptance require the authority and
cryptographic paths as well as the policy matrix.

## Local authority state format

The owner-only authority directory uses the local adapter's durable journal
and interprocess lock. It is separate from the data replica. Its singleton
record is `dev.keytog.betaAuthorityState/self`. Version 1 binds the policy to
the repository DID and vault ID, with a positive decimal revision string.
The policy contains per-DID device approvals, admission, privileged roles and
any active revocation fence. None of these records are for publication.
Policy edits use the stored revision as a precondition. A policy-only edit
cannot remove a fence. Ciphertext cutover needs an inventory-aware commit.

The foundation tracks verification of replacement share files and counts a
three-share reconstruction separately from five distinct confirmations. The
private verification data uses SHA-256 over the existing versioned Shamir share
encoding. Keep confirmations and verification data on the authority side of
the trust boundary. The protected content application now binds that verification to a durable
pending record and an account-independent principal credential.

## Identity-only OAuth

The login library accepts an independently resolved DID document and an
operator-approved PDS and issuer pair. Before sending PAR, it verifies that
the DID document identifies the approved PDS and that the PDS metadata
identifies the approved issuer. Approval of the route keeps someone else's
DID document from choosing arbitrary destinations for the authority's
requests. The lab can use its private CA for approved local endpoints.

The callback checks the redirect, issuer, original DPoP key, PKCE, expected
subject and explicit `atproto` scope. It returns the verified DID and drops
the OAuth tokens. The enrollment resolver fetches a fresh document from the operator's PLC
directory or the approved origin for a hostname-level did:web account. It
checks the exact DID and bounds the response. It rejects redirects and
applicant-provided destinations. The local enrollment registry retains the
pending exchange and fresh DPoP key behind a random, one-use handle. It
expires callbacks after ten minutes and caps active exchanges at 64,
including exchanges in flight. Restart discards pending exchanges.

The authority exposes `POST /enrollment/begin` on its configured HTTPS
origin. It accepts a signed device request as JSON from the same origin and
returns the authorization URL. The handle stays in a host-only, Secure,
HttpOnly, SameSite=Lax cookie. `GET /enrollment/callback` consumes the cookie
and sends the verified candidate to a bounded local approval queue. The
handler checks the vault and its current revision before resolution and
again before releasing a candidate. The callback clears the cookie after
exchange. A full queue leaves the callback retryable. Approval requires a separate, authorized local policy commit.
The authority also serves a same-origin page at `/enrollment`. The page
uploads the signed request and navigates the browser to the issuer.

## Device enrollment binding

A beta enrollment request signs a versioned canonical DRISL map with the
existing low-S P-256 device key. The signed fields are the vault ID, account
DID, authority revision, signing DID key and XWing public wrap key. The signing
DID key is the device identifier. The map uses the
`keytog/beta-device-enrollment/v1` domain followed by a zero byte. Encode the
revision as positive decimal text. Enrollment records are private.

Verify the signed request before starting identity OAuth. Carry that exact
request through the opaque OAuth pending state. The callback yields a verified
device candidate for owner or delegate approval. Approval requires the
candidate's vault and revision to match the authority's current state. Save
the device approval and its key binding in one journaled write. A successful
approval advances the revision so replaying it cannot approve another device.

## Local enrollment commands

1. The operator runs `keytog beta keygen --out OWNER_KEYS` and
   `keytog beta init --state-dir STATE --owner OWNER_DID --signer-file OWNER_KEYS`.
   The initial owner is designated locally. The command reports the new vault ID
   and revision. This bootstrap does not establish an AT Protocol login.
2. The applicant runs `keytog beta keygen --out DEVICE_KEYS` and
   `keytog beta request --vault-id VAULT_ID --account APPLICANT_DID --revision REVISION
   --signer-file DEVICE_KEYS --out REQUEST`. They convey the reported device DID
   key to the owner and keep the private key file on their own device.
3. The operator starts `keytog beta serve` with the state directory, owner,
   vault ID, listening address, registered HTTPS origin, PEM certificate and
   protected TLS key, approved PLC/PDS/issuer/client ID, and owner signer file.
   Set `--approve-account` and `--approve-device` to the exact pair the operator
   intends to approve. One matching verified callback can advance the policy
   revision. The process continues serving until stopped. The outbound
   `--ca-file` option adds trust for lab providers.
4. The applicant opens the reported `enrollmentUrl`, selects `REQUEST` and
   completes OAuth. The operator receives an approval event on stdout. Admission
   remains a separate policy operation. Provision the browser with trust for
   the authority certificate through the deployment's normal CA setup.

These commands use the existing CLI exit-code table and write JSON data to
stdout. Serve writes one JSON event per line. Diagnostic text goes to stderr. They run without prompts and refuse to
overwrite key, request or authority state outputs. Serve keeps the authority
lock while running. The PEM parser and TLS dependencies are already in the
workspace lockfile.

## Protected item framing

Use a fresh 32-byte data key for each protected item revision. Reuse
`tck-frame/v1` and its established Castle and Keep zones. Restricted Town
uses zone byte 4, reserved for beta. The frame binds the vault ID, item ID,
zone and revision, with the revision in the existing epoch slot.

The private version-1 manifest is DRISL-CBOR signed with the established
low-S P-256 device signature. Sign the domain
`keytog/beta-protected-item/v1` followed by a zero byte and the canonical
unsigned manifest. It includes the vault ID, item ID, positive decimal
revision, exact audience, ordered chunk hashes, and recipient envelopes.
Restricted Town, whole Castle, narrow Castle, and Keep have distinct
audience values. A narrow Castle audience lists sorted unique account DIDs.

XWing HPKE wraps the data key independently for each device. Bind the wrap
to the vault, item, revision, audience, and recipient signing DID using
the domain `keytog/beta-protected-wrap/v1`, a zero byte, and a canonical
DRISL map. Verify the expected signing device and manifest signature before
unwrapping. Advancing a revision requires a fresh data key, including
during ciphertext cutover.

Replicas receive the encrypted chunks. The authority retains the signed
manifest, including audiences and recipient envelopes. Its delivery path
must compute the eligible recipient keys from current approvals and item
scope, and it must validate sender authorization. The local authority snapshot can
select device recipients. Bootstrap now stores the initial owner's signed
device keys. The framing library receives the resulting device-key set
and the writer identity. Publication compares the signed recipient set against the authority and
commits the verified revision with its inventory pointer.

## Local protected data and recovery

`keytog beta content` opens the private authority and a separate local
ciphertext replica. Supply the authority's state directory, replica directory,
repository DID and vault ID. Use a protected signer file and, for a member,
`--account`. An active quorum can instead use three `--recovery-share` files.
Run these local commands with the enrollment listener stopped so they can
hold the authority lock.

- `publish` seals an initial restricted Town, Castle or Keep item.
  `publisher` assigns the separately checked Town write role. Narrow Castle
  publication accepts account DIDs through repeated `--recipient` options.
- `read` writes the current authorized plaintext to a new protected file.
  A fenced item, missing wrap, or wrong account scope yields no plaintext.
- `grant` and `appoint-successor` stage fresh revisions of items that the
  new reader can open and publish them with the policy change. The local
  acting device must hold wraps for affected old items. A delegated issuer with
  no such keys needs the owner's key custody path before it can extend
  access to that history.
- `revoke` starts a durable fence and rekeys every item in the affected
  protected zones. Retry the same account and scope after a failed stage.
  Unaffected zones retain their current inventory. A removed final narrow
  recipient leaves an item for principals only.
- `recovery-issue` creates a pending set and writes all five share files to
  a new protected directory. `recovery-confirm` checks one issued file.
  `recovery-drill` independently opens the pending credential using three
  issued files. `recovery-activate` requires the drill and all five
  confirmations. `recovery-cancel` discards an incomplete issuance without
  changing the current set.

The private authority stores the signed protected manifest and ordered raw
blob CIDs in `dev.keytog.betaProtectedItem/<hex object ID>`. Creator ownership
and recovery state live in the trusted private authority journal. The
ciphertext replica cannot supply either record. Publication
checks current authority, verifies recipient identities and encrypted chunk
hashes, and reads back staged bytes before committing the inventory and
revision. An interrupted stage can leave unattached ciphertext. It cannot
change the served inventory.

The private `dev.keytog.betaRecoveryState/self` record stores current and
pending generations, exact issued-file commitments, the drill result and
confirmed slots. Wrap the generation's dedicated principal signing key
with XWing HPKE. Bind the envelope to the vault ID, positive decimal
generation and signing DID using the domain
`keytog/beta-recovery-credential/v1`, a zero byte, and canonical DRISL.
The signing DID identifies the recovery capability independently of any
account. Its XWing key receives item wraps as a full principal, including
in Keep. Activation atomically swaps the capability, protected inventory
and recovery record. An interrupted activation preserves the previous set.

This delivery path runs in-process. A device holds its signing and wrapping
keys locally. The HTTPS enrollment listener does not expose protected items.
Authenticated remote delivery and independent current-reference restore
remain separate acceptance work.
