# Planning the Town, Castle and Keep roadmap

Land the encryption and access rework on `dev` first. Cut `live-testing` and
`user-interface` from the same verified merge commit. The lab and both interfaces
can then exercise the same rules without tracking a moving key hierarchy.

This is the handoff for drafting the next roadmap. The current implementation
and its security decisions are recorded in [CONTEXT.md](../CONTEXT.md). The
[account-level sketch](../docs/prototypes/containment/account-levels.svg) shows
the intended experience on a shared tablet. Its access rules still need to be
implemented across clients.

## 1. Encryption and access

“To enter the Castle, I must pass through Town.” Town has a public audience,
Castle is for invited family and friends, and Keep is private to the principal.
Ordinary access proceeds inward. Administrative authority flows outward. The
two directions answer different questions. Being able to read a Castle item,
for example, does not authorize its reader to admit someone else.

| Situation | Expected experience | Implementation question |
| --- | --- | --- |
| An outsider reads a signed public Town entry | They can read it without enrollment. | What additional fact establishes Town admission for an account entering Castle? |
| A friend enters Castle | Their Town prerequisite and active Castle membership are checked for the selected account. A narrower item grant still limits readership. | Which credentials and freshness checks establish each prerequisite? |
| The principal opens Keep | Ordinary entry requires Town, active Castle membership and the independent Keep checks. An authorized principal should pass the outer checks without repeated prompts. | Which outer credentials can the principal obtain or unlock automatically? |
| A principal administers Castle | The draft places Castle group and permission records in Keep. Members need enough verifiable information to exercise their own grants. | Which records become private, which proofs can members see, and who signs membership changes? |
| A delegate administers Town | The draft gives Castle authority delegated from Keep to manage Town admission. | Who may delegate, with what scope and lifetime, and how is revocation observed? |
| A principal loses Castle membership | Ordinary Keep entry closes. Three of five recovery shares can recover Keep independently. Recovery leaves Castle membership revoked. | How does a recovered principal regain ordinary access, if desired? |

### Decisions needed from the project creator

1. Define Town admission separately from public reading and Town publishing.
   Does Castle require explicit revocable admission, or does a verified account
   satisfy the Town step?
2. Choose the enforcement guarantee. Must missing outer credentials prevent
   decryption of future protected data even outside keytog, or must every
   supported client enforce admission before using independently wrapped keys?
   Identify what can still be read with previously retained keys or plaintext.
   Existing decision D3 wraps Keep keys only to principal devices and recovery.
   Review any proposed change to D3 explicitly.
3. Define automatic outer access. Does unlocking a principal device use valid
   outer admissions silently, or can the principal issue fresh admissions?
   Specify the result after revocation and when a device is offline.
4. Confirm the proposed authority and record placement in the table against
   today's offline Town Authority Key (TAK), which signs Castle membership
   changes. Define bootstrap for the first principal and first delegate, and
   what happens to outstanding delegations when their issuer loses authority.
5. Choose how existing vaults, backups, devices and narrower item grants cross
   the boundary. Specify supported reads, migration or explicit refusal, and
   what happens after an interrupted migration.

### Implementation and handoff

Start with a decision table for account, device, admission, membership, item
scope and recovery state. For each operation record who may perform it, what
evidence is checked, and which state changes on success. Include switching
accounts on one device, revocation during a session, stale or unavailable
membership evidence, recovery, and retry after interruption.

Implement one shared application boundary and take the CLI through it first.
Its callers need the selected account, actual storage location, zone and item
access, allowed actions, and reasons an operation was denied. Enforcement
belongs at the operation itself, including direct opens and writes. Agree on
the concrete Rust interface after the access decisions. Keep key material and
transport credentials out of view models and diagnostics.

**Ready for downstream branches** means the creator's decisions are recorded
in the context and phase plan, the CLI exercises the shared boundary, and the
same offline fixtures demonstrate allowed and denied access, revocation,
recovery and the chosen legacy-vault behavior. Add independent known-answer
vectors for changed crypto formats. Run the repository's Rust checks and CLI
smoke test. Record the merged commit, fixture versions and expected results in
both downstream issues.

## 2. Private PDS testing on sulaco

Use the [lab runbook](ATPROTO-TEST-LAB.md). The public two-PDS lane has already
demonstrated private HTTPS identity resolution and public record write/read.
The Spaces preview has demonstrated an unauthenticated rejection. The local
encryption script has demonstrated a local vault round trip. Each result
covers a different path.

1. Reproduce the public baseline on the isolated bridge with fresh synthetic
   accounts. Record the source revision, image digests and profile. Lab fixture
   preparation can start before the encryption merge. The reproducible Spaces
   fixture has its own [issue #110](https://github.com/anthonyclarka2/keytog/issues/110).
2. Exercise owner, member and outsider against the merged access matrix.
   Verify Town signatures, Castle and Keep ciphertext readback, scoped grants,
   revocation, device removal, recovery and source-loss restore. Check the
   bytes or records at the named destination and check that denied reads emit
   no plaintext.
3. Record actual backend coverage. Today's zone-data CLI uses the local
   replica even when vault configuration names a PDS placement. Live zone
   scenarios depend on a PDS-backed data path. Track that dependency explicitly.
   Use the existing private CA option and OAuth support for authenticated
   Spaces scenarios, then verify record, blob and export visibility on the
   pinned build.

**Done** means another operator can replay the tested scenarios on `sulaco`
from the runbook. Report pass, fail or blocked for each scenario and profile,
with expected and observed results and a tracking issue for each gap. Require
a passing live result before claiming support for that path. Keep the ordinary
workspace suite runnable offline.

## 3. Ratatui TUI and Tauri GUI

Use the account-level sketch as the starting view. Reading across a row
answers “where can this account go?” Reading down a column answers “who can
enter here?” An item view answers a third question, “who can read this item?”
Show the principal among the readers when appropriate. Show public Town
readership beyond the displayed accounts.

Build the same first slice in both clients. Select an account on a shared
device, inspect a zone and its actual storage location, open an item, and
explain a denied action. Then add sharing with an audience preview,
revocation with its consequences, and a distinct recovery flow. Reuse the
[existing user-mistake scenarios](USER-MISTAKES.md) when choosing prompts.
Prioritize later screens after observing people attempt that slice.

**Done** means CLI, TUI and GUI agree on the selected account's access and
denial reason for the shared fixtures. Exercise account switching and a
revocation while an item view is open. Verify the TUI with keyboard-only
navigation and a narrow terminal, and the GUI with keyboard focus and
accessible names. Document the three clients' equivalent workflows.

## Roadmap transition and ownership

1. Inventory phases 0–6 against the existing [roadmap](ROADMAP.md). Preserve
   historical plans and working links. Identify remaining live drills and
   open issues, and give each a destination before archiving superseded material.
2. After the creator resolves the access questions, write one phase plan per
   stream with milestones, acceptance cases, dependencies and issue owners.
   Update the roadmap index and record settled behavior in the context.
3. Develop the encryption stream in a task worktree off current `dev`. Before
   its merge, lab work can prepare fixtures and UI work can validate sketches.
   Defer integration branches and client implementations until the shared
   boundary and fixtures land.
4. Start `live-testing` and `user-interface` from the recorded commit. Land
   shared boundary fixes on `dev` with a regression case, then update the
   affected stream. Keep host setup in the lab stream and presentation code
   in the UI stream.

Use test-first development and state-machine review for access transitions,
AT Protocol expertise for the lab, and accessibility and interaction testing
for both clients. One contributor can maintain the plan. If later work calls
for agents, use small models for independent fixture or documentation tasks
and give each writing agent its own worktree.
