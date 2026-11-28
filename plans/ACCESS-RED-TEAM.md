# Red-team scenarios for zone access and recovery

These are acceptance cases for the [access roadmap](UI-AND-TESTING-ROADMAP-PLANNING.md).
They describe proposed guarantees. A passing result needs evidence from the
named operation and storage backend. The current implementation has not been
assessed here.

| Scenario | What the defense must demonstrate |
| --- | --- |
| Town items have different audiences | An anonymous reader and a revoked reader can open the public item. Only a currently admitted reader can open the restricted item through the live system. Include an admitted reader with no Castle membership. |
| Ash retains a Castle key when Town entry is revoked | From the committed revocation onward, the old credential cannot read or change protected Town or Castle items. Include an item written before revocation, one written after, and a narrow item grant. An unaffected member can still open an authorized item. |
| Ash's tablet still shows an open Castle session | Switching accounts or returning to an old item view cannot authorize another read or write. Record how an offline client establishes freshness or explains why the operation is unavailable. |
| A replica returns membership state from before revocation | A stale or unverifiable view cannot authorize protected access. Include first use on a replacement device and restore from backup. Record the independent evidence of current authority required in each case. |
| An ordinary member attempts admission | Only the owner or a delegated principal can verify an account and issue its Castle key. Verification alone and an unverified recipient with a key each fail Castle admission. Exercise both successful actions under the delegated role. |
| A previous owner remains signed in during handover | Both principal accounts can administer during overlap. Once the successor revokes the previous owner, the previous account and its existing sessions cannot commit another administrative change. The successor retains access. |
| Someone holds recovery shares without an account | Three distinct shares from the current generation can perform a principal operation. Two shares, a duplicate, or shares mixed across generations cannot. Recovery alone leaves revoked accounts revoked. |
| A replacement set is lost or copied incorrectly before verification | Even after a successful three-share drill, four confirmations leave the old set active. Require five distinct confirmations for this replacement generation. A duplicate or a confirmation from an earlier generation cannot stand in for the fifth. The existing quorum can still recover. A failed check, interruption, or concurrent replacement cannot retire the working set or attach a successful check to a different replacement. |
| Someone retains three old shares | Before retirement, the old quorum still has full principal power. After the verified replacement is activated and the old set retired, the old quorum cannot authorize current operations, including after restart or restore. Demonstrate that the issued replacement can recover without the original device. |
| A compromised quorum previously added a principal or issued a grant | Inspect the resulting principal, device and grant lists after rollover. Record which authorizations survive and how the legitimate owner can review and revoke them. Retiring shares alone does not undo prior actions. |

## Evidence and limits

Run the authorization cases first against the shared application boundary.
Repeat storage-dependent cases against the actual private PDS on sulaco and
account and session cases through the CLI, TUI and GUI. Record the revision,
backend, actor, verified state before and after, expected outcome, and
observed result. A rejected read produces no new plaintext output. A
rejected mutation leaves authoritative state unchanged. Use synthetic data
and record only redacted observations.

Keep a historical snapshot as a control. Revocation cannot erase plaintext
already delivered, or disable offline decryption where the reader retained
both the old ciphertext and sufficient key material. Separately test the
current copy of that same item. Use a new protected revision as a separate
control: evidence for the current revision must show that the old keys can
no longer decrypt it. Previously public Town content may also have been copied
before any change of audience.
