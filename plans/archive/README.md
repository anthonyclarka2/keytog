# Alpha phase inventory

The [alpha roadmap](ROADMAP.md) records the original acceptance criteria.
The inventory reflects the implementation record in [CONTEXT.md](../../CONTEXT.md)
and the live evidence in the [lab runbook](../ATPROTO-TEST-LAB.md).

| Phase | Alpha outcome | Carry-forward |
| --- | --- | --- |
| [0](PHASE-0.md) | Complete. Rust workspace and independent cryptographic known-answer tests. | Beta encryption uses the same test foundation. |
| [1](PHASE-1.md) | Complete. Authenticated chunk container, padding, nonces and byte inspector. | Beta encryption retains the container and leakage regression coverage when changing access. |
| [2](PHASE-2.md) | Complete. Storage seam, signed Town chain, local anchors and blocking MIME gate. | Beta live testing verifies signed Town data on the actual PDS-backed zone path. The reference lab already exercised private HTTPS and public XRPC. |
| [3](PHASE-3.md) | Complete. Castle membership, grants, epoch rotation, auditing and upload cadence. | Beta encryption owns Town admission, delegated Castle issuance and revocation of access with retained keys. |
| [4](PHASE-4.md) | Complete. Keep trust and rotation, independent quorum recovery, encrypted index and terminal shredding. | Beta encryption owns principal handover and account-independent administrative recovery. Beta live testing carries the Keep and source-loss drills. |
| [5](PHASE-5.md) | Implementation landed. Backup, restore and sync, CLI, CAR and STAR verification, and Spaces support. Live placement and restore acceptance still require evidence. | Beta live testing verifies the actual storage backend, authenticated Spaces operations and a source-loss restore. |
| [6](PHASE-6.md) | Implementation landed. Adversarial harness, OAuth hardening, S3 adapter, recovery re-split and release gates. Live provider qualification remains. | Beta encryption owns the replacement-share verification ceremony. Beta live testing carries Spaces qualification and the S3 provider probe. |

## Live validation carried into beta

| Remaining validation | Destination |
| --- | --- |
| Authenticated Spaces reference fixture and separate Public Beta qualification | Beta live testing via the [lab runbook](../ATPROTO-TEST-LAB.md), [reference fixture #110](https://github.com/anthonyclarka2/keytog/issues/110) and [Public Beta matrix #101](https://github.com/anthonyclarka2/keytog/issues/101). |
| Independent PDS qualification | Beta live testing via [Cocoon #111](https://github.com/anthonyclarka2/keytog/issues/111). |
| B2, R2 and MinIO conditional writes and ETag behavior | Beta live testing tracks the separate [S3 provider probe #103](https://github.com/anthonyclarka2/keytog/issues/103). |
| PDS-backed zone encryption and source-loss restore | Beta live testing retains the scenario in the [lab runbook](../ATPROTO-TEST-LAB.md). The CLI uses local storage for zone data today, so live acceptance depends on a PDS-backed data path. |
| Production namespace | The release gate remains tracked in [CONTEXT.md](../../CONTEXT.md). |

The archive holds phase plans, track splits, dated reviews, research and the
original input specification. The state-machine registry, user-mistake
guidance, upstream reports and lab runbook remain working references.
