# keytog concept guide

Static user-facing documentation for the Town / Castle / Keep model, ATProto
storage, encryption, and permissions.

Open `index.html` directly, or serve the directory:

```sh
python3 -m http.server 8765 --directory docs
```

Then visit <http://localhost:8765/>.

For the full terminology model, see [`../ONTOLOGY.md`](../ONTOLOGY.md).

## Pages

### Concept chapters (HTML)

| Page | Topic |
| --- | --- |
| `index.html` | Three zones, one untrusted store |
| `zones.html` | Town, Castle, Keep |
| `atproto.html` | PDS, repos, blobs, and Spaces |
| `encryption.html` | Chunking, sealing, and index records |
| `permissions.html` | Roles, keys, grants, and recovery |
| `review.html` | Diagram archive: selected set and alternates |

The HTML chapters are the visual concept guide. Their status labels were written
for the Phase 2 design and lag the implementation. The reference pages below are
authoritative for current behavior.

### Zone reference (Markdown)

| Page | Topic |
| --- | --- |
| [`reference/town.md`](reference/town.md) | Public payloads, Publisher authority, Town pins, timing leaks |
| [`reference/castle.md`](reference/castle.md) | Member PUKs, epochs, grants, Castle revocation |
| [`reference/keep.md`](reference/keep.md) | Principal devices, recovery, index, re-split, crypto-shred |

### Security posture (Markdown)

| Page | Topic |
| --- | --- |
| [`posture/leaks.md`](posture/leaks.md) | Timing, forward-only revocation, crypto-shred, computational recovery, placeholder namespace |
| [`posture/production-readiness.md`](posture/production-readiness.md) | Release gate, reproducible-build note, pre-production checklist |

### Incident runbooks (Markdown)

| Page | Incident |
| --- | --- |
| [`runbooks/README.md`](runbooks/README.md) | Index and rules common to every runbook |
| [`runbooks/lost-device.md`](runbooks/lost-device.md) | Lost or stolen principal or member device |
| [`runbooks/lost-recovery-share.md`](runbooks/lost-recovery-share.md) | Lost or stolen Keep recovery share |
| [`runbooks/compromised-publisher.md`](runbooks/compromised-publisher.md) | Compromised Town Publisher key |
| [`runbooks/compromised-tak.md`](runbooks/compromised-tak.md) | Compromised offline TAK and vault supersession |
| [`runbooks/pds-in-rotation-keys.md`](runbooks/pds-in-rotation-keys.md) | PDS key in `did:plc` `rotationKeys` |

## Benchmarks

| Page | Topic |
| --- | --- |
| `local-inference-throughput.html` | Throughput and model size: M4 Pro vs RTX 4070 |

The benchmark page is a standalone report. Its charts live at
`diagrams/local-inference-throughput.svg` and
`diagrams/local-inference-size-scatter.svg`.

## Diagram variants

Each topic has three SVG treatments. The selected ones are in the chapters;
alternates are collapsed at the bottom of each chapter and listed in the archive.

| Concept | A | B | C | Selected |
| --- | --- | --- | --- | --- |
| Zones | Concentric plan | Transect | Gate chain | A |
| ATProto | One host, two repos | Public vs Space | Blob lifecycle | A |
| Encryption | Two views | File to record | Blob anatomy | A + C |
| Permissions | Permission matrix | Keyring | Grants and walls | A + C |

The SVGs are self-contained: palette, type, dark-mode and print media queries,
markers, and patterns live inside each file. They render when opened directly,
embedded in an `<img>`, or printed. Every chapter figure also carries a text
alternative in the caption and a longer description inside `<details>`.

## Regenerating

The diagrams are generated from one script so the palette and typography stay
consistent:

```sh
node docs/diagrams/generate.mjs
```

The generated `.svg` files are committed. No runtime dependencies or build step
are required to view the pages. The benchmark charts are hand-authored; edit
`diagrams/local-inference-throughput.svg` and
`diagrams/local-inference-size-scatter.svg` directly.

## Status

The reference and posture pages describe the Phase 5 implementation and label
Phase 6 planned commands as planned. The HTML chapters are a design guide, not a
usage manual; their status labels predate Phases 3 through 5. Town, Castle, and
Keep are implemented in the Phase 5 code line; Phase 5 live-profile hardening
remains open. The Spaces adapter is implemented against the 2026-11-12
Public Beta protocol and still needs live-profile hardening. Phase 6
adversarial, S3, re-split, and usability work is in progress. The project is
pre-alpha and unaudited; see `../SECURITY.md` and
`posture/production-readiness.md`.

The pages use short prose and large diagrams deliberately. When changing a
diagram, keep direct labels, redundant encoding (color plus pattern), and the
"implemented / design target" distinction intact.
