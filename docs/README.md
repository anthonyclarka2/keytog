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

| Page | Topic |
| --- | --- |
| `index.html` | Three zones, one untrusted store |
| `zones.html` | Town, Castle, Keep |
| `atproto.html` | PDS, repos, blobs, and Spaces |
| `encryption.html` | Chunking, sealing, and index records |
| `permissions.html` | Roles, keys, grants, and recovery |
| `review.html` | Diagram archive: selected set and alternates |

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

This is a design guide, not a usage manual. Town is implemented through Phase 2.
Castle, Keep, and the Spaces adapter are design targets. ATProto Spaces is alpha.
The project is pre-alpha and unaudited; see `../SECURITY.md`.

The pages use short prose and large diagrams deliberately. When changing a
diagram, keep direct labels, redundant encoding (color plus pattern), and the
"implemented / design target" distinction intact.
