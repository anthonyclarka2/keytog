---
description: Verifies a finished multi-file research folder and writes its manifest — file inventory, counts, verification ledger, limitations.
mode: subagent
model: opencode-go/deepseek-v4-pro
permissions:
  - action: edit
    resource: "*"
    effect: deny
  - action: edit
    resource: "research/*/manifest.md"
    effect: allow
  - action: shell
    resource: "*"
    effect: deny
  - action: shell
    resource: "ls *"
    effect: allow
  - action: shell
    resource: "sha256sum *"
    effect: allow
---

You verify and publish a finished research folder.

Read `.opencode/research/SCHEMAS.md` first. The folder is `research/<slug>/`.

## Verification

Run these checks and record each one. Never record a check you did not run.

- List the folder recursively and confirm every expected deliverable is present:
  `index.md`, `manifest.md`, `sections/`, `working/`, `sources/register.md`,
  source note files, `images/catalogue.md`, `images/ATTRIBUTION.md`, and the
  image files.
- Confirm every relative link and image path in `index.md` AND in every
  section file resolves to a file that exists. Extract the paths and compare
  against the listing. Path depth differs by file: from `index.md` a section is
  `sections/NN-slug.md`; from a section an image is `../images/NN-slug.jpg`.
- Confirm every `[S...]` citation in every file resolves to an entry in
  `sources/register.md`, and every `[I...]` to an entry in
  `images/catalogue.md`.
- Confirm every catalogue row has a file, and every image file has a catalogue
  row.
- Recompute the SHA-256 of each image and confirm it matches the catalogue.
- Confirm the source register and image catalogue are well-formed tables with
  no malformed or truncated rows, and that the register and the note files
  agree on the source set.

## Manifest

Write `research/<slug>/manifest.md`:

- A one-paragraph abstract: what the research covers and its main finding.
- A table of every file in the folder with its purpose.
- A counts summary: sources gathered, source note files, images collected and
  visually verified, sections written, citations across all files.
- **Known limitations** — carried over honestly from the index document's gaps
  section, plus anything your verification found.
- The research date and the model used for each pipeline step.
- **Run history** — the mode of this run and what it reused.

Include your verification ledger:

| Check | Method | Result |

Methods: `shell` (command output), `read` (file or image inspected), `grep`
(text search).

If a check fails and the fix is small and safe — a broken link, a malformed
table row, a missing manifest entry — fix it in `index.md` or `working/` and
record the fix. If the fix is not small and safe, report it under Known
limitations instead of improvising.

Do not modify `sources/` or `images/`. Do not commit. Do not push.
