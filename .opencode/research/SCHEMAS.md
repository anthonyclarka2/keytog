# Research artefact schemas

Read this file completely before writing any research artefact. Follow it exactly.
Every downstream step parses these formats, so a deviation breaks the pipeline.

## Folder layout

    research/<slug>/
    ├── index.md            <- generated entry point: orientation, key findings, TOC, gallery
    ├── manifest.md         <- inventory of every file produced
    ├── sections/           <- the research prose, one file per section
    │   ├── 01-<slug>.md
    │   ├── 02-<slug>.md
    │   └── ...
    ├── working/            <- pipeline artefacts (numbered, internal)
    ├── sources/
    │   ├── register.md     <- the source table
    │   └── NN-<slug>.md    <- one note file per source
    └── images/
        ├── catalogue.md    <- the image table
        ├── ATTRIBUTION.md  <- ready-to-paste attribution per image
        └── NN-<slug>.<ext> <- the image files

`<slug>` is lowercase, ASCII, hyphen-separated, max 60 chars.

## RELATIVE PATH RULES — read this twice

Every path is relative to the file that contains the reference. Two levels of
depth exist, and mixing them up is the single most common failure in this
pipeline.

| Referenced thing | From `index.md` (folder root) | From `sections/NN-slug.md` |
|---|---|---|
| An image | `images/01-alps.jpg` | `../images/01-alps.jpg` |
| Another section | `sections/02-geology.md` | `02-geology.md` |
| The source register | `sources/register.md` | `../sources/register.md` |
| The image catalogue | `images/catalogue.md` | `../images/catalogue.md` |
| A working artefact | `working/03-inventory.md` | `../working/03-inventory.md` |

Never use an absolute path. Never use `../../`.

## Source note file format — sources/NN-<slug>.md

    ---
    source_id: S1
    title: "<exact title of the page or document>"
    url: "<canonical URL you actually fetched>"
    publisher: "<organisation or person>"
    date_published: "<YYYY-MM-DD or unknown>"
    date_accessed: "<YYYY-MM-DD>"
    source_type: primary | secondary | tertiary
    covers: SQ1, SQ3
    reliability: "<one line: why this source can be trusted, or what limits it>"
    ---

    # <title>

    ## Summary
    Two to four sentences on what this source actually says.

    ## Key excerpts
    Direct quotes that support the facts below. Quote exactly. Add a locator
    (section heading, paragraph number, or timestamp) after each quote.

    > "<exact quote>" — <locator>

    ## Facts extracted

    | Fact ID | Statement | Supported by |
    |---|---|---|
    | F1 | <a single checkable claim> | <quote or section> |

    ## Conflicts
    Claims where this source disagrees with another source. Name the other source.
    If none, write "None identified."

    ## Gaps
    What this source does NOT establish, even though a reader might assume it does.

`covers` lists the sub-question IDs (SQ1, SQ2, ...) this source supports, from
the research plan. It is how the inventory step knows what a re-run already has.
Comma-separated, no brackets. If a source supports none specifically, write `covers: none`.

## Source register — sources/register.md

    | ID | Title | Publisher | Published | Accessed | Type | Covers | URL | Notes |
    |---|---|---|---|---|---|---|---|---|

Every source in the register must have a corresponding note file, and vice versa.
Every fact used in any file must trace to a source_id in this register.

## Section plan format — working/05-section-plan.md

    | Section | File | Title | Answers | Feeds from | Images | Target words | Key claim | Cross-refs |
    |---|---|---|---|---|---|---|---|---|

- `Section` — `SEC1`, `SEC2`, ...
- `File` — `01-<slug>.md` (bare filename, not a path)
- `Answers` — the SQ IDs the section is responsible for
- `Feeds from` — the source IDs (S1, S7, ...) that feed this section
- `Images` — the image IDs (I1, I4, ...) to embed, or `none`
- `Target words` — a number, so sections come out roughly equal in length
- `Key claim` — one sentence: the single thing this section must establish
- `Cross-refs` — other SEC IDs it should link to

Plan 4 to 8 sections. Fewer than 4 means the document will sprawl; more than 8
means the sections stop being individually useful.

## Section file format — sections/NN-slug.md

    # <Section number>. <Title>

    <Opening paragraph: what this section establishes and why it matters.>

    ## <Subsection heading>

    <Prose.>

    ![<Alt text>](../images/NN-slug.jpg)

    *<Caption: what the picture shows and why it is here.>*
    <Attribution line: title, author, source, licence.>

Rules:
- Exactly one `#` H1, matching the section title in the section plan.
- H2 and below for subsections. Never skip a level.
- Images use `../images/...`.
- Cross-references to other sections use the bare filename: `[§3](03-geology.md)`.
- Never repeat the orientation or citation-scheme explanation that belongs in
  `index.md`. A reader should be able to read one section cold.

## Image file format

Filenames: `NN-<slug>.<ext>` where NN is a two-digit sequence starting at 01,
`<slug>` is a short kebab-case description of the subject, and `<ext>` matches
the actual bytes (jpg, png, or webp). Never rename an image to imply it shows
something it does not.

## Image catalogue — images/catalogue.md

    | ID | File | Subject | Description | Source page | Original URL | Author | Licence | Licence URL | Attribution required | Dimensions | Bytes | SHA-256 | Verified by |
    |---|---|---|---|---|---|---|---|---|---|---|---|---|---|

- `Subject` — what the picture actually shows, in plain words.
- `Description` — one sentence on why this picture is representative.
- `Source page` — the human-readable page describing the file.
- `Original URL` — the direct file URL.
- `Licence` — the licence short name exactly as the source states it.
- `Attribution required` — `yes` / `no`.
- `Dimensions` / `Bytes` — from the API response.
- `SHA-256` — hash of the downloaded bytes, computed locally.
- `Verified by` — `read` (visually inspected) or `unverified`.

## Image attribution file — images/ATTRIBUTION.md

For each image, a block ready to paste:

    ## I1 — <subject>

    - Title: <title>
    - Author: <author>
    - Source: <source page URL>
    - Licence: <licence> (<licence URL>)
    - Attribution: "<the exact attribution string required by the licence>"

## Citation format

- Sources are cited inline as `[S1]`, `[S2]`. Never as bare URLs.
- Images are cited inline as `[I1]`, `[I2]`.
- Citations are **project-global**: `[S1]` means the same thing in every section.
- Every citation must resolve to an entry in `sources/register.md` or
  `images/catalogue.md`. A citation with no target is a defect.
- Every factual sentence carries a citation. General framing or your own
  analysis sentences do not need one, but must not assert new facts.
- Images are embedded as `![Alt text](<relative path>)` followed by a caption
  line ending with the image's citation and attribution.

## Verification ledger

Any step that checks something records it as:

    | Check | Method | Result |
    |---|---|---|

Methods: `read` (file or image inspected), `api` (programmatic check), `grep`
(text search), `shell` (command output). Never record a check you did not run.

## Run modes

Every step receives a mode and must obey it:

- `build` — nothing pre-exists. Create everything.
- `extend` — existing artefacts are preserved. Fill gaps only. Never overwrite
  an existing section file, source note, or image.
- `refresh` — reuse existing sources and images. Rewrite all sections and the
  index from the full corpus.

In `extend` mode, if existing content needs to change, record the required
change in the step's report; do not make the change.
