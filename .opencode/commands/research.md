---
description: Research a topic thoroughly and produce a folder with an index document, section files, cited source notes, and verified, attributed images.
agent: research-orchestrator
---

Research this topic thoroughly: $ARGUMENTS

Topic: $ARGUMENTS

Run the 12-step research pipeline exactly as specified in your instructions:
plan, critique the plan, inventory existing material and find gaps, gather
sources in parallel, collect and verify images, audit the images, plan the
sections, write the sections in parallel, write the index, fact-check, revise,
and publish the manifest.

Resolve the run mode before starting:
- If `$ARGUMENTS` contains `--extend`, run in `extend` mode — preserve existing
  sources, images, and sections; fill gaps only.
- If it contains `--refresh`, run in `refresh` mode — reuse sources and images,
  but rewrite every section and the index.
- If it contains `--rebuild`, confirm with the user, archive the old folder,
  and run as a fresh build.
- If the folder does not exist, run as a fresh build.
- If the folder exists and no flag is given, run in `extend` mode and state
  clearly what already existed.

Strip the flags from the topic before deriving the slug.

Create the folder `research/<slug>/` with `working/`, `sources/`, `images/`,
and `sections/`.

Stop immediately if a step fails, and report what failed and what you would do
next. Do not publish a document with missing citations, unverified images, or
unresolved fact-check findings.

If `$ARGUMENTS` is empty, ask what to research and do not start.
