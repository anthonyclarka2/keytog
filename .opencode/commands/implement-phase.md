---
description: Implement a roadmap phase end-to-end via the 7-step multi-model pipeline (plan → review → implement → review → reconcile → fix → close)
agent: phase-orchestrator
---

Implement roadmap phase $ARGUMENTS using the 7-step phase pipeline.

Phase argument: $ARGUMENTS
Phase directory: `.phase/phase<N>/`, for example `.phase/phase4/`

Follow the pipeline exactly as specified in your instructions. Run the steps in order,
one foreground subagent call per step, and stop immediately if a step fails or its
artefact is missing.

Normalise `$ARGUMENTS` first: accept `4`, `phase 4`, or `phase4` as phase 4. The phase
directory always concatenates `phase` and the number with no space and no separator.
If `$ARGUMENTS` is empty, ambiguous, or not a single positive integer after
normalisation, ask which phase to implement and do not start.
