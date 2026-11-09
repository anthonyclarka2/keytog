---
description: Implement a roadmap phase end-to-end via the 9-step multi-model pipeline (plan → review → implement → review plan → critique → review → reconcile → fix → close)
agent: phase-orchestrator
---

Implement roadmap phase $ARGUMENTS using the 9-step phase pipeline.

Phase number: $ARGUMENTS
Phase directory: .phase/$ARGUMENTS/

Follow the pipeline exactly as specified in your instructions. Run the steps in order,
one foreground subagent call per step, and stop immediately if a step fails or its
artefact is missing.

If `$ARGUMENTS` is empty or is not a phase number, ask which phase to implement and do
not start.
