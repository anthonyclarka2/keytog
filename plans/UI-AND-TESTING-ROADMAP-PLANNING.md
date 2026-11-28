# UI planning

A recent branch had some discussions of how to graphically represent the keys and permissions associated with this project. It changed the behaviour of the application somewhat, in that now a user has to pass through the outer zones to be able to access the inner ones. This is shown in `docs/prototypes/containment/account-levels.svg` which was part of the `codex/ui-containment` branch

## Discussion

Users need a graphical representation of where their data is stored, who has access to it, and how their data is protected. Displaying the town/castle/keep as concentric rings may fit the *human concept* of the way the data is stored, but it can also confuse because containment can imply inheritance. This is why item 1 in goals exists, to remove that confusion by matching user intuition.

For example: "To access the castle, I must walk through the town." Despite it being fully possible to allow a key access to *only* the castle, we take the extra step of simulating the user's internal model by "walking" them through town first by requiring a town access key.

We don't allow secret passages that bypass the town or the castle. Again, we match the human mental model of the town, castle, and keep.

This also matches the original Tog model, of the castle being where your family and friends are allowed, but the keep remaining private and secure.

Permission to access the castle is given from the keep, in other words the keep stores the records of the castle's groups, permissions, access, etc.
Likewise, permission to access the town is given from the castle, using authority delegated from the keep.

## Goals

1. Start the test lab and verify basic functionality. (github issue 110 and file `plans/ATPROTO-TEST-LAB.md` which uses remote Linux ssh host `sulaco`)
2. Modify the encryption features such that to access the castle, an account must first have town access. To access the keep, the user must first have castle and town access. However, the keep key will automatically grant access to those zones by virtue of being the most privileged key. Enumerate the features in this item from the discussion above and clarify every point with the project creator.
3. Create documentation
4. Create an API boundary such that when the user interfaces are created, they are separated and abstracted from the internal features of the project.
5. Create a Ratatui TUI.
6. Create a Tauri GUI.

## Plan

1. Close off the previous phases and roadmap, archive them, including out of date documentation.
2. Create a new branch from `dev` named `user-interface`, use that branch as the base for all UI work in this new roadmap.
3. Create a new branch from `dev` named `live-testing`, use that branch as the base for all testing work in this new roadmap.
4. Brainstorm UI features.
5. Fill out the features, record decisions.
6. Create new roadmap.
7. Create new phases from new roadmap.

## Skills Required

## Agent Workflow

Use several highly skilled models to perform the brainstorm, planning, and review of the plan.
Use cheaper models to implement, as usual.