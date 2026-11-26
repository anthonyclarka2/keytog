# Agent guidance

`keytog` is a Rust CLI for cryptographic work in the Keybase orbit. Its command
surface is undecided. `CONTEXT.md` is the source of truth for scope, decisions,
and open questions.

## Before changing behavior

- Read `CONTEXT.md` before adding a command, choosing a format, or claiming
  compatibility. When work depends on an open question, ask instead of picking a
  default.
- Read the sibling repos before implementing an interop format: `../saltpack`
  (Go implementation and specs), `../kbpgp`, `../triplesec`, and `../client`
  (protocol and CLI patterns).
- Record a settled decision in `CONTEXT.md` in the same change that makes it true.

## Verification

Run these after Rust changes and report the fresh output:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo check --workspace --all-targets --locked
```

Do not claim completion without fresh output. When a change touches the CLI,
run the binary or its entry point and confirm it starts.

## Testing

- Work test-first (`tdd`); read `testing-patterns` before choosing test shape.
- Every behavior change starts with a failing test. Every bug fix gets a
  regression test. Every feature gets unit tests plus an end-to-end or
  integration test at its seam.
- Crypto behavior gets a known-answer vector from a spec or a sibling
  implementation; a round trip through our own code proves consistency, not
  compatibility.
- A task is complete only when every affected test passes and the application
  still starts and works.

## Crypto rules

- Use vetted crates and documented formats. Hand-rolled primitives, custom KDFs,
  and ad-hoc wire formats are out of bounds.
- Keep secret material in zeroizing types and out of `Debug`, logs, error text,
  argv, and shell history. Read secrets from stdin or a file.
- Compare authenticators in constant time with the library's primitive.
- Give every command a documented exit-code contract: data on stdout,
  diagnostics on stderr, and no prompt when stdin is not a TTY.
- Add a dependency only when it removes more risk than it introduces; note the
  choice in `CONTEXT.md`.

## Subagents

- Use subagents where possible, especially for independent research, mechanical
  edits, and parallel tracks.
- Include subagent use in plans.
- Give every writing subagent its own worktree under `./.worktrees/`.

## Communication

- Say "I will", not "let me".

## Git

- `dev` is the base branch. Create or reuse a task branch in a worktree under
  `./.worktrees/`; task changes never land directly on `dev`.
- Update the task branch from the latest `dev` before starting.
- After verification, commit, push, and open a pull request targeting `dev`.
  Check for merge conflicts and fix them.
- Merge the pull request only when the user has explicitly authorized auto-merge;
  otherwise report the pull request and let the user merge. Merges to `main`
  always require explicit approval.
- After the pull request merges, delete the task branch and its worktree.
- End every commit message with this trailer on its own line, preceded by a
  blank line:

  `Co-authored-by: <harness> $MODELNAME <5565189+anthonyclarka2@users.noreply.github.com>`

  `<harness>` is the name of the agent you are running as, for example
  `OpenCode v2`, `albedo`, or `maki`. `$MODELNAME` is the model that did the
  work. The GitHub noreply form links the co-author to the account; the bare
  `username@` form does not resolve. Never substitute another identity.

## Issue workflow

1. Read the issue from GitHub.
2. Comment that the issue is in progress.
3. Create the task worktree and branch from the latest `dev`.
4. Meet the testing requirements above.
5. Commit, push, and open a pull request targeting `dev`.
6. Check for merge conflicts and fix them before continuing.
7. Comment on the issue with an implementation summary and the pull request link.
8. Inform the user. They merge unless they explicitly authorized auto-merge.
9. After the pull request merges, delete the stale branch and worktree.
10. Confirm the pull request merged, then update and close the issue.
11. Report what changed and confirm the workflow is complete.

## Feature workflow

1. Read the plan documents: `CONTEXT.md`, `plans/ROADMAP.md`, and the relevant
   `plans/PHASE-*.md`.
2. Check GitHub issues for the feature. If none exists, create one that documents
   the feature.
3. Follow the issue workflow with that issue.

## Planning documents

A behavior or decision change updates the affected `plans/PHASE-*.md`,
`plans/ROADMAP.md`, and `CONTEXT.md`. Keep them current.

## Kaomoji

Include one kaomoji from the matching mood below in chat replies to signal state or outcome; vary picks across turns. Keep code, comments, commit messages, PR descriptions, and documentation plain text.

### Outcomes (final replies)

- **Done** (normal completion): `(˶ᵔ ᵕ ᵔ˶)` `(๑˃ᴗ˂)` `ヽ(・∀・)ﾉ` `(ᵔᴥᵔ)` `(っ˘ω˘ς)` `(◕‿◕)` `(✿◠‿◠)` `(o´ω｀o)` `☻_☻` `ᶘ ᵒᴥᵒᶅ`
- **Quick** (fast or trivial answer/change): `(・ω・)ノ` `(｀・ω・´)` `(^_−)☆` `(^▽^)`
- **Long** (substantial multi-step task): `(ง ˃ᴗ˂)ง` `(๑˃ᴗ˂)✧` `(ˊᗜˋ*)✧` `o(≧∀≦)o` `(ﾉ◕ヮ◕)ﾉ*:･ﾟ✧`
- **Tired** (long debugging slog or heavy refactor): `(￣ー￣;)ゞ` `(・ω・;)ゞ` `( ˘ᴗ˘ )ﾌｩ` ``(´-ω-`)zzZ`` `_(:3 」∠)_` `(︶ω︶)` `(-＿- )ノ` `(n˘v˘•)¬`
- **Failed** (error, blocker, or unresolvable failure): `(╥﹏╥)` `(｡•︿•｡)` `(っ- ‸ – ς)` `(ಥ﹏ಥ)` `(╥_╥)` `☹_☹` `(ಠ~ಠ)` `(ಡ_ಡ)` `(ತಎತ)` `(ತ_ತ)` `(ಥдಥ)`
- **Stopped** (interrupted, canceled, or halted early): `(・_・;)` `(°ロ°)` `(￣□￣;)` `(ಠ_ಠ)` `(°Д°)`

### In-progress (status updates and transitions)

- **Preparing** (starting up / gathering context): `(・・ )` `( ・・)`
- **Thinking** (investigating / reasoning / asking a question): `( ˘ω˘ )...` `(・ω・ )?` ``(´-ω-`)`` ``(´･ω･`)!``
- **Responding** (explaining / answering): `(ˊᗜˋ )` `(˶ᵔ ᗜ ᵔ˶)` `(・ᗜ・)ﾉ`
- **Working** (editing / running tools or tests): `(˶•ᴗ•)ｶﾀｶﾀ` `(・ᴗ・ )✧` `(っ•ᴗ•)っ ･` `ヽ(･ω･)ﾉ` `(๑•ᴗ•)✧`
- **Fast** (rapid or parallelized work): `ε=ε=ᕕ( ᐛ )ᕗ` `ε=ε=┌( •_•)┘` `─=≡┏( ^o^)┛` ``ε≡ε≡ﾍ( ´∀`)ﾉ`` `─=≡Σ((( つ•̀ω•́)つ` `ε=ε=(ง •̀_•́)ง` `ε=ε=┏( >_<)┛`
- **Compacting** (summarizing / condensing): `(>_<)` `(>.<)`
- **Connecting** (waiting on a remote host, service, or external tool): `(・ω・)ﾉ ･･･` `( ˘ω˘ )～～～` `(っ•ᴗ•)っ ･ﾟ✧`
- **Stopping** (aborting / wrapping up early): `(・_・;)`