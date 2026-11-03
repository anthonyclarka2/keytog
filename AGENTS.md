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

Run these after Rust changes, once the crate exists:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo check
```

Do not claim completion without fresh output. Every bug fix gets a regression
test. Crypto behavior gets a known-answer vector from a spec or a sibling
implementation; a round trip through our own code proves consistency, not
compatibility.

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

## Workflow

- Use `rust-skills`, `tdd`, `codebase-design`, and `caveman` for this repo. Use
  `writing-for-agents` when editing this file or `CONTEXT.md`.
- Prefer small, targeted changes. Read a file before writing it.
- Keep `plans/ROADMAP.md` and `plans/PHASE-*.md` current once plans exist; a
  behavior or decision change updates them and `CONTEXT.md`.
- Commit after a task with a descriptive message.
