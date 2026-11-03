# Context: keytog

`keytog` is a Rust command-line tool for cryptographic work in the Keybase
ecosystem. It does not exist yet: the repository has no manifest and no code.
Scope is deliberately open. What is fixed is the operating posture: Rust, real
interoperability where compatibility is claimed, vetted cryptography, and
careful handling of secrets.

## Status

- Pre-scaffold. No `Cargo.toml`, source tree, tests, or releases.
- No command surface, input format, or output format has been agreed.
- Nothing here authorizes a compatibility claim. A format is compatible when it
  passes known-answer vectors from the format's spec or a sibling implementation.

## Non-negotiables

| Area | Rule |
| --- | --- |
| Language | Rust. Edition, MSRV, and crate layout are chosen at scaffold time. |
| Cryptography | Library primitives only. No custom constructions, KDFs, or wire formats. |
| Compatibility | Claim a format only after it passes that format's test vectors. |
| Secrets | Zeroize buffers; keep secrets out of `Debug`, logs, errors, argv, and shell history. |
| CLI contract | Machine-readable data on stdout, diagnostics on stderr, documented exit codes, no prompt in non-TTY mode. |
| Dependencies | Audited, maintained crates; every new crypto dependency is justified under Decisions. |

## Ecosystem terms

- **Keybase**: identity and end-to-end encryption service; `../client` is its
  client and protocol repository.
- **saltpack**: Keybase's chunked message format built on NaCl, with binary and
  armored encodings. Specs and a Go implementation are in `../saltpack`.
- **kbpgp**: Keybase's PGP implementation, in `../kbpgp`.
- **triplesec**: Keybase's legacy encryption format, in `../triplesec`.
- **Armor**: textual framing for binary ciphertext. saltpack uses a base62
  variant with period markers rather than PGP's base64.

## Shape (proposal, not a decision)

The scopes still on the table share a shape:

- A pure core that maps bytes to bytes and never touches the terminal,
  filesystem prompts, or network.
- A thin CLI adapter that parses arguments, reads inputs, calls the core, and
  formats output and exit codes.
- Key and identity handling behind a storage seam, so formats can change without
  rewriting commands.

Build this only after the scope question is settled. It is a discussion
placeholder, not an architecture commitment.

## Decisions

| Decision | Choice | Why |
| --- | --- | --- |
| Language | Rust | User choice for a portable single-binary CLI. |
| Initial scope | Undecided | User has not chosen between saltpack operations, key conversion, and broader tooling. |
| Scope authority | This file | Agents must not infer a command surface from the repository name. |
| Interop evidence | Spec vectors or a sibling implementation | Round-tripping against our own code proves consistency, not compatibility. |
| Documentation split | `AGENTS.md` for rules, `CONTEXT.md` for project truth | Keeps always-loaded instructions short and durable context separate. |

## Open questions

1. **Scope**: saltpack encrypt/sign/verify, Keybase key export/import, a broader
   crypto toolbox, or something else?
2. **Compatibility targets**: which saltpack versions and message types, and does
   anything need to match kbpgp or triplesec?
3. **Network**: offline-only, or does the tool talk to Keybase servers?
4. **Key storage**: passphrase-derived keys, OS keychain, files, or an SSH/GPG
   agent?
5. **Identity**: does the tool resolve Keybase users, or only operate on local
   key material?
6. **Platforms**: macOS only, Linux, Windows, or all three?
7. **Distribution**: single binary, Homebrew, crates.io, or none yet?
8. **Layout**: one crate with `lib` + `bin`, or a workspace that grows?
9. **License**: undecided. Choose before publishing.
10. **Name**: confirm `keytog` is both the binary and the crate name.

Resolve these in conversation, then move the answer to Decisions.

## Near-term sequence

1. Settle scope and compatibility targets; answer questions 1 and 2 first.
2. Scaffold the smallest crate that supports the chosen scope.
3. Add the first known-answer vector test before the first command.
4. Write `plans/ROADMAP.md` once there is more than one phase of work.

This file records settled decisions and open questions, not implementation
detail. Update it in the same change that changes a decision.
