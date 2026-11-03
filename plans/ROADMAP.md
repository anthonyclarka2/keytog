# Roadmap (provisional)

**Status:** Provisional. Scope is not settled. This roadmap exists so the
research in `plans/RESEARCH-atproto-keybase.md` has a place to land.

## Phase 0 — Verification and decisions

**Goal:** turn the research into a decision-complete Phase 0 log.

- Answer the principal questions in `plans/RESEARCH-atproto-keybase.md` §9, or
  accept the provisional defaults.
- Verify the operator-specific questions in §8 against the target PDS.
- Run a Rust spike: ATProto login, CAR parse, HPKE wrap/unwrap, AEAD chunk
  round-trip.
- Approve the revised key hierarchy (independent keep) and the town head/log
  design.

**Exit:** no open question blocks Phase 1; the threat model and leak profile are
written down.

## Phase 1 — Crypto core and container

**Goal:** a pure, test-covered core that maps bytes to bytes.

- `keytog-core`: HPKE wrapping, AEAD, HKDF, nonce handling, padding, AAD.
- Container decision: age STREAM-style or `tck-frame/v1` with a written spec.
- Known-answer vectors and property tests (reorder, truncation, AAD mismatch).

**Exit:** vectors pass; tampering is detected; no custom primitives.

## Later phases (provisional)

2. Town: manifest/head/log, TAK, attestations, anchor, verifier.
3. Ramparts: grants, member directory, revocation, optional Spaces.
4. Keep: independent hierarchy, device wraps, Shamir, recovery drill.
5. Backup/restore: public CAR + blobs, space STAR + blobs, key backup.
6. Adversary simulation and independent crypto review.
7. Documentation and UX.

Out of scope unless the principal says otherwise: a full Keybase-compatible
server, a Keybase client bridge, chat/git/wallet, PGP, and production reliance
on the Spaces alpha.

See `plans/RESEARCH-atproto-keybase.md` for evidence, corrections, and the
questions that can change this roadmap.
