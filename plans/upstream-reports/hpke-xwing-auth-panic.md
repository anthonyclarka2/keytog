SUBMITTED https://github.com/rozbb/rust-hpke/issues/127

RESULT: Repository owner does not accept LLM reports.

# XWing panics on authenticated mode instead of returning `HpkeError`

**Target:** `rozbb/rust-hpke`
**Version:** `hpke` 0.15.1
**Checked against:** published 0.15.1 and `main` on 2026-11-06
**Type:** New issue

---

## Body

### Summary

`hpke::kem::XWing` panics when an authenticated operation mode is selected.
`KemTrait::encap_with_rng` and `KemTrait::decap` both return
`Result<_, HpkeError>`, but use `assert!` for the `sender_id_keypair` /
`pk_sender_id` `Some` case. A caller that selects `OpModeS::Auth` or
`OpModeR::Auth` crashes instead of receiving an error.

### Version

`hpke` 0.15.1 (also present on `main`).

### Location

`src/kem/xwing.rs`:

- `impl KemTrait for XWing::decap`: `assert!(pk_sender_id.is_none(), ...)`
- `impl KemTrait for XWing::encap_with_rng`: `assert!(sender_id_keypair.is_none(), ...)`
- The test-only `TestableKem::encap_det` has the same assert.

### Reproduction

```rust
use hpke::kem::{Kem, XWing};

// Build a recipient keypair and a sender keypair, then:
let _ = XWing::encap_with_rng(
    &recipient_pk,
    Some((&sender_sk, &sender_pk)),
    &mut rand::rng(),
);
```

The call panics with:

```text
X-Wing doesn't support authenticated encapsulation. Use Base or Psk operation mode.
```

The equivalent `decap` call with `Some(&sender_pk)` panics as well. Selecting
`OpModeS::Auth` / `OpModeR::Auth` in the HPKE setup path reaches the same
asserts.

### Expected behavior

Return `Err(HpkeError::ValidationError)` (or a dedicated unsupported-mode
variant) so a generic HPKE configuration can fail closed. The `# Panics` section
documents the current behavior, but the `Result` return type and the public
`OpMode` enum still imply a recoverable error.

### Impact

keytog uses Base mode only and pins the current behavior with
`xwing_panics_on_authenticated_encapsulation` in its KAT suite. Other callers,
especially code that selects an operation mode from configuration, can crash the
process on a valid enum value. A library should not turn a user-selectable mode
into a process abort when its API already has an error channel.

### Proposed fix

Replace the asserts in `decap` and `encap_with_rng` with an error return, add a
test that XWing + Auth mode returns `Err`, and update the `# Panics` docs. If a
new error variant is preferred, add one rather than overloading an unrelated
variant.
