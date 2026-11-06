SUBMITTED https://github.com/mikelodder7/vsss-rs/issues/26#issuecomment-6680342549

# Comment on `vsss-rs` issue #26

**Target:** `mikelodder7/vsss-rs` issue #26
**Version:** `vsss-rs` 6.0.1
**Checked against:** published 6.0.1 and `main` on 2026-11-06
**Type:** Comment (not a new issue)

---

## Body

Additional evidence on 6.0.1 for the GF(256) byte-splitting path, which is
separate from the curve `split_secret` path in the original report.

`Gf256::split_bytes_with_participant_generators` (`src/gf256.rs`) and
`Gf256::split_bytes_with_participant_ids_iter` both build:

```rust
let mut polynomial = <Vec<GfShare> as Polynomial<GfShare>>::create(threshold);
for b in secret {
    let share = IdentifierGf256(Gf256(*b));
    polynomial.fill(&share, &mut rng, threshold)?;
    // evaluate_in_place for each participant
}
```

`Polynomial::fill` (`src/polynomial.rs`) writes each secret byte into
coefficient 0:

```rust
*repr[0].value_mut() = intercept.clone();
```

The `Vec<GfShare>` is dropped normally when the function returns. The
`Polynomial` representation has no `Drop` or `ZeroizeOnDrop`, so coefficient 0
(the secret byte) and the random coefficients are not wiped. The `zeroize`
feature on 6.0.1 does not change this. The same applies to `split_bytes`, which
delegates to `split_bytes_with_participant_generators`, and to the stream
variant, which delegates to the iterator variant.

This is the same root cause as the original report, but it reaches every caller
of the public `Gf256::split_bytes_*` helpers, not only the curve
`split_secret*` functions.

keytog works around this by driving `Polynomial` directly and keeping the
polynomial in `Zeroizing`, but other callers of the helpers are exposed.

Suggested fix: keep the polynomial in `Zeroizing<Vec<GfShare>>` inside the
helpers, or add a `Drop`/`ZeroizeOnDrop` implementation for the polynomial
representation under the `zeroize` feature. A regression test could use the
same scanning-allocator approach as the original report against
`Gf256::split_bytes`.
