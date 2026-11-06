SUBMITTED https://github.com/bluesky-social/atproto/issues/5832

# `jsonToLex` non-strict mode leaves malformed `$bytes` as a plain map

**Target:** `bluesky-social/atproto`
**Package:** `@atproto/lex-json` 0.1.9 (`@atproto/lex-data` 0.1.10)
**Checked against:** published 0.1.9 and `main` on 2026-11-06
**Type:** New issue

---

## Body

### Summary

`jsonToLex` defaults to `{ strict: false }`. In that mode a malformed `$bytes`
object is returned as an ordinary one-key map instead of being rejected. A
consumer that encodes the result to DAG-CBOR hashes the literal map
`{"$bytes": "..."}`, which is not the AT Protocol data-model encoding of binary
data.

### Version

`@atproto/lex-json` 0.1.9, `@atproto/lex-data` 0.1.10, Node 26.

### Reproduction

```ts
import { jsonToLex } from '@atproto/lex-json'

for (const bytes of ['AAEC!w==', 'AAECAw=']) {
  console.log(jsonToLex({ sig: { $bytes: bytes } }))
}
```

Actual output for both inputs:

```text
{ sig: { '$bytes': 'AAEC!w==' } }
{ sig: { '$bytes': 'AAECAw=' } }
```

Strict mode rejects both with `TypeError: Invalid $bytes object`. The first
string contains a character outside the base64 alphabet; the second has invalid
padding.

### Why it matters

Record CIDs are hashes of the data-model encoding. A corrupt byte string that is
left as a map still produces a valid-looking CID, but one computed over the
reserved-key map rather than a byte string. That makes corruption silent in the
default path: the record round-trips through JSON, then hashes to a CID no
conforming implementation produces.

### Expected behavior

Either:

1. Reject a `$bytes` key whose value is not a string or does not decode as
   base64, even when `strict` is false; or
2. Make strict mode the default, and document non-strict mode as an explicit
   lossless-JSON mode that callers must not use before hashing.

### Proposed fix

`parseLexBytes` already returns `undefined` for an invalid sentinel. In
`parseSpecialJsonObject`, treat a present `$bytes` key as reserved in both
modes: throw for a non-string or undecodable value, and only fall back to an
ordinary map when the key is absent. Add padded and unpadded invalid-base64
vectors.

### Notes

This may be deliberate lossless-JSON behavior. If non-strict mode is intended to
accept arbitrary JSON, please document that objects with reserved keys are not
data-model values and should not be hashed. keytog rejects these inputs in its
data-model layer, so it currently diverges from `@atproto/lex-json` in the
default mode.
