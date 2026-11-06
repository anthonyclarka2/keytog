SUBMITTED https://github.com/bluesky-social/atproto/issues/5833

# `jsonToLex` strict mode accepts CIDv0 `$link` values

**Target:** `bluesky-social/atproto`
**Package:** `@atproto/lex-json` 0.1.9 (`@atproto/lex-data` 0.1.10)
**Checked against:** published 0.1.9 and `main` on 2026-11-06
**Type:** New issue

---

## Body

### Summary

`jsonToLex(value, { strict: true })` accepts a `$link` object whose CID is
CIDv0. The AT Protocol data model requires CIDv1 links, so strict mode should
reject this value.

### Version

`@atproto/lex-json` 0.1.9, `@atproto/lex-data` 0.1.10, Node 26.

### Reproduction

```ts
import { jsonToLex } from '@atproto/lex-json'

const value = {
  $link: 'QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG',
}

console.log(jsonToLex(value, { strict: true }))
```

Actual output:

```text
{ '/': 'QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG' }
```

Expected: `TypeError: Invalid $link object`.

Strict mode does reject a malformed CID string, so the gap is specifically the
CID version.

### Why it happens

`parseSpecialJsonObject` calls `parseLexLink(input)` without forwarding the
`options` argument (`packages/lex/lex-json/src/lex-json.ts`, `main`).
`parseLexLink` calls `parseCid($link, options)`
(`packages/lex/lex-json/src/link.ts`), and `CheckCidOptions` only offers a
`flavor` check. `parseCid` accepts CIDv0 through `multiformats`.

`@atproto/lex-data`'s own `Cid` documentation says "AT Protocol uses CIDv1",
and the data model requires CIDv1 with the dag-cbor or raw multicodec and
sha2-256.

### Impact

A record with a CIDv0 link passes strict parsing and is then encoded and hashed
as if it were a valid AT Protocol record. The resulting CID is one no conforming
implementation computes, so record CIDs and attestations silently disagree
across implementations. keytog compares such CIDs and rejects CIDv0 links in its
own data-model layer, so it currently diverges from `@atproto/lex-json` here.

### Proposed fix

In `parseSpecialJsonObject`, enforce a data-model CID in strict mode, for
example by calling `parseLexLink(input, { flavor: 'dasl' })` and forwarding
`options`. Alternatively reject `cid.version !== 1` inside `parseLexLink` when
strict. Add a test with the CIDv0 above and keep the existing malformed-string
test.

### Notes

No existing issue in `bluesky-social/atproto` matched `parseCid`, `CIDv0`, or
`$link` when searched on 2026-11-06.
