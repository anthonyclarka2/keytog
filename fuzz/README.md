# keytog fuzz targets

`fuzz/` is a standalone cargo-fuzz crate, excluded from the main workspace. It
never contributes to workspace `Cargo.lock`, `cargo deny`, or MSRV checks.

## Targets

| Target | Parser family |
| --- | --- |
| `repo_car` | `keytog_core::car::verify_repo_car` |
| `star_headers` | `verify_space_repo_star` and the RFC 9421 header verifiers |
| `record_json` | Town, Castle, and Keep record JSON decoders |
| `encrypted_headers` | `CKP1`, `KBP1`, and `KIP1` payload headers |
| `local_archive` | `LocalRecordArchiveV1` import |
| `backup_manifest` | `BackupManifest` JSON import and validation |
| `space_oauth_json` | Space policy/member JSON, bounded OAuth token-response parsing, and OAuth scope parsing |

## Corpora

- `corpus/<target>/` holds small deterministic seed inputs.
- `regressions/<target>/` holds known bad or edge-shaped inputs found by fuzzing.
- The `space_oauth_json` corpus includes a valid token response, and its
  regressions include malformed token JSON; both replay through the bounded
  parser used by production OAuth login and refresh.
- `corpus/star_headers/valid_mac_with_record.star` is framed as a big-endian
  `u32` archive length, the archive bytes, then NUL-separated
  `Signature-Input`, `Signature`, and `Atproto-Space-Commit` values. It carries
  a valid commit MAC under the target's fixed `[0x11; 32]` secret, so replay
  reaches record parsing and the LtHash gate.
- `crates/keytog-core/tests/integration/fuzz_corpus.rs` and
  `crates/keytog-atproto/tests/integration/fuzz_corpus.rs` replay every
  checked-in file under `cargo test --workspace --locked` with normal parser
  limits.

## Running

```sh
cargo +nightly fuzz run repo_car -- -max_total_time=60 -runs=2000
```

`.github/workflows/*.yml.disabled` remain disabled; nightly fuzzing runs on
`sulaco`/local via `scripts/lab/fuzz-nightly` (`just fuzz-smoke`) across all 7
targets with `-runs=2000 -max_total_time=60 -timeout=10 -rss_limit_mb=2048`. A
crash artifact is promoted into `fuzz/regressions/<target>/` with
`just fuzz-promote <target> <artifact>` before any fix lands.
