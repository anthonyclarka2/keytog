# S3 live compatibility (`#103`)

`crates/keytog-atproto/tests/live_s3.rs` provides the ignored `live_s3_probe` integration test for `S3ReplicaAdapter` against real S3-compatible object storage.

## Running the probe

Create an owner-only (`0600`) JSON profile file and credentials file, then pass the profile path via `KEYTOG_TEST_S3_CONFIG_FILE` (never pass credentials in argv or environment values):

```json
{
  "endpoint": "https://s3.example.test",
  "bucket": "keytog-live",
  "prefix": "vaults/live-probe",
  "region": "us-east-1",
  "credentialsFile": "/path/to/creds.json",
  "caFile": "/path/to/optional-ca.crt"
}
```

```sh
KEYTOG_TEST_S3_CONFIG_FILE=/path/to/profile.json \
  cargo test --locked -p keytog-atproto --test live_s3 -- --ignored --exact live_s3_probe --nocapture
```

For an isolated, zero-port Docker Compose run on `sulaco` using RustFS + Caddy on an internal bridge:

```sh
S3_BIN=$(cargo test --locked -p keytog-atproto --test live_s3 --no-run --message-format=json | jq -r 'select(.executable != null and .target.name == "live_s3") | .executable')
scripts/lab/test-s3 prepare
KEYTOG_LAB_S3_TEST="$S3_BIN" scripts/lab/test-s3 test
```

## Provider compatibility matrix

| Provider / Engine | Revision / Digest | Conditional PUT/DELETE (`If-Match` / `If-None-Match`) | ETag quoting | `ListObjectsV2` pagination & URL encoding | Atomic `apply_writes` & blob round-trip | Status |
| --- | --- | --- | --- | --- | --- | --- |
| RustFS (S3-compatible lab) | `ghcr.io/rustfs/rustfs@sha256:69bd3c4d8d79b74723bfd68c9fbd9085155d4d4b44a5a136d87502f3075cc68c` | Pass (`create_record`, matching `swap_cid` PUT, stale `swap_cid` rejected with `Conflict`) | Pass | Pass (5 records including `:`, `~`, `.`, `-`, `_` at `limit = 2`) | Pass (`apply_writes` batch + conflict rollback + blob upload/get) | Pass (2026-12-02 on `sulaco` via `scripts/lab/test-s3`) |
| Backblaze B2 | S3-compatible API | Not yet exercised | Not yet exercised | Not yet exercised | Not yet exercised | Blocked (requires B2 bucket credentials) |
| Cloudflare R2 | S3-compatible API | Not yet exercised | Not yet exercised | Not yet exercised | Not yet exercised | Blocked (requires R2 bucket credentials) |
