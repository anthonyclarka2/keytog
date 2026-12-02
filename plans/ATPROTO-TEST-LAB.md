# Isolated AT Protocol test lab

Reviewed 2026-11-26. The reference lab uses Docker Compose on sulaco, an
x86-64 Linux host. Its containers share an internal bridge, private DNS,
verified HTTPS and a private PLC directory. Four disposable accounts span two
reference PDS instances. The optional Spaces profile adds a third PDS and two
accounts. Keep the test client on that bridge with the sandbox's public CA.
The lab publishes no ports and needs no host DNS, system CA or tailnet
configuration changes. Initial preparation uses the host's network to fetch
source, Deno packages and container images. Test containers use the private
network during execution.

## PDS review

| Project | What to test |
| --- | --- |
| Bluesky reference PDS | First lane for public records, blob upload and association, repo CAS, and signed CAR export. Atmosphere in a Box v0.7.6 pins `0.4.5069` by digest. The production installer uses host networking. The private lab uses the upstream application's container image. [Reference PDS](https://github.com/bluesky-social/pds) · [Production Compose](https://github.com/bluesky-social/pds/blob/main/compose.yaml) |
| Atmosphere in a Box | Sandbox for the Bluesky implementation, with Caddy, CoreDNS, PLC, seeded test accounts and optional lexicon authority. Use the minimal footprint for direct PDS tests. The bundled Spaces alpha digest predates the November 12 contract. The lab accepts an explicit newer preview image digest. [Pinned source](https://tangled.org/kandake.africa/atmosphereinabox/tree/2e32071102d4c89a8981f2fe592f504848f80799) · [Connectivity](https://tangled.org/kandake.africa/atmosphereinabox/blob/2e32071102d4c89a8981f2fe592f504848f80799/docs/connectivity.md) |
| Bluesky Spaces preview and Public Beta | The November 24 alpha image reports source revision `1f510f8e36a973f6fd055da349b586918805ae66`. Use it for preview qualification. The December 1 Public Beta is a separate gate for the published image and KEM migration. Use fresh preview and beta state and a disposable stable-to-beta account only for the migration test. [November 12 reference implementation](https://github.com/bluesky-social/atproto/commit/d4def6e9f521896ed8222f576d54923d00b5fbeb) · [Preview source](https://github.com/bluesky-social/atproto/commit/1f510f8e36a973f6fd055da349b586918805ae66) · [Beta announcement](https://atproto.com/blog/getting-ready-for-the-spaces-public-beta) |
| Cocoon | Independent Go PDS with SQLite, a configurable PLC URL and experimental November 12 Spaces support. First qualify public CRUD, CAS, CAR and blob behavior. For Spaces, check custom lexicon resolution and staged-blob visibility. Its pinned docs describe differences in app-password support and serving staged blobs before a private record associates them. [Configuration](https://github.com/haileyok/cocoon/blob/ec9eb1809820faeb8a991eb2221112a0df8cc289/README.md) · [Spaces notes](https://github.com/haileyok/cocoon/blob/ec9eb1809820faeb8a991eb2221112a0df8cc289/docs/spaces.md) |
| Tranquil, rsky | Rust alternatives for a future public-repository lane. Tranquil uses Postgres and has an independent OAuth implementation. rsky provides separate PDS and relay components. Qualify capabilities per pinned build. The beta announcement names operators and gives no guarantee about a specific alternative implementation. [Tranquil](https://tangled.org/tranquil.farm/tranquil-pds) · [rsky](https://github.com/blacksky-algorithms/rsky/tree/main/rsky-pds) |
| millipds, Arroba, Cirrus, Custos | Secondary options for distinct seams. millipds keeps PLC rotation keys outside the PDS. Arroba is a Python implementation with public repo, MST and sync support. Cirrus targets a single user on Cloudflare Workers. Custos has external identity/signing flows and its own interoperability suite. [millipds](https://tangled.org/retr0.id/millipds/blob/c61701abe28801a03e712fa42b6f72e302e011a3/docs/ACCOUNTS.md) · [Arroba](https://github.com/snarfed/arroba) · [Cirrus](https://github.com/ascorbic/cirrus) · [Custos](https://tangled.org/malpercio.dev/ezpds) |

Eurosky's u-at-proto is another Compose sandbox. Its Relay and AppView suit
later public event-propagation tests. Bluesky's in-process `dev-env` is suited
to fast upstream-style PDS tests. The first keytog lab uses persistence and
direct XRPC so it can later test restarts, source loss and storage behavior.
[u-at-proto](https://github.com/eurosky-social/u-at-proto) ·
[Bluesky dev-env](https://github.com/bluesky-social/atproto/tree/main/packages/dev-env)

## Run on sulaco

Use Bash, Git, jq, flock, Deno 2.8 or newer, and a running Docker Engine with
Compose `--wait` support. Run from the keytog worktree on sulaco.

```sh
scripts/lab/network up
scripts/lab/network test
scripts/lab/network status
scripts/lab/network down
```

`up` downloads the pinned sandbox checkout (override the clone URL with
`KEYTOG_LAB_UPSTREAM`, still verified against the pinned commit), builds the
helper image, waits for services, seeds accounts and verifies them. `test`
checks that the private network and required services are running and uses those
accounts for TLS, handle and DID resolution, and a synthetic public-record
write/read. `status` reports the lab directory, project name, subnet, profile,
network state, running containers, and seeded account handles/DIDs without
printing credentials. `down` removes the project's containers and network and
retains account data for restart. `down --purge` also removes project volumes,
generated account state, and wrapper pin/override files. The upstream source,
Deno cache, images and CA files remain available for repeated runs. Account
passwords and the CA private key are under the lab's private
`atmosphereinabox/state`. Failed account operations leave a private log inside
the lab directory.

The default lab directory is `.keytog-lab` under the worktree. Use a distinct
`KEYTOG_LAB_DIR` and a free `KEYTOG_LAB_SUBNET` for each concurrent lab on the
same daemon. The default subnet is `172.30.249.0/24` and is selected when the
lab is first created. Keep using the same directory and Docker context when
running `test` and `down`.

### Spaces preview

Use a fresh lab directory and subnet. The image should be the official
Node-based reference PDS image pinned by digest. The image selection is saved
with that lab. Its stock public PDSs remain available for cross-PDS accounts.

```sh
export KEYTOG_LAB_DIR="$PWD/.keytog-lab/spaces-preview"
export KEYTOG_LAB_SUBNET=172.30.248.0/24
export KEYTOG_LAB_SPACE_IMAGE=ghcr.io/bluesky-social/atproto@sha256:7edcfdfe1c6e2638de00b1d718d8702bce321389595711aab9f8008b3e269350
scripts/lab/network up
scripts/lab/network test
scripts/lab/network down
```

The preview probe checks that the Spaces XRPC route requires authentication
and that a test account's local PLC DID document contains `#atproto_kem`.
Authenticated command execution uses a separate test with scoped tokens.

### Offline reference Spaces replay

Prepare a fresh Linux/amd64 lab directory with a free subnet. Preparation may
fetch the pinned Atmosphere in a Box source, its locked Deno packages and OCI
images. The replay uses the cached runner, the preview image by digest and the
[digest-pinned support images](../scripts/lab/spaces-replay.yaml). A runner
image ID mismatch or missing image fails before startup. Startup uses
`--pull never --no-build` and the containers run on an internal-only bridge
with no published ports.

```sh
export KEYTOG_LAB_DIR="$PWD/.keytog-lab/spaces-replay"
export KEYTOG_LAB_SUBNET=172.30.248.0/24
export KEYTOG_LAB_SPACE_IMAGE=ghcr.io/bluesky-social/atproto@sha256:7edcfdfe1c6e2638de00b1d718d8702bce321389595711aab9f8008b3e269350
scripts/lab/network prepare
scripts/lab/network up --offline
scripts/lab/network test-spaces
scripts/lab/network down --purge
```

Replay seeds nine disposable identities across three PDSs. The Space owner,
member and outsider each have a local PLC identity with a KEM key. The public
lane hosts the Keytog lexicons under a private DNS delegation. The OAuth
client metadata is served at `keytog.atmosbox.internal` over the lab CA.
The runner acquires scoped DPoP tokens using PAR and PKCE S256. Credentials
are written to owner-only files in its disposable container. The matrix
creates and deletes its own synthetic Spaces and records. Use a fresh account
or purge the fixture if an interrupted run leaves a Keep Space behind.

The preview and Public Beta (`@atproto/pds@0.6.1`, `fe4a2fe44c68`) emit
`at:space/<did>/<type>/<key>` references, which Keytog now parses and formats
across `keytog-core::star`, `SpacePdsAdapter`, `RecordRoute::Space`, and
`keytog space`. To run the live STAR compatibility gate on `sulaco`, build
`cargo test --locked -p keytog-atproto --test live_space_star --no-run` on
Linux, set `KEYTOG_LAB_STAR_TEST` to the test executable printed by Cargo, and
run `scripts/lab/network test-spaces`. The wrapper fails if that explicitly
enabled verification fails.

### CLI scenarios

```sh
cargo build --package keytog-cli --locked
scripts/lab/test-encryption
scripts/lab/test-spaces
```

`test-encryption` creates a disposable local vault, verifies public Town
publish/list, and checks Castle and Keep writes against byte-for-byte
plaintext readback and a canary scan of the local replica. Missing records
must fail without producing a plaintext output file. Independent crypto
known-answer vectors remain in the Rust suite.

`test-spaces` covers zone, protected-input and typed-deletion guards.
`test-spaces --live` is the authenticated scenario for a prepared client
inside the isolated bridge. The client needs keytog with private CA trust
and jq. Supply the lab PDS URL, two fresh local PLC DIDs, a same-origin
`/oauth/token` endpoint and the private OAuth client metadata URL through
`KEYTOG_SPACE_{PDS_URL,OWNER_DID,MEMBER_DID,TOKEN_ENDPOINT,CLIENT_ID}`.
Optionally set `KEYTOG_SPACE_ISSUER` and `KEYTOG_SPACE_AUTHORITY` (both default
to `KEYTOG_SPACE_PDS_URL`) and `KEYTOG_SPACE_SESSION_STORE` for rotating refresh
persistence. Supply owner-only files through
`KEYTOG_SPACE_{CA_FILE,ACCESS_FILE,REFRESH_FILE,DPOP_FILE}`.
The DPoP file is the base64-encoded 32-byte seed used to obtain the tokens.
The owner account must have no existing Keep Space. On success the script
checks Castle and Keep creation, private Castle policy and member add/remove,
then deletes its two Spaces. A failed run can leave synthetic Spaces behind.
Purge the lab or use a fresh owner account for a clean retry.

## Verification on sulaco

- On 2026-11-28, the hardened `v0.7.6` (`0.4.5069`) reference lab passed cold
  `up`, `status`, `test`, idempotent re-`up`, `down`, expected `test`-while-down
  failure, restart persistence across all four DIDs, subnet-collision rejection,
  idempotent `down --purge`, and directory reuse.
- On 2026-11-28, the concurrent Spaces preview (`172.30.248.0/24`) ran alongside
  the active reference lane (`172.30.249.0/24`), confirmed HTTP 401 on
  `listSpaces` and `#atproto_kem` in local PLC, preserved all six DIDs across
  `down`/`up`, rejected a mismatched `KEYTOG_LAB_SPACE_IMAGE` pin, and purged
  cleanly without disturbing the reference lane.
- Both profiles had zero published ports, internal-only networks, and zero
  leftover containers, networks, or volumes after `down --purge`.
- The Linux `keytog` binary on `sulaco` passed `scripts/lab/test-encryption`
  (Town, Castle, Keep round-trip, canary scan, missing-record failure, `doctor`,
  and `status`) and `scripts/lab/test-spaces` guard checks.
- On 2026-11-29, the pinned reference replay passed local PLC, KEM and private
  lexicon verification. Owner, member and outsider completed scoped OAuth.
  The owner's DPoP refresh rotated the token while preserving its scopes.
  The member read the exact associated blob bytes with a Space credential.
  The outsider and wrong proof keys were denied. Anonymous `getBlob` returned
  `BlobNotFound` at staging, after private association and after deletion.
  Authenticated STAR media type and framing passed. Cryptographic validation
  through Keytog remains blocked by the Space reference compatibility issue.
- On 2026-12-02 (after `#110` / PR #186 and `#176` / PR #177 merged to `dev` at
  `2a84422`), the offline Reference Spaces replay on `sulaco`
  (`ghcr.io/bluesky-social/atproto@sha256:7edcfdfe1c6e2638de00b1d718d8702bce321389595711aab9f8008b3e269350`,
  `172.30.248.0/24`) passed with `KEYTOG_LAB_STAR_TEST` enabled:
  `live_space_star` verified the STAR commit MAC, LtHash, and `dev.keytog.citem`
  record and rejected a corrupted archive (`1 passed; 0 failed`), followed by
  clean `down --purge`.
- On 2026-12-02, the unified beta live red-team matrix (`#183` Milestone 2,
  `crates/keytog-app/tests/live_beta_lab.rs`) passed on `sulaco` against the
  isolated `Atmosphere in a Box v0.7.6` (`0.4.5069`) reference lab
  (`172.30.249.0/24`) via `KEYTOG_LAB_BETA_TEST=... scripts/lab/network test-beta`:
  Public Town anonymous read (`pds1`), `ProtectedContent` + `BetaContentHttps`
  over `PublicPdsAdapter` (`pds2`), all 10 `ACCESS-RED-TEAM.md` scenarios
  (`S1`–`S10`), offline Public-Town-only degradation, `restore_beta_in_place` +
  `restore_beta_new_vault` onto destination PDS `user2.pds2.atmosbox.test`, and
  a zero-plaintext canary scan across 6 PDS records and 6 ciphertext blobs
  (`1 passed; 0 failed`, 6.53s), followed by clean `down --purge`.

## Next steps

1. Qualify Keytog against the preview's canonical Space reference format.
   Rerun the CLI and cryptographic STAR verifier on the prepared fixture,
   including unknown-root and wrong-host rejection.
   [Reference Spaces fixture #110](https://github.com/anthonyclarka2/keytog/issues/110)
2. Connect the CLI data path to real replicas and run encryption through the PDS.
   Verify signed public Town records and CID-bound ciphertext for Castle/Keep.
   Exercise member/device removal and rotation, wrong keys, corrupted blobs,
   stale checkpoints, three-share recovery, and backup/restore with the original
   replica unavailable. Keep protected plaintext on the client. Check encrypted
   artifact bytes, expected exit codes and failure to emit plaintext on rejection.
   [Replica placement #96](https://github.com/anthonyclarka2/keytog/issues/96) ·
   [Source-loss drill #60](https://github.com/anthonyclarka2/keytog/issues/60)
3. Gate preview and beta independently. Run owner/member/outsider checks,
   nonce/read/refresh and credential tests, private record and blob writes, and
   authenticated STAR export with verification. Check public visibility at upload,
   after association, and after deletion. Record the PDS image digest, source
   revision and outcomes. Use a fresh replay directory for each image.
   [Spaces fixture #110](https://github.com/anthonyclarka2/keytog/issues/110) ·
   [Public Beta matrix #101](https://github.com/anthonyclarka2/keytog/issues/101) ·
   [STAR request context #86](https://github.com/anthonyclarka2/keytog/issues/86)
4. Reuse the reference scenarios on a pinned Cocoon build. Compare authorization
   failures, CAS and CAR on the public lane and STAR, private lexicon resolution
   and blob visibility when Spaces is enabled. Record supported, failed and
   blocked scenarios with the exact platform/image revision.
   [Cocoon runbook and qualification results](COCOON-TEST-LAB.md) ·
   [Independent PDS lane #111](https://github.com/anthonyclarka2/keytog/issues/111)
