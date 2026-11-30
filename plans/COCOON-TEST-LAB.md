# Cocoon PDS qualification

Run from the keytog checkout on `sulaco`. Preparation fetches the pinned Cocoon source and builds the probe. The test starts a fresh PostgreSQL-backed PLC, Cocoon PDS and HTTPS gateway on an internal Docker bridge. The probe trusts the disposable CA and uses fresh synthetic accounts. Compose publishes no ports and starts the test with `--pull never --no-build`. The test removes its containers, bridge, volumes and temporary files when it exits.

```sh
scripts/lab/test-cocoon prepare
scripts/lab/test-cocoon test
```

The default subnet is `172.30.247.0/24`. Set `KEYTOG_COCOON_SUBNET` to a free subnet for a concurrent run. The commands need Bash, Docker Compose, Git, jq and OpenSSL.

## Results on sulaco

On 2026-11-29, the x86-64 Linux test passed with Cocoon source revision [`ec9eb1809820faeb8a991eb2221112a0df8cc289`](https://github.com/haileyok/cocoon/tree/ec9eb1809820faeb8a991eb2221112a0df8cc289), built as image `sha256:000fd63d31ebd2c9d96764be31ad8197c0540e29ea2032d3b7011c25e7687e68`.

| Scenario | Observed |
| --- | --- |
| Public identity | Local PLC and HTTPS handle resolution agreed. The PLC DID document advertised a KEM key. PDS `resolveHandle` returned HTTP 500. |
| Public CRUD and CAS | Create, read, list, update and delete passed. Record and commit CAS accepted current values and rejected stale values. |
| Public CAR | The CAR root matched the current commit. `@atproto/repo` verified the commit signature and MST record inclusion using the PLC signing key. |
| Public blobs | The raw CID, MIME type, size and bytes matched. Anonymous `getBlob` returned HTTP 200 and `listBlobs` included the CID at staging and after public association. After deletion of the last reference, `getBlob` returned `BlobNotFound` and the CID disappeared from `listBlobs`. |
| Password authentication | A disposable account password worked. App-password creation returned HTTP 500. |
| Space record and lexicon | The owner could write and read a private record with validation disabled. Strict record validation failed with `InvalidRecord` and anonymous reads were refused. A concrete Space scope was rejected when its declaration was unavailable. |
| Space-only blobs | The staged blob was anonymously readable before association. The public endpoint returned `BlobNotFound` after private association and deletion. The owner could read the associated blob through the Space route. |
| Space OAuth | The owner, member and outsider completed PAR, consent, PKCE S256 and DPoP with a read scope restricted to the tested authority. The owner and member obtained Space credentials. The outsider was denied. |
| STAR | Anonymous export was denied. Owner STAR export over OAuth matched the password-session export byte for byte. The probe checked the media type and STAR header. |

Full Keytog compatibility remains open. This run used the authority-restricted wildcard Space scope because it did not provision private DNS lexicon delegation for Cocoon. A live Keytog adapter run with its concrete Space scopes and cryptographic STAR verification still needs that setup. Treat uploaded bytes as public on this build until the PDS associates them with a private record.
