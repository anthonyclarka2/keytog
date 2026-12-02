//! S3-compatible replica adapter (`SM-34`).
//!
//! The replica stores records, raw blobs, format metadata, and a
//! conditional-write recovery journal under `s3://<bucket>/<prefix>/`:
//!
//! ```text
//! <prefix>/replica.json                       # {"formatVersion":1,...,"revision":N,"fencingToken":T}
//! <prefix>/lease.json                         # only while a writer owns the prefix
//! <prefix>/journal.json                       # only while a batch is in flight
//! <prefix>/records/<nsid>/<rkey>.json         # {"cid":"...","value":{...}}
//! <prefix>/blobs/<raw-cid>                    # raw ciphertext bytes
//! ```
//!
//! All requests use AWS Signature Version 4 over `reqwest`; no AWS SDK is
//! required. Conditional writes match [`LocalReplicaAdapter`]'s journaled CAS
//! semantics: `If-None-Match: "*"` on `replica.json` creation, the initial
//! `journal.json` claim, and record creates; `If-Match: "<etag>"` on the
//! journal's operation publish, record updates/deletes, and `replica.json`
//! commits.
//!
//! A mutation acquires `lease.json`, re-reads `replica.json` to reject a stale
//! base, claims an empty journal, publishes its operations with `If-Match`,
//! applies conditional record writes, commits `replica.json`, deletes the
//! journal, and releases the lease. The journal records each operation's
//! pre-image (`old` plus `oldEtag`) and the CID it wrote (`newCid`), so rollback
//! and open recovery only restore or delete an object that is still the version
//! the operation produced; anything else belongs to another writer and fails
//! with [`StorageError::Conflict`] while leaving the journal in place.
//!
//! # Pagination contract
//!
//! [`StorageAdapter::list_records`] uses ListObjectsV2 with `max-keys=<limit>`.
//! The returned cursor is the opaque `NextContinuationToken` and appears only
//! when `IsTruncated` is true. Callers treat it as opaque; the adapter never
//! interprets it as a record key. A page that returns more keys than requested,
//! `IsTruncated` without a token, duplicate tags, or an oversized XML body
//! fails closed as [`StorageError::MalformedArchive`] or
//! [`StorageError::ResourceLimit`]. Only `<Key>`, `<IsTruncated>`, and
//! `<NextContinuationToken>` are parsed; the body is bounded before scanning.
//!
//! # Concurrency and fencing
//!
//! Every mutation — single-record create/put/delete and multi-record batches —
//! first acquires `lease.json`. An absent or expired lease is taken over with a
//! strictly higher fencing token; an active lease (`now < expiresAt + max_skew`)
//! returns [`StorageError::Conflict`] before any mutation. The token is
//! persisted in `replica.json`, so its ETag changes at takeover. The writer then
//! claims `journal.json` with `If-None-Match: "*"` and publishes operations with
//! `If-Match` before touching any record. A concurrent writer loses the lease or
//! the claim and receives [`StorageError::Conflict`] before mutating anything.
//!
//! The default [`S3LeasePolicy`] uses a 30-second TTL and 5-second maximum
//! clock skew. A lease is active until `expiresAt + max_skew`; a long batch
//! refreshes it by conditional `If-Match` once a third of the TTL remains, so a
//! failed refresh aborts before the next record write and leaves the journal
//! for recovery. `replica.json` advances only as the commit step of the claimed
//! journal, so `revision == baseRevision + 1` on recovery means that journal
//! committed; any other surviving journal is rolled back.
//!
//! A writer validates the lease owner, expiry, and persisted fencing token
//! before commit, before rollback, and before each batch phase. A takeover
//! changes the replica ETag, so a stale commit fails its `If-Match`; recovery
//! also rewrites the journal under the takeover token, so a stale journal delete
//! fails its `If-Match`. A stale writer therefore cannot commit, roll back, or
//! delete a newer owner's journal. Reads (`get_record`, `list_records`,
//! `repo_revision`) fail with [`StorageError::Conflict`] while a journal exists,
//! checked before and after the data read, so a partially applied batch is
//! never served as committed state.
//!
//! [`S3ReplicaAdapter::open`] acquires a recovery lease before rolling back a
//! surviving journal. An active lease returns [`StorageError::Conflict`] without
//! touching the journal or records; an expired or absent lease allows takeover.
//! The recovery lease is released afterwards. Legacy `replica.json` objects
//! without `fencingToken` and legacy journals without `leaseOwner`/`fencingToken`
//! remain readable; missing tokens default to zero and are upgraded by the next
//! takeover.
//!
//! S3 has no cross-object transaction. A non-cooperating process that ignores
//! the lease can still race the interval between a lease check and the following
//! conditional write; the lease closes races among cooperating adapters, not
//! arbitrary clients. Live-provider behavior remains gated by issue #103.
//!
//! [`LocalReplicaAdapter`]: crate::local::LocalReplicaAdapter

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use hmac::{Hmac, KeyInit, Mac};
use keytog_core::datamodel;
use reqwest::header::{ETAG, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Method, Response, Url};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use time::macros::format_description;
use tokio::io::AsyncReadExt;
use tokio::sync::Mutex;
use zeroize::{Zeroize, Zeroizing};

use crate::storage::{
    BlobRef, RecordPage, RecordRef, RecordWrite, StorageAdapter, StorageError, StoreRevision,
    StoredRecord, parse_raw_cid, validate_collection, validate_limit, validate_mime_type,
    validate_path, validate_repository_did, validate_rkey,
};

/// Current S3 replica metadata format version.
pub const S3_REPLICA_FORMAT_VERSION: u64 = 1;

/// Current S3 journal format version.
pub const S3_JOURNAL_VERSION: u64 = 1;

/// Current S3 lease format version.
pub const S3_LEASE_FORMAT_VERSION: u64 = 1;

/// Default lease lifetime used by [`S3LeasePolicy`].
pub const S3_LEASE_TTL: Duration = Duration::from_secs(30);

/// Default clock skew applied before a lease is considered expired.
pub const S3_LEASE_MAX_SKEW: Duration = Duration::from_secs(5);

/// Largest accepted lease owner token or lease body.
const MAX_LEASE_OWNER_CHARS: usize = 128;
const MAX_LEASE_BYTES: usize = 4 * 1024;

/// Largest batch accepted by [`S3Limits`].
///
/// This is a preflight bound, not a guarantee that every producer stays below
/// it. Terminal Keep shred fits (8,193 writes), but a full-vault sync can
/// request more writes; such a batch fails with [`StorageError::ResourceLimit`]
/// before the journal is claimed or any record is mutated. Chunking full-vault
/// sync is tracked separately as issue #104.
const MAX_BATCH_WRITES: usize = 16_384;

/// Bound applied when reading a non-success response body for diagnostics.
const ERROR_BODY_MAX: usize = 8 * 1024;

/// Bound applied to a credentials file.
const MAX_CREDENTIALS_BYTES: usize = 16 * 1024;

/// Bound applied to one credential value.
const MAX_CREDENTIAL_CHARS: usize = 2048;

/// Bound applied to a continuation cursor or ETag.
const MAX_OPAQUE_CHARS: usize = 4096;

/// ETags are short opaque quoted strings.
const MAX_ETAG_CHARS: usize = 256;

const JSON_CONTENT_TYPE: &str = "application/json";

/// SHA-256 of the empty payload, used by the SigV4 known-answer tests.
#[cfg(test)]
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Limits applied to S3 request and response bodies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct S3Limits {
    /// Maximum JSON body accepted for metadata, journals, and records.
    pub max_json_bytes: usize,
    /// Maximum ListObjectsV2 XML body accepted.
    pub max_list_bytes: usize,
    /// Maximum blob body accepted or uploaded.
    pub max_blob_bytes: usize,
    /// Maximum record operations accepted in one batch. A batch above this
    /// bound fails during preflight, before the journal claim or any mutation.
    pub max_batch_writes: usize,
}

impl S3Limits {
    /// Default limits: 64 MiB JSON, 4 MiB list XML, 16 MiB blobs, 16,384 writes.
    pub const DEFAULT: Self = Self {
        max_json_bytes: 64 * 1024 * 1024,
        max_list_bytes: 4 * 1024 * 1024,
        max_blob_bytes: 16 * 1024 * 1024,
        max_batch_writes: 16_384,
    };

    /// Creates limits, requiring every cap to be positive.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] when a cap is zero or the batch cap
    /// exceeds 16,384 operations.
    pub fn new(
        max_json_bytes: usize,
        max_list_bytes: usize,
        max_blob_bytes: usize,
        max_batch_writes: usize,
    ) -> Result<Self, StorageError> {
        let limits = Self {
            max_json_bytes,
            max_list_bytes,
            max_blob_bytes,
            max_batch_writes,
        };
        limits.validate()?;
        Ok(limits)
    }

    /// Checks every cap.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] for an invalid cap.
    pub fn validate(&self) -> Result<(), StorageError> {
        if self.max_json_bytes == 0
            || self.max_list_bytes == 0
            || self.max_blob_bytes == 0
            || self.max_batch_writes == 0
            || self.max_batch_writes > MAX_BATCH_WRITES
        {
            return Err(StorageError::Config("invalid S3 limits"));
        }
        Ok(())
    }
}

impl Default for S3Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Connect and whole-request timeouts for S3 calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct S3Timeouts {
    connect: Duration,
    request: Duration,
}

impl S3Timeouts {
    /// Default TCP/TLS connect timeout.
    pub const DEFAULT_CONNECT: Duration = Duration::from_secs(10);
    /// Default whole-request timeout.
    pub const DEFAULT_REQUEST: Duration = Duration::from_secs(60);

    /// Creates timeouts, requiring both values to be positive.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] when either timeout is zero.
    pub fn new(connect: Duration, request: Duration) -> Result<Self, StorageError> {
        if connect.is_zero() || request.is_zero() {
            return Err(StorageError::Config("S3 timeouts must be positive"));
        }
        Ok(Self { connect, request })
    }

    /// Returns the connect timeout.
    #[must_use]
    pub fn connect(&self) -> Duration {
        self.connect
    }

    /// Returns the whole-request timeout.
    #[must_use]
    pub fn request(&self) -> Duration {
        self.request
    }
}

impl Default for S3Timeouts {
    fn default() -> Self {
        Self {
            connect: Self::DEFAULT_CONNECT,
            request: Self::DEFAULT_REQUEST,
        }
    }
}

/// Injectable clock for S3 lease expiry decisions.
///
/// Production code uses the system clock. Tests install a manual clock through
/// [`S3LeasePolicy::with_clock`] so expiry and refresh boundaries are
/// deterministic and never depend on sleeping.
pub trait S3Clock: fmt::Debug + Send + Sync {
    /// Returns the current Unix time in whole seconds.
    fn unix_seconds(&self) -> i64;
}

#[derive(Debug, Default)]
struct SystemClock;

impl S3Clock for SystemClock {
    fn unix_seconds(&self) -> i64 {
        OffsetDateTime::now_utc().unix_timestamp()
    }
}

/// Lease lifetime and clock-skew policy for [`S3ReplicaAdapter`].
///
/// A lease is active until `expiresAt + max_skew`; a takeover is allowed once
/// the current clock reaches that boundary. The refresh margin is one third of
/// the TTL, so a long batch renews the lease before it approaches expiry.
#[derive(Clone)]
pub struct S3LeasePolicy {
    ttl: Duration,
    max_skew: Duration,
    clock: Arc<dyn S3Clock>,
}

impl S3LeasePolicy {
    /// Smallest accepted lease TTL.
    pub const MIN_TTL: Duration = Duration::from_secs(1);
    /// Largest accepted lease TTL.
    pub const MAX_TTL: Duration = Duration::from_secs(300);

    /// Creates a lease policy using the system clock.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] when the TTL is outside one to 300
    /// seconds, the skew exceeds the TTL, or either duration has sub-second
    /// precision.
    pub fn new(ttl: Duration, max_skew: Duration) -> Result<Self, StorageError> {
        Self::validate(ttl, max_skew)?;
        Ok(Self {
            ttl,
            max_skew,
            clock: Arc::new(SystemClock),
        })
    }

    /// Replaces the clock used for expiry decisions.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn S3Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Returns the lease lifetime.
    #[must_use]
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Returns the maximum clock skew.
    #[must_use]
    pub fn max_skew(&self) -> Duration {
        self.max_skew
    }

    fn validate(ttl: Duration, max_skew: Duration) -> Result<(), StorageError> {
        if ttl < Self::MIN_TTL
            || ttl > Self::MAX_TTL
            || max_skew > ttl
            || ttl.subsec_nanos() != 0
            || max_skew.subsec_nanos() != 0
        {
            return Err(StorageError::Config("invalid S3 lease policy"));
        }
        Ok(())
    }

    fn ttl_seconds(&self) -> i64 {
        i64::try_from(self.ttl.as_secs()).unwrap_or(i64::MAX)
    }

    fn skew_seconds(&self) -> i64 {
        i64::try_from(self.max_skew.as_secs()).unwrap_or(i64::MAX)
    }

    fn refresh_margin_seconds(&self) -> i64 {
        (self.ttl_seconds() / 3).max(1)
    }

    fn now(&self) -> i64 {
        self.clock.unix_seconds()
    }
}

impl Default for S3LeasePolicy {
    fn default() -> Self {
        Self {
            ttl: S3_LEASE_TTL,
            max_skew: S3_LEASE_MAX_SKEW,
            clock: Arc::new(SystemClock),
        }
    }
}

impl fmt::Debug for S3LeasePolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("S3LeasePolicy")
            .field("ttl", &self.ttl)
            .field("max_skew", &self.max_skew)
            .field("clock", &self.clock)
            .finish()
    }
}

/// Configuration for one S3-compatible replica.
///
/// `endpoint` is a scheme, host, and optional port with no path. Requests use
/// path-style addressing (`<endpoint>/<bucket>/<key>`). HTTPS is required
/// outside loopback. The credentials file is an AWS shared-credentials INI
/// file with a `[default]` section; on Unix it must be owner-only (`0600` or
/// stricter) and is opened with `O_NOFOLLOW`.
#[derive(Clone, Debug)]
pub struct S3ReplicaConfig {
    endpoint: String,
    bucket: String,
    prefix: String,
    credentials_file: PathBuf,
    region: String,
    repository_did: String,
    vault_id: String,
    limits: S3Limits,
    timeouts: S3Timeouts,
    lease: S3LeasePolicy,
    ca_trust: Option<crate::tls::CaTrust>,
}

impl S3ReplicaConfig {
    /// Creates and validates a configuration.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] for an empty or malformed endpoint,
    /// bucket, prefix, region, DID, or vault ID, or for a non-loopback HTTP
    /// endpoint.
    pub fn new(
        endpoint: &str,
        bucket: &str,
        prefix: &str,
        credentials_file: impl Into<PathBuf>,
        region: &str,
        repository_did: &str,
        vault_id: &str,
    ) -> Result<Self, StorageError> {
        let endpoint = validate_endpoint(endpoint)?;
        validate_bucket(bucket)?;
        let prefix = normalize_prefix(prefix)?;
        validate_region(region)?;
        validate_repository_did(repository_did)?;
        validate_vault_id(vault_id)?;
        let credentials_file = credentials_file.into();
        if credentials_file.as_os_str().is_empty() {
            return Err(StorageError::Config("credentials file is required"));
        }
        Ok(Self {
            endpoint,
            bucket: bucket.to_string(),
            prefix,
            credentials_file,
            region: region.to_string(),
            repository_did: repository_did.to_string(),
            vault_id: vault_id.to_string(),
            limits: S3Limits::default(),
            timeouts: S3Timeouts::default(),
            lease: S3LeasePolicy::default(),
            ca_trust: None,
        })
    }

    /// Sets body and batch limits.
    #[must_use]
    pub fn with_limits(mut self, limits: S3Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Sets connect and request timeouts.
    #[must_use]
    pub fn with_timeouts(mut self, timeouts: S3Timeouts) -> Self {
        self.timeouts = timeouts;
        self
    }

    /// Sets the lease lifetime, clock-skew policy, and clock.
    #[must_use]
    pub fn with_lease_policy(mut self, lease: S3LeasePolicy) -> Self {
        self.lease = lease;
        self
    }

    /// Configures an additional PEM trust anchor bundle for private or lab endpoints.
    #[must_use]
    pub fn with_ca_trust(mut self, trust: crate::tls::CaTrust) -> Self {
        self.ca_trust = Some(trust);
        self
    }

    /// Returns the normalized endpoint.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Returns the bucket name.
    #[must_use]
    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    /// Returns the normalized object prefix.
    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Returns the credentials file path.
    #[must_use]
    pub fn credentials_file(&self) -> &Path {
        &self.credentials_file
    }

    /// Returns the signing region.
    #[must_use]
    pub fn region(&self) -> &str {
        &self.region
    }

    /// Returns the bound repository DID.
    #[must_use]
    pub fn repository_did(&self) -> &str {
        &self.repository_did
    }

    /// Returns the bound vault ID.
    #[must_use]
    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    /// Returns the body and batch limits.
    #[must_use]
    pub fn limits(&self) -> &S3Limits {
        &self.limits
    }

    /// Returns the timeouts.
    #[must_use]
    pub fn timeouts(&self) -> &S3Timeouts {
        &self.timeouts
    }

    /// Returns the lease policy.
    #[must_use]
    pub fn lease_policy(&self) -> &S3LeasePolicy {
        &self.lease
    }
}

/// AWS credentials loaded from the owner-only credentials file.
struct Credentials {
    access_key_id: Zeroizing<String>,
    secret_access_key: Zeroizing<String>,
    session_token: Option<Zeroizing<String>>,
}

impl Credentials {
    fn from_parts(
        access_key_id: Option<Zeroizing<String>>,
        secret_access_key: Option<Zeroizing<String>>,
        session_token: Option<Zeroizing<String>>,
    ) -> Result<Self, StorageError> {
        let access_key_id = access_key_id.ok_or(StorageError::MalformedArchive)?;
        let secret_access_key = secret_access_key.ok_or(StorageError::MalformedArchive)?;
        if !valid_credential(&access_key_id)
            || !valid_credential(&secret_access_key)
            || session_token
                .as_ref()
                .is_some_and(|token| !valid_credential(token))
        {
            return Err(StorageError::MalformedArchive);
        }
        Ok(Self {
            access_key_id,
            secret_access_key,
            session_token,
        })
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Credentials")
            .field("access_key_id", &"[redacted]")
            .field("secret_access_key", &"[redacted]")
            .field("session_token", &"[redacted]")
            .finish()
    }
}

/// AWS Signature Version 4 signer for the `s3` service.
struct SigV4Signer {
    credentials: Credentials,
    region: String,
    service: String,
}

impl fmt::Debug for SigV4Signer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SigV4Signer")
            .field("credentials", &self.credentials)
            .field("region", &self.region)
            .field("service", &self.service)
            .finish()
    }
}

impl SigV4Signer {
    fn new(credentials: Credentials, region: String, service: impl Into<String>) -> Self {
        Self {
            credentials,
            region,
            service: service.into(),
        }
    }

    /// Signs a request and returns every header that must be sent.
    fn sign_request(
        &self,
        method: &str,
        url: &Url,
        query: &[(&str, &str)],
        extra_headers: &[(&str, &str)],
        body: Option<&[u8]>,
        timestamp: &str,
    ) -> Result<HeaderMap, StorageError> {
        let payload_hash = sha256_hex(body.unwrap_or_default());
        let mut headers = Vec::with_capacity(3 + extra_headers.len());
        headers.push(("host".to_string(), host_header(url)?));
        headers.push(("x-amz-content-sha256".to_string(), payload_hash.clone()));
        headers.push(("x-amz-date".to_string(), timestamp.to_string()));
        if let Some(token) = self.credentials.session_token.as_deref() {
            headers.push(("x-amz-security-token".to_string(), token.to_string()));
        }
        for (name, value) in extra_headers {
            headers.push((name.to_ascii_lowercase(), (*value).to_string()));
        }
        let (canonical, signed_headers) = self.canonical_request(
            method,
            url.path(),
            &canonical_query(query),
            &headers,
            &payload_hash,
        )?;
        let string_to_sign = self.string_to_sign(&canonical, timestamp)?;
        let signature = self.signature(&string_to_sign, timestamp)?;
        let scope = self.scope(timestamp)?;
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{},SignedHeaders={},Signature={}",
            self.credentials.access_key_id.as_str(),
            scope,
            signed_headers,
            signature
        );
        headers.push(("authorization".to_string(), authorization));
        let mut map = HeaderMap::new();
        for (name, value) in headers {
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| StorageError::Config("invalid S3 header"))?;
            let value = HeaderValue::from_str(&value)
                .map_err(|_| StorageError::Config("invalid S3 header"))?;
            map.insert(name, value);
        }
        Ok(map)
    }

    /// Builds the canonical request and signed-header list.
    fn canonical_request(
        &self,
        method: &str,
        canonical_uri: &str,
        canonical_query: &str,
        headers: &[(String, String)],
        payload_hash: &str,
    ) -> Result<(String, String), StorageError> {
        let mut sorted: Vec<(String, String)> = headers
            .iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_string()))
            .collect();
        sorted.sort_by(|left, right| left.0.cmp(&right.0));
        let signed_headers = sorted
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>()
            .join(";");
        let mut canonical_headers = String::new();
        for (name, value) in &sorted {
            canonical_headers.push_str(name);
            canonical_headers.push(':');
            canonical_headers.push_str(value);
            canonical_headers.push('\n');
        }
        let canonical = format!(
            "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );
        Ok((canonical, signed_headers))
    }

    /// Builds the SigV4 string-to-sign for a canonical request.
    fn string_to_sign(&self, canonical: &str, timestamp: &str) -> Result<String, StorageError> {
        let scope = self.scope(timestamp)?;
        Ok(format!(
            "AWS4-HMAC-SHA256\n{timestamp}\n{scope}\n{}",
            sha256_hex(canonical.as_bytes())
        ))
    }

    /// Derives the scoped signing key and signs a string-to-sign.
    fn signature(&self, string_to_sign: &str, timestamp: &str) -> Result<String, StorageError> {
        let date = timestamp
            .get(0..8)
            .filter(|date| date.bytes().all(|byte| byte.is_ascii_digit()))
            .ok_or(StorageError::Config("invalid SigV4 timestamp"))?;
        let aws4_secret = Zeroizing::new(format!(
            "AWS4{}",
            self.credentials.secret_access_key.as_str()
        ));
        let mut key = Zeroizing::new(hmac_sha256(aws4_secret.as_bytes(), date.as_bytes())?);
        *key = hmac_sha256(key.as_slice(), self.region.as_bytes())?;
        *key = hmac_sha256(key.as_slice(), self.service.as_bytes())?;
        *key = hmac_sha256(key.as_slice(), b"aws4_request")?;
        let mut signature = hmac_sha256(key.as_slice(), string_to_sign.as_bytes())?;
        let encoded = data_encoding::HEXLOWER.encode(&signature);
        signature.zeroize();
        Ok(encoded)
    }

    fn scope(&self, timestamp: &str) -> Result<String, StorageError> {
        let date = timestamp
            .get(0..8)
            .filter(|date| date.bytes().all(|byte| byte.is_ascii_digit()))
            .ok_or(StorageError::Config("invalid SigV4 timestamp"))?;
        Ok(format!(
            "{date}/{}/{}/aws4_request",
            self.region, self.service
        ))
    }
}

/// One object returned by the stateful mock or by S3.
struct S3Response {
    status: u16,
    etag: Option<String>,
    body: Vec<u8>,
}

/// Conditional-write header applied to one object operation.
#[derive(Clone, Copy)]
enum Condition<'a> {
    IfNoneMatchStar,
    IfMatch(&'a str),
}

/// Metadata object layout.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct ReplicaMetadata {
    #[serde(rename = "formatVersion")]
    format_version: u64,
    #[serde(rename = "vaultId")]
    vault_id: String,
    #[serde(rename = "repositoryDid")]
    repository_did: String,
    revision: u64,
    /// Last fencing token persisted by a lease owner. Older replicas omit it.
    #[serde(rename = "fencingToken", default)]
    fencing_token: u64,
}

/// A bounded lease object.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Lease {
    version: u64,
    owner: String,
    #[serde(rename = "expiresAt")]
    expires_at: i64,
    #[serde(rename = "fencingToken")]
    fencing_token: u64,
    #[serde(
        rename = "journalBaseRevision",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    journal_base_revision: Option<u64>,
}

impl Lease {
    fn validate(&self) -> Result<(), StorageError> {
        if self.version != S3_LEASE_FORMAT_VERSION
            || !valid_lease_owner(&self.owner)
            || self.expires_at <= 0
            || self.fencing_token == 0
        {
            return Err(StorageError::MalformedArchive);
        }
        Ok(())
    }

    /// A lease is active until `expiresAt + max_skew`; equality is expired.
    fn is_active(&self, now: i64, skew: i64) -> bool {
        now < self.expires_at.saturating_add(skew)
    }

    fn is_expired(&self, now: i64, skew: i64) -> bool {
        !self.is_active(now, skew)
    }

    fn needs_refresh(&self, now: i64, margin: i64) -> bool {
        self.expires_at.saturating_sub(now) <= margin
    }
}

impl fmt::Debug for Lease {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Lease")
            .field("version", &self.version)
            .field("owner", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .field("fencing_token", &self.fencing_token)
            .field("journal_base_revision", &self.journal_base_revision)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq)]
struct ReplicaState {
    metadata: ReplicaMetadata,
    etag: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct RecordFile {
    cid: String,
    value: Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Journal {
    version: u64,
    #[serde(rename = "baseRevision")]
    base_revision: u64,
    operations: Vec<JournalOperation>,
    /// Lease owner that published the operations. Absent in legacy journals.
    #[serde(
        rename = "leaseOwner",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    lease_owner: Option<String>,
    /// Fencing token held by the publisher. Absent in legacy journals.
    #[serde(
        rename = "fencingToken",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    fencing_token: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct JournalOperation {
    collection: String,
    rkey: String,
    old: Option<RecordFile>,
    /// ETag of `old` before this operation mutated the record.
    #[serde(rename = "oldEtag", default, skip_serializing_if = "Option::is_none")]
    old_etag: Option<String>,
    /// CID this operation wrote (`null` for a delete). Required in the wire
    /// format so recovery can distinguish an old journal from a delete.
    #[serde(rename = "newCid", deserialize_with = "deserialize_required_option")]
    new_cid: Option<String>,
}

/// One record as currently stored, with its S3 ETag.
struct RecordState {
    record: RecordFile,
    etag: String,
}

/// One validated batch operation and its pre-batch snapshot.
struct PreparedWrite {
    collection: String,
    rkey: String,
    old: Option<RecordFile>,
    old_etag: Option<String>,
    new_cid: Option<String>,
    new: Option<Vec<u8>>,
}

/// One claimed journal and the replica state observed under the claim.
struct JournalSession {
    replica: ReplicaState,
    etag: String,
    lease: LeaseSession,
}

/// One held lease and its current object ETag.
struct LeaseSession {
    lease: Lease,
    etag: String,
}

impl LeaseSession {
    fn token(&self) -> u64 {
        self.lease.fencing_token
    }
}

/// One parsed ListObjectsV2 page.
#[derive(Debug, PartialEq, Eq)]
struct ListPage {
    keys: Vec<String>,
    next_token: Option<String>,
}

/// An S3-compatible replica bound to one repository DID and vault.
///
/// Opens with [`S3ReplicaAdapter::open`], which takes a lease, creates or
/// validates `replica.json`, and rolls back any surviving `journal.json` before
/// serving reads or writes. One instance serializes its own operations; the
/// per-prefix lease and fencing token coordinate cooperating cross-process
/// writers. See the module documentation for the residual non-cooperating
/// writer window.
pub struct S3ReplicaAdapter {
    config: S3ReplicaConfig,
    client: reqwest::Client,
    signer: SigV4Signer,
    lock: Mutex<()>,
}

impl fmt::Debug for S3ReplicaAdapter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("S3ReplicaAdapter")
            .field("config", &self.config)
            .field("client", &"[reqwest::Client]")
            .field("signer", &self.signer)
            .field("lock", &self.lock)
            .finish()
    }
}

impl S3ReplicaAdapter {
    /// Opens or creates the replica and recovers any surviving journal under a
    /// lease.
    ///
    /// An active lease returns [`StorageError::Conflict`] without touching the
    /// journal or records. An absent or expired lease is taken over with a
    /// strictly higher fencing token.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] for a configuration or identity
    /// mismatch, [`StorageError::InvalidPath`] for an unsafe credentials file,
    /// [`StorageError::MalformedArchive`] for malformed metadata, lease, or
    /// journal JSON, [`StorageError::Conflict`] for an active lease or a
    /// conflicting recovery, and [`StorageError::Auth`] or
    /// [`StorageError::Http`] for a failed S3 request.
    pub async fn open(config: S3ReplicaConfig) -> Result<Self, StorageError> {
        config.limits.validate()?;
        let credentials = read_credentials(&config.credentials_file).await?;
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(config.timeouts.connect())
            .timeout(config.timeouts.request());
        if let Some(trust) = &config.ca_trust {
            builder = trust.apply(builder);
        }
        let client = builder.build().map_err(|_| StorageError::Http)?;
        let signer = SigV4Signer::new(credentials, config.region.clone(), "s3");
        let adapter = Self {
            config,
            client,
            signer,
            lock: Mutex::new(()),
        };
        let replica = adapter.read_replica_checked().await?;
        let mut lease = adapter.acquire_lease(replica.as_ref()).await?;
        let result = async {
            adapter.ensure_metadata(lease.token()).await?;
            adapter.recover_journal(&mut lease).await
        }
        .await;
        let _ = adapter.release_lease(&lease).await;
        result?;
        Ok(adapter)
    }

    /// Returns the repository DID this replica is bound to.
    #[must_use]
    pub fn repository_did(&self) -> &str {
        &self.config.repository_did
    }

    /// Returns the vault ID this replica is bound to.
    #[must_use]
    pub fn vault_id(&self) -> &str {
        &self.config.vault_id
    }

    fn storage_key(&self, suffix: &str) -> String {
        format!("{}/{}", self.config.prefix, suffix)
    }

    fn record_key(&self, collection: &str, rkey: &str) -> String {
        self.storage_key(&format!("records/{collection}/{rkey}.json"))
    }

    fn blob_key(&self, cid: &str) -> String {
        self.storage_key(&format!("blobs/{cid}"))
    }

    fn uri(&self, collection: &str, rkey: &str) -> String {
        format!("at://{}/{collection}/{rkey}", self.config.repository_did)
    }

    fn key_path(&self, key: &str) -> String {
        format!("/{}/{}", self.config.bucket, encode_path(key))
    }

    fn bucket_path(&self) -> String {
        format!("/{}", self.config.bucket)
    }

    fn url(&self, path: &str, query: &[(&str, &str)]) -> Result<Url, StorageError> {
        let mut url = format!("{}{path}", self.config.endpoint);
        if !query.is_empty() {
            url.push('?');
            url.push_str(&canonical_query(query));
        }
        Url::parse(&url).map_err(|_| StorageError::Config("invalid S3 URL"))
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<&[u8]>,
        extra_headers: &[(&str, &str)],
        max_body: usize,
    ) -> Result<S3Response, StorageError> {
        let url = self.url(path, query)?;
        let timestamp = amz_timestamp(OffsetDateTime::now_utc())?;
        let headers = self.signer.sign_request(
            method.as_str(),
            &url,
            query,
            extra_headers,
            body,
            &timestamp,
        )?;
        let mut request = self.client.request(method, url);
        for (name, value) in &headers {
            request = request.header(name, value);
        }
        if let Some(bytes) = body {
            request = request.body(bytes.to_vec());
        }
        let response = request.send().await.map_err(|_| StorageError::Http)?;
        let status = response.status();
        let etag = response
            .headers()
            .get(ETAG)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let limit = max_body.saturating_add(ERROR_BODY_MAX);
        let body = read_bounded(response, limit).await?;
        if status.is_success() && body.len() > max_body {
            return Err(StorageError::ResourceLimit);
        }
        Ok(S3Response {
            status: status.as_u16(),
            etag,
            body,
        })
    }

    async fn object_response(
        &self,
        method: Method,
        key: &str,
        body: Option<&[u8]>,
        condition: Option<Condition<'_>>,
        content_type: Option<&str>,
    ) -> Result<S3Response, StorageError> {
        let mut extra: Vec<(&str, &str)> = Vec::new();
        if let Some(condition) = condition {
            match condition {
                Condition::IfNoneMatchStar => extra.push(("if-none-match", "*")),
                Condition::IfMatch(etag) => extra.push(("if-match", etag)),
            }
        }
        if let Some(content_type) = content_type {
            extra.push(("content-type", content_type));
        }
        self.send(method, &self.key_path(key), &[], body, &extra, 0)
            .await
    }

    async fn read_replica_checked(&self) -> Result<Option<ReplicaState>, StorageError> {
        let key = self.storage_key("replica.json");
        let response = self
            .send(
                Method::GET,
                &self.key_path(&key),
                &[],
                None,
                &[],
                self.config.limits.max_json_bytes,
            )
            .await?;
        match response.status {
            200 => {
                let etag = require_etag(&response)?;
                let metadata: ReplicaMetadata = serde_json::from_slice(&response.body)
                    .map_err(|_| StorageError::MalformedArchive)?;
                self.validate_metadata(&metadata)?;
                Ok(Some(ReplicaState { metadata, etag }))
            }
            404 => Ok(None),
            status => Err(status_error(status)),
        }
    }

    fn validate_metadata(&self, metadata: &ReplicaMetadata) -> Result<(), StorageError> {
        if metadata.format_version != S3_REPLICA_FORMAT_VERSION {
            return Err(StorageError::MalformedArchive);
        }
        if metadata.vault_id != self.config.vault_id
            || metadata.repository_did != self.config.repository_did
        {
            return Err(StorageError::Config(
                "S3 replica belongs to another repository or vault",
            ));
        }
        Ok(())
    }

    async fn ensure_metadata(&self, fencing_token: u64) -> Result<(), StorageError> {
        if let Some(state) = self.read_replica_checked().await? {
            if state.metadata.fencing_token == fencing_token {
                return Ok(());
            }
            if state.metadata.fencing_token > fencing_token {
                return Err(StorageError::Conflict);
            }
            return self.persist_fence(&state, fencing_token).await;
        }
        let metadata = ReplicaMetadata {
            format_version: S3_REPLICA_FORMAT_VERSION,
            vault_id: self.config.vault_id.clone(),
            repository_did: self.config.repository_did.clone(),
            revision: 0,
            fencing_token,
        };
        let body = serde_json::to_vec(&metadata)?;
        let response = self
            .object_response(
                Method::PUT,
                &self.storage_key("replica.json"),
                Some(&body),
                Some(Condition::IfNoneMatchStar),
                Some(JSON_CONTENT_TYPE),
            )
            .await?;
        match response.status {
            200..=299 => Ok(()),
            412 => {
                // Another writer created the metadata between our read and
                // conditional PUT; accept it only under the same fence.
                let state = self
                    .read_replica_checked()
                    .await?
                    .ok_or(StorageError::MalformedArchive)?;
                if state.metadata.fencing_token == fencing_token {
                    Ok(())
                } else if state.metadata.fencing_token < fencing_token {
                    self.persist_fence(&state, fencing_token).await
                } else {
                    Err(StorageError::Conflict)
                }
            }
            status => Err(status_error(status)),
        }
    }

    async fn persist_fence(
        &self,
        state: &ReplicaState,
        fencing_token: u64,
    ) -> Result<(), StorageError> {
        if state.metadata.fencing_token == fencing_token {
            return Ok(());
        }
        let mut metadata = state.metadata.clone();
        metadata.fencing_token = fencing_token;
        self.write_replica(&metadata, &state.etag).await
    }

    async fn read_lease(&self) -> Result<Option<(Lease, String)>, StorageError> {
        let response = self
            .send(
                Method::GET,
                &self.key_path(&self.storage_key("lease.json")),
                &[],
                None,
                &[],
                MAX_LEASE_BYTES,
            )
            .await?;
        match response.status {
            200 => {
                let etag = require_etag(&response)?;
                let lease: Lease = serde_json::from_slice(&response.body)
                    .map_err(|_| StorageError::MalformedArchive)?;
                lease.validate()?;
                Ok(Some((lease, etag)))
            }
            404 => Ok(None),
            status => Err(status_error(status)),
        }
    }

    /// Acquires a fresh lease, taking over only an absent or expired one.
    ///
    /// The new fencing token is strictly higher than both the previous lease
    /// token and the token persisted in `replica.json`. Persisting it changes
    /// the replica ETag, fencing a stale writer's commit from the takeover
    /// point onward.
    async fn acquire_lease(
        &self,
        replica: Option<&ReplicaState>,
    ) -> Result<LeaseSession, StorageError> {
        let now = self.config.lease.now();
        if now <= 0 {
            return Err(StorageError::Config("invalid S3 lease clock"));
        }
        let existing = self.read_lease().await?;
        if let Some((lease, _)) = &existing
            && lease.is_active(now, self.config.lease.skew_seconds())
        {
            return Err(StorageError::Conflict);
        }
        let previous = existing
            .as_ref()
            .map_or(0, |(lease, _)| lease.fencing_token)
            .max(replica.map_or(0, |state| state.metadata.fencing_token));
        let fencing_token = previous.checked_add(1).ok_or(StorageError::ResourceLimit)?;
        let expires_at = now
            .checked_add(self.config.lease.ttl_seconds())
            .ok_or(StorageError::ResourceLimit)?;
        let lease = Lease {
            version: S3_LEASE_FORMAT_VERSION,
            owner: random_lease_owner()?,
            expires_at,
            fencing_token,
            journal_base_revision: replica.map(|state| state.metadata.revision),
        };
        let body = serde_json::to_vec(&lease)?;
        if body.len() > MAX_LEASE_BYTES {
            return Err(StorageError::ResourceLimit);
        }
        let condition = match existing.as_ref() {
            Some((_, etag)) => Condition::IfMatch(etag),
            None => Condition::IfNoneMatchStar,
        };
        let response = self
            .object_response(
                Method::PUT,
                &self.storage_key("lease.json"),
                Some(&body),
                Some(condition),
                Some(JSON_CONTENT_TYPE),
            )
            .await?;
        let etag = match response.status {
            200..=299 => require_etag(&response)?,
            404 | 412 => return Err(StorageError::Conflict),
            status => return Err(status_error(status)),
        };
        if let Some(replica) = replica
            && let Err(error) = self.persist_fence(replica, fencing_token).await
        {
            let _ = self.release_lease_raw(&etag).await;
            return Err(error);
        }
        Ok(LeaseSession { lease, etag })
    }

    /// Extends a held lease before it approaches expiry.
    ///
    /// The conditional PUT proves the session still owns the lease ETag. This
    /// is a no-op until the refresh margin is reached, so ordinary batches do
    /// not add a lease write per record.
    async fn refresh_lease(&self, session: &mut LeaseSession) -> Result<(), StorageError> {
        let now = self.config.lease.now();
        if now <= 0 {
            return Err(StorageError::Config("invalid S3 lease clock"));
        }
        if session
            .lease
            .is_expired(now, self.config.lease.skew_seconds())
        {
            return Err(StorageError::Conflict);
        }
        if !session
            .lease
            .needs_refresh(now, self.config.lease.refresh_margin_seconds())
        {
            return Ok(());
        }
        let mut renewed = session.lease.clone();
        renewed.expires_at = now
            .checked_add(self.config.lease.ttl_seconds())
            .ok_or(StorageError::ResourceLimit)?;
        let body = serde_json::to_vec(&renewed)?;
        if body.len() > MAX_LEASE_BYTES {
            return Err(StorageError::ResourceLimit);
        }
        let response = self
            .object_response(
                Method::PUT,
                &self.storage_key("lease.json"),
                Some(&body),
                Some(Condition::IfMatch(&session.etag)),
                Some(JSON_CONTENT_TYPE),
            )
            .await?;
        match response.status {
            200..=299 => {
                session.etag = require_etag(&response)?;
                session.lease = renewed;
                Ok(())
            }
            404 | 412 => Err(StorageError::Conflict),
            status => Err(status_error(status)),
        }
    }

    /// Refreshes and fully revalidates lease ownership before commit or
    /// rollback.
    ///
    /// In addition to the owner token and expiry, the persisted replica
    /// fencing token must still match this session. A takeover changes both
    /// the lease and the replica token, so a stale writer fails here.
    async fn verify_lease(&self, session: &mut LeaseSession) -> Result<(), StorageError> {
        self.refresh_lease(session).await?;
        let Some((lease, etag)) = self.read_lease().await? else {
            return Err(StorageError::Conflict);
        };
        if etag != session.etag
            || lease.owner != session.lease.owner
            || lease.fencing_token != session.lease.fencing_token
            || lease.is_expired(self.config.lease.now(), self.config.lease.skew_seconds())
        {
            return Err(StorageError::Conflict);
        }
        let replica = self
            .read_replica_checked()
            .await?
            .ok_or(StorageError::MalformedArchive)?;
        if replica.metadata.fencing_token != session.lease.fencing_token {
            return Err(StorageError::Conflict);
        }
        session.lease = lease;
        session.etag = etag;
        Ok(())
    }

    async fn release_lease(&self, session: &LeaseSession) -> Result<(), StorageError> {
        self.release_lease_raw(&session.etag).await
    }

    async fn release_lease_raw(&self, etag: &str) -> Result<(), StorageError> {
        let response = self
            .object_response(
                Method::DELETE,
                &self.storage_key("lease.json"),
                None,
                Some(Condition::IfMatch(etag)),
                None,
            )
            .await?;
        match response.status {
            200..=299 | 404 | 412 => Ok(()),
            status => Err(status_error(status)),
        }
    }

    async fn recover_journal(&self, lease: &mut LeaseSession) -> Result<(), StorageError> {
        let response = self
            .send(
                Method::GET,
                &self.key_path(&self.storage_key("journal.json")),
                &[],
                None,
                &[],
                self.config.limits.max_json_bytes,
            )
            .await?;
        let (body, mut etag) = match response.status {
            200 => {
                let etag = require_etag(&response)?;
                (response.body, etag)
            }
            404 => return Ok(()),
            status => return Err(status_error(status)),
        };
        let mut journal: Journal =
            serde_json::from_slice(&body).map_err(|_| StorageError::MalformedArchive)?;
        if journal.version != S3_JOURNAL_VERSION
            || journal.operations.len() > self.config.limits.max_batch_writes
        {
            return Err(StorageError::MalformedArchive);
        }
        if let Some(owner) = &journal.lease_owner
            && !valid_lease_owner(owner)
        {
            return Err(StorageError::MalformedArchive);
        }
        if let Some(token) = journal.fencing_token
            && (token == 0 || token > lease.token())
        {
            return Err(StorageError::MalformedArchive);
        }
        let mut seen = BTreeSet::new();
        for operation in &journal.operations {
            validate_path(&operation.collection, &operation.rkey)?;
            if !seen.insert((operation.collection.clone(), operation.rkey.clone())) {
                return Err(StorageError::MalformedArchive);
            }
            if let Some(old) = &operation.old {
                verify_record_file(old)?;
            }
            if let Some(old_etag) = &operation.old_etag {
                validate_etag_value(old_etag)?;
            }
            if let Some(new_cid) = &operation.new_cid {
                crate::storage::parse_cid(new_cid).map_err(|_| StorageError::MalformedArchive)?;
            }
        }
        self.verify_lease(lease).await?;
        // Re-publish the journal under the takeover fence before touching
        // records. A stale writer's conditional journal delete or publish now
        // sees a different ETag.
        journal.lease_owner = Some(lease.lease.owner.clone());
        journal.fencing_token = Some(lease.token());
        let fence_body = serde_json::to_vec(&journal)?;
        let response = self
            .object_response(
                Method::PUT,
                &self.storage_key("journal.json"),
                Some(&fence_body),
                Some(Condition::IfMatch(&etag)),
                Some(JSON_CONTENT_TYPE),
            )
            .await?;
        etag = match response.status {
            200..=299 => require_etag(&response)?,
            404 | 412 => return Err(StorageError::Conflict),
            status => return Err(status_error(status)),
        };
        let Some(state) = self.read_replica_checked().await? else {
            return Err(StorageError::MalformedArchive);
        };
        let committed = journal
            .base_revision
            .checked_add(1)
            .ok_or(StorageError::MalformedArchive)?;
        if state.metadata.revision == journal.base_revision {
            self.verify_lease(lease).await?;
            for operation in journal.operations.iter().rev() {
                self.refresh_lease(lease).await?;
                self.restore_record_state(
                    &operation.collection,
                    &operation.rkey,
                    operation.old.as_ref(),
                    operation.old_etag.as_deref(),
                    operation.new_cid.as_deref(),
                )
                .await?;
            }
            self.verify_lease(lease).await?;
            self.delete_journal(&etag).await?;
        } else if state.metadata.revision == committed {
            // The revision commit succeeded; only the journal delete failed.
            self.verify_lease(lease).await?;
            self.delete_journal(&etag).await?;
        } else {
            return Err(StorageError::MalformedArchive);
        }
        Ok(())
    }

    /// Conditionally restores one journalled operation.
    ///
    /// The current object must still be the version this operation wrote (its
    /// CID matches `new_cid`) or, when the mutation did not land, the
    /// pre-image (`old` plus `old_etag`). Anything else belongs to another
    /// writer: fail with [`StorageError::Conflict`] and leave the journal in
    /// place instead of clobbering it.
    async fn restore_record_state(
        &self,
        collection: &str,
        rkey: &str,
        old: Option<&RecordFile>,
        old_etag: Option<&str>,
        new_cid: Option<&str>,
    ) -> Result<(), StorageError> {
        let current = self.get_record_inner(collection, rkey).await?;
        match (old, new_cid) {
            (Some(old), Some(new_cid)) => match current {
                Some(state) if state.record.cid == new_cid => {
                    let body = serde_json::to_vec(old)?;
                    let response = self
                        .object_response(
                            Method::PUT,
                            &self.record_key(collection, rkey),
                            Some(&body),
                            Some(Condition::IfMatch(&state.etag)),
                            Some(JSON_CONTENT_TYPE),
                        )
                        .await?;
                    match response.status {
                        200..=299 => Ok(()),
                        412 => Err(StorageError::Conflict),
                        status => Err(status_error(status)),
                    }
                }
                Some(state)
                    if state.record.cid == old.cid
                        && old_etag.is_none_or(|etag| etag == state.etag) =>
                {
                    // The mutation did not land; the pre-image is still there.
                    Ok(())
                }
                Some(_) | None => Err(StorageError::Conflict),
            },
            (None, Some(new_cid)) => match current {
                Some(state) if state.record.cid == new_cid => {
                    let response = self
                        .object_response(
                            Method::DELETE,
                            &self.record_key(collection, rkey),
                            None,
                            Some(Condition::IfMatch(&state.etag)),
                            None,
                        )
                        .await?;
                    match response.status {
                        200..=299 | 404 => Ok(()),
                        412 => Err(StorageError::Conflict),
                        status => Err(status_error(status)),
                    }
                }
                Some(_) => Err(StorageError::Conflict),
                None => Ok(()),
            },
            (Some(old), None) => match current {
                None => {
                    let body = serde_json::to_vec(old)?;
                    let response = self
                        .object_response(
                            Method::PUT,
                            &self.record_key(collection, rkey),
                            Some(&body),
                            Some(Condition::IfNoneMatchStar),
                            Some(JSON_CONTENT_TYPE),
                        )
                        .await?;
                    match response.status {
                        200..=299 => Ok(()),
                        412 => Err(StorageError::Conflict),
                        status => Err(status_error(status)),
                    }
                }
                Some(state)
                    if state.record.cid == old.cid
                        && old_etag.is_none_or(|etag| etag == state.etag) =>
                {
                    // The delete did not land; the pre-image is still there.
                    Ok(())
                }
                Some(_) => Err(StorageError::Conflict),
            },
            (None, None) => Err(StorageError::InvalidRecord),
        }
    }

    async fn delete_journal(&self, etag: &str) -> Result<(), StorageError> {
        let response = self
            .object_response(
                Method::DELETE,
                &self.storage_key("journal.json"),
                None,
                Some(Condition::IfMatch(etag)),
                None,
            )
            .await?;
        match response.status {
            200..=299 | 404 => Ok(()),
            412 => Err(StorageError::Conflict),
            status => Err(status_error(status)),
        }
    }

    async fn get_record_inner(
        &self,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<RecordState>, StorageError> {
        let response = self
            .send(
                Method::GET,
                &self.key_path(&self.record_key(collection, rkey)),
                &[],
                None,
                &[],
                self.config.limits.max_json_bytes,
            )
            .await?;
        match response.status {
            200 => {
                let etag = require_etag(&response)?;
                let record: RecordFile = serde_json::from_slice(&response.body)
                    .map_err(|_| StorageError::MalformedArchive)?;
                verify_record_file(&record)?;
                Ok(Some(RecordState { record, etag }))
            }
            404 => Ok(None),
            status => Err(status_error(status)),
        }
    }

    async fn write_replica(
        &self,
        metadata: &ReplicaMetadata,
        expected_etag: &str,
    ) -> Result<(), StorageError> {
        self.validate_metadata(metadata)?;
        let body = serde_json::to_vec(metadata)?;
        let response = self
            .object_response(
                Method::PUT,
                &self.storage_key("replica.json"),
                Some(&body),
                Some(Condition::IfMatch(expected_etag)),
                Some(JSON_CONTENT_TYPE),
            )
            .await?;
        match response.status {
            200..=299 => Ok(()),
            412 => Err(StorageError::Conflict),
            status => Err(status_error(status)),
        }
    }

    fn bumped(metadata: &ReplicaMetadata) -> Result<ReplicaMetadata, StorageError> {
        let revision = metadata
            .revision
            .checked_add(1)
            .ok_or(StorageError::ResourceLimit)?;
        Ok(ReplicaMetadata {
            revision,
            ..metadata.clone()
        })
    }

    /// Fails with [`StorageError::Conflict`] while a journal is present, so a
    /// partially applied batch is never served as committed state.
    async fn ensure_no_journal(&self) -> Result<(), StorageError> {
        let response = self
            .send(
                Method::HEAD,
                &self.key_path(&self.storage_key("journal.json")),
                &[],
                None,
                &[],
                0,
            )
            .await?;
        match response.status {
            200..=299 => Err(StorageError::Conflict),
            404 => Ok(()),
            status => Err(status_error(status)),
        }
    }

    /// Acquires a lease, claims `journal.json` exclusively, and returns the
    /// replica state read under both. The empty journal is a lock: the caller
    /// must publish operations before mutating any record, or release the
    /// claim and lease.
    ///
    /// `expected` is compared with the replica state before the lease fence is
    /// persisted, so a caller's `StoreRevision` remains meaningful even though
    /// the fence changes the replica ETag.
    async fn begin_journal(
        &self,
        expected: Option<(u64, &str)>,
    ) -> Result<JournalSession, StorageError> {
        let replica = self
            .read_replica_checked()
            .await?
            .ok_or(StorageError::MalformedArchive)?;
        if let Some((revision, etag)) = expected
            && (revision != replica.metadata.revision || etag != replica.etag)
        {
            return Err(StorageError::Conflict);
        }
        let mut lease = self.acquire_lease(Some(&replica)).await?;
        let current = match self.read_replica_checked().await {
            Ok(Some(state)) => state,
            Ok(None) => {
                let _ = self.release_lease(&lease).await;
                return Err(StorageError::MalformedArchive);
            }
            Err(error) => {
                let _ = self.release_lease(&lease).await;
                return Err(error);
            }
        };
        if current.metadata.revision != replica.metadata.revision
            || current.metadata.fencing_token != lease.token()
        {
            let _ = self.release_lease(&lease).await;
            return Err(StorageError::Conflict);
        }
        let claim = Journal {
            version: S3_JOURNAL_VERSION,
            base_revision: current.metadata.revision,
            operations: Vec::new(),
            lease_owner: Some(lease.lease.owner.clone()),
            fencing_token: Some(lease.token()),
        };
        let body = serde_json::to_vec(&claim)?;
        let response = self
            .object_response(
                Method::PUT,
                &self.storage_key("journal.json"),
                Some(&body),
                Some(Condition::IfNoneMatchStar),
                Some(JSON_CONTENT_TYPE),
            )
            .await?;
        match response.status {
            200..=299 => {}
            412 => {
                let _ = self.release_lease(&lease).await;
                return Err(StorageError::Conflict);
            }
            status => {
                let _ = self.release_lease(&lease).await;
                return Err(status_error(status));
            }
        }
        let etag = match require_etag(&response) {
            Ok(etag) => etag,
            Err(error) => {
                let _ = self.release_lease(&lease).await;
                return Err(error);
            }
        };
        let after = match self.read_replica_checked().await {
            Ok(Some(state)) => state,
            Ok(None) => {
                let _ = self.release_journal(&etag).await;
                let _ = self.release_lease(&lease).await;
                return Err(StorageError::MalformedArchive);
            }
            Err(error) => {
                let _ = self.release_journal(&etag).await;
                let _ = self.release_lease(&lease).await;
                return Err(error);
            }
        };
        if after.metadata.revision != current.metadata.revision
            || after.etag != current.etag
            || after.metadata.fencing_token != lease.token()
        {
            let _ = self.release_journal(&etag).await;
            let _ = self.release_lease(&lease).await;
            return Err(StorageError::Conflict);
        }
        // Keep the refresh path live even for a short batch.
        if let Err(error) = self.refresh_lease(&mut lease).await {
            let _ = self.release_journal(&etag).await;
            let _ = self.release_lease(&lease).await;
            return Err(error);
        }
        Ok(JournalSession {
            replica: after,
            etag,
            lease,
        })
    }

    /// Replaces the empty claim with the operations this session will apply.
    async fn publish_journal(
        &self,
        session: &mut JournalSession,
        operations: Vec<JournalOperation>,
    ) -> Result<(), StorageError> {
        self.refresh_lease(&mut session.lease).await?;
        let journal = Journal {
            version: S3_JOURNAL_VERSION,
            base_revision: session.replica.metadata.revision,
            operations,
            lease_owner: Some(session.lease.lease.owner.clone()),
            fencing_token: Some(session.lease.token()),
        };
        let body = serde_json::to_vec(&journal)?;
        if body.len() > self.config.limits.max_json_bytes {
            return Err(StorageError::ResourceLimit);
        }
        let response = self
            .object_response(
                Method::PUT,
                &self.storage_key("journal.json"),
                Some(&body),
                Some(Condition::IfMatch(&session.etag)),
                Some(JSON_CONTENT_TYPE),
            )
            .await?;
        match response.status {
            200..=299 => {
                session.etag = require_etag(&response)?;
                Ok(())
            }
            404 | 412 => Err(StorageError::Conflict),
            status => Err(status_error(status)),
        }
    }

    /// Releases a claim without touching records. A missing or replaced
    /// journal is left alone; it no longer belongs to this session.
    async fn release_journal(&self, etag: &str) -> Result<(), StorageError> {
        let response = self
            .object_response(
                Method::DELETE,
                &self.storage_key("journal.json"),
                None,
                Some(Condition::IfMatch(etag)),
                None,
            )
            .await?;
        match response.status {
            200..=299 | 404 | 412 => Ok(()),
            status => Err(status_error(status)),
        }
    }

    async fn abort_claim(
        &self,
        session: &JournalSession,
        error: StorageError,
    ) -> Result<(), StorageError> {
        let _ = self.release_journal(&session.etag).await;
        let _ = self.release_lease(&session.lease).await;
        Err(error)
    }

    async fn prepare_writes(
        &self,
        writes: &[RecordWrite],
    ) -> Result<Vec<PreparedWrite>, StorageError> {
        let mut prepared = Vec::with_capacity(writes.len());
        for write in writes {
            let current = self
                .get_record_inner(write.collection(), write.rkey())
                .await?;
            let (new, new_cid) = match write {
                RecordWrite::Create { value, .. } => {
                    if current.is_some() {
                        return Err(StorageError::AlreadyExists);
                    }
                    let (body, cid) = record_bytes(value, self.config.limits.max_json_bytes)?;
                    (Some(body), Some(cid))
                }
                RecordWrite::Put { value, .. } => {
                    if current.is_none() {
                        return Err(StorageError::NotFound);
                    }
                    let (body, cid) = record_bytes(value, self.config.limits.max_json_bytes)?;
                    (Some(body), Some(cid))
                }
                RecordWrite::Delete { .. } => {
                    if current.is_none() {
                        return Err(StorageError::NotFound);
                    }
                    (None, None)
                }
            };
            prepared.push(PreparedWrite {
                collection: write.collection().to_string(),
                rkey: write.rkey().to_string(),
                old: current.as_ref().map(|state| state.record.clone()),
                old_etag: current.as_ref().map(|state| state.etag.clone()),
                new_cid,
                new,
            });
        }
        Ok(prepared)
    }

    fn journal_operations(prepared: &[PreparedWrite]) -> Vec<JournalOperation> {
        prepared
            .iter()
            .map(|item| JournalOperation {
                collection: item.collection.clone(),
                rkey: item.rkey.clone(),
                old: item.old.clone(),
                old_etag: item.old_etag.clone(),
                new_cid: item.new_cid.clone(),
            })
            .collect()
    }

    async fn apply_prepared_and_commit(
        &self,
        session: &mut JournalSession,
        prepared: &[PreparedWrite],
    ) -> Result<(), StorageError> {
        if let Err(error) = self.verify_lease(&mut session.lease).await {
            let _ = self.release_lease(&session.lease).await;
            return Err(error);
        }
        for item in prepared {
            if let Err(error) = self.refresh_lease(&mut session.lease).await {
                let _ = self.release_lease(&session.lease).await;
                return Err(error);
            }
            let result = match &item.new {
                Some(body) => {
                    let condition = match item.old_etag.as_deref() {
                        Some(etag) => Some(Condition::IfMatch(etag)),
                        None => Some(Condition::IfNoneMatchStar),
                    };
                    self.object_response(
                        Method::PUT,
                        &self.record_key(&item.collection, &item.rkey),
                        Some(body),
                        condition,
                        Some(JSON_CONTENT_TYPE),
                    )
                    .await
                    .and_then(|response| match response.status {
                        200..=299 => Ok(()),
                        404 | 412 => Err(StorageError::Conflict),
                        status => Err(status_error(status)),
                    })
                }
                None => self
                    .object_response(
                        Method::DELETE,
                        &self.record_key(&item.collection, &item.rkey),
                        None,
                        item.old_etag.as_deref().map(Condition::IfMatch),
                        None,
                    )
                    .await
                    .and_then(|response| match response.status {
                        200..=299 => Ok(()),
                        404 | 412 => Err(StorageError::Conflict),
                        status => Err(status_error(status)),
                    }),
            };
            if let Err(error) = result {
                return self.rollback_batch(session, prepared, error).await;
            }
        }

        if let Err(error) = self.verify_lease(&mut session.lease).await {
            let _ = self.release_lease(&session.lease).await;
            return Err(error);
        }
        let commit = Self::bumped(&session.replica.metadata)?;
        if let Err(error) = self.write_replica(&commit, &session.replica.etag).await {
            if self.verify_lease(&mut session.lease).await.is_err() {
                let _ = self.release_lease(&session.lease).await;
                return Err(error);
            }
            return self.rollback_batch(session, prepared, error).await;
        }
        let result = self.delete_journal(&session.etag).await;
        let _ = self.release_lease(&session.lease).await;
        result
    }

    /// Journalled single-record mutation. Preconditions are evaluated under the
    /// journal claim, so no other writer can change the record between the
    /// check and the conditional write.
    async fn apply_single(
        &self,
        write: RecordWrite,
        swap_cid: Option<&str>,
    ) -> Result<(), StorageError> {
        let mut session = self.begin_journal(None).await?;
        let current = match self
            .get_record_inner(write.collection(), write.rkey())
            .await
        {
            Ok(current) => current,
            Err(error) => return self.abort_claim(&session, error).await,
        };
        let (old, old_etag, new_cid, new) = match &write {
            RecordWrite::Create { value, .. } => {
                if current.is_some() {
                    return self
                        .abort_claim(&session, StorageError::AlreadyExists)
                        .await;
                }
                let (body, cid) = match record_bytes(value, self.config.limits.max_json_bytes) {
                    Ok(record) => record,
                    Err(error) => return self.abort_claim(&session, error).await,
                };
                (None, None, Some(cid), Some(body))
            }
            RecordWrite::Put { value, .. } => {
                let Some(current) = &current else {
                    return self.abort_claim(&session, StorageError::NotFound).await;
                };
                if swap_cid.is_some_and(|expected| expected != current.record.cid) {
                    return self.abort_claim(&session, StorageError::Conflict).await;
                }
                let (body, cid) = match record_bytes(value, self.config.limits.max_json_bytes) {
                    Ok(record) => record,
                    Err(error) => return self.abort_claim(&session, error).await,
                };
                (
                    Some(current.record.clone()),
                    Some(current.etag.clone()),
                    Some(cid),
                    Some(body),
                )
            }
            RecordWrite::Delete { .. } => {
                let Some(current) = &current else {
                    return self.abort_claim(&session, StorageError::NotFound).await;
                };
                (
                    Some(current.record.clone()),
                    Some(current.etag.clone()),
                    None,
                    None,
                )
            }
        };
        let prepared = [PreparedWrite {
            collection: write.collection().to_string(),
            rkey: write.rkey().to_string(),
            old,
            old_etag,
            new_cid,
            new,
        }];
        let operations = Self::journal_operations(&prepared);
        if let Err(error) = self.publish_journal(&mut session, operations).await {
            let _ = self.release_journal(&session.etag).await;
            let _ = self.release_lease(&session.lease).await;
            return Err(error);
        }
        self.apply_prepared_and_commit(&mut session, &prepared)
            .await
    }

    async fn apply_writes_at_locked(
        &self,
        expected: Option<&StoreRevision>,
        writes: &[RecordWrite],
    ) -> Result<(), StorageError> {
        if writes.len() > self.config.limits.max_batch_writes {
            return Err(StorageError::ResourceLimit);
        }
        for write in writes {
            validate_path(write.collection(), write.rkey())?;
        }
        let mut seen = BTreeSet::new();
        for write in writes {
            if !seen.insert((write.collection().to_string(), write.rkey().to_string())) {
                return Err(StorageError::InvalidRecord);
            }
        }
        let expected = expected.map(parse_store_revision).transpose()?;
        let mut session = self
            .begin_journal(
                expected
                    .as_ref()
                    .map(|(revision, etag)| (*revision, etag.as_str())),
            )
            .await?;
        let prepared = match self.prepare_writes(writes).await {
            Ok(prepared) => prepared,
            Err(error) => return self.abort_claim(&session, error).await,
        };
        let operations = Self::journal_operations(&prepared);
        if let Err(error) = self.publish_journal(&mut session, operations).await {
            let _ = self.release_journal(&session.etag).await;
            let _ = self.release_lease(&session.lease).await;
            return Err(error);
        }
        self.apply_prepared_and_commit(&mut session, &prepared)
            .await
    }

    async fn rollback_batch(
        &self,
        session: &mut JournalSession,
        prepared: &[PreparedWrite],
        original: StorageError,
    ) -> Result<(), StorageError> {
        if let Err(error) = self.verify_lease(&mut session.lease).await {
            let _ = self.release_lease(&session.lease).await;
            return Err(error);
        }
        for item in prepared.iter().rev() {
            if let Err(error) = self.refresh_lease(&mut session.lease).await {
                let _ = self.release_lease(&session.lease).await;
                return Err(error);
            }
            // On a conditional rollback failure the journal is left in place;
            // a later recovery retries instead of clobbering another writer.
            if let Err(error) = self
                .restore_record_state(
                    &item.collection,
                    &item.rkey,
                    item.old.as_ref(),
                    item.old_etag.as_deref(),
                    item.new_cid.as_deref(),
                )
                .await
            {
                let _ = self.release_lease(&session.lease).await;
                return Err(error);
            }
        }
        if let Err(error) = self.verify_lease(&mut session.lease).await {
            let _ = self.release_lease(&session.lease).await;
            return Err(error);
        }
        let result = self.delete_journal(&session.etag).await;
        let _ = self.release_lease(&session.lease).await;
        result?;
        Err(original)
    }
}

#[async_trait]
impl StorageAdapter for S3ReplicaAdapter {
    fn repository_did(&self) -> Option<&str> {
        Some(&self.config.repository_did)
    }

    fn vault_id(&self) -> Option<&str> {
        Some(&self.config.vault_id)
    }

    async fn get_record(
        &self,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<StoredRecord>, StorageError> {
        validate_path(collection, rkey)?;
        let _guard = self.lock.lock().await;
        self.ensure_no_journal().await?;
        let record = self.get_record_inner(collection, rkey).await?;
        self.ensure_no_journal().await?;
        Ok(record.map(|state| StoredRecord {
            uri: self.uri(collection, rkey),
            cid: state.record.cid,
            value: state.record.value,
        }))
    }

    async fn list_records(
        &self,
        collection: &str,
        cursor: Option<&str>,
        limit: u8,
    ) -> Result<RecordPage, StorageError> {
        validate_collection(collection)?;
        validate_limit(limit)?;
        if let Some(cursor) = cursor {
            validate_cursor(cursor)?;
        }
        let _guard = self.lock.lock().await;
        self.ensure_no_journal().await?;
        let prefix = format!("{}/records/{collection}/", self.config.prefix);
        let max_keys = limit.to_string();
        let mut query: Vec<(&str, &str)> = vec![
            ("list-type", "2"),
            ("prefix", prefix.as_str()),
            ("max-keys", max_keys.as_str()),
        ];
        if let Some(cursor) = cursor {
            query.push(("continuation-token", cursor));
        }
        let response = self
            .send(
                Method::GET,
                &self.bucket_path(),
                &query,
                None,
                &[],
                self.config.limits.max_list_bytes,
            )
            .await?;
        if response.status != 200 {
            return Err(status_error(response.status));
        }
        let page = parse_list_page(
            &response.body,
            &prefix,
            usize::from(limit),
            self.config.limits.max_list_bytes,
        )?;
        let mut records = Vec::with_capacity(page.keys.len());
        for key in page.keys {
            let rkey = key
                .strip_prefix(&prefix)
                .and_then(|rest| rest.strip_suffix(".json"))
                .filter(|rkey| !rkey.contains('/'))
                .ok_or(StorageError::InvalidPath)?;
            validate_rkey(rkey)?;
            let Some(state) = self.get_record_inner(collection, rkey).await? else {
                return Err(StorageError::NotFound);
            };
            records.push(StoredRecord {
                uri: self.uri(collection, rkey),
                cid: state.record.cid,
                value: state.record.value,
            });
        }
        self.ensure_no_journal().await?;
        Ok(RecordPage {
            records,
            cursor: page.next_token,
        })
    }

    async fn create_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &Value,
    ) -> Result<RecordRef, StorageError> {
        validate_path(collection, rkey)?;
        let cid = datamodel::record_cid(value)?.to_string();
        let _guard = self.lock.lock().await;
        self.apply_single(
            RecordWrite::Create {
                collection: collection.to_string(),
                rkey: rkey.to_string(),
                value: value.clone(),
            },
            None,
        )
        .await?;
        Ok(RecordRef {
            uri: self.uri(collection, rkey),
            cid,
        })
    }

    async fn put_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &Value,
        swap_cid: Option<&str>,
    ) -> Result<RecordRef, StorageError> {
        validate_path(collection, rkey)?;
        let cid = datamodel::record_cid(value)?.to_string();
        let _guard = self.lock.lock().await;
        self.apply_single(
            RecordWrite::Put {
                collection: collection.to_string(),
                rkey: rkey.to_string(),
                value: value.clone(),
            },
            swap_cid,
        )
        .await?;
        Ok(RecordRef {
            uri: self.uri(collection, rkey),
            cid,
        })
    }

    async fn delete_record(&self, collection: &str, rkey: &str) -> Result<(), StorageError> {
        validate_path(collection, rkey)?;
        let _guard = self.lock.lock().await;
        self.apply_single(
            RecordWrite::Delete {
                collection: collection.to_string(),
                rkey: rkey.to_string(),
            },
            None,
        )
        .await
    }

    async fn upload_blob(&self, bytes: &[u8], content_type: &str) -> Result<BlobRef, StorageError> {
        validate_mime_type(content_type)?;
        if bytes.len() > self.config.limits.max_blob_bytes {
            return Err(StorageError::ResourceLimit);
        }
        let cid = atproto_dasl::compute_raw_cid(bytes).to_string();
        let _guard = self.lock.lock().await;
        let key = self.blob_key(&cid);
        let response = self
            .object_response(
                Method::PUT,
                &key,
                Some(bytes),
                Some(Condition::IfNoneMatchStar),
                Some(content_type),
            )
            .await?;
        match response.status {
            200..=299 => {}
            412 => {
                let existing = self
                    .send(
                        Method::GET,
                        &self.key_path(&key),
                        &[],
                        None,
                        &[],
                        self.config.limits.max_blob_bytes,
                    )
                    .await?;
                match existing.status {
                    200 => {
                        if atproto_dasl::compute_raw_cid(&existing.body).to_string() != cid {
                            return Err(StorageError::CidMismatch);
                        }
                        if existing.body != bytes {
                            return Err(StorageError::Conflict);
                        }
                    }
                    404 => return Err(StorageError::NotFound),
                    status => return Err(status_error(status)),
                }
            }
            status => return Err(status_error(status)),
        }
        Ok(BlobRef {
            cid,
            mime_type: content_type.to_string(),
            size: bytes.len() as u64,
        })
    }

    async fn get_blob(&self, cid: &str) -> Result<Vec<u8>, StorageError> {
        parse_raw_cid(cid)?;
        let _guard = self.lock.lock().await;
        let response = self
            .send(
                Method::GET,
                &self.key_path(&self.blob_key(cid)),
                &[],
                None,
                &[],
                self.config.limits.max_blob_bytes,
            )
            .await?;
        match response.status {
            200 => {
                if atproto_dasl::compute_raw_cid(&response.body).to_string() != cid {
                    return Err(StorageError::CidMismatch);
                }
                Ok(response.body)
            }
            404 => Err(StorageError::NotFound),
            status => Err(status_error(status)),
        }
    }

    async fn apply_writes(&self, writes: &[RecordWrite]) -> Result<(), StorageError> {
        self.apply_writes_at(None, writes).await
    }

    fn supports_atomic_conditional_batch(&self) -> bool {
        // The lease plus journal claim fences cooperating writers under the
        // per-prefix protocol; see the module documentation.
        true
    }

    fn max_batch_writes(&self) -> Option<usize> {
        Some(self.config.limits.max_batch_writes)
    }

    fn max_batch_bytes(&self) -> Option<usize> {
        Some(self.config.limits.max_json_bytes)
    }

    async fn repo_revision(&self) -> Result<Option<StoreRevision>, StorageError> {
        let _guard = self.lock.lock().await;
        self.ensure_no_journal().await?;
        let Some(replica) = self.read_replica_checked().await? else {
            return Err(StorageError::NotFound);
        };
        self.ensure_no_journal().await?;
        Ok(Some(StoreRevision::new(format!(
            "{}:{}",
            replica.metadata.revision, replica.etag
        ))))
    }

    async fn apply_writes_at(
        &self,
        expected: Option<&StoreRevision>,
        writes: &[RecordWrite],
    ) -> Result<(), StorageError> {
        let _guard = self.lock.lock().await;
        self.apply_writes_at_locked(expected, writes).await
    }
}

fn valid_credential(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_CREDENTIAL_CHARS
        && value.bytes().all(|byte| byte.is_ascii_graphic())
}

async fn read_credentials(path: &Path) -> Result<Credentials, StorageError> {
    let mut options = tokio::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options
        .open(path)
        .await
        .map_err(map_credentials_open_error)?;
    let metadata = file.metadata().await?;
    if !metadata.is_file() {
        return Err(StorageError::InvalidPath);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
            return Err(StorageError::InvalidPath);
        }
    }
    let mut bytes = Zeroizing::new(Vec::new());
    let mut limited = file.take((MAX_CREDENTIALS_BYTES as u64).saturating_add(1));
    limited.read_to_end(&mut bytes).await?;
    if bytes.len() > MAX_CREDENTIALS_BYTES {
        return Err(StorageError::ResourceLimit);
    }
    parse_credentials(&bytes)
}

fn map_credentials_open_error(error: std::io::Error) -> StorageError {
    if error.kind() == std::io::ErrorKind::IsADirectory {
        return StorageError::InvalidPath;
    }
    #[cfg(unix)]
    if error.raw_os_error() == Some(libc::ELOOP) {
        return StorageError::InvalidPath;
    }
    StorageError::Io(error)
}

fn parse_credentials(bytes: &[u8]) -> Result<Credentials, StorageError> {
    let text = std::str::from_utf8(bytes).map_err(|_| StorageError::MalformedArchive)?;
    let mut section = String::new();
    let mut access_key_id = None;
    let mut secret_access_key = None;
    let mut session_token = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            section = name.trim().to_string();
            continue;
        }
        if section != "default" {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(StorageError::MalformedArchive);
        };
        let value = Zeroizing::new(value.trim().to_string());
        match key.trim() {
            "aws_access_key_id" => set_once(&mut access_key_id, value)?,
            "aws_secret_access_key" => set_once(&mut secret_access_key, value)?,
            "aws_session_token" => set_once(&mut session_token, value)?,
            _ => {}
        }
    }
    Credentials::from_parts(access_key_id, secret_access_key, session_token)
}

fn set_once(
    slot: &mut Option<Zeroizing<String>>,
    value: Zeroizing<String>,
) -> Result<(), StorageError> {
    if slot.is_some() {
        return Err(StorageError::MalformedArchive);
    }
    *slot = Some(value);
    Ok(())
}

fn parse_store_revision(revision: &StoreRevision) -> Result<(u64, String), StorageError> {
    let (number, etag) = revision
        .as_str()
        .split_once(':')
        .ok_or(StorageError::Config("invalid store revision"))?;
    let number = number
        .parse::<u64>()
        .map_err(|_| StorageError::Config("invalid store revision"))?;
    if etag.is_empty()
        || etag.len() > MAX_ETAG_CHARS
        || etag.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(StorageError::Config("invalid store revision"));
    }
    Ok((number, etag.to_string()))
}

fn validate_cursor(cursor: &str) -> Result<(), StorageError> {
    if cursor.is_empty()
        || cursor.len() > MAX_OPAQUE_CHARS
        || cursor.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(StorageError::InvalidPath);
    }
    Ok(())
}

fn validate_etag_value(etag: &str) -> Result<(), StorageError> {
    if etag.is_empty()
        || etag.len() > MAX_ETAG_CHARS
        || etag.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(StorageError::MalformedArchive);
    }
    Ok(())
}

fn valid_lease_owner(owner: &str) -> bool {
    !owner.is_empty()
        && owner.len() <= MAX_LEASE_OWNER_CHARS
        && owner
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn random_lease_owner() -> Result<String, StorageError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|_| StorageError::Config("operating-system entropy is unavailable"))?;
    Ok(data_encoding::HEXLOWER.encode(&bytes))
}

fn require_etag(response: &S3Response) -> Result<String, StorageError> {
    let etag = response
        .etag
        .clone()
        .ok_or(StorageError::MalformedArchive)?;
    validate_etag_value(&etag)?;
    Ok(etag)
}

fn verify_record_file(record: &RecordFile) -> Result<(), StorageError> {
    let computed = datamodel::record_cid(&record.value)?.to_string();
    if computed != record.cid {
        return Err(StorageError::CidMismatch);
    }
    Ok(())
}

fn record_bytes(value: &Value, max_bytes: usize) -> Result<(Vec<u8>, String), StorageError> {
    let cid = datamodel::record_cid(value)?.to_string();
    let record = RecordFile {
        cid: cid.clone(),
        value: value.clone(),
    };
    let bytes = serde_json::to_vec(&record)?;
    if bytes.len() > max_bytes {
        return Err(StorageError::ResourceLimit);
    }
    Ok((bytes, cid))
}

fn deserialize_required_option<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer)
}

fn status_error(status: u16) -> StorageError {
    match status {
        401 | 403 => StorageError::Auth,
        _ => StorageError::Xrpc {
            status,
            code: "S3Error".to_string(),
            message: String::new(),
        },
    }
}

async fn read_bounded(mut response: Response, max: usize) -> Result<Vec<u8>, StorageError> {
    if response
        .content_length()
        .is_some_and(|length| length > max as u64)
    {
        return Err(StorageError::ResourceLimit);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| StorageError::Http)? {
        if body.len().saturating_add(chunk.len()) > max {
            return Err(StorageError::ResourceLimit);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn sha256_hex(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(&Sha256::digest(bytes))
}

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], StorageError> {
    let mut mac =
        HmacSha256::new_from_slice(key).map_err(|_| StorageError::Config("invalid signing key"))?;
    mac.update(data);
    let bytes = mac.finalize().into_bytes();
    let mut output = [0u8; 32];
    output.copy_from_slice(&bytes);
    Ok(output)
}

fn amz_timestamp(now: OffsetDateTime) -> Result<String, StorageError> {
    const FORMAT: &[time::format_description::FormatItem<'static>] =
        format_description!("[year][month][day]T[hour][minute][second]Z");
    now.to_offset(time::UtcOffset::UTC)
        .format(FORMAT)
        .map_err(|_| StorageError::Config("invalid timestamp"))
}

fn host_header(url: &Url) -> Result<String, StorageError> {
    let host = url
        .host_str()
        .ok_or(StorageError::Config("invalid S3 endpoint"))?;
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    match url.port() {
        Some(port) => Ok(format!("{host}:{port}")),
        None => Ok(host),
    }
}

fn canonical_query(pairs: &[(&str, &str)]) -> String {
    let mut encoded: Vec<(String, String)> = pairs
        .iter()
        .map(|(key, value)| (encode_component(key), encode_component(value)))
        .collect();
    encoded.sort();
    encoded
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn encode_path(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                encoded.push(char::from(byte));
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

fn encode_component(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(char::from(byte));
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

fn validate_endpoint(endpoint: &str) -> Result<String, StorageError> {
    let url = Url::parse(endpoint).map_err(|_| StorageError::Config("invalid S3 endpoint"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(StorageError::Config(
            "S3 endpoint must not contain credentials",
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(StorageError::Config("S3 endpoint must not contain a query"));
    }
    if !url.path().is_empty() && url.path() != "/" {
        return Err(StorageError::Config("S3 endpoint must not contain a path"));
    }
    match url.scheme() {
        "https" => {}
        "http" if url.host_str().is_some_and(crate::pds::is_loopback_host) => {}
        _ => {
            return Err(StorageError::Config(
                "S3 endpoint must use HTTPS except for loopback mocks",
            ));
        }
    }
    Ok(endpoint.trim_end_matches('/').to_string())
}

fn validate_bucket(bucket: &str) -> Result<(), StorageError> {
    if !(3..=63).contains(&bucket.len())
        || bucket.starts_with('.')
        || bucket.ends_with('.')
        || bucket.contains("..")
        || bucket.contains(".-")
        || bucket.contains("-.")
        || bucket.parse::<std::net::Ipv4Addr>().is_ok()
    {
        return Err(StorageError::Config("invalid S3 bucket"));
    }
    let bytes = bucket.as_bytes();
    if !bytes
        .first()
        .is_some_and(|byte| byte.is_ascii_alphanumeric())
        || !bytes
            .last()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        || !bytes.iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-')
        })
    {
        return Err(StorageError::Config("invalid S3 bucket"));
    }
    Ok(())
}

fn normalize_prefix(prefix: &str) -> Result<String, StorageError> {
    let trimmed = prefix.trim_matches('/');
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(StorageError::Config("invalid S3 prefix"));
    }
    for segment in trimmed.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || !segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(StorageError::Config("invalid S3 prefix"));
        }
    }
    Ok(trimmed.to_string())
}

fn validate_region(region: &str) -> Result<(), StorageError> {
    if region.is_empty()
        || region.len() > 64
        || !region
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(StorageError::Config("invalid S3 region"));
    }
    Ok(())
}

fn validate_vault_id(vault_id: &str) -> Result<(), StorageError> {
    if vault_id.is_empty()
        || vault_id.len() > 128
        || vault_id
            .bytes()
            .any(|byte| byte.is_ascii_control() || matches!(byte, b'/' | b'\\' | b'?' | b'#'))
    {
        return Err(StorageError::InvalidPath);
    }
    Ok(())
}

fn tag_values<'a>(text: &'a str, tag: &str) -> Result<Vec<&'a str>, StorageError> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut values = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(&open) {
        let after = &rest[start + open.len()..];
        let Some(end) = after.find(&close) else {
            return Err(StorageError::MalformedArchive);
        };
        values.push(&after[..end]);
        rest = &after[end + close.len()..];
    }
    Ok(values)
}

fn single_tag(text: &str, tag: &str) -> Result<Option<String>, StorageError> {
    let values = tag_values(text, tag)?;
    match values.as_slice() {
        [] => Ok(None),
        [value] => Ok(Some(xml_unescape(value)?)),
        _ => Err(StorageError::MalformedArchive),
    }
}

fn xml_unescape(value: &str) -> Result<String, StorageError> {
    let mut decoded = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(index) = rest.find('&') {
        decoded.push_str(&rest[..index]);
        let tail = &rest[index..];
        let (replacement, consumed) = if tail.starts_with("&amp;") {
            ('&', 5)
        } else if tail.starts_with("&lt;") {
            ('<', 4)
        } else if tail.starts_with("&gt;") {
            ('>', 4)
        } else if tail.starts_with("&quot;") {
            ('"', 6)
        } else if tail.starts_with("&apos;") {
            ('\'', 6)
        } else {
            return Err(StorageError::MalformedArchive);
        };
        decoded.push(replacement);
        rest = &tail[consumed..];
    }
    decoded.push_str(rest);
    Ok(decoded)
}

fn parse_list_page(
    body: &[u8],
    prefix: &str,
    limit: usize,
    max_bytes: usize,
) -> Result<ListPage, StorageError> {
    if body.len() > max_bytes {
        return Err(StorageError::ResourceLimit);
    }
    let text = std::str::from_utf8(body).map_err(|_| StorageError::MalformedArchive)?;
    let keys = tag_values(text, "Key")?
        .into_iter()
        .map(xml_unescape)
        .collect::<Result<Vec<_>, _>>()?;
    if keys.len() > limit {
        return Err(StorageError::MalformedArchive);
    }
    let mut unique = BTreeSet::new();
    if keys.iter().any(|key| !unique.insert(key.as_str())) {
        return Err(StorageError::MalformedArchive);
    }
    if keys.iter().any(|key| !key.starts_with(prefix)) {
        return Err(StorageError::InvalidPath);
    }
    let truncated = single_tag(text, "IsTruncated")?.ok_or(StorageError::MalformedArchive)?;
    let truncated = match truncated.as_str() {
        "true" => true,
        "false" => false,
        _ => return Err(StorageError::MalformedArchive),
    };
    let token = single_tag(text, "NextContinuationToken")?;
    let next_token = if truncated {
        let token = token.ok_or(StorageError::MalformedArchive)?;
        validate_cursor(&token)?;
        Some(token)
    } else {
        None
    };
    Ok(ListPage { keys, next_token })
}

#[cfg(test)]
mod tests {
    use super::*;

    const GET_VANILLA_CANONICAL: &str = "GET\n/\n\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\nhost;x-amz-date\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const S3_GET_CANONICAL: &str = "GET\n/test.txt\n\nhost:examplebucket.s3.amazonaws.com\nrange:bytes=0-9\nx-amz-content-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\nx-amz-date:20130524T000000Z\n\nhost;range;x-amz-content-sha256;x-amz-date\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const S3_PUT_CANONICAL: &str = "PUT\n/test%24file.text\n\ndate:Fri, 24 May 2013 00:00:00 GMT\nhost:examplebucket.s3.amazonaws.com\nx-amz-content-sha256:44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072\nx-amz-date:20130524T000000Z\nx-amz-storage-class:REDUCED_REDUNDANCY\n\ndate;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class\n44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072";

    fn signer(access: &str, secret: &str, service: &str) -> SigV4Signer {
        SigV4Signer::new(
            Credentials {
                access_key_id: Zeroizing::new(access.to_string()),
                secret_access_key: Zeroizing::new(secret.to_string()),
                session_token: None,
            },
            "us-east-1".to_string(),
            service,
        )
    }

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
            .collect()
    }

    /// Official AWS SigV4 test suite `get-vanilla` vector.
    #[test]
    fn aws_sigv4_get_vanilla_known_answer() {
        let signer = signer(
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "service",
        );
        let (canonical, signed) = signer
            .canonical_request(
                "GET",
                "/",
                "",
                &headers(&[
                    ("host", "example.amazonaws.com"),
                    ("x-amz-date", "20150830T123600Z"),
                ]),
                EMPTY_SHA256,
            )
            .expect("canonical");
        assert_eq!(canonical, GET_VANILLA_CANONICAL);
        assert_eq!(signed, "host;x-amz-date");
        let string_to_sign = signer
            .string_to_sign(&canonical, "20150830T123600Z")
            .expect("string to sign");
        assert_eq!(
            string_to_sign,
            "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/service/aws4_request\nbb579772317eb040ac9ed261061d46c1f17a8133879d6129b6e1c25292927e63"
        );
        assert_eq!(
            signer
                .signature(&string_to_sign, "20150830T123600Z")
                .expect("signature"),
            "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
    }

    /// AWS S3 documentation GET Object example.
    #[test]
    fn aws_sigv4_s3_get_object_known_answer() {
        let signer = signer(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "s3",
        );
        let url = Url::parse("https://examplebucket.s3.amazonaws.com/test.txt").expect("url");
        let signed_headers = signer
            .sign_request(
                "GET",
                &url,
                &[],
                &[("range", "bytes=0-9")],
                None,
                "20130524T000000Z",
            )
            .expect("sign");
        assert_eq!(
            signed_headers
                .get("authorization")
                .and_then(|value| value.to_str().ok()),
            Some(
                "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
            )
        );
        let (canonical, signed) = signer
            .canonical_request(
                "GET",
                "/test.txt",
                "",
                &headers(&[
                    ("host", "examplebucket.s3.amazonaws.com"),
                    ("range", "bytes=0-9"),
                    ("x-amz-content-sha256", EMPTY_SHA256),
                    ("x-amz-date", "20130524T000000Z"),
                ]),
                EMPTY_SHA256,
            )
            .expect("canonical");
        assert_eq!(canonical, S3_GET_CANONICAL);
        assert_eq!(signed, "host;range;x-amz-content-sha256;x-amz-date");
    }

    /// AWS S3 documentation PUT Object example.
    #[test]
    fn aws_sigv4_s3_put_object_known_answer() {
        let signer = signer(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "s3",
        );
        let body = b"Welcome to Amazon S3.";
        let payload_hash = sha256_hex(body);
        assert_eq!(
            payload_hash,
            "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072"
        );
        let url =
            Url::parse("https://examplebucket.s3.amazonaws.com/test%24file.text").expect("url");
        let signed_headers = signer
            .sign_request(
                "PUT",
                &url,
                &[],
                &[
                    ("date", "Fri, 24 May 2013 00:00:00 GMT"),
                    ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
                ],
                Some(body),
                "20130524T000000Z",
            )
            .expect("sign");
        assert_eq!(
            signed_headers
                .get("authorization")
                .and_then(|value| value.to_str().ok()),
            Some(
                "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class,Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
            )
        );
        let (canonical, signed) = signer
            .canonical_request(
                "PUT",
                "/test%24file.text",
                "",
                &headers(&[
                    ("date", "Fri, 24 May 2013 00:00:00 GMT"),
                    ("host", "examplebucket.s3.amazonaws.com"),
                    ("x-amz-content-sha256", &payload_hash),
                    ("x-amz-date", "20130524T000000Z"),
                    ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
                ]),
                &payload_hash,
            )
            .expect("canonical");
        assert_eq!(canonical, S3_PUT_CANONICAL);
        assert_eq!(
            signed,
            "date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class"
        );
    }

    #[test]
    fn debug_never_exposes_secret_material() {
        let signer = signer("AKIDEXAMPLE", "super-secret-value", "s3");
        let debug = format!("{signer:?}");
        assert!(!debug.contains("super-secret-value"));
        assert!(!debug.contains("AKIDEXAMPLE"));
        assert!(debug.contains("[redacted]"));
    }

    #[test]
    fn list_xml_parses_only_bounded_tags() {
        let body = br#"<?xml version="1.0"?><ListBucketResult>
            <Contents><Key>p/records/a/1.json</Key></Contents>
            <Contents><Key>p/records/a/2.json</Key></Contents>
            <IsTruncated>true</IsTruncated>
            <NextContinuationToken>tok&amp;en</NextContinuationToken>
        </ListBucketResult>"#;
        let page = parse_list_page(body, "p/records/a/", 2, 4096).expect("page");
        assert_eq!(page.keys, vec!["p/records/a/1.json", "p/records/a/2.json"]);
        assert_eq!(page.next_token.as_deref(), Some("tok&en"));

        assert!(matches!(
            parse_list_page(body, "p/records/a/", 1, 4096),
            Err(StorageError::MalformedArchive)
        ));
        assert!(matches!(
            parse_list_page(body, "p/records/a/", 2, 16),
            Err(StorageError::ResourceLimit)
        ));
        assert!(matches!(
            parse_list_page(
                b"<ListBucketResult><Contents><Key>p/a</Key></Contents><IsTruncated>true</IsTruncated></ListBucketResult>",
                "p/",
                2,
                4096
            ),
            Err(StorageError::MalformedArchive)
        ));
        assert!(matches!(
            parse_list_page(b"<ListBucketResult></ListBucketResult>", "p/", 2, 4096),
            Err(StorageError::MalformedArchive)
        ));
        assert!(matches!(
            parse_list_page(
                b"<ListBucketResult><Contents><Key>p/a</Key></Contents><Contents><Key>p/a</Key></Contents><IsTruncated>false</IsTruncated></ListBucketResult>",
                "p/",
                2,
                4096
            ),
            Err(StorageError::MalformedArchive)
        ));
    }

    #[test]
    fn journal_requires_new_cid() {
        let legacy = br#"{"version":1,"baseRevision":0,"operations":[{"collection":"dev.keytog.entry","rkey":"a","old":null}]}"#;
        assert!(serde_json::from_slice::<Journal>(legacy).is_err());
        let current = br#"{"version":1,"baseRevision":0,"operations":[{"collection":"dev.keytog.entry","rkey":"a","old":null,"oldEtag":null,"newCid":null}]}"#;
        assert!(serde_json::from_slice::<Journal>(current).is_ok());
    }

    #[test]
    fn legacy_metadata_and_journal_default_lease_fields() {
        let metadata: ReplicaMetadata = serde_json::from_slice(
            br#"{"formatVersion":1,"vaultId":"v","repositoryDid":"did:plc:abcdefghijklmnopqrstuvwx","revision":3}"#,
        )
        .expect("legacy metadata");
        assert_eq!(metadata.fencing_token, 0);
        let journal: Journal =
            serde_json::from_slice(br#"{"version":1,"baseRevision":3,"operations":[]}"#)
                .expect("legacy journal");
        assert!(journal.lease_owner.is_none());
        assert!(journal.fencing_token.is_none());
    }

    #[test]
    fn lease_validation_and_debug_redact_the_owner() {
        let lease = Lease {
            version: S3_LEASE_FORMAT_VERSION,
            owner: "owner-token-value".to_string(),
            expires_at: 10,
            fencing_token: 1,
            journal_base_revision: Some(0),
        };
        lease.validate().expect("valid lease");
        let debug = format!("{lease:?}");
        assert!(!debug.contains("owner-token-value"));
        assert!(debug.contains("[redacted]"));

        let mut invalid = lease.clone();
        invalid.version = 2;
        assert!(invalid.validate().is_err());
        let mut invalid = lease.clone();
        invalid.owner.clear();
        assert!(invalid.validate().is_err());
        let mut invalid = lease.clone();
        invalid.owner = "not/valid".to_string();
        assert!(invalid.validate().is_err());
        let mut invalid = lease.clone();
        invalid.expires_at = 0;
        assert!(invalid.validate().is_err());
        let mut invalid = lease;
        invalid.fencing_token = 0;
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn lease_policy_rejects_invalid_ttl_and_skew() {
        assert!(S3LeasePolicy::new(Duration::ZERO, Duration::ZERO).is_err());
        assert!(S3LeasePolicy::new(Duration::from_secs(1), Duration::from_secs(2)).is_err());
        assert!(S3LeasePolicy::new(Duration::from_secs(301), Duration::from_secs(1)).is_err());
        assert!(S3LeasePolicy::new(Duration::from_millis(1500), Duration::ZERO).is_err());
        let policy = S3LeasePolicy::new(Duration::from_secs(30), Duration::from_secs(5))
            .expect("valid policy");
        assert_eq!(policy.ttl(), Duration::from_secs(30));
        assert_eq!(policy.max_skew(), Duration::from_secs(5));
    }

    #[test]
    fn lease_owner_tokens_are_bounded_hex() {
        let owner = random_lease_owner().expect("owner");
        assert_eq!(owner.len(), 32);
        assert!(valid_lease_owner(&owner));
        assert_ne!(owner, random_lease_owner().expect("owner"));
    }

    #[test]
    fn store_revision_round_trips_revision_and_etag() {
        let revision = StoreRevision::new("7:\"abc\"");
        assert_eq!(
            parse_store_revision(&revision).expect("revision"),
            (7, "\"abc\"".to_string())
        );
        assert!(parse_store_revision(&StoreRevision::new("7")).is_err());
        assert!(parse_store_revision(&StoreRevision::new("x:\"abc\"")).is_err());
        assert!(parse_store_revision(&StoreRevision::new("7:")).is_err());
    }

    #[test]
    fn credentials_parse_the_default_aws_profile() {
        let credentials = parse_credentials(
            b"[default]\naws_access_key_id = AKIDEXAMPLE\naws_secret_access_key = s3cr3t\naws_session_token = tok\n",
        )
        .expect("credentials");
        assert_eq!(credentials.access_key_id.as_str(), "AKIDEXAMPLE");
        assert_eq!(credentials.secret_access_key.as_str(), "s3cr3t");
        assert_eq!(
            credentials.session_token.as_deref().map(String::as_str),
            Some("tok")
        );
        assert!(matches!(
            parse_credentials(
                b"[default]\naws_access_key_id = A\naws_access_key_id = B\naws_secret_access_key = S\n"
            ),
            Err(StorageError::MalformedArchive)
        ));
        assert!(matches!(
            parse_credentials(b"[default]\naws_access_key_id = A\n"),
            Err(StorageError::MalformedArchive)
        ));
        assert!(matches!(
            parse_credentials(b"[other]\naws_access_key_id = A\naws_secret_access_key = S\n"),
            Err(StorageError::MalformedArchive)
        ));
    }

    #[test]
    fn session_tokens_are_signed() {
        let signer = SigV4Signer::new(
            Credentials {
                access_key_id: Zeroizing::new("AKIDEXAMPLE".to_string()),
                secret_access_key: Zeroizing::new("secret".to_string()),
                session_token: Some(Zeroizing::new("session-token".to_string())),
            },
            "us-east-1".to_string(),
            "s3",
        );
        let url = Url::parse("https://example.amazonaws.com/").expect("url");
        let headers = signer
            .sign_request("GET", &url, &[], &[], None, "20150830T123600Z")
            .expect("sign");
        assert_eq!(
            headers
                .get("x-amz-security-token")
                .and_then(|value| value.to_str().ok()),
            Some("session-token")
        );
        let authorization = headers
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .expect("authorization");
        assert!(authorization.contains("x-amz-security-token"));
    }

    const _: () = assert!(
        S3Limits::DEFAULT.max_batch_writes >= keytog_core::keep::MAX_KEEP_SHRED_WRITES,
        "the default S3 batch cap must not reject a legitimate Keep shred"
    );

    #[test]
    fn ipv6_hosts_are_bracketed_once() {
        let url = Url::parse("http://[::1]:9000/bucket/key").expect("url");
        assert_eq!(host_header(&url).expect("host"), "[::1]:9000");
    }

    #[test]
    fn config_accepts_custom_ca_trust() {
        let cert =
            rcgen::generate_simple_self_signed(["s3.keytog.test".to_string()]).expect("cert");
        let trust = crate::tls::CaTrust::from_pem(cert.cert.pem().as_bytes()).expect("ca");
        let config = S3ReplicaConfig::new(
            "https://s3.keytog.test",
            "keytog-live",
            "vaults/test",
            "/tmp/creds.ini",
            "us-east-1",
            "did:plc:abcdefghijklmnopqrstuvwx",
            "11111111-1111-1111-1111-111111111111",
        )
        .expect("config")
        .with_ca_trust(trust);
        assert!(config.ca_trust.is_some());
    }
}
