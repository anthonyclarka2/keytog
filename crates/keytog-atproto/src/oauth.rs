//! OAuth 2.1 sessions with RFC 9449 DPoP (SM-33).
//!
//! This module implements the client half of the ATProto OAuth profile used by
//! `com.atproto.space.*`: authorization-code login with PKCE `S256`, DPoP-bound
//! access tokens, and a single-use `use_dpop_nonce` retry. Access tokens are
//! treated as opaque strings; no token is ever decoded as a JWT.
//!
//! # DPoP proof format
//!
//! A proof is a compact JWS over `base64url(header) || "." || base64url(claims)`
//! signed with ES256:
//!
//! ```json
//! {"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC","crv":"P-256","x":"...","y":"..."}}
//! {"jti":"...","htm":"GET","htu":"https://pds.example/xrpc/...","iat":0,
//!  "ath":"...","nonce":"..."}
//! ```
//!
//! `jwk` contains only `kty`, `crv`, `x`, and `y`. `htu` is normalized to
//! scheme, host, optional non-default port, and path (no query or fragment).
//! `ath` is `base64url_nopad(SHA-256(access_token))` and is present only on
//! resource requests. `nonce` is present when that origin supplied one.
//!
//! # Authorization-server binding
//!
//! The PDS origin and authorization server are separate trust roles. The issuer
//! is pinned by [`OAuthLoginConfig`] or [`PdsAuth::OAuthDpop`]. Login and
//! session creation fetch `https://{issuer}/.well-known/oauth-authorization-server`
//! once over HTTPS before sending credentials: the advertised `issuer` must
//! match the pin, the token endpoint must match the configured endpoint, and
//! every authorization or PAR endpoint must be same-origin with the issuer.
//! Refreshes re-check that origin and reject a token response whose optional
//! `iss` differs from the pin.
//!
//! # Login transitions
//!
//! [`oauth_login_begin`] fetches the issuer metadata, performs a PAR request
//! with PKCE `S256`, a random callback state, `login_hint`, and the required
//! `atproto`, Space, and blob scopes. It returns an authorization URL and an
//! opaque pending value. [`oauth_login_complete`] validates the callback state
//! and RFC 9207 `iss`, exchanges the code with the original verifier, and
//! enforces the returned DID and scope set before returning [`PdsAuth`].
//!
//! # Nonce and refresh rules
//!
//! Every response to a request that carried a DPoP proof must include a
//! non-empty `DPoP-Nonce` header (case-insensitive); a missing header is an
//! authentication failure. A `4xx` nonce challenge updates the origin’s cached
//! nonce and allows one retry. Resource servers signal `use_dpop_nonce` in a
//! `WWW-Authenticate` DPoP challenge. Authorization servers use an OAuth JSON
//! error. A non-nonce `401` on an idempotent read refreshes the
//! access token once at `token_endpoint`; the refresh response's `sub` must
//! equal the configured DID and an optional `iss` must equal the pinned
//! authorization-server issuer. `400`, `401`, and `403` refresh failures mark the
//! session dead, while `429` and `5xx` leave it active. There is no downgrade
//! to Bearer or app-password auth.
//!
//! # Secret handling
//!
//! Signing keys are `ZeroizeOnDrop`; access, refresh, and authorization-code
//! values live in [`Zeroizing`] buffers. `reqwest` takes one copy of each
//! request body for the transport, which cannot be zeroized after `send`; the
//! caller's buffers are still cleared on drop. Error text is redacted for known
//! tokens, stripped of control characters, and bounded.

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::BASE64URL_NOPAD;
use getrandom::fill as fill_random;
use keytog_core::beta_enrollment::BetaDeviceEnrollment;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue, WWW_AUTHENTICATE};
use reqwest::{Method, Url};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::anchor_store::sync_directory;
use crate::lock::FileLock;
use crate::pds::{
    PdsTimeouts, ResponseLimits, parse_xrpc_error, read_bounded, redact, validate_base_url,
    validate_endpoint,
};
use crate::storage::{StorageError, validate_collection, validate_repository_did, validate_rkey};
use crate::tls::CaTrust;

const AS_METADATA_PATH: &str = "/.well-known/oauth-authorization-server";
const DPOP_NONCE: &str = "DPoP-Nonce";
const USE_DPOP_NONCE: &str = "use_dpop_nonce";
const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";
const ATPROTO_SCOPE: &str = "atproto";
const BLOB_SCOPE: &str = "blob:application/octet-stream";
const TOKEN_RESPONSE_LIMIT_BYTES: usize = 64 * 1024;
const AS_METADATA_LIMIT_BYTES: usize = 64 * 1024;
/// Maximum OAuth session-store size accepted from disk.
const OAUTH_SESSION_STORE_LIMIT_BYTES: usize = 64 * 1024;
/// Current OAuth session-store format version.
pub const OAUTH_SESSION_STORE_VERSION: u32 = 1;

/// A zeroizing P-256 signing key with its public ES256 JWK.
///
/// `Debug` and `Display` never render private material. The key is used both
/// for DPoP proofs and, by the Space adapter, as an ephemeral credential key.
pub struct DpopKey {
    signing: SigningKey,
    jwk: Value,
}

impl DpopKey {
    /// Generates a fresh P-256 key from the operating-system CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] when system entropy is unavailable.
    pub fn generate() -> Result<Self, StorageError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        fill_random(seed.as_mut_slice())
            .map_err(|_| StorageError::Config("operating-system entropy is unavailable"))?;
        Self::from_seed(&seed)
    }

    /// Creates a deterministic key from a 32-byte P-256 scalar.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] when the scalar is invalid.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, StorageError> {
        let signing =
            SigningKey::from_slice(seed).map_err(|_| StorageError::Config("invalid P-256 key"))?;
        let point = signing.verifying_key().to_sec1_point(false);
        let bytes = point.as_bytes();
        if bytes.len() != 65 || bytes[0] != 0x04 {
            return Err(StorageError::Config("invalid P-256 public key"));
        }
        let x = bytes
            .get(1..33)
            .ok_or(StorageError::Config("invalid P-256 public key"))?;
        let y = bytes
            .get(33..65)
            .ok_or(StorageError::Config("invalid P-256 public key"))?;
        let jwk = json!({
            "kty": "EC",
            "crv": "P-256",
            "x": BASE64URL_NOPAD.encode(x),
            "y": BASE64URL_NOPAD.encode(y),
        });
        Ok(Self { signing, jwk })
    }

    /// Returns the public ES256 JWK (`kty`, `crv`, `x`, `y` only).
    #[must_use]
    pub fn public_jwk(&self) -> &Value {
        &self.jwk
    }

    /// Returns the compressed P-256 public key as an uncompressed-multicodec
    /// `did:key`.
    ///
    /// The multicodec is `p256-pub` (`0x1200`), multibase-encoded as base58btc.
    #[must_use]
    pub fn did_key(&self) -> String {
        let point = self.signing.verifying_key().to_sec1_point(true);
        let mut bytes = Vec::with_capacity(35);
        // Unsigned varint for the 0x1200 p256-pub multicodec.
        bytes.extend_from_slice(&[0x80, 0x24]);
        bytes.extend_from_slice(point.as_bytes());
        format!(
            "did:key:{}",
            multibase::encode(multibase::Base::Base58Btc, bytes)
        )
    }

    /// Signs a message with ES256 and returns the low-S `r || s` encoding.
    ///
    /// P-256 signatures use SHA-256 as the hash. RFC 9421 verifiers for
    /// `ecdsa-p256-sha256` must accept both low-S and high-S encodings even
    /// though this client always produces low-S.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] if the signature cannot be encoded.
    pub fn sign_es256(&self, message: &[u8]) -> Result<[u8; 64], StorageError> {
        let signature: Signature = self.signing.sign(message);
        let bytes = signature.normalize_s().to_bytes();
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| StorageError::Config("invalid P-256 signature encoding"))
    }
}

impl fmt::Debug for DpopKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DpopKey")
            .field("public_jwk", &self.jwk)
            .field("signing", &"[redacted]")
            .finish()
    }
}

impl fmt::Display for DpopKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

impl ZeroizeOnDrop for DpopKey {}

/// A rotating OAuth session record persisted for reuse across CLI invocations.
///
/// Access and refresh tokens are kept in [`Zeroizing`] buffers and are never
/// rendered by `Debug`. The record is a protected input/output; callers must
/// create it `0600` and update it atomically.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OAuthSessionRecord {
    version: u32,
    issuer: String,
    client_id: String,
    token_endpoint: String,
    did: String,
    access_token: Zeroizing<String>,
    refresh_token: Zeroizing<String>,
    #[serde(default)]
    as_nonce: Option<String>,
    #[serde(default)]
    pds_nonce: Option<String>,
}

impl OAuthSessionRecord {
    /// Builds and validates an OAuth session record.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] for invalid URLs or metadata fields and
    /// [`StorageError::Auth`] for empty tokens.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        issuer: impl Into<String>,
        client_id: impl Into<String>,
        token_endpoint: impl Into<String>,
        did: impl Into<String>,
        access_token: impl Into<String>,
        refresh_token: impl Into<String>,
        as_nonce: Option<String>,
        pds_nonce: Option<String>,
    ) -> Result<Self, StorageError> {
        let record = Self {
            version: OAUTH_SESSION_STORE_VERSION,
            issuer: issuer.into(),
            client_id: client_id.into(),
            token_endpoint: token_endpoint.into(),
            did: did.into(),
            access_token: Zeroizing::new(access_token.into()),
            refresh_token: Zeroizing::new(refresh_token.into()),
            as_nonce,
            pds_nonce,
        };
        record.validate()?;
        Ok(record)
    }

    #[allow(clippy::too_many_arguments)]
    fn from_session(
        did: &str,
        issuer: String,
        client_id: String,
        token_endpoint: String,
        access_token: Zeroizing<String>,
        refresh_token: Zeroizing<String>,
        as_nonce: Option<String>,
        pds_nonce: Option<String>,
    ) -> Self {
        Self {
            version: OAUTH_SESSION_STORE_VERSION,
            issuer,
            client_id,
            token_endpoint,
            did: did.to_string(),
            access_token,
            refresh_token,
            as_nonce,
            pds_nonce,
        }
    }

    fn validate(&self) -> Result<(), StorageError> {
        if self.version != OAUTH_SESSION_STORE_VERSION {
            return Err(StorageError::Config(
                "unsupported OAuth session store version",
            ));
        }
        validate_base_url(&self.issuer)?;
        validate_repository_did(&self.did)?;
        if self.client_id.is_empty() || self.client_id.len() > 1024 {
            return Err(StorageError::Config("invalid OAuth session client ID"));
        }
        let issuer = Url::parse(&self.issuer)
            .map_err(|_| StorageError::Config("invalid OAuth session issuer"))?;
        let token_endpoint = Url::parse(&self.token_endpoint)
            .map_err(|_| StorageError::Config("invalid OAuth session token endpoint"))?;
        validate_endpoint(&token_endpoint, true)?;
        if token_endpoint.origin() != issuer.origin() {
            return Err(StorageError::Config(
                "OAuth session token endpoint is not bound to its issuer",
            ));
        }
        if self.access_token.is_empty() || self.refresh_token.is_empty() {
            return Err(StorageError::Auth);
        }
        if self.as_nonce.as_deref() == Some("") || self.pds_nonce.as_deref() == Some("") {
            return Err(StorageError::Config(
                "OAuth session nonces must not be empty",
            ));
        }
        Ok(())
    }

    /// Validates the record against the caller's expected identity and optional
    /// CLI overrides.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] when the store is malformed or any
    /// supplied issuer, client ID, token endpoint, or DID differs from the
    /// record, and [`StorageError::Auth`] for empty tokens.
    pub fn validate_for(
        &self,
        expected_did: &str,
        issuer: Option<&str>,
        client_id: Option<&str>,
        token_endpoint: Option<&str>,
    ) -> Result<(), StorageError> {
        self.validate()?;
        if self.did != expected_did {
            return Err(StorageError::Config("OAuth session store DID mismatch"));
        }
        if issuer.is_some_and(|issuer| !issuer_matches(issuer, &self.issuer)) {
            return Err(StorageError::Config("OAuth session store issuer mismatch"));
        }
        if client_id.is_some_and(|client_id| client_id != self.client_id) {
            return Err(StorageError::Config(
                "OAuth session store client ID mismatch",
            ));
        }
        if token_endpoint.is_some_and(|endpoint| endpoint != self.token_endpoint) {
            return Err(StorageError::Config(
                "OAuth session store token endpoint mismatch",
            ));
        }
        Ok(())
    }

    /// Returns the issuer pinned by the record.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Returns the OAuth client ID.
    #[must_use]
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// Returns the token endpoint.
    #[must_use]
    pub fn token_endpoint(&self) -> &str {
        &self.token_endpoint
    }

    /// Returns the expected repository/account DID.
    #[must_use]
    pub fn expected_did(&self) -> &str {
        &self.did
    }

    /// Returns the current access token.
    #[must_use]
    pub fn access_token(&self) -> &str {
        &self.access_token
    }

    /// Returns the current refresh token.
    #[must_use]
    pub fn refresh_token(&self) -> &str {
        &self.refresh_token
    }

    /// Returns the cached authorization-server nonce.
    #[must_use]
    pub fn as_nonce(&self) -> Option<&str> {
        self.as_nonce.as_deref()
    }

    /// Returns the cached PDS nonce.
    #[must_use]
    pub fn pds_nonce(&self) -> Option<&str> {
        self.pds_nonce.as_deref()
    }

    /// Converts the record into DPoP auth for a new session.
    #[must_use]
    pub fn into_auth(self, dpop_key: DpopKey) -> PdsAuth {
        PdsAuth::OAuthDpop {
            issuer: self.issuer,
            client_id: self.client_id,
            token_endpoint: self.token_endpoint,
            dpop_key,
            initial_access_token: self.access_token,
            initial_refresh_token: self.refresh_token,
            as_nonce: self.as_nonce,
            pds_nonce: self.pds_nonce,
        }
    }
}

impl fmt::Debug for OAuthSessionRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OAuthSessionRecord")
            .field("version", &self.version)
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("token_endpoint", &self.token_endpoint)
            .field("did", &self.did)
            .field("access_token", &"[redacted]")
            .field("refresh_token", &"[redacted]")
            .field("as_nonce", &self.as_nonce)
            .field("pds_nonce", &self.pds_nonce)
            .finish()
    }
}

/// An owner-only, atomically replaced OAuth session store.
#[derive(Clone, Debug)]
pub struct OAuthSessionStore {
    path: PathBuf,
}

impl OAuthSessionStore {
    /// Creates a store handle for `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Returns the store path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Loads and validates the stored session.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::NotFound`] when the store does not exist,
    /// [`StorageError::Config`] for an unsafe, malformed, or unsupported store,
    /// [`StorageError::Auth`] for empty tokens, and I/O errors otherwise.
    pub async fn load(&self) -> Result<OAuthSessionRecord, StorageError> {
        let mut options = tokio::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            options.custom_flags(libc::O_NOFOLLOW);
        }
        let file = match options.open(&self.path).await {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(StorageError::NotFound);
            }
            Err(_) => {
                return Err(StorageError::Config("cannot open OAuth session store"));
            }
        };
        let metadata = file
            .metadata()
            .await
            .map_err(|_| StorageError::Config("cannot inspect OAuth session store"))?;
        validate_session_store_metadata(&metadata)?;
        let limit = u64::try_from(OAUTH_SESSION_STORE_LIMIT_BYTES.saturating_add(1))
            .map_err(|_| StorageError::Config("invalid OAuth session store limit"))?;
        let mut bytes = Zeroizing::new(Vec::new());
        file.take(limit)
            .read_to_end(bytes.as_mut())
            .await
            .map_err(StorageError::Io)?;
        if bytes.len() > OAUTH_SESSION_STORE_LIMIT_BYTES {
            return Err(StorageError::ResourceLimit);
        }
        let record: OAuthSessionRecord = serde_json::from_slice(bytes.as_slice())
            .map_err(|_| StorageError::Config("malformed OAuth session store"))?;
        record.validate()?;
        Ok(record)
    }

    /// Atomically replaces the stored session.
    ///
    /// The file is created owner-only (`0600`) through a temporary file, fsynced,
    /// and renamed over the destination. Callers that refresh across processes
    /// must hold [`Self::lock`] across the refresh and this save.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] for an invalid record or destination,
    /// [`StorageError::ResourceLimit`] for an oversized record, and I/O errors
    /// otherwise.
    pub async fn save(&self, record: &OAuthSessionRecord) -> Result<(), StorageError> {
        record.validate()?;
        let parent = store_parent(&self.path);
        if !parent.is_dir() {
            return Err(StorageError::Config(
                "OAuth session store parent directory is missing",
            ));
        }
        let bytes = Zeroizing::new(
            serde_json::to_vec(record)
                .map_err(|_| StorageError::Config("cannot encode OAuth session store"))?,
        );
        if bytes.len() > OAUTH_SESSION_STORE_LIMIT_BYTES {
            return Err(StorageError::ResourceLimit);
        }
        for _ in 0..16u32 {
            let mut suffix = [0u8; 16];
            getrandom::fill(&mut suffix)
                .map_err(|_| StorageError::Config("cannot generate session-store name"))?;
            let temp = parent.join(format!(
                ".keytog-oauth-session-{}.tmp",
                data_encoding::HEXLOWER.encode(&suffix)
            ));
            let mut options = tokio::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            let mut file = match options.open(&temp).await {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(StorageError::Io(error)),
            };
            let result = async {
                file.write_all(bytes.as_slice())
                    .await
                    .map_err(StorageError::Io)?;
                file.sync_all().await.map_err(StorageError::Io)?;
                Ok::<(), StorageError>(())
            }
            .await;
            drop(file);
            if let Err(error) = result {
                let _ = tokio::fs::remove_file(&temp).await;
                return Err(error);
            }
            if let Err(error) = tokio::fs::rename(&temp, &self.path).await {
                let _ = tokio::fs::remove_file(&temp).await;
                return Err(StorageError::Io(error));
            }
            return sync_directory(&parent).await;
        }
        Err(StorageError::Config("cannot stage the OAuth session store"))
    }

    /// Takes the cross-process refresh/update lock for this store.
    ///
    /// The lock blocks up to five seconds and returns [`StorageError::Conflict`]
    /// if another process keeps it longer.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Conflict`] on timeout or an I/O/path error.
    pub async fn lock(&self) -> Result<FileLock, StorageError> {
        let mut lock_name = self.path.clone().into_os_string();
        lock_name.push(".lock");
        let lock_path = PathBuf::from(lock_name);
        for _ in 0..100 {
            match FileLock::acquire(&lock_path) {
                Ok(lock) => return Ok(lock),
                Err(StorageError::Conflict) => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                Err(error) => return Err(error),
            }
        }
        Err(StorageError::Conflict)
    }
}

fn store_parent(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

fn validate_session_store_metadata(metadata: &std::fs::Metadata) -> Result<(), StorageError> {
    if !metadata.is_file() {
        return Err(StorageError::Config(
            "OAuth session store is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
            return Err(StorageError::Config(
                "OAuth session store must be owner-only (0600)",
            ));
        }
    }
    Ok(())
}

/// A validated authorization-server metadata document.
struct AuthorizationServerMetadata {
    token_endpoint: Url,
    authorization_endpoint: Option<Url>,
    pushed_authorization_request_endpoint: Option<Url>,
}

#[derive(Deserialize)]
struct AuthorizationServerMetadataResponse {
    issuer: String,
    token_endpoint: String,
    #[serde(default)]
    authorization_endpoint: Option<String>,
    #[serde(default)]
    pushed_authorization_request_endpoint: Option<String>,
}

/// Fetches and validates the authorization-server metadata for `issuer`.
///
/// The metadata issuer must match the pinned issuer after trimming trailing
/// slashes, and every advertised endpoint must be HTTPS outside loopback and
/// same-origin with the issuer.
async fn discover_authorization_server(
    client: &reqwest::Client,
    issuer: &str,
    max_bytes: usize,
) -> Result<AuthorizationServerMetadata, StorageError> {
    validate_base_url(issuer)?;
    let issuer_url = Url::parse(issuer)
        .map_err(|_| StorageError::Config("invalid authorization server issuer"))?;
    let metadata_url = Url::parse(&format!(
        "{}{AS_METADATA_PATH}",
        issuer.trim_end_matches('/')
    ))
    .map_err(|_| StorageError::Config("invalid authorization server issuer"))?;
    let response = client
        .get(metadata_url)
        .send()
        .await
        .map_err(|_| StorageError::Http)?;
    if !response.status().is_success() {
        return Err(StorageError::Config(
            "authorization server metadata is unavailable",
        ));
    }
    let body = read_bounded(response, max_bytes).await?;
    let response: AuthorizationServerMetadataResponse = serde_json::from_slice(&body)
        .map_err(|_| StorageError::Config("malformed authorization server metadata"))?;
    if !issuer_matches(issuer, &response.issuer) {
        return Err(StorageError::Config(
            "authorization server metadata issuer mismatch",
        ));
    }
    let token_endpoint = metadata_endpoint(
        &issuer_url,
        &response.token_endpoint,
        "token endpoint is not bound to the authorization server issuer",
    )?;
    let authorization_endpoint = response
        .authorization_endpoint
        .as_deref()
        .map(|endpoint| {
            metadata_endpoint(
                &issuer_url,
                endpoint,
                "authorization endpoint is not bound to the authorization server issuer",
            )
        })
        .transpose()?;
    let pushed_authorization_request_endpoint = response
        .pushed_authorization_request_endpoint
        .as_deref()
        .map(|endpoint| {
            metadata_endpoint(
                &issuer_url,
                endpoint,
                "PAR endpoint is not bound to the authorization server issuer",
            )
        })
        .transpose()?;
    Ok(AuthorizationServerMetadata {
        token_endpoint,
        authorization_endpoint,
        pushed_authorization_request_endpoint,
    })
}

fn metadata_endpoint(
    issuer: &Url,
    endpoint: &str,
    unbound_error: &'static str,
) -> Result<Url, StorageError> {
    let endpoint = Url::parse(endpoint)
        .map_err(|_| StorageError::Config("invalid authorization server endpoint"))?;
    validate_endpoint(&endpoint, true)?;
    if endpoint.origin() != issuer.origin() {
        return Err(StorageError::Config(unbound_error));
    }
    Ok(endpoint)
}

fn issuer_matches(configured: &str, advertised: &str) -> bool {
    configured.trim_end_matches('/') == advertised.trim_end_matches('/')
}

/// Authentication configured for a PDS session.
///
/// App-password auth remains available for public-repository adapters. Space
/// operations require [`PdsAuth::OAuthDpop`] because `com.atproto.space.*`
/// enforces `ACCESS_FULL`, which excludes app passwords.
// The variant shape mirrors PHASE-5.md exactly; boxing `OAuthDpop` would change
// the public constructor surface for a small stack-size win.
#[allow(clippy::large_enum_variant)]
pub enum PdsAuth {
    /// App-password login (`com.atproto.server.createSession`).
    AppPassword {
        /// Account handle, e-mail, or DID.
        identifier: String,
        /// App password.
        app_password: Zeroizing<String>,
    },
    /// OAuth 2.1 with a DPoP-bound access token.
    OAuthDpop {
        /// Pinned authorization-server issuer URL.
        issuer: String,
        /// OAuth client ID.
        client_id: String,
        /// Absolute token endpoint URL bound to `issuer`.
        token_endpoint: String,
        /// DPoP signing key.
        dpop_key: DpopKey,
        /// Current opaque access token.
        initial_access_token: Zeroizing<String>,
        /// Current refresh token.
        initial_refresh_token: Zeroizing<String>,
        /// Cached nonce for the token endpoint origin.
        as_nonce: Option<String>,
        /// Cached nonce for the PDS origin.
        pds_nonce: Option<String>,
    },
}

impl fmt::Debug for PdsAuth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AppPassword {
                identifier,
                app_password: _,
            } => formatter
                .debug_struct("PdsAuth::AppPassword")
                .field("identifier", identifier)
                .field("app_password", &"[redacted]")
                .finish(),
            Self::OAuthDpop {
                issuer,
                client_id,
                token_endpoint,
                dpop_key,
                initial_access_token: _,
                initial_refresh_token: _,
                as_nonce,
                pds_nonce,
            } => formatter
                .debug_struct("PdsAuth::OAuthDpop")
                .field("issuer", issuer)
                .field("client_id", client_id)
                .field("token_endpoint", token_endpoint)
                .field("dpop_key", dpop_key)
                .field("initial_access_token", &"[redacted]")
                .field("initial_refresh_token", &"[redacted]")
                .field("as_nonce", as_nonce)
                .field("pds_nonce", pds_nonce)
                .finish(),
        }
    }
}

/// The lifecycle state of an OAuth DPoP session.
// The variant shape mirrors PHASE-5.md exactly; boxing `ActiveDpop` would change
// the public field type.
#[allow(clippy::large_enum_variant)]
pub enum SessionV2 {
    /// A Phase 2 app-password Bearer session.
    ActiveBearer {
        /// Access JWT.
        access_jwt: Zeroizing<String>,
        /// Refresh JWT.
        refresh_jwt: Zeroizing<String>,
        /// Number of successful refreshes observed by this session.
        server_generation: u64,
    },
    /// An OAuth 2.1 DPoP session.
    ActiveDpop {
        /// Opaque access token.
        access_token: Zeroizing<String>,
        /// Refresh token.
        refresh_token: Zeroizing<String>,
        /// OAuth client ID used for refresh requests.
        client_id: String,
        /// Pinned authorization-server issuer URL.
        issuer: String,
        /// Absolute OAuth token endpoint bound to `issuer`.
        token_endpoint: String,
        /// DPoP signing key.
        dpop_key: DpopKey,
        /// Cached nonce for the token endpoint origin.
        as_nonce: Option<String>,
        /// Cached nonce for the PDS origin.
        pds_nonce: Option<String>,
        /// Number of successful refreshes observed by this session.
        server_generation: u64,
    },
    /// The session cannot authenticate again.
    Dead,
}

impl fmt::Debug for SessionV2 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ActiveBearer {
                access_jwt: _,
                refresh_jwt: _,
                server_generation,
            } => formatter
                .debug_struct("SessionV2::ActiveBearer")
                .field("access_jwt", &"[redacted]")
                .field("refresh_jwt", &"[redacted]")
                .field("server_generation", server_generation)
                .finish(),
            Self::ActiveDpop {
                access_token: _,
                refresh_token: _,
                client_id,
                issuer,
                token_endpoint,
                dpop_key,
                as_nonce,
                pds_nonce,
                server_generation,
            } => formatter
                .debug_struct("SessionV2::ActiveDpop")
                .field("access_token", &"[redacted]")
                .field("refresh_token", &"[redacted]")
                .field("client_id", client_id)
                .field("issuer", issuer)
                .field("token_endpoint", token_endpoint)
                .field("dpop_key", dpop_key)
                .field("as_nonce", as_nonce)
                .field("pds_nonce", pds_nonce)
                .field("server_generation", server_generation)
                .finish(),
            Self::Dead => formatter.write_str("SessionV2::Dead"),
        }
    }
}

/// A redacted snapshot of [`SessionV2`] for diagnostics and tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionStatus {
    /// The session is active with the given server generation.
    ActiveDpop {
        /// Number of successful token refreshes.
        server_generation: u64,
    },
    /// The session is dead.
    Dead,
}

/// An OAuth 2.1 DPoP session bound to one PDS origin and DID.
///
/// The dedicated `reqwest` client never follows redirects and applies the
/// configured connect and request timeouts. All requests carry
/// `Authorization: DPoP <opaque token>` and a fresh ES256 `DPoP` proof.
pub struct DpopSession {
    client: reqwest::Client,
    base_url: String,
    expected_did: String,
    state: Mutex<SessionV2>,
    refresh_lock: Mutex<()>,
    session_store: Option<OAuthSessionStore>,
    limits: ResponseLimits,
}

impl fmt::Debug for DpopSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DpopSession")
            .field("client", &"[reqwest::Client]")
            .field("base_url", &self.base_url)
            .field("expected_did", &self.expected_did)
            .field("state", &"[redacted]")
            .field("refresh_lock", &"[tokio::sync::Mutex]")
            .field(
                "session_store",
                &self.session_store.as_ref().map(OAuthSessionStore::path),
            )
            .field("limits", &self.limits)
            .finish()
    }
}

impl DpopSession {
    /// Creates a session from OAuth DPoP auth.
    ///
    /// The PDS base URL and authorization-server issuer must use HTTPS outside
    /// loopback and must not contain credentials, a query, or a path. The
    /// issuer metadata is fetched once; its `issuer` must match `issuer`, and
    /// its `token_endpoint` must equal the configured token endpoint and be
    /// same-origin with the issuer. Any advertised authorization or PAR
    /// endpoint must also be same-origin.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] for invalid URLs, limits, DID, auth, or
    /// a metadata binding mismatch, and for [`PdsAuth::AppPassword`] (which
    /// must use [`crate::pds::PublicPdsAdapter`]).
    pub async fn open(
        base_url: &str,
        expected_did: &str,
        auth: PdsAuth,
        response_limits: ResponseLimits,
        timeouts: PdsTimeouts,
    ) -> Result<Self, StorageError> {
        Self::open_with_session_store(
            base_url,
            expected_did,
            auth,
            response_limits,
            timeouts,
            None,
        )
        .await
    }

    /// Creates a session with an optional protected rotating-credential store.
    ///
    /// When `session_store` is present, successful refreshes persist the new
    /// access token, refresh token, nonces, and binding before the request that
    /// triggered the refresh returns. Refreshes serialize through the store
    /// lock and adopt a newer access token written by another process instead
    /// of refreshing with a stale credential.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::open`] plus session-store conflicts,
    /// malformed-store, or persistence errors.
    pub async fn open_with_session_store(
        base_url: &str,
        expected_did: &str,
        auth: PdsAuth,
        response_limits: ResponseLimits,
        timeouts: PdsTimeouts,
        session_store: Option<OAuthSessionStore>,
    ) -> Result<Self, StorageError> {
        Self::open_with_session_store_and_trust(
            base_url,
            expected_did,
            auth,
            response_limits,
            timeouts,
            session_store,
            None,
        )
        .await
    }

    /// Creates a session with an optional rotating store and private-CA trust.
    ///
    /// The CA anchors are used for the authorization-server metadata request
    /// and every later DPoP resource/refresh request. Built-in roots remain.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::open_with_session_store`].
    pub async fn open_with_session_store_and_trust(
        base_url: &str,
        expected_did: &str,
        auth: PdsAuth,
        response_limits: ResponseLimits,
        timeouts: PdsTimeouts,
        session_store: Option<OAuthSessionStore>,
        ca: Option<&CaTrust>,
    ) -> Result<Self, StorageError> {
        validate_base_url(base_url)?;
        validate_repository_did(expected_did)?;
        response_limits.validate()?;
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(timeouts.connect())
            .timeout(timeouts.request());
        if let Some(ca) = ca {
            builder = ca.apply(builder);
        }
        let client = builder.build().map_err(|_| StorageError::Http)?;
        let (issuer, client_id, token_endpoint, dpop_key, access, refresh, as_nonce, pds_nonce) =
            match auth {
                PdsAuth::AppPassword { .. } => {
                    return Err(StorageError::Config(
                        "app-password auth does not create a DPoP session",
                    ));
                }
                PdsAuth::OAuthDpop {
                    issuer,
                    client_id,
                    token_endpoint,
                    dpop_key,
                    initial_access_token,
                    initial_refresh_token,
                    as_nonce,
                    pds_nonce,
                } => {
                    if client_id.is_empty() || client_id.len() > 1024 {
                        return Err(StorageError::Config("invalid OAuth client ID"));
                    }
                    validate_base_url(&issuer)?;
                    let issuer_url = Url::parse(&issuer)
                        .map_err(|_| StorageError::Config("invalid authorization server issuer"))?;
                    let endpoint = Url::parse(&token_endpoint)
                        .map_err(|_| StorageError::Config("invalid token endpoint"))?;
                    validate_endpoint(&endpoint, true)?;
                    if endpoint.origin() != issuer_url.origin() {
                        return Err(StorageError::Config(
                            "token endpoint is not bound to the authorization server issuer",
                        ));
                    }
                    if initial_access_token.is_empty() || initial_refresh_token.is_empty() {
                        return Err(StorageError::Auth);
                    }
                    if as_nonce.as_deref() == Some("") || pds_nonce.as_deref() == Some("") {
                        return Err(StorageError::Config("DPoP nonces must not be empty"));
                    }
                    // Fetch once at session creation, before any refresh credential
                    // can be sent to the configured endpoint.
                    let metadata = discover_authorization_server(
                        &client,
                        &issuer,
                        response_limits.max_json_bytes.min(AS_METADATA_LIMIT_BYTES),
                    )
                    .await?;
                    if metadata.token_endpoint != endpoint {
                        return Err(StorageError::Config(
                            "token endpoint does not match authorization server metadata",
                        ));
                    }
                    (
                        issuer,
                        client_id,
                        token_endpoint,
                        dpop_key,
                        initial_access_token,
                        initial_refresh_token,
                        as_nonce,
                        pds_nonce,
                    )
                }
            };
        Ok(Self {
            client,
            base_url: base_url.trim_end_matches('/').to_string(),
            expected_did: expected_did.to_string(),
            state: Mutex::new(SessionV2::ActiveDpop {
                access_token: access,
                refresh_token: refresh,
                client_id,
                issuer,
                token_endpoint,
                dpop_key,
                as_nonce,
                pds_nonce,
                server_generation: 0,
            }),
            refresh_lock: Mutex::new(()),
            session_store,
            limits: response_limits,
        })
    }

    /// Returns a redacted status snapshot.
    pub async fn status(&self) -> SessionStatus {
        match &*self.state.lock().await {
            SessionV2::ActiveDpop {
                server_generation, ..
            } => SessionStatus::ActiveDpop {
                server_generation: *server_generation,
            },
            _ => SessionStatus::Dead,
        }
    }

    /// Returns the number of successful token refreshes, or `0` when dead.
    pub async fn server_generation(&self) -> u64 {
        match self.status().await {
            SessionStatus::ActiveDpop { server_generation } => server_generation,
            SessionStatus::Dead => 0,
        }
    }

    /// Reports whether the session is dead.
    pub async fn is_dead(&self) -> bool {
        matches!(self.status().await, SessionStatus::Dead)
    }

    /// Performs an idempotent DPoP GET and returns the body.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Auth`] for a dead session or a DPoP response
    /// missing `DPoP-Nonce`; XRPC and transport errors otherwise.
    pub async fn get(
        &self,
        xrpc: &str,
        query: &[(&str, &str)],
        max_bytes: usize,
    ) -> Result<Vec<u8>, StorageError> {
        self.get_with_headers(xrpc, query, max_bytes)
            .await
            .map(|(body, _)| body)
    }

    /// Performs an idempotent DPoP GET and returns the body and response headers.
    ///
    /// The header map is returned for MAC-bearing responses; callers must not
    /// treat its contents as trusted until the relevant MAC is verified.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Auth`] for a dead session or a DPoP response
    /// missing `DPoP-Nonce`; XRPC and transport errors otherwise.
    pub async fn get_with_headers(
        &self,
        xrpc: &str,
        query: &[(&str, &str)],
        max_bytes: usize,
    ) -> Result<(Vec<u8>, HeaderMap), StorageError> {
        self.get_with_headers_and(xrpc, query, max_bytes, &HeaderMap::new())
            .await
    }

    /// Performs an idempotent DPoP GET with caller-supplied request headers.
    ///
    /// The extra headers are applied to every nonce/auth retry and never
    /// replace the DPoP authorization or proof headers.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Auth`] for a dead session or a DPoP response
    /// missing `DPoP-Nonce`; XRPC and transport errors otherwise.
    pub async fn get_with_headers_and(
        &self,
        xrpc: &str,
        query: &[(&str, &str)],
        max_bytes: usize,
        extra_headers: &HeaderMap,
    ) -> Result<(Vec<u8>, HeaderMap), StorageError> {
        let url = self.xrpc_url(xrpc, query)?;
        let reply = self
            .send_authed(Method::GET, url, None, None, max_bytes, true, extra_headers)
            .await?;
        Ok((reply.body, reply.headers))
    }

    /// Performs a non-idempotent DPoP JSON POST and returns the body.
    ///
    /// The request is never retried after a non-nonce `401`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Auth`] for a dead session or a DPoP response
    /// missing `DPoP-Nonce`; XRPC and transport errors otherwise.
    pub async fn post_json(&self, xrpc: &str, body: &Value) -> Result<Vec<u8>, StorageError> {
        let url = self.xrpc_url(xrpc, &[])?;
        let body = serde_json::to_vec(body)?;
        let reply = self
            .send_authed(
                Method::POST,
                url,
                Some(&body),
                Some("application/json"),
                self.limits.max_json_bytes,
                false,
                &HeaderMap::new(),
            )
            .await?;
        Ok(reply.body)
    }

    /// Performs a non-idempotent DPoP byte POST and returns the body.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Auth`] for a dead session or a DPoP response
    /// missing `DPoP-Nonce`; XRPC and transport errors otherwise.
    pub async fn post_bytes(
        &self,
        xrpc: &str,
        content_type: &str,
        bytes: &[u8],
        max_bytes: usize,
    ) -> Result<Vec<u8>, StorageError> {
        let url = self.xrpc_url(xrpc, &[])?;
        let reply = self
            .send_authed(
                Method::POST,
                url,
                Some(bytes),
                Some(content_type),
                max_bytes,
                false,
                &HeaderMap::new(),
            )
            .await?;
        Ok(reply.body)
    }

    fn xrpc_url(&self, xrpc: &str, query: &[(&str, &str)]) -> Result<Url, StorageError> {
        if xrpc.is_empty()
            || xrpc
                .bytes()
                .any(|byte| matches!(byte, b'?' | b'#' | b' ' | b'\n' | b'\r'))
        {
            return Err(StorageError::Config("invalid XRPC method"));
        }
        let mut url = Url::parse(&format!("{}/xrpc/{xrpc}", self.base_url))
            .map_err(|_| StorageError::Config("invalid base URL"))?;
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in query {
                pairs.append_pair(key, value);
            }
        }
        Ok(url)
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_authed(
        &self,
        method: Method,
        url: Url,
        body: Option<&[u8]>,
        content_type: Option<&str>,
        max_bytes: usize,
        retry_on_401: bool,
        extra_headers: &HeaderMap,
    ) -> Result<DpopReply, StorageError> {
        let mut nonce_retried = false;
        let mut auth_retried = false;
        loop {
            let (access, proof) = self.proof_for(&method, &url, true).await?;
            let reply = self
                .send_once(
                    method.clone(),
                    url.clone(),
                    body,
                    content_type,
                    &access,
                    &proof,
                    max_bytes,
                    extra_headers,
                )
                .await?;
            let nonce = required_nonce(&reply.headers)?;
            self.update_pds_nonce(&nonce).await;
            if reply.status.is_success() {
                return Ok(reply);
            }
            let nonce_challenge =
                reply.status.is_client_error() && resource_nonce_challenge(&reply.headers);
            if nonce_challenge && !nonce_retried {
                nonce_retried = true;
                continue;
            }
            if !nonce_challenge
                && reply.status == reqwest::StatusCode::UNAUTHORIZED
                && retry_on_401
                && !auth_retried
            {
                self.refresh_if_needed(access.as_str()).await?;
                auth_retried = true;
                continue;
            }
            return Err(sanitize_xrpc(
                xrpc_error(reply.status, &reply.body),
                &[access.as_str()],
            ));
        }
    }

    async fn proof_for(
        &self,
        method: &Method,
        url: &Url,
        resource: bool,
    ) -> Result<(Zeroizing<String>, String), StorageError> {
        let state = self.state.lock().await;
        let SessionV2::ActiveDpop {
            access_token,
            dpop_key,
            pds_nonce,
            ..
        } = &*state
        else {
            return Err(StorageError::Auth);
        };
        let proof = dpop_proof(
            dpop_key,
            method.as_str(),
            url,
            resource.then_some(access_token.as_str()),
            pds_nonce.as_deref(),
        )?;
        Ok((access_token.clone(), proof))
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_once(
        &self,
        method: Method,
        url: Url,
        body: Option<&[u8]>,
        content_type: Option<&str>,
        access: &str,
        proof: &str,
        max_bytes: usize,
        extra_headers: &HeaderMap,
    ) -> Result<DpopReply, StorageError> {
        let mut authorization =
            HeaderValue::from_str(&format!("DPoP {access}")).map_err(|_| StorageError::Auth)?;
        authorization.set_sensitive(true);
        let proof = HeaderValue::from_str(proof).map_err(|_| StorageError::Auth)?;
        let mut request = self
            .client
            .request(method, url)
            .header(AUTHORIZATION, authorization)
            .header("DPoP", proof)
            .headers(extra_headers.clone());
        if let Some(content_type) = content_type {
            request = request.header(CONTENT_TYPE, content_type);
        }
        if let Some(body) = body {
            request = request.body(body.to_vec());
        }
        let response = request.send().await.map_err(|_| StorageError::Http)?;
        let status = response.status();
        let headers = response.headers().clone();
        let body = read_bounded(response, max_bytes).await?;
        Ok(DpopReply {
            status,
            headers,
            body,
        })
    }

    async fn update_pds_nonce(&self, nonce: &str) {
        let mut state = self.state.lock().await;
        if let SessionV2::ActiveDpop { pds_nonce, .. } = &mut *state {
            *pds_nonce = Some(nonce.to_string());
        }
    }

    async fn update_as_nonce(&self, nonce: &str) {
        let mut state = self.state.lock().await;
        if let SessionV2::ActiveDpop { as_nonce, .. } = &mut *state {
            *as_nonce = Some(nonce.to_string());
        }
    }

    async fn mark_dead(&self) {
        *self.state.lock().await = SessionV2::Dead;
    }

    async fn refresh_if_needed(&self, used_access: &str) -> Result<(), StorageError> {
        let _guard = self.refresh_lock.lock().await;
        let (issuer, client_id, token_endpoint) = {
            let state = self.state.lock().await;
            match &*state {
                SessionV2::ActiveDpop {
                    issuer,
                    client_id,
                    token_endpoint,
                    ..
                } => (issuer.clone(), client_id.clone(), token_endpoint.clone()),
                _ => return Err(StorageError::Auth),
            }
        };
        // Serialize refreshes across processes that share this store. After the
        // lock is held, adopt a newer access token rather than refreshing with
        // the stale credential this session loaded.
        let _store_guard = match &self.session_store {
            Some(store) => Some(store.lock().await?),
            None => None,
        };
        if let Some(store) = &self.session_store {
            match store.load().await {
                Ok(record) => {
                    record.validate_for(
                        &self.expected_did,
                        Some(&issuer),
                        Some(&client_id),
                        Some(&token_endpoint),
                    )?;
                    if record.access_token() != used_access {
                        self.adopt_session_record(&record).await?;
                        return Ok(());
                    }
                }
                Err(StorageError::NotFound) => {}
                Err(error) => return Err(error),
            }
        }
        let unchanged = {
            let state = self.state.lock().await;
            match &*state {
                SessionV2::ActiveDpop { access_token, .. } => access_token.as_str() == used_access,
                _ => return Err(StorageError::Auth),
            }
        };
        if !unchanged {
            return Ok(());
        }

        let url = Url::parse(&token_endpoint)
            .map_err(|_| StorageError::Config("invalid token endpoint"))?;
        let issuer_url = Url::parse(&issuer)
            .map_err(|_| StorageError::Config("invalid authorization server issuer"))?;
        if url.origin() != issuer_url.origin() {
            self.mark_dead().await;
            return Err(StorageError::Config(
                "token endpoint is not bound to the authorization server issuer",
            ));
        }
        let mut nonce_retried = false;
        loop {
            let (refresh, client_id, proof) = {
                let state = self.state.lock().await;
                let SessionV2::ActiveDpop {
                    refresh_token,
                    client_id,
                    dpop_key,
                    as_nonce,
                    ..
                } = &*state
                else {
                    return Err(StorageError::Auth);
                };
                let proof = dpop_proof(
                    dpop_key,
                    Method::POST.as_str(),
                    &url,
                    None,
                    as_nonce.as_deref(),
                )?;
                (refresh_token.clone(), client_id.clone(), proof)
            };
            let form = Zeroizing::new(form_encode(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh.as_str()),
                ("client_id", client_id.as_str()),
            ]));
            let response = self
                .client
                .post(url.clone())
                .header(CONTENT_TYPE, FORM_CONTENT_TYPE)
                .header("DPoP", proof)
                .body(form.as_bytes().to_vec())
                .send()
                .await
                .map_err(|_| StorageError::Http)?;
            let status = response.status();
            let headers = response.headers().clone();
            let body = Zeroizing::new(
                match read_bounded(
                    response,
                    self.limits.max_json_bytes.min(TOKEN_RESPONSE_LIMIT_BYTES),
                )
                .await
                {
                    Ok(body) => body,
                    Err(error) => return Err(error),
                },
            );
            let Some(nonce) = nonce_header(&headers) else {
                self.mark_dead().await;
                return Err(StorageError::Auth);
            };
            self.update_as_nonce(&nonce).await;
            if status.is_success() {
                return self.install_refresh(body.as_slice()).await;
            }
            if status.is_client_error() && authorization_server_nonce_error(&body) && !nonce_retried
            {
                nonce_retried = true;
                continue;
            }
            if matches!(status.as_u16(), 400 | 401 | 403) {
                self.mark_dead().await;
                return Err(StorageError::Auth);
            }
            return Err(sanitize_xrpc(
                xrpc_error(status, &body),
                &[refresh.as_str()],
            ));
        }
    }

    async fn adopt_session_record(&self, record: &OAuthSessionRecord) -> Result<(), StorageError> {
        let mut state = self.state.lock().await;
        let SessionV2::ActiveDpop {
            access_token,
            refresh_token,
            as_nonce,
            pds_nonce,
            ..
        } = &mut *state
        else {
            return Err(StorageError::Auth);
        };
        *access_token = Zeroizing::new(record.access_token().to_string());
        *refresh_token = Zeroizing::new(record.refresh_token().to_string());
        *as_nonce = record.as_nonce().map(str::to_string);
        *pds_nonce = record.pds_nonce().map(str::to_string);
        Ok(())
    }

    async fn install_refresh(&self, body: &[u8]) -> Result<(), StorageError> {
        let tokens = match parse_token_response(body) {
            Ok(tokens) => tokens,
            Err(_) => {
                self.mark_dead().await;
                return Err(StorageError::Auth);
            }
        };
        let tokens = tokens.into_values();
        let issuer = {
            let state = self.state.lock().await;
            match &*state {
                SessionV2::ActiveDpop { issuer, .. } => issuer.clone(),
                _ => return Err(StorageError::Auth),
            }
        };
        if tokens
            .iss
            .as_deref()
            .is_some_and(|iss| !issuer_matches(&issuer, iss))
        {
            self.mark_dead().await;
            return Err(StorageError::Auth);
        }
        if tokens.access_token.is_empty()
            || !tokens.token_type.eq_ignore_ascii_case("DPoP")
            || tokens.sub.as_str() != self.expected_did.as_str()
            || tokens
                .refresh_token
                .as_deref()
                .is_some_and(String::is_empty)
        {
            self.mark_dead().await;
            return Err(StorageError::Auth);
        }
        let mut state = self.state.lock().await;
        let SessionV2::ActiveDpop {
            access_token,
            refresh_token,
            issuer,
            client_id,
            token_endpoint,
            as_nonce,
            pds_nonce,
            server_generation,
            ..
        } = &mut *state
        else {
            return Err(StorageError::Auth);
        };
        *access_token = tokens.access_token;
        if let Some(refresh) = tokens.refresh_token {
            *refresh_token = refresh;
        }
        *server_generation = server_generation.saturating_add(1);
        let record = self.session_store.as_ref().map(|_| {
            OAuthSessionRecord::from_session(
                &self.expected_did,
                issuer.clone(),
                client_id.clone(),
                token_endpoint.clone(),
                access_token.clone(),
                refresh_token.clone(),
                as_nonce.clone(),
                pds_nonce.clone(),
            )
        });
        drop(state);
        if let (Some(store), Some(record)) = (&self.session_store, record) {
            store.save(&record).await?;
        }
        Ok(())
    }
}

struct DpopReply {
    status: reqwest::StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

/// Configuration for the begin transition of the OAuth authorization flow.
///
/// The caller supplies the authorization-server issuer, client metadata URL,
/// redirect URI, expected DID, and requested Space scope. `Debug` omits secret
/// material.
pub struct OAuthLoginConfig {
    target: LoginTarget,
    client_id: String,
    redirect_uri: String,
    expected_did: String,
    timeouts: PdsTimeouts,
    ca: Option<CaTrust>,
}

#[derive(Debug)]
enum LoginTarget {
    Space { issuer: String, scope: String },
    Identity { pds: String, issuer: String },
}

impl OAuthLoginConfig {
    /// Creates a Space login configuration using a pinned issuer.
    ///
    /// # Errors
    ///
    /// Rejects an invalid issuer, client ID, redirect URI, DID or Space scope.
    pub fn new(
        issuer: &str,
        client_id: &str,
        redirect_uri: &str,
        expected_did: &str,
        space_scope: impl Into<String>,
    ) -> Result<Self, StorageError> {
        validate_base_url(issuer)?;
        let scope = space_scope.into();
        if scope.is_empty() || scope.split_whitespace().count() != 1 {
            return Err(StorageError::Config("invalid OAuth login configuration"));
        }
        Self::with_target(
            LoginTarget::Space {
                issuer: issuer.trim_end_matches('/').to_string(),
                scope,
            },
            client_id,
            redirect_uri,
            expected_did,
        )
    }

    /// Creates an identity-only login from an independently resolved DID document.
    ///
    /// The caller must resolve the document for the expected DID through a
    /// trusted resolver. An applicant-supplied document is not sufficient.
    /// The PDS and issuer must come from an operator-approved route. The begin
    /// step verifies the issuer against the PDS metadata over configured TLS
    /// trust before contacting it. The callback can be completed with [`oauth_identity_complete`].
    ///
    /// # Errors
    ///
    /// Rejects a mismatched document or a missing, ambiguous or invalid PDS service.
    pub fn for_identity(
        approved_pds: &str,
        approved_issuer: &str,
        client_id: &str,
        redirect_uri: &str,
        expected_did: &str,
        did_document: &serde_json::Value,
    ) -> Result<Self, StorageError> {
        validate_repository_did(expected_did)?;
        if did_document.get("id").and_then(serde_json::Value::as_str) != Some(expected_did) {
            return Err(StorageError::Auth);
        }

        let services = did_document
            .get("service")
            .and_then(serde_json::Value::as_array)
            .ok_or(StorageError::Auth)?;
        let qualified = format!("{expected_did}#atproto_pds");
        let mut pds_services = services.iter().filter(|service| {
            service
                .get("id")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|id| id == "#atproto_pds" || id == qualified)
        });
        let service = pds_services.next().ok_or(StorageError::Auth)?;
        if pds_services.next().is_some()
            || service.get("type").and_then(serde_json::Value::as_str)
                != Some("AtprotoPersonalDataServer")
        {
            return Err(StorageError::Auth);
        }
        let pds = service
            .get("serviceEndpoint")
            .and_then(serde_json::Value::as_str)
            .ok_or(StorageError::Auth)?;
        validate_base_url(pds)?;
        validate_base_url(approved_pds)?;
        validate_base_url(approved_issuer)?;
        let pds_url = Url::parse(pds).map_err(|_| StorageError::Auth)?;
        let issuer_url = Url::parse(approved_issuer).map_err(|_| StorageError::Auth)?;
        if !issuer_matches(pds, approved_pds)
            || (pds_url.scheme() == "https" && issuer_url.scheme() != "https")
        {
            return Err(StorageError::Auth);
        }
        let redirect = Url::parse(redirect_uri).map_err(|_| StorageError::Auth)?;
        validate_endpoint(&redirect, true)?;
        Self::with_target(
            LoginTarget::Identity {
                pds: pds.trim_end_matches('/').to_string(),
                issuer: approved_issuer.trim_end_matches('/').to_string(),
            },
            client_id,
            redirect_uri,
            expected_did,
        )
    }

    fn with_target(
        target: LoginTarget,
        client_id: &str,
        redirect_uri: &str,
        expected_did: &str,
    ) -> Result<Self, StorageError> {
        validate_repository_did(expected_did)?;
        if client_id.is_empty()
            || client_id.len() > 1024
            || redirect_uri.is_empty()
            || redirect_uri.len() > 2048
        {
            return Err(StorageError::Config("invalid OAuth login configuration"));
        }
        Ok(Self {
            target,
            client_id: client_id.to_string(),
            redirect_uri: redirect_uri.to_string(),
            expected_did: expected_did.to_string(),
            timeouts: PdsTimeouts::default(),
            ca: None,
        })
    }

    /// Sets custom connect and request timeouts.
    #[must_use]
    pub fn with_timeouts(mut self, timeouts: PdsTimeouts) -> Self {
        self.timeouts = timeouts;
        self
    }

    /// Adds private CA trust anchors while keeping the built-in roots.
    #[must_use]
    pub fn with_ca_trust(mut self, ca: CaTrust) -> Self {
        self.ca = Some(ca);
        self
    }
}

impl fmt::Debug for OAuthLoginConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OAuthLoginConfig")
            .field("target", &self.target)
            .field("client_id", &self.client_id)
            .field("redirect_uri", &self.redirect_uri)
            .field("expected_did", &self.expected_did)
            .field("timeouts", &self.timeouts)
            .field("ca", &self.ca)
            .finish()
    }
}

/// The begin half of an OAuth authorization flow.
///
/// The caller redirects the user to [`Self::authorization_url`] and retains the
/// opaque pending value for [`oauth_login_complete`]. `Debug` does not render
/// the authorization URL, which carries the PAR `request_uri`.
pub struct OAuthLoginBegin {
    authorization_url: String,
    pending: OAuthLoginPending,
}

impl OAuthLoginBegin {
    /// Returns the authorization URL containing `client_id` and `request_uri`.
    #[must_use]
    pub fn authorization_url(&self) -> &str {
        &self.authorization_url
    }

    /// Splits the begin value into the URL and the opaque pending state.
    #[must_use]
    pub fn into_parts(self) -> (String, OAuthLoginPending) {
        (self.authorization_url, self.pending)
    }
}

impl fmt::Debug for OAuthLoginBegin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OAuthLoginBegin")
            .field("authorization_url", &"[redacted]")
            .field("pending", &self.pending)
            .finish()
    }
}

/// Opaque state retained between PAR begin and callback completion.
///
/// The verifier, callback state, and AS nonce are zeroizing. `Debug` redacts
/// them and the request scope.
pub struct OAuthLoginPending {
    issuer: String,
    token_endpoint: String,
    client_id: String,
    redirect_uri: String,
    expected_did: String,
    verifier: Zeroizing<String>,
    state: Zeroizing<String>,
    requested_scope: Zeroizing<String>,
    space_scope: Option<Zeroizing<String>>,
    dpop_did: String,
    as_nonce: Option<Zeroizing<String>>,
    timeouts: PdsTimeouts,
    ca: Option<CaTrust>,
}

impl fmt::Debug for OAuthLoginPending {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OAuthLoginPending")
            .field("issuer", &self.issuer)
            .field("token_endpoint", &self.token_endpoint)
            .field("client_id", &self.client_id)
            .field("redirect_uri", &self.redirect_uri)
            .field("expected_did", &self.expected_did)
            .field("verifier", &"[redacted]")
            .field("state", &"[redacted]")
            .field("requested_scope", &"[redacted]")
            .field("space_scope", &"[redacted]")
            .field("dpop_did", &self.dpop_did)
            .field("as_nonce", &self.as_nonce.as_ref().map(|_| "[redacted]"))
            .field("timeouts", &self.timeouts)
            .field("ca", &self.ca)
            .finish()
    }
}

/// Starts the ATProto authorization flow via PAR.
///
/// The authorization-server metadata is fetched once, then a PAR request is
/// sent with PKCE `S256`, a random callback state, `login_hint` set to the
/// expected DID, and the scopes for the selected login purpose. The
/// returned authorization URL contains the PAR `request_uri` and `client_id`.
///
/// # Errors
///
/// Returns [`StorageError::Config`] for invalid or incomplete metadata,
/// [`StorageError::Auth`] for an empty PAR `request_uri`, and transport errors
/// otherwise.
pub async fn oauth_login_begin(
    config: OAuthLoginConfig,
    dpop_key: &DpopKey,
) -> Result<OAuthLoginBegin, StorageError> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(config.timeouts.connect())
        .timeout(config.timeouts.request());
    if let Some(ca) = &config.ca {
        builder = ca.apply(builder);
    }
    let client = builder.build().map_err(|_| StorageError::Http)?;
    let (issuer, space_scope) = match config.target {
        LoginTarget::Space { issuer, scope } => (issuer, Some(Zeroizing::new(scope))),
        LoginTarget::Identity { pds, issuer } => {
            verify_identity_issuer(&client, &pds, &issuer).await?;
            (issuer, None)
        }
    };
    let metadata = discover_authorization_server(&client, &issuer, AS_METADATA_LIMIT_BYTES).await?;
    let authorization_endpoint = metadata.authorization_endpoint.ok_or(StorageError::Config(
        "authorization server metadata has no authorization endpoint",
    ))?;
    let par_url = metadata
        .pushed_authorization_request_endpoint
        .ok_or(StorageError::Config(
            "authorization server metadata has no PAR endpoint",
        ))?;
    let token_endpoint = metadata.token_endpoint.to_string();

    let requested_scope = space_scope.as_ref().map_or_else(
        || Zeroizing::new(ATPROTO_SCOPE.to_owned()),
        |scope| requested_scope(scope),
    );
    let verifier = Zeroizing::new(random_b64url(32)?);
    let challenge = BASE64URL_NOPAD.encode(&Sha256::digest(verifier.as_bytes()));
    let state = Zeroizing::new(random_b64url(16)?);
    let par_form = [
        ("client_id", config.client_id.as_str()),
        ("response_type", "code"),
        ("redirect_uri", config.redirect_uri.as_str()),
        ("scope", requested_scope.as_str()),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("state", state.as_str()),
        ("login_hint", config.expected_did.as_str()),
    ];
    let mut as_nonce = None;
    let par_body = as_form_request(
        &client,
        dpop_key,
        &par_url,
        &par_form,
        &mut as_nonce,
        &[state.as_str()],
    )
    .await?;
    let par: ParResponse = serde_json::from_slice(&par_body).map_err(|_| StorageError::Auth)?;
    if par.request_uri.is_empty() {
        return Err(StorageError::Auth);
    }

    let mut authorization_url = authorization_endpoint;
    {
        let mut query = authorization_url.query_pairs_mut();
        query.append_pair("client_id", &config.client_id);
        query.append_pair("request_uri", &par.request_uri);
    }
    Ok(OAuthLoginBegin {
        authorization_url: authorization_url.to_string(),
        pending: OAuthLoginPending {
            issuer,
            token_endpoint,
            client_id: config.client_id,
            redirect_uri: config.redirect_uri,
            expected_did: config.expected_did,
            verifier,
            state,
            requested_scope,
            space_scope,
            dpop_did: dpop_key.did_key(),
            as_nonce: as_nonce.map(Zeroizing::new),
            timeouts: config.timeouts,
            ca: config.ca,
        },
    })
}

/// Completes the authorization flow from the callback URL.
///
/// The callback must contain exactly one `code`, one `state`, and one `iss`.
/// The state is compared in constant time and must match the pending state.
/// The `iss` must equal the pinned issuer. Errors, missing parameters, and
/// duplicate parameters fail with [`StorageError::Auth`] before any token
/// request.
///
/// The token request uses the original PKCE verifier. The response must be a
/// DPoP token for the expected DID; an optional `iss` must equal the pin and an
/// optional `scope` must be a subset of the requested scopes while still
/// containing `atproto`, the Space scope, and the blob scope.
///
/// # Errors
///
/// Returns [`StorageError::Auth`] for callback, token, subject, issuer, or
/// scope failures and transport errors otherwise.
pub async fn oauth_login_complete(
    pending: OAuthLoginPending,
    callback_url: &str,
    dpop_key: DpopKey,
) -> Result<PdsAuth, StorageError> {
    let scope = pending.space_scope.as_ref().ok_or(StorageError::Auth)?;
    let (tokens, as_nonce) = exchange_login_code(&pending, callback_url, &dpop_key).await?;
    validate_granted_scope(
        tokens.scope.as_deref(),
        pending.requested_scope.as_str(),
        scope,
    )?;
    let refresh_token = tokens
        .refresh_token
        .filter(|token| !token.is_empty())
        .ok_or(StorageError::Auth)?;
    Ok(PdsAuth::OAuthDpop {
        issuer: pending.issuer,
        client_id: pending.client_id,
        token_endpoint: pending.token_endpoint,
        dpop_key,
        initial_access_token: tokens.access_token,
        initial_refresh_token: refresh_token,
        as_nonce,
        pds_nonce: None,
    })
}

/// Opens an identity OAuth flow for one signed beta device request.
///
/// # Errors
///
/// Rejects a mismatched account, invalid device request, or Space login
/// configuration before contacting the identity provider.
pub async fn oauth_enrollment_begin(
    config: OAuthLoginConfig,
    request: BetaDeviceEnrollment,
    dpop_key: &DpopKey,
) -> Result<OAuthEnrollmentBegin, StorageError> {
    if !matches!(config.target, LoginTarget::Identity { .. })
        || config.expected_did != request.account()
    {
        return Err(StorageError::Auth);
    }
    request.verify().map_err(|_| StorageError::Auth)?;
    let (authorization_url, login) = oauth_login_begin(config, dpop_key).await?.into_parts();
    Ok(OAuthEnrollmentBegin {
        authorization_url,
        pending: OAuthEnrollmentPending { login, request },
    })
}

/// Browser URL and opaque pending state for a device enrollment.
pub struct OAuthEnrollmentBegin {
    authorization_url: String,
    pending: OAuthEnrollmentPending,
}

impl OAuthEnrollmentBegin {
    /// Returns the browser URL and the pending enrollment to retain at the authority.
    #[must_use]
    pub fn into_parts(self) -> (String, OAuthEnrollmentPending) {
        (self.authorization_url, self.pending)
    }
}

/// A single OAuth exchange and the signed device request fixed before PAR.
pub struct OAuthEnrollmentPending {
    login: OAuthLoginPending,
    request: BetaDeviceEnrollment,
}

/// An authenticated account and signed device request awaiting vault approval.
pub struct VerifiedDeviceEnrollment {
    account: VerifiedOAuthAccount,
    request: BetaDeviceEnrollment,
}

impl VerifiedDeviceEnrollment {
    /// Returns the DID authenticated through the OAuth exchange.
    #[must_use]
    pub fn account(&self) -> &str {
        self.account.did()
    }

    /// Returns the verified public device binding.
    #[must_use]
    pub fn request(&self) -> &BetaDeviceEnrollment {
        &self.request
    }
}

/// Completes OAuth for the exact signed device request retained at begin.
///
/// # Errors
///
/// Returns an authentication or transport error if the exchange fails.
pub async fn oauth_enrollment_complete(
    pending: OAuthEnrollmentPending,
    callback_url: &str,
    dpop_key: DpopKey,
) -> Result<VerifiedDeviceEnrollment, StorageError> {
    let account = oauth_identity_complete(pending.login, callback_url, dpop_key).await?;
    Ok(VerifiedDeviceEnrollment {
        account,
        request: pending.request,
    })
}

/// Account identity established by an identity-only OAuth exchange.
#[derive(Debug)]
pub struct VerifiedOAuthAccount {
    did: String,
}

impl VerifiedOAuthAccount {
    /// Returns the verified account DID. Vault admission is a separate decision.
    #[must_use]
    pub fn did(&self) -> &str {
        &self.did
    }
}

/// Completes an identity-only login and drops the exchange tokens.
///
/// # Errors
///
/// Rejects Space flows, mismatched callback or DPoP keys, and a missing or
/// excessive granted scope.
pub async fn oauth_identity_complete(
    pending: OAuthLoginPending,
    callback_url: &str,
    dpop_key: DpopKey,
) -> Result<VerifiedOAuthAccount, StorageError> {
    if pending.space_scope.is_some() {
        return Err(StorageError::Auth);
    }
    let mut callback = Url::parse(callback_url).map_err(|_| StorageError::Auth)?;
    callback.set_query(None);
    if callback != Url::parse(&pending.redirect_uri).map_err(|_| StorageError::Auth)? {
        return Err(StorageError::Auth);
    }
    let (tokens, _) = exchange_login_code(&pending, callback_url, &dpop_key).await?;
    if tokens.scope.as_deref() != Some(ATPROTO_SCOPE) {
        return Err(StorageError::Auth);
    }
    Ok(VerifiedOAuthAccount {
        did: pending.expected_did,
    })
}

async fn exchange_login_code(
    pending: &OAuthLoginPending,
    callback_url: &str,
    dpop_key: &DpopKey,
) -> Result<(TokenValues, Option<String>), StorageError> {
    if pending.dpop_did != dpop_key.did_key() {
        return Err(StorageError::Auth);
    }
    let callback = Url::parse(callback_url).map_err(|_| StorageError::Auth)?;
    let mut code: Option<Zeroizing<String>> = None;
    let mut state: Option<Zeroizing<String>> = None;
    let mut issuer = None;
    let mut error = None;
    let mut error_description = None;
    for (key, value) in callback.query_pairs() {
        match key.as_ref() {
            "code" => {
                if code.is_some() {
                    return Err(StorageError::Auth);
                }
                code = Some(Zeroizing::new(value.into_owned()));
            }
            "state" => {
                if state.is_some() {
                    return Err(StorageError::Auth);
                }
                state = Some(Zeroizing::new(value.into_owned()));
            }
            "iss" => {
                if issuer.is_some() {
                    return Err(StorageError::Auth);
                }
                issuer = Some(value.into_owned());
            }
            "error" => {
                if error.is_some() {
                    return Err(StorageError::Auth);
                }
                error = Some(value.into_owned());
            }
            "error_description" => {
                if error_description.is_some() {
                    return Err(StorageError::Auth);
                }
                error_description = Some(value.into_owned());
            }
            _ => {}
        }
    }
    if error.is_some() || error_description.is_some() {
        return Err(StorageError::Auth);
    }
    let code = code
        .filter(|value| !value.is_empty())
        .ok_or(StorageError::Auth)?;
    let state = state
        .filter(|value| !value.is_empty())
        .ok_or(StorageError::Auth)?;
    if !bool::from(state.as_bytes().ct_eq(pending.state.as_bytes())) {
        return Err(StorageError::Auth);
    }
    let issuer = issuer
        .filter(|value| !value.is_empty())
        .ok_or(StorageError::Auth)?;
    if !issuer_matches(&pending.issuer, &issuer) {
        return Err(StorageError::Auth);
    }

    let token_url = Url::parse(&pending.token_endpoint)
        .map_err(|_| StorageError::Config("invalid token endpoint"))?;
    validate_endpoint(&token_url, true)?;
    let issuer_url = Url::parse(&pending.issuer)
        .map_err(|_| StorageError::Config("invalid authorization server issuer"))?;
    if token_url.origin() != issuer_url.origin() {
        return Err(StorageError::Config(
            "token endpoint is not bound to the authorization server issuer",
        ));
    }

    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(pending.timeouts.connect())
        .timeout(pending.timeouts.request());
    if let Some(ca) = &pending.ca {
        builder = ca.apply(builder);
    }
    let client = builder.build().map_err(|_| StorageError::Http)?;
    let token_form = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", pending.redirect_uri.as_str()),
        ("client_id", pending.client_id.as_str()),
        ("code_verifier", pending.verifier.as_str()),
    ];
    let mut as_nonce = pending.as_nonce.as_ref().map(|nonce| nonce.to_string());
    let token_body = Zeroizing::new(
        as_form_request(
            &client,
            dpop_key,
            &token_url,
            &token_form,
            &mut as_nonce,
            &[code.as_str(), pending.verifier.as_str()],
        )
        .await?,
    );
    let tokens = parse_token_response(&token_body)?;
    let tokens = tokens.into_values();
    if tokens.access_token.is_empty()
        || !tokens.token_type.eq_ignore_ascii_case("DPoP")
        || tokens.sub.as_str() != pending.expected_did.as_str()
        || tokens
            .iss
            .as_deref()
            .is_some_and(|iss| !issuer_matches(&pending.issuer, iss))
    {
        return Err(StorageError::Auth);
    }
    Ok((tokens, as_nonce))
}

#[derive(Deserialize)]
struct ProtectedResourceMetadata {
    resource: String,
    authorization_servers: Vec<String>,
}

async fn verify_identity_issuer(
    client: &reqwest::Client,
    pds: &str,
    approved_issuer: &str,
) -> Result<(), StorageError> {
    let response = client
        .get(format!("{pds}/.well-known/oauth-protected-resource"))
        .send()
        .await
        .map_err(|_| StorageError::Http)?;
    if response.status() != reqwest::StatusCode::OK
        || !response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
    {
        return Err(StorageError::Auth);
    }
    let metadata: ProtectedResourceMetadata =
        serde_json::from_slice(&read_bounded(response, AS_METADATA_LIMIT_BYTES).await?)
            .map_err(|_| StorageError::Auth)?;
    validate_base_url(&metadata.resource)?;
    let [issuer] = metadata.authorization_servers.as_slice() else {
        return Err(StorageError::Auth);
    };
    validate_base_url(issuer)?;
    if !issuer_matches(pds, &metadata.resource) || !issuer_matches(approved_issuer, issuer) {
        return Err(StorageError::Auth);
    }
    Ok(())
}

fn requested_scope(space_scope: &str) -> Zeroizing<String> {
    let mut values = Vec::new();
    for value in [ATPROTO_SCOPE, space_scope, BLOB_SCOPE] {
        if !values.contains(&value) {
            values.push(value);
        }
    }
    Zeroizing::new(values.join(" "))
}

fn validate_granted_scope(
    granted: Option<&str>,
    requested: &str,
    space_scope: &str,
) -> Result<(), StorageError> {
    let Some(granted) = granted else {
        return Ok(());
    };
    let requested: BTreeSet<&str> = requested.split_whitespace().collect();
    let granted: BTreeSet<&str> = granted.split_whitespace().collect();
    if granted.is_empty()
        || !granted.is_subset(&requested)
        || !granted.contains(ATPROTO_SCOPE)
        || !granted.contains(space_scope)
        || !granted.contains(BLOB_SCOPE)
    {
        return Err(StorageError::Auth);
    }
    Ok(())
}

/// Builds an ATProto `space:` OAuth scope.
///
/// The scope always names `authority` and `skey`; `collections`, `actions`, and
/// `manage` are emitted as repeated parameters when non-empty. The caller
/// requests the standalone `blob:application/octet-stream` scope separately
/// because `blob:` scopes are disallowed inside permission sets.
///
/// # Errors
///
/// Returns [`StorageError::Config`] for an invalid authority, space type,
/// record key, collection, action, or manage value.
pub fn space_scope(
    space_type: &str,
    authority: &str,
    skey: &str,
    collections: &[&str],
    actions: &[&str],
    manage: &[&str],
) -> Result<String, StorageError> {
    validate_collection(space_type).map_err(|_| StorageError::Config("invalid space type"))?;
    let authority_ok =
        authority == "self" || authority == "*" || validate_repository_did(authority).is_ok();
    if !authority_ok {
        return Err(StorageError::Config("invalid space authority"));
    }
    if skey != "*" && validate_rkey(skey).is_err() {
        return Err(StorageError::Config("invalid space key"));
    }
    for action in actions {
        if !matches!(
            *action,
            "read_self" | "read" | "create" | "update" | "delete"
        ) {
            return Err(StorageError::Config("invalid space action"));
        }
    }
    for manage in manage {
        if !matches!(*manage, "create" | "update" | "delete") {
            return Err(StorageError::Config("invalid space manage value"));
        }
    }
    let mut scope = format!("space:{space_type}?authority={authority}&skey={skey}");
    for collection in collections {
        validate_collection(collection)
            .map_err(|_| StorageError::Config("invalid space collection"))?;
        scope.push_str("&collection=");
        scope.push_str(collection);
    }
    for action in actions {
        scope.push_str("&action=");
        scope.push_str(action);
    }
    for manage in manage {
        scope.push_str("&manage=");
        scope.push_str(manage);
    }
    Ok(scope)
}

#[derive(Deserialize)]
struct ParResponse {
    request_uri: String,
}

/// Parsed OAuth token response with private, zeroizing token fields.
///
/// This opaque value is returned by [`parse_token_response`] so external fuzz
/// targets can exercise the same bounded parser used by production login and
/// refresh flows. It intentionally has no `Debug` implementation or public
/// accessors for token material.
#[derive(Deserialize)]
pub struct TokenResponse {
    access_token: SecretJsonString,
    #[serde(default)]
    refresh_token: Option<SecretJsonString>,
    token_type: SecretJsonString,
    sub: SecretJsonString,
    #[serde(default)]
    iss: Option<SecretJsonString>,
    #[serde(default)]
    scope: Option<String>,
}

struct SecretJsonString(Zeroizing<String>);

impl<'de> Deserialize<'de> for SecretJsonString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(|value| Self(Zeroizing::new(value)))
    }
}

struct TokenValues {
    access_token: Zeroizing<String>,
    refresh_token: Option<Zeroizing<String>>,
    token_type: Zeroizing<String>,
    sub: Zeroizing<String>,
    iss: Option<Zeroizing<String>>,
    scope: Option<String>,
}

impl TokenResponse {
    fn into_values(self) -> TokenValues {
        TokenValues {
            access_token: self.access_token.0,
            refresh_token: self.refresh_token.map(|value| value.0),
            token_type: self.token_type.0,
            sub: self.sub.0,
            iss: self.iss.map(|value| value.0),
            scope: self.scope,
        }
    }
}

/// Parses an OAuth token response using the same bounded parser as production.
///
/// The returned value keeps access and refresh tokens in zeroizing buffers and
/// exposes no token fields. This entry point supports deterministic and
/// coverage-guided fuzzing without duplicating the production parser.
///
/// # Errors
///
/// Returns [`StorageError::Auth`] for malformed JSON and
/// [`StorageError::ResourceLimit`] when `body` exceeds 64 KiB.
pub fn parse_token_response(body: &[u8]) -> Result<TokenResponse, StorageError> {
    if body.len() > TOKEN_RESPONSE_LIMIT_BYTES {
        return Err(StorageError::ResourceLimit);
    }
    serde_json::from_slice(body).map_err(|_| StorageError::Auth)
}

async fn as_form_request(
    client: &reqwest::Client,
    dpop_key: &DpopKey,
    url: &Url,
    form: &[(&str, &str)],
    nonce: &mut Option<String>,
    secrets: &[&str],
) -> Result<Vec<u8>, StorageError> {
    let body = Zeroizing::new(form_encode(form));
    let mut nonce_retried = false;
    loop {
        let proof = dpop_proof(dpop_key, Method::POST.as_str(), url, None, nonce.as_deref())?;
        let response = client
            .post(url.clone())
            .header(CONTENT_TYPE, FORM_CONTENT_TYPE)
            .header("DPoP", proof)
            .body(body.as_bytes().to_vec())
            .send()
            .await
            .map_err(|_| StorageError::Http)?;
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = read_bounded(response, TOKEN_RESPONSE_LIMIT_BYTES).await?;
        let Some(header_nonce) = nonce_header(&headers) else {
            return Err(StorageError::Auth);
        };
        *nonce = Some(header_nonce);
        if status.is_success() {
            return Ok(bytes);
        }
        if status.is_client_error() && authorization_server_nonce_error(&bytes) && !nonce_retried {
            nonce_retried = true;
            continue;
        }
        return Err(sanitize_xrpc(xrpc_error(status, &bytes), secrets));
    }
}

fn dpop_proof(
    dpop_key: &DpopKey,
    method: &str,
    url: &Url,
    access_token: Option<&str>,
    nonce: Option<&str>,
) -> Result<String, StorageError> {
    let header = json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": dpop_key.public_jwk(),
    });
    let mut claims = json!({
        "jti": random_b64url(16)?,
        "htm": method,
        "htu": normalized_htu(url),
        "iat": unix_now(),
    });
    if let Some(access_token) = access_token {
        claims["ath"] = json!(BASE64URL_NOPAD.encode(&Sha256::digest(access_token.as_bytes())));
    }
    if let Some(nonce) = nonce {
        claims["nonce"] = json!(nonce);
    }
    let header = BASE64URL_NOPAD.encode(&serde_json::to_vec(&header)?);
    let claims = BASE64URL_NOPAD.encode(&serde_json::to_vec(&claims)?);
    let signing_input = format!("{header}.{claims}");
    let signature = dpop_key.sign_es256(signing_input.as_bytes())?;
    Ok(format!(
        "{signing_input}.{}",
        BASE64URL_NOPAD.encode(&signature)
    ))
}

fn normalized_htu(url: &Url) -> String {
    let origin = url.origin().ascii_serialization();
    format!("{origin}{}", url.path())
}

fn required_nonce(headers: &HeaderMap) -> Result<String, StorageError> {
    nonce_header(headers).ok_or(StorageError::Auth)
}

fn nonce_header(headers: &HeaderMap) -> Option<String> {
    headers
        .get(DPOP_NONCE)
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn resource_nonce_challenge(headers: &HeaderMap) -> bool {
    headers
        .get_all(WWW_AUTHENTICATE)
        .iter()
        .filter_map(|value| http_auth::parse_challenges(value.to_str().ok()?).ok())
        .flatten()
        .filter(|challenge| challenge.scheme.eq_ignore_ascii_case("DPoP"))
        .any(|challenge| {
            let mut errors = challenge
                .params
                .into_iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("error"));
            errors.next().is_some_and(|(_, value)| {
                value.unescaped_len() == USE_DPOP_NONCE.len()
                    && value.to_unescaped() == USE_DPOP_NONCE
            }) && errors.next().is_none()
        })
}

fn authorization_server_nonce_error(bytes: &[u8]) -> bool {
    #[derive(Deserialize)]
    struct OAuthErrorResponse {
        error: SecretJsonString,
    }

    serde_json::from_slice::<OAuthErrorResponse>(bytes)
        .is_ok_and(|body| body.error.0.as_str() == USE_DPOP_NONCE)
}

fn xrpc_error(status: reqwest::StatusCode, bytes: &[u8]) -> StorageError {
    let (code, message) = parse_xrpc_error(bytes);
    StorageError::Xrpc {
        status: status.as_u16(),
        code,
        message,
    }
}

fn sanitize_xrpc(error: StorageError, secrets: &[&str]) -> StorageError {
    match error {
        StorageError::Xrpc {
            status,
            code,
            message,
        } => StorageError::Xrpc {
            status,
            code: sanitize(&code, secrets),
            message: sanitize(&message, secrets),
        },
        other => other,
    }
}

fn sanitize(value: &str, secrets: &[&str]) -> String {
    redact(value, secrets)
}

fn form_encode(pairs: &[(&str, &str)]) -> String {
    let mut encoded = String::new();
    for (index, (key, value)) in pairs.iter().enumerate() {
        if index > 0 {
            encoded.push('&');
        }
        percent_encode_into(key, &mut encoded);
        encoded.push('=');
        percent_encode_into(value, &mut encoded);
    }
    encoded
}

fn percent_encode_into(value: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
}

fn random_b64url(bytes: usize) -> Result<String, StorageError> {
    let mut buffer = Zeroizing::new(vec![0u8; bytes]);
    fill_random(buffer.as_mut_slice())
        .map_err(|_| StorageError::Config("operating-system entropy is unavailable"))?;
    Ok(BASE64URL_NOPAD.encode(&buffer))
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_encoding_escapes_reserved_characters() {
        assert_eq!(
            form_encode(&[("scope", "space:x?authority=self&skey=*")]),
            "scope=space%3Ax%3Fauthority%3Dself%26skey%3D%2A"
        );
    }

    #[test]
    fn htu_strips_query_and_fragment_and_keeps_non_default_port() {
        let url = Url::parse("https://pds.example:8443/xrpc/a.b?x=1#f").expect("url");
        assert_eq!(normalized_htu(&url), "https://pds.example:8443/xrpc/a.b");
        let url = Url::parse("https://pds.example/xrpc/a.b?x=1").expect("url");
        assert_eq!(normalized_htu(&url), "https://pds.example/xrpc/a.b");
    }

    #[test]
    fn space_scope_uses_repeated_parameters() {
        let scope = space_scope(
            "dev.keytog.castleSpace",
            "self",
            "*",
            &["dev.keytog.citem", "dev.keytog.grant"],
            &["read", "create"],
            &["create", "update"],
        )
        .expect("scope");
        assert_eq!(
            scope,
            "space:dev.keytog.castleSpace?authority=self&skey=*\
             &collection=dev.keytog.citem&collection=dev.keytog.grant\
             &action=read&action=create&manage=create&manage=update"
        );
        assert!(space_scope("dev.keytog.castleSpace", "nobody", "*", &[], &[], &[]).is_err());
        assert!(space_scope("dev.keytog.castleSpace", "self", "*", &[], &["bogus"], &[]).is_err());
    }

    #[test]
    fn dpop_jwk_has_only_public_coordinates() {
        let key = DpopKey::from_seed(&[7u8; 32]).expect("key");
        let jwk = key.public_jwk();
        let object = jwk.as_object().expect("jwk object");
        let mut names: Vec<&str> = object.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(names, ["crv", "kty", "x", "y"]);
        assert_eq!(jwk["kty"], "EC");
        assert_eq!(jwk["crv"], "P-256");
        assert!(key.did_key().starts_with("did:key:z"));
        assert!(format!("{key:?}").contains("[redacted]"));
        assert_eq!(format!("{key}"), "[REDACTED]");
    }

    #[test]
    fn proofs_are_compact_es256_jwts() {
        let key = DpopKey::from_seed(&[9u8; 32]).expect("key");
        let url =
            Url::parse("https://pds.example/xrpc/com.atproto.space.getSpace?x=1").expect("url");
        let proof = dpop_proof(&key, "GET", &url, Some("opaque"), Some("n-1")).expect("proof");
        let mut parts = proof.split('.');
        let header = parts.next().expect("header");
        let claims = parts.next().expect("claims");
        let signature = parts.next().expect("signature");
        assert!(parts.next().is_none());
        let header: Value =
            serde_json::from_slice(&BASE64URL_NOPAD.decode(header.as_bytes()).expect("b64"))
                .expect("json");
        assert_eq!(header["typ"], "dpop+jwt");
        assert_eq!(header["alg"], "ES256");
        let claims: Value =
            serde_json::from_slice(&BASE64URL_NOPAD.decode(claims.as_bytes()).expect("b64"))
                .expect("json");
        assert_eq!(claims["htm"], "GET");
        assert_eq!(
            claims["htu"],
            "https://pds.example/xrpc/com.atproto.space.getSpace"
        );
        assert_eq!(claims["nonce"], "n-1");
        assert_eq!(
            claims["ath"],
            BASE64URL_NOPAD.encode(&Sha256::digest(b"opaque"))
        );
        assert_eq!(
            BASE64URL_NOPAD
                .decode(signature.as_bytes())
                .expect("sig")
                .len(),
            64
        );
    }
}
