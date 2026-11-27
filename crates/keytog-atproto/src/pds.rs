//! Small XRPC client for a public PDS.
//!
//! Phase 2 uses app-password Bearer auth, requires HTTPS outside loopback,
//! refuses redirects, bounds every response body, and keeps JWTs in zeroizing
//! storage. It is not an OAuth or DPoP client.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use reqwest::{Method, Response, Url};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::local::RepoArchive;
use crate::storage::{
    BlobRef, RecordPage, RecordRef, RecordWrite, StorageAdapter, StorageError, StoreRevision,
    StoredRecord, parse_raw_cid, validate_collection, validate_limit, validate_path,
    validate_repository_did, validate_vault_id,
};
use crate::tls::CaTrust;

const CREATE_SESSION: &str = "com.atproto.server.createSession";
const REFRESH_SESSION: &str = "com.atproto.server.refreshSession";
const GET_RECORD: &str = "com.atproto.repo.getRecord";
const LIST_RECORDS: &str = "com.atproto.repo.listRecords";
const CREATE_RECORD: &str = "com.atproto.repo.createRecord";
const PUT_RECORD: &str = "com.atproto.repo.putRecord";
const DELETE_RECORD: &str = "com.atproto.repo.deleteRecord";
const APPLY_WRITES: &str = "com.atproto.repo.applyWrites";
const UPLOAD_BLOB: &str = "com.atproto.repo.uploadBlob";
const GET_BLOB: &str = "com.atproto.sync.getBlob";
const GET_REPO: &str = "com.atproto.sync.getRepo";
const GET_LATEST_COMMIT: &str = "com.atproto.sync.getLatestCommit";

/// Maximum characters retained from a server-supplied error message.
const MAX_ERROR_MESSAGE_CHARS: usize = 1024;

/// Connect and request timeouts applied to PDS XRPC calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PdsTimeouts {
    connect: Duration,
    request: Duration,
}

impl PdsTimeouts {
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
            return Err(StorageError::Config("timeouts must be positive"));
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

impl Default for PdsTimeouts {
    fn default() -> Self {
        Self {
            connect: Self::DEFAULT_CONNECT,
            request: Self::DEFAULT_REQUEST,
        }
    }
}

/// Byte caps applied before JSON or CAR parsing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponseLimits {
    /// Maximum JSON response body.
    pub max_json_bytes: usize,
    /// Maximum blob body.
    pub max_blob_bytes: usize,
    /// Maximum repository CAR body.
    pub max_repo_car_bytes: usize,
}

impl ResponseLimits {
    /// Creates limits, requiring every cap to be positive.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] when a cap is zero.
    pub fn new(
        max_json_bytes: usize,
        max_blob_bytes: usize,
        max_repo_car_bytes: usize,
    ) -> Result<Self, StorageError> {
        let limits = Self {
            max_json_bytes,
            max_blob_bytes,
            max_repo_car_bytes,
        };
        limits.validate()?;
        Ok(limits)
    }

    /// Checks that every cap is positive.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] when a cap is zero.
    pub fn validate(&self) -> Result<(), StorageError> {
        if self.max_json_bytes == 0 || self.max_blob_bytes == 0 || self.max_repo_car_bytes == 0 {
            return Err(StorageError::Config("response limits must be positive"));
        }
        Ok(())
    }
}

/// PDS login configuration.
///
/// `Debug` redacts the app password.
pub struct PdsConfig {
    base_url: String,
    identifier: String,
    app_password: Zeroizing<String>,
    expected_did: String,
    response_limits: ResponseLimits,
    timeouts: PdsTimeouts,
    validate_writes: bool,
    ca: Option<CaTrust>,
}

impl PdsConfig {
    /// Creates a configuration.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] for a malformed URL, DID, identifier,
    /// or response limits. HTTPS is required outside loopback.
    pub fn new(
        base_url: &str,
        identifier: &str,
        app_password: impl Into<String>,
        expected_did: &str,
        response_limits: ResponseLimits,
        validate_writes: bool,
    ) -> Result<Self, StorageError> {
        validate_base_url(base_url)?;
        validate_repository_did(expected_did)?;
        if identifier.is_empty() || identifier.len() > 256 {
            return Err(StorageError::Config("invalid identifier"));
        }
        response_limits.validate()?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            identifier: identifier.to_string(),
            app_password: Zeroizing::new(app_password.into()),
            expected_did: expected_did.to_string(),
            response_limits,
            timeouts: PdsTimeouts::default(),
            validate_writes,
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

impl fmt::Debug for PdsConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PdsConfig")
            .field("base_url", &self.base_url)
            .field("identifier", &self.identifier)
            .field("app_password", &"[redacted]")
            .field("expected_did", &self.expected_did)
            .field("response_limits", &self.response_limits)
            .field("timeouts", &self.timeouts)
            .field("validate_writes", &self.validate_writes)
            .field("ca", &self.ca)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionState {
    Active,
    Dead,
}

struct Session {
    state: SessionState,
    access_jwt: Zeroizing<String>,
    refresh_jwt: Zeroizing<String>,
}

impl Session {
    fn from_response(response: SessionResponse) -> Result<Self, StorageError> {
        if response.access_jwt.is_empty() || response.refresh_jwt.is_empty() {
            return Err(StorageError::Auth);
        }
        Ok(Self {
            state: SessionState::Active,
            access_jwt: Zeroizing::new(response.access_jwt),
            refresh_jwt: Zeroizing::new(response.refresh_jwt),
        })
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Session")
            .field("state", &self.state)
            .field("access_jwt", &"[redacted]")
            .field("refresh_jwt", &"[redacted]")
            .finish()
    }
}

/// A public PDS adapter implementing [`StorageAdapter`].
pub struct PublicPdsAdapter {
    client: reqwest::Client,
    base_url: String,
    repository_did: String,
    vault_id: Option<String>,
    session: Mutex<Session>,
    refresh_lock: Mutex<()>,
    limits: ResponseLimits,
    validate_writes: bool,
}

impl fmt::Debug for PublicPdsAdapter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PublicPdsAdapter")
            .field("client", &"[reqwest::Client]")
            .field("base_url", &self.base_url)
            .field("repository_did", &self.repository_did)
            .field("vault_id", &self.vault_id)
            .field("session", &"[redacted]")
            .field("refresh_lock", &self.refresh_lock)
            .field("limits", &self.limits)
            .field("validate_writes", &self.validate_writes)
            .finish()
    }
}

impl PublicPdsAdapter {
    /// Logs in with either configured auth variant.
    ///
    /// [`crate::oauth::PdsAuth::AppPassword`] uses the Phase 2 app-password session.
    /// [`crate::oauth::PdsAuth::OAuthDpop`] is rejected here because OAuth sessions are
    /// DPoP-bound and must use [`crate::oauth::DpopSession`]; this adapter never
    /// downgrades an OAuth session to a Bearer session.
    ///
    /// # Errors
    ///
    /// Returns the errors documented by [`Self::login`], and
    /// [`StorageError::Config`] for [`crate::oauth::PdsAuth::OAuthDpop`].
    pub async fn login_with_auth(
        base_url: &str,
        expected_did: &str,
        auth: crate::oauth::PdsAuth,
        response_limits: ResponseLimits,
        validate_writes: bool,
    ) -> Result<Self, StorageError> {
        Self::login_with_auth_and_ca(
            base_url,
            expected_did,
            auth,
            response_limits,
            validate_writes,
            None,
        )
        .await
    }

    /// Logs in with explicit private-CA trust for an isolated endpoint.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::login_with_auth`].
    pub async fn login_with_auth_and_ca(
        base_url: &str,
        expected_did: &str,
        auth: crate::oauth::PdsAuth,
        response_limits: ResponseLimits,
        validate_writes: bool,
        ca: Option<&CaTrust>,
    ) -> Result<Self, StorageError> {
        match auth {
            crate::oauth::PdsAuth::AppPassword {
                identifier,
                app_password,
            } => {
                let mut config = PdsConfig::new(
                    base_url,
                    &identifier,
                    app_password.as_str(),
                    expected_did,
                    response_limits,
                    validate_writes,
                )?;
                if let Some(ca) = ca {
                    config = config.with_ca_trust(ca.clone());
                }
                Self::login(config).await
            }
            crate::oauth::PdsAuth::OAuthDpop { .. } => Err(StorageError::Config(
                "OAuth DPoP sessions must use DpopSession",
            )),
        }
    }

    /// Logs in with an app password and binds the session to the expected DID.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] for an invalid URL or limits,
    /// [`StorageError::Auth`] when the session DID differs from the configured
    /// DID, [`StorageError::Xrpc`] for a rejected login, or
    /// [`StorageError::ResourceLimit`] for an oversized response.
    pub async fn login(config: PdsConfig) -> Result<Self, StorageError> {
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(config.timeouts.connect())
            .timeout(config.timeouts.request());
        if let Some(ca) = &config.ca {
            builder = ca.apply(builder);
        }
        let client = builder.build().map_err(|_| StorageError::Http)?;

        let adapter = Self {
            client,
            base_url: config.base_url,
            repository_did: config.expected_did,
            vault_id: None,
            session: Mutex::new(Session {
                state: SessionState::Dead,
                access_jwt: Zeroizing::new(String::new()),
                refresh_jwt: Zeroizing::new(String::new()),
            }),
            refresh_lock: Mutex::new(()),
            limits: config.response_limits,
            validate_writes: config.validate_writes,
        };

        #[derive(serde::Serialize)]
        struct LoginBody<'a> {
            identifier: &'a str,
            password: &'a str,
        }
        let body = Zeroizing::new(serde_json::to_vec(&LoginBody {
            identifier: &config.identifier,
            password: config.app_password.as_str(),
        })?);
        let response = adapter
            .send_unauth(
                Method::POST,
                CREATE_SESSION,
                &[],
                Some(body.as_slice()),
                adapter.limits.max_json_bytes,
            )
            .await;
        let response = match response {
            Ok(response) => response,
            Err(StorageError::Xrpc {
                status,
                code,
                message,
            }) => {
                return Err(StorageError::Xrpc {
                    status,
                    code,
                    message: redact(&message, &[config.app_password.as_str()]),
                });
            }
            Err(error) => return Err(error),
        };
        let response = Zeroizing::new(response);
        let session: SessionResponse =
            serde_json::from_slice(response.as_slice()).map_err(|_| StorageError::Auth)?;
        if session.did != adapter.repository_did {
            return Err(StorageError::Auth);
        }
        *adapter.session.lock().await = Session::from_response(session)?;
        Ok(adapter)
    }

    /// Returns the repository DID this adapter is bound to.
    #[must_use]
    pub fn repository_did(&self) -> &str {
        &self.repository_did
    }

    /// Binds the vault ID used by transfer identity checks.
    ///
    /// A public PDS session has no server-supplied vault binding, so callers
    /// that use it as a transfer endpoint must supply the pinned vault ID.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] for a malformed vault ID.
    pub fn with_vault_id(mut self, vault_id: &str) -> Result<Self, StorageError> {
        validate_vault_id(vault_id)?;
        self.vault_id = Some(vault_id.to_string());
        Ok(self)
    }

    /// Fetches the full repository CAR.
    ///
    /// The bytes are untrusted; Phase 2 does not verify the signed commit or
    /// MST.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::ResourceLimit`] when the CAR exceeds the
    /// configured cap, or the usual XRPC errors.
    pub async fn export_repo(&self) -> Result<RepoArchive, StorageError> {
        let query = [("did", self.repository_did.as_str())];
        let bytes = self
            .send_authed(
                Method::GET,
                GET_REPO,
                &query,
                None,
                self.limits.max_repo_car_bytes,
                true,
            )
            .await?;
        Ok(RepoArchive {
            format: crate::local::RepoFormat::AtprotoRepoCarV1,
            bytes,
        })
    }

    /// Fetches the repository CAR and verifies its v3 commit and strict MST.
    ///
    /// The `#atproto` key must come from an independently resolved DID
    /// document, never from the export host or the CAR itself.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::CommitVerification`] for a commit or MST
    /// failure, plus the usual export errors.
    pub async fn export_repo_verified(
        &self,
        repo_signing_key: &keytog_core::car::RepoVerifyingKey,
        limits: &keytog_core::car::CarLimits,
    ) -> Result<(RepoArchive, keytog_core::car::OwnedVerifiedRepoCar), StorageError> {
        let archive = self.export_repo().await?;
        let owned = {
            let verified = keytog_core::car::verify_repo_car(
                &archive.bytes,
                &self.repository_did,
                repo_signing_key,
                limits,
            )
            .map_err(|_| StorageError::CommitVerification)?;
            keytog_core::car::OwnedVerifiedRepoCar::from(verified)
        };
        Ok((archive, owned))
    }

    async fn apply_writes_with_swap(
        &self,
        swap_commit: Option<&str>,
        writes: &[RecordWrite],
    ) -> Result<(), StorageError> {
        for write in writes {
            validate_path(write.collection(), write.rkey())?;
        }
        let mut body_writes = Vec::with_capacity(writes.len());
        for write in writes {
            let value = match write {
                RecordWrite::Create {
                    collection,
                    rkey,
                    value,
                } => serde_json::json!({
                    "action": "create",
                    "collection": collection,
                    "rkey": rkey,
                    "value": value,
                }),
                RecordWrite::Put {
                    collection,
                    rkey,
                    value,
                } => serde_json::json!({
                    "action": "update",
                    "collection": collection,
                    "rkey": rkey,
                    "value": value,
                }),
                RecordWrite::Delete { collection, rkey } => serde_json::json!({
                    "action": "delete",
                    "collection": collection,
                    "rkey": rkey,
                }),
            };
            body_writes.push(value);
        }
        let mut body = serde_json::json!({
            "repo": self.repository_did,
            "validate": self.validate_writes,
            "writes": body_writes,
        });
        if let Some(swap_commit) = swap_commit {
            body["swapCommit"] = serde_json::json!(swap_commit);
        }
        match self
            .send_authed(
                Method::POST,
                APPLY_WRITES,
                &[],
                Some(&body),
                self.limits.max_json_bytes,
                false,
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(StorageError::Xrpc {
                status: 400, code, ..
            }) if code.contains("Swap") => Err(StorageError::Conflict),
            Err(error) => Err(error),
        }
    }

    fn xrpc_url(&self, method: &str, query: &[(&str, &str)]) -> Result<Url, StorageError> {
        let mut url = Url::parse(&format!("{}/xrpc/{method}", self.base_url))
            .map_err(|_| StorageError::Config("invalid base URL"))?;
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in query {
                pairs.append_pair(key, value);
            }
        }
        Ok(url)
    }

    async fn send_unauth(
        &self,
        method: Method,
        xrpc: &str,
        query: &[(&str, &str)],
        body: Option<&[u8]>,
        max_bytes: usize,
    ) -> Result<Vec<u8>, StorageError> {
        let request = self
            .client
            .request(method, self.xrpc_url(xrpc, query)?)
            .header(CONTENT_TYPE, "application/json");
        // The caller owns the zeroizing body buffer. `reqwest` takes one copy
        // for the transport; that copy cannot be zeroized after `send`.
        let request = if let Some(body) = body {
            request.body(body.to_vec())
        } else {
            request
        };
        let response = request.send().await.map_err(|_| StorageError::Http)?;
        self.read_response(response, max_bytes).await
    }

    async fn send_authed(
        &self,
        method: Method,
        xrpc: &str,
        query: &[(&str, &str)],
        body: Option<&Value>,
        max_bytes: usize,
        retry_on_401: bool,
    ) -> Result<Vec<u8>, StorageError> {
        let access = self.active_access().await?;
        let response = self
            .send_with_access(&method, xrpc, query, body, max_bytes, &access)
            .await;
        match response {
            Err(StorageError::Xrpc { status: 401, .. }) if retry_on_401 => {
                self.refresh_if_needed(&access).await?;
                let access = self.active_access().await?;
                self.send_with_access(&method, xrpc, query, body, max_bytes, &access)
                    .await
            }
            other => other,
        }
    }

    async fn active_access(&self) -> Result<Zeroizing<String>, StorageError> {
        let session = self.session.lock().await;
        if session.state != SessionState::Active {
            return Err(StorageError::Auth);
        }
        Ok(session.access_jwt.clone())
    }

    async fn send_with_access(
        &self,
        method: &Method,
        xrpc: &str,
        query: &[(&str, &str)],
        body: Option<&Value>,
        max_bytes: usize,
        access: &str,
    ) -> Result<Vec<u8>, StorageError> {
        let mut header =
            HeaderValue::from_str(&format!("Bearer {access}")).map_err(|_| StorageError::Auth)?;
        header.set_sensitive(true);
        let request = self
            .client
            .request(method.clone(), self.xrpc_url(xrpc, query)?)
            .header(AUTHORIZATION, header)
            .header(CONTENT_TYPE, "application/json");
        let request = if let Some(body) = body {
            request.body(serde_json::to_vec(body)?)
        } else {
            request
        };
        let response = request.send().await.map_err(|_| StorageError::Http)?;
        self.read_response(response, max_bytes)
            .await
            .map_err(|error| redact_error(error, &[access]))
    }

    async fn send_upload_with_access(
        &self,
        bytes: &[u8],
        content_type: &str,
        access: &str,
    ) -> Result<Vec<u8>, StorageError> {
        let mut header =
            HeaderValue::from_str(&format!("Bearer {access}")).map_err(|_| StorageError::Auth)?;
        header.set_sensitive(true);
        let response = self
            .client
            .request(Method::POST, self.xrpc_url(UPLOAD_BLOB, &[])?)
            .header(AUTHORIZATION, header)
            .header(CONTENT_TYPE, content_type)
            .body(bytes.to_vec())
            .send()
            .await
            .map_err(|_| StorageError::Http)?;
        self.read_response(response, self.limits.max_json_bytes)
            .await
            .map_err(|error| redact_error(error, &[access]))
    }

    async fn read_response(
        &self,
        response: Response,
        max_bytes: usize,
    ) -> Result<Vec<u8>, StorageError> {
        let status = response.status();
        let bytes = read_bounded(response, max_bytes).await?;
        if status.is_success() {
            return Ok(bytes);
        }
        let (code, message) = parse_xrpc_error(&bytes);
        Err(StorageError::Xrpc {
            status: status.as_u16(),
            code,
            message,
        })
    }

    async fn refresh_if_needed(&self, used_access: &str) -> Result<(), StorageError> {
        let _guard = self.refresh_lock.lock().await;
        {
            let session = self.session.lock().await;
            if session.state != SessionState::Active {
                return Err(StorageError::Auth);
            }
            if session.access_jwt.as_str() != used_access {
                return Ok(());
            }
        }

        let refresh = {
            let session = self.session.lock().await;
            session.refresh_jwt.clone()
        };
        let result = self.refresh_session(&refresh).await;
        let mut session = self.session.lock().await;
        match result {
            Ok(replacement) => {
                *session = replacement;
                Ok(())
            }
            Err(StorageError::Auth) => {
                // Only a permanent authentication failure is terminal. A
                // transient refresh failure leaves the session Active so the
                // next call can retry the same credentials.
                session.state = SessionState::Dead;
                Err(StorageError::Auth)
            }
            Err(error) => Err(error),
        }
    }

    async fn refresh_session(&self, refresh: &str) -> Result<Session, StorageError> {
        let mut header =
            HeaderValue::from_str(&format!("Bearer {refresh}")).map_err(|_| StorageError::Auth)?;
        header.set_sensitive(true);
        let request = self
            .client
            .request(Method::POST, self.xrpc_url(REFRESH_SESSION, &[])?)
            .header(AUTHORIZATION, header);
        let response = request.send().await.map_err(|_| StorageError::Http)?;
        let status = response.status();
        let bytes = Zeroizing::new(read_bounded(response, self.limits.max_json_bytes).await?);
        if !status.is_success() {
            // 400/401/403 mean the refresh token is no longer usable. Other
            // statuses (429, 5xx) are transient and must not burn the session.
            if matches!(status.as_u16(), 400 | 401 | 403) {
                return Err(StorageError::Auth);
            }
            let (code, message) = parse_xrpc_error(&bytes);
            return Err(redact_error(
                StorageError::Xrpc {
                    status: status.as_u16(),
                    code,
                    message,
                },
                &[refresh],
            ));
        }
        let session: SessionResponse =
            serde_json::from_slice(bytes.as_slice()).map_err(|_| StorageError::Auth)?;
        if session.did != self.repository_did {
            return Err(StorageError::Auth);
        }
        Session::from_response(session)
    }

    fn record_value(&self, value: &Value) -> Result<StoredRecord, StorageError> {
        let uri = value
            .get("uri")
            .and_then(Value::as_str)
            .ok_or(StorageError::InvalidRecord)?;
        let cid = value
            .get("cid")
            .and_then(Value::as_str)
            .ok_or(StorageError::InvalidRecord)?;
        let record = value
            .get("value")
            .cloned()
            .ok_or(StorageError::InvalidRecord)?;
        let (collection, rkey) = self.parse_record_uri(uri)?;
        validate_path(&collection, &rkey)?;
        Ok(StoredRecord {
            uri: uri.to_string(),
            cid: cid.to_string(),
            value: record,
        })
    }
}

#[async_trait]
impl StorageAdapter for PublicPdsAdapter {
    fn repository_did(&self) -> Option<&str> {
        Some(&self.repository_did)
    }

    /// `PdsConfig` carries no vault binding, so this returns `None`.
    ///
    /// A vault ID read from a PDS record or response is attacker-controlled
    /// metadata, not a trusted binding; callers pin the vault separately.
    fn vault_id(&self) -> Option<&str> {
        self.vault_id.as_deref()
    }

    async fn get_record(
        &self,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<StoredRecord>, StorageError> {
        validate_path(collection, rkey)?;
        let query = [
            ("repo", self.repository_did.as_str()),
            ("collection", collection),
            ("rkey", rkey),
        ];
        match self
            .send_authed(
                Method::GET,
                GET_RECORD,
                &query,
                None,
                self.limits.max_json_bytes,
                true,
            )
            .await
        {
            Ok(bytes) => {
                let value: Value =
                    serde_json::from_slice(&bytes).map_err(|_| StorageError::InvalidRecord)?;
                Ok(Some(self.record_value(&value)?))
            }
            Err(StorageError::Xrpc { code, .. }) if code == "RecordNotFound" => Ok(None),
            Err(error) => Err(error),
        }
    }

    async fn list_records(
        &self,
        collection: &str,
        cursor: Option<&str>,
        limit: u8,
    ) -> Result<RecordPage, StorageError> {
        validate_collection(collection)?;
        validate_limit(limit)?;
        let limit_text = limit.to_string();
        let mut query = vec![
            ("repo", self.repository_did.as_str()),
            ("collection", collection),
            ("limit", limit_text.as_str()),
            ("reverse", "false"),
        ];
        if let Some(cursor) = cursor {
            query.push(("cursor", cursor));
        }
        let bytes = self
            .send_authed(
                Method::GET,
                LIST_RECORDS,
                &query,
                None,
                self.limits.max_json_bytes,
                true,
            )
            .await?;
        let page: ListRecordsResponse =
            serde_json::from_slice(&bytes).map_err(|_| StorageError::InvalidRecord)?;
        let mut records = Vec::with_capacity(page.records.len());
        for value in page.records {
            records.push(self.record_value(&value)?);
        }
        Ok(RecordPage {
            records,
            cursor: page.cursor,
        })
    }

    async fn create_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &Value,
    ) -> Result<RecordRef, StorageError> {
        validate_path(collection, rkey)?;
        let body = serde_json::json!({
            "repo": self.repository_did,
            "collection": collection,
            "rkey": rkey,
            "record": value,
            "validate": self.validate_writes,
        });
        let bytes = self
            .send_authed(
                Method::POST,
                CREATE_RECORD,
                &[],
                Some(&body),
                self.limits.max_json_bytes,
                false,
            )
            .await?;
        let response: RecordResponse =
            serde_json::from_slice(&bytes).map_err(|_| StorageError::InvalidRecord)?;
        Ok(RecordRef {
            uri: response.uri,
            cid: response.cid,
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
        let body = serde_json::json!({
            "repo": self.repository_did,
            "collection": collection,
            "rkey": rkey,
            "record": value,
            "swapRecord": swap_cid,
            "validate": self.validate_writes,
        });
        let bytes = self
            .send_authed(
                Method::POST,
                PUT_RECORD,
                &[],
                Some(&body),
                self.limits.max_json_bytes,
                false,
            )
            .await?;
        let response: RecordResponse =
            serde_json::from_slice(&bytes).map_err(|_| StorageError::InvalidRecord)?;
        Ok(RecordRef {
            uri: response.uri,
            cid: response.cid,
        })
    }

    async fn delete_record(&self, collection: &str, rkey: &str) -> Result<(), StorageError> {
        validate_path(collection, rkey)?;
        let body = serde_json::json!({
            "repo": self.repository_did,
            "collection": collection,
            "rkey": rkey,
        });
        self.send_authed(
            Method::POST,
            DELETE_RECORD,
            &[],
            Some(&body),
            self.limits.max_json_bytes,
            false,
        )
        .await?;
        Ok(())
    }

    async fn upload_blob(&self, bytes: &[u8], content_type: &str) -> Result<BlobRef, StorageError> {
        crate::storage::validate_mime_type(content_type)?;
        let uploaded_len = bytes.len() as u64;
        let access = self.active_access().await?;
        let body = match self
            .send_upload_with_access(bytes, content_type, &access)
            .await
        {
            Err(StorageError::Xrpc { status: 401, .. }) => {
                self.refresh_if_needed(&access).await?;
                let access = self.active_access().await?;
                self.send_upload_with_access(bytes, content_type, &access)
                    .await?
            }
            other => other?,
        };
        let response: UploadBlobResponse =
            serde_json::from_slice(&body).map_err(|_| StorageError::InvalidRecord)?;
        let reference = BlobRef::from_value(&response.blob)?;
        if reference.size != uploaded_len {
            return Err(StorageError::SizeMismatch);
        }
        if reference.cid != atproto_dasl::compute_raw_cid(bytes).to_string() {
            return Err(StorageError::CidMismatch);
        }
        Ok(reference)
    }

    async fn get_blob(&self, cid: &str) -> Result<Vec<u8>, StorageError> {
        parse_raw_cid(cid)?;
        let query = [("did", self.repository_did.as_str()), ("cid", cid)];
        let bytes = match self
            .send_authed(
                Method::GET,
                GET_BLOB,
                &query,
                None,
                self.limits.max_blob_bytes,
                true,
            )
            .await
        {
            Ok(bytes) => bytes,
            Err(error) if error.is_blob_not_found() => return Err(StorageError::NotFound),
            Err(error) => return Err(error),
        };
        if atproto_dasl::compute_raw_cid(&bytes).to_string() != cid {
            return Err(StorageError::CidMismatch);
        }
        Ok(bytes)
    }

    fn supports_atomic_conditional_batch(&self) -> bool {
        true
    }

    async fn repo_revision(&self) -> Result<Option<StoreRevision>, StorageError> {
        let query = [("did", self.repository_did.as_str())];
        let bytes = self
            .send_authed(
                Method::GET,
                GET_LATEST_COMMIT,
                &query,
                None,
                self.limits.max_json_bytes,
                true,
            )
            .await?;
        let response: LatestCommitResponse =
            serde_json::from_slice(&bytes).map_err(|_| StorageError::InvalidRecord)?;
        if response.cid.is_empty() {
            return Err(StorageError::InvalidRecord);
        }
        Ok(Some(StoreRevision::new(response.cid)))
    }

    async fn apply_writes(&self, writes: &[RecordWrite]) -> Result<(), StorageError> {
        self.apply_writes_with_swap(None, writes).await
    }

    async fn apply_writes_at(
        &self,
        expected: Option<&StoreRevision>,
        writes: &[RecordWrite],
    ) -> Result<(), StorageError> {
        let expected = expected.ok_or(StorageError::Config("batch revision is required"))?;
        self.apply_writes_with_swap(Some(expected.as_str()), writes)
            .await
    }
}

#[derive(Deserialize)]
struct SessionResponse {
    #[serde(rename = "accessJwt")]
    access_jwt: String,
    #[serde(rename = "refreshJwt")]
    refresh_jwt: String,
    did: String,
}

#[derive(Deserialize)]
struct RecordResponse {
    uri: String,
    cid: String,
}

#[derive(Deserialize)]
struct ListRecordsResponse {
    records: Vec<Value>,
    cursor: Option<String>,
}

#[derive(Deserialize)]
struct UploadBlobResponse {
    blob: Value,
}

#[derive(Deserialize)]
struct LatestCommitResponse {
    cid: String,
}

pub(crate) async fn read_bounded(
    mut response: Response,
    max_bytes: usize,
) -> Result<Vec<u8>, StorageError> {
    if response
        .content_length()
        .is_some_and(|length| length > max_bytes as u64)
    {
        return Err(StorageError::ResourceLimit);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| StorageError::Http)? {
        if bytes.len().saturating_add(chunk.len()) > max_bytes {
            return Err(StorageError::ResourceLimit);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub(crate) fn parse_xrpc_error(bytes: &[u8]) -> (String, String) {
    #[derive(Deserialize)]
    struct ErrorBody {
        error: String,
        #[serde(default)]
        message: String,
    }
    match serde_json::from_slice::<ErrorBody>(bytes) {
        Ok(body) => (body.error, body.message),
        Err(_) => ("UnknownError".to_string(), String::new()),
    }
}

/// Redacts known secrets, strips terminal control characters, and bounds the
/// length of a server-supplied error message.
pub(crate) fn redact(message: &str, secrets: &[&str]) -> String {
    let mut message = message.to_string();
    for secret in secrets {
        if !secret.is_empty() {
            message = message.replace(secret, "[redacted]");
        }
    }
    message
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_ERROR_MESSAGE_CHARS)
        .collect()
}

fn redact_error(error: StorageError, secrets: &[&str]) -> StorageError {
    match error {
        StorageError::Xrpc {
            status,
            code,
            message,
        } => StorageError::Xrpc {
            status,
            code,
            message: redact(&message, secrets),
        },
        other => other,
    }
}

pub(crate) fn validate_base_url(base_url: &str) -> Result<(), StorageError> {
    let url = Url::parse(base_url).map_err(|_| StorageError::Config("invalid base URL"))?;
    validate_endpoint(&url, false)
}

/// Validates an absolute endpoint URL.
///
/// HTTPS is required outside loopback. A base URL additionally rejects
/// credentials, a query, a fragment, and a non-root path.
pub(crate) fn validate_endpoint(url: &Url, allow_path: bool) -> Result<(), StorageError> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err(StorageError::Config("URL must not contain credentials"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(StorageError::Config("URL must not contain a query"));
    }
    if !allow_path && url.path() != "/" && !url.path().is_empty() {
        return Err(StorageError::Config("base URL must not contain a path"));
    }
    match url.scheme() {
        "https" => Ok(()),
        "http" if url.host_str().is_some_and(is_loopback_host) => Ok(()),
        _ => Err(StorageError::Config(
            "PDS URLs must use HTTPS except for loopback mocks",
        )),
    }
}

pub(crate) fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || IpAddr::from_str(host).is_ok_and(|address| address.is_loopback())
}

/// Extracts the `#atproto` repository signing key from a DID document.
///
/// Pass the independently resolved repository DID as `expected_did`. Both the
/// document ID and the verification method controller must match it. An absent,
/// duplicated, non-`Multikey`, or unsupported-curve entry fails closed.
///
/// # Errors
///
/// Returns [`StorageError::Config`] for a missing, malformed, or unbound entry and
/// [`StorageError::CommitVerification`] for an unsupported curve.
pub fn extract_atproto_repo_key(
    did_document: &serde_json::Value,
    expected_did: &str,
) -> Result<keytog_core::car::RepoVerifyingKey, StorageError> {
    if did_document.get("id").and_then(serde_json::Value::as_str) != Some(expected_did) {
        return Err(StorageError::Config(
            "DID document ID does not match repository DID",
        ));
    }
    let qualified_id = format!("{expected_did}#atproto");
    let methods = did_document
        .get("verificationMethod")
        .and_then(serde_json::Value::as_array)
        .ok_or(StorageError::Config(
            "DID document has no verificationMethod",
        ))?;
    let mut found = None;
    for method in methods {
        let id = method
            .get("id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        if id != "#atproto" && id != qualified_id {
            continue;
        }
        if found.is_some() {
            return Err(StorageError::Config("duplicate #atproto key"));
        }
        if method.get("controller").and_then(serde_json::Value::as_str) != Some(expected_did) {
            return Err(StorageError::Config(
                "#atproto key controller does not match repository DID",
            ));
        }
        if method.get("type").and_then(serde_json::Value::as_str) != Some("Multikey") {
            return Err(StorageError::Config("#atproto key is not a Multikey"));
        }
        let multibase = method
            .get("publicKeyMultibase")
            .and_then(serde_json::Value::as_str)
            .ok_or(StorageError::Config(
                "#atproto key has no publicKeyMultibase",
            ))?;
        let did_key = format!("did:key:{multibase}");
        found = Some(
            keytog_core::car::RepoVerifyingKey::from_did_key(&did_key)
                .map_err(|_| StorageError::CommitVerification)?,
        );
    }
    found.ok_or(StorageError::Config("DID document has no #atproto key"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_policy_requires_https_outside_loopback() {
        assert!(validate_base_url("https://bsky.social").is_ok());
        assert!(validate_base_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_base_url("http://localhost:8080").is_ok());
        assert!(validate_base_url("http://[::1]:8080").is_ok());
        assert!(validate_base_url("http://example.com").is_err());
        assert!(validate_base_url("https://user:pass@example.com").is_err());
        assert!(validate_base_url("https://example.com/?x=1").is_err());
    }

    #[test]
    fn timeouts_must_be_positive() {
        assert!(PdsTimeouts::new(Duration::ZERO, Duration::from_secs(1)).is_err());
        assert!(PdsTimeouts::new(Duration::from_secs(1), Duration::ZERO).is_err());
        assert_eq!(
            PdsTimeouts::default().connect(),
            PdsTimeouts::DEFAULT_CONNECT
        );
        assert_eq!(
            PdsTimeouts::default().request(),
            PdsTimeouts::DEFAULT_REQUEST
        );
    }

    #[test]
    fn limits_and_config_redact_secrets() {
        assert!(ResponseLimits::new(0, 1, 1).is_err());
        let config = PdsConfig::new(
            "https://bsky.social",
            "alice.example",
            "super-secret",
            "did:plc:abcdefghijklmnopqrstuvwx",
            ResponseLimits::new(1024, 1024, 1024).expect("limits"),
            false,
        )
        .expect("config");
        let debug = format!("{config:?}");
        assert!(!debug.contains("super-secret"));
        assert!(debug.contains("[redacted]"));
    }

    #[test]
    fn xrpc_error_bodies_are_parsed_without_raw_fallback() {
        let (code, message) = parse_xrpc_error(br#"{"error":"InvalidRequest","message":"bad"}"#);
        assert_eq!(code, "InvalidRequest");
        assert_eq!(message, "bad");
        let (code, message) = parse_xrpc_error(b"not json");
        assert_eq!(code, "UnknownError");
        assert!(message.is_empty());
    }
}
