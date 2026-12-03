//! Loopback HTTP/JSON and SSE TCP boundary over [`keytog_app::AppSession`].
//!
//! Enforces:
//! - Loopback-only bind (`127.0.0.1` / `::1`) by default.
//! - Per-launch random 256-bit bearer token (constant-time verified, zeroized on drop).
//! - Strict `Host` and exact-match `Origin` checks (no wildcard CORS).
//! - Metadata-only SSE stream (`GET /v1/events`) for immediate open-view wipe.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::ops::Deref;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use data_encoding::{BASE64, HEXLOWER};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Bytes, Frame, Incoming};
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use keytog_app::commands::{
    ActivateRecoveryCommand, CancelRecoveryCommand, ConfirmRecoveryShareCommand,
    DrillRecoveryCommand, IssueRecoveryCommand, PreviewBinding, PublishAudience,
    PublishItemCommand, RecoverQuorumCommand, RedactedBytes, RedactedShare, RevocationScope,
    RevokeAccessCommand,
};
use keytog_app::{AppError, AppEvent, AppSession, DenialReason, ItemDetailView};
use keytog_core::beta_access::Zone;
use keytog_core::container::{MAX_PLAINTEXT_LEN, ObjectId};
use serde::{Deserialize, Serialize};
use serde_json::json;
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify, broadcast, mpsc};
use tokio::task::JoinSet;
use zeroize::Zeroizing;

const CONNECTION_LIMIT: usize = 64;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(300);
const SSE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const MAX_REQUEST_BODY_BYTES: usize = 4096;
const MAX_CEREMONY_BODY_BYTES: usize = 16 * 1024;
const MAX_PUBLISH_BODY_BYTES: usize = 256 * 1024;
const CHUNK_UPLOAD_LIMIT: usize = 1024 * 1024;
const MAX_JSON_ITEM_BYTES: usize = 1024 * 1024;
const MAX_PUBLISH_SESSIONS: usize = 16;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SelectAccountRequest {
    account: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PublishPreviewRequest {
    audience: PublishAudience,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PublishRequest {
    audience: PublishAudience,
    plaintext_base64: RedactedPlaintextBase64,
    acknowledged_preview: bool,
    #[serde(default)]
    expected_binding: Option<PreviewBinding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct CreatePublishSessionRequest {
    audience: PublishAudience,
    total_bytes: u64,
    acknowledged_preview: bool,
}

struct PendingPublishSession {
    audience: PublishAudience,
    total_bytes: u64,
    chunks: BTreeMap<usize, Zeroizing<Vec<u8>>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RevokePreviewRequest {
    target_account: String,
    scope: RevocationScope,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RevokeRequest {
    target_account: String,
    scope: RevocationScope,
    acknowledged_consequences: bool,
    #[serde(default)]
    expected_binding: Option<PreviewBinding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ConfirmShareRequest {
    share: RedactedShare,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct QuorumSharesRequest {
    shares: Vec<RedactedShare>,
}

/// Boxed HTTP body supporting both JSON responses and SSE streams.
pub type ApiBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

/// Configuration error for [`AppApiServer`].
#[must_use = "an ApiError does nothing unless returned or handled"]
#[derive(Debug, Error)]
pub enum ApiError {
    /// Non-loopback bind address refused.
    #[error("non-loopback bind address refused: {0}")]
    NonLoopbackBindRefused(SocketAddr),
    /// OS entropy unavailable for bearer token generation.
    #[error("operating-system entropy is unavailable")]
    Entropy,
}

/// Configuration for the local [`AppApiServer`].
#[derive(Clone, Debug)]
pub struct AppApiConfig {
    /// Loopback socket address to bind.
    pub bind_addr: SocketAddr,
    /// Exact `Origin` values allowed to call the API (empty = reject cross-origin).
    pub allowed_origins: Vec<String>,
}

/// Zeroizing, redacted-`Debug` wrapper for base64-encoded decrypted item payloads.
#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct RedactedPlaintextBase64(Zeroizing<String>);

impl RedactedPlaintextBase64 {
    /// Wraps a base64-encoded plaintext string in a zeroizing, redacted wrapper.
    #[must_use]
    pub fn new(encoded: String) -> Self {
        Self(Zeroizing::new(encoded))
    }

    /// Returns the base64-encoded payload as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RedactedPlaintextBase64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RedactedPlaintextBase64([redacted])")
    }
}

impl Deref for RedactedPlaintextBase64 {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl From<String> for RedactedPlaintextBase64 {
    fn from(encoded: String) -> Self {
        Self::new(encoded)
    }
}

/// Response payload for `GET /v1/items/{id}`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiItemResponse {
    /// Item metadata view.
    pub detail: ItemDetailView,
    /// Standard base64-encoded decrypted item bytes.
    pub content_base64: RedactedPlaintextBase64,
}

/// Localhost `hyper` HTTP/JSON + SSE server wrapping [`AppSession`].
pub struct AppApiServer {
    port: u16,
    allowed_origins: Vec<String>,
    bearer_token: Zeroizing<String>,
    session: Arc<Mutex<AppSession>>,
    publish_sessions: Arc<Mutex<BTreeMap<String, PendingPublishSession>>>,
}

impl fmt::Debug for AppApiServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppApiServer")
            .field("port", &self.port)
            .field("allowed_origins", &self.allowed_origins)
            .field("bearer_token", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl AppApiServer {
    /// Validates `config`, generates a fresh 256-bit bearer token, and prepares
    /// the server.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::NonLoopbackBindRefused`] if `config.bind_addr` is not
    /// loopback, or [`ApiError::Entropy`] if random bytes cannot be generated.
    pub fn new(
        config: AppApiConfig,
        port: u16,
        session: Arc<Mutex<AppSession>>,
    ) -> Result<Self, ApiError> {
        if !config.bind_addr.ip().is_loopback() {
            return Err(ApiError::NonLoopbackBindRefused(config.bind_addr));
        }
        let mut raw = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *raw).map_err(|_| ApiError::Entropy)?;
        let bearer_token = Zeroizing::new(HEXLOWER.encode(&*raw));
        Ok(Self {
            port,
            allowed_origins: config.allowed_origins,
            bearer_token,
            session,
            publish_sessions: Arc::new(Mutex::new(BTreeMap::new())),
        })
    }

    /// Returns the per-launch 256-bit bearer token.
    #[must_use]
    pub fn bearer_token(&self) -> &str {
        &self.bearer_token
    }

    /// Serves HTTP/1.1 requests until `listener` errors.
    ///
    /// # Errors
    ///
    /// Propagates listener accept errors.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        let mut tasks = JoinSet::new();
        loop {
            while let Some(joined) = tasks.try_join_next() {
                let _ = joined;
            }
            let (stream, _) = listener.accept().await?;
            if tasks.len() >= CONNECTION_LIMIT {
                drop(stream);
                continue;
            }
            let app = Arc::clone(&self);
            tasks.spawn(async move {
                let _ = serve_connection(stream, app).await;
            });
        }
    }

    /// Handles one HTTP request.
    pub async fn handle(&self, request: Request<Incoming>) -> Response<ApiBody> {
        let Some(host) = single_header(request.headers(), header::HOST) else {
            return finalize_response(json_error(StatusCode::FORBIDDEN, "invalid_host"), None);
        };
        if !self.is_valid_host(host) {
            return finalize_response(json_error(StatusCode::FORBIDDEN, "invalid_host"), None);
        }

        let cors_origin = match single_header(request.headers(), header::ORIGIN) {
            Some(origin) => {
                if !self.allowed_origins.iter().any(|allowed| allowed == origin) {
                    return finalize_response(
                        json_error(StatusCode::FORBIDDEN, "disallowed_origin"),
                        None,
                    );
                }
                Some(origin.to_owned())
            }
            None => None,
        };
        let cors = cors_origin.as_deref();

        let response = if request.method() == Method::OPTIONS {
            if cors.is_none() {
                json_error(StatusCode::FORBIDDEN, "disallowed_origin")
            } else {
                preflight_response()
            }
        } else if !self.is_authorized(request.headers()) {
            json_error(StatusCode::UNAUTHORIZED, "unauthorized")
        } else if request.uri().query().is_some() {
            json_error(StatusCode::BAD_REQUEST, "unexpected_query")
        } else {
            let method = request.method().clone();
            let path = request.uri().path().to_owned();
            self.route(method, &path, request.into_body()).await
        };

        finalize_response(response, cors)
    }

    async fn route(&self, method: Method, path: &str, body: Incoming) -> Response<ApiBody> {
        match (method, path) {
            (Method::GET, "/v1/matrix") => {
                let session = self.session.lock().await;
                match session.account_matrix().await {
                    Ok(matrix) => json_ok(StatusCode::OK, &matrix),
                    Err(err) => app_error_response(&err),
                }
            }
            (Method::GET, p) if p.starts_with("/v1/zones/public-town/items/") => {
                let cid = &p["/v1/zones/public-town/items/".len()..];
                if cid.is_empty() || cid.contains('/') {
                    return denial_response(DenialReason::ItemUnavailableOrDenied);
                }
                let mut session = self.session.lock().await;
                match session.open_public_town_item(cid).await {
                    Ok((detail, plaintext)) => json_ok(
                        StatusCode::OK,
                        &ApiItemResponse {
                            detail,
                            content_base64: RedactedPlaintextBase64::new(BASE64.encode(&plaintext)),
                        },
                    ),
                    Err(err) => app_error_response(&err),
                }
            }
            (Method::GET, p) if p.starts_with("/v1/zones/") => {
                let zone_str = &p["/v1/zones/".len()..];
                let Some(zone) = parse_zone(zone_str) else {
                    return json_error(StatusCode::NOT_FOUND, "unknown_zone");
                };
                let session = self.session.lock().await;
                match session.inspect_zone(zone).await {
                    Ok(view) => json_ok(StatusCode::OK, &view),
                    Err(err) => app_error_response(&err),
                }
            }
            (Method::GET, p) if p.starts_with("/v1/items/") && p.ends_with("/content") => {
                let Some(hex_id) = p
                    .strip_prefix("/v1/items/")
                    .and_then(|s| s.strip_suffix("/content"))
                else {
                    return denial_response(DenialReason::ItemUnavailableOrDenied);
                };
                let Ok(raw) = HEXLOWER.decode(hex_id.as_bytes()) else {
                    return denial_response(DenialReason::ItemUnavailableOrDenied);
                };
                let Ok(bytes): Result<[u8; 16], _> = raw.try_into() else {
                    return denial_response(DenialReason::ItemUnavailableOrDenied);
                };
                let mut session = self.session.lock().await;
                match session.open_item(ObjectId::new(bytes)).await {
                    Ok((_detail, plaintext)) => stream_binary_response(plaintext),
                    Err(err) => app_error_response(&err),
                }
            }
            (Method::GET, p) if p.starts_with("/v1/items/") => {
                let hex_id = &p["/v1/items/".len()..];
                let Ok(raw) = HEXLOWER.decode(hex_id.as_bytes()) else {
                    return denial_response(DenialReason::ItemUnavailableOrDenied);
                };
                let Ok(bytes): Result<[u8; 16], _> = raw.try_into() else {
                    return denial_response(DenialReason::ItemUnavailableOrDenied);
                };
                let mut session = self.session.lock().await;
                match session.open_item(ObjectId::new(bytes)).await {
                    Ok((detail, plaintext)) => {
                        if plaintext.len() > MAX_JSON_ITEM_BYTES {
                            return json_error(
                                StatusCode::PAYLOAD_TOO_LARGE,
                                "item_too_large_use_binary_route",
                            );
                        }
                        json_ok(
                            StatusCode::OK,
                            &ApiItemResponse {
                                detail,
                                content_base64: RedactedPlaintextBase64::new(
                                    BASE64.encode(&plaintext),
                                ),
                            },
                        )
                    }
                    Err(err) => app_error_response(&err),
                }
            }
            (Method::POST, "/v1/session/select") => {
                let Ok(bytes) = read_bounded_body(body, MAX_REQUEST_BODY_BYTES).await else {
                    return json_error(StatusCode::BAD_REQUEST, "invalid_body");
                };
                let Ok(req) = serde_json::from_slice::<SelectAccountRequest>(&bytes) else {
                    return json_error(StatusCode::BAD_REQUEST, "invalid_body");
                };
                let mut session = self.session.lock().await;
                match session.select_registered_account(&req.account).await {
                    Ok(()) => json_ok(StatusCode::OK, &json!({ "selectedAccount": req.account })),
                    Err(err) => app_error_response(&err),
                }
            }
            (Method::POST, "/v1/publish/preview") => {
                let Ok(req) =
                    parse_json_body::<PublishPreviewRequest>(body, MAX_CEREMONY_BODY_BYTES).await
                else {
                    return json_error(StatusCode::BAD_REQUEST, "invalid_body");
                };
                let session = self.session.lock().await;
                match session.preview_publish(&req.audience).await {
                    Ok(view) => json_ok(StatusCode::OK, &view),
                    Err(err) => app_error_response(&err),
                }
            }
            (Method::POST, "/v1/publish/sessions") => {
                let Ok(req) =
                    parse_json_body::<CreatePublishSessionRequest>(body, MAX_CEREMONY_BODY_BYTES)
                        .await
                else {
                    return json_error(StatusCode::BAD_REQUEST, "invalid_body");
                };
                if !req.acknowledged_preview {
                    return app_error_response(&AppError::Precondition(
                        "review and acknowledge the audience preview before publishing",
                    ));
                }
                if req.total_bytes > MAX_PLAINTEXT_LEN {
                    return app_error_response(&AppError::Precondition(
                        "plaintext exceeds maximum item size",
                    ));
                }
                let mut id_bytes = [0u8; 16];
                if getrandom::fill(&mut id_bytes).is_err() {
                    return json_error(StatusCode::INTERNAL_SERVER_ERROR, "entropy_unavailable");
                }
                let session_id = HEXLOWER.encode(&id_bytes);
                let mut sessions = self.publish_sessions.lock().await;
                if sessions.len() >= MAX_PUBLISH_SESSIONS {
                    return json_error(StatusCode::TOO_MANY_REQUESTS, "too_many_publish_sessions");
                }
                sessions.insert(
                    session_id.clone(),
                    PendingPublishSession {
                        audience: req.audience,
                        total_bytes: req.total_bytes,
                        chunks: BTreeMap::new(),
                    },
                );
                json_ok(
                    StatusCode::CREATED,
                    &json!({
                        "sessionId": session_id,
                        "chunkSize": CHUNK_UPLOAD_LIMIT,
                        "totalBytes": req.total_bytes,
                    }),
                )
            }
            (Method::PUT, p) if p.starts_with("/v1/publish/sessions/") => {
                let rest = &p["/v1/publish/sessions/".len()..];
                let Some((session_id, idx_str)) = rest.split_once("/chunks/") else {
                    return json_error(StatusCode::NOT_FOUND, "not_found");
                };
                let Ok(index) = idx_str.parse::<usize>() else {
                    return json_error(StatusCode::BAD_REQUEST, "invalid_chunk_index");
                };
                let Ok(chunk) = read_bounded_body(body, CHUNK_UPLOAD_LIMIT).await else {
                    return json_error(StatusCode::BAD_REQUEST, "invalid_chunk_body");
                };
                let mut sessions = self.publish_sessions.lock().await;
                let Some(pending) = sessions.get_mut(session_id) else {
                    return json_error(StatusCode::NOT_FOUND, "unknown_publish_session");
                };
                let expected_chunks = expected_chunk_count(pending.total_bytes);
                if index >= expected_chunks {
                    return json_error(StatusCode::BAD_REQUEST, "chunk_index_out_of_range");
                }
                let existing_bytes: u64 = pending
                    .chunks
                    .iter()
                    .filter(|(k, _)| **k != index)
                    .map(|(_, v)| v.len() as u64)
                    .sum();
                if existing_bytes.saturating_add(chunk.len() as u64) > pending.total_bytes {
                    return json_error(StatusCode::BAD_REQUEST, "chunk_exceeds_declared_total");
                }
                pending.chunks.insert(index, chunk);
                let mut resp = Response::new(Full::new(Bytes::new()).boxed());
                *resp.status_mut() = StatusCode::NO_CONTENT;
                resp
            }
            (Method::POST, p)
                if p.starts_with("/v1/publish/sessions/") && p.ends_with("/commit") =>
            {
                let Some(session_id) = p
                    .strip_prefix("/v1/publish/sessions/")
                    .and_then(|s| s.strip_suffix("/commit"))
                else {
                    return json_error(StatusCode::NOT_FOUND, "not_found");
                };
                let pending = {
                    let mut sessions = self.publish_sessions.lock().await;
                    sessions.remove(session_id)
                };
                let Some(mut pending) = pending else {
                    return json_error(StatusCode::NOT_FOUND, "unknown_publish_session");
                };
                let expected_chunks = expected_chunk_count(pending.total_bytes);
                let Ok(total_len) = usize::try_from(pending.total_bytes) else {
                    return json_error(StatusCode::BAD_REQUEST, "invalid_total_bytes");
                };
                let mut assembled = Zeroizing::new(Vec::with_capacity(total_len));
                for idx in 0..expected_chunks {
                    let Some(chunk) = pending.chunks.remove(&idx) else {
                        return json_error(StatusCode::BAD_REQUEST, "missing_publish_chunk");
                    };
                    assembled.extend_from_slice(&chunk);
                }
                if assembled.len() != total_len {
                    return json_error(StatusCode::BAD_REQUEST, "chunk_total_mismatch");
                }
                let mut session = self.session.lock().await;
                match session
                    .execute(PublishItemCommand {
                        audience: pending.audience,
                        plaintext: RedactedBytes::new(std::mem::take(&mut *assembled)),
                        acknowledged_preview: true,
                    })
                    .await
                {
                    Ok(view) => json_ok(StatusCode::OK, &view),
                    Err(err) => app_error_response(&err),
                }
            }
            (Method::POST, "/v1/publish") => {
                let Ok(req) = parse_json_body::<PublishRequest>(body, MAX_PUBLISH_BODY_BYTES).await
                else {
                    return json_error(StatusCode::BAD_REQUEST, "invalid_body");
                };
                let Ok(mut raw) = BASE64
                    .decode(req.plaintext_base64.as_str().as_bytes())
                    .map(Zeroizing::new)
                else {
                    return json_error(StatusCode::BAD_REQUEST, "invalid_base64");
                };
                let mut session = self.session.lock().await;
                let expected_binding = match req.expected_binding {
                    Some(binding) => binding,
                    None => match session.preview_publish(&req.audience).await {
                        Ok(view) => view.binding,
                        Err(err) => return app_error_response(&err),
                    },
                };
                match session
                    .execute(PublishItemCommand {
                        audience: req.audience,
                        plaintext: RedactedBytes::new(std::mem::take(&mut *raw)),
                        acknowledged_preview: req.acknowledged_preview,
                        expected_binding,
                    })
                    .await
                {
                    Ok(view) => json_ok(StatusCode::OK, &view),
                    Err(err) => app_error_response(&err),
                }
            }
            (Method::POST, "/v1/revoke/preview") => {
                let Ok(req) =
                    parse_json_body::<RevokePreviewRequest>(body, MAX_CEREMONY_BODY_BYTES).await
                else {
                    return json_error(StatusCode::BAD_REQUEST, "invalid_body");
                };
                let session = self.session.lock().await;
                match session
                    .preview_revocation(&req.target_account, req.scope)
                    .await
                {
                    Ok(view) => json_ok(StatusCode::OK, &view),
                    Err(err) => app_error_response(&err),
                }
            }
            (Method::POST, "/v1/revoke") => {
                let Ok(req) = parse_json_body::<RevokeRequest>(body, MAX_CEREMONY_BODY_BYTES).await
                else {
                    return json_error(StatusCode::BAD_REQUEST, "invalid_body");
                };
                let mut session = self.session.lock().await;
                let expected_binding = match req.expected_binding {
                    Some(binding) => binding,
                    None => match session
                        .preview_revocation(&req.target_account, req.scope)
                        .await
                    {
                        Ok(view) => view.binding,
                        Err(err) => return app_error_response(&err),
                    },
                };
                match session
                    .execute(RevokeAccessCommand {
                        target_account: req.target_account,
                        scope: req.scope,
                        acknowledged_consequences: req.acknowledged_consequences,
                        expected_binding,
                    })
                    .await
                {
                    Ok(view) => json_ok(StatusCode::OK, &view),
                    Err(err) => app_error_response(&err),
                }
            }
            (Method::GET, "/v1/recovery/status") => {
                let session = self.session.lock().await;
                match session.recovery_status().await {
                    Ok(view) => json_ok(StatusCode::OK, &view),
                    Err(err) => app_error_response(&err),
                }
            }
            (Method::POST, "/v1/recovery/issue") => {
                let mut session = self.session.lock().await;
                match session.execute(IssueRecoveryCommand).await {
                    Ok(view) => json_ok(StatusCode::OK, &view),
                    Err(err) => app_error_response(&err),
                }
            }
            (Method::POST, "/v1/recovery/confirm") => {
                let Ok(req) =
                    parse_json_body::<ConfirmShareRequest>(body, MAX_CEREMONY_BODY_BYTES).await
                else {
                    return json_error(StatusCode::BAD_REQUEST, "invalid_body");
                };
                let mut session = self.session.lock().await;
                match session
                    .execute(ConfirmRecoveryShareCommand { share: req.share })
                    .await
                {
                    Ok(view) => json_ok(StatusCode::OK, &view),
                    Err(err) => app_error_response(&err),
                }
            }
            (Method::POST, "/v1/recovery/drill") => {
                let Ok(req) =
                    parse_json_body::<QuorumSharesRequest>(body, MAX_CEREMONY_BODY_BYTES).await
                else {
                    return json_error(StatusCode::BAD_REQUEST, "invalid_body");
                };
                let mut session = self.session.lock().await;
                match session
                    .execute(DrillRecoveryCommand { shares: req.shares })
                    .await
                {
                    Ok(view) => json_ok(StatusCode::OK, &view),
                    Err(err) => app_error_response(&err),
                }
            }
            (Method::POST, "/v1/recovery/activate") => {
                let mut session = self.session.lock().await;
                match session.execute(ActivateRecoveryCommand).await {
                    Ok(view) => json_ok(StatusCode::OK, &view),
                    Err(err) => app_error_response(&err),
                }
            }
            (Method::POST, "/v1/recovery/cancel") => {
                let mut session = self.session.lock().await;
                match session.execute(CancelRecoveryCommand).await {
                    Ok(view) => json_ok(StatusCode::OK, &view),
                    Err(err) => app_error_response(&err),
                }
            }
            (Method::POST, "/v1/recovery/recover") => {
                let Ok(req) =
                    parse_json_body::<QuorumSharesRequest>(body, MAX_CEREMONY_BODY_BYTES).await
                else {
                    return json_error(StatusCode::BAD_REQUEST, "invalid_body");
                };
                let mut session = self.session.lock().await;
                match session
                    .execute(RecoverQuorumCommand { shares: req.shares })
                    .await
                {
                    Ok(view) => json_ok(StatusCode::OK, &view),
                    Err(err) => app_error_response(&err),
                }
            }
            (Method::POST, "/v1/session/clear") => {
                let mut session = self.session.lock().await;
                session.clear_session();
                let mut resp = Response::new(Full::new(Bytes::new()).boxed());
                *resp.status_mut() = StatusCode::NO_CONTENT;
                resp
            }
            (Method::POST, "/v1/session/check") => {
                let mut session = self.session.lock().await;
                match session.check_open_item_freshness().await {
                    Ok(()) => json_ok(StatusCode::OK, &json!({ "valid": true })),
                    Err(AppError::Denied(reason)) => json_ok(
                        StatusCode::FORBIDDEN,
                        &json!({ "valid": false, "denial": reason }),
                    ),
                    Err(err) => app_error_response(&err),
                }
            }
            (Method::GET, "/v1/events") => {
                let rx = {
                    let session = self.session.lock().await;
                    session.subscribe_events()
                };
                sse_response(rx)
            }
            _ => json_error(StatusCode::NOT_FOUND, "not_found"),
        }
    }

    fn is_valid_host(&self, host: &str) -> bool {
        let expected_v4 = format!("127.0.0.1:{}", self.port);
        let expected_local = format!("localhost:{}", self.port);
        let expected_v6 = format!("[::1]:{}", self.port);
        host.eq_ignore_ascii_case(&expected_v4)
            || host.eq_ignore_ascii_case(&expected_local)
            || host.eq_ignore_ascii_case(&expected_v6)
    }

    fn is_authorized(&self, headers: &HeaderMap) -> bool {
        let Some(auth) = single_header(headers, header::AUTHORIZATION) else {
            return false;
        };
        let Some(token) = auth.strip_prefix("Bearer ") else {
            return false;
        };
        let expected = self.bearer_token.as_bytes();
        let supplied = token.as_bytes();
        supplied.len() == expected.len() && bool::from(supplied.ct_eq(expected))
    }
}

async fn serve_connection(stream: TcpStream, app: Arc<AppApiServer>) -> io::Result<()> {
    let is_sse = Arc::new(AtomicBool::new(false));
    let sse_notify = Arc::new(Notify::new());
    let is_sse_svc = Arc::clone(&is_sse);
    let sse_notify_svc = Arc::clone(&sse_notify);
    let service = service_fn(move |request| {
        let app = Arc::clone(&app);
        if request.method() == Method::GET && request.uri().path() == "/v1/events" {
            is_sse_svc.store(true, Ordering::Relaxed);
            sse_notify_svc.notify_one();
        }
        async move { Ok::<_, Infallible>(app.handle(request).await) }
    });
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .serve_connection(TokioIo::new(stream), service);
    let mut conn = std::pin::pin!(connection);
    let deadline = tokio::time::sleep(CONNECTION_TIMEOUT);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            res = &mut conn => {
                let _ = res;
                break;
            }
            () = &mut deadline, if !is_sse.load(Ordering::Relaxed) => {
                break;
            }
            () = sse_notify.notified(), if !is_sse.load(Ordering::Relaxed) => {}
        }
    }
    Ok(())
}

struct ChannelBody {
    rx: mpsc::Receiver<Bytes>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(bytes)) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

fn expected_chunk_count(total_bytes: u64) -> usize {
    if total_bytes == 0 {
        0
    } else {
        usize::try_from(total_bytes.div_ceil(CHUNK_UPLOAD_LIMIT as u64)).unwrap_or(usize::MAX)
    }
}

fn stream_binary_response(plaintext: Zeroizing<Vec<u8>>) -> Response<ApiBody> {
    let (tx, rx) = mpsc::channel::<Bytes>(4);
    tokio::spawn(async move {
        for chunk in plaintext.chunks(CHUNK_UPLOAD_LIMIT) {
            if tx.send(Bytes::copy_from_slice(chunk)).await.is_err() {
                break;
            }
        }
    });
    let mut resp = Response::new(ChannelBody { rx }.boxed());
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    resp
}

fn sse_response(mut events: broadcast::Receiver<AppEvent>) -> Response<ApiBody> {
    let (tx, rx) = mpsc::channel::<Bytes>(32);
    tokio::spawn(async move {
        let _ = tx.send(Bytes::from_static(b": connected\n\n")).await;
        let mut keepalive = tokio::time::interval(SSE_KEEPALIVE_INTERVAL);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        keepalive.tick().await;
        loop {
            tokio::select! {
                evt = events.recv() => {
                    match evt {
                        Ok(event) => {
                            if let Ok(line) = serde_json::to_string(&event) {
                                let frame = format!("data: {line}\n\n");
                                if tx.send(Bytes::from(frame)).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            let _ = tx
                                .send(Bytes::from_static(b"data: {\"type\":\"resyncRequired\"}\n\n"))
                                .await;
                            break;
                        }
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
                _ = keepalive.tick() => {
                    if tx.send(Bytes::from_static(b": keepalive\n\n")).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    let mut resp = Response::new(ChannelBody { rx }.boxed());
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store"),
    );
    resp
}

fn parse_zone(segment: &str) -> Option<Zone> {
    match segment {
        "public-town" => Some(Zone::PublicTown),
        "restricted-town" => Some(Zone::RestrictedTown),
        "castle" => Some(Zone::Castle),
        "keep" => Some(Zone::Keep),
        _ => None,
    }
}

fn single_header(headers: &HeaderMap, name: header::HeaderName) -> Option<&str> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    first.to_str().ok()
}

fn app_error_response(error: &AppError) -> Response<ApiBody> {
    match error {
        AppError::Denied(reason) => denial_response(*reason),
        AppError::Precondition(msg) => json_ok(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "precondition_required", "message": msg }),
        ),
        AppError::StalePreview(msg) => json_ok(
            StatusCode::CONFLICT,
            &json!({ "error": "stale_preview", "message": msg }),
        ),
        _ => json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    }
}

fn denial_response(reason: DenialReason) -> Response<ApiBody> {
    let status = match reason {
        DenialReason::RevocationFenceActive => StatusCode::CONFLICT,
        DenialReason::AuthorityUnreachable => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::FORBIDDEN,
    };
    json_ok(status, &json!({ "denial": reason }))
}

fn json_ok<T: Serialize>(status: StatusCode, payload: &T) -> Response<ApiBody> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = Response::new(Full::new(Bytes::from(body)).boxed());
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

fn json_error(status: StatusCode, code: &'static str) -> Response<ApiBody> {
    json_ok(status, &json!({ "error": code }))
}

fn finalize_response(mut resp: Response<ApiBody>, cors: Option<&str>) -> Response<ApiBody> {
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert_with(|| HeaderValue::from_static("no-store"));
    apply_cors(&mut resp, cors);
    resp
}

fn preflight_response() -> Response<ApiBody> {
    let mut resp = Response::new(Full::new(Bytes::new()).boxed());
    *resp.status_mut() = StatusCode::NO_CONTENT;
    resp.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PUT, OPTIONS"),
    );
    resp.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Authorization, Content-Type"),
    );
    resp
}

async fn parse_json_body<T: serde::de::DeserializeOwned>(
    body: Incoming,
    limit: usize,
) -> Result<T, ()> {
    let bytes = read_bounded_body(body, limit).await?;
    serde_json::from_slice(&bytes).map_err(|_| ())
}

async fn read_bounded_body(mut body: Incoming, limit: usize) -> Result<Zeroizing<Vec<u8>>, ()> {
    let mut out = Zeroizing::new(Vec::new());
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| ())?;
        if let Ok(chunk) = frame.into_data() {
            if out.len().saturating_add(chunk.len()) > limit {
                return Err(());
            }
            out.extend_from_slice(&chunk);
        }
    }
    Ok(out)
}

fn apply_cors(resp: &mut Response<ApiBody>, cors: Option<&str>) {
    if let Some(origin) = cors
        && let Ok(val) = HeaderValue::from_str(origin)
    {
        resp.headers_mut()
            .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, val);
        resp.headers_mut()
            .insert(header::VARY, HeaderValue::from_static("Origin"));
    }
}
