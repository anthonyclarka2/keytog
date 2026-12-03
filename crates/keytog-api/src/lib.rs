//! Loopback HTTP/JSON and SSE TCP boundary over [`keytog_app::AppSession`].
//!
//! Enforces:
//! - Loopback-only bind (`127.0.0.1` / `::1`) by default.
//! - Per-launch random 256-bit bearer token (constant-time verified, zeroized on drop).
//! - Strict `Host` and exact-match `Origin` checks (no wildcard CORS).
//! - Metadata-only SSE stream (`GET /v1/events`) for immediate open-view wipe.

use std::convert::Infallible;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::ops::Deref;
use std::pin::Pin;
use std::sync::Arc;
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
use keytog_core::container::ObjectId;
use serde::{Deserialize, Serialize};
use serde_json::json;
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, broadcast, mpsc};
use tokio::task::JoinSet;
use tokio::time::timeout;
use zeroize::Zeroizing;

const CONNECTION_LIMIT: usize = 64;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_REQUEST_BODY_BYTES: usize = 4096;
const MAX_CEREMONY_BODY_BYTES: usize = 16 * 1024;
const MAX_PUBLISH_BODY_BYTES: usize = 256 * 1024;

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
            (Method::POST, "/v1/publish") => {
                let Ok(req) = parse_json_body::<PublishRequest>(body, MAX_PUBLISH_BODY_BYTES).await
                else {
                    return json_error(StatusCode::BAD_REQUEST, "invalid_body");
                };
                let Ok(raw) = BASE64.decode(req.plaintext_base64.as_str().as_bytes()) else {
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
                        plaintext: RedactedBytes::new(raw),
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
    let service = service_fn(move |request| {
        let app = Arc::clone(&app);
        async move { Ok::<_, Infallible>(app.handle(request).await) }
    });
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .serve_connection(TokioIo::new(stream), service);
    let _ = timeout(CONNECTION_TIMEOUT, connection).await;
    Ok(())
}

struct SseBody {
    rx: mpsc::Receiver<Bytes>,
}

impl Body for SseBody {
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

fn sse_response(mut events: broadcast::Receiver<AppEvent>) -> Response<ApiBody> {
    let (tx, rx) = mpsc::channel::<Bytes>(32);
    tokio::spawn(async move {
        let _ = tx.send(Bytes::from_static(b": connected\n\n")).await;
        loop {
            match events.recv().await {
                Ok(event) => {
                    if let Ok(line) = serde_json::to_string(&event) {
                        let frame = format!("data: {line}\n\n");
                        if tx.send(Bytes::from(frame)).await.is_err() {
                            break;
                        }
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    });
    let mut resp = Response::new(SseBody { rx }.boxed());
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
        HeaderValue::from_static("GET, POST, OPTIONS"),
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

async fn read_bounded_body(mut body: Incoming, limit: usize) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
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
