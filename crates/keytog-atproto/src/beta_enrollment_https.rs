//! HTTPS transport for browser device enrollment.
//!
//! This listener accepts enrollment requests and callbacks. It passes verified
//! candidates to a local approval consumer. Approval is not an HTTP operation.

use std::convert::Infallible;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use keytog_core::beta_enrollment::BetaDeviceEnrollment;
use reqwest::Url;
use serde_json::json;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::beta_access_store::AccessStore;
use crate::beta_enrollment_sessions::{CALLBACK_LIFETIME, EnrollmentSessions};
use crate::beta_identity::{EnrollmentOAuthRoute, EnrollmentResolver};
use crate::oauth::VerifiedDeviceEnrollment;
use crate::pds::validate_base_url;
use crate::storage::StorageError;

const BEGIN_PATH: &str = "/enrollment/begin";
const CALLBACK_PATH: &str = "/enrollment/callback";
const COOKIE_NAME: &str = "__Host-keytog-enrollment";
const BODY_LIMIT: usize = 16 * 1024;
const HEADER_LIMIT: usize = 16 * 1024;
const CONNECTION_LIMIT: usize = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(75);

type HttpResponse = Response<Full<Bytes>>;

/// The public enrollment routes of one owner-operated authority.
pub struct EnrollmentHttps {
    origin: String,
    host: String,
    callback: String,
    pds: String,
    issuer: String,
    client_id: String,
    resolver: EnrollmentResolver,
    authority: Arc<AccessStore>,
    sessions: EnrollmentSessions,
    approvals: mpsc::Sender<VerifiedDeviceEnrollment>,
}

impl EnrollmentHttps {
    /// Configures one HTTPS authority origin and operator-approved OAuth route.
    ///
    /// The local consumer receives verified enrollment candidates. It must
    /// obtain separate principal or delegated-principal approval before writing
    /// one to the vault policy.
    ///
    /// # Errors
    ///
    /// Rejects invalid origins or client identifiers.
    pub fn new(
        origin: &str,
        pds: &str,
        issuer: &str,
        client_id: &str,
        resolver: EnrollmentResolver,
        authority: Arc<AccessStore>,
        approvals: mpsc::Sender<VerifiedDeviceEnrollment>,
    ) -> Result<Self, StorageError> {
        validate_base_url(origin)?;
        validate_base_url(pds)?;
        validate_base_url(issuer)?;
        let origin = Url::parse(origin)
            .map_err(|_| StorageError::Config("invalid enrollment origin"))?
            .origin()
            .ascii_serialization();
        let host = origin
            .strip_prefix("https://")
            .ok_or(StorageError::Config("enrollment origin must use HTTPS"))?
            .to_owned();
        if client_id.is_empty() || client_id.len() > 1024 {
            return Err(StorageError::Config("invalid enrollment OAuth client ID"));
        }
        let callback = format!("{origin}{CALLBACK_PATH}");
        Ok(Self {
            origin,
            host,
            callback,
            pds: pds.to_owned(),
            issuer: issuer.to_owned(),
            client_id: client_id.to_owned(),
            resolver,
            authority,
            sessions: EnrollmentSessions::new(),
            approvals,
        })
    }

    /// Serves HTTP/1 over TLS on an already bound listener.
    ///
    /// Supply a TLS acceptor configured for the authority origin. Dropping the
    /// serving future shuts down connections. Dropping the authority
    /// discards pending callbacks.
    ///
    /// # Errors
    ///
    /// Returns a listener accept error.
    pub async fn serve(self: Arc<Self>, listener: TcpListener, tls: TlsAcceptor) -> io::Result<()> {
        let mut connections = JoinSet::new();
        loop {
            if connections.len() >= CONNECTION_LIMIT {
                let _ = connections.join_next().await;
                continue;
            }
            tokio::select! {
                result = listener.accept() => {
                    let (stream, _) = result?;
                    connections.spawn(Arc::clone(&self).serve_connection(stream, tls.clone()));
                }
                _ = connections.join_next(), if !connections.is_empty() => {}
            }
        }
    }

    async fn serve_connection(self: Arc<Self>, stream: TcpStream, tls: TlsAcceptor) {
        let Ok(Ok(stream)) = timeout(HANDSHAKE_TIMEOUT, tls.accept(stream)).await else {
            return;
        };
        let service =
            service_fn(|request| async { Ok::<_, Infallible>(self.handle(request).await) });
        let mut http = http1::Builder::new();
        http.timer(TokioTimer::new())
            .header_read_timeout(HANDSHAKE_TIMEOUT)
            .max_buf_size(HEADER_LIMIT)
            .keep_alive(false);
        let _ = timeout(
            CONNECTION_TIMEOUT,
            http.serve_connection(TokioIo::new(stream), service),
        )
        .await;
    }

    async fn handle(&self, request: Request<Incoming>) -> HttpResponse {
        if request.uri().scheme().is_some()
            || request.uri().authority().is_some()
            || single_header(request.headers(), header::HOST) != Some(self.host.as_str())
        {
            return error(StatusCode::BAD_REQUEST);
        }
        match (request.method(), request.uri().path()) {
            (&Method::GET, "/enrollment") => content_response(
                StatusCode::OK,
                Bytes::from_static(include_bytes!("enrollment/index.html")),
                "text/html; charset=utf-8",
            ),
            (&Method::GET, "/enrollment/client.js") => content_response(
                StatusCode::OK,
                Bytes::from_static(include_bytes!("enrollment/client.js")),
                "text/javascript; charset=utf-8",
            ),
            (&Method::POST, BEGIN_PATH) => self.begin(request).await,
            (&Method::GET, CALLBACK_PATH) => self.callback(request).await,
            _ => error(StatusCode::NOT_FOUND),
        }
    }

    async fn begin(&self, request: Request<Incoming>) -> HttpResponse {
        if single_header(request.headers(), header::ORIGIN) != Some(self.origin.as_str()) {
            return error(StatusCode::FORBIDDEN);
        }
        if request.uri().query().is_some()
            || single_header(request.headers(), header::CONTENT_TYPE) != Some("application/json")
        {
            return error(StatusCode::BAD_REQUEST);
        }
        let body = match Limited::new(request.into_body(), BODY_LIMIT)
            .collect()
            .await
        {
            Ok(body) => body.to_bytes(),
            Err(error) if error.is::<LengthLimitError>() => {
                return self::error(StatusCode::PAYLOAD_TOO_LARGE);
            }
            Err(_) => return error(StatusCode::BAD_REQUEST),
        };
        let Ok(enrollment) = serde_json::from_slice::<BetaDeviceEnrollment>(&body) else {
            return error(StatusCode::BAD_REQUEST);
        };
        if let Err(status) = self.check_revision(&enrollment).await {
            return error(status);
        }
        let route = EnrollmentOAuthRoute {
            pds: &self.pds,
            issuer: &self.issuer,
            client_id: &self.client_id,
            redirect_uri: &self.callback,
        };
        match self
            .sessions
            .begin(&self.resolver, &route, enrollment)
            .await
        {
            Ok(open) => with_cookie(
                response(
                    StatusCode::OK,
                    &json!({"authorizationUrl": open.authorization_url()}),
                ),
                open.handle(),
                CALLBACK_LIFETIME.as_secs(),
            ),
            Err(StorageError::ResourceLimit) => error(StatusCode::SERVICE_UNAVAILABLE),
            Err(StorageError::Http) => error(StatusCode::BAD_GATEWAY),
            Err(_) => error(StatusCode::UNAUTHORIZED),
        }
    }

    async fn callback(&self, request: Request<Incoming>) -> HttpResponse {
        let (Some(handle), Some(query)) =
            (enrollment_cookie(request.headers()), request.uri().query())
        else {
            return error(StatusCode::UNAUTHORIZED);
        };
        let Ok(slot) = self.approvals.try_reserve() else {
            return error(StatusCode::SERVICE_UNAVAILABLE);
        };
        let callback = zeroize::Zeroizing::new(format!("{}?{query}", self.callback));
        let response = match self.sessions.complete(handle, &callback).await {
            Ok(candidate) => match self.check_revision(candidate.request()).await {
                Ok(()) => {
                    slot.send(candidate);
                    response(StatusCode::ACCEPTED, &json!({"status": "awaitingApproval"}))
                }
                Err(status) => error(status),
            },
            Err(StorageError::Http) => error(StatusCode::BAD_GATEWAY),
            Err(_) => error(StatusCode::UNAUTHORIZED),
        };
        with_cookie(response, "", 0)
    }

    async fn check_revision(&self, request: &BetaDeviceEnrollment) -> Result<(), StatusCode> {
        if request.vault_id() != self.authority.vault_id() {
            return Err(StatusCode::CONFLICT);
        }
        let current = self
            .authority
            .current()
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if request.revision() != Ok(current.revision()) {
            return Err(StatusCode::CONFLICT);
        }
        Ok(())
    }
}

fn single_header(headers: &HeaderMap, name: header::HeaderName) -> Option<&str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

fn enrollment_cookie(headers: &HeaderMap) -> Option<&str> {
    let mut handle = None;
    for header in headers.get_all(header::COOKIE) {
        for cookie in header.to_str().ok()?.split(';') {
            if let Some(value) = cookie
                .trim()
                .strip_prefix(COOKIE_NAME)
                .and_then(|rest| rest.strip_prefix('='))
                && handle.replace(value).is_some()
            {
                return None;
            }
        }
    }
    handle
}

fn response(status: StatusCode, body: &serde_json::Value) -> HttpResponse {
    content_response(status, Bytes::from(body.to_string()), "application/json")
}

fn content_response(status: StatusCode, body: Bytes, media_type: &'static str) -> HttpResponse {
    let mut response = Response::new(Full::new(body));
    *response.status_mut() = status;
    for (name, value) in [
        (header::CONTENT_TYPE, media_type),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; script-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
        ),
        (header::CACHE_CONTROL, "no-store"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    ] {
        response
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    response
}

fn error(status: StatusCode) -> HttpResponse {
    response(status, &json!({"status": status.as_u16()}))
}

fn with_cookie(mut response: HttpResponse, value: &str, max_age: u64) -> HttpResponse {
    let cookie =
        format!("{COOKIE_NAME}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={max_age}");
    match HeaderValue::from_str(&cookie) {
        Ok(cookie) => {
            response.headers_mut().insert(header::SET_COOKIE, cookie);
            response
        }
        Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR),
    }
}
