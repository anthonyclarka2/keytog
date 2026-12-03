//! Authenticated HTTPS content transport for the owner-operated beta authority.
//!
//! Remote devices authenticate every request with a per-request P-256 device
//! signature (`X-Keytog-Auth`). The authority enforces freshness and revocation
//! fencing and proxies protected ciphertext chunks to/from the configured
//! [`StorageAdapter`].

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::io;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use data_encoding::{BASE64, BASE64URL_NOPAD, HEXLOWER};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use keytog_core::beta_access::{Permission, Zone};
use keytog_core::beta_item::{ItemAudience, ItemContext, ProtectedItem, ProtectedItemError};
use keytog_core::beta_transport::{CONTENT_REQUEST_MAX_SKEW_SECONDS, SignedContentRequest};
use keytog_core::castle::DevicePublicKey;
use keytog_core::container::{CHUNK_TOTAL_LEN, MAX_CHUNKS, ObjectId};
use keytog_core::keys::XWingPublicKey;
use keytog_core::town::vault_id_from_string;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use crate::beta_access_store::content::{
    ContentError, LocalDevice, ProtectedContent, can_read, can_read_ignoring_fence, zone,
};
use crate::beta_access_store::{AccessSnapshot, AccessStore};
use crate::pds::{PdsTimeouts, read_bounded, validate_base_url};
use crate::storage::{StorageAdapter, StorageError};
use crate::tls::CaTrust;

const AUTH_HEADER: &str = "x-keytog-auth";
const AUTH_HEADER_LIMIT: usize = 8 * 1024;
const BODY_LIMIT: usize = 2 * 1024 * 1024;
const CONNECTION_LIMIT: usize = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(75);
const NONCE_CACHE_LIMIT: usize = 4_096;
const NONCE_TTL_SECONDS: u64 = CONTENT_REQUEST_MAX_SKEW_SECONDS * 2;
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const UPLOAD_TTL_SECONDS: u64 = 300;
const MAX_STAGED_UPLOADS: usize = 16;
const MAX_STAGED_CHUNKS: usize = 256;

type HttpResponse = Response<Full<Bytes>>;

/// Current vault and actor view returned by `GET /v1/state`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteVaultState {
    /// Vault identifier.
    pub vault_id: String,
    /// Repository DID.
    pub repository_did: String,
    /// Current durable authority revision.
    pub revision: u64,
    /// Protected zones currently fenced by a pending revocation.
    pub fenced_zones: Vec<String>,
    /// Authenticated actor's capabilities.
    pub actor: RemoteActorView,
}

/// Authenticated actor capabilities in [`RemoteVaultState`].
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteActorView {
    /// Account DID.
    pub account: String,
    /// Device signing `did:key`.
    pub device: String,
    /// Whether the actor may read Restricted Town.
    pub can_read_restricted_town: bool,
    /// Whether the actor may write Restricted Town.
    pub can_write_restricted_town: bool,
    /// Whether the actor may read Castle.
    pub can_read_castle: bool,
    /// Whether the actor may write Castle.
    pub can_write_castle: bool,
    /// Whether the actor may read Keep.
    pub can_read_keep: bool,
    /// Whether the actor may write Keep.
    pub can_write_keep: bool,
    /// Whether the actor holds full principal administrative power.
    pub is_principal: bool,
}

/// Summary of one authorized protected item returned by `GET /v1/items`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteItemSummary {
    /// Lowercase hex 16-byte object ID.
    pub object_id: String,
    /// Current item revision.
    pub revision: u64,
    /// Item audience.
    pub audience: ItemAudience,
    /// Account DID that created the item.
    pub creator: String,
    /// Device `did:key` that signed the current revision.
    pub signer: String,
}

/// Receipt returned by `POST /v1/items`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemotePublishReceipt {
    /// Lowercase hex 16-byte object ID.
    pub object_id: String,
    /// Authority revision committed by the publish.
    pub revision: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct RecipientsRequest {
    audience: ItemAudience,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct RecipientsResponse {
    revision: u64,
    recipients: BTreeMap<String, String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct PublishRequest {
    expected_revision: u64,
    manifest: ProtectedItem,
    upload_id: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct DeliverManifestResponse {
    manifest: ProtectedItem,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ChunkUploadResponse {
    index: u32,
    sha256: String,
}

struct StagedChunk {
    sha256: [u8; 32],
    bytes: Vec<u8>,
}

struct StagedUpload {
    actor: String,
    device: String,
    expires_at: u64,
    chunks: BTreeMap<u32, StagedChunk>,
}

/// Owner-operated HTTPS content server authenticating remote devices with
/// per-request P-256 signatures and proxying ciphertext to a [`StorageAdapter`].
pub struct BetaContentHttps {
    host: String,
    authority: Arc<AccessStore>,
    replica: Arc<dyn StorageAdapter + Send + Sync>,
    seen_nonces: Mutex<BTreeMap<String, u64>>,
    staged_uploads: Mutex<BTreeMap<String, StagedUpload>>,
}

impl BetaContentHttps {
    /// Creates a content HTTPS handler for `origin`, `authority`, and `replica`.
    ///
    /// # Errors
    ///
    /// Rejects invalid origins or mismatched authority/replica bindings.
    pub fn new(
        origin: &str,
        authority: Arc<AccessStore>,
        replica: Arc<dyn StorageAdapter + Send + Sync>,
    ) -> Result<Self, ContentError> {
        validate_base_url(origin)?;
        let url = Url::parse(origin).map_err(|_| StorageError::Config("invalid origin"))?;
        let host = url
            .host_str()
            .ok_or(StorageError::Config("origin has no host"))?;
        let host = match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        if replica.vault_id() != Some(authority.vault_id())
            || replica.repository_did() != Some(authority.repository_did())
        {
            return Err(ContentError::Binding);
        }
        Ok(Self {
            host,
            authority,
            replica,
            seen_nonces: Mutex::new(BTreeMap::new()),
            staged_uploads: Mutex::new(BTreeMap::new()),
        })
    }

    /// Serves authenticated HTTPS content requests until `listener` errors.
    ///
    /// # Errors
    ///
    /// Propagates listener accept failures.
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        acceptor: TlsAcceptor,
    ) -> io::Result<()> {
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
            let acceptor = acceptor.clone();
            tasks.spawn(async move {
                let _ = serve_connection(stream, acceptor, app).await;
            });
        }
    }

    /// Handles one HTTP request (also usable in tests).
    pub async fn handle(&self, request: Request<Incoming>) -> HttpResponse {
        let Some(host) = header_host(request.headers()) else {
            return json_error(StatusCode::BAD_REQUEST, "invalid_host");
        };
        if !host.eq_ignore_ascii_case(&self.host) {
            return json_error(StatusCode::BAD_REQUEST, "invalid_host");
        }
        let method = request.method().clone();
        let path = request.uri().path().to_owned();
        if request.uri().query().is_some() {
            return json_error(StatusCode::BAD_REQUEST, "unexpected_query");
        }
        let Some(auth_text) = request
            .headers()
            .get(AUTH_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
        else {
            if request.headers().get(AUTH_HEADER).is_some() {
                return json_error(StatusCode::UNAUTHORIZED, "invalid_auth");
            }
            return json_error(StatusCode::UNAUTHORIZED, "missing_auth");
        };
        let body = match read_body(request.into_body()).await {
            Ok(body) => body,
            Err(status) => return json_error(status, "invalid_body"),
        };
        self.handle_parts(method, &path, &auth_text, &body).await
    }

    async fn handle_parts(
        &self,
        method: Method,
        path: &str,
        auth_text: &str,
        body: &[u8],
    ) -> HttpResponse {
        if !matches!(method, Method::GET | Method::POST | Method::PUT) {
            return json_error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
        }
        if auth_text.len() > AUTH_HEADER_LIMIT {
            return json_error(StatusCode::UNAUTHORIZED, "invalid_auth");
        }
        let Ok(auth_bytes) = BASE64URL_NOPAD.decode(auth_text.as_bytes()) else {
            return json_error(StatusCode::UNAUTHORIZED, "invalid_auth");
        };
        let Ok(signed_req) = serde_json::from_slice::<SignedContentRequest>(&auth_bytes) else {
            return json_error(StatusCode::UNAUTHORIZED, "invalid_auth");
        };

        let now = unix_now();
        let method_str = match method {
            Method::GET => "GET",
            Method::POST => "POST",
            Method::PUT => "PUT",
            _ => return json_error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed"),
        };
        if signed_req
            .verify(self.authority.vault_id(), method_str, path, body, now)
            .is_err()
        {
            return json_error(StatusCode::UNAUTHORIZED, "invalid_signature");
        }

        let Ok(snapshot) = self.authority.current().await else {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "authority_error");
        };
        let account = signed_req.account();
        let device = signed_req.signing_key();
        if !snapshot.policy().has_approved_device(account, device) {
            return json_error(StatusCode::FORBIDDEN, "device_not_authorized");
        }

        if !self.record_nonce(device, signed_req.nonce(), now).await {
            return json_error(StatusCode::UNAUTHORIZED, "replay_detected");
        }

        match (method, path) {
            (Method::GET, "/v1/state") => self.handle_state(&snapshot, account, device),
            (Method::GET, "/v1/items") => self.handle_list(&snapshot, account, device).await,
            (Method::POST, "/v1/recipients") => {
                self.handle_recipients(&snapshot, account, device, body)
            }
            (Method::PUT, p) if p.starts_with("/v1/uploads/") => {
                let rest = &p["/v1/uploads/".len()..];
                let Some((upload_id, index_str)) = rest.split_once("/chunks/") else {
                    return json_error(StatusCode::NOT_FOUND, "not_found");
                };
                self.handle_upload_chunk(account, device, upload_id, index_str, body, now)
                    .await
            }
            (Method::POST, "/v1/items") => self.handle_publish(account, device, body, now).await,
            (Method::GET, p) if p.starts_with("/v1/items/") => {
                let rest = &p["/v1/items/".len()..];
                if let Some((hex_id, index_str)) = rest.split_once("/chunks/") {
                    self.handle_deliver_chunk(&snapshot, account, device, hex_id, index_str)
                        .await
                } else {
                    self.handle_deliver_manifest(&snapshot, account, device, rest)
                        .await
                }
            }
            _ => json_error(StatusCode::NOT_FOUND, "not_found"),
        }
    }

    async fn record_nonce(&self, device: &str, nonce: &str, now: u64) -> bool {
        let mut cache = self.seen_nonces.lock().await;
        let cutoff = now.saturating_sub(NONCE_TTL_SECONDS);
        cache.retain(|_, ts| *ts >= cutoff);
        let key = format!("{device}:{nonce}");
        if cache.contains_key(&key) {
            return false;
        }
        if cache.len() >= NONCE_CACHE_LIMIT
            && let Some(oldest) = cache
                .iter()
                .min_by_key(|(k, ts)| (**ts, k.as_str()))
                .map(|(k, _)| k.clone())
        {
            cache.remove(&oldest);
        }
        cache.insert(key, now);
        true
    }

    fn handle_state(&self, snapshot: &AccessSnapshot, account: &str, device: &str) -> HttpResponse {
        let policy = snapshot.policy();
        let mut fenced_zones = Vec::new();
        if let Some(pending) = policy.pending_revocation() {
            if pending.fences(Zone::RestrictedTown) {
                fenced_zones.push("restrictedTown".to_owned());
            }
            if pending.fences(Zone::Castle) {
                fenced_zones.push("castle".to_owned());
            }
            if pending.fences(Zone::Keep) {
                fenced_zones.push("keep".to_owned());
            }
        }
        let state = RemoteVaultState {
            vault_id: self.authority.vault_id().to_owned(),
            repository_did: self.authority.repository_did().to_owned(),
            revision: snapshot.revision(),
            fenced_zones,
            actor: RemoteActorView {
                account: account.to_owned(),
                device: device.to_owned(),
                can_read_restricted_town: policy.allows(
                    account,
                    device,
                    Permission::Read(Zone::RestrictedTown),
                ),
                can_write_restricted_town: policy.allows(
                    account,
                    device,
                    Permission::Write(Zone::RestrictedTown),
                ),
                can_read_castle: policy.allows(account, device, Permission::Read(Zone::Castle)),
                can_write_castle: policy.allows(account, device, Permission::Write(Zone::Castle)),
                can_read_keep: policy.allows(account, device, Permission::Read(Zone::Keep)),
                can_write_keep: policy.allows(account, device, Permission::Write(Zone::Keep)),
                is_principal: policy.allows(account, device, Permission::Administer),
            },
        };
        json_ok(StatusCode::OK, &state)
    }

    async fn handle_list(
        &self,
        snapshot: &AccessSnapshot,
        account: &str,
        device: &str,
    ) -> HttpResponse {
        let Ok(content) = ProtectedContent::new(&self.authority, self.replica.as_ref()) else {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "binding_error");
        };
        let Ok(items) = content.list_stored_items().await else {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "storage_error");
        };
        let mut summaries = Vec::new();
        for item in items {
            let audience = item.manifest.context().audience();
            if !can_read(snapshot.policy(), account, device, audience)
                || !item.manifest.recipient_ids().any(|id| id == device)
            {
                continue;
            }
            let Ok((_, object, rev)) = item.manifest.context().identity() else {
                continue;
            };
            summaries.push(RemoteItemSummary {
                object_id: HEXLOWER.encode(object.as_bytes()),
                revision: rev,
                audience: audience.clone(),
                creator: item.creator,
                signer: item.manifest.signer().to_owned(),
            });
        }
        json_ok(StatusCode::OK, &summaries)
    }

    fn handle_recipients(
        &self,
        snapshot: &AccessSnapshot,
        account: &str,
        device: &str,
        body: &[u8],
    ) -> HttpResponse {
        let Ok(req) = serde_json::from_slice::<RecipientsRequest>(body) else {
            return json_error(StatusCode::BAD_REQUEST, "invalid_request");
        };
        let target_zone = zone(&req.audience);
        if snapshot
            .policy()
            .pending_revocation()
            .is_some_and(|pending| pending.fences(target_zone))
        {
            return json_error(StatusCode::CONFLICT, "revocation_fence_active");
        }
        if !snapshot
            .policy()
            .allows(account, device, Permission::Write(target_zone))
        {
            return json_error(StatusCode::FORBIDDEN, "permission_denied");
        }
        let Ok(recipients) = snapshot.protected_device_recipients(&req.audience) else {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "authority_error");
        };
        let encoded: BTreeMap<String, String> = recipients
            .into_iter()
            .map(|(id, key)| (id, BASE64.encode(&key.to_bytes())))
            .collect();
        json_ok(
            StatusCode::OK,
            &RecipientsResponse {
                revision: snapshot.revision(),
                recipients: encoded,
            },
        )
    }

    async fn authorize_delivery(
        &self,
        snapshot: &AccessSnapshot,
        account: &str,
        device: &str,
        hex_id: &str,
    ) -> Result<
        (
            ProtectedContent<'_>,
            crate::beta_access_store::content::StoredItem,
        ),
        (StatusCode, &'static str),
    > {
        let Ok(raw_id) = HEXLOWER.decode(hex_id.as_bytes()) else {
            return Err((StatusCode::FORBIDDEN, "item_unavailable_or_denied"));
        };
        let Ok(id_bytes): Result<[u8; 16], _> = raw_id.try_into() else {
            return Err((StatusCode::FORBIDDEN, "item_unavailable_or_denied"));
        };
        let object = ObjectId::new(id_bytes);
        let Ok(content) = ProtectedContent::new(&self.authority, self.replica.as_ref()) else {
            return Err((StatusCode::INTERNAL_SERVER_ERROR, "binding_error"));
        };
        let Ok(Some(record)) = content.load(object).await else {
            return Err((StatusCode::FORBIDDEN, "item_unavailable_or_denied"));
        };
        let audience = record.manifest.context().audience();
        if !can_read_ignoring_fence(snapshot.policy(), account, device, audience)
            || !record.manifest.recipient_ids().any(|id| id == device)
        {
            return Err((StatusCode::FORBIDDEN, "item_unavailable_or_denied"));
        }
        if snapshot
            .policy()
            .pending_revocation()
            .is_some_and(|pending| pending.fences(zone(audience)))
        {
            return Err((StatusCode::CONFLICT, "revocation_fence_active"));
        }
        Ok((content, record))
    }

    async fn handle_deliver_manifest(
        &self,
        snapshot: &AccessSnapshot,
        account: &str,
        device: &str,
        hex_id: &str,
    ) -> HttpResponse {
        let (_, record) = match self
            .authorize_delivery(snapshot, account, device, hex_id)
            .await
        {
            Ok(ok) => ok,
            Err((status, code)) => return json_error(status, code),
        };
        json_ok(
            StatusCode::OK,
            &DeliverManifestResponse {
                manifest: record.manifest,
            },
        )
    }

    async fn handle_deliver_chunk(
        &self,
        snapshot: &AccessSnapshot,
        account: &str,
        device: &str,
        hex_id: &str,
        index_str: &str,
    ) -> HttpResponse {
        let (content, record) = match self
            .authorize_delivery(snapshot, account, device, hex_id)
            .await
        {
            Ok(ok) => ok,
            Err((status, code)) => return json_error(status, code),
        };
        let Ok(index) = index_str.parse::<usize>() else {
            return json_error(StatusCode::BAD_REQUEST, "invalid_chunk_index");
        };
        if index >= MAX_CHUNKS as usize || index >= record.manifest.chunk_count() {
            return json_error(StatusCode::NOT_FOUND, "chunk_not_found");
        }
        let Ok(chunk) = content.read_chunk(&record, index).await else {
            return json_error(StatusCode::BAD_GATEWAY, "replica_read_failed");
        };
        let mut response = Response::new(Full::new(Bytes::from(chunk)));
        *response.status_mut() = StatusCode::OK;
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        apply_security_headers(&mut response);
        response
    }

    async fn handle_upload_chunk(
        &self,
        account: &str,
        device: &str,
        upload_id: &str,
        index_str: &str,
        body: &[u8],
        now: u64,
    ) -> HttpResponse {
        if !valid_upload_id(upload_id) {
            return json_error(StatusCode::BAD_REQUEST, "invalid_upload_id");
        }
        let Ok(index) = index_str.parse::<u32>() else {
            return json_error(StatusCode::BAD_REQUEST, "invalid_chunk_index");
        };
        if index >= MAX_CHUNKS {
            return json_error(StatusCode::BAD_REQUEST, "chunk_index_out_of_range");
        }
        if body.len() != CHUNK_TOTAL_LEN {
            return json_error(StatusCode::BAD_REQUEST, "invalid_chunk_length");
        }
        let digest: [u8; 32] = Sha256::digest(body).into();
        let digest_hex = HEXLOWER.encode(&digest);

        let mut uploads = self.staged_uploads.lock().await;
        uploads.retain(|_, upload| upload.expires_at >= now);

        let total_chunks: usize = uploads.values().map(|u| u.chunks.len()).sum();
        if let Some(existing) = uploads.get_mut(upload_id) {
            if existing.actor != account || existing.device != device {
                return json_error(StatusCode::FORBIDDEN, "upload_owner_mismatch");
            }
            if !existing.chunks.contains_key(&index) && total_chunks >= MAX_STAGED_CHUNKS {
                return json_error(StatusCode::SERVICE_UNAVAILABLE, "upload_capacity_exceeded");
            }
            existing.expires_at = now.saturating_add(UPLOAD_TTL_SECONDS);
            existing.chunks.insert(
                index,
                StagedChunk {
                    sha256: digest,
                    bytes: body.to_vec(),
                },
            );
        } else {
            if uploads.len() >= MAX_STAGED_UPLOADS || total_chunks >= MAX_STAGED_CHUNKS {
                return json_error(StatusCode::SERVICE_UNAVAILABLE, "upload_capacity_exceeded");
            }
            let mut chunks = BTreeMap::new();
            chunks.insert(
                index,
                StagedChunk {
                    sha256: digest,
                    bytes: body.to_vec(),
                },
            );
            uploads.insert(
                upload_id.to_owned(),
                StagedUpload {
                    actor: account.to_owned(),
                    device: device.to_owned(),
                    expires_at: now.saturating_add(UPLOAD_TTL_SECONDS),
                    chunks,
                },
            );
        }
        json_ok(
            StatusCode::OK,
            &ChunkUploadResponse {
                index,
                sha256: digest_hex,
            },
        )
    }

    async fn handle_publish(
        &self,
        account: &str,
        device: &str,
        body: &[u8],
        now: u64,
    ) -> HttpResponse {
        let Ok(req) = serde_json::from_slice::<PublishRequest>(body) else {
            return json_error(StatusCode::BAD_REQUEST, "invalid_request");
        };
        if !valid_upload_id(&req.upload_id) {
            return json_error(StatusCode::BAD_REQUEST, "invalid_upload_id");
        }
        let staged = {
            let mut uploads = self.staged_uploads.lock().await;
            uploads.retain(|_, upload| upload.expires_at >= now);
            uploads.remove(&req.upload_id)
        };
        let Some(mut upload) = staged else {
            return json_error(StatusCode::BAD_REQUEST, "missing_staged_upload");
        };
        if upload.actor != account || upload.device != device {
            return json_error(StatusCode::FORBIDDEN, "upload_owner_mismatch");
        }
        let expected_count = req.manifest.chunk_count();
        if expected_count == 0
            || expected_count > MAX_CHUNKS as usize
            || upload.chunks.len() != expected_count
        {
            return json_error(StatusCode::BAD_REQUEST, "incomplete_staged_upload");
        }
        let mut chunks = Vec::with_capacity(expected_count);
        for idx in 0..expected_count {
            let Ok(idx_u32) = u32::try_from(idx) else {
                return json_error(StatusCode::BAD_REQUEST, "invalid_chunk_index");
            };
            let Some(chunk) = upload.chunks.remove(&idx_u32) else {
                return json_error(StatusCode::BAD_REQUEST, "incomplete_staged_upload");
            };
            let Some(expected_hash) = req.manifest.chunk_hash(idx) else {
                return json_error(StatusCode::BAD_REQUEST, "invalid_manifest_or_binding");
            };
            if chunk.bytes.len() != CHUNK_TOTAL_LEN || chunk.sha256.as_slice() != expected_hash {
                return json_error(StatusCode::BAD_REQUEST, "chunk_digest_mismatch");
            }
            chunks.push(chunk.bytes);
        }
        let Ok(content) = ProtectedContent::new(&self.authority, self.replica.as_ref()) else {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "binding_error");
        };
        match content
            .publish_verified(
                req.expected_revision,
                account,
                device,
                &req.manifest,
                &chunks,
            )
            .await
        {
            Ok(revision) => {
                let Ok((_, object, _)) = req.manifest.context().identity() else {
                    return json_error(StatusCode::INTERNAL_SERVER_ERROR, "binding_error");
                };
                json_ok(
                    StatusCode::CREATED,
                    &RemotePublishReceipt {
                        object_id: HEXLOWER.encode(object.as_bytes()),
                        revision,
                    },
                )
            }
            Err(ContentError::Conflict) => json_error(StatusCode::CONFLICT, "conflict_or_fenced"),
            Err(ContentError::Denied) => json_error(StatusCode::FORBIDDEN, "permission_denied"),
            Err(ContentError::Binding | ContentError::Crypto(_)) => {
                json_error(StatusCode::BAD_REQUEST, "invalid_manifest_or_binding")
            }
            Err(_) => json_error(StatusCode::BAD_GATEWAY, "publish_failed"),
        }
    }
}

/// Remote HTTPS client for an owner-operated [`BetaContentHttps`] authority.
pub struct RemoteBetaClient {
    origin: String,
    vault_id: String,
    http: reqwest::Client,
}

impl RemoteBetaClient {
    /// Connects a client to `origin` for `vault_id`.
    ///
    /// # Errors
    ///
    /// Rejects non-HTTPS or malformed origins (except loopback when `ca_trust`
    /// is provided in tests).
    pub fn new(
        origin: &str,
        vault_id: &str,
        timeouts: PdsTimeouts,
        ca_trust: Option<&CaTrust>,
    ) -> Result<Self, ContentError> {
        let url = Url::parse(origin).map_err(|_| StorageError::Config("invalid origin"))?;
        if url.scheme() != "https" {
            return Err(StorageError::Config("HTTPS is required").into());
        }
        let builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(timeouts.connect())
            .timeout(timeouts.request());
        let builder = match ca_trust {
            Some(trust) => trust.apply(builder),
            None => builder,
        };
        let http = builder.build().map_err(|_| StorageError::Http)?;
        Ok(Self {
            origin: origin.trim_end_matches('/').to_owned(),
            vault_id: vault_id.to_owned(),
            http,
        })
    }

    /// Fetches the current vault state and actor permissions from the authority.
    ///
    /// # Errors
    ///
    /// Returns [`ContentError::Denied`] on 403, [`ContentError::Conflict`] on
    /// 409, or [`ContentError::Storage`] on transport/auth failure.
    pub async fn fetch_state(
        &self,
        device: &LocalDevice<'_>,
    ) -> Result<RemoteVaultState, ContentError> {
        let bytes = self.send_signed("GET", "/v1/state", &[], device).await?;
        serde_json::from_slice(&bytes)
            .map_err(|_| ContentError::Storage(StorageError::InvalidRecord))
    }

    /// Lists authorized protected items visible to `device`.
    ///
    /// # Errors
    ///
    /// Propagates denial or transport errors.
    pub async fn list_items(
        &self,
        device: &LocalDevice<'_>,
    ) -> Result<Vec<RemoteItemSummary>, ContentError> {
        let bytes = self.send_signed("GET", "/v1/items", &[], device).await?;
        serde_json::from_slice(&bytes)
            .map_err(|_| ContentError::Storage(StorageError::InvalidRecord))
    }

    /// Reads, verifies, and locally decrypts one protected item.
    ///
    /// # Errors
    ///
    /// Returns [`ContentError::Denied`] for unauthorized/unavailable items,
    /// [`ContentError::Conflict`] when fenced, or crypto/storage errors.
    pub async fn read_item(
        &self,
        device: &LocalDevice<'_>,
        object: ObjectId,
    ) -> Result<Zeroizing<Vec<u8>>, ContentError> {
        let hex_id = HEXLOWER.encode(object.as_bytes());
        let path = format!("/v1/items/{hex_id}");
        let bytes = self.send_signed("GET", &path, &[], device).await?;
        let delivered: DeliverManifestResponse = serde_json::from_slice(&bytes)
            .map_err(|_| ContentError::Storage(StorageError::InvalidRecord))?;
        let signer = DevicePublicKey::from_did_key(delivered.manifest.signer())
            .map_err(|_| ContentError::Binding)?;
        let ctx = delivered.manifest.context();
        if ctx.vault_id() != self.vault_id {
            return Err(ContentError::Binding);
        }
        let (_, delivered_obj, _) = ctx.identity()?;
        if delivered_obj != object {
            return Err(ContentError::Binding);
        }
        let chunk_count = delivered.manifest.chunk_count();
        if chunk_count == 0 || chunk_count > MAX_CHUNKS as usize {
            return Err(ContentError::Crypto(ProtectedItemError::Ciphertext));
        }
        let mut chunks = Vec::with_capacity(chunk_count);
        for idx in 0..chunk_count {
            let chunk_path = format!("/v1/items/{hex_id}/chunks/{idx}");
            let chunk = self.send_signed("GET", &chunk_path, &[], device).await?;
            let expected_hash = delivered
                .manifest
                .chunk_hash(idx)
                .ok_or(ContentError::Crypto(ProtectedItemError::Ciphertext))?;
            if chunk.len() != CHUNK_TOTAL_LEN || Sha256::digest(&chunk).as_slice() != expected_hash
            {
                return Err(ContentError::Crypto(ProtectedItemError::Ciphertext));
            }
            chunks.push(chunk);
        }
        Ok(delivered.manifest.open(
            ctx,
            &signer,
            &device.signer.did_key(),
            &device.wrapping.private_key(),
            &chunks,
        )?)
    }

    /// Seals plaintext locally for the authority's current authorized recipient
    /// set and publishes it over HTTPS.
    ///
    /// # Errors
    ///
    /// Propagates denial, conflict/fence, crypto, or transport errors.
    pub async fn publish_item(
        &self,
        device: &LocalDevice<'_>,
        object: ObjectId,
        revision: u64,
        audience: ItemAudience,
        plaintext: &[u8],
    ) -> Result<RemotePublishReceipt, ContentError> {
        let rec_body = serde_json::to_vec(&RecipientsRequest {
            audience: audience.clone(),
        })
        .map_err(StorageError::from)?;
        let rec_bytes = self
            .send_signed("POST", "/v1/recipients", &rec_body, device)
            .await?;
        let rec_resp: RecipientsResponse = serde_json::from_slice(&rec_bytes)
            .map_err(|_| ContentError::Storage(StorageError::InvalidRecord))?;

        let mut recipients = BTreeMap::new();
        for (id, b64) in rec_resp.recipients {
            let raw = BASE64
                .decode(b64.as_bytes())
                .map_err(|_| ContentError::Binding)?;
            let key =
                XWingPublicKey::try_from(raw.as_slice()).map_err(|_| ContentError::Binding)?;
            recipients.insert(id, key);
        }

        let vault_id = vault_id_from_string(&self.vault_id).map_err(|_| ContentError::Binding)?;
        let ctx = ItemContext::new(vault_id, object, revision, audience)?;
        let (manifest, sealed) = ProtectedItem::seal(&ctx, plaintext, device.signer, &recipients)?;
        let mut upload_bytes = [0u8; 16];
        getrandom::fill(&mut upload_bytes).map_err(|_| ContentError::Binding)?;
        let upload_id = HEXLOWER.encode(&upload_bytes);

        for (idx, chunk) in sealed.chunks().iter().enumerate() {
            let chunk_path = format!("/v1/uploads/{upload_id}/chunks/{idx}");
            let _ = self
                .send_signed_with_content_type(
                    "PUT",
                    &chunk_path,
                    chunk,
                    "application/octet-stream",
                    device,
                )
                .await?;
        }
        let pub_body = serde_json::to_vec(&PublishRequest {
            expected_revision: rec_resp.revision,
            manifest,
            upload_id,
        })
        .map_err(StorageError::from)?;
        let resp_bytes = self
            .send_signed("POST", "/v1/items", &pub_body, device)
            .await?;
        serde_json::from_slice(&resp_bytes)
            .map_err(|_| ContentError::Storage(StorageError::InvalidRecord))
    }

    async fn send_signed(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        device: &LocalDevice<'_>,
    ) -> Result<Vec<u8>, ContentError> {
        self.send_signed_with_content_type(method, path, body, "application/json", device)
            .await
    }

    async fn send_signed_with_content_type(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        content_type: &str,
        device: &LocalDevice<'_>,
    ) -> Result<Vec<u8>, ContentError> {
        let signed = SignedContentRequest::sign(
            &self.vault_id,
            device.account,
            method,
            path,
            body,
            unix_now(),
            device.signer,
        )
        .map_err(|_| ContentError::Binding)?;
        let auth_json = serde_json::to_vec(&signed).map_err(StorageError::from)?;
        let auth_header = BASE64URL_NOPAD.encode(&auth_json);
        let url = format!("{}{}", self.origin, path);
        let req = match method {
            "GET" => self.http.get(url),
            "POST" => self
                .http
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, content_type)
                .body(body.to_vec()),
            "PUT" => self
                .http
                .put(url)
                .header(reqwest::header::CONTENT_TYPE, content_type)
                .body(body.to_vec()),
            _ => return Err(ContentError::Binding),
        };
        let response = req
            .header(AUTH_HEADER, auth_header)
            .send()
            .await
            .map_err(|_| StorageError::Http)?;
        let status = response.status();
        let bytes = read_bounded(response, MAX_RESPONSE_BYTES).await?;
        match status {
            reqwest::StatusCode::OK | reqwest::StatusCode::CREATED => Ok(bytes),
            reqwest::StatusCode::FORBIDDEN => Err(ContentError::Denied),
            reqwest::StatusCode::CONFLICT => Err(ContentError::Conflict),
            reqwest::StatusCode::UNAUTHORIZED => Err(ContentError::Denied),
            _ => Err(ContentError::Storage(StorageError::Http)),
        }
    }
}

async fn serve_connection(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    app: Arc<BetaContentHttps>,
) -> io::Result<()> {
    let tls = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tls handshake timed out"))??;
    let service = service_fn(move |request| {
        let app = Arc::clone(&app);
        async move { Ok::<_, Infallible>(app.handle(request).await) }
    });
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .serve_connection(TokioIo::new(tls), service);
    let _ = timeout(CONNECTION_TIMEOUT, connection).await;
    Ok(())
}

async fn read_body(body: Incoming) -> Result<Vec<u8>, StatusCode> {
    let limited = Limited::new(body, BODY_LIMIT);
    match limited.collect().await {
        Ok(collected) => Ok(collected.to_bytes().to_vec()),
        Err(error) if error.downcast_ref::<LengthLimitError>().is_some() => {
            Err(StatusCode::PAYLOAD_TOO_LARGE)
        }
        Err(_) => Err(StatusCode::BAD_REQUEST),
    }
}

fn header_host(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(header::HOST).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    first.to_str().ok()
}

fn apply_security_headers(response: &mut HttpResponse) {
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

fn json_ok<T: Serialize>(status: StatusCode, payload: &T) -> HttpResponse {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    apply_security_headers(&mut response);
    response
}

fn json_error(status: StatusCode, code: &'static str) -> HttpResponse {
    let body = json!({ "error": code }).to_string();
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    apply_security_headers(&mut response);
    response
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1, |duration| duration.as_secs().max(1))
}

fn valid_upload_id(upload_id: &str) -> bool {
    !upload_id.is_empty()
        && upload_id.len() <= 64
        && upload_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemoryAdapter;
    use keytog_core::castle::DeviceSigningKey;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    const OWNER_DID: &str = "did:plc:owneraaaaaaaaaaaaaaaaaaa";
    const OUTSIDER_DID: &str = "did:plc:outsideraaaaaaaaaaaaaaaa";
    const VAULT_ID: &str = "11111111111111111111111111111111";
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!(
                "keytog-bch-unit-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            )))
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn unauthenticated_requests_do_not_insert_into_nonce_cache() {
        let dir = TestDir::new();
        let owner_signer = DeviceSigningKey::from_seed(&[0x11; 32]).expect("owner");
        let authority = Arc::new(
            AccessStore::initialize(&dir.0, OWNER_DID, VAULT_ID, &owner_signer.did_key())
                .await
                .expect("init"),
        );
        let replica = Arc::new(
            MemoryAdapter::new(OWNER_DID)
                .expect("mem")
                .with_vault_id(VAULT_ID)
                .expect("vault"),
        );
        let server =
            BetaContentHttps::new("https://127.0.0.1:8443", authority, replica).expect("server");

        // Unapproved device with valid signature must NOT insert into seen_nonces.
        let outsider_signer = DeviceSigningKey::from_seed(&[0x31; 32]).expect("outsider");
        let now = unix_now();
        let signed = SignedContentRequest::sign(
            VAULT_ID,
            OUTSIDER_DID,
            "GET",
            "/v1/state",
            b"",
            now,
            &outsider_signer,
        )
        .expect("sign");
        let auth_header = BASE64URL_NOPAD.encode(&serde_json::to_vec(&signed).expect("json"));

        let resp = server
            .handle_parts(Method::GET, "/v1/state", &auth_header, b"")
            .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(
            server.seen_nonces.lock().await.is_empty(),
            "unapproved device must not pollute seen_nonces"
        );
    }

    #[tokio::test]
    async fn nonce_cache_evicts_oldest_timestamp_not_lexicographic_key() {
        let dir = TestDir::new();
        let owner_signer = DeviceSigningKey::from_seed(&[0x11; 32]).expect("owner");
        let authority = Arc::new(
            AccessStore::initialize(&dir.0, OWNER_DID, VAULT_ID, &owner_signer.did_key())
                .await
                .expect("init"),
        );
        let replica = Arc::new(
            MemoryAdapter::new(OWNER_DID)
                .expect("mem")
                .with_vault_id(VAULT_ID)
                .expect("vault"),
        );
        let server =
            BetaContentHttps::new("https://127.0.0.1:8443", authority, replica).expect("server");

        let base_ts = 1_000_000u64;
        // Fill cache to NONCE_CACHE_LIMIT:
        // "aaa:newest" has a NEWER timestamp than "zzz:oldest".
        assert!(server.record_nonce("aaa", "newest", base_ts + 50).await);
        assert!(server.record_nonce("zzz", "oldest", base_ts + 10).await);
        for i in 2..NONCE_CACHE_LIMIT {
            assert!(
                server
                    .record_nonce("mmm", &format!("n{i:04}"), base_ts + 30)
                    .await
            );
        }
        assert_eq!(server.seen_nonces.lock().await.len(), NONCE_CACHE_LIMIT);

        // Inserting one more within TTL must evict "zzz:oldest" (ts = base_ts + 10),
        // NOT "aaa:newest" (ts = base_ts + 50).
        assert!(server.record_nonce("mmm", "overflow", base_ts + 51).await);
        let cache = server.seen_nonces.lock().await;
        assert!(cache.contains_key("aaa:newest"));
        assert!(!cache.contains_key("zzz:oldest"));
    }
}
