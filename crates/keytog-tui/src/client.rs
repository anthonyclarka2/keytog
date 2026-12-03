//! Backend abstraction for [`crate::TuiApp`], supporting in-process
//! [`AppSession`] and loopback `keytog-api` HTTP/SSE.

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use data_encoding::{BASE64, HEXLOWER};
use keytog_app::commands::{
    ActivateRecoveryCommand, CancelRecoveryCommand, ConfirmRecoveryShareCommand,
    DrillRecoveryCommand, IssueRecoveryCommand, IssuedRecoveryView, PublishAudience,
    PublishItemCommand, PublishPreviewView, PublishResultView, RecoverQuorumCommand,
    RecoveryCeremonyView, RecoveryUnlockView, RedactedBytes, RedactedShare, RevocationPreviewView,
    RevocationScope, RevokeAccessCommand, RevokeResultView,
};
use keytog_app::{
    AccountMatrixView, AppError, AppEvent, AppSession, DenialReason, ItemDetailView, ZoneView,
};
use keytog_core::beta_access::Zone;
use keytog_core::container::ObjectId;
use reqwest::{StatusCode, Url};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex, broadcast};
use zeroize::Zeroizing;

/// Errors returned by a [`TuiBackend`] implementation.
#[must_use = "a TuiClientError does nothing unless returned or handled"]
#[derive(Debug, Error)]
pub enum TuiClientError {
    /// Structured access denial from the authority or session boundary.
    #[error("{}", .0.explanation())]
    Denied(DenialReason),
    /// Refused a non-loopback `--api-url`.
    #[error("non-loopback API URL refused: {0}")]
    NonLoopbackUrl(String),
    /// Invalid API URL syntax or scheme.
    #[error("invalid API URL: {0}")]
    InvalidUrl(String),
    /// HTTP transport or unexpected status failure.
    #[error("API request failed: {0}")]
    Http(String),
    /// Malformed JSON or base64 payload from the API.
    #[error("protocol error: {0}")]
    Protocol(String),
    /// Underlying application error.
    #[error("application error: {0}")]
    App(String),
}

/// Abstract backend for driving the TUI against either an in-process
/// [`AppSession`] or a loopback `keytog-api` server.
#[async_trait]
pub trait TuiBackend: Send + Sync {
    /// Fetches the account-level matrix view.
    ///
    /// # Errors
    ///
    /// Returns [`TuiClientError`] if the backend rejects or fails the query.
    async fn account_matrix(&self) -> Result<AccountMatrixView, TuiClientError>;

    /// Inspects a zone, returning storage location, allowed actions, denial, and items.
    ///
    /// # Errors
    ///
    /// Returns [`TuiClientError`] if the backend rejects or fails the query.
    async fn inspect_zone(&self, zone: Zone) -> Result<ZoneView, TuiClientError>;

    /// Opens and decrypts a protected item by object ID.
    ///
    /// # Errors
    ///
    /// Returns [`TuiClientError::Denied`] on access denial or [`TuiClientError`] on failure.
    async fn open_item(
        &self,
        object_id: ObjectId,
    ) -> Result<(ItemDetailView, Zeroizing<Vec<u8>>), TuiClientError>;

    /// Opens a Public Town entry by CID.
    ///
    /// # Errors
    ///
    /// Returns [`TuiClientError::Denied`] if unavailable or [`TuiClientError`] on failure.
    async fn open_public_town_item(
        &self,
        cid: &str,
    ) -> Result<(ItemDetailView, Zeroizing<Vec<u8>>), TuiClientError>;

    /// Selects the active account on this shared device.
    ///
    /// # Errors
    ///
    /// Returns [`TuiClientError::Denied`] if the account or device key is rejected.
    async fn select_account(&self, account: &str) -> Result<(), TuiClientError>;

    /// Clears and zeroizes the active session.
    ///
    /// # Errors
    ///
    /// Returns [`TuiClientError`] if the backend fails to clear the session.
    async fn clear_session(&self) -> Result<(), TuiClientError>;

    /// Re-validates the currently open item against current authority state.
    ///
    /// # Errors
    ///
    /// Returns [`TuiClientError::Denied`] if access was revoked or fenced.
    async fn check_freshness(&self) -> Result<(), TuiClientError>;

    /// Subscribes to metadata-only [`AppEvent`] notifications.
    ///
    /// # Errors
    ///
    /// Returns [`TuiClientError`] if the event stream cannot be established.
    async fn subscribe_events(&self) -> Result<broadcast::Receiver<AppEvent>, TuiClientError>;

    /// Previews audience, storage location, and warnings before publishing.
    ///
    /// # Errors
    ///
    /// Returns [`TuiClientError`] if the backend rejects or fails the preview.
    async fn preview_publish(
        &self,
        audience: &PublishAudience,
    ) -> Result<PublishPreviewView, TuiClientError>;

    /// Publishes an item after explicit preview acknowledgement.
    ///
    /// # Errors
    ///
    /// Returns [`TuiClientError::Denied`] on permission/fence denial or [`TuiClientError`] on failure.
    async fn publish_item(
        &self,
        audience: &PublishAudience,
        plaintext: &[u8],
        acknowledged_preview: bool,
        expected_binding: &keytog_app::commands::PreviewBinding,
    ) -> Result<PublishResultView, TuiClientError>;

    /// Previews D3 consequences for revoking an account's access.
    ///
    /// # Errors
    ///
    /// Returns [`TuiClientError`] if the backend rejects or fails the preview.
    async fn preview_revocation(
        &self,
        target_account: &str,
        scope: RevocationScope,
    ) -> Result<RevocationPreviewView, TuiClientError>;

    /// Executes a fenced revocation and live inventory rekey after acknowledgement.
    ///
    /// # Errors
    ///
    /// Returns [`TuiClientError::Denied`] on permission denial or [`TuiClientError`] on failure.
    async fn revoke_access(
        &self,
        target_account: &str,
        scope: RevocationScope,
        acknowledged_consequences: bool,
        expected_binding: &keytog_app::commands::PreviewBinding,
    ) -> Result<RevokeResultView, TuiClientError>;

    /// Fetches metadata-only status of the 3-of-5 recovery ceremony.
    ///
    /// # Errors
    ///
    /// Returns [`TuiClientError`] if the backend fails the query.
    async fn recovery_status(&self) -> Result<RecoveryCeremonyView, TuiClientError>;

    /// Stages a fresh 5-share replacement recovery generation.
    ///
    /// # Errors
    ///
    /// Returns [`TuiClientError::Denied`] on permission/fence denial or [`TuiClientError`] on failure.
    async fn issue_recovery(&self) -> Result<IssuedRecoveryView, TuiClientError>;

    /// Confirms one issued share against the pending replacement generation.
    ///
    /// # Errors
    ///
    /// Returns [`TuiClientError`] if the share is invalid or the backend rejects it.
    async fn confirm_recovery_share(
        &self,
        share: &RedactedShare,
    ) -> Result<RecoveryCeremonyView, TuiClientError>;

    /// Runs the 3-of-5 recovery drill against the pending replacement generation.
    ///
    /// # Errors
    ///
    /// Returns [`TuiClientError::Denied`] if shares are insufficient or invalid.
    async fn drill_recovery(
        &self,
        shares: &[RedactedShare],
    ) -> Result<RecoveryCeremonyView, TuiClientError>;

    /// Activates the confirmed and drilled replacement recovery generation.
    ///
    /// # Errors
    ///
    /// Returns [`TuiClientError`] if preconditions are unmet or authority denies it.
    async fn activate_recovery(&self) -> Result<RecoveryCeremonyView, TuiClientError>;

    /// Cancels the pending replacement recovery generation.
    ///
    /// # Errors
    ///
    /// Returns [`TuiClientError`] if cancellation fails.
    async fn cancel_recovery(&self) -> Result<RecoveryCeremonyView, TuiClientError>;

    /// Unlocks principal authority via a 3-of-5 recovery share quorum.
    ///
    /// # Errors
    ///
    /// Returns [`TuiClientError::Denied`] if quorum shares are insufficient or invalid.
    async fn recover_quorum(
        &self,
        shares: &[RedactedShare],
    ) -> Result<RecoveryUnlockView, TuiClientError>;
}

/// In-process [`TuiBackend`] wrapping `Arc<Mutex<AppSession>>`.
#[derive(Clone, Debug)]
pub struct InProcessBackend {
    session: Arc<Mutex<AppSession>>,
}

impl InProcessBackend {
    /// Creates an [`InProcessBackend`] from a shared [`AppSession`].
    #[must_use]
    pub fn new(session: Arc<Mutex<AppSession>>) -> Self {
        Self { session }
    }
}

#[async_trait]
impl TuiBackend for InProcessBackend {
    async fn account_matrix(&self) -> Result<AccountMatrixView, TuiClientError> {
        let session = self.session.lock().await;
        session.account_matrix().await.map_err(map_app_error)
    }

    async fn inspect_zone(&self, zone: Zone) -> Result<ZoneView, TuiClientError> {
        let session = self.session.lock().await;
        session.inspect_zone(zone).await.map_err(map_app_error)
    }

    async fn open_item(
        &self,
        object_id: ObjectId,
    ) -> Result<(ItemDetailView, Zeroizing<Vec<u8>>), TuiClientError> {
        let mut session = self.session.lock().await;
        session.open_item(object_id).await.map_err(map_app_error)
    }

    async fn open_public_town_item(
        &self,
        cid: &str,
    ) -> Result<(ItemDetailView, Zeroizing<Vec<u8>>), TuiClientError> {
        let mut session = self.session.lock().await;
        session
            .open_public_town_item(cid)
            .await
            .map_err(map_app_error)
    }

    async fn select_account(&self, account: &str) -> Result<(), TuiClientError> {
        let mut session = self.session.lock().await;
        session
            .select_registered_account(account)
            .await
            .map_err(map_app_error)
    }

    async fn clear_session(&self) -> Result<(), TuiClientError> {
        let mut session = self.session.lock().await;
        session.clear_session();
        Ok(())
    }

    async fn check_freshness(&self) -> Result<(), TuiClientError> {
        let mut session = self.session.lock().await;
        session
            .check_open_item_freshness()
            .await
            .map_err(map_app_error)
    }

    async fn subscribe_events(&self) -> Result<broadcast::Receiver<AppEvent>, TuiClientError> {
        let session = self.session.lock().await;
        Ok(session.subscribe_events())
    }

    async fn preview_publish(
        &self,
        audience: &PublishAudience,
    ) -> Result<PublishPreviewView, TuiClientError> {
        let session = self.session.lock().await;
        session
            .preview_publish(audience)
            .await
            .map_err(map_app_error)
    }

    async fn publish_item(
        &self,
        audience: &PublishAudience,
        plaintext: &[u8],
        acknowledged_preview: bool,
        expected_binding: &keytog_app::commands::PreviewBinding,
    ) -> Result<PublishResultView, TuiClientError> {
        let mut session = self.session.lock().await;
        session
            .execute(PublishItemCommand {
                audience: audience.clone(),
                plaintext: RedactedBytes::new(plaintext.to_vec()),
                acknowledged_preview,
                expected_binding: expected_binding.clone(),
            })
            .await
            .map_err(map_app_error)
    }

    async fn preview_revocation(
        &self,
        target_account: &str,
        scope: RevocationScope,
    ) -> Result<RevocationPreviewView, TuiClientError> {
        let session = self.session.lock().await;
        session
            .preview_revocation(target_account, scope)
            .await
            .map_err(map_app_error)
    }

    async fn revoke_access(
        &self,
        target_account: &str,
        scope: RevocationScope,
        acknowledged_consequences: bool,
        expected_binding: &keytog_app::commands::PreviewBinding,
    ) -> Result<RevokeResultView, TuiClientError> {
        let mut session = self.session.lock().await;
        session
            .execute(RevokeAccessCommand {
                target_account: target_account.to_owned(),
                scope,
                acknowledged_consequences,
                expected_binding: expected_binding.clone(),
            })
            .await
            .map_err(map_app_error)
    }

    async fn recovery_status(&self) -> Result<RecoveryCeremonyView, TuiClientError> {
        let session = self.session.lock().await;
        session.recovery_status().await.map_err(map_app_error)
    }

    async fn issue_recovery(&self) -> Result<IssuedRecoveryView, TuiClientError> {
        let mut session = self.session.lock().await;
        session
            .execute(IssueRecoveryCommand)
            .await
            .map_err(map_app_error)
    }

    async fn confirm_recovery_share(
        &self,
        share: &RedactedShare,
    ) -> Result<RecoveryCeremonyView, TuiClientError> {
        let mut session = self.session.lock().await;
        session
            .execute(ConfirmRecoveryShareCommand {
                share: share.clone(),
            })
            .await
            .map_err(map_app_error)
    }

    async fn drill_recovery(
        &self,
        shares: &[RedactedShare],
    ) -> Result<RecoveryCeremonyView, TuiClientError> {
        let mut session = self.session.lock().await;
        session
            .execute(DrillRecoveryCommand {
                shares: shares.to_vec(),
            })
            .await
            .map_err(map_app_error)
    }

    async fn activate_recovery(&self) -> Result<RecoveryCeremonyView, TuiClientError> {
        let mut session = self.session.lock().await;
        session
            .execute(ActivateRecoveryCommand)
            .await
            .map_err(map_app_error)
    }

    async fn cancel_recovery(&self) -> Result<RecoveryCeremonyView, TuiClientError> {
        let mut session = self.session.lock().await;
        session
            .execute(CancelRecoveryCommand)
            .await
            .map_err(map_app_error)
    }

    async fn recover_quorum(
        &self,
        shares: &[RedactedShare],
    ) -> Result<RecoveryUnlockView, TuiClientError> {
        let mut session = self.session.lock().await;
        session
            .execute(RecoverQuorumCommand {
                shares: shares.to_vec(),
            })
            .await
            .map_err(map_app_error)
    }
}

fn map_app_error(err: AppError) -> TuiClientError {
    match err {
        AppError::Denied(reason) => TuiClientError::Denied(reason),
        other => TuiClientError::App(other.to_string()),
    }
}

/// Loopback HTTP/JSON + SSE [`TuiBackend`] talking to `keytog-api`.
pub struct ApiBackend {
    base_url: String,
    token: Zeroizing<String>,
    client: reqwest::Client,
}

impl fmt::Debug for ApiBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiBackend")
            .field("base_url", &self.base_url)
            .field("token", &"[redacted]")
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DenialEnvelope {
    denial: Option<DenialReason>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PreconditionEnvelope {
    error: Option<String>,
    message: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FreshnessResponse {
    valid: bool,
    denial: Option<DenialReason>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApiItemPayload {
    detail: ItemDetailView,
    content_base64: Zeroizing<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SelectAccountBody<'a> {
    account: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PublishPreviewBody<'a> {
    audience: &'a PublishAudience,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PublishBody<'a> {
    audience: &'a PublishAudience,
    plaintext_base64: Zeroizing<String>,
    acknowledged_preview: bool,
    expected_binding: &'a keytog_app::commands::PreviewBinding,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RevokePreviewBody<'a> {
    target_account: &'a str,
    scope: RevocationScope,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RevokeBody<'a> {
    target_account: &'a str,
    scope: RevocationScope,
    acknowledged_consequences: bool,
    expected_binding: &'a keytog_app::commands::PreviewBinding,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmShareBody<'a> {
    share: &'a RedactedShare,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct QuorumSharesBody<'a> {
    shares: &'a [RedactedShare],
}

impl ApiBackend {
    /// Constructs an [`ApiBackend`] after verifying `api_url` targets loopback.
    ///
    /// # Errors
    ///
    /// Returns [`TuiClientError::InvalidUrl`] if `api_url` cannot be parsed or
    /// carries credentials/query/fragment, [`TuiClientError::NonLoopbackUrl`] if
    /// the host is not loopback, or [`TuiClientError::Http`] if the HTTP client
    /// fails to initialize.
    pub fn new(api_url: &str, token: Zeroizing<String>) -> Result<Self, TuiClientError> {
        let parsed = Url::parse(api_url).map_err(|e| TuiClientError::InvalidUrl(e.to_string()))?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err(TuiClientError::InvalidUrl(
                "API URL must use http or https".to_owned(),
            ));
        }
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(TuiClientError::InvalidUrl(
                "API URL must not contain credentials, query, or fragment".to_owned(),
            ));
        }
        if !is_loopback_url(&parsed) {
            return Err(TuiClientError::NonLoopbackUrl(api_url.to_owned()));
        }
        let base_url = parsed.as_str().trim_end_matches('/').to_owned();
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .map_err(|e| TuiClientError::Http(e.to_string()))?;
        Ok(Self {
            base_url,
            token,
            client,
        })
    }

    fn endpoint(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    fn decode_error_response(status: StatusCode, bytes: &[u8]) -> TuiClientError {
        if status == StatusCode::BAD_REQUEST
            && let Ok(env) = serde_json::from_slice::<PreconditionEnvelope>(bytes)
            && env.error.as_deref() == Some("precondition_required")
            && let Some(msg) = env.message
        {
            return TuiClientError::App(msg);
        }
        if let Ok(env) = serde_json::from_slice::<DenialEnvelope>(bytes)
            && let Some(reason) = env.denial
        {
            return TuiClientError::Denied(reason);
        }
        TuiClientError::Http(format!("HTTP {status}"))
    }

    async fn decode_json_response<T: for<'de> Deserialize<'de>>(
        response: reqwest::Response,
    ) -> Result<T, TuiClientError> {
        let status = response.status();
        let bytes = response
            .bytes()
            .await
            .map_err(|e| TuiClientError::Http(e.without_url().to_string()))?;
        if status.is_success() {
            return serde_json::from_slice(&bytes)
                .map_err(|e| TuiClientError::Protocol(e.to_string()));
        }
        Err(Self::decode_error_response(status, &bytes))
    }

    async fn get_json<T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
    ) -> Result<T, TuiClientError> {
        let resp = self
            .client
            .get(self.endpoint(path))
            .bearer_auth(&*self.token)
            .send()
            .await
            .map_err(|e| TuiClientError::Http(e.without_url().to_string()))?;
        Self::decode_json_response(resp).await
    }

    async fn post_json<B: Serialize + Sync, T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, TuiClientError> {
        let resp = self
            .client
            .post(self.endpoint(path))
            .bearer_auth(&*self.token)
            .json(body)
            .send()
            .await
            .map_err(|e| TuiClientError::Http(e.without_url().to_string()))?;
        Self::decode_json_response(resp).await
    }

    async fn post_empty<T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
    ) -> Result<T, TuiClientError> {
        let resp = self
            .client
            .post(self.endpoint(path))
            .bearer_auth(&*self.token)
            .send()
            .await
            .map_err(|e| TuiClientError::Http(e.without_url().to_string()))?;
        Self::decode_json_response(resp).await
    }

    async fn open_item_at_path(
        &self,
        path: &str,
    ) -> Result<(ItemDetailView, Zeroizing<Vec<u8>>), TuiClientError> {
        let resp = self
            .client
            .get(self.endpoint(path))
            .bearer_auth(&*self.token)
            .send()
            .await
            .map_err(|e| TuiClientError::Http(e.without_url().to_string()))?;
        let payload: ApiItemPayload = Self::decode_json_response(resp).await?;
        let decoded = BASE64
            .decode(payload.content_base64.as_bytes())
            .map_err(|e| TuiClientError::Protocol(format!("invalid base64 payload: {e}")))?;
        Ok((payload.detail, Zeroizing::new(decoded)))
    }
}

fn is_loopback_url(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let stripped = host.trim_start_matches('[').trim_end_matches(']');
    stripped
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

#[async_trait]
impl TuiBackend for ApiBackend {
    async fn account_matrix(&self) -> Result<AccountMatrixView, TuiClientError> {
        let resp = self
            .client
            .get(self.endpoint("/v1/matrix"))
            .bearer_auth(&*self.token)
            .send()
            .await
            .map_err(|e| TuiClientError::Http(e.without_url().to_string()))?;
        Self::decode_json_response(resp).await
    }

    async fn inspect_zone(&self, zone: Zone) -> Result<ZoneView, TuiClientError> {
        let slug = match zone {
            Zone::PublicTown => "public-town",
            Zone::RestrictedTown => "restricted-town",
            Zone::Castle => "castle",
            Zone::Keep => "keep",
        };
        let resp = self
            .client
            .get(self.endpoint(&format!("/v1/zones/{slug}")))
            .bearer_auth(&*self.token)
            .send()
            .await
            .map_err(|e| TuiClientError::Http(e.without_url().to_string()))?;
        Self::decode_json_response(resp).await
    }

    async fn open_item(
        &self,
        object_id: ObjectId,
    ) -> Result<(ItemDetailView, Zeroizing<Vec<u8>>), TuiClientError> {
        let hex = HEXLOWER.encode(object_id.as_bytes());
        self.open_item_at_path(&format!("/v1/items/{hex}")).await
    }

    async fn open_public_town_item(
        &self,
        cid: &str,
    ) -> Result<(ItemDetailView, Zeroizing<Vec<u8>>), TuiClientError> {
        if cid.is_empty()
            || cid.contains('/')
            || cid.contains('?')
            || cid.contains('#')
            || cid.chars().any(char::is_whitespace)
        {
            return Err(TuiClientError::Denied(
                DenialReason::ItemUnavailableOrDenied,
            ));
        }
        self.open_item_at_path(&format!("/v1/zones/public-town/items/{cid}"))
            .await
    }

    async fn select_account(&self, account: &str) -> Result<(), TuiClientError> {
        let resp = self
            .client
            .post(self.endpoint("/v1/session/select"))
            .bearer_auth(&*self.token)
            .json(&SelectAccountBody { account })
            .send()
            .await
            .map_err(|e| TuiClientError::Http(e.without_url().to_string()))?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| TuiClientError::Http(e.without_url().to_string()))?;
        if let Ok(env) = serde_json::from_slice::<DenialEnvelope>(&bytes)
            && let Some(reason) = env.denial
        {
            return Err(TuiClientError::Denied(reason));
        }
        Err(TuiClientError::Http(format!("HTTP {status}")))
    }

    async fn clear_session(&self) -> Result<(), TuiClientError> {
        let resp = self
            .client
            .post(self.endpoint("/v1/session/clear"))
            .bearer_auth(&*self.token)
            .send()
            .await
            .map_err(|e| TuiClientError::Http(e.without_url().to_string()))?;
        let status = resp.status();
        if status == StatusCode::NO_CONTENT || status.is_success() {
            return Ok(());
        }
        Err(TuiClientError::Http(format!("HTTP {status}")))
    }

    async fn check_freshness(&self) -> Result<(), TuiClientError> {
        let resp = self
            .client
            .post(self.endpoint("/v1/session/check"))
            .bearer_auth(&*self.token)
            .send()
            .await
            .map_err(|e| TuiClientError::Http(e.without_url().to_string()))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| TuiClientError::Http(e.without_url().to_string()))?;
        if let Ok(parsed) = serde_json::from_slice::<FreshnessResponse>(&bytes) {
            if parsed.valid && status.is_success() {
                return Ok(());
            }
            if let Some(reason) = parsed.denial {
                return Err(TuiClientError::Denied(reason));
            }
        }
        if let Ok(env) = serde_json::from_slice::<DenialEnvelope>(&bytes)
            && let Some(reason) = env.denial
        {
            return Err(TuiClientError::Denied(reason));
        }
        Err(TuiClientError::Http(format!("HTTP {status}")))
    }

    async fn subscribe_events(&self) -> Result<broadcast::Receiver<AppEvent>, TuiClientError> {
        let mut resp = self
            .client
            .get(self.endpoint("/v1/events"))
            .bearer_auth(&*self.token)
            .header(reqwest::header::ACCEPT, "text/event-stream")
            .send()
            .await
            .map_err(|e| TuiClientError::Http(e.without_url().to_string()))?;
        if !resp.status().is_success() {
            return Err(TuiClientError::Http(format!("HTTP {}", resp.status())));
        }
        let (tx, rx) = broadcast::channel(64);
        tokio::spawn(async move {
            let mut buffer = String::new();
            while let Ok(Some(chunk)) = resp.chunk().await {
                let text = String::from_utf8_lossy(&chunk);
                buffer.push_str(&text);
                while let Some(pos) = buffer.find('\n') {
                    let line = buffer[..pos].trim_end_matches('\r').to_owned();
                    buffer.drain(..=pos);
                    if let Some(raw_data) = line.strip_prefix("data:") {
                        let data = raw_data.strip_prefix(' ').unwrap_or(raw_data);
                        if let Ok(event) = serde_json::from_str::<AppEvent>(data) {
                            if tx.send(event).is_err() {
                                return;
                            }
                        } else if let Ok(val) = serde_json::from_str::<serde_json::Value>(data)
                            && val.get("type").and_then(serde_json::Value::as_str)
                                == Some("resyncRequired")
                        {
                            return;
                        }
                    }
                }
            }
        });
        Ok(rx)
    }

    async fn preview_publish(
        &self,
        audience: &PublishAudience,
    ) -> Result<PublishPreviewView, TuiClientError> {
        self.post_json("/v1/publish/preview", &PublishPreviewBody { audience })
            .await
    }

    async fn publish_item(
        &self,
        audience: &PublishAudience,
        plaintext: &[u8],
        acknowledged_preview: bool,
        expected_binding: &keytog_app::commands::PreviewBinding,
    ) -> Result<PublishResultView, TuiClientError> {
        let body = PublishBody {
            audience,
            plaintext_base64: Zeroizing::new(BASE64.encode(plaintext)),
            acknowledged_preview,
            expected_binding,
        };
        self.post_json("/v1/publish", &body).await
    }

    async fn preview_revocation(
        &self,
        target_account: &str,
        scope: RevocationScope,
    ) -> Result<RevocationPreviewView, TuiClientError> {
        self.post_json(
            "/v1/revoke/preview",
            &RevokePreviewBody {
                target_account,
                scope,
            },
        )
        .await
    }

    async fn revoke_access(
        &self,
        target_account: &str,
        scope: RevocationScope,
        acknowledged_consequences: bool,
        expected_binding: &keytog_app::commands::PreviewBinding,
    ) -> Result<RevokeResultView, TuiClientError> {
        self.post_json(
            "/v1/revoke",
            &RevokeBody {
                target_account,
                scope,
                acknowledged_consequences,
                expected_binding,
            },
        )
        .await
    }

    async fn recovery_status(&self) -> Result<RecoveryCeremonyView, TuiClientError> {
        self.get_json("/v1/recovery/status").await
    }

    async fn issue_recovery(&self) -> Result<IssuedRecoveryView, TuiClientError> {
        self.post_empty("/v1/recovery/issue").await
    }

    async fn confirm_recovery_share(
        &self,
        share: &RedactedShare,
    ) -> Result<RecoveryCeremonyView, TuiClientError> {
        self.post_json("/v1/recovery/confirm", &ConfirmShareBody { share })
            .await
    }

    async fn drill_recovery(
        &self,
        shares: &[RedactedShare],
    ) -> Result<RecoveryCeremonyView, TuiClientError> {
        self.post_json("/v1/recovery/drill", &QuorumSharesBody { shares })
            .await
    }

    async fn activate_recovery(&self) -> Result<RecoveryCeremonyView, TuiClientError> {
        self.post_empty("/v1/recovery/activate").await
    }

    async fn cancel_recovery(&self) -> Result<RecoveryCeremonyView, TuiClientError> {
        self.post_empty("/v1/recovery/cancel").await
    }

    async fn recover_quorum(
        &self,
        shares: &[RedactedShare],
    ) -> Result<RecoveryUnlockView, TuiClientError> {
        self.post_json("/v1/recovery/recover", &QuorumSharesBody { shares })
            .await
    }
}
