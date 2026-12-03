//! Shared application boundary for `keytog-cli`, `keytog-tui`, and `keytog-api`.
//!
//! `AppSession` enforces single-active-session isolation, zeroizes decrypted
//! plaintext and keys on account switch or mid-session revocation, reuses
//! `TownRepository` for Public Town, and emits two-tier anti-oracle
//! [`DenialReason`] values.

pub mod commands;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use data_encoding::HEXLOWER;
use keytog_atproto::beta_access_store::content::{ContentError, LocalDevice, ProtectedContent};
use keytog_atproto::beta_access_store::{AccessSnapshot, AccessStore, AccessStoreError};
use keytog_atproto::beta_restore::ensure_not_alpha_vault;
use keytog_atproto::storage::{StorageAdapter, StorageError};
use keytog_core::beta_access::{Admission, Permission, Zone};
use keytog_core::beta_item::ItemAudience;
use keytog_core::castle::{DeviceSigningKey, DeviceWrapKey};
use keytog_core::container::ObjectId;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::broadcast;
use zeroize::Zeroizing;

const OFFLINE_BANNER: &str = "Authority unreachable — public Town only";
const PUBLIC_TOWN_ENTRIES: &str = "dev.keytog.townEntry";

/// Two-tier anti-oracle denial reason shared across CLI, TUI, API, and Web/GUI.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum DenialReason {
    /// The account has not been verified/enrolled in this vault.
    UnverifiedAccount,
    /// The account lacks an issued Castle access permission key.
    MissingCastleKey,
    /// The account's Town admission was revoked (or never issued).
    TownAdmissionRevoked,
    /// The owner-operated authority is unreachable; only Public Town is available.
    AuthorityUnreachable,
    /// A pending revocation fence blocks protected zone operations.
    RevocationFenceActive,
    /// Fewer than 3 distinct valid recovery shares were presented.
    InsufficientRecoveryShares,
    /// The local device key does not belong to the selected account.
    WrongAccountForDevice,
    /// An alpha vault was opened with a beta-only operation.
    AlphaVaultUnsupported,
    /// Uniform anti-oracle denial for missing or unauthorized protected items.
    ItemUnavailableOrDenied,
}

impl DenialReason {
    /// Returns the canonical human-readable explanation for this denial reason.
    #[must_use]
    pub const fn explanation(self) -> &'static str {
        match self {
            Self::UnverifiedAccount => "Account is not verified or enrolled for this device.",
            Self::MissingCastleKey => {
                "Account is admitted to Town, but has not been issued a Castle key."
            }
            Self::TownAdmissionRevoked => "Account does not have active Town admission.",
            Self::AuthorityUnreachable => {
                "Authority is unreachable; only Public Town is available."
            }
            Self::RevocationFenceActive => {
                "Revocation fence is active; protected zone access is paused until rekey finishes."
            }
            Self::InsufficientRecoveryShares => {
                "At least 3 distinct valid recovery shares are required."
            }
            Self::WrongAccountForDevice => "Selected device key does not belong to this account.",
            Self::AlphaVaultUnsupported => {
                "Alpha vaults are not supported by beta operations; use beta restore."
            }
            Self::ItemUnavailableOrDenied => {
                "Item is unavailable or access is denied for the active account."
            }
        }
    }
}

/// Actual storage backend location for a zone.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum StorageLocationView {
    /// Local filesystem replica directory.
    LocalReplica {
        /// Display path.
        path: String,
    },
    /// Public ATProto PDS repository.
    PublicPds {
        /// PDS origin URL.
        origin: String,
    },
    /// ATProto Spaces PDS.
    SpacePds {
        /// PDS origin URL.
        origin: String,
        /// `at:space/{did}/{type}/{skey}` reference.
        space_ref: String,
    },
    /// S3-compatible replica bucket.
    S3Replica {
        /// Bucket name.
        bucket: String,
    },
    /// Authority-proxied protected delivery.
    AuthorityProxied {
        /// Authority origin URL.
        origin: String,
    },
}

/// Effective access level of an account in a single zone column.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(tag = "level", rename_all = "camelCase")]
pub enum ZoneAccessLevel {
    /// Anonymously readable public Town.
    Public,
    /// Admitted to Restricted Town.
    Admitted,
    /// Admitted Castle member.
    Member,
    /// Full principal authority (Keep + administration).
    Principal,
    /// Access denied with a structured reason.
    Denied {
        /// Why access is denied.
        reason: DenialReason,
    },
}

/// One row of the account-level matrix (`account-levels.svg`).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountRowView {
    /// Account DID.
    pub account: String,
    /// Approved device `did:key` identifiers for this account.
    pub approved_devices: Vec<String>,
    /// Public Town access.
    pub town_public: ZoneAccessLevel,
    /// Restricted Town access.
    pub town_restricted: ZoneAccessLevel,
    /// Castle access.
    pub castle: ZoneAccessLevel,
    /// Keep access.
    pub keep: ZoneAccessLevel,
    /// Delegated admission role.
    pub is_delegate: bool,
    /// Town publisher role.
    pub is_publisher: bool,
    /// Full principal role.
    pub is_principal: bool,
}

/// Full account-level matrix view model.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountMatrixView {
    /// Vault ID.
    pub vault_id: String,
    /// Repository DID.
    pub repository_did: String,
    /// Authority revision (0 when unreachable).
    pub revision: u64,
    /// Whether the private authority is currently reachable.
    pub authority_reachable: bool,
    /// Explicit banner when operating in Public-Town-only offline mode.
    pub offline_banner: Option<String>,
    /// Currently selected account DID on this shared device.
    pub selected_account: Option<String>,
    /// Account rows.
    pub rows: Vec<AccountRowView>,
}

/// Summary of one visible item in a zone.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemSummaryView {
    /// Lowercase hex object ID (or Town entry rkey).
    pub object_id: String,
    /// Zone name.
    pub zone: String,
    /// Item revision (or Town entry sequence).
    pub revision: u64,
    /// Human-readable audience label.
    pub audience_label: String,
    /// Creator account DID.
    pub creator: String,
}

/// Detailed view of a single zone.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ZoneView {
    /// Zone name.
    pub zone: String,
    /// Actual storage location for this zone.
    pub storage_location: StorageLocationView,
    /// Whether the private authority is reachable.
    pub authority_reachable: bool,
    /// Explicit offline banner when authority is unreachable.
    pub offline_banner: Option<String>,
    /// Whether a revocation fence currently blocks this zone.
    pub fenced: bool,
    /// Allowed actions for the currently selected account.
    pub allowed_actions: Vec<String>,
    /// Denial reason if the selected account cannot enter this zone.
    pub denial: Option<DenialReason>,
    /// Visible items in this zone.
    pub items: Vec<ItemSummaryView>,
}

/// Metadata view of an opened item (plaintext is held separately in `Zeroizing`).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemDetailView {
    /// Object ID or Town entry rkey.
    pub object_id: String,
    /// Zone name.
    pub zone: String,
    /// Revision.
    pub revision: u64,
    /// Audience label.
    pub audience_label: String,
    /// Authorized reader DIDs (present only for authorized readers/principals).
    pub readers: Option<Vec<String>>,
    /// Decrypted content length in bytes.
    pub content_len: usize,
}

/// Metadata-only session/authority events streamed over SSE (`GET /v1/events`).
///
/// Never carries plaintext or secret material.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum AppEvent {
    /// Authority revision changed.
    RevisionChanged {
        /// New durable authority revision.
        revision: u64,
    },
    /// Active account on this shared device switched or cleared.
    SessionSwitched {
        /// Newly selected account DID, or `None` when cleared.
        account: Option<String>,
    },
    /// Active session or open item was invalidated mid-session.
    SessionRevoked {
        /// Why the open view was cleared.
        reason: DenialReason,
    },
}

/// Errors returned by [`AppSession`].
#[must_use = "an AppError does nothing unless returned or handled"]
#[derive(Debug, Error)]
pub enum AppError {
    /// Access was denied with a structured [`DenialReason`].
    #[error("access denied")]
    Denied(DenialReason),
    /// Caller failed a required command precondition (e.g. unacknowledged preview).
    #[error("precondition required: {0}")]
    Precondition(&'static str),
    /// Authority or session state drifted since the command's preview was generated.
    #[error("stale preview: {0}")]
    StalePreview(String),
    /// Authority store failure.
    #[error(transparent)]
    Authority(#[from] AccessStoreError),
    /// Protected content or restore failure.
    #[error(transparent)]
    Content(#[from] ContentError),
    /// Storage failure.
    #[error(transparent)]
    Storage(#[from] StorageError),
}

struct OpenItemBuffer {
    object_id: ObjectId,
    _plaintext: Zeroizing<Vec<u8>>,
}

struct ActiveSession {
    account: String,
    signer: DeviceSigningKey,
    wrapping: DeviceWrapKey,
    open_item: Option<OpenItemBuffer>,
}

impl fmt::Debug for ActiveSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveSession")
            .field("account", &self.account)
            .field("device", &self.signer.did_key())
            .finish_non_exhaustive()
    }
}

/// On-demand device key loader for shared-device account switching.
///
/// Implementations must load keys only when an account is actively selected so
/// inactive accounts' keys are never held in memory.
pub trait DeviceKeyProvider: Send + Sync {
    /// Loads the signing and wrapping keys for `account`, returning `Ok(None)`
    /// if no local device key is registered for that account.
    ///
    /// # Errors
    ///
    /// Returns [`AppError`] if loading or decoding the key material fails.
    fn load_device_keys(
        &self,
        account: &str,
    ) -> Result<Option<(DeviceSigningKey, DeviceWrapKey)>, AppError>;
}

/// Shared single-active-session application controller.
pub struct AppSession {
    vault_id: String,
    repository_did: String,
    authority: Option<Arc<AccessStore>>,
    protected_replica: Arc<dyn StorageAdapter + Send + Sync>,
    public_town_replica: Option<Arc<dyn StorageAdapter + Send + Sync>>,
    storage_location: StorageLocationView,
    device_provider: Option<Arc<dyn DeviceKeyProvider>>,
    active: Option<ActiveSession>,
    events: broadcast::Sender<AppEvent>,
}

impl fmt::Debug for AppSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppSession")
            .field("vault_id", &self.vault_id)
            .field("repository_did", &self.repository_did)
            .field("authority_reachable", &self.authority.is_some())
            .field("selected_account", &self.selected_account())
            .finish_non_exhaustive()
    }
}

impl AppSession {
    /// Creates an [`AppSession`] bound to an optional authority (`None` models
    /// an unreachable authority) and ciphertext/public replicas.
    #[must_use]
    pub fn new(
        vault_id: impl Into<String>,
        repository_did: impl Into<String>,
        authority: Option<Arc<AccessStore>>,
        protected_replica: Arc<dyn StorageAdapter + Send + Sync>,
        public_town_replica: Option<Arc<dyn StorageAdapter + Send + Sync>>,
        storage_location: StorageLocationView,
    ) -> Self {
        let (events, _) = broadcast::channel(64);
        Self {
            vault_id: vault_id.into(),
            repository_did: repository_did.into(),
            authority,
            protected_replica,
            public_town_replica,
            storage_location,
            device_provider: None,
            active: None,
            events,
        }
    }

    /// Attaches an on-demand [`DeviceKeyProvider`] for account switching via
    /// [`AppSession::select_registered_account`].
    #[must_use]
    pub fn with_device_provider(mut self, provider: Arc<dyn DeviceKeyProvider>) -> Self {
        self.device_provider = Some(provider);
        self
    }

    /// Subscribes to metadata-only [`AppEvent`] notifications.
    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<AppEvent> {
        self.events.subscribe()
    }

    /// Returns the currently selected account DID, if any.
    #[must_use]
    pub fn selected_account(&self) -> Option<&str> {
        self.active.as_ref().map(|s| s.account.as_str())
    }

    /// Switches the active account on this shared device, immediately dropping
    /// and zeroizing any prior session and open item buffer.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::Denied`] with [`DenialReason::WrongAccountForDevice`]
    /// or [`DenialReason::UnverifiedAccount`] if the reachable authority does not
    /// bind `signer` to `account`.
    pub async fn select_account(
        &mut self,
        account: &str,
        signer: DeviceSigningKey,
        wrapping: DeviceWrapKey,
    ) -> Result<(), AppError> {
        // Drop and zeroize any previous session immediately.
        self.active = None;
        if let Some(authority) = &self.authority {
            let snapshot = authority.current().await?;
            let device_did = signer.did_key();
            if let Some(enrolled) = snapshot.device_key(&device_did) {
                if enrolled.account() != account {
                    let _ = self
                        .events
                        .send(AppEvent::SessionSwitched { account: None });
                    return Err(AppError::Denied(DenialReason::WrongAccountForDevice));
                }
            } else if !snapshot.policy().has_approved_device(account, &device_did) {
                let _ = self
                    .events
                    .send(AppEvent::SessionSwitched { account: None });
                return Err(AppError::Denied(DenialReason::UnverifiedAccount));
            }
        }
        self.active = Some(ActiveSession {
            account: account.to_owned(),
            signer,
            wrapping,
            open_item: None,
        });
        let _ = self.events.send(AppEvent::SessionSwitched {
            account: Some(account.to_owned()),
        });
        Ok(())
    }

    /// Switches the active account using the configured [`DeviceKeyProvider`],
    /// immediately dropping and zeroizing any prior session and open item
    /// buffer before loading the target account's keys.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::Denied`] with [`DenialReason::UnverifiedAccount`] or
    /// [`DenialReason::WrongAccountForDevice`] if no keys are registered or the
    /// authority rejects the binding.
    pub async fn select_registered_account(&mut self, account: &str) -> Result<(), AppError> {
        // Drop and zeroize any previous session immediately before loading new keys.
        self.active = None;
        let Some(provider) = &self.device_provider else {
            let _ = self
                .events
                .send(AppEvent::SessionSwitched { account: None });
            return Err(AppError::Denied(DenialReason::UnverifiedAccount));
        };
        let Some((signer, wrapping)) = provider.load_device_keys(account)? else {
            let _ = self
                .events
                .send(AppEvent::SessionSwitched { account: None });
            return Err(AppError::Denied(DenialReason::UnverifiedAccount));
        };
        self.select_account(account, signer, wrapping).await
    }

    /// Clears and zeroizes the active session and any open item buffer.
    pub fn clear_session(&mut self) {
        self.active = None;
        let _ = self
            .events
            .send(AppEvent::SessionSwitched { account: None });
    }

    /// Builds the account-level matrix view (`account-levels.svg`).
    ///
    /// # Errors
    ///
    /// Returns [`AppError::Denied`] with [`DenialReason::AlphaVaultUnsupported`]
    /// if an alpha vault is detected.
    pub async fn account_matrix(&self) -> Result<AccountMatrixView, AppError> {
        if let Err(ContentError::AlphaVaultUnsupported) =
            ensure_not_alpha_vault(self.protected_replica.as_ref()).await
        {
            return Err(AppError::Denied(DenialReason::AlphaVaultUnsupported));
        }
        let Some(authority) = &self.authority else {
            let mut rows = Vec::new();
            if let Some(active) = &self.active {
                rows.push(AccountRowView {
                    account: active.account.clone(),
                    approved_devices: vec![active.signer.did_key()],
                    town_public: ZoneAccessLevel::Public,
                    town_restricted: ZoneAccessLevel::Denied {
                        reason: DenialReason::AuthorityUnreachable,
                    },
                    castle: ZoneAccessLevel::Denied {
                        reason: DenialReason::AuthorityUnreachable,
                    },
                    keep: ZoneAccessLevel::Denied {
                        reason: DenialReason::AuthorityUnreachable,
                    },
                    is_delegate: false,
                    is_publisher: false,
                    is_principal: false,
                });
            }
            return Ok(AccountMatrixView {
                vault_id: self.vault_id.clone(),
                repository_did: self.repository_did.clone(),
                revision: 0,
                authority_reachable: false,
                offline_banner: Some(OFFLINE_BANNER.to_owned()),
                selected_account: self.selected_account().map(str::to_owned),
                rows,
            });
        };

        let snapshot = authority.current().await?;
        let policy = snapshot.policy();
        let mut devices_by_account: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (acct, dev) in policy.device_bindings() {
            devices_by_account
                .entry(acct.to_owned())
                .or_default()
                .push(dev.to_owned());
        }
        if let Some(active) = &self.active {
            devices_by_account
                .entry(active.account.clone())
                .or_default();
        }

        let mut rows = Vec::new();
        for (acct, devices) in devices_by_account {
            let rep_device = devices.first().map(String::as_str).unwrap_or("");
            let is_principal =
                !rep_device.is_empty() && policy.allows(&acct, rep_device, Permission::Administer);
            let is_delegate =
                !rep_device.is_empty() && policy.allows(&acct, rep_device, Permission::Admit);
            let is_publisher = !rep_device.is_empty()
                && policy.allows(&acct, rep_device, Permission::Write(Zone::PublicTown));

            let town_restricted = zone_level_for(policy, &acct, rep_device, Zone::RestrictedTown);
            let castle = zone_level_for(policy, &acct, rep_device, Zone::Castle);
            let keep = zone_level_for(policy, &acct, rep_device, Zone::Keep);

            rows.push(AccountRowView {
                account: acct,
                approved_devices: devices,
                town_public: ZoneAccessLevel::Public,
                town_restricted,
                castle,
                keep,
                is_delegate,
                is_publisher,
                is_principal,
            });
        }

        Ok(AccountMatrixView {
            vault_id: self.vault_id.clone(),
            repository_did: self.repository_did.clone(),
            revision: snapshot.revision(),
            authority_reachable: true,
            offline_banner: None,
            selected_account: self.selected_account().map(str::to_owned),
            rows,
        })
    }

    /// Inspects a zone, returning its actual storage location, allowed actions,
    /// any denial reason, and visible items.
    ///
    /// # Errors
    ///
    /// Returns [`AppError`] on storage or alpha-vault errors.
    pub async fn inspect_zone(&self, target: Zone) -> Result<ZoneView, AppError> {
        if let Err(ContentError::AlphaVaultUnsupported) =
            ensure_not_alpha_vault(self.protected_replica.as_ref()).await
        {
            return Err(AppError::Denied(DenialReason::AlphaVaultUnsupported));
        }
        if target == Zone::PublicTown {
            let mut items = Vec::new();
            if let Some(town) = &self.public_town_replica {
                let page = town.list_records(PUBLIC_TOWN_ENTRIES, None, 100).await?;
                for record in page.records {
                    let seq = record
                        .value
                        .get("seq")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0);
                    items.push(ItemSummaryView {
                        object_id: record.cid,
                        zone: zone_name(Zone::PublicTown).to_owned(),
                        revision: seq,
                        audience_label: "Public (anyone)".to_owned(),
                        creator: self.repository_did.clone(),
                    });
                }
            }
            let mut allowed_actions = vec!["read".to_owned()];
            if let (Some(authority), Some(active)) = (&self.authority, &self.active) {
                let snapshot = authority.current().await?;
                if snapshot.policy().allows(
                    &active.account,
                    &active.signer.did_key(),
                    Permission::Write(Zone::PublicTown),
                ) {
                    allowed_actions.push("publish".to_owned());
                }
            }
            return Ok(ZoneView {
                zone: zone_name(Zone::PublicTown).to_owned(),
                storage_location: self.storage_location.clone(),
                authority_reachable: self.authority.is_some(),
                offline_banner: self.authority.is_none().then(|| OFFLINE_BANNER.to_owned()),
                fenced: false,
                allowed_actions,
                denial: None,
                items,
            });
        }

        let Some(authority) = &self.authority else {
            return Ok(ZoneView {
                zone: zone_name(target).to_owned(),
                storage_location: self.storage_location.clone(),
                authority_reachable: false,
                offline_banner: Some(OFFLINE_BANNER.to_owned()),
                fenced: false,
                allowed_actions: Vec::new(),
                denial: Some(DenialReason::AuthorityUnreachable),
                items: Vec::new(),
            });
        };

        let snapshot = authority.current().await?;
        let fenced = snapshot
            .policy()
            .pending_revocation()
            .is_some_and(|pending| pending.fences(target));
        let Some(active) = &self.active else {
            return Ok(ZoneView {
                zone: zone_name(target).to_owned(),
                storage_location: self.storage_location.clone(),
                authority_reachable: true,
                offline_banner: None,
                fenced,
                allowed_actions: Vec::new(),
                denial: Some(DenialReason::UnverifiedAccount),
                items: Vec::new(),
            });
        };

        let device_id = active.signer.did_key();
        if let ZoneAccessLevel::Denied { reason } =
            zone_level_for(snapshot.policy(), &active.account, &device_id, target)
        {
            return Ok(ZoneView {
                zone: zone_name(target).to_owned(),
                storage_location: self.storage_location.clone(),
                authority_reachable: true,
                offline_banner: None,
                fenced,
                allowed_actions: Vec::new(),
                denial: Some(reason),
                items: Vec::new(),
            });
        }

        let mut allowed_actions = vec!["read".to_owned()];
        if snapshot
            .policy()
            .allows(&active.account, &device_id, Permission::Write(target))
        {
            allowed_actions.push("write".to_owned());
        }
        if snapshot
            .policy()
            .allows(&active.account, &device_id, Permission::Admit)
        {
            allowed_actions.push("admit".to_owned());
        }
        if snapshot
            .policy()
            .allows(&active.account, &device_id, Permission::Administer)
        {
            allowed_actions.push("administer".to_owned());
        }

        let content = ProtectedContent::new(authority, self.protected_replica.as_ref())?;
        let local = LocalDevice {
            account: &active.account,
            signer: &active.signer,
            wrapping: &active.wrapping,
        };
        let mut items = Vec::new();
        for manifest in content.list_for(&local).await.unwrap_or_default() {
            let ctx = manifest.context();
            if item_zone(ctx.audience()) != target {
                continue;
            }
            if let Ok((_, obj, rev)) = ctx.identity() {
                items.push(ItemSummaryView {
                    object_id: HEXLOWER.encode(obj.as_bytes()),
                    zone: zone_name(target).to_owned(),
                    revision: rev,
                    audience_label: audience_label(ctx.audience()),
                    creator: String::new(),
                });
            }
        }

        Ok(ZoneView {
            zone: zone_name(target).to_owned(),
            storage_location: self.storage_location.clone(),
            authority_reachable: true,
            offline_banner: None,
            fenced,
            allowed_actions,
            denial: None,
            items,
        })
    }

    /// Opens and decrypts a protected item after re-checking authority freshness,
    /// fence state, and narrow grant membership.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::Denied`] with [`DenialReason::AuthorityUnreachable`],
    /// [`DenialReason::RevocationFenceActive`], or uniform anti-oracle
    /// [`DenialReason::ItemUnavailableOrDenied`], wiping any prior open buffer
    /// and broadcasting [`AppEvent::SessionRevoked`] if access was lost.
    pub async fn open_item(
        &mut self,
        object_id: ObjectId,
    ) -> Result<(ItemDetailView, Zeroizing<Vec<u8>>), AppError> {
        let Some(authority) = &self.authority else {
            self.wipe_open_item(DenialReason::AuthorityUnreachable);
            return Err(AppError::Denied(DenialReason::AuthorityUnreachable));
        };
        let Some(active) = &self.active else {
            return Err(AppError::Denied(DenialReason::UnverifiedAccount));
        };

        let snapshot = authority.current().await?;
        let device_id = active.signer.did_key();
        let content = ProtectedContent::new(authority, self.protected_replica.as_ref())?;
        let was_open = self
            .active
            .as_ref()
            .and_then(|a| a.open_item.as_ref())
            .is_some_and(|o| o.object_id == object_id);
        let Some(target) = content
            .check_item_access_ignoring_fence(&snapshot, &active.account, &device_id, object_id)
            .await?
        else {
            let lost_admission = !snapshot
                .policy()
                .has_approved_device(&active.account, &device_id)
                || content.item_context(object_id).await?.is_some_and(|ctx| {
                    matches!(
                        zone_level_for(
                            snapshot.policy(),
                            &active.account,
                            &device_id,
                            item_zone(ctx.audience()),
                        ),
                        ZoneAccessLevel::Denied { .. }
                    )
                });
            if was_open || lost_admission {
                self.wipe_open_item(DenialReason::ItemUnavailableOrDenied);
            }
            return Err(AppError::Denied(DenialReason::ItemUnavailableOrDenied));
        };

        if snapshot
            .policy()
            .pending_revocation()
            .is_some_and(|pending| pending.fences(target))
        {
            self.wipe_open_item(DenialReason::RevocationFenceActive);
            return Err(AppError::Denied(DenialReason::RevocationFenceActive));
        }

        let Some(ctx) = content.item_context(object_id).await? else {
            if was_open {
                self.wipe_open_item(DenialReason::ItemUnavailableOrDenied);
            }
            return Err(AppError::Denied(DenialReason::ItemUnavailableOrDenied));
        };
        let audience = ctx.audience().clone();

        let local = LocalDevice {
            account: &active.account,
            signer: &active.signer,
            wrapping: &active.wrapping,
        };
        let delivery = match content.deliver(&local, object_id).await {
            Ok(delivery) => delivery,
            Err(ContentError::Denied) => {
                // If the item was already open (including narrow-grant CastleAccounts)
                // or the user lost zone/account admission mid-session, wipe and emit SessionRevoked.
                if was_open
                    || !snapshot
                        .policy()
                        .has_approved_device(&active.account, &device_id)
                    || matches!(
                        zone_level_for(snapshot.policy(), &active.account, &device_id, target),
                        ZoneAccessLevel::Denied { .. }
                    )
                {
                    self.wipe_open_item(DenialReason::ItemUnavailableOrDenied);
                }
                return Err(AppError::Denied(DenialReason::ItemUnavailableOrDenied));
            }
            Err(other) => return Err(AppError::Content(other)),
        };

        let plaintext = delivery.open(&local)?;
        let (_, _, rev) = ctx.identity().map_err(ContentError::Crypto)?;
        let readers = authorized_readers(&snapshot, &audience);
        let detail = ItemDetailView {
            object_id: HEXLOWER.encode(object_id.as_bytes()),
            zone: zone_name(target).to_owned(),
            revision: rev,
            audience_label: audience_label(&audience),
            readers: Some(readers),
            content_len: plaintext.len(),
        };

        if let Some(active) = &mut self.active {
            active.open_item = Some(OpenItemBuffer {
                object_id,
                _plaintext: Zeroizing::new(plaintext.to_vec()),
            });
        }
        Ok((detail, plaintext))
    }

    /// Opens a Public Town entry by CID from `public_town_replica`, even when
    /// the private authority is unreachable.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::Denied`] with [`DenialReason::ItemUnavailableOrDenied`]
    /// if no Public Town replica is configured or the CID is not found.
    pub async fn open_public_town_item(
        &mut self,
        cid: &str,
    ) -> Result<(ItemDetailView, Zeroizing<Vec<u8>>), AppError> {
        let Some(town) = &self.public_town_replica else {
            return Err(AppError::Denied(DenialReason::ItemUnavailableOrDenied));
        };
        let mut cursor: Option<String> = None;
        loop {
            let page = town
                .list_records(PUBLIC_TOWN_ENTRIES, cursor.as_deref(), 100)
                .await?;
            if let Some(record) = page.records.into_iter().find(|r| r.cid == cid) {
                let seq = record
                    .value
                    .get("seq")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let bytes = Zeroizing::new(
                    serde_json::to_vec_pretty(&record.value).unwrap_or_else(|_| b"{}".to_vec()),
                );
                let detail = ItemDetailView {
                    object_id: record.cid,
                    zone: zone_name(Zone::PublicTown).to_owned(),
                    revision: seq,
                    audience_label: "Public (anyone)".to_owned(),
                    readers: None,
                    content_len: bytes.len(),
                };
                return Ok((detail, bytes));
            }
            if page.cursor.is_none() {
                return Err(AppError::Denied(DenialReason::ItemUnavailableOrDenied));
            }
            cursor = page.cursor;
        }
    }

    /// Re-validates the currently open item against current authority state,
    /// wiping the open buffer and emitting [`AppEvent::SessionRevoked`] if
    /// access was revoked or fenced.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::Denied`] when the open item is no longer authorized.
    pub async fn check_open_item_freshness(&mut self) -> Result<(), AppError> {
        let Some(open_id) = self
            .active
            .as_ref()
            .and_then(|s| s.open_item.as_ref().map(|o| o.object_id))
        else {
            return Ok(());
        };
        let _ = self.open_item(open_id).await?;
        Ok(())
    }

    fn wipe_open_item(&mut self, reason: DenialReason) {
        let had_open = self
            .active
            .as_mut()
            .and_then(|active| active.open_item.take())
            .is_some();
        if had_open {
            let _ = self.events.send(AppEvent::SessionRevoked { reason });
        }
    }
}

fn zone_level_for(
    policy: &keytog_core::beta_access::AccessState,
    account: &str,
    device: &str,
    target: Zone,
) -> ZoneAccessLevel {
    if device.is_empty() || !policy.has_approved_device(account, device) {
        return ZoneAccessLevel::Denied {
            reason: DenialReason::UnverifiedAccount,
        };
    }
    if policy
        .pending_revocation()
        .is_some_and(|pending| pending.fences(target))
    {
        return ZoneAccessLevel::Denied {
            reason: DenialReason::RevocationFenceActive,
        };
    }
    match target {
        Zone::PublicTown => ZoneAccessLevel::Public,
        Zone::RestrictedTown => {
            if policy.allows(account, device, Permission::Read(Zone::RestrictedTown)) {
                ZoneAccessLevel::Admitted
            } else {
                ZoneAccessLevel::Denied {
                    reason: DenialReason::TownAdmissionRevoked,
                }
            }
        }
        Zone::Castle => {
            if policy.allows(account, device, Permission::Read(Zone::Castle)) {
                ZoneAccessLevel::Member
            } else if policy.allows(account, device, Permission::Read(Zone::RestrictedTown)) {
                ZoneAccessLevel::Denied {
                    reason: DenialReason::MissingCastleKey,
                }
            } else {
                ZoneAccessLevel::Denied {
                    reason: DenialReason::TownAdmissionRevoked,
                }
            }
        }
        Zone::Keep => {
            if policy.allows(account, device, Permission::Read(Zone::Keep)) {
                ZoneAccessLevel::Principal
            } else if policy.allows(account, device, Permission::Read(Zone::Castle)) {
                ZoneAccessLevel::Denied {
                    reason: DenialReason::MissingCastleKey,
                }
            } else {
                ZoneAccessLevel::Denied {
                    reason: DenialReason::TownAdmissionRevoked,
                }
            }
        }
    }
}

fn authorized_readers(snapshot: &AccessSnapshot, audience: &ItemAudience) -> Vec<String> {
    let policy = snapshot.policy();
    let target = item_zone(audience);
    let narrow: Option<BTreeSet<&str>> = match audience {
        ItemAudience::CastleAccounts(accounts) => {
            Some(accounts.iter().map(String::as_str).collect())
        }
        _ => None,
    };
    let mut readers = BTreeSet::new();
    for (acct, dev) in policy.device_bindings() {
        let allowed = match &narrow {
            Some(accounts) => {
                let set: BTreeSet<String> = accounts.iter().map(|s| (*s).to_owned()).collect();
                policy.allows_castle_item(acct, dev, &set)
            }
            None => policy.allows(acct, dev, Permission::Read(target)),
        };
        if allowed {
            readers.insert(acct.to_owned());
        }
    }
    readers.into_iter().collect()
}

fn item_zone(audience: &ItemAudience) -> Zone {
    match audience {
        ItemAudience::RestrictedTown => Zone::RestrictedTown,
        ItemAudience::Castle | ItemAudience::CastleAccounts(_) => Zone::Castle,
        ItemAudience::Keep => Zone::Keep,
    }
}

fn zone_name(zone: Zone) -> &'static str {
    match zone {
        Zone::PublicTown => "publicTown",
        Zone::RestrictedTown => "restrictedTown",
        Zone::Castle => "castle",
        Zone::Keep => "keep",
    }
}

fn audience_label(audience: &ItemAudience) -> String {
    match audience {
        ItemAudience::RestrictedTown => "Restricted Town (admitted accounts)".to_owned(),
        ItemAudience::Castle => "Castle (verified members)".to_owned(),
        ItemAudience::CastleAccounts(accounts) => {
            format!("Castle (narrow grant: {} accounts)", accounts.len())
        }
        ItemAudience::Keep => "Keep (principal only)".to_owned(),
    }
}

/// Maps [`Admission`] to [`ZoneAccessLevel`] for callers needing the direct link.
#[must_use]
pub const fn admission_level(admission: Admission) -> ZoneAccessLevel {
    match admission {
        Admission::Town => ZoneAccessLevel::Admitted,
        Admission::Castle => ZoneAccessLevel::Member,
    }
}
