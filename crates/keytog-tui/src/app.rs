//! Application state machine and keyboard-driven controller for the TUI.

use std::fmt;
use std::sync::Arc;

use crossterm::event::{KeyCode, KeyEvent};
use data_encoding::HEXLOWER;
use keytog_app::commands::{
    PublishAudience, PublishPreviewView, RecoveryCeremonyView, RecoveryUnlockView, RedactedShare,
    RevocationPreviewView, RevocationScope,
};
use keytog_app::{AccountMatrixView, AppEvent, DenialReason, ItemDetailView, ZoneView};
use keytog_core::beta_access::Zone;
use keytog_core::container::ObjectId;
use zeroize::{Zeroize, Zeroizing};

use crate::client::{TuiBackend, TuiClientError};

/// Ordered list of zones displayed in the Zone Inspector.
pub const ZONES: [Zone; 4] = [
    Zone::PublicTown,
    Zone::RestrictedTown,
    Zone::Castle,
    Zone::Keep,
];

/// Active focus pane in the TUI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pane {
    /// Account-level matrix table.
    Matrix,
    /// Zone inspector (storage location, actions, denial, items).
    Zone,
    /// Decrypted item viewer.
    Item,
    /// Recovery & replacement ceremony pane.
    Recovery,
}

/// Interactive publish preview and draft modal state (redacted `Debug`, zeroizing draft).
pub struct PublishModalState {
    audience: PublishAudience,
    preview: PublishPreviewView,
    draft: Zeroizing<String>,
    editing: bool,
    acknowledged_preview: bool,
}

impl PublishModalState {
    /// Returns the target [`PublishAudience`].
    #[must_use]
    pub const fn audience(&self) -> &PublishAudience {
        &self.audience
    }

    /// Returns the pre-commit [`PublishPreviewView`].
    #[must_use]
    pub const fn preview(&self) -> &PublishPreviewView {
        &self.preview
    }

    /// Returns the current draft note text.
    #[must_use]
    pub fn draft(&self) -> &str {
        &self.draft
    }

    /// Returns `true` when the modal is in text-entry mode.
    #[must_use]
    pub const fn is_editing(&self) -> bool {
        self.editing
    }
}

impl fmt::Debug for PublishModalState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublishModalState")
            .field("audience", &self.audience)
            .field("preview", &self.preview)
            .field("draft", &"[redacted]")
            .field("editing", &self.editing)
            .field("acknowledged_preview", &self.acknowledged_preview)
            .finish()
    }
}

/// Interactive revocation consequence preview modal state.
#[derive(Clone, Debug)]
pub struct RevokeModalState {
    target_account: String,
    scope: RevocationScope,
    preview: RevocationPreviewView,
}

impl RevokeModalState {
    /// Returns the target account DID.
    #[must_use]
    pub fn target_account(&self) -> &str {
        &self.target_account
    }

    /// Returns the selected [`RevocationScope`].
    #[must_use]
    pub const fn scope(&self) -> RevocationScope {
        self.scope
    }

    /// Returns the [`RevocationPreviewView`].
    #[must_use]
    pub const fn preview(&self) -> &RevocationPreviewView {
        &self.preview
    }
}

/// Decrypted item state held in zeroizing memory with redacted `Debug`.
pub struct OpenItemState {
    detail: ItemDetailView,
    plaintext: Zeroizing<String>,
}

impl OpenItemState {
    fn from_bytes(detail: ItemDetailView, mut bytes: Zeroizing<Vec<u8>>) -> Self {
        let raw = std::mem::take(&mut *bytes);
        let plaintext = match String::from_utf8(raw) {
            Ok(s) => Zeroizing::new(s),
            Err(err) => {
                let mut invalid = err.into_bytes();
                let lossy = Zeroizing::new(String::from_utf8_lossy(&invalid).into_owned());
                invalid.zeroize();
                lossy
            }
        };
        Self { detail, plaintext }
    }

    /// Returns the item's metadata view.
    #[must_use]
    pub fn detail(&self) -> &ItemDetailView {
        &self.detail
    }

    /// Returns the decrypted plaintext body.
    #[must_use]
    pub fn plaintext(&self) -> &str {
        &self.plaintext
    }
}

impl fmt::Debug for OpenItemState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenItemState")
            .field("detail", &self.detail)
            .field("plaintext", &"[redacted]")
            .finish()
    }
}

/// Interactive TUI application state driven by keyboard events and [`AppEvent`]s.
pub struct TuiApp {
    backend: Arc<dyn TuiBackend>,
    active_pane: Pane,
    matrix: Option<AccountMatrixView>,
    selected_account_idx: usize,
    selected_zone_idx: usize,
    zone_view: Option<ZoneView>,
    selected_item_idx: usize,
    open_item: Option<OpenItemState>,
    item_scroll: u16,
    publish_modal: Option<PublishModalState>,
    revoke_modal: Option<RevokeModalState>,
    recovery_status: Option<RecoveryCeremonyView>,
    issued_shares: Option<Vec<RedactedShare>>,
    recovery_input_shares: Option<Vec<RedactedShare>>,
    recovery_unlock: Option<RecoveryUnlockView>,
    denial_banner: Option<DenialReason>,
    offline_banner: Option<String>,
    status_message: Option<String>,
    should_quit: bool,
}

impl fmt::Debug for TuiApp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TuiApp")
            .field("active_pane", &self.active_pane)
            .field("selected_account_idx", &self.selected_account_idx)
            .field("selected_zone", &self.selected_zone())
            .field("selected_item_idx", &self.selected_item_idx)
            .field("has_open_item", &self.open_item.is_some())
            .field("has_publish_modal", &self.publish_modal.is_some())
            .field("has_revoke_modal", &self.revoke_modal.is_some())
            .field("has_issued_shares", &self.issued_shares.is_some())
            .field("denial_banner", &self.denial_banner)
            .field("offline_banner", &self.offline_banner)
            .field("should_quit", &self.should_quit)
            .finish_non_exhaustive()
    }
}

impl TuiApp {
    /// Creates a new [`TuiApp`] bound to `backend`.
    #[must_use]
    pub fn new(backend: Arc<dyn TuiBackend>) -> Self {
        Self {
            backend,
            active_pane: Pane::Matrix,
            matrix: None,
            selected_account_idx: 0,
            selected_zone_idx: 0,
            zone_view: None,
            selected_item_idx: 0,
            open_item: None,
            item_scroll: 0,
            publish_modal: None,
            revoke_modal: None,
            recovery_status: None,
            issued_shares: None,
            recovery_input_shares: None,
            recovery_unlock: None,
            denial_banner: None,
            offline_banner: None,
            status_message: None,
            should_quit: false,
        }
    }

    /// Returns the currently focused [`Pane`].
    #[must_use]
    pub const fn active_pane(&self) -> Pane {
        self.active_pane
    }

    /// Returns the cached [`AccountMatrixView`], if loaded.
    #[must_use]
    pub const fn matrix(&self) -> Option<&AccountMatrixView> {
        self.matrix.as_ref()
    }

    /// Returns the currently highlighted account row index.
    #[must_use]
    pub const fn selected_account_idx(&self) -> usize {
        self.selected_account_idx
    }

    /// Returns the currently selected [`Zone`].
    #[must_use]
    pub const fn selected_zone(&self) -> Zone {
        ZONES[self.selected_zone_idx]
    }

    /// Returns the cached [`ZoneView`], if loaded.
    #[must_use]
    pub const fn zone_view(&self) -> Option<&ZoneView> {
        self.zone_view.as_ref()
    }

    /// Returns the currently highlighted item index in the active zone.
    #[must_use]
    pub const fn selected_item_idx(&self) -> usize {
        self.selected_item_idx
    }

    /// Returns the currently open decrypted item, if any.
    #[must_use]
    pub const fn open_item(&self) -> Option<&OpenItemState> {
        self.open_item.as_ref()
    }

    /// Returns the vertical scroll offset for the open item viewer.
    #[must_use]
    pub const fn item_scroll(&self) -> u16 {
        self.item_scroll
    }

    /// Returns the active structured [`DenialReason`], if any.
    #[must_use]
    pub const fn denial_banner(&self) -> Option<DenialReason> {
        self.denial_banner
    }

    /// Returns the offline authority banner, if authority is unreachable.
    #[must_use]
    pub fn offline_banner(&self) -> Option<&str> {
        self.offline_banner.as_deref()
    }

    /// Returns the current transient status message, if any.
    #[must_use]
    pub fn status_message(&self) -> Option<&str> {
        self.status_message.as_deref()
    }

    /// Returns the active publish modal state, if open.
    #[must_use]
    pub const fn publish_modal(&self) -> Option<&PublishModalState> {
        self.publish_modal.as_ref()
    }

    /// Returns the active revocation modal state, if open.
    #[must_use]
    pub const fn revoke_modal(&self) -> Option<&RevokeModalState> {
        self.revoke_modal.as_ref()
    }

    /// Returns the cached [`RecoveryCeremonyView`], if loaded.
    #[must_use]
    pub const fn recovery_status_view(&self) -> Option<&RecoveryCeremonyView> {
        self.recovery_status.as_ref()
    }

    /// Returns the number of issued recovery shares held in zeroizing memory.
    #[must_use]
    pub fn issued_share_count(&self) -> usize {
        self.issued_shares.as_ref().map_or(0, Vec::len)
    }

    /// Clones the issued recovery shares (if any) for ceremony testing.
    #[must_use]
    pub fn issued_shares_cloned(&self) -> Option<Vec<RedactedShare>> {
        self.issued_shares.clone()
    }

    /// Returns the latest [`RecoveryUnlockView`], if recovery quorum unlocked.
    #[must_use]
    pub const fn recovery_unlock(&self) -> Option<&RecoveryUnlockView> {
        self.recovery_unlock.as_ref()
    }

    /// Sets the draft note text when the publish modal is open.
    pub fn set_publish_draft(&mut self, text: &str) {
        if let Some(modal) = &mut self.publish_modal {
            modal.draft = Zeroizing::new(text.to_owned());
        }
    }

    /// Opens the publish modal for an explicit [`PublishAudience`] (e.g. `CastleAccounts`).
    pub async fn open_publish_for_audience(&mut self, audience: PublishAudience) {
        self.denial_banner = None;
        self.status_message = None;
        match self.backend.preview_publish(&audience).await {
            Ok(preview) => {
                self.publish_modal = Some(PublishModalState {
                    audience,
                    preview,
                    draft: Zeroizing::new(String::new()),
                    editing: false,
                    acknowledged_preview: false,
                });
            }
            Err(TuiClientError::Denied(reason)) => {
                self.denial_banner = Some(reason);
            }
            Err(err) => {
                self.status_message = Some(err.to_string());
            }
        }
    }

    /// Supplies explicit recovery shares for `v` (account-free recovery) or `d` (drill).
    pub fn set_recovery_input_shares(&mut self, shares: Vec<RedactedShare>) {
        self.recovery_input_shares = Some(shares);
    }

    /// Returns `true` once the user has requested exit (`q`).
    #[must_use]
    pub const fn should_quit(&self) -> bool {
        self.should_quit
    }

    /// Immediately drops and zeroizes any open decrypted item buffer.
    pub fn wipe_open_item(&mut self) {
        self.open_item = None;
        self.item_scroll = 0;
    }

    /// Immediately drops and zeroizes all sensitive UI state (open item, modals,
    /// issued/input recovery shares, and recovery unlock state).
    pub fn wipe_sensitive_state(&mut self) {
        self.wipe_open_item();
        self.publish_modal = None;
        self.revoke_modal = None;
        self.issued_shares = None;
        self.recovery_input_shares = None;
        self.recovery_unlock = None;
    }

    /// Refreshes both the account matrix and the currently selected zone.
    ///
    /// # Errors
    ///
    /// Returns [`TuiClientError`] if refreshing the matrix fails with a
    /// non-denial error.
    pub async fn refresh(&mut self) -> Result<(), TuiClientError> {
        self.refresh_matrix().await?;
        self.refresh_zone().await;
        if self.active_pane == Pane::Recovery {
            self.refresh_recovery().await;
        }
        Ok(())
    }

    async fn refresh_matrix(&mut self) -> Result<(), TuiClientError> {
        match self.backend.account_matrix().await {
            Ok(matrix) => {
                self.offline_banner.clone_from(&matrix.offline_banner);
                let row_count = matrix.rows.len();
                if row_count == 0 {
                    self.selected_account_idx = 0;
                } else if self.selected_account_idx >= row_count {
                    self.selected_account_idx = row_count - 1;
                }
                self.matrix = Some(matrix);
                Ok(())
            }
            Err(TuiClientError::Denied(reason)) => {
                self.denial_banner = Some(reason);
                Ok(())
            }
            Err(err) => {
                self.status_message = Some(err.to_string());
                Err(err)
            }
        }
    }

    async fn refresh_zone(&mut self) {
        let zone = self.selected_zone();
        match self.backend.inspect_zone(zone).await {
            Ok(view) => {
                if view.offline_banner.is_some() {
                    self.offline_banner.clone_from(&view.offline_banner);
                }
                if let Some(reason) = view.denial {
                    self.denial_banner = Some(reason);
                }
                let item_count = view.items.len();
                if item_count == 0 {
                    self.selected_item_idx = 0;
                } else if self.selected_item_idx >= item_count {
                    self.selected_item_idx = item_count - 1;
                }
                self.zone_view = Some(view);
            }
            Err(TuiClientError::Denied(reason)) => {
                self.denial_banner = Some(reason);
            }
            Err(err) => {
                self.status_message = Some(err.to_string());
            }
        }
    }

    async fn refresh_recovery(&mut self) {
        match self.backend.recovery_status().await {
            Ok(status) => {
                self.recovery_status = Some(status);
            }
            Err(TuiClientError::Denied(reason)) => {
                self.denial_banner = Some(reason);
            }
            Err(err) => {
                self.status_message = Some(err.to_string());
            }
        }
    }

    /// Handles a single keyboard event.
    pub async fn handle_key(&mut self, key: KeyEvent) {
        if self.publish_modal.is_some() {
            self.handle_publish_modal_key(key).await;
            return;
        }
        if self.revoke_modal.is_some() {
            self.handle_revoke_modal_key(key).await;
            return;
        }
        if self.active_pane == Pane::Recovery && self.handle_recovery_key(key).await {
            return;
        }

        match key.code {
            KeyCode::Char('q') => {
                self.wipe_sensitive_state();
                self.should_quit = true;
            }
            KeyCode::Tab => {
                self.active_pane = match self.active_pane {
                    Pane::Matrix => Pane::Zone,
                    Pane::Zone => Pane::Item,
                    Pane::Item => Pane::Recovery,
                    Pane::Recovery => Pane::Matrix,
                };
                if self.active_pane == Pane::Recovery {
                    self.refresh_recovery().await;
                }
            }
            KeyCode::BackTab => {
                self.active_pane = match self.active_pane {
                    Pane::Matrix => Pane::Recovery,
                    Pane::Zone => Pane::Matrix,
                    Pane::Item => Pane::Zone,
                    Pane::Recovery => Pane::Item,
                };
                if self.active_pane == Pane::Recovery {
                    self.refresh_recovery().await;
                }
            }
            KeyCode::Char('1') => self.active_pane = Pane::Matrix,
            KeyCode::Char('2') => self.active_pane = Pane::Zone,
            KeyCode::Char('3') => self.active_pane = Pane::Item,
            KeyCode::Char('4' | 'g') => {
                self.active_pane = Pane::Recovery;
                self.refresh_recovery().await;
            }
            KeyCode::Char('p') => {
                let audience = default_audience_for_zone(self.selected_zone());
                self.open_publish_for_audience(audience).await;
            }
            KeyCode::Char('x') => {
                self.open_revoke_modal().await;
            }
            KeyCode::Esc => {
                self.wipe_open_item();
                self.status_message = None;
                if self.active_pane == Pane::Item {
                    self.active_pane = Pane::Zone;
                }
            }
            KeyCode::Char('c') => {
                self.wipe_sensitive_state();
                self.denial_banner = None;
                self.status_message = None;
                if let Err(err) = self.backend.clear_session().await {
                    self.status_message = Some(err.to_string());
                }
                let _ = self.refresh().await;
            }
            KeyCode::Char('r') => {
                self.status_message = None;
                if self.open_item.is_some()
                    && let Err(err) = self.backend.check_freshness().await
                {
                    self.wipe_open_item();
                    if let TuiClientError::Denied(reason) = err {
                        self.denial_banner = Some(reason);
                    } else {
                        self.status_message = Some(err.to_string());
                    }
                }
                let _ = self.refresh().await;
            }
            KeyCode::Left | KeyCode::Char('h') => {
                self.selected_zone_idx = self.selected_zone_idx.saturating_sub(1);
                self.selected_item_idx = 0;
                self.denial_banner = None;
                self.refresh_zone().await;
            }
            KeyCode::Right | KeyCode::Char('l') => {
                if self.selected_zone_idx + 1 < ZONES.len() {
                    self.selected_zone_idx += 1;
                }
                self.selected_item_idx = 0;
                self.denial_banner = None;
                self.refresh_zone().await;
            }
            KeyCode::Up | KeyCode::Char('k') => match self.active_pane {
                Pane::Matrix => {
                    self.selected_account_idx = self.selected_account_idx.saturating_sub(1);
                }
                Pane::Zone => {
                    self.selected_item_idx = self.selected_item_idx.saturating_sub(1);
                }
                Pane::Item => {
                    self.item_scroll = self.item_scroll.saturating_sub(1);
                }
                Pane::Recovery => {}
            },
            KeyCode::Down | KeyCode::Char('j') => match self.active_pane {
                Pane::Matrix => {
                    if let Some(matrix) = &self.matrix
                        && self.selected_account_idx + 1 < matrix.rows.len()
                    {
                        self.selected_account_idx += 1;
                    }
                }
                Pane::Zone => {
                    if let Some(zone) = &self.zone_view
                        && self.selected_item_idx + 1 < zone.items.len()
                    {
                        self.selected_item_idx += 1;
                    }
                }
                Pane::Item => {
                    self.item_scroll = self.item_scroll.saturating_add(1);
                }
                Pane::Recovery => {}
            },
            KeyCode::Enter => match self.active_pane {
                Pane::Matrix => self.activate_selected_account().await,
                Pane::Zone => self.open_selected_item().await,
                Pane::Item | Pane::Recovery => {}
            },
            _ => {}
        }
    }

    async fn handle_publish_modal_key(&mut self, key: KeyEvent) {
        let Some(modal) = self.publish_modal.as_mut() else {
            return;
        };
        if modal.editing {
            match key.code {
                KeyCode::Esc => {
                    self.publish_modal = None;
                    self.status_message = Some("Publish cancelled".to_owned());
                }
                KeyCode::Tab | KeyCode::Enter => {
                    modal.editing = false;
                    modal.acknowledged_preview = false;
                }
                KeyCode::Backspace => {
                    modal.draft.pop();
                }
                KeyCode::Char(ch) => {
                    modal.draft.push(ch);
                }
                _ => {}
            }
            return;
        }

        match key.code {
            KeyCode::Esc => {
                self.publish_modal = None;
                self.status_message = Some("Publish cancelled".to_owned());
            }
            KeyCode::Char('e') => {
                modal.editing = true;
                modal.acknowledged_preview = false;
            }
            KeyCode::Char('y') | KeyCode::Enter => {
                modal.acknowledged_preview = true;
                self.confirm_publish_modal().await;
            }
            _ => {}
        }
    }

    async fn confirm_publish_modal(&mut self) {
        let Some(modal) = self.publish_modal.take() else {
            return;
        };
        match self
            .backend
            .publish_item(
                &modal.audience,
                modal.draft.as_bytes(),
                modal.acknowledged_preview,
                &modal.preview.binding,
            )
            .await
        {
            Ok(res) => {
                self.denial_banner = None;
                self.status_message = Some(format!(
                    "Published {} to {} (r{})",
                    res.object_id, res.zone, res.revision
                ));
                let _ = self.refresh().await;
            }
            Err(TuiClientError::Denied(reason)) => {
                self.denial_banner = Some(reason);
            }
            Err(err) => {
                self.status_message = Some(err.to_string());
            }
        }
    }

    async fn open_revoke_modal(&mut self) {
        self.denial_banner = None;
        self.status_message = None;
        let target_account = self
            .matrix
            .as_ref()
            .and_then(|m| m.rows.get(self.selected_account_idx))
            .map(|r| r.account.clone());
        let Some(target_account) = target_account else {
            return;
        };
        let scope = RevocationScope::Account;
        match self
            .backend
            .preview_revocation(&target_account, scope)
            .await
        {
            Ok(preview) => {
                self.revoke_modal = Some(RevokeModalState {
                    target_account,
                    scope,
                    preview,
                });
            }
            Err(TuiClientError::Denied(reason)) => {
                self.denial_banner = Some(reason);
            }
            Err(err) => {
                self.status_message = Some(err.to_string());
            }
        }
    }

    async fn handle_revoke_modal_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => {
                self.revoke_modal = None;
                self.status_message = Some("Revocation cancelled".to_owned());
            }
            KeyCode::Char('s') => {
                let Some(modal) = self.revoke_modal.as_ref() else {
                    return;
                };
                let target = modal.target_account.clone();
                let next_scope = match modal.scope {
                    RevocationScope::Account => RevocationScope::CastleOnly,
                    RevocationScope::CastleOnly => RevocationScope::Account,
                };
                match self.backend.preview_revocation(&target, next_scope).await {
                    Ok(preview) => {
                        self.revoke_modal = Some(RevokeModalState {
                            target_account: target,
                            scope: next_scope,
                            preview,
                        });
                    }
                    Err(TuiClientError::Denied(reason)) => {
                        self.revoke_modal = None;
                        self.denial_banner = Some(reason);
                    }
                    Err(err) => {
                        self.status_message = Some(err.to_string());
                    }
                }
            }
            KeyCode::Char('y') | KeyCode::Enter => {
                let Some(modal) = self.revoke_modal.take() else {
                    return;
                };
                match self
                    .backend
                    .revoke_access(
                        &modal.target_account,
                        modal.scope,
                        true,
                        &modal.preview.binding,
                    )
                    .await
                {
                    Ok(res) => {
                        self.wipe_open_item();
                        self.denial_banner = None;
                        self.status_message = Some(format!(
                            "Revoked {} ({:?}) at r{}",
                            res.target_account, res.scope, res.revision
                        ));
                        let _ = self.refresh().await;
                    }
                    Err(TuiClientError::Denied(reason)) => {
                        self.denial_banner = Some(reason);
                    }
                    Err(err) => {
                        self.status_message = Some(err.to_string());
                    }
                }
            }
            _ => {}
        }
    }

    async fn handle_recovery_key(&mut self, key: KeyEvent) -> bool {
        match key.code {
            KeyCode::Char('i') => {
                self.denial_banner = None;
                self.status_message = None;
                match self.backend.issue_recovery().await {
                    Ok(issued) => {
                        self.recovery_status = Some(issued.status);
                        self.issued_shares = Some(issued.shares);
                        self.recovery_unlock = None;
                        self.status_message = Some(format!(
                            "Issued generation {} (5 shares held in memory)",
                            issued.generation
                        ));
                    }
                    Err(TuiClientError::Denied(reason)) => {
                        self.denial_banner = Some(reason);
                    }
                    Err(err) => {
                        self.status_message = Some(err.to_string());
                    }
                }
                true
            }
            KeyCode::Char('m') => {
                self.denial_banner = None;
                self.status_message = None;
                let next_share = self.next_unconfirmed_share();
                let Some(share) = next_share else {
                    self.status_message =
                        Some("No unconfirmed issued share available to confirm".to_owned());
                    return true;
                };
                match self.backend.confirm_recovery_share(&share).await {
                    Ok(status) => {
                        let count = status.confirmed_share_ids.len();
                        let required = status.required_confirmations;
                        self.recovery_status = Some(status);
                        self.status_message = Some(format!("Confirmed {count}/{required} shares"));
                    }
                    Err(TuiClientError::Denied(reason)) => {
                        self.denial_banner = Some(reason);
                    }
                    Err(err) => {
                        self.status_message = Some(err.to_string());
                    }
                }
                true
            }
            KeyCode::Char('d') => {
                self.denial_banner = None;
                self.status_message = None;
                let shares = self.quorum_shares_slice();
                match self.backend.drill_recovery(&shares).await {
                    Ok(status) => {
                        self.recovery_status = Some(status);
                        self.status_message = Some("3-of-5 recovery drill passed".to_owned());
                    }
                    Err(TuiClientError::Denied(reason)) => {
                        self.denial_banner = Some(reason);
                    }
                    Err(err) => {
                        self.status_message = Some(err.to_string());
                    }
                }
                true
            }
            KeyCode::Char('a') => {
                self.denial_banner = None;
                self.status_message = None;
                match self.backend.activate_recovery().await {
                    Ok(status) => {
                        self.recovery_status = Some(status);
                        self.status_message =
                            Some("Activated replacement recovery generation".to_owned());
                        let _ = self.refresh().await;
                    }
                    Err(TuiClientError::Denied(reason)) => {
                        self.denial_banner = Some(reason);
                    }
                    Err(err) => {
                        self.status_message = Some(err.to_string());
                    }
                }
                true
            }
            KeyCode::Char('k') => {
                self.denial_banner = None;
                self.status_message = None;
                match self.backend.cancel_recovery().await {
                    Ok(status) => {
                        self.recovery_status = Some(status);
                        self.issued_shares = None;
                        self.status_message =
                            Some("Cancelled pending recovery generation".to_owned());
                    }
                    Err(TuiClientError::Denied(reason)) => {
                        self.denial_banner = Some(reason);
                    }
                    Err(err) => {
                        self.status_message = Some(err.to_string());
                    }
                }
                true
            }
            KeyCode::Char('v') => {
                self.denial_banner = None;
                self.status_message = None;
                let shares = self.quorum_shares_slice();
                match self.backend.recover_quorum(&shares).await {
                    Ok(unlock) => {
                        self.recovery_unlock = Some(unlock);
                        self.status_message = Some("Recovery quorum unlocked".to_owned());
                    }
                    Err(TuiClientError::Denied(reason)) => {
                        self.recovery_unlock = None;
                        self.denial_banner = Some(reason);
                    }
                    Err(err) => {
                        self.status_message = Some(err.to_string());
                    }
                }
                true
            }
            _ => false,
        }
    }

    fn next_unconfirmed_share(&self) -> Option<RedactedShare> {
        let shares = self
            .recovery_input_shares
            .as_ref()
            .or(self.issued_shares.as_ref())?;
        let confirmed = self
            .recovery_status
            .as_ref()
            .map(|s| s.confirmed_share_ids.as_slice())
            .unwrap_or(&[]);
        for (idx, share) in shares.iter().enumerate() {
            let share_id = u8::try_from(idx + 1).ok()?;
            if !confirmed.contains(&share_id) {
                return Some(share.clone());
            }
        }
        None
    }

    fn quorum_shares_slice(&self) -> Vec<RedactedShare> {
        if let Some(input) = &self.recovery_input_shares {
            return input.clone();
        }
        self.issued_shares
            .as_ref()
            .map(|shares| shares.iter().take(3).cloned().collect())
            .unwrap_or_default()
    }

    async fn activate_selected_account(&mut self) {
        self.wipe_sensitive_state();
        self.denial_banner = None;
        self.status_message = None;
        let account = self
            .matrix
            .as_ref()
            .and_then(|m| m.rows.get(self.selected_account_idx))
            .map(|r| r.account.clone());
        let Some(account) = account else {
            return;
        };
        match self.backend.select_account(&account).await {
            Ok(()) => {
                self.status_message = Some(format!("Selected account {account}"));
            }
            Err(TuiClientError::Denied(reason)) => {
                self.denial_banner = Some(reason);
            }
            Err(err) => {
                self.status_message = Some(err.to_string());
            }
        }
        let _ = self.refresh().await;
    }

    async fn open_selected_item(&mut self) {
        self.wipe_open_item();
        self.denial_banner = None;
        self.status_message = None;
        let item_id = self
            .zone_view
            .as_ref()
            .and_then(|z| z.items.get(self.selected_item_idx))
            .map(|item| item.object_id.clone());
        let Some(item_id) = item_id else {
            return;
        };
        let result = if self.selected_zone() == Zone::PublicTown {
            self.backend.open_public_town_item(&item_id).await
        } else if let Some(object_id) = parse_object_id(&item_id) {
            self.backend.open_item(object_id).await
        } else {
            Err(TuiClientError::Denied(
                DenialReason::ItemUnavailableOrDenied,
            ))
        };
        match result {
            Ok((detail, bytes)) => {
                self.open_item = Some(OpenItemState::from_bytes(detail, bytes));
                self.active_pane = Pane::Item;
            }
            Err(TuiClientError::Denied(reason)) => {
                self.wipe_open_item();
                self.denial_banner = Some(reason);
            }
            Err(err) => {
                self.wipe_open_item();
                self.status_message = Some(err.to_string());
            }
        }
    }

    /// Handles a metadata-only [`AppEvent`] received from the backend stream.
    ///
    /// Immediately wipes and zeroizes any open item plaintext on
    /// [`AppEvent::SessionRevoked`] or [`AppEvent::SessionSwitched`].
    pub async fn handle_event(&mut self, event: AppEvent) {
        match event {
            AppEvent::SessionRevoked { reason } => {
                self.wipe_sensitive_state();
                if self.active_pane == Pane::Item {
                    self.active_pane = Pane::Zone;
                }
                let _ = self.refresh().await;
                self.denial_banner = Some(reason);
            }
            AppEvent::SessionSwitched { .. } => {
                self.wipe_sensitive_state();
                let _ = self.refresh().await;
            }
            AppEvent::RevisionChanged { .. } => {
                let had_modal = self.publish_modal.is_some() || self.revoke_modal.is_some();
                self.publish_modal = None;
                self.revoke_modal = None;
                if had_modal {
                    self.status_message =
                        Some("Authority revision changed — preview invalidated".to_owned());
                }
                if self.open_item.is_some()
                    && let Err(err) = self.backend.check_freshness().await
                {
                    self.wipe_open_item();
                    if let TuiClientError::Denied(reason) = err {
                        self.denial_banner = Some(reason);
                    }
                    if self.active_pane == Pane::Item {
                        self.active_pane = Pane::Zone;
                    }
                }
                let _ = self.refresh().await;
            }
        }
    }

    /// Wipes all sensitive UI state when the backend event stream lags or closes.
    pub async fn handle_event_stream_lagged_or_closed(&mut self, closed: bool) {
        self.wipe_sensitive_state();
        if self.active_pane == Pane::Item {
            self.active_pane = Pane::Zone;
        }
        if closed {
            self.status_message =
                Some("Event stream closed — open views wiped until reconnected".to_owned());
        } else {
            self.status_message =
                Some("Event stream lagged — open views wiped; resyncing".to_owned());
            let _ = self.refresh().await;
        }
    }
}

const fn default_audience_for_zone(zone: Zone) -> PublishAudience {
    match zone {
        Zone::PublicTown => PublishAudience::PublicTown,
        Zone::RestrictedTown => PublishAudience::RestrictedTown,
        Zone::Castle => PublishAudience::Castle,
        Zone::Keep => PublishAudience::Keep,
    }
}

fn parse_object_id(hex_id: &str) -> Option<ObjectId> {
    let raw = HEXLOWER.decode(hex_id.as_bytes()).ok()?;
    let bytes: [u8; 16] = raw.try_into().ok()?;
    Some(ObjectId::new(bytes))
}
