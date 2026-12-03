//! Application state machine and keyboard-driven controller for the TUI.

use std::fmt;
use std::sync::Arc;

use crossterm::event::{KeyCode, KeyEvent};
use data_encoding::HEXLOWER;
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

    /// Returns `true` once the user has requested exit (`q`).
    #[must_use]
    pub const fn should_quit(&self) -> bool {
        self.should_quit
    }

    /// Immediately drops and zeroizes any open decrypted item buffer.
    pub fn wipe_open_item(&mut self) {
        self.open_item = None;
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

    /// Handles a single keyboard event.
    pub async fn handle_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('q') => {
                self.wipe_open_item();
                self.should_quit = true;
            }
            KeyCode::Tab => {
                self.active_pane = match self.active_pane {
                    Pane::Matrix => Pane::Zone,
                    Pane::Zone => Pane::Item,
                    Pane::Item => Pane::Matrix,
                };
            }
            KeyCode::BackTab => {
                self.active_pane = match self.active_pane {
                    Pane::Matrix => Pane::Item,
                    Pane::Zone => Pane::Matrix,
                    Pane::Item => Pane::Zone,
                };
            }
            KeyCode::Char('1') => self.active_pane = Pane::Matrix,
            KeyCode::Char('2') => self.active_pane = Pane::Zone,
            KeyCode::Char('3') => self.active_pane = Pane::Item,
            KeyCode::Esc => {
                self.wipe_open_item();
                self.status_message = None;
                if self.active_pane == Pane::Item {
                    self.active_pane = Pane::Zone;
                }
            }
            KeyCode::Char('c') => {
                self.wipe_open_item();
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
                Pane::Item => {}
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
                Pane::Item => {}
            },
            KeyCode::Enter => match self.active_pane {
                Pane::Matrix => self.activate_selected_account().await,
                Pane::Zone => self.open_selected_item().await,
                Pane::Item => {}
            },
            _ => {}
        }
    }

    async fn activate_selected_account(&mut self) {
        self.wipe_open_item();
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
                self.wipe_open_item();
                if self.active_pane == Pane::Item {
                    self.active_pane = Pane::Zone;
                }
                let _ = self.refresh().await;
                self.denial_banner = Some(reason);
            }
            AppEvent::SessionSwitched { .. } => {
                self.wipe_open_item();
                let _ = self.refresh().await;
            }
            AppEvent::RevisionChanged { .. } => {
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
}

fn parse_object_id(hex_id: &str) -> Option<ObjectId> {
    let raw = HEXLOWER.decode(hex_id.as_bytes()).ok()?;
    let bytes: [u8; 16] = raw.try_into().ok()?;
    Some(ObjectId::new(bytes))
}
