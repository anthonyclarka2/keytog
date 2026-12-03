//! Terminal user interface for `keytog` beta vaults.
//!
//! Provides [`TuiApp`] over [`TuiBackend`] (supporting both in-process
//! [`keytog_app::AppSession`] and loopback `keytog-api` over HTTP/SSE) and
//! a Ratatui renderer targeting `80x24` terminals and larger.

pub mod app;
pub mod client;
pub mod ui;

pub use app::{OpenItemState, Pane, PublishModalState, RevokeModalState, TuiApp};
pub use client::{ApiBackend, InProcessBackend, TuiBackend, TuiClientError};
pub use ui::render;
