//! One-use, bounded OAuth enrollment state for the beta authority.
//!
//! The future HTTPS handler must return the enrollment handle only to the
//! initiating client, retain it across the redirect, and keep it out of logs.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use data_encoding::BASE64URL_NOPAD;
use keytog_core::beta_enrollment::BetaDeviceEnrollment;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::beta_identity::{EnrollmentOAuthRoute, EnrollmentResolver};
use crate::oauth::{
    DpopKey, OAuthEnrollmentPending, VerifiedDeviceEnrollment, oauth_enrollment_complete,
};
use crate::storage::StorageError;

const ACTIVE_LIMIT: usize = 64;
pub(crate) const CALLBACK_LIFETIME: Duration = Duration::from_secs(600);
const HANDLE_BYTES: usize = 32;
const ENCODED_HANDLE_LENGTH: usize = 43;

/// Server-side registry of in-progress enrollment exchanges.
pub struct EnrollmentSessions {
    slots: Arc<Semaphore>,
    pending: Mutex<BTreeMap<[u8; 32], EnrollmentSession>>,
}

struct EnrollmentSession {
    pending: OAuthEnrollmentPending,
    dpop_key: DpopKey,
    expires: Instant,
    _slot: OwnedSemaphorePermit,
}

/// Browser destination and secret, one-use callback handle.
pub struct OpenEnrollment {
    authorization_url: String,
    handle: Zeroizing<String>,
}

impl OpenEnrollment {
    /// Returns the issuer URL the browser should open.
    #[must_use]
    pub fn authorization_url(&self) -> &str {
        &self.authorization_url
    }

    /// Returns the handle to retain for this browser redirect.
    #[must_use]
    pub fn handle(&self) -> &str {
        &self.handle
    }
}

impl EnrollmentSessions {
    /// Starts an empty registry for the current authority process.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Resolves identity and starts OAuth using a fresh session DPoP key.
    ///
    /// # Errors
    ///
    /// Rejects invalid enrollment, entropy failures, and excessive concurrency.
    pub async fn begin(
        &self,
        resolver: &EnrollmentResolver,
        route: &EnrollmentOAuthRoute<'_>,
        request: BetaDeviceEnrollment,
    ) -> Result<OpenEnrollment, StorageError> {
        self.pending
            .lock()
            .await
            .retain(|_, session| session.expires > Instant::now());
        let slot = Arc::clone(&self.slots)
            .try_acquire_owned()
            .map_err(|_| StorageError::ResourceLimit)?;

        let mut random = Zeroizing::new([0; HANDLE_BYTES]);
        getrandom::fill(random.as_mut()).map_err(|_| StorageError::Auth)?;
        let handle = Zeroizing::new(BASE64URL_NOPAD.encode(random.as_slice()));
        let digest = handle_digest(&handle)?;
        let dpop_key = DpopKey::generate()?;
        let (authorization_url, pending) = resolver
            .begin(route, request, &dpop_key)
            .await?
            .into_parts();

        let mut sessions = self.pending.lock().await;
        let std::collections::btree_map::Entry::Vacant(entry) = sessions.entry(digest) else {
            return Err(StorageError::Auth);
        };
        entry.insert(EnrollmentSession {
            pending,
            dpop_key,
            expires: Instant::now() + CALLBACK_LIFETIME,
            _slot: slot,
        });
        Ok(OpenEnrollment {
            authorization_url,
            handle,
        })
    }

    /// Exchanges a callback using the original session key and consumes the handle.
    ///
    /// # Errors
    ///
    /// Rejects expired, missing or previously consumed handles and invalid callbacks.
    pub async fn complete(
        &self,
        handle: &str,
        callback_url: &str,
    ) -> Result<VerifiedDeviceEnrollment, StorageError> {
        let digest = handle_digest(handle)?;
        let session = self
            .pending
            .lock()
            .await
            .remove(&digest)
            .ok_or(StorageError::Auth)?;
        if session.expires <= Instant::now() {
            return Err(StorageError::Auth);
        }
        oauth_enrollment_complete(session.pending, callback_url, session.dpop_key).await
    }
}

impl Default for EnrollmentSessions {
    fn default() -> Self {
        Self {
            slots: Arc::new(Semaphore::new(ACTIVE_LIMIT)),
            pending: Mutex::new(BTreeMap::new()),
        }
    }
}

fn handle_digest(handle: &str) -> Result<[u8; 32], StorageError> {
    if handle.len() != ENCODED_HANDLE_LENGTH {
        return Err(StorageError::Auth);
    }
    Ok(Sha256::digest(handle.as_bytes()).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_handle_lengths_are_rejected_before_digesting() {
        assert!(matches!(handle_digest("invalid"), Err(StorageError::Auth)));
        let handle = BASE64URL_NOPAD.encode(&[42; HANDLE_BYTES]);
        assert!(handle_digest(&handle).is_ok());
    }
}
