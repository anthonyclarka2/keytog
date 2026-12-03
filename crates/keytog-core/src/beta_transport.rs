//! Per-request P-256 signed authentication for beta HTTPS content transport.

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::castle::{DevicePublicKey, DeviceSigningKey};
use crate::datamodel;
use crate::town::Bytes;

const VERSION: u8 = 1;

/// Domain separation prefix for beta HTTPS content requests.
pub const CONTENT_REQUEST_DOMAIN: &[u8] = b"keytog/beta-content-request/v1\0";

/// Maximum accepted clock skew in seconds for signed content requests.
pub const CONTENT_REQUEST_MAX_SKEW_SECONDS: u64 = 60;

/// A failed content-transport authentication check.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("invalid beta content request authentication")]
pub struct TransportAuthError;

/// A self-signed, replay-bounded HTTP request authentication envelope.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SignedContentRequest {
    version: u8,
    vault_id: String,
    account: String,
    method: String,
    path: String,
    body_sha256: String,
    timestamp_unix: String,
    nonce: String,
    signing_key: String,
    signature: Bytes,
}

impl SignedContentRequest {
    /// Signs an HTTP request with the device's P-256 signing key.
    ///
    /// # Errors
    ///
    /// Rejects malformed fields, entropy failure, or signing failure.
    pub fn sign(
        vault_id: &str,
        account: &str,
        method: &str,
        path: &str,
        body: &[u8],
        timestamp_unix: u64,
        signer: &DeviceSigningKey,
    ) -> Result<Self, TransportAuthError> {
        let mut nonce_bytes = [0u8; 16];
        getrandom::fill(&mut nonce_bytes).map_err(|_| TransportAuthError)?;
        let digest = Sha256::digest(body);
        let mut request = Self {
            version: VERSION,
            vault_id: vault_id.to_owned(),
            account: account.to_owned(),
            method: method.to_owned(),
            path: path.to_owned(),
            body_sha256: HEXLOWER.encode(&digest),
            timestamp_unix: timestamp_unix.to_string(),
            nonce: HEXLOWER.encode(&nonce_bytes),
            signing_key: signer.did_key(),
            signature: Bytes::new(Vec::new()),
        };
        request.check_fields()?;
        request.signature = Bytes::new(
            signer
                .sign_message(&request.signing_message()?)
                .map_err(|_| TransportAuthError)?
                .to_vec(),
        );
        Ok(request)
    }

    /// Verifies the request binding, timestamp skew, body digest, and low-S P-256
    /// signature, returning the verified Unix timestamp.
    ///
    /// # Errors
    ///
    /// Rejects mismatched bindings, stale timestamps, invalid nonces, or bad
    /// signatures.
    pub fn verify(
        &self,
        expected_vault_id: &str,
        expected_method: &str,
        expected_path: &str,
        body: &[u8],
        now_unix: u64,
    ) -> Result<u64, TransportAuthError> {
        self.check_fields()?;
        if self.vault_id != expected_vault_id
            || self.method != expected_method
            || self.path != expected_path
        {
            return Err(TransportAuthError);
        }
        let expected_digest = HEXLOWER.encode(&Sha256::digest(body));
        if self.body_sha256 != expected_digest {
            return Err(TransportAuthError);
        }
        let ts = self.timestamp_unix()?;
        if ts.abs_diff(now_unix) > CONTENT_REQUEST_MAX_SKEW_SECONDS {
            return Err(TransportAuthError);
        }
        let key =
            DevicePublicKey::from_did_key(&self.signing_key).map_err(|_| TransportAuthError)?;
        if key.did_key() != self.signing_key || self.signature.as_slice().len() != 64 {
            return Err(TransportAuthError);
        }
        key.verify_low_s(&self.signing_message()?, self.signature.as_slice())
            .map_err(|_| TransportAuthError)?;
        Ok(ts)
    }

    /// Returns the vault identifier bound to this request.
    #[must_use]
    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    /// Returns the claimed account DID (empty string for account-free recovery).
    #[must_use]
    pub fn account(&self) -> &str {
        &self.account
    }

    /// Returns the signing device's `did:key`.
    #[must_use]
    pub fn signing_key(&self) -> &str {
        &self.signing_key
    }

    /// Returns the 32-char lowercase hex replay nonce.
    #[must_use]
    pub fn nonce(&self) -> &str {
        &self.nonce
    }

    /// Parses the positive decimal timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`TransportAuthError`] if the timestamp is malformed or zero.
    pub fn timestamp_unix(&self) -> Result<u64, TransportAuthError> {
        let parsed: u64 = self
            .timestamp_unix
            .parse()
            .map_err(|_| TransportAuthError)?;
        if parsed == 0 || parsed.to_string() != self.timestamp_unix {
            return Err(TransportAuthError);
        }
        Ok(parsed)
    }

    fn check_fields(&self) -> Result<(), TransportAuthError> {
        if self.version != VERSION
            || self.vault_id.is_empty()
            || !matches!(self.method.as_str(), "GET" | "POST" | "PUT")
            || !self.path.starts_with('/')
            || self.body_sha256.len() != 64
            || !self
                .body_sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || self.nonce.len() != 32
            || !self
                .nonce
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || self.signing_key.is_empty()
        {
            return Err(TransportAuthError);
        }
        let _ = self.timestamp_unix()?;
        Ok(())
    }

    fn signing_message(&self) -> Result<Vec<u8>, TransportAuthError> {
        let unsigned = json!({
            "version": self.version,
            "vaultId": self.vault_id,
            "account": self.account,
            "method": self.method,
            "path": self.path,
            "bodySha256": self.body_sha256,
            "timestampUnix": self.timestamp_unix,
            "nonce": self.nonce,
            "signingKey": self.signing_key,
        });
        let encoded = datamodel::drisl_bytes(&unsigned).map_err(|_| TransportAuthError)?;
        let mut message = Vec::with_capacity(CONTENT_REQUEST_DOMAIN.len() + encoded.len());
        message.extend_from_slice(CONTENT_REQUEST_DOMAIN);
        message.extend_from_slice(&encoded);
        Ok(message)
    }
}
