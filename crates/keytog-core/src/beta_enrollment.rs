//! Signed device bindings for beta account enrollment.
//!
//! These requests bind public keys to an account, vault, and authority
//! revision. Verifying the signature proves possession of the signing key.
//! OAuth separately proves control of the account.

use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

use crate::castle::{DevicePublicKey, DeviceSigningKey};
use crate::datamodel;
use crate::keys::XWingPublicKey;
use crate::town::Bytes;

const VERSION: u8 = 1;
const DOMAIN: &[u8] = b"keytog/beta-device-enrollment/v1\0";

/// An unverified, self-signed beta enrollment request.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct BetaDeviceEnrollment {
    version: u8,
    vault_id: String,
    account: String,
    revision: String,
    signing_key: String,
    wrap_key: Bytes,
    signature: Bytes,
}

/// The enrollment request could not be created or verified.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("invalid beta device enrollment")]
pub struct EnrollmentError;

impl BetaDeviceEnrollment {
    /// Signs a request with the device key and the selected public wrap key.
    ///
    /// # Errors
    ///
    /// Rejects an invalid binding, encoding, or failed signature.
    pub fn sign(
        vault_id: &str,
        account: &str,
        revision: u64,
        signer: &DeviceSigningKey,
        wrap_key: &XWingPublicKey,
    ) -> Result<Self, EnrollmentError> {
        let mut request = Self {
            version: VERSION,
            vault_id: vault_id.to_owned(),
            account: account.to_owned(),
            revision: revision.to_string(),
            signing_key: signer.did_key(),
            wrap_key: Bytes::new(wrap_key.to_bytes().to_vec()),
            signature: Bytes::new(Vec::new()),
        };
        request.check_fields()?;
        request.signature = Bytes::new(
            signer
                .sign_message(&request.signing_message()?)
                .map_err(|_| EnrollmentError)?
                .to_vec(),
        );
        Ok(request)
    }

    /// Checks the request's encoding, public keys and device signature.
    ///
    /// # Errors
    ///
    /// Rejects malformed requests and invalid signatures.
    pub fn verify(&self) -> Result<(), EnrollmentError> {
        self.check_fields()?;
        let key = DevicePublicKey::from_did_key(&self.signing_key).map_err(|_| EnrollmentError)?;
        if key.did_key() != self.signing_key || self.signature.as_slice().len() != 64 {
            return Err(EnrollmentError);
        }
        key.verify_low_s(&self.signing_message()?, self.signature.as_slice())
            .map_err(|_| EnrollmentError)
    }

    /// Returns the request's vault identifier.
    #[must_use]
    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    /// Returns the requested account DID.
    #[must_use]
    pub fn account(&self) -> &str {
        &self.account
    }

    /// Returns the requested signing DID key, which identifies the device.
    #[must_use]
    pub fn signing_key(&self) -> &str {
        &self.signing_key
    }

    /// Parses the signed authority revision.
    ///
    /// # Errors
    ///
    /// Rejects a zero or noncanonical revision.
    pub fn revision(&self) -> Result<u64, EnrollmentError> {
        let revision: u64 = self.revision.parse().map_err(|_| EnrollmentError)?;
        if revision == 0 || revision.to_string() != self.revision {
            return Err(EnrollmentError);
        }
        Ok(revision)
    }

    /// Parses the device's public wrapping key.
    ///
    /// # Errors
    ///
    /// Rejects an invalid XWing public key.
    pub fn wrap_key(&self) -> Result<XWingPublicKey, EnrollmentError> {
        XWingPublicKey::try_from(self.wrap_key.as_slice()).map_err(|_| EnrollmentError)
    }

    fn check_fields(&self) -> Result<(), EnrollmentError> {
        if self.version != VERSION
            || self.vault_id.is_empty()
            || self.vault_id.len() > 128
            || self
                .vault_id
                .bytes()
                .any(|byte| byte.is_ascii_control() || matches!(byte, b'/' | b'\\' | b'?' | b'#'))
            || !valid_account_did(&self.account)
        {
            return Err(EnrollmentError);
        }
        self.revision()?;
        self.wrap_key()?;
        Ok(())
    }

    fn signing_message(&self) -> Result<Vec<u8>, EnrollmentError> {
        let canonical = datamodel::drisl_bytes(&json!({
            "version": self.version,
            "vaultId": self.vault_id,
            "account": self.account,
            "revision": self.revision,
            "signingKey": self.signing_key,
            "wrapKey": self.wrap_key,
        }))
        .map_err(|_| EnrollmentError)?;
        let mut message = DOMAIN.to_vec();
        message.extend_from_slice(&canonical);
        Ok(message)
    }
}

pub(crate) fn valid_account_did(did: &str) -> bool {
    if did.len() > 256 {
        return false;
    }
    let Some((method, identifier)) = did
        .strip_prefix("did:")
        .and_then(|rest| rest.split_once(':'))
    else {
        return false;
    };
    if method.is_empty()
        || !method
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        || identifier.is_empty()
        || identifier.ends_with(':')
    {
        return false;
    }
    let mut bytes = identifier.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b'%' => {
                if !bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit())
                    || !bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit())
                {
                    return false;
                }
            }
            b'.' | b'-' | b'_' | b':' => {}
            byte if byte.is_ascii_alphanumeric() => {}
            _ => return false,
        }
    }
    true
}
