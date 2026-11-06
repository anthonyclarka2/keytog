//! Trusted Town pin: repository DID, vault ID, and TAK `did:key`.

use crate::container::VaultId;
use crate::town::TownError;
use crate::town::keys::TakPublicKey;
use crate::town::vault::vault_id_to_string;

/// The independently trusted identity of one Town.
///
/// Construct this from trusted enrollment or caller configuration. Never
/// derive any field from a PDS response: a manifest that describes its own
/// trust root proves nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TownTrustPin {
    repository_did: String,
    vault_id: VaultId,
    vault_id_text: String,
    tak_did_key: String,
    tak_public_key: TakPublicKey,
}

impl TownTrustPin {
    /// Creates a pin from an expected repository DID, vault ID, and TAK
    /// `did:key`.
    ///
    /// # Errors
    ///
    /// Returns [`TownError::InvalidRepositoryDid`] for an empty repository DID
    /// and [`TownError::InvalidDidKey`] or [`TownError::InvalidPublicKey`] for
    /// a malformed TAK key.
    ///
    /// # Examples
    ///
    /// ```
    /// use keytog_core::container::VaultId;
    /// use keytog_core::town::{TakSigningKey, TownTrustPin};
    ///
    /// let tak = TakSigningKey::from_seed(&[1u8; 32])?;
    /// let pin = TownTrustPin::new(
    ///     "did:plc:abcdefghijklmnopqrstuvwx",
    ///     VaultId::new([0x11; 16]),
    ///     &tak.did_key(),
    /// )?;
    /// assert_eq!(pin.vault_id(), VaultId::new([0x11; 16]));
    /// # Ok::<(), keytog_core::town::TownError>(())
    /// ```
    pub fn new(
        repository_did: &str,
        vault_id: VaultId,
        tak_did_key: &str,
    ) -> Result<Self, TownError> {
        if repository_did.is_empty() {
            return Err(TownError::InvalidRepositoryDid);
        }
        let tak_public_key = TakPublicKey::from_did_key(tak_did_key)?;
        Ok(Self {
            repository_did: repository_did.to_string(),
            vault_id,
            vault_id_text: vault_id_to_string(vault_id),
            tak_did_key: tak_public_key.did_key().to_string(),
            tak_public_key,
        })
    }

    /// Returns the expected repository DID.
    #[must_use]
    pub fn repository_did(&self) -> &str {
        &self.repository_did
    }

    /// Returns the expected vault ID.
    #[must_use]
    pub fn vault_id(&self) -> VaultId {
        self.vault_id
    }

    /// Returns the canonical wire `vaultId` string.
    #[must_use]
    pub fn vault_id_text(&self) -> &str {
        &self.vault_id_text
    }

    /// Returns the canonical TAK `did:key`.
    #[must_use]
    pub fn tak_did_key(&self) -> &str {
        &self.tak_did_key
    }

    /// Returns the validated TAK public key.
    #[must_use]
    pub fn tak_public_key(&self) -> &TakPublicKey {
        &self.tak_public_key
    }
}
