//! Manifest and Publisher delegation construction.

use crate::container::VaultId;
use crate::town::Bytes;
use crate::town::keys::{PublisherPublicKey, TakSigningKey};
use crate::town::model::{ManifestTak, PublisherDelegation, TownManifest, to_value};
use crate::town::sign::sign_record;
use crate::town::timestamp::format_timestamp;
use crate::town::validate::{
    check_delegation_overlaps, check_safe_integer, validate_delegation, validate_manifest,
};
use crate::town::vault::vault_id_to_string;
use crate::town::{
    DELEGATION_TYPE, MANIFEST_TYPE, MAX_SAFE_INTEGER, SCOPE, TownError, TownTrustPin, ZONE,
};

impl TownManifest {
    /// Creates a TAK-signed manifest.
    ///
    /// A fresh manifest uses `manifest_seq = 1`; later revisions go through
    /// [`Self::revise`]. Every supplied delegation must already be TAK-signed
    /// for this pin's repository and vault.
    ///
    /// # Errors
    ///
    /// Returns [`TownError::TakSignerMismatch`] when the signer is not the
    /// pinned TAK, [`TownError::InvalidManifestSequence`] for sequence zero,
    /// or a delegation/CID/timestamp error for malformed input.
    pub fn new(
        trust_pin: &TownTrustPin,
        manifest_seq: u64,
        now_unix: u64,
        tak_signer: &TakSigningKey,
        publisher_delegations: Vec<PublisherDelegation>,
    ) -> Result<Self, TownError> {
        if tak_signer.did_key() != trust_pin.tak_did_key() {
            return Err(TownError::TakSignerMismatch);
        }
        if manifest_seq != 1 {
            return Err(TownError::InvalidManifestSequence);
        }
        check_safe_integer(manifest_seq, TownError::ManifestSequenceOutOfRange)?;

        let mut states = Vec::with_capacity(publisher_delegations.len());
        for delegation in &publisher_delegations {
            states.push(validate_delegation(delegation, trust_pin)?);
        }
        check_delegation_overlaps(&states)?;

        let created_at = format_timestamp(now_unix)?;
        let mut manifest = Self {
            record_type: MANIFEST_TYPE.to_string(),
            vault_id: trust_pin.vault_id_text().to_string(),
            zone: ZONE.to_string(),
            manifest_seq,
            tak: ManifestTak {
                key: trust_pin.tak_did_key().to_string(),
                public_key: Bytes::new(trust_pin.tak_public_key().to_sec1_compressed().to_vec()),
            },
            publisher_delegations,
            created_at,
            signatures: Vec::new(),
        };
        let value = to_value(&manifest)?;
        manifest.signatures.push(sign_record(
            &value,
            tak_signer,
            now_unix,
            trust_pin.repository_did(),
        )?);
        Ok(manifest)
    }

    /// Returns a revised manifest that appends delegations and increments
    /// `manifestSeq`.
    ///
    /// The current manifest is verified against the pin first. Prior
    /// delegations are retained in order; new ones are appended. The revision
    /// is always signed by the pinned TAK.
    ///
    /// # Errors
    ///
    /// Returns the same validation errors as [`Self::new`], plus
    /// [`TownError::ManifestSequenceOutOfRange`] if the sequence cannot be
    /// incremented.
    pub fn revise(
        &self,
        trust_pin: &TownTrustPin,
        now_unix: u64,
        tak_signer: &TakSigningKey,
        additional: Vec<PublisherDelegation>,
    ) -> Result<Self, TownError> {
        if tak_signer.did_key() != trust_pin.tak_did_key() {
            return Err(TownError::TakSignerMismatch);
        }
        let current = validate_manifest(self, trust_pin)?;

        let mut states = current.delegations;
        for delegation in &additional {
            states.push(validate_delegation(delegation, trust_pin)?);
        }
        check_delegation_overlaps(&states)?;

        let next_seq = self
            .manifest_seq
            .checked_add(1)
            .ok_or(TownError::ManifestSequenceOutOfRange)?;
        if next_seq > MAX_SAFE_INTEGER {
            return Err(TownError::ManifestSequenceOutOfRange);
        }

        let created_at = format_timestamp(now_unix)?;
        let mut manifest = Self {
            record_type: MANIFEST_TYPE.to_string(),
            vault_id: self.vault_id.clone(),
            zone: ZONE.to_string(),
            manifest_seq: next_seq,
            tak: self.tak.clone(),
            publisher_delegations: self.publisher_delegations.clone(),
            created_at,
            signatures: Vec::new(),
        };
        manifest.publisher_delegations.extend(additional);
        let value = to_value(&manifest)?;
        manifest.signatures.push(sign_record(
            &value,
            tak_signer,
            now_unix,
            trust_pin.repository_did(),
        )?);
        Ok(manifest)
    }
}

impl PublisherDelegation {
    /// Creates a TAK-signed `town.write` delegation.
    ///
    /// `repository_did` is bound into the delegation's content CID; it must be
    /// the repository that will hold the manifest.
    ///
    /// # Errors
    ///
    /// Returns [`TownError::DelegationInterval`] when `not_before` is after
    /// `not_after`, [`TownError::DelegationIntervalOutOfRange`] for unsafe
    /// integers, or a signing/timestamp error.
    pub fn new(
        vault_id: VaultId,
        repository_did: &str,
        publisher: &PublisherPublicKey,
        not_before: u64,
        not_after: u64,
        tak_signer: &TakSigningKey,
    ) -> Result<Self, TownError> {
        Self::build(
            vault_id,
            repository_did,
            publisher.did_key().to_string(),
            not_before,
            not_after,
            None,
            tak_signer,
        )
    }

    /// Creates a delegation from a publisher `did:key`.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::new`], plus
    /// [`TownError::InvalidDidKey`] or [`TownError::InvalidPublicKey`] for a
    /// malformed publisher key.
    pub fn from_did_key(
        vault_id: VaultId,
        repository_did: &str,
        publisher_did_key: &str,
        not_before: u64,
        not_after: u64,
        tak_signer: &TakSigningKey,
    ) -> Result<Self, TownError> {
        let publisher = PublisherPublicKey::from_did_key(publisher_did_key)?;
        Self::new(
            vault_id,
            repository_did,
            &publisher,
            not_before,
            not_after,
            tak_signer,
        )
    }

    /// Creates a TAK-signed revocation entry for an existing publisher key.
    ///
    /// Revocation is an appended same-key delegation carrying `revokedAt`.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::new`].
    pub fn revocation(
        vault_id: VaultId,
        repository_did: &str,
        publisher: &PublisherPublicKey,
        not_before: u64,
        not_after: u64,
        revoked_at: u64,
        tak_signer: &TakSigningKey,
    ) -> Result<Self, TownError> {
        Self::build(
            vault_id,
            repository_did,
            publisher.did_key().to_string(),
            not_before,
            not_after,
            Some(revoked_at),
            tak_signer,
        )
    }

    /// Creates a revocation entry from a publisher `did:key`.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::revocation`].
    pub fn revocation_from_did_key(
        vault_id: VaultId,
        repository_did: &str,
        publisher_did_key: &str,
        not_before: u64,
        not_after: u64,
        revoked_at: u64,
        tak_signer: &TakSigningKey,
    ) -> Result<Self, TownError> {
        let publisher = PublisherPublicKey::from_did_key(publisher_did_key)?;
        Self::revocation(
            vault_id,
            repository_did,
            &publisher,
            not_before,
            not_after,
            revoked_at,
            tak_signer,
        )
    }

    fn build(
        vault_id: VaultId,
        repository_did: &str,
        publisher_did_key: String,
        not_before: u64,
        not_after: u64,
        revoked_at: Option<u64>,
        tak_signer: &TakSigningKey,
    ) -> Result<Self, TownError> {
        check_safe_integer(not_before, TownError::DelegationIntervalOutOfRange)?;
        check_safe_integer(not_after, TownError::DelegationIntervalOutOfRange)?;
        if not_before > not_after {
            return Err(TownError::DelegationInterval);
        }
        if let Some(revoked_at) = revoked_at {
            check_safe_integer(revoked_at, TownError::DelegationIntervalOutOfRange)?;
        }
        let mut delegation = Self {
            record_type: DELEGATION_TYPE.to_string(),
            vault_id: vault_id_to_string(vault_id),
            key: publisher_did_key,
            scope: SCOPE.to_string(),
            not_before,
            not_after,
            revoked_at,
            signatures: Vec::new(),
        };
        let value = to_value(&delegation)?;
        delegation
            .signatures
            .push(sign_record(&value, tak_signer, not_before, repository_did)?);
        Ok(delegation)
    }
}
