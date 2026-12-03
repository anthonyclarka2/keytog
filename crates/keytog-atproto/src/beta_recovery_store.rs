//! Durable beta recovery ceremonies and the active account-independent principal.

use std::collections::BTreeSet;

use keytog_core::beta_access::Permission;
use keytog_core::beta_enrollment::BetaDeviceEnrollment;
use keytog_core::beta_recovery::{RecoveryError, RecoveryGeneration};
use keytog_core::castle::{DeviceSigningKey, DeviceWrapKey};
use keytog_core::keys::RootSeed;
use keytog_core::shamir::{DEFAULT_SHARE_COUNT, DEFAULT_THRESHOLD, Share, split};
use keytog_core::town::Bytes;
use keytog_core::wrap::{KeyEnvelope, open_secret, seal_secret};
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroizing;

use crate::storage::{RecordWrite, StorageAdapter, StorageError};

use super::{
    AccessSnapshot, AccessStoreError, ContentError, LocalDevice, ProtectedContent, authenticate,
};

const COLLECTION: &str = "dev.keytog.betaRecoveryState";
const KEY: &str = "self";
const DOMAIN: &[u8] = b"keytog/beta-recovery-credential/v1\0";

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecoveryState {
    #[serde(rename = "$type")]
    record_type: String,
    active: Option<Descriptor>,
    pending: Option<Pending>,
}

impl RecoveryState {
    fn initial() -> Self {
        Self {
            record_type: COLLECTION.to_owned(),
            active: None,
            pending: None,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Descriptor {
    generation: RecoveryGeneration,
    device: BetaDeviceEnrollment,
    signer_envelope: Bytes,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Pending {
    descriptor: Descriptor,
    confirmations: BTreeSet<u8>,
    drilled: bool,
}

/// Read-only metadata summary of durable beta recovery state.
///
/// Never contains share bytes or recovery key material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryStatus {
    /// Active recovery generation number, if one has been activated.
    pub active_generation: Option<u64>,
    /// Pending replacement generation number, if an issuance is in progress.
    pub pending_generation: Option<u64>,
    /// Confirmed share IDs (1..=5) for the pending generation.
    pub confirmed_share_ids: Vec<u8>,
    /// Whether the 3-of-5 recovery drill has passed for the pending generation.
    pub drilled: bool,
}

/// Principal capability recovered from the current recovery shares.
pub struct RecoveredAuthority {
    identity: String,
    signer: DeviceSigningKey,
    wrap: DeviceWrapKey,
}

impl RecoveredAuthority {
    /// Borrows the account-independent capability for a current authority operation.
    #[must_use]
    pub fn device(&self) -> LocalDevice<'_> {
        LocalDevice {
            account: &self.identity,
            signer: &self.signer,
            wrapping: &self.wrap,
        }
    }
}

impl ProtectedContent<'_> {
    /// Reads metadata-only recovery ceremony status without exposing share bytes.
    ///
    /// # Errors
    ///
    /// Propagates storage or malformed recovery record errors.
    pub async fn recovery_status(&self) -> Result<RecoveryStatus, ContentError> {
        let Some(state) = self.read_recovery().await? else {
            return Ok(RecoveryStatus {
                active_generation: None,
                pending_generation: None,
                confirmed_share_ids: Vec::new(),
                drilled: false,
            });
        };
        Ok(RecoveryStatus {
            active_generation: state.active.map(|active| active.generation.number()),
            pending_generation: state
                .pending
                .as_ref()
                .map(|pending| pending.descriptor.generation.number()),
            confirmed_share_ids: state
                .pending
                .as_ref()
                .map(|pending| pending.confirmations.iter().copied().collect())
                .unwrap_or_default(),
            drilled: state
                .pending
                .as_ref()
                .is_some_and(|pending| pending.drilled),
        })
    }

    /// Creates and durably stages a fresh set and returns the five issued shares.
    ///
    /// # Errors
    ///
    /// Rejects a stale revision, non-principal, pending ceremony or fenced authority.
    pub async fn issue_recovery(
        &self,
        expected: u64,
        principal: &LocalDevice<'_>,
    ) -> Result<(u64, Vec<Share>), ContentError> {
        let mut snapshot = self.recovery_admin(expected, principal).await?;
        let loaded = self.read_recovery().await?;
        let create = loaded.is_none();
        let mut state = loaded.unwrap_or_else(RecoveryState::initial);
        if state.pending.is_some() {
            return Err(ContentError::Conflict);
        }
        let generation = match &state.active {
            Some(active) => active
                .generation
                .number()
                .checked_add(1)
                .ok_or(ContentError::Conflict)?,
            None => 1,
        };
        let seed = RootSeed::generate().map_err(|_| ContentError::Binding)?;
        let shares = split(&seed, DEFAULT_THRESHOLD, DEFAULT_SHARE_COUNT)
            .map_err(|_| RecoveryError::InvalidShares)?;
        let generation = RecoveryGeneration::from_issued(generation, &seed, &shares)?;
        let mut signing_seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(signing_seed.as_mut()).map_err(|_| ContentError::Binding)?;
        let signer =
            DeviceSigningKey::from_seed(&signing_seed).map_err(|_| ContentError::Binding)?;
        let identity = signer.did_key();
        let device = BetaDeviceEnrollment::sign(
            self.authority.vault_id(),
            &identity,
            expected,
            &signer,
            &generation.public_key()?,
        )
        .map_err(|_| ContentError::Binding)?;
        let signer_envelope = seal_secret(
            &generation.public_key()?,
            &signing_seed,
            &credential_aad(device.vault_id(), generation.number(), &identity)?,
        )
        .map_err(|_| ContentError::Binding)?;
        state.pending = Some(Pending {
            descriptor: Descriptor {
                generation,
                device,
                signer_envelope: Bytes::new(signer_envelope.to_bytes().to_vec()),
            },
            confirmations: BTreeSet::new(),
            drilled: false,
        });
        let revision = self
            .commit(
                expected,
                &mut snapshot,
                vec![recovery_write(&state, create)?],
            )
            .await?;
        Ok((revision, shares))
    }

    /// Records a locally checked issued share without retaining the file.
    ///
    /// # Errors
    ///
    /// Rejects stale or unauthorized changes, duplicate or changed share files.
    pub async fn confirm_recovery(
        &self,
        expected: u64,
        principal: &LocalDevice<'_>,
        share: &Share,
    ) -> Result<u64, ContentError> {
        let mut snapshot = self.recovery_admin(expected, principal).await?;
        let mut state = self.read_recovery().await?.ok_or(ContentError::Conflict)?;
        let pending = state.pending.as_mut().ok_or(ContentError::Conflict)?;
        pending.descriptor.generation.verify_file(share)?;
        if !pending.confirmations.insert(share.id()) {
            return Err(RecoveryError::DuplicateConfirmation.into());
        }
        self.commit(
            expected,
            &mut snapshot,
            vec![recovery_write(&state, false)?],
        )
        .await
    }

    /// Proves that three of the issued shares recover the pending capability.
    ///
    /// The drill records proof without returning or activating the credential.
    ///
    /// # Errors
    ///
    /// Rejects stale state, missing pending generations or an incorrect quorum.
    pub async fn drill_recovery(
        &self,
        expected: u64,
        shares: &[Share],
    ) -> Result<u64, ContentError> {
        let mut snapshot = self.snapshot(expected).await?;
        let mut state = self.read_recovery().await?.ok_or(ContentError::Conflict)?;
        let pending = state.pending.as_mut().ok_or(ContentError::Conflict)?;
        pending
            .descriptor
            .unlock(self.authority.vault_id(), shares)?;
        pending.drilled = true;
        self.commit(
            expected,
            &mut snapshot,
            vec![recovery_write(&state, false)?],
        )
        .await
    }

    /// Discards a pending set while preserving any current recovery generation.
    ///
    /// # Errors
    ///
    /// Rejects stale, unauthorized, or absent pending ceremonies.
    pub async fn cancel_recovery(
        &self,
        expected: u64,
        principal: &LocalDevice<'_>,
    ) -> Result<u64, ContentError> {
        let mut snapshot = self.recovery_admin(expected, principal).await?;
        let mut state = self.read_recovery().await?.ok_or(ContentError::Conflict)?;
        state.pending.take().ok_or(ContentError::Conflict)?;
        self.commit(
            expected,
            &mut snapshot,
            vec![recovery_write(&state, false)?],
        )
        .await
    }

    /// Activates a verified set and atomically retires any prior recovery wraps.
    ///
    /// # Errors
    ///
    /// Rejects stale or unauthorized changes, a missing drill or confirmation,
    /// or failure to re-encrypt any currently served item.
    pub async fn activate_recovery(
        &self,
        expected: u64,
        principal: &LocalDevice<'_>,
    ) -> Result<u64, ContentError> {
        let (mut snapshot, state, records) = {
            let _transaction = self.authority.transaction.lock().await;
            let mut snapshot = self.recovery_admin(expected, principal).await?;
            let mut state = self.read_recovery().await?.ok_or(ContentError::Conflict)?;
            let pending = state.pending.take().ok_or(ContentError::Conflict)?;
            if !pending.drilled || pending.confirmations.len() != usize::from(DEFAULT_SHARE_COUNT) {
                return Err(RecoveryError::NotReady.into());
            }
            let old = state
                .active
                .as_ref()
                .map(|active| active.device.signing_key());
            let replacement = pending.descriptor.device.signing_key();
            snapshot
                .policy
                .replace_recovery_principal(
                    principal.account,
                    &principal.signer.did_key(),
                    old,
                    replacement,
                )
                .map_err(AccessStoreError::from)?;
            if let Some(old) = old {
                snapshot.device_keys.remove(old);
            }
            snapshot
                .device_keys
                .insert(replacement.to_owned(), pending.descriptor.device.clone());
            state.active = Some(pending.descriptor);
            (snapshot, state, self.inventory().await?)
        };
        let mut writes = self
            .stage_replacements(&snapshot, principal, records, None)
            .await?;
        writes.push(recovery_write(&state, false)?);
        self.commit(expected, &mut snapshot, writes).await
    }

    /// Recovers the current account-independent principal from three local shares.
    ///
    /// # Errors
    ///
    /// Rejects absent, superseded, mixed or invalid share sets.
    pub async fn recover(&self, shares: &[Share]) -> Result<RecoveredAuthority, ContentError> {
        let _transaction = self.authority.transaction.lock().await;
        let state = self.read_recovery().await?.ok_or(ContentError::Denied)?;
        let descriptor = state.active.ok_or(ContentError::Denied)?;
        let recovered = descriptor.unlock(self.authority.vault_id(), shares)?;
        let snapshot = self.authority.current().await?;
        let device = recovered.device();
        authenticate(&snapshot, &device)?;
        Ok(recovered)
    }

    async fn recovery_admin(
        &self,
        expected: u64,
        principal: &LocalDevice<'_>,
    ) -> Result<AccessSnapshot, ContentError> {
        let snapshot = self.snapshot(expected).await?;
        let signer = authenticate(&snapshot, principal)?;
        if snapshot.policy.pending_revocation().is_some()
            || !snapshot
                .policy
                .allows(principal.account, &signer, Permission::Administer)
        {
            return Err(ContentError::Denied);
        }
        Ok(snapshot)
    }

    async fn read_recovery(&self) -> Result<Option<RecoveryState>, ContentError> {
        let Some(record) = self.authority.replica.get_record(COLLECTION, KEY).await? else {
            return Ok(None);
        };
        let state: RecoveryState =
            serde_json::from_value(record.value).map_err(StorageError::from)?;
        if state.record_type != COLLECTION {
            return Err(ContentError::Binding);
        }
        Ok(Some(state))
    }
}

impl Descriptor {
    fn unlock(&self, vault_id: &str, shares: &[Share]) -> Result<RecoveredAuthority, ContentError> {
        let identity = self.device.signing_key();
        if self.device.vault_id() != vault_id
            || self.device.account() != identity
            || self.device.verify().is_err()
        {
            return Err(ContentError::Binding);
        }
        let seed = self.generation.reconstruct(shares)?;
        let wrap = DeviceWrapKey::from_seed(seed.expose_secret());
        if self.device.wrap_key().map_err(|_| ContentError::Binding)? != wrap.public_key() {
            return Err(ContentError::Binding);
        }
        let envelope = KeyEnvelope::from_bytes(self.signer_envelope.as_slice())
            .map_err(|_| ContentError::Binding)?;
        let signing_seed = open_secret(
            &wrap.private_key(),
            &envelope,
            &credential_aad(vault_id, self.generation.number(), identity)?,
        )
        .map_err(|_| ContentError::Binding)?;
        let signer =
            DeviceSigningKey::from_seed(&signing_seed).map_err(|_| ContentError::Binding)?;
        if signer.did_key() != identity {
            return Err(ContentError::Binding);
        }
        Ok(RecoveredAuthority {
            identity: identity.to_owned(),
            signer,
            wrap,
        })
    }
}

fn credential_aad(vault_id: &str, generation: u64, device: &str) -> Result<Vec<u8>, ContentError> {
    let value =
        json!({"vaultId": vault_id, "generation": generation.to_string(), "device": device});
    let encoded = keytog_core::datamodel::drisl_bytes(&value).map_err(|_| ContentError::Binding)?;
    let mut bytes = DOMAIN.to_vec();
    bytes.extend_from_slice(&encoded);
    Ok(bytes)
}

fn recovery_write(state: &RecoveryState, create: bool) -> Result<RecordWrite, StorageError> {
    let collection = COLLECTION.to_owned();
    let rkey = KEY.to_owned();
    let value = serde_json::to_value(state)?;
    Ok(if create {
        RecordWrite::Create {
            collection,
            rkey,
            value,
        }
    } else {
        RecordWrite::Put {
            collection,
            rkey,
            value,
        }
    })
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;

    #[test]
    fn recovery_credential_aad_matches_independent_drisl_vector() {
        let aad = credential_aad(
            "0192f03a-7c8b-7000-8000-112233445566",
            3,
            "did:key:zDnaeQa8zprPhHA7Yuxcgc2Uh6XNQgaKjmFZE4EaA9fk5svmJ",
        )
        .unwrap();
        // Encoded with @atproto/lex-cbor 0.1.7, then hashed with Node crypto.
        assert_eq!(
            data_encoding::HEXLOWER.encode(&Sha256::digest(aad)),
            "7cafd46fd4a3b6ebd0efdea9e9a9dffeef2911f8517bd908e7b191d48a37c655"
        );
    }
}
