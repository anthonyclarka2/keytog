//! Private, local persistence for the owner-operated beta authority.
//!
//! This store is for trusted authority code. It accepts already authenticated
//! policy edits and does not provide network authentication or protect against
//! rollback of the authority's own disk.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use keytog_core::beta_access::{AccessError, AccessState, Admission, Permission, Revocation, Zone};
use keytog_core::beta_enrollment::BetaDeviceEnrollment;
use keytog_core::beta_item::ItemAudience;
use keytog_core::keys::XWingPublicKey;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::Mutex;

use crate::local::LocalReplicaAdapter;
use crate::oauth::VerifiedDeviceEnrollment;
use crate::storage::{RecordWrite, StorageAdapter, StorageError};

#[path = "beta_content.rs"]
pub mod content;

pub(crate) const COLLECTION: &str = "dev.keytog.betaAuthorityState";
pub(crate) const RKEY: &str = "self";
const VERSION: u8 = 1;

/// A failed authority store operation.
#[derive(Debug, Error)]
pub enum AccessStoreError {
    /// The expected durable revision is no longer current.
    #[error("authority revision has changed")]
    Conflict,
    /// The directory has no supported beta authority record.
    #[error("unsupported beta authority format")]
    UnsupportedFormat,
    /// The verified request belongs to another vault or revision.
    #[error("enrollment does not match this vault and revision")]
    EnrollmentBinding,
    /// The storage revision cannot be advanced.
    #[error("authority revision exhausted")]
    RevisionExhausted,
    /// The policy rejected the transition.
    #[error(transparent)]
    Policy(#[from] AccessError),
    /// The local adapter failed.
    #[error(transparent)]
    Storage(#[from] StorageError),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct StateRecord<Policy, Keys> {
    #[serde(rename = "$type")]
    record_type: String,
    version: u8,
    revision: String,
    repository_did: String,
    vault_id: String,
    policy: Policy,
    #[serde(default)]
    device_keys: Keys,
}

/// Policy and durable revision read together.
pub struct AccessSnapshot {
    revision: u64,
    policy: AccessState,
    device_keys: BTreeMap<String, BetaDeviceEnrollment>,
}

impl AccessSnapshot {
    /// Returns the durable revision, which survives restart.
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns the policy at this revision.
    ///
    /// Recheck the current authority before delivering protected data.
    #[must_use]
    pub fn policy(&self) -> &AccessState {
        &self.policy
    }
    /// Returns the keys for a currently approved device at this revision.
    #[must_use]
    pub fn device_key(&self, device: &str) -> Option<&BetaDeviceEnrollment> {
        self.device_keys
            .get(device)
            .filter(|request| self.policy.has_approved_device(request.account(), device))
    }

    /// Selects enrolled device keys allowed in the audience at this snapshot.
    ///
    /// A narrow Castle audience includes active full principals. Keep device
    /// selection remains independent of any separate recovery envelope.
    /// Writers must commit against this snapshot's durable revision.
    ///
    /// # Errors
    ///
    /// Rejects a missing or invalid public wrapping key in the authority record.
    pub fn protected_device_recipients(
        &self,
        audience: &ItemAudience,
    ) -> Result<BTreeMap<String, XWingPublicKey>, AccessStoreError> {
        let zone = match audience {
            ItemAudience::RestrictedTown => Zone::RestrictedTown,
            ItemAudience::Castle | ItemAudience::CastleAccounts(_) => Zone::Castle,
            ItemAudience::Keep => Zone::Keep,
        };
        let narrow: Option<BTreeSet<String>> = match audience {
            ItemAudience::CastleAccounts(accounts) => Some(accounts.iter().cloned().collect()),
            _ => None,
        };
        self.policy
            .device_bindings()
            .filter(|(account, device)| {
                if let Some(accounts) = &narrow {
                    self.policy.allows_castle_item(account, device, accounts)
                } else {
                    self.policy.allows(account, device, Permission::Read(zone))
                }
            })
            .map(|(account, device)| {
                let request = self
                    .device_key(device)
                    .filter(|request| request.account() == account)
                    .ok_or(AccessStoreError::UnsupportedFormat)?;
                let key = request
                    .wrap_key()
                    .map_err(|_| AccessStoreError::UnsupportedFormat)?;
                Ok((device.to_owned(), key))
            })
            .collect()
    }
}

/// A policy operation accepted by the local authority store.
///
/// Cutover is deliberately absent. Reopening delivery requires publication
/// of a separately verified inventory with the replacement policy.
pub enum PolicyChange<'a> {
    /// Approve the exact device request authenticated through identity OAuth.
    ApproveVerifiedDevice(VerifiedDeviceEnrollment),
    /// Issue access to an approved account.
    IssueAdmission {
        /// The recipient's DID.
        account: &'a str,
        /// The access being issued.
        admission: Admission,
    },
    /// Give an approved account the admission role.
    AppointDelegate(&'a str),
    /// Record a previously verified publisher delegation.
    AppointPublisher(&'a str),
    /// Add an approved account as a full principal.
    AppointSuccessor(&'a str),
    /// Fence changes for a revocation.
    BeginRevocation {
        /// The account losing access.
        account: &'a str,
        /// The access being withdrawn.
        kind: Revocation,
    },
}

/// An exclusive local authority store in a dedicated owner-only directory.
pub struct AccessStore {
    replica: LocalReplicaAdapter,
    transaction: Mutex<()>,
}

impl AccessStore {
    /// Creates a beta authority in a fresh directory for a verified owner.
    ///
    /// # Errors
    ///
    /// Refuses an existing path and returns filesystem or storage errors.
    pub async fn initialize(
        root: &Path,
        repository_did: &str,
        vault_id: &str,
        owner_device: &str,
    ) -> Result<Self, AccessStoreError> {
        Self::initialize_bound(
            root,
            repository_did,
            vault_id,
            owner_device,
            BTreeMap::new(),
        )
        .await
    }

    /// Creates a fresh authority with the locally designated owner's signed keys.
    ///
    /// The operator is responsible for the initial owner designation.
    ///
    /// # Errors
    ///
    /// Rejects an invalid owner request or one for a revision other than 1.
    pub async fn initialize_with_owner_keys(
        root: &Path,
        owner: &BetaDeviceEnrollment,
    ) -> Result<Self, AccessStoreError> {
        if owner.revision() != Ok(1) || owner.verify().is_err() {
            return Err(AccessStoreError::EnrollmentBinding);
        }
        let keys = BTreeMap::from([(owner.signing_key().to_owned(), owner.clone())]);
        Self::initialize_bound(
            root,
            owner.account(),
            owner.vault_id(),
            owner.signing_key(),
            keys,
        )
        .await
    }

    async fn initialize_bound(
        root: &Path,
        repository_did: &str,
        vault_id: &str,
        owner_device: &str,
        device_keys: BTreeMap<String, BetaDeviceEnrollment>,
    ) -> Result<Self, AccessStoreError> {
        match tokio::fs::symlink_metadata(root).await {
            Ok(_) => return Err(AccessStoreError::Conflict),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(StorageError::Io(error).into()),
        }

        let replica = LocalReplicaAdapter::open(root, repository_did, vault_id).await?;
        validate_private_root(root).await?;
        let snapshot = AccessSnapshot {
            revision: 1,
            policy: AccessState::new(repository_did, owner_device),
            device_keys,
        };
        let record = encode(&replica, &snapshot)?;
        replica.create_record(COLLECTION, RKEY, &record).await?;
        Ok(Self {
            replica,
            transaction: Mutex::new(()),
        })
    }

    /// Opens a beta authority after checking its format without modifying it.
    ///
    /// # Errors
    ///
    /// Returns a format error for an alpha replica. Also returns storage
    /// errors for an invalid binding, unsafe directory, or competing writer.
    pub async fn open(
        root: &Path,
        repository_did: &str,
        vault_id: &str,
    ) -> Result<Self, AccessStoreError> {
        validate_private_root(root).await?;
        let preview = LocalReplicaAdapter::open_read_only(root, repository_did, vault_id).await?;
        let _ = read_snapshot(&preview).await?;
        let replica = LocalReplicaAdapter::open(root, repository_did, vault_id).await?;
        let _ = read_snapshot(&replica).await?;
        Ok(Self {
            replica,
            transaction: Mutex::new(()),
        })
    }

    /// Returns the vault this authority serves.
    #[must_use]
    pub fn vault_id(&self) -> &str {
        self.replica.vault_id()
    }

    /// Returns the repository DID this authority serves.
    #[must_use]
    pub fn repository_did(&self) -> &str {
        self.replica.repository_did()
    }

    pub(crate) fn replica(&self) -> &LocalReplicaAdapter {
        &self.replica
    }

    pub(crate) async fn state_cid(&self) -> Result<String, AccessStoreError> {
        let record = self
            .replica
            .get_record(COLLECTION, RKEY)
            .await?
            .ok_or(AccessStoreError::UnsupportedFormat)?;
        Ok(record.cid)
    }

    /// Reads the current committed local policy.
    ///
    /// # Errors
    ///
    /// Returns a storage or format error when the policy is unreadable.
    pub async fn current(&self) -> Result<AccessSnapshot, AccessStoreError> {
        read_snapshot(&self.replica).await
    }

    /// Applies a trusted policy transition guarded by the observed revision.
    ///
    /// This seam can publish approval, admission and permission fences. A
    /// protected ciphertext cutover also needs an inventory commit, which this
    /// method does not perform. Use the content application to grant history
    /// or appoint a successor once the vault has protected items.
    ///
    /// # Errors
    ///
    /// Rejects stale revisions, invalid transitions and storage failures.
    pub async fn edit(
        &self,
        expected: u64,
        actor: &str,
        device: &str,
        change: PolicyChange<'_>,
    ) -> Result<AccessSnapshot, AccessStoreError> {
        let _transaction = self.transaction.lock().await;
        let mut snapshot = self.current().await?;
        if snapshot.revision != expected {
            return Err(AccessStoreError::Conflict);
        }
        if matches!(
            change,
            PolicyChange::IssueAdmission { .. } | PolicyChange::AppointSuccessor(_)
        ) && !self
            .replica
            .list_records(content::ITEMS, None, 1)
            .await?
            .records
            .is_empty()
        {
            return Err(AccessStoreError::Conflict);
        }
        let revision = expected
            .checked_add(1)
            .ok_or(AccessStoreError::RevisionExhausted)?;
        let policy = &mut snapshot.policy;
        match change {
            PolicyChange::ApproveVerifiedDevice(candidate) => {
                let request = candidate.request();
                if request.account() != candidate.account()
                    || request.vault_id() != self.replica.vault_id()
                    || request.revision() != Ok(expected)
                {
                    return Err(AccessStoreError::EnrollmentBinding);
                }
                policy.approve_device(actor, device, request.account(), request.signing_key())?;
                snapshot
                    .device_keys
                    .insert(request.signing_key().to_owned(), request.clone());
            }
            PolicyChange::IssueAdmission { account, admission } => {
                policy.issue_admission(actor, device, account, admission)?;
            }
            PolicyChange::AppointDelegate(account) => {
                policy.appoint_delegate(actor, device, account)?;
            }
            PolicyChange::AppointPublisher(account) => {
                policy.appoint_publisher(actor, device, account)?;
            }
            PolicyChange::AppointSuccessor(account) => {
                policy.appoint_successor(actor, device, account)?;
            }
            PolicyChange::BeginRevocation { account, kind } => {
                policy.begin_revocation(actor, device, account, kind)?;
            }
        }
        snapshot.revision = revision;
        let value = encode(&self.replica, &snapshot)?;
        let storage_revision = self.replica.repo_revision().await?;
        self.replica
            .apply_writes_at(
                storage_revision.as_ref(),
                &[RecordWrite::Put {
                    collection: COLLECTION.to_owned(),
                    rkey: RKEY.to_owned(),
                    value,
                }],
            )
            .await?;
        Ok(snapshot)
    }
}

pub(crate) async fn validate_private_root(root: &Path) -> Result<(), StorageError> {
    let metadata = tokio::fs::symlink_metadata(root).await?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(StorageError::InvalidPath);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
            return Err(StorageError::InvalidPath);
        }
    }
    Ok(())
}

pub(crate) fn encode(
    replica: &LocalReplicaAdapter,
    snapshot: &AccessSnapshot,
) -> Result<serde_json::Value, StorageError> {
    serde_json::to_value(StateRecord {
        record_type: COLLECTION.to_owned(),
        version: VERSION,
        revision: snapshot.revision.to_string(),
        repository_did: replica.repository_did().to_owned(),
        vault_id: replica.vault_id().to_owned(),
        policy: &snapshot.policy,
        device_keys: &snapshot.device_keys,
    })
    .map_err(StorageError::from)
}

async fn read_snapshot(replica: &LocalReplicaAdapter) -> Result<AccessSnapshot, AccessStoreError> {
    let record = replica
        .get_record(COLLECTION, RKEY)
        .await?
        .ok_or(AccessStoreError::UnsupportedFormat)?;
    let record: StateRecord<AccessState, BTreeMap<String, BetaDeviceEnrollment>> =
        serde_json::from_value(record.value).map_err(|_| AccessStoreError::UnsupportedFormat)?;
    if record.version != VERSION
        || record.record_type != COLLECTION
        || record.repository_did != replica.repository_did()
        || record.vault_id != replica.vault_id()
    {
        return Err(AccessStoreError::UnsupportedFormat);
    }
    let revision: u64 = record
        .revision
        .parse()
        .map_err(|_| AccessStoreError::UnsupportedFormat)?;
    if revision == 0 || revision.to_string() != record.revision {
        return Err(AccessStoreError::UnsupportedFormat);
    }
    Ok(AccessSnapshot {
        revision,
        policy: record.policy,
        device_keys: record.device_keys,
    })
}

#[cfg(test)]
mod tests {
    use std::marker::PhantomData;

    use crate::beta_enrollment_sessions::OpenEnrollment;
    use crate::oauth::{OAuthEnrollmentPending, VerifiedDeviceEnrollment};

    use super::*;

    trait Fallback {
        const IMPL: bool = false;
    }
    impl<T> Fallback for T {}

    struct CheckClone<T>(PhantomData<T>);
    impl<T: Clone> CheckClone<T> {
        #[allow(dead_code)]
        const IMPL: bool = true;
    }

    struct CheckSerialize<T>(PhantomData<T>);
    impl<T: serde::Serialize> CheckSerialize<T> {
        #[allow(dead_code)]
        const IMPL: bool = true;
    }

    struct CheckDebug<T>(PhantomData<T>);
    impl<T: std::fmt::Debug> CheckDebug<T> {
        #[allow(dead_code)]
        const IMPL: bool = true;
    }

    #[test]
    fn enrollment_handles_are_non_clone_non_serializable_and_non_debug() {
        const _: () = assert!(!CheckClone::<OpenEnrollment>::IMPL);
        const _: () = assert!(!CheckSerialize::<OpenEnrollment>::IMPL);
        const _: () = assert!(!CheckDebug::<OpenEnrollment>::IMPL);

        const _: () = assert!(!CheckClone::<OAuthEnrollmentPending>::IMPL);
        const _: () = assert!(!CheckSerialize::<OAuthEnrollmentPending>::IMPL);
        const _: () = assert!(!CheckDebug::<OAuthEnrollmentPending>::IMPL);

        const _: () = assert!(!CheckClone::<VerifiedDeviceEnrollment>::IMPL);
        const _: () = assert!(!CheckSerialize::<VerifiedDeviceEnrollment>::IMPL);
        const _: () = assert!(!CheckDebug::<VerifiedDeviceEnrollment>::IMPL);
    }

    #[test]
    fn enrollment_errors_do_not_leak_handles_or_secrets() {
        let secret_handle = "super-secret-enrollment-handle-token";
        let auth_err = StorageError::Auth;
        let auth_disp = format!("{auth_err}");
        let auth_dbg = format!("{auth_err:?}");
        assert!(!auth_disp.contains(secret_handle));
        assert!(!auth_dbg.contains(secret_handle));

        let bind_err = AccessStoreError::EnrollmentBinding;
        let bind_disp = format!("{bind_err}");
        let bind_dbg = format!("{bind_err:?}");
        assert!(!bind_disp.contains(secret_handle));
        assert!(!bind_dbg.contains(secret_handle));
        assert!(!bind_disp.contains("did:"));
    }
}
