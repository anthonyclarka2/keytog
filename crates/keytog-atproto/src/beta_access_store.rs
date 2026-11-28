//! Private, local persistence for the owner-operated beta authority.
//!
//! This store is for trusted authority code. It accepts already authenticated
//! policy edits and does not provide network authentication or protect against
//! rollback of the authority's own disk.

use std::path::Path;

use keytog_core::beta_access::{AccessError, AccessState, Admission, Revocation};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::Mutex;

use crate::local::LocalReplicaAdapter;
use crate::storage::{RecordWrite, StorageAdapter, StorageError};

const COLLECTION: &str = "dev.keytog.betaAuthorityState";
const RKEY: &str = "self";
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
struct StateRecord {
    #[serde(rename = "$type")]
    record_type: String,
    version: u8,
    revision: String,
    repository_did: String,
    vault_id: String,
    policy: AccessState,
}

/// Policy and durable revision read together.
pub struct AccessSnapshot {
    revision: u64,
    policy: AccessState,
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
}

/// A policy operation accepted by the local authority store.
///
/// Cutover is deliberately absent. Reopening delivery requires publication
/// of a separately verified inventory with the replacement policy.
pub enum PolicyChange<'a> {
    /// Record an approved account and device binding.
    ApproveDevice {
        /// Previously verified account DID.
        account: &'a str,
        /// Previously verified device identifier.
        device: &'a str,
    },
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
        match tokio::fs::symlink_metadata(root).await {
            Ok(_) => return Err(AccessStoreError::Conflict),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(StorageError::Io(error).into()),
        }

        let replica = LocalReplicaAdapter::open(root, repository_did, vault_id).await?;
        validate_private_root(root).await?;
        let record = encode(&replica, 1, AccessState::new(repository_did, owner_device))?;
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
    /// method does not perform.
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
        let revision = expected
            .checked_add(1)
            .ok_or(AccessStoreError::RevisionExhausted)?;
        let policy = &mut snapshot.policy;
        match change {
            PolicyChange::ApproveDevice {
                account,
                device: recipient_device,
            } => {
                policy.approve_device(actor, device, account, recipient_device)?;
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
        let value = encode(&self.replica, revision, snapshot.policy.clone())?;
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
        Ok(AccessSnapshot {
            revision,
            policy: snapshot.policy,
        })
    }
}

async fn validate_private_root(root: &Path) -> Result<(), StorageError> {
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

fn encode(
    replica: &LocalReplicaAdapter,
    revision: u64,
    policy: AccessState,
) -> Result<serde_json::Value, StorageError> {
    serde_json::to_value(StateRecord {
        record_type: COLLECTION.to_owned(),
        version: VERSION,
        revision: revision.to_string(),
        repository_did: replica.repository_did().to_owned(),
        vault_id: replica.vault_id().to_owned(),
        policy,
    })
    .map_err(StorageError::from)
}

async fn read_snapshot(replica: &LocalReplicaAdapter) -> Result<AccessSnapshot, AccessStoreError> {
    let record = replica
        .get_record(COLLECTION, RKEY)
        .await?
        .ok_or(AccessStoreError::UnsupportedFormat)?;
    let record: StateRecord =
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
    })
}
