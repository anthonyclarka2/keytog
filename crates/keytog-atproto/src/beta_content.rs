//! Protected publication, local delivery and atomic ciphertext cutover.

use std::collections::BTreeSet;

use data_encoding::HEXLOWER;
use keytog_core::beta_access::{Permission, Revocation, Zone};
use keytog_core::beta_item::{ItemAudience, ItemContext, ProtectedItem, ProtectedItemError};
use keytog_core::castle::{DevicePublicKey, DeviceSigningKey, DeviceWrapKey};
use keytog_core::container::ObjectId;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::storage::{Placement, RecordWrite, StorageAdapter, StorageError};

use super::{AccessSnapshot, AccessStore, AccessStoreError, COLLECTION, RKEY, encode};

#[path = "beta_recovery_store.rs"]
mod recovery;
pub use recovery::{RecoveredAuthority, RecoveryStatus};

pub(super) const ITEMS: &str = "dev.keytog.betaProtectedItem";
const BLOB_MIME: &str = "application/octet-stream";

/// An error from current protected publication or delivery.
#[derive(Debug, Error)]
pub enum ContentError {
    /// The authenticated local device lacks access to the operation.
    #[error("protected operation denied")]
    Denied,
    /// The policy or item changed before the operation committed.
    #[error("protected content changed")]
    Conflict,
    /// The record, replica, or recipient set does not match the authority.
    #[error("protected content binding does not match")]
    Binding,
    /// An alpha vault was opened with a beta-only command or helper.
    #[error("alpha vault detected; use alpha commands instead of beta commands")]
    AlphaVaultUnsupported,
    /// The restore source does not match the independent current-state reference.
    #[error("restore source does not match the independent current-state reference")]
    StaleRestoreState,
    /// A local authority operation failed.
    #[error(transparent)]
    Authority(#[from] AccessStoreError),
    /// The encrypted store operation failed.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// Recovery verification failed.
    #[error(transparent)]
    Recovery(#[from] keytog_core::beta_recovery::RecoveryError),
    /// Crypto verification or encryption failed.
    #[error(transparent)]
    Crypto(#[from] ProtectedItemError),
}

/// The device credentials held by a trusted in-process client.
pub struct LocalDevice<'a> {
    /// Account whose device is acting.
    pub account: &'a str,
    /// Active device signing key.
    pub signer: &'a DeviceSigningKey,
    /// Active device decryption key.
    pub wrapping: &'a DeviceWrapKey,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct StoredItem {
    #[serde(rename = "$type")]
    pub(crate) record_type: String,
    pub(crate) creator: String,
    pub(crate) manifest: ProtectedItem,
    pub(crate) blobs: Vec<String>,
}

/// A current ciphertext revision delivered to an authorized local device.
pub struct ProtectedDelivery {
    record: StoredItem,
    chunks: Vec<Vec<u8>>,
    recipient: String,
}

impl ProtectedDelivery {
    /// Lists the replica CIDs for this revision.
    #[must_use]
    pub fn blob_cids(&self) -> &[String] {
        &self.record.blobs
    }

    /// Opens the delivered revision with the bound device's own key.
    ///
    /// # Errors
    ///
    /// Rejects a different device, invalid envelope, or mismatched bytes.
    pub fn open(&self, device: &LocalDevice<'_>) -> Result<Zeroizing<Vec<u8>>, ContentError> {
        if self.recipient != device.signer.did_key() {
            return Err(ContentError::Denied);
        }
        open_record(&self.record, &self.chunks, device)
    }
}

/// Connects the current private authority to a ciphertext-only replica.
pub struct ProtectedContent<'a> {
    authority: &'a AccessStore,
    replica: &'a dyn StorageAdapter,
}

impl<'a> ProtectedContent<'a> {
    /// Binds a replica carrying the same vault and repository identity.
    ///
    /// # Errors
    ///
    /// Rejects a mismatched or unbound replica.
    pub fn new(
        authority: &'a AccessStore,
        replica: &'a dyn StorageAdapter,
    ) -> Result<Self, ContentError> {
        if replica.vault_id() != Some(authority.vault_id())
            || replica.repository_did() != Some(authority.replica.repository_did())
        {
            return Err(ContentError::Binding);
        }
        Ok(Self { authority, replica })
    }

    /// Verifies and publishes one sealed revision with an authority CAS.
    ///
    /// New items start at revision 1. Updates require the creator or a full
    /// principal, plus write permission for the zone.
    ///
    /// # Errors
    ///
    /// Rejects a stale policy, invalid revision, unauthorized sender or mismatched
    /// ciphertext. Replica writes precede the private inventory commit.
    pub async fn publish(
        &self,
        expected: u64,
        device: &LocalDevice<'_>,
        manifest: &ProtectedItem,
        chunks: &[Vec<u8>],
    ) -> Result<u64, ContentError> {
        let signer = {
            let snapshot = self.snapshot(expected).await?;
            authenticate(&snapshot, device)?
        };
        self.publish_verified(expected, device.account, &signer, manifest, chunks)
            .await
    }

    pub(crate) async fn publish_verified(
        &self,
        expected: u64,
        account: &str,
        signer: &str,
        manifest: &ProtectedItem,
        chunks: &[Vec<u8>],
    ) -> Result<u64, ContentError> {
        let (mut snapshot, creator, is_new) = {
            let _transaction = self.authority.transaction.lock().await;
            let snapshot = self.snapshot(expected).await?;
            let context = manifest.context();
            self.check_vault(context)?;
            if !snapshot.policy.has_approved_device(account, signer) || manifest.signer() != signer
            {
                return Err(ContentError::Denied);
            }
            let audience = context.audience();
            if !snapshot
                .policy
                .allows(account, signer, Permission::Write(zone(audience)))
            {
                return Err(ContentError::Denied);
            }
            let allowed = snapshot.protected_device_recipients(audience)?;
            if !manifest
                .recipient_ids()
                .eq(allowed.keys().map(String::as_str))
            {
                return Err(ContentError::Binding);
            }
            let signer_key =
                DevicePublicKey::from_did_key(signer).map_err(|_| ContentError::Binding)?;
            manifest.verify(context, &signer_key)?;
            manifest.verify_chunks(chunks)?;
            let (_, object, revision) = context.identity()?;
            let old = self.load(object).await?;
            let (creator, is_new) = match old {
                Some(old) => {
                    let old_context = old.manifest.context();
                    let (_, _, previous) = old_context.identity()?;
                    if previous.checked_add(1) != Some(revision)
                        || zone(old_context.audience()) != zone(audience)
                    {
                        return Err(ContentError::Conflict);
                    }
                    if old.creator != account
                        && !snapshot
                            .policy
                            .allows(account, signer, Permission::Administer)
                    {
                        return Err(ContentError::Denied);
                    }
                    (old.creator, false)
                }
                None if revision == 1 => (account.to_owned(), true),
                None => return Err(ContentError::Conflict),
            };
            (snapshot, creator, is_new)
        };
        let (_, object, _) = manifest.context().identity()?;
        let record = StoredItem {
            record_type: ITEMS.to_owned(),
            creator,
            manifest: manifest.clone(),
            blobs: self.stage(chunks).await?,
        };
        let collection = ITEMS.to_owned();
        let rkey = object_key(object);
        let value = encode_record(&record)?;
        let write = if is_new {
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
        };
        self.commit(expected, &mut snapshot, vec![write]).await
    }

    /// Lists protected items visible to the authenticated local device.
    ///
    /// # Errors
    ///
    /// Returns [`ContentError::Denied`] if the device is not enrolled or active.
    pub async fn list_for(
        &self,
        device: &LocalDevice<'_>,
    ) -> Result<Vec<ProtectedItem>, ContentError> {
        let _transaction = self.authority.transaction.lock().await;
        let snapshot = self.authority.current().await?;
        let recipient = authenticate(&snapshot, device)?;
        let items = self.list_stored_items().await?;
        Ok(items
            .into_iter()
            .filter(|record| {
                let audience = record.manifest.context().audience();
                can_read(&snapshot.policy, device.account, &recipient, audience)
                    && record.manifest.recipient_ids().any(|id| id == recipient)
            })
            .map(|record| record.manifest)
            .collect())
    }

    /// Checks whether `account`/`device` is authorized to read `object`
    /// ignoring any active revocation fence, returning the item's zone if
    /// authorized or `None` if missing or unauthorized.
    ///
    /// # Errors
    ///
    /// Propagates storage errors from loading the item.
    pub async fn check_item_access_ignoring_fence(
        &self,
        snapshot: &AccessSnapshot,
        account: &str,
        device: &str,
        object: ObjectId,
    ) -> Result<Option<Zone>, ContentError> {
        let Some(record) = self.load(object).await? else {
            return Ok(None);
        };
        let audience = record.manifest.context().audience();
        if !can_read_ignoring_fence(&snapshot.policy, account, device, audience)
            || !record.manifest.recipient_ids().any(|id| id == device)
        {
            return Ok(None);
        }
        Ok(Some(zone(audience)))
    }

    /// Checks current access and delivers the authenticated current ciphertext.
    ///
    /// # Errors
    ///
    /// Denies fenced or unauthorized access before returning ciphertext.
    pub async fn deliver(
        &self,
        device: &LocalDevice<'_>,
        object: ObjectId,
    ) -> Result<ProtectedDelivery, ContentError> {
        let _transaction = self.authority.transaction.lock().await;
        let snapshot = self.authority.current().await?;
        let recipient = authenticate(&snapshot, device)?;
        let record = self.load(object).await?.ok_or(ContentError::Denied)?;
        let audience = record.manifest.context().audience();
        if !can_read(&snapshot.policy, device.account, &recipient, audience)
            || !record.manifest.recipient_ids().any(|id| id == recipient)
        {
            return Err(ContentError::Denied);
        }
        let chunks = self.read_chunks(&record).await?;
        Ok(ProtectedDelivery {
            record,
            chunks,
            recipient,
        })
    }

    /// Applies a permission change after verifying the local device credential.
    ///
    /// # Errors
    ///
    /// Rejects an inactive credential, stale revision or unauthorized operation.
    pub async fn edit_policy(
        &self,
        expected: u64,
        device: &LocalDevice<'_>,
        change: super::PolicyChange<'_>,
    ) -> Result<u64, ContentError> {
        match change {
            super::PolicyChange::IssueAdmission { .. }
            | super::PolicyChange::AppointSuccessor(_) => {
                return self.edit_readers(expected, device, change).await;
            }
            _ => {}
        }
        let snapshot = self.snapshot(expected).await?;
        let signer = authenticate(&snapshot, device)?;
        Ok(self
            .authority
            .edit(expected, device.account, &signer, change)
            .await?
            .revision())
    }

    async fn edit_readers(
        &self,
        expected: u64,
        device: &LocalDevice<'_>,
        change: super::PolicyChange<'_>,
    ) -> Result<u64, ContentError> {
        let (mut snapshot, records) = {
            let _transaction = self.authority.transaction.lock().await;
            let mut snapshot = self.snapshot(expected).await?;
            let signer = authenticate(&snapshot, device)?;
            let previous = snapshot.policy.clone();
            let account = match change {
                super::PolicyChange::IssueAdmission { account, admission } => {
                    snapshot
                        .policy
                        .issue_admission(device.account, &signer, account, admission)
                        .map_err(AccessStoreError::from)?;
                    account
                }
                super::PolicyChange::AppointSuccessor(account) => {
                    snapshot
                        .policy
                        .appoint_successor(device.account, &signer, account)
                        .map_err(AccessStoreError::from)?;
                    account
                }
                _ => return Err(ContentError::Binding),
            };
            let recipients: Vec<&str> = snapshot
                .policy
                .device_bindings()
                .filter_map(|(did, device)| (did == account).then_some(device))
                .collect();
            let affected = self
                .inventory()
                .await?
                .into_iter()
                .filter(|(_, item)| {
                    let audience = item.manifest.context().audience();
                    recipients.iter().any(|recipient| {
                        !can_read(&previous, account, recipient, audience)
                            && can_read(&snapshot.policy, account, recipient, audience)
                    })
                })
                .collect();
            (snapshot, affected)
        };
        let writes = self
            .stage_replacements(&snapshot, device, records, None)
            .await?;
        self.commit(expected, &mut snapshot, writes).await
    }

    /// Re-encrypts all fenced items and commits the replacement inventory and policy.
    ///
    /// # Errors
    ///
    /// A denied or incomplete cutover leaves the fence in force. A stale
    /// snapshot leaves unattached ciphertext in the replica for later cleanup.
    pub async fn finish_revocation(
        &self,
        expected: u64,
        principal: &LocalDevice<'_>,
        account: &str,
        kind: Revocation,
    ) -> Result<u64, ContentError> {
        let (mut snapshot, records) = {
            let _transaction = self.authority.transaction.lock().await;
            let mut snapshot = self.snapshot(expected).await?;
            let device = authenticate(&snapshot, principal)?;
            let next = snapshot
                .policy
                .after_revocation(principal.account, &device, account, kind)
                .map_err(AccessStoreError::from)?;
            let fence = snapshot
                .policy
                .pending_revocation()
                .ok_or(ContentError::Conflict)?;
            let records = self.inventory().await?;
            let affected = records
                .into_iter()
                .filter(|(_, item)| fence.fences(zone(item.manifest.context().audience())))
                .collect();
            snapshot.policy = next;
            (snapshot, affected)
        };

        let replacements = self
            .stage_replacements(&snapshot, principal, records, Some(account))
            .await?;
        self.commit(expected, &mut snapshot, replacements).await
    }

    async fn inventory(&self) -> Result<Vec<(String, StoredItem)>, ContentError> {
        let mut records = Vec::new();
        let mut cursor = None;
        loop {
            let page = self
                .authority
                .replica
                .list_records(ITEMS, cursor.as_deref(), 100)
                .await?;
            for record in page.records {
                let (_, key) = self.authority.replica.parse_record_uri(&record.uri)?;
                let item = self.decode_record(&key, record.value)?;
                records.push((key, item));
            }
            match page.cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        Ok(records)
    }

    async fn stage_replacements(
        &self,
        snapshot: &AccessSnapshot,
        principal: &LocalDevice<'_>,
        records: Vec<(String, StoredItem)>,
        removed: Option<&str>,
    ) -> Result<Vec<RecordWrite>, ContentError> {
        let mut replacements = Vec::with_capacity(records.len());
        for (key, old) in records {
            let context = old.manifest.context();
            let (vault, object, previous) = context.identity()?;
            let next = previous.checked_add(1).ok_or(ContentError::Conflict)?;
            let audience = match (context.audience(), removed) {
                (ItemAudience::CastleAccounts(accounts), Some(account)) => {
                    ItemAudience::CastleAccounts(
                        accounts
                            .iter()
                            .filter(|did| *did != account)
                            .cloned()
                            .collect(),
                    )
                }
                (audience, _) => audience.clone(),
            };
            let context = ItemContext::new(vault, object, next, audience)?;
            let chunks = self.read_chunks(&old).await?;
            let plaintext = open_record(&old, &chunks, principal)?;
            let recipients = snapshot.protected_device_recipients(context.audience())?;
            let (manifest, sealed) =
                ProtectedItem::seal(&context, &plaintext, principal.signer, &recipients)?;
            let record = StoredItem {
                record_type: ITEMS.to_owned(),
                creator: old.creator,
                manifest,
                blobs: self.stage(sealed.chunks()).await?,
            };
            replacements.push(RecordWrite::Put {
                collection: ITEMS.to_owned(),
                rkey: key,
                value: encode_record(&record)?,
            });
        }
        Ok(replacements)
    }

    async fn commit(
        &self,
        expected: u64,
        snapshot: &mut AccessSnapshot,
        mut writes: Vec<RecordWrite>,
    ) -> Result<u64, ContentError> {
        let _transaction = self.authority.transaction.lock().await;
        self.snapshot(expected).await?;
        snapshot.revision = expected.checked_add(1).ok_or(ContentError::Conflict)?;
        writes.push(RecordWrite::Put {
            collection: COLLECTION.to_owned(),
            rkey: RKEY.to_owned(),
            value: encode(&self.authority.replica, snapshot)?,
        });
        let store_revision = self.authority.replica.repo_revision().await?;
        self.authority
            .replica
            .apply_writes_at(store_revision.as_ref(), &writes)
            .await?;
        Ok(snapshot.revision)
    }

    async fn snapshot(&self, expected: u64) -> Result<AccessSnapshot, ContentError> {
        let snapshot = self.authority.current().await?;
        if snapshot.revision() != expected {
            return Err(ContentError::Conflict);
        }
        Ok(snapshot)
    }

    fn check_vault(&self, context: &ItemContext) -> Result<(), ContentError> {
        if context.vault_id() != self.authority.vault_id() {
            return Err(ContentError::Binding);
        }
        Ok(())
    }

    pub(crate) async fn list_stored_items(&self) -> Result<Vec<StoredItem>, ContentError> {
        let mut cursor: Option<String> = None;
        let mut items = Vec::new();
        loop {
            let page = self
                .authority
                .replica
                .list_records(ITEMS, cursor.as_deref(), 100)
                .await?;
            for entry in page.records {
                let (_, rkey) =
                    crate::storage::parse_at_uri(&entry.uri, self.authority.repository_did())?;
                items.push(self.decode_record(&rkey, entry.value)?);
            }
            if page.cursor.is_none() {
                break;
            }
            cursor = page.cursor;
        }
        Ok(items)
    }

    /// Loads the signed item context for `object` without returning ciphertext.
    ///
    /// # Errors
    ///
    /// Returns [`ContentError::Storage`] or [`ContentError::Binding`] if
    /// reading or decoding fails.
    pub async fn item_context(
        &self,
        object: ObjectId,
    ) -> Result<Option<ItemContext>, ContentError> {
        Ok(self
            .load(object)
            .await?
            .map(|record| record.manifest.context().clone()))
    }

    pub(crate) async fn load(&self, object: ObjectId) -> Result<Option<StoredItem>, ContentError> {
        let key = object_key(object);
        self.authority
            .replica
            .get_record(ITEMS, &key)
            .await?
            .map(|record| self.decode_record(&key, record.value))
            .transpose()
    }

    fn decode_record(
        &self,
        key: &str,
        value: serde_json::Value,
    ) -> Result<StoredItem, ContentError> {
        let record: StoredItem = serde_json::from_value(value).map_err(StorageError::from)?;
        self.check_vault(record.manifest.context())?;
        let (_, object, _) = record.manifest.context().identity()?;
        if record.record_type != ITEMS || object_key(object) != key {
            return Err(ContentError::Binding);
        }
        Ok(record)
    }

    async fn stage(&self, chunks: &[Vec<u8>]) -> Result<Vec<String>, ContentError> {
        let mut cids = Vec::with_capacity(chunks.len());
        for chunk in chunks {
            cids.push(stage_ciphertext_blob(self.replica, chunk).await?);
        }
        Ok(cids)
    }

    pub(crate) async fn read_chunks(
        &self,
        record: &StoredItem,
    ) -> Result<Vec<Vec<u8>>, ContentError> {
        let signer = DevicePublicKey::from_did_key(record.manifest.signer())
            .map_err(|_| ContentError::Binding)?;
        record.manifest.verify(record.manifest.context(), &signer)?;
        let mut chunks = Vec::with_capacity(record.blobs.len());
        for cid in &record.blobs {
            chunks.push(self.replica.get_blob(cid).await?);
        }
        record.manifest.verify_chunks(&chunks)?;
        Ok(chunks)
    }

    pub(crate) async fn read_chunk(
        &self,
        record: &StoredItem,
        index: usize,
    ) -> Result<Vec<u8>, ContentError> {
        let signer = DevicePublicKey::from_did_key(record.manifest.signer())
            .map_err(|_| ContentError::Binding)?;
        record.manifest.verify(record.manifest.context(), &signer)?;
        let cid = record.blobs.get(index).ok_or(ContentError::Denied)?;
        let expected_hash = record
            .manifest
            .chunk_hash(index)
            .ok_or(ContentError::Denied)?;
        let chunk = self.replica.get_blob(cid).await?;
        if chunk.len() != keytog_core::container::CHUNK_TOTAL_LEN
            || <sha2::Sha256 as sha2::Digest>::digest(&chunk).as_slice() != expected_hash
        {
            return Err(ContentError::Crypto(
                keytog_core::beta_item::ProtectedItemError::Ciphertext,
            ));
        }
        Ok(chunk)
    }
}

fn authenticate(
    snapshot: &AccessSnapshot,
    device: &LocalDevice<'_>,
) -> Result<String, ContentError> {
    let signer = device.signer.did_key();
    let enrolled = snapshot.device_key(&signer).ok_or(ContentError::Denied)?;
    if enrolled.account() != device.account
        || enrolled.wrap_key().map_err(|_| ContentError::Binding)? != device.wrapping.public_key()
    {
        return Err(ContentError::Denied);
    }
    Ok(signer)
}

pub(crate) async fn stage_ciphertext_blob(
    replica: &dyn StorageAdapter,
    chunk: &[u8],
) -> Result<String, ContentError> {
    let expected = atproto_dasl::compute_raw_cid(chunk).to_string();
    let uploaded = replica.upload_blob(chunk, BLOB_MIME).await?;
    if uploaded.cid != expected
        || uploaded.size != chunk.len() as u64
        || uploaded.mime_type != BLOB_MIME
    {
        return Err(ContentError::Binding);
    }
    if matches!(replica.placement(), Placement::Public | Placement::Space) {
        let anchor = serde_json::json!({
            "$type": "dev.keytog.citem",
            "blob": {
                "$type": "blob",
                "ref": { "$link": expected },
                "mimeType": BLOB_MIME,
                "size": chunk.len(),
            }
        });
        match replica
            .create_record("dev.keytog.citem", &expected, &anchor)
            .await
        {
            Ok(_) | Err(StorageError::AlreadyExists) => {}
            Err(err) => return Err(err.into()),
        }
    }
    if replica.get_blob(&expected).await? != *chunk {
        return Err(ContentError::Binding);
    }
    Ok(expected)
}

pub(crate) fn zone(audience: &ItemAudience) -> Zone {
    match audience {
        ItemAudience::RestrictedTown => Zone::RestrictedTown,
        ItemAudience::Castle | ItemAudience::CastleAccounts(_) => Zone::Castle,
        ItemAudience::Keep => Zone::Keep,
    }
}

pub(crate) fn can_read(
    policy: &keytog_core::beta_access::AccessState,
    account: &str,
    device: &str,
    audience: &ItemAudience,
) -> bool {
    if let ItemAudience::CastleAccounts(accounts) = audience {
        let accounts: BTreeSet<String> = accounts.iter().cloned().collect();
        policy.allows_castle_item(account, device, &accounts)
    } else {
        policy.allows(account, device, Permission::Read(zone(audience)))
    }
}

pub(crate) fn can_read_ignoring_fence(
    policy: &keytog_core::beta_access::AccessState,
    account: &str,
    device: &str,
    audience: &ItemAudience,
) -> bool {
    if let ItemAudience::CastleAccounts(accounts) = audience {
        let accounts: BTreeSet<String> = accounts.iter().cloned().collect();
        policy.allows_castle_item_ignoring_fence(account, device, &accounts)
    } else {
        policy.allows_ignoring_fence(account, device, Permission::Read(zone(audience)))
    }
}

pub(crate) fn open_record(
    record: &StoredItem,
    chunks: &[Vec<u8>],
    device: &LocalDevice<'_>,
) -> Result<Zeroizing<Vec<u8>>, ContentError> {
    let signer = DevicePublicKey::from_did_key(record.manifest.signer())
        .map_err(|_| ContentError::Binding)?;
    Ok(record.manifest.open(
        record.manifest.context(),
        &signer,
        &device.signer.did_key(),
        &device.wrapping.private_key(),
        chunks,
    )?)
}

fn object_key(object: ObjectId) -> String {
    HEXLOWER.encode(object.as_bytes())
}

fn encode_record(record: &StoredItem) -> Result<serde_json::Value, StorageError> {
    serde_json::to_value(record).map_err(StorageError::from)
}
