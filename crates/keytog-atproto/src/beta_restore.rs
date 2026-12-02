//! Alpha-vault detection and beta current-reference / new-vault restore.

use std::collections::BTreeSet;
use std::path::Path;

use keytog_core::beta_enrollment::BetaDeviceEnrollment;
use keytog_core::beta_item::{ItemAudience, ItemContext, ProtectedItem};
use keytog_core::container::ObjectId;
use serde::{Deserialize, Serialize};

use crate::beta_access_store::content::{ContentError, LocalDevice, ProtectedContent, open_record};
use crate::beta_access_store::{
    AccessStore, AccessStoreError, COLLECTION as AUTHORITY_COLLECTION, RKEY as AUTHORITY_RKEY,
    validate_private_root,
};
use crate::local::LocalReplicaAdapter;
use crate::storage::{RecordWrite, StorageAdapter, StorageError};

const ALPHA_HEADS: [&str; 3] = [
    "dev.keytog.townHead",
    "dev.keytog.castleHead",
    "dev.keytog.keepHead",
];
const RECOVERY_COLLECTION: &str = "dev.keytog.betaRecoveryState";
const RECOVERY_RKEY: &str = "self";
const PROTECTED_ITEM_COLLECTION: &str = "dev.keytog.betaProtectedItem";
const BLOB_MIME: &str = "application/octet-stream";

/// Independently preserved reference for same-vault in-place beta restore.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CurrentStatePin {
    /// Vault identifier bound to the authority state.
    pub vault_id: String,
    /// Repository DID bound to the authority state.
    pub repository_did: String,
    /// Authority policy revision at the pinned instant.
    pub revision: u64,
    /// CID of `dev.keytog.betaAuthorityState/self` at the pinned instant.
    pub authority_state_cid: String,
}

/// Summary of a beta restore into a fresh vault with new keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewVaultRestoreReport {
    /// Newly created vault identifier.
    pub new_vault_id: String,
    /// Authority revision of the newly initialized vault.
    pub revision: u64,
    /// Number of readable items re-encrypted into the new vault.
    pub restored_items: usize,
    /// Number of items skipped because the acting device lacked read access.
    pub skipped_items: usize,
}

/// Rejects alpha vaults (`townHead`/`castleHead`/`keepHead` without
/// `betaAuthorityState`) before any beta mutation.
///
/// # Errors
///
/// Returns [`ContentError::AlphaVaultUnsupported`] when an alpha vault is
/// detected, or [`ContentError::Storage`] on adapter failure.
pub async fn ensure_not_alpha_vault(adapter: &dyn StorageAdapter) -> Result<(), ContentError> {
    if adapter
        .get_record(AUTHORITY_COLLECTION, AUTHORITY_RKEY)
        .await?
        .is_some()
    {
        return Ok(());
    }
    for collection in ALPHA_HEADS {
        if adapter
            .get_record(collection, AUTHORITY_RKEY)
            .await?
            .is_some()
        {
            return Err(ContentError::AlphaVaultUnsupported);
        }
    }
    Ok(())
}

/// Captures an independent current-state pin for a beta authority.
///
/// # Errors
///
/// Returns [`ContentError::Authority`] or [`ContentError::Storage`] if the
/// authority state cannot be read.
pub async fn capture_current_state_pin(
    authority: &AccessStore,
) -> Result<CurrentStatePin, ContentError> {
    let snapshot = authority.current().await?;
    let cid = authority.state_cid().await?;
    Ok(CurrentStatePin {
        vault_id: authority.vault_id().to_owned(),
        repository_did: authority.repository_did().to_owned(),
        revision: snapshot.revision(),
        authority_state_cid: cid,
    })
}

/// Restores a beta authority and ciphertext replica in place when the source
/// matches an independently preserved [`CurrentStatePin`].
///
/// # Errors
///
/// Returns [`ContentError::AlphaVaultUnsupported`] for an alpha vault,
/// [`ContentError::StaleRestoreState`] when the source does not match `pin`,
/// [`ContentError::Binding`] on mismatched blob digests, or storage errors.
pub async fn restore_beta_in_place(
    source_authority: &AccessStore,
    source_replica: &dyn StorageAdapter,
    dest_authority_dir: &Path,
    dest_replica: &dyn StorageAdapter,
    pin: &CurrentStatePin,
) -> Result<CurrentStatePin, ContentError> {
    ensure_not_alpha_vault(source_authority.replica()).await?;
    ensure_not_alpha_vault(source_replica).await?;
    ensure_not_alpha_vault(dest_replica).await?;

    let observed = capture_current_state_pin(source_authority).await?;
    if observed != *pin {
        return Err(ContentError::StaleRestoreState);
    }

    match tokio::fs::symlink_metadata(dest_authority_dir).await {
        Ok(_) => return Err(ContentError::Authority(AccessStoreError::Conflict)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(ContentError::Storage(StorageError::Io(error))),
    }

    let content = ProtectedContent::new(source_authority, source_replica)?;
    let stored_items = content.list_stored_items().await?;

    // Stage and verify all blobs on dest_replica before writing authority state.
    for item in &stored_items {
        let chunks = content.read_chunks(item).await?;
        for (chunk, expected_cid) in chunks.iter().zip(item.blobs.iter()) {
            let computed = atproto_dasl::compute_raw_cid(chunk).to_string();
            if &computed != expected_cid {
                return Err(ContentError::Binding);
            }
            let uploaded = dest_replica.upload_blob(chunk, BLOB_MIME).await?;
            if uploaded.cid != *expected_cid || uploaded.size != chunk.len() as u64 {
                return Err(ContentError::Binding);
            }
        }
    }

    let dest_authority = LocalReplicaAdapter::open(
        dest_authority_dir,
        source_authority.repository_did(),
        source_authority.vault_id(),
    )
    .await?;
    validate_private_root(dest_authority_dir)
        .await
        .map_err(AccessStoreError::Storage)?;

    let mut writes = Vec::new();
    let auth_record = source_authority
        .replica()
        .get_record(AUTHORITY_COLLECTION, AUTHORITY_RKEY)
        .await?
        .ok_or(AccessStoreError::UnsupportedFormat)?;
    writes.push(RecordWrite::Create {
        collection: AUTHORITY_COLLECTION.to_owned(),
        rkey: AUTHORITY_RKEY.to_owned(),
        value: auth_record.value,
    });

    if let Some(recovery_record) = source_authority
        .replica()
        .get_record(RECOVERY_COLLECTION, RECOVERY_RKEY)
        .await?
    {
        writes.push(RecordWrite::Create {
            collection: RECOVERY_COLLECTION.to_owned(),
            rkey: RECOVERY_RKEY.to_owned(),
            value: recovery_record.value,
        });
    }

    let mut cursor: Option<String> = None;
    loop {
        let page = source_authority
            .replica()
            .list_records(PROTECTED_ITEM_COLLECTION, cursor.as_deref(), 100)
            .await?;
        for record in page.records {
            let (_, rkey) =
                crate::storage::parse_at_uri(&record.uri, source_authority.repository_did())?;
            writes.push(RecordWrite::Create {
                collection: PROTECTED_ITEM_COLLECTION.to_owned(),
                rkey,
                value: record.value,
            });
        }
        if page.cursor.is_none() {
            break;
        }
        cursor = page.cursor;
    }

    let rev = dest_authority.repo_revision().await?;
    dest_authority
        .apply_writes_at(rev.as_ref(), &writes)
        .await?;

    Ok(observed)
}

/// Restores an older beta backup into a fresh vault with a new `new_vault_id`,
/// fresh per-item data keys, and an explicitly reviewed account roster.
///
/// # Errors
///
/// Rejects alpha vaults, matching vault IDs, unauthorized actors, or storage
/// failures.
pub async fn restore_beta_new_vault(
    source_authority: &AccessStore,
    source_replica: &dyn StorageAdapter,
    dest_authority_dir: &Path,
    dest_replica: &dyn StorageAdapter,
    new_vault_id: &str,
    actor: &LocalDevice<'_>,
    reviewed_accounts: &BTreeSet<String>,
) -> Result<NewVaultRestoreReport, ContentError> {
    ensure_not_alpha_vault(source_authority.replica()).await?;
    ensure_not_alpha_vault(source_replica).await?;
    if new_vault_id == source_authority.vault_id() {
        return Err(ContentError::Binding);
    }

    let _ = source_authority.current().await?;
    let source_content = ProtectedContent::new(source_authority, source_replica)?;
    let stored_items = source_content.list_stored_items().await?;

    // Build a fresh owner enrollment request for the new vault at revision 1.
    let owner_enrollment = BetaDeviceEnrollment::sign(
        new_vault_id,
        actor.account,
        1,
        actor.signer,
        &actor.wrapping.public_key(),
    )
    .map_err(|_| ContentError::Binding)?;

    let dest_authority =
        AccessStore::initialize_with_owner_keys(dest_authority_dir, &owner_enrollment).await?;

    let mut revision = dest_authority.current().await?.revision();
    let dest_content = ProtectedContent::new(&dest_authority, dest_replica)?;
    let mut restored_items = 0usize;
    let mut skipped_items = 0usize;

    let actor_device = actor.signer.did_key();
    for item in &stored_items {
        if !item.manifest.recipient_ids().any(|id| id == actor_device) {
            skipped_items += 1;
            continue;
        }
        let chunks = source_content.read_chunks(item).await?;
        let Ok(plaintext) = open_record(item, &chunks, actor) else {
            skipped_items += 1;
            continue;
        };
        let old_ctx = item.manifest.context();
        let mut id_bytes = [0u8; 16];
        getrandom::fill(&mut id_bytes).map_err(|_| ContentError::Binding)?;
        let new_object_id = ObjectId::new(id_bytes);
        let new_audience = filter_audience(old_ctx.audience(), actor.account, reviewed_accounts);
        let vault_id = keytog_core::town::vault_id_from_string(new_vault_id)
            .map_err(|_| ContentError::Binding)?;
        let new_ctx = ItemContext::new(vault_id, new_object_id, 1, new_audience.clone())?;
        let recipients = dest_authority
            .current()
            .await?
            .protected_device_recipients(&new_audience)?;
        let (manifest, sealed) =
            ProtectedItem::seal(&new_ctx, &plaintext, actor.signer, &recipients)?;
        revision = dest_content
            .publish(revision, actor, &manifest, sealed.chunks())
            .await?;
        restored_items += 1;
    }

    let snapshot = dest_authority.current().await?;
    Ok(NewVaultRestoreReport {
        new_vault_id: new_vault_id.to_owned(),
        revision: snapshot.revision(),
        restored_items,
        skipped_items,
    })
}

fn filter_audience(
    audience: &ItemAudience,
    owner: &str,
    reviewed_accounts: &BTreeSet<String>,
) -> ItemAudience {
    match audience {
        ItemAudience::CastleAccounts(accounts) => {
            let mut filtered: Vec<String> = accounts
                .iter()
                .filter(|acct| acct.as_str() == owner || reviewed_accounts.contains(*acct))
                .cloned()
                .collect();
            if filtered.is_empty() {
                filtered.push(owner.to_owned());
            }
            ItemAudience::CastleAccounts(filtered)
        }
        other => other.clone(),
    }
}
