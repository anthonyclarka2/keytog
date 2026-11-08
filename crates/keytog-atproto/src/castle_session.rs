//! Fixed-cadence Castle session executor.
//!
//! A session performs exactly the planned number of blob-upload requests and
//! citem writes. Every object is sealed and uploaded once per configured MIME
//! attempt, including attempts after the first all-generic success. Jitter is
//! applied through an injectable delay seam.

use std::time::Duration;

use async_trait::async_trait;
use keytog_core::castle::{CastleId, Citem, DeviceSigningKey, JitterPolicy, SessionPlan};
use keytog_core::container::{ObjectContext, ObjectId, ZoneId, seal_object_with_min_padding};
use keytog_core::keys::{EpochKey, ObjectDek};
use keytog_core::town::TownTrustPin;
use keytog_core::wire::BlobRef;

use crate::castle_repo::{CastleRepository, CheckedCastleState};
use crate::mime::GENERIC_MIME;
use crate::storage::{StorageAdapter, StorageError};

/// Delay seam between uploads and record writes.
#[async_trait]
pub trait SessionDelay: Send + Sync {
    /// Waits for `milliseconds`.
    async fn delay(&self, milliseconds: u64);
}

/// Production delay backed by `tokio::time::sleep`.
#[derive(Clone, Copy, Debug, Default)]
pub struct TokioSessionDelay;

#[async_trait]
impl SessionDelay for TokioSessionDelay {
    async fn delay(&self, milliseconds: u64) {
        tokio::time::sleep(Duration::from_millis(milliseconds)).await;
    }
}

/// A real object written by a session.
pub struct CastleRealObject<'a> {
    /// Object identifier.
    pub object_id: CastleId,
    /// Plaintext beginning with the `CKP1` header.
    pub plaintext: &'a [u8],
    /// Object DEK.
    pub dek: &'a ObjectDek,
    /// Device that signs the citem.
    pub signer: &'a DeviceSigningKey,
}

/// An existing whole-Castle object rewritten as a no-op.
pub struct CastleExistingObject<'a> {
    /// Existing citem.
    pub item: &'a Citem,
    /// Existing citem record CID.
    pub cid: &'a str,
    /// Plaintext beginning with the `CKP1` header.
    pub plaintext: &'a [u8],
    /// Object DEK.
    pub dek: &'a ObjectDek,
    /// Creation-epoch key for `item.epoch()`.
    pub epoch_key: &'a EpochKey,
    /// Device that signs the replacement citem.
    pub signer: &'a DeviceSigningKey,
}

/// A completed session.
#[derive(Clone, Debug)]
pub struct SessionOutcome {
    items: Vec<Citem>,
    uploads: usize,
    records: usize,
}

impl SessionOutcome {
    /// Returns the written or updated citems.
    #[must_use]
    pub fn items(&self) -> &[Citem] {
        &self.items
    }

    /// Returns the actual upload-request count.
    #[must_use]
    pub const fn uploads(&self) -> usize {
        self.uploads
    }

    /// Returns the actual citem-write count.
    #[must_use]
    pub const fn records(&self) -> usize {
        self.records
    }
}

/// Executes a validated [`SessionPlan`] against a storage adapter.
pub struct CastleSessionExecutor<'a> {
    delay: &'a dyn SessionDelay,
}

impl<'a> CastleSessionExecutor<'a> {
    /// Creates an executor over `delay`.
    #[must_use]
    pub fn new(delay: &'a dyn SessionDelay) -> Self {
        Self { delay }
    }

    /// Executes exactly the planned uploads and records.
    ///
    /// The real and existing slices must match the plan's chunk counts. Every
    /// object is re-sealed for each fixed MIME attempt; unused attempts remain
    /// unreferenced. A failed attempt set writes no citem.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::CadenceUnsatisfiable`] when the plan and objects
    /// disagree, [`StorageError::MimeNotGeneric`] when every attempt is
    /// non-generic, a size/CID error, or an adapter/repository failure.
    #[allow(clippy::too_many_arguments)] // A session binds plan, keys, and all real objects.
    pub async fn execute<A: StorageAdapter>(
        &self,
        adapter: &A,
        trust_pin: &TownTrustPin,
        state: &CheckedCastleState<'_>,
        plan: &SessionPlan,
        jitter: &JitterPolicy,
        epoch_key: &EpochKey,
        real: &[CastleRealObject<'_>],
        existing: &[CastleExistingObject<'_>],
    ) -> Result<SessionOutcome, StorageError> {
        if real.len() != plan.real().len() || existing.len() != plan.no_ops().len() {
            return Err(StorageError::CadenceUnsatisfiable);
        }
        let head = state.head().verified(trust_pin)?;
        let attempts = plan.mime_attempts_per_object();
        let mut items = Vec::with_capacity(real.len() + existing.len());
        let mut uploads = 0usize;

        for (index, object) in real.iter().enumerate() {
            let padded = usize::try_from(plan.real()[index])
                .map_err(|_| StorageError::CadenceUnsatisfiable)?;
            let context = ObjectContext {
                vault_id: trust_pin.vault_id(),
                zone_id: ZoneId::Castle,
                epoch: state.head().epoch(),
                object_id: ObjectId::new(*object.object_id.as_bytes()),
            };
            let blobs = self
                .upload_object(
                    adapter,
                    object.plaintext,
                    object.dek,
                    &context,
                    padded,
                    attempts,
                    jitter,
                )
                .await?;
            uploads += padded * usize::from(attempts);
            let item = Citem::seal(
                trust_pin,
                &head,
                object.signer,
                object.object_id,
                epoch_key,
                object.dek,
                blobs,
            )?;
            self.delay.delay(jitter.sample()?).await;
            CastleRepository::append_item(adapter, trust_pin, state, &item).await?;
            items.push(item);
        }

        for (index, object) in existing.iter().enumerate() {
            let padded = usize::try_from(plan.no_ops()[index])
                .map_err(|_| StorageError::CadenceUnsatisfiable)?;
            let context = ObjectContext {
                vault_id: trust_pin.vault_id(),
                zone_id: ZoneId::Castle,
                epoch: object.item.epoch(),
                object_id: ObjectId::new(*object.item.object_id().as_bytes()),
            };
            let blobs = self
                .upload_object(
                    adapter,
                    object.plaintext,
                    object.dek,
                    &context,
                    padded,
                    attempts,
                    jitter,
                )
                .await?;
            uploads += padded * usize::from(attempts);
            let item = object.item.reseal(
                trust_pin,
                &head,
                object.signer,
                object.epoch_key,
                object.dek,
                blobs,
            )?;
            self.delay.delay(jitter.sample()?).await;
            adapter
                .put_record(
                    keytog_core::castle::CITEM_TYPE,
                    &item.rkey().to_text(),
                    &serde_json::to_value(&item)?,
                    Some(object.cid),
                )
                .await?;
            items.push(item);
        }

        if uploads != usize::from(plan.upload_budget())
            || items.len() != usize::from(plan.record_budget())
        {
            return Err(StorageError::CadenceUnsatisfiable);
        }
        let records = items.len();
        Ok(SessionOutcome {
            items,
            uploads,
            records,
        })
    }

    #[allow(clippy::too_many_arguments)] // One object needs its payload, key, and cadence.
    async fn upload_object<A: StorageAdapter>(
        &self,
        adapter: &A,
        plaintext: &[u8],
        dek: &ObjectDek,
        context: &ObjectContext,
        padded: usize,
        attempts: u8,
        jitter: &JitterPolicy,
    ) -> Result<Vec<BlobRef>, StorageError> {
        let mut accepted = None;
        for _ in 0..attempts {
            let sealed = seal_object_with_min_padding(
                plaintext,
                dek,
                context,
                u32::try_from(padded).map_err(|_| StorageError::CadenceUnsatisfiable)?,
            )?;
            if sealed.chunks().len() != padded {
                return Err(StorageError::CadenceUnsatisfiable);
            }
            let mut references = Vec::with_capacity(padded);
            let mut all_generic = true;
            for chunk in sealed.chunks() {
                self.delay.delay(jitter.sample()?).await;
                let reference = adapter.upload_blob(chunk, GENERIC_MIME).await?;
                if reference.size != chunk.len() as u64 {
                    return Err(StorageError::SizeMismatch);
                }
                if reference.cid != atproto_dasl::compute_raw_cid(chunk).to_string() {
                    return Err(StorageError::CidMismatch);
                }
                if reference.mime_type != GENERIC_MIME {
                    all_generic = false;
                }
                references.push(reference);
            }
            if all_generic && accepted.is_none() {
                accepted = Some(references);
            }
        }
        accepted.ok_or(StorageError::MimeNotGeneric)
    }
}
