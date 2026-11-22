//! Fixed-cadence Keep session executor.
//!
//! A session performs exactly the planned item writes, the mandatory trailing
//! `keepIndex` CAS write, and the planned blob-upload requests. Every object is
//! sealed and uploaded once per configured MIME attempt, including attempts
//! after the first all-generic success. Jitter is applied through an injectable
//! delay seam.
//!
//! A gate failure writes no record for the failing object and no trailing index
//! after an item failure. Earlier successful item writes may remain; the
//! trailing index and `rebuild_index` are the crash-recovery path.

use keytog_core::castle::DeviceSigningKey;
use keytog_core::container::{
    ObjectContext, ZoneId, chunk_count_for_len, open_object, padded_chunk_count,
    seal_object_with_min_padding,
};
use keytog_core::keep::{
    JitterPolicy, KeepError, KeepId, KeepIndex, KeepIndexEntry, KeepIndexPayloadV1,
    KeepPayloadHeader, KeepTrustPin, Kitem,
};
use keytog_core::keys::{EpochKey, ObjectDek};
use keytog_core::wire::BlobRef;

use std::collections::BTreeSet;

use crate::castle_session::SessionDelay;
use crate::keep_repo::{CheckedKeepState, KeepKeySource, KeepRepository, LiveKeepObjects};
use crate::mime::GENERIC_MIME;
use crate::storage::{StorageAdapter, StorageError};

/// A real object written by a session.
pub struct KeepRealObject<'a> {
    /// Object identifier.
    pub object_id: KeepId,
    /// Plaintext beginning with the `KBP1` header.
    pub plaintext: &'a [u8],
    /// Object DEK.
    pub dek: &'a ObjectDek,
    /// Device that signs the `kitem`.
    pub signer: &'a DeviceSigningKey,
}

/// An existing item rewritten as a no-op at its creation epoch.
pub struct KeepExistingObject<'a> {
    /// Existing `kitem`.
    pub item: &'a Kitem,
    /// Existing `kitem` record CID.
    pub cid: &'a str,
    /// Authenticated plaintext beginning with the `KBP1` header.
    pub plaintext: &'a [u8],
    /// Object DEK.
    pub dek: &'a ObjectDek,
    /// Creation-epoch key for `item.epoch()`.
    pub epoch_key: &'a EpochKey,
    /// Device that signs the replacement item.
    pub signer: &'a DeviceSigningKey,
}

/// A completed Keep session.
#[derive(Clone, Debug)]
pub struct KeepSessionOutcome {
    items: Vec<Kitem>,
    index: KeepIndex,
    uploads: usize,
    records: usize,
}

impl KeepSessionOutcome {
    /// Returns the written or updated items.
    #[must_use]
    pub fn items(&self) -> &[Kitem] {
        &self.items
    }

    /// Returns the committed index version.
    #[must_use]
    pub fn index(&self) -> &KeepIndex {
        &self.index
    }

    /// Returns the actual upload-request count.
    #[must_use]
    pub const fn uploads(&self) -> usize {
        self.uploads
    }

    /// Returns the actual record-write count, including the trailing index.
    #[must_use]
    pub const fn records(&self) -> usize {
        self.records
    }
}

/// Executes a validated [`keytog_core::keep::KeepSessionPlan`] against a storage
/// adapter.
pub struct KeepSessionExecutor<'a> {
    delay: &'a dyn SessionDelay,
}

impl<'a> KeepSessionExecutor<'a> {
    /// Creates an executor over `delay`.
    #[must_use]
    pub fn new(delay: &'a dyn SessionDelay) -> Self {
        Self { delay }
    }

    /// Executes exactly the planned uploads and records.
    ///
    /// The supplied objects must fit the plan's reserved buckets, the index must
    /// have `indexSeq + 1` under the current epoch, and the projected index must
    /// keep unique object IDs. Every item is re-sealed for each fixed MIME
    /// attempt; unused attempts remain unreferenced. The trailing index uses a
    /// fresh session-generated DEK and is committed last.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::CadenceUnsatisfiable`] when the plan and objects
    /// disagree, [`KeepError::PlaintextMismatch`] when a no-op plaintext does not
    /// match the authenticated existing object, [`KeepError::IndexSequence`] for
    /// a duplicate projected entry, [`StorageError::MimeNotGeneric`], size/CID
    /// errors, or an adapter/repository failure.
    #[allow(clippy::too_many_arguments)] // A session binds plan, keys, objects, and index.
    pub async fn execute<A, I>(
        &self,
        adapter: &A,
        trust_pin: &KeepTrustPin,
        index_store: &I,
        state: &CheckedKeepState<'_>,
        plan: &keytog_core::keep::KeepSessionPlan,
        jitter: &JitterPolicy,
        epoch_key: &EpochKey,
        index_signer: &DeviceSigningKey,
        real: &[KeepRealObject<'_>],
        existing: &[KeepExistingObject<'_>],
    ) -> Result<KeepSessionOutcome, StorageError>
    where
        A: StorageAdapter,
        I: crate::keep_checkpoint::KeepIndexStore + ?Sized,
    {
        if real.len() != plan.real().len() || existing.len() != plan.no_ops().len() {
            return Err(StorageError::CadenceUnsatisfiable);
        }
        let verified = state.verified_head(trust_pin)?;
        if epoch_key.epoch() != verified.epoch() || epoch_key.is_zero() {
            return Err(KeepError::EpochMismatch.into());
        }
        let index_dek = ObjectDek::generate().map_err(KeepError::from)?;
        if index_dek.is_zero() {
            return Err(KeepError::InsecureKeyMaterial.into());
        }
        let key_source = KeepKeySource { epoch_key };
        let mut entries = KeepRepository::list_objects(
            adapter,
            trust_pin,
            state.state(),
            &key_source,
            &crate::keep_repo::KeepLoadLimits::default(),
        )
        .await?;
        // The decrypted index does not name a `kitem` committed before a crashed
        // `put_index`, so the duplicate gate also scans the live records. Two
        // items for one object identifier would brick `rebuild_index`.
        let mut live = LiveKeepObjects::new(
            KeepRepository::live_object_ids(
                adapter,
                trust_pin,
                state,
                &crate::keep_repo::KeepLoadLimits::default(),
            )
            .await?,
        );
        for entry in &entries {
            live.insert(entry.object_id());
        }
        let mut indexed: BTreeSet<KeepId> = entries.iter().map(KeepIndexEntry::object_id).collect();
        // Object identifiers this session plans to write. `live` stays the
        // repository set until each write commits.
        let mut planned: BTreeSet<KeepId> = BTreeSet::new();
        // Preflight every object's true bucket, its KBP1 framing, and the
        // projected index before any write. Placeholder record keys only size
        // the projected index; actual rkeys are minted by `Kitem::seal` and are
        // independently checked for uniqueness when the index is built.
        for (index, object) in real.iter().enumerate() {
            KeepPayloadHeader::decode(object.plaintext)?;
            let expected = usize::try_from(plan.real()[index])
                .map_err(|_| StorageError::CadenceUnsatisfiable)?;
            if padded_len(object.plaintext.len())? > expected {
                return Err(StorageError::CadenceUnsatisfiable);
            }
        }
        for (index, object) in existing.iter().enumerate() {
            let expected = usize::try_from(plan.no_ops()[index])
                .map_err(|_| StorageError::CadenceUnsatisfiable)?;
            if padded_len(object.plaintext.len())? > expected {
                return Err(StorageError::CadenceUnsatisfiable);
            }
        }
        let mut reserved: BTreeSet<KeepId> = entries.iter().map(KeepIndexEntry::rkey).collect();
        reserved.extend(indexed.iter().copied());
        let mut projected = entries.clone();
        let mut placeholder = 0u64;
        for object in real {
            if live.contains(&object.object_id) || !planned.insert(object.object_id) {
                return Err(KeepError::DuplicateObjectId.into());
            }
            indexed.insert(object.object_id);
            let mut rkey = placeholder_rkey(placeholder);
            placeholder = placeholder.saturating_add(1);
            while !reserved.insert(rkey) {
                rkey = placeholder_rkey(placeholder);
                placeholder = placeholder.saturating_add(1);
            }
            projected.push(KeepIndexEntry::new(object.object_id, rkey));
        }
        let projected_plaintext = KeepIndexPayloadV1::encode(projected)?;
        let index_bucket =
            usize::try_from(plan.index_chunks()).map_err(|_| StorageError::CadenceUnsatisfiable)?;
        if padded_len(projected_plaintext.len())? > index_bucket {
            return Err(StorageError::CadenceUnsatisfiable);
        }

        let attempts = plan.mime_attempts_per_object();
        let mut items = Vec::with_capacity(real.len() + existing.len());
        let mut uploads = 0usize;

        for (index, object) in real.iter().enumerate() {
            let padded = usize::try_from(plan.real()[index])
                .map_err(|_| StorageError::CadenceUnsatisfiable)?;
            let context = ObjectContext {
                vault_id: trust_pin.vault_id(),
                zone_id: ZoneId::Keep,
                epoch: verified.epoch(),
                object_id: keytog_core::container::ObjectId::new(*object.object_id.as_bytes()),
            };
            let (blobs, observed) = self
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
            uploads += observed;
            let item = Kitem::seal(
                trust_pin,
                &verified,
                object.signer,
                object.object_id,
                epoch_key,
                object.dek,
                blobs,
            )?;
            self.delay
                .delay(jitter.sample().map_err(StorageError::Castle)?)
                .await;
            KeepRepository::append_item(adapter, trust_pin, state, &item, &live).await?;
            live.insert(item.object_id());
            entries.push(KeepIndexEntry::new(item.object_id(), item.rkey()));
            items.push(item);
        }

        for (index, object) in existing.iter().enumerate() {
            let padded = usize::try_from(plan.no_ops()[index])
                .map_err(|_| StorageError::CadenceUnsatisfiable)?;
            // The write guard must name the exact authenticated record, not a
            // caller-supplied CID for a different version.
            let expected_cid = object.item.record_cid()?.to_string();
            if expected_cid != object.cid {
                return Err(StorageError::CidMismatch);
            }
            let authenticated = self
                .authenticated_plaintext(adapter, trust_pin, state, object)
                .await?;
            if authenticated.as_slice() != object.plaintext {
                return Err(KeepError::PlaintextMismatch.into());
            }
            let context = ObjectContext {
                vault_id: trust_pin.vault_id(),
                zone_id: ZoneId::Keep,
                epoch: object.item.epoch(),
                object_id: keytog_core::container::ObjectId::new(
                    *object.item.object_id().as_bytes(),
                ),
            };
            let (blobs, observed) = self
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
            uploads += observed;
            let item = object.item.reseal(
                trust_pin,
                &verified,
                object.signer,
                object.epoch_key,
                object.dek,
                blobs,
            )?;
            self.delay
                .delay(jitter.sample().map_err(StorageError::Castle)?)
                .await;
            KeepRepository::replace_item(adapter, trust_pin, state, &item, &expected_cid).await?;
            items.push(item);
        }

        // The trailing index incorporates the prior entries plus the successful
        // real creates. No-op rewrites keep their existing entries.
        entries.sort_by_key(KeepIndexEntry::object_id);
        KeepIndexPayloadV1::validate(&entries)?;
        let plaintext = KeepIndexPayloadV1::encode(entries)?;
        let index_seq = state
            .index()
            .index_seq()
            .checked_add(1)
            .ok_or(KeepError::IndexSequence)?;
        let context = ObjectContext {
            vault_id: trust_pin.vault_id(),
            zone_id: ZoneId::Keep,
            epoch: verified.epoch(),
            object_id: KeepIndex::object_id(index_seq),
        };
        let padded =
            usize::try_from(plan.index_chunks()).map_err(|_| StorageError::CadenceUnsatisfiable)?;
        let (blobs, observed) = self
            .upload_object(
                adapter, &plaintext, &index_dek, &context, padded, attempts, jitter,
            )
            .await?;
        uploads += observed;
        let index = KeepIndex::seal(
            trust_pin,
            &verified,
            index_signer,
            index_seq,
            epoch_key,
            &index_dek,
            blobs,
        )?;
        self.delay
            .delay(jitter.sample().map_err(StorageError::Castle)?)
            .await;
        KeepRepository::put_index(adapter, trust_pin, index_store, state, &index).await?;
        records_check(plan, items.len(), uploads)?;

        Ok(KeepSessionOutcome {
            records: items.len() + 1,
            items,
            index,
            uploads,
        })
    }

    async fn authenticated_plaintext<A: StorageAdapter>(
        &self,
        adapter: &A,
        trust_pin: &KeepTrustPin,
        state: &CheckedKeepState<'_>,
        object: &KeepExistingObject<'_>,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, StorageError> {
        let verified = state.verified_head(trust_pin)?;
        object.item.verify(trust_pin, &verified)?;
        if object.epoch_key.epoch() != object.item.epoch() {
            return Err(KeepError::EpochMismatch.into());
        }
        let dek = object
            .item
            .open_verified(trust_pin, &verified, object.epoch_key)?;
        let limits = crate::keep_repo::KeepLoadLimits::default();
        let mut total = 0usize;
        let mut chunks = Vec::with_capacity(object.item.blobs().len());
        for blob in object.item.blobs() {
            total = total.saturating_add(
                usize::try_from(blob.size).map_err(|_| StorageError::ResourceLimit)?,
            );
            if total > limits.max_object_bytes {
                return Err(StorageError::ResourceLimit);
            }
            let bytes = adapter.get_blob(&blob.cid).await?;
            crate::mime::verify_blob_bytes(blob, &bytes, Some(keytog_core::keep::KEEP_BLOB_LEN))?;
            chunks.push(bytes);
        }
        let context = ObjectContext {
            vault_id: trust_pin.vault_id(),
            zone_id: ZoneId::Keep,
            epoch: object.item.epoch(),
            object_id: keytog_core::container::ObjectId::new(*object.item.object_id().as_bytes()),
        };
        open_object(&chunks, &dek, &context).map_err(StorageError::Container)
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
    ) -> Result<(Vec<BlobRef>, usize), StorageError> {
        let mut accepted = None;
        let mut observed = 0usize;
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
                self.delay
                    .delay(jitter.sample().map_err(StorageError::Castle)?)
                    .await;
                let reference = adapter.upload_blob(chunk, GENERIC_MIME).await?;
                observed += 1;
                crate::mime::verify_blob_reference(&reference, chunk)?;
                if reference.mime_type != GENERIC_MIME {
                    all_generic = false;
                }
                references.push(reference);
            }
            if all_generic && accepted.is_none() {
                accepted = Some(references);
            }
        }
        accepted
            .map(|references| (references, observed))
            .ok_or(StorageError::MimeNotGeneric)
    }
}

fn padded_len(len: usize) -> Result<usize, StorageError> {
    let len = u64::try_from(len).map_err(|_| StorageError::ResourceLimit)?;
    let true_count = chunk_count_for_len(len)?;
    let padded = padded_chunk_count(true_count)?;
    usize::try_from(padded).map_err(|_| StorageError::ResourceLimit)
}

fn placeholder_rkey(counter: u64) -> KeepId {
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(b"keepnoop");
    bytes[8..].copy_from_slice(&counter.to_be_bytes());
    KeepId::from_bytes(bytes)
}

fn records_check(
    plan: &keytog_core::keep::KeepSessionPlan,
    items: usize,
    uploads: usize,
) -> Result<(), StorageError> {
    if uploads != usize::try_from(plan.upload_count()).unwrap_or(usize::MAX)
        || items + 1 != plan.record_count()
        || items + 1 != usize::from(plan.record_budget())
    {
        return Err(StorageError::CadenceUnsatisfiable);
    }
    Ok(())
}
