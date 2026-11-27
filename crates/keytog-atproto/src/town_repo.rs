//! I/O-to-pure adapter for loading and publishing a Town.
//!
//! [`TownRepository`] validates AT-URIs and PDS-reported record CIDs before
//! converting records to core types, then streams entries through the
//! incremental [`TownVerifier`]. The repository DID, vault ID, and TAK key come
//! only from the caller-supplied [`TownTrustPin`].

use std::collections::BTreeSet;

use keytog_core::datamodel;
use keytog_core::town::{
    ENTRY_TYPE, MANIFEST_TYPE, SINGLETON_RKEY, TOWN_HEAD_TYPE, TownEntry, TownHead, TownManifest,
    TownSummary, TownTrustPin, TownVerifier,
};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::anchor_store::AnchorPublisher;
use crate::storage::{
    RecordWrite, StorageAdapter, StorageError, StoreRevision, StoredRecord, check_record_limits,
    validate_limit, validate_rkey,
};

/// Required bounds for a Town load.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TownLoadLimits {
    /// Records requested per page, `1..=100`.
    pub page_size: u8,
    /// Maximum number of entries.
    pub max_entries: usize,
    /// Maximum cumulative JSON bytes across entries.
    pub max_encoded_bytes: usize,
    /// Maximum JSON depth of any record.
    pub max_record_depth: usize,
    /// Maximum JSON node count of any record.
    pub max_record_nodes: usize,
}

impl TownLoadLimits {
    /// Creates limits, requiring every cap to be positive.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] when a cap is zero or `page_size` is
    /// outside `1..=100`.
    pub fn new(
        page_size: u8,
        max_entries: usize,
        max_encoded_bytes: usize,
        max_record_depth: usize,
        max_record_nodes: usize,
    ) -> Result<Self, StorageError> {
        let limits = Self {
            page_size,
            max_entries,
            max_encoded_bytes,
            max_record_depth,
            max_record_nodes,
        };
        limits.validate()?;
        Ok(limits)
    }

    /// Checks every cap.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] for a zero cap or an invalid page size.
    pub fn validate(&self) -> Result<(), StorageError> {
        validate_limit(self.page_size)?;
        if self.max_entries == 0
            || self.max_encoded_bytes == 0
            || self.max_record_depth == 0
            || self.max_record_nodes == 0
        {
            return Err(StorageError::Config("Town limits must be positive"));
        }
        Ok(())
    }
}

/// Reads and writes Town records through a [`StorageAdapter`].
#[derive(Debug)]
pub struct TownRepository;

impl TownRepository {
    /// Creates the singleton manifest and genesis Town head atomically.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Town`] when the manifest or head fails
    /// verification, [`StorageError::AlreadyExists`] when either singleton
    /// exists, or an adapter error.
    pub async fn initialize<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &TownTrustPin,
        manifest: &TownManifest,
        genesis_head: &TownHead,
    ) -> Result<(), StorageError> {
        let verifier = TownVerifier::new(manifest, genesis_head, None, trust_pin)
            .map_err(StorageError::Town)?;
        verifier.finish().map_err(StorageError::Town)?;

        let manifest_value = serde_json::to_value(manifest)?;
        let head_value = serde_json::to_value(genesis_head)?;
        adapter
            .apply_writes(&[
                RecordWrite::Create {
                    collection: MANIFEST_TYPE.to_string(),
                    rkey: SINGLETON_RKEY.to_string(),
                    value: manifest_value,
                },
                RecordWrite::Create {
                    collection: TOWN_HEAD_TYPE.to_string(),
                    rkey: SINGLETON_RKEY.to_string(),
                    value: head_value,
                },
            ])
            .await
    }

    /// Atomically writes a new TAK-signed manifest and a head that binds it
    /// while preserving the current entry head.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Town`] for an invalid revision or head binding,
    /// [`StorageError::InvalidRecord`] when the manifest sequence does not
    /// advance or the entry head changes, and adapter errors.
    pub async fn update_manifest<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &TownTrustPin,
        manifest: &TownManifest,
        town_head: &TownHead,
    ) -> Result<(), StorageError> {
        let revision = Self::snapshot_revision(adapter).await?;
        let current_manifest = Self::read_manifest(adapter, trust_pin, None).await?;
        let current_head = Self::read_head(adapter, trust_pin, None).await?;
        // The adapter is untrusted. Verify the state we are about to build on
        // before using its manifest sequence or entry head.
        TownVerifier::new(&current_manifest, &current_head, None, trust_pin)
            .map_err(StorageError::Town)?;
        let expected_seq = current_manifest
            .manifest_seq()
            .checked_add(1)
            .ok_or(StorageError::InvalidRecord)?;
        if manifest.manifest_seq() != expected_seq {
            return Err(StorageError::InvalidRecord);
        }
        if town_head.entry_seq() != current_head.entry_seq()
            || town_head.entry_head() != current_head.entry_head()
        {
            return Err(StorageError::InvalidRecord);
        }
        // Validates both signatures and the manifest/head binding.
        TownVerifier::new(manifest, town_head, None, trust_pin).map_err(StorageError::Town)?;

        adapter
            .apply_writes_at(
                Some(&revision),
                &[
                    RecordWrite::Put {
                        collection: MANIFEST_TYPE.to_string(),
                        rkey: SINGLETON_RKEY.to_string(),
                        value: serde_json::to_value(manifest)?,
                    },
                    RecordWrite::Put {
                        collection: TOWN_HEAD_TYPE.to_string(),
                        rkey: SINGLETON_RKEY.to_string(),
                        value: serde_json::to_value(town_head)?,
                    },
                ],
            )
            .await
    }

    /// Loads and verifies the singleton manifest and Town head without
    /// scanning entries.
    ///
    /// # Errors
    ///
    /// Returns the same manifest/head errors as [`Self::load`].
    pub async fn read_state<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &TownTrustPin,
        limits: Option<&TownLoadLimits>,
    ) -> Result<(TownManifest, TownHead), StorageError> {
        let manifest = Self::read_manifest(adapter, trust_pin, limits).await?;
        let head = Self::read_head(adapter, trust_pin, limits).await?;
        TownVerifier::new(&manifest, &head, None, trust_pin).map_err(StorageError::Town)?;
        Ok((manifest, head))
    }

    /// Loads the manifest, head, every entry page, and the latest local anchor.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::ResourceLimit`] when a load limit is exceeded,
    /// [`StorageError::CidMismatch`] when a PDS-reported CID does not match
    /// the record, [`StorageError::InvalidPath`] for a relocated record,
    /// [`StorageError::MalformedArchive`] for a cursor loop or bad ordering,
    /// [`StorageError::Town`] for a verification failure, and adapter errors.
    pub async fn load<A, P>(
        adapter: &A,
        anchors: &P,
        trust_pin: &TownTrustPin,
        limits: &TownLoadLimits,
    ) -> Result<TownSummary, StorageError>
    where
        A: StorageAdapter,
        P: AnchorPublisher + ?Sized,
    {
        limits.validate()?;
        let manifest = Self::read_manifest(adapter, trust_pin, Some(limits)).await?;
        let head = Self::read_head(adapter, trust_pin, Some(limits)).await?;
        let anchor = anchors.latest(trust_pin.vault_id_text()).await?;
        let mut verifier = TownVerifier::new(&manifest, &head, anchor.as_ref(), trust_pin)
            .map_err(StorageError::Town)?;

        let mut cursor: Option<String> = None;
        let mut seen_cursors = BTreeSet::new();
        let mut previous_rkey: Option<String> = None;
        let mut entry_count = 0usize;
        let mut encoded_bytes = 0usize;

        loop {
            let page = adapter
                .list_records(ENTRY_TYPE, cursor.as_deref(), limits.page_size)
                .await?;
            if page.records.is_empty() {
                if page.cursor.is_some() {
                    return Err(StorageError::MalformedArchive);
                }
                break;
            }
            for record in page.records {
                let (collection, rkey) = adapter.parse_record_uri(&record.uri)?;
                if collection != ENTRY_TYPE {
                    return Err(StorageError::InvalidPath);
                }
                if previous_rkey
                    .as_deref()
                    .is_some_and(|previous| rkey.as_str() <= previous)
                {
                    return Err(StorageError::MalformedArchive);
                }
                previous_rkey = Some(rkey.clone());

                entry_count = entry_count.saturating_add(1);
                if entry_count > limits.max_entries {
                    return Err(StorageError::ResourceLimit);
                }
                encoded_bytes =
                    encoded_bytes.saturating_add(datamodel::drisl_bytes(&record.value)?.len());
                if encoded_bytes > limits.max_encoded_bytes {
                    return Err(StorageError::ResourceLimit);
                }
                let entry = Self::parse_entry(adapter, &record, &rkey, trust_pin, limits)?;
                verifier.push_entry(&entry).map_err(StorageError::Town)?;
            }

            match page.cursor {
                Some(next) => {
                    if !seen_cursors.insert(next.clone()) {
                        return Err(StorageError::MalformedArchive);
                    }
                    cursor = Some(next);
                }
                None => break,
            }
        }

        verifier.finish().map_err(StorageError::Town)
    }

    /// Atomically creates an entry and its new Town head.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Town`] when the current head or the new pair
    /// fails binding checks, [`StorageError::AlreadyExists`] when the next
    /// entry rkey is taken, and adapter errors.
    pub async fn append<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &TownTrustPin,
        entry: &TownEntry,
        town_head: &TownHead,
    ) -> Result<(), StorageError> {
        let revision = Self::snapshot_revision(adapter).await?;
        let manifest = Self::read_manifest(adapter, trust_pin, None).await?;
        let current_head = Self::read_head(adapter, trust_pin, None).await?;
        TownVerifier::new(&manifest, &current_head, None, trust_pin).map_err(StorageError::Town)?;

        if entry.record_type() != ENTRY_TYPE {
            return Err(StorageError::Town(
                keytog_core::town::TownError::InvalidRecordType {
                    expected: ENTRY_TYPE,
                },
            ));
        }
        if town_head.record_type() != TOWN_HEAD_TYPE {
            return Err(StorageError::Town(
                keytog_core::town::TownError::InvalidRecordType {
                    expected: TOWN_HEAD_TYPE,
                },
            ));
        }
        if entry.zone() != keytog_core::town::ZONE || town_head.zone() != keytog_core::town::ZONE {
            return Err(StorageError::Town(
                keytog_core::town::TownError::InvalidZone,
            ));
        }
        if entry.vault_id() != trust_pin.vault_id_text()
            || town_head.vault_id() != trust_pin.vault_id_text()
        {
            return Err(StorageError::Town(
                keytog_core::town::TownError::VaultMismatch,
            ));
        }
        if entry.signatures().is_empty() || town_head.signatures().is_empty() {
            return Err(StorageError::Town(
                keytog_core::town::TownError::MissingSignatures,
            ));
        }
        if town_head.manifest_seq() != manifest.manifest_seq()
            || town_head.manifest_cid()
                != manifest
                    .record_cid()
                    .map_err(StorageError::Town)?
                    .to_string()
        {
            return Err(StorageError::Town(
                keytog_core::town::TownError::HeadManifestMismatch,
            ));
        }
        let expected_seq = current_head
            .entry_seq()
            .checked_add(1)
            .ok_or(StorageError::Town(
                keytog_core::town::TownError::EntrySequenceOverflow { seq: u64::MAX },
            ))?;
        if entry.seq() != expected_seq {
            return Err(StorageError::Town(
                keytog_core::town::TownError::EntrySequence {
                    expected: expected_seq,
                    found: entry.seq(),
                },
            ));
        }
        if entry.prev() != current_head.entry_head() {
            return Err(StorageError::Town(
                keytog_core::town::TownError::PrevMismatch,
            ));
        }
        if entry.rkey() != format!("{:012}", entry.seq()) {
            return Err(StorageError::Town(
                keytog_core::town::TownError::RkeyMismatch,
            ));
        }
        let entry_cid = entry.record_cid().map_err(StorageError::Town)?.to_string();
        if town_head.entry_seq() != entry.seq()
            || town_head.entry_head() != Some(entry_cid.as_str())
        {
            return Err(StorageError::Town(
                keytog_core::town::TownError::HeadEntryMismatch,
            ));
        }
        validate_rkey(entry.rkey())?;
        entry
            .verify(&manifest, trust_pin)
            .map_err(StorageError::Town)?;
        town_head
            .verify(&manifest, trust_pin)
            .map_err(StorageError::Town)?;

        adapter
            .apply_writes_at(
                Some(&revision),
                &[
                    RecordWrite::Create {
                        collection: ENTRY_TYPE.to_string(),
                        rkey: entry.rkey().to_string(),
                        value: serde_json::to_value(entry)?,
                    },
                    RecordWrite::Put {
                        collection: TOWN_HEAD_TYPE.to_string(),
                        rkey: SINGLETON_RKEY.to_string(),
                        value: serde_json::to_value(town_head)?,
                    },
                ],
            )
            .await
    }

    async fn snapshot_revision<A: StorageAdapter>(
        adapter: &A,
    ) -> Result<StoreRevision, StorageError> {
        adapter.repo_revision().await?.ok_or(StorageError::Config(
            "adapter does not support batch revisions",
        ))
    }

    async fn read_manifest<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &TownTrustPin,
        limits: Option<&TownLoadLimits>,
    ) -> Result<TownManifest, StorageError> {
        let record = adapter
            .get_record(MANIFEST_TYPE, SINGLETON_RKEY)
            .await?
            .ok_or(StorageError::NotFound)?;
        Self::parse_record(
            adapter,
            &record,
            MANIFEST_TYPE,
            SINGLETON_RKEY,
            trust_pin,
            limits,
        )
    }

    async fn read_head<A: StorageAdapter>(
        adapter: &A,
        trust_pin: &TownTrustPin,
        limits: Option<&TownLoadLimits>,
    ) -> Result<TownHead, StorageError> {
        let record = adapter
            .get_record(TOWN_HEAD_TYPE, SINGLETON_RKEY)
            .await?
            .ok_or(StorageError::NotFound)?;
        Self::parse_record(
            adapter,
            &record,
            TOWN_HEAD_TYPE,
            SINGLETON_RKEY,
            trust_pin,
            limits,
        )
    }

    fn parse_record<T: DeserializeOwned>(
        adapter: &impl StorageAdapter,
        record: &StoredRecord,
        expected_collection: &str,
        expected_rkey: &str,
        _trust_pin: &TownTrustPin,
        limits: Option<&TownLoadLimits>,
    ) -> Result<T, StorageError> {
        let (collection, rkey) = adapter.parse_record_uri(&record.uri)?;
        if collection != expected_collection || rkey.as_str() != expected_rkey {
            return Err(StorageError::InvalidPath);
        }
        if let Some(limits) = limits {
            check_record_limits(
                &record.value,
                limits.max_record_depth,
                limits.max_record_nodes,
            )?;
        }
        Self::check_reported_cid(record)?;
        serde_json::from_value(record.value.clone()).map_err(StorageError::Json)
    }

    fn parse_entry(
        adapter: &impl StorageAdapter,
        record: &StoredRecord,
        expected_rkey: &str,
        _trust_pin: &TownTrustPin,
        limits: &TownLoadLimits,
    ) -> Result<TownEntry, StorageError> {
        let (collection, rkey) = adapter.parse_record_uri(&record.uri)?;
        if collection != ENTRY_TYPE || rkey.as_str() != expected_rkey {
            return Err(StorageError::InvalidPath);
        }
        let value_rkey = record
            .value
            .get("rkey")
            .and_then(Value::as_str)
            .ok_or(StorageError::InvalidRecord)?;
        if value_rkey != rkey.as_str() {
            return Err(StorageError::InvalidPath);
        }
        check_record_limits(
            &record.value,
            limits.max_record_depth,
            limits.max_record_nodes,
        )?;
        Self::check_reported_cid(record)?;
        serde_json::from_value(record.value.clone()).map_err(StorageError::Json)
    }

    fn check_reported_cid(record: &StoredRecord) -> Result<(), StorageError> {
        let computed = datamodel::record_cid(&record.value)?.to_string();
        if computed != record.cid {
            return Err(StorageError::CidMismatch);
        }
        Ok(())
    }
}
