//! Backup inventory, limits, and redacted restore evidence.
//!
//! This module is pure: it validates a backup manifest, extracts blob
//! references from records, and reports restore or sync outcomes. It performs no
//! I/O and stores no filenames, plaintext timestamps, plaintext hashes, or
//! secrets in serialized output.
//!
//! A manifest is an inventory, not proof of completeness or a trust root.
//! Callers must still validate exact coverage against a pinned source view and
//! run the zone verifiers before claiming a verified transfer.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;

use crate::container::ZoneId;
use crate::datamodel;
use crate::keep::KeepHead;
use crate::town::vault_id_from_string;
use crate::wire::{BlobRef, WireError};

/// The collections a whole-vault backup covers, in canonical manifest order.
pub const VAULT_COLLECTIONS: [&str; 15] = [
    "dev.keytog.manifest",
    "dev.keytog.townHead",
    "dev.keytog.entry",
    "dev.keytog.castleHead",
    "dev.keytog.cenvelope",
    "dev.keytog.deviceEnvelope",
    "dev.keytog.pukRotation",
    "dev.keytog.castleEpochLink",
    "dev.keytog.citem",
    "dev.keytog.grant",
    "dev.keytog.keepHead",
    "dev.keytog.kenvelope",
    "dev.keytog.keepEpochLink",
    "dev.keytog.kitem",
    "dev.keytog.keepIndex",
];

/// Hard cap on records accepted from one manifest.
pub const MAX_BACKUP_RECORDS: usize = 1_000_000;

/// Hard cap on retained signed Keep heads carried in one manifest.
pub const MAX_BACKUP_KEEP_HEADS: usize = 4096;

/// Hard cap on blobs accepted from one manifest.
pub const MAX_BACKUP_BLOBS: usize = 1_000_000;

/// Hard cap on one encoded record's size in bytes.
pub const MAX_BACKUP_RECORD_BYTES: u64 = 1 << 30;

/// Hard cap on one encoded manifest's size in bytes.
pub const MAX_BACKUP_MANIFEST_BYTES: u64 = 1 << 30;

/// Hard cap on the cumulative backup size in bytes (16 TiB).
pub const MAX_BACKUP_TOTAL_BYTES: u64 = 1 << 44;

/// Hard cap on retained record-value bytes plus the encoded manifest (1 TiB).
pub const MAX_BACKUP_RECORD_BYTES_TOTAL: u64 = 1 << 40;

/// Hard cap on source pages in one transfer.
pub const MAX_BACKUP_PAGES: usize = 1_000_000;

/// Per-transfer work, size, and count limits.
///
/// Every field has a default, and [`BackupLimits::validate`] rejects zero
/// values, values above the hard caps, and internally inconsistent limits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct BackupLimits {
    /// Maximum number of records in one manifest.
    pub max_records: usize,
    /// Maximum number of blobs in one manifest.
    pub max_blobs: usize,
    /// Maximum encoded size of one record in bytes.
    pub max_record_bytes: u64,
    /// Maximum encoded size of the manifest in bytes.
    pub max_manifest_bytes: u64,
    /// Maximum sum of encoded retained record values plus the encoded manifest.
    ///
    /// This bounds in-memory source views independently of the full backup
    /// size. It must be at least [`Self::max_record_bytes`] and no greater than
    /// [`Self::max_total_bytes`].
    pub max_record_bytes_total: u64,
    /// Maximum sum of encoded record values, manifest, and blob sizes in bytes.
    ///
    /// Record values are bounded separately by [`Self::max_record_bytes`] and
    /// [`Self::max_record_bytes_total`]; this cap bounds the whole transfer,
    /// including content-addressed blobs.
    pub max_total_bytes: u64,
    /// Maximum number of source pages read in one transfer.
    pub max_pages: usize,
}

impl BackupLimits {
    /// Default limits: 100,000 records and blobs, 8 MiB per record, 64 MiB per
    /// manifest, 256 MiB retained record values plus manifest, 1 TiB total,
    /// and 10,000 pages.
    pub const DEFAULT: Self = Self {
        max_records: 100_000,
        max_blobs: 100_000,
        max_record_bytes: 8 * 1024 * 1024,
        max_manifest_bytes: 64 * 1024 * 1024,
        max_record_bytes_total: 256 * 1024 * 1024,
        max_total_bytes: 1 << 40,
        max_pages: 10_000,
    };

    /// Validates the limits against the hard caps and each other.
    ///
    /// # Errors
    ///
    /// Returns [`BackupError::InvalidLimit`] for a zero, oversized, or
    /// inconsistent limit.
    pub fn validate(&self) -> Result<(), BackupError> {
        if self.max_records == 0 || self.max_records > MAX_BACKUP_RECORDS {
            return Err(BackupError::InvalidLimit {
                field: "maxRecords",
            });
        }
        if self.max_blobs == 0 || self.max_blobs > MAX_BACKUP_BLOBS {
            return Err(BackupError::InvalidLimit { field: "maxBlobs" });
        }
        if self.max_record_bytes == 0 || self.max_record_bytes > MAX_BACKUP_RECORD_BYTES {
            return Err(BackupError::InvalidLimit {
                field: "maxRecordBytes",
            });
        }
        if self.max_manifest_bytes == 0 || self.max_manifest_bytes > MAX_BACKUP_MANIFEST_BYTES {
            return Err(BackupError::InvalidLimit {
                field: "maxManifestBytes",
            });
        }
        if self.max_record_bytes_total == 0
            || self.max_record_bytes_total > MAX_BACKUP_RECORD_BYTES_TOTAL
            || self.max_record_bytes_total < self.max_record_bytes
        {
            return Err(BackupError::InvalidLimit {
                field: "maxRecordBytesTotal",
            });
        }
        if self.max_total_bytes == 0 || self.max_total_bytes > MAX_BACKUP_TOTAL_BYTES {
            return Err(BackupError::InvalidLimit {
                field: "maxTotalBytes",
            });
        }
        if self.max_pages == 0 || self.max_pages > MAX_BACKUP_PAGES {
            return Err(BackupError::InvalidLimit { field: "maxPages" });
        }
        if u64::try_from(self.max_records).unwrap_or(u64::MAX) > self.max_manifest_bytes
            || u64::try_from(self.max_blobs).unwrap_or(u64::MAX) > self.max_manifest_bytes
        {
            return Err(BackupError::InvalidLimit {
                field: "maxManifestBytes",
            });
        }
        if self.max_record_bytes > self.max_total_bytes
            || self.max_manifest_bytes > self.max_total_bytes
            || self.max_record_bytes_total > self.max_total_bytes
        {
            return Err(BackupError::InvalidLimit {
                field: "maxTotalBytes",
            });
        }
        Ok(())
    }

    /// Rejects a record or blob count above the configured caps.
    ///
    /// # Errors
    ///
    /// Returns [`BackupError::TooManyRecords`] or [`BackupError::TooManyBlobs`].
    pub fn check_counts(&self, records: usize, blobs: usize) -> Result<(), BackupError> {
        if records > self.max_records {
            return Err(BackupError::TooManyRecords {
                count: records,
                limit: self.max_records,
            });
        }
        if blobs > self.max_blobs {
            return Err(BackupError::TooManyBlobs {
                count: blobs,
                limit: self.max_blobs,
            });
        }
        Ok(())
    }

    /// Rejects an encoded manifest above the configured cap.
    ///
    /// # Errors
    ///
    /// Returns [`BackupError::ManifestTooLarge`].
    pub fn check_manifest_size(&self, size: u64) -> Result<(), BackupError> {
        if size > self.max_manifest_bytes {
            return Err(BackupError::ManifestTooLarge {
                size,
                limit: self.max_manifest_bytes,
            });
        }
        Ok(())
    }

    /// Rejects an encoded record above the configured cap.
    ///
    /// # Errors
    ///
    /// Returns [`BackupError::RecordTooLarge`].
    pub fn check_record_size(
        &self,
        collection: &str,
        rkey: &str,
        size: u64,
    ) -> Result<(), BackupError> {
        if size > self.max_record_bytes {
            return Err(BackupError::RecordTooLarge {
                collection: collection.to_string(),
                rkey: rkey.to_string(),
                size,
                limit: self.max_record_bytes,
            });
        }
        Ok(())
    }

    /// Rejects a retained record-value total above the configured memory cap.
    ///
    /// # Errors
    ///
    /// Returns [`BackupError::RecordBytesTotalTooLarge`].
    pub fn check_record_bytes_total(&self, size: u64) -> Result<(), BackupError> {
        if size > self.max_record_bytes_total {
            return Err(BackupError::RecordBytesTotalTooLarge {
                size,
                limit: self.max_record_bytes_total,
            });
        }
        Ok(())
    }

    /// Rejects a cumulative backup above the configured cap.
    ///
    /// # Errors
    ///
    /// Returns [`BackupError::TotalTooLarge`].
    pub fn check_total_bytes(&self, size: u64) -> Result<(), BackupError> {
        if size > self.max_total_bytes {
            return Err(BackupError::TotalTooLarge {
                size,
                limit: self.max_total_bytes,
            });
        }
        Ok(())
    }

    /// Rejects a page count above the configured cap.
    ///
    /// # Errors
    ///
    /// Returns [`BackupError::TooManyPages`].
    pub fn check_pages(&self, pages: usize) -> Result<(), BackupError> {
        if pages > self.max_pages {
            return Err(BackupError::TooManyPages {
                count: pages,
                limit: self.max_pages,
            });
        }
        Ok(())
    }
}

impl Default for BackupLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// One record path in a backup manifest.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupRecordEntry {
    /// Vault collection the record belongs to.
    pub collection: String,
    /// ATProto record key inside the collection.
    pub rkey: String,
    /// DRISL record CID of the complete record, signatures included.
    pub record_cid: String,
}

impl BackupRecordEntry {
    /// Builds and validates a record entry.
    ///
    /// # Errors
    ///
    /// Returns a collection, record-key, or record-CID error.
    pub fn new(
        collection: impl Into<String>,
        rkey: impl Into<String>,
        record_cid: impl Into<String>,
    ) -> Result<Self, BackupError> {
        let entry = Self {
            collection: collection.into(),
            rkey: rkey.into(),
            record_cid: record_cid.into(),
        };
        entry.validate()?;
        Ok(entry)
    }

    /// Validates the collection membership, record key, and record CID syntax.
    ///
    /// # Errors
    ///
    /// Returns [`BackupError::UnknownCollection`],
    /// [`BackupError::InvalidRecordKey`], or [`BackupError::InvalidRecordCid`].
    pub fn validate(&self) -> Result<(), BackupError> {
        validate_collection(&self.collection)?;
        validate_rkey(&self.rkey)?;
        validate_record_cid(&self.record_cid)
    }

    /// Returns the canonical `<collection>/<rkey>` path.
    ///
    /// # Errors
    ///
    /// Returns a collection or record-key error.
    pub fn canonical_path(&self) -> Result<String, BackupError> {
        canonical_path(&self.collection, &self.rkey)
    }
}

/// One blob in a backup manifest.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupBlobEntry {
    /// Raw-codec CIDv1 with a SHA-256 multihash.
    pub blob_cid: String,
    /// Exact blob size in bytes.
    pub size: u64,
}

impl BackupBlobEntry {
    /// Builds and validates a blob entry.
    ///
    /// # Errors
    ///
    /// Returns [`BackupError::InvalidBlobCid`] for a malformed CID or
    /// [`BackupError::InvalidBlobSize`] for a zero size.
    pub fn new(blob_cid: impl Into<String>, size: u64) -> Result<Self, BackupError> {
        let entry = Self {
            blob_cid: blob_cid.into(),
            size,
        };
        entry.validate()?;
        Ok(entry)
    }

    /// Validates the blob CID syntax and size.
    ///
    /// # Errors
    ///
    /// Returns [`BackupError::InvalidBlobCid`] or
    /// [`BackupError::InvalidBlobSize`].
    pub fn validate(&self) -> Result<(), BackupError> {
        validate_blob_cid(&self.blob_cid)?;
        if self.size == 0 {
            return Err(BackupError::InvalidBlobSize {
                blob_cid: self.blob_cid.clone(),
            });
        }
        Ok(())
    }
}

/// One signed Keep head carried as backup evidence and its record CID.
///
/// The chain is not a trust root. Every entry is replayed against the caller's
/// [`crate::keep::KeepTrustPin`] and the pinned principal device before use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupKeepHead {
    /// The complete signed head record.
    pub head: KeepHead,
    /// The record CID of [`Self::head`].
    pub cid: String,
}

/// A version 1 backup manifest.
///
/// Serialized keys are `version`, `vaultId`, `repositoryDid`, `namespace`,
/// `records`, `blobs`, and an optional `keepHeadChain`. Records carry
/// `collection`, `rkey`, and `recordCid`; blobs carry `blobCid` and `size`.
/// Manifests written before the chain existed deserialize with an empty chain.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackupManifest {
    /// Manifest format version.
    pub version: u32,
    /// Canonical UUID-shaped vault identifier.
    pub vault_id: String,
    /// Original repository DID that owns the records.
    pub repository_did: String,
    /// Record NSID namespace, such as `dev.keytog`.
    pub namespace: String,
    /// Record inventory in canonical collection order, then record-key order.
    pub records: Vec<BackupRecordEntry>,
    /// Blob inventory in blob-CID order.
    pub blobs: Vec<BackupBlobEntry>,
    /// Contiguous signed Keep head history ending at the manifest `keepHead`.
    ///
    /// Empty for legacy manifests and principal-signed heads. A non-empty chain
    /// is bounded by [`MAX_BACKUP_KEEP_HEADS`] and replayed from its first
    /// (principal-signed) entry to the carried tip.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keep_head_chain: Vec<BackupKeepHead>,
}

impl BackupManifest {
    /// The only supported manifest version.
    pub const VERSION: u32 = 1;

    /// Builds a version 1 manifest with the default limits.
    ///
    /// Entries are validated, sorted into canonical order, and deduplicated.
    ///
    /// # Errors
    ///
    /// Returns an identity, path, CID, duplicate, size, count, or limit error.
    pub fn new(
        vault_id: impl Into<String>,
        repository_did: impl Into<String>,
        namespace: impl Into<String>,
        records: Vec<BackupRecordEntry>,
        blobs: Vec<BackupBlobEntry>,
    ) -> Result<Self, BackupError> {
        Self::new_with_limits(
            vault_id,
            repository_did,
            namespace,
            records,
            blobs,
            &BackupLimits::DEFAULT,
        )
    }

    /// Builds a version 1 manifest with explicit limits.
    ///
    /// Entries are validated, sorted into canonical order, and deduplicated.
    ///
    /// # Errors
    ///
    /// Returns an identity, path, CID, duplicate, size, count, or limit error.
    pub fn new_with_limits(
        vault_id: impl Into<String>,
        repository_did: impl Into<String>,
        namespace: impl Into<String>,
        records: Vec<BackupRecordEntry>,
        blobs: Vec<BackupBlobEntry>,
        limits: &BackupLimits,
    ) -> Result<Self, BackupError> {
        limits.validate()?;
        let records = normalize_records(records)?;
        let blobs = normalize_blobs(blobs)?;
        limits.check_counts(records.len(), blobs.len())?;
        let manifest = Self {
            version: Self::VERSION,
            vault_id: vault_id.into(),
            repository_did: repository_did.into(),
            namespace: namespace.into(),
            records,
            blobs,
            keep_head_chain: Vec::new(),
        };
        manifest.validate_with(limits)?;
        Ok(manifest)
    }

    /// Attaches a signed Keep head chain and validates its structure and tip.
    ///
    /// This does not verify signatures or the trust pin; callers must replay
    /// the chain against a [`crate::keep::KeepTrustPin`] before use.
    ///
    /// # Errors
    ///
    /// Returns [`BackupError::InvalidKeepHeadChain`] for an oversized,
    /// non-contiguous, wrong-vault, or wrong-tip chain, or a missing `keepHead`
    /// record.
    pub fn with_keep_head_chain(
        mut self,
        keep_head_chain: Vec<BackupKeepHead>,
    ) -> Result<Self, BackupError> {
        self.keep_head_chain = keep_head_chain;
        self.validate_keep_head_chain()?;
        Ok(self)
    }

    /// Validates the manifest with the default limits.
    ///
    /// # Errors
    ///
    /// Returns an identity, path, CID, duplicate, size, count, or limit error.
    pub fn validate(&self) -> Result<(), BackupError> {
        self.validate_with(&BackupLimits::DEFAULT)
    }

    /// Validates the manifest with explicit limits.
    ///
    /// Validation does not reorder entries; [`BackupManifest::new_with_limits`]
    /// is the canonicalizing constructor.
    ///
    /// # Errors
    ///
    /// Returns [`BackupError::UnsupportedVersion`], an identity error, an
    /// inventory error, or a size or count limit error.
    pub fn validate_with(&self, limits: &BackupLimits) -> Result<(), BackupError> {
        limits.validate()?;
        if self.version != Self::VERSION {
            return Err(BackupError::UnsupportedVersion {
                version: self.version,
            });
        }
        validate_vault_id(&self.vault_id)?;
        validate_repository_did(&self.repository_did)?;
        validate_namespace(&self.namespace)?;
        limits.check_counts(self.records.len(), self.blobs.len())?;
        self.validate_keep_head_chain()?;

        let mut paths: BTreeMap<(&str, &str), &str> = BTreeMap::new();
        for record in &self.records {
            record.validate()?;
            match paths.insert((&record.collection, &record.rkey), &record.record_cid) {
                Some(previous) if previous != record.record_cid => {
                    return Err(BackupError::DuplicateRecordPath {
                        collection: record.collection.clone(),
                        rkey: record.rkey.clone(),
                    });
                }
                _ => {}
            }
        }

        let mut blob_sizes: BTreeMap<&str, u64> = BTreeMap::new();
        for blob in &self.blobs {
            blob.validate()?;
            match blob_sizes.insert(&blob.blob_cid, blob.size) {
                Some(previous) if previous != blob.size => {
                    return Err(BackupError::DuplicateBlob {
                        blob_cid: blob.blob_cid.clone(),
                    });
                }
                _ => {}
            }
        }

        let bytes = self.to_json_bytes()?;
        let manifest_size = u64::try_from(bytes.len()).map_err(|_| BackupError::Encoding)?;
        limits.check_manifest_size(manifest_size)?;
        let mut total = manifest_size;
        for blob in &self.blobs {
            total = total
                .checked_add(blob.size)
                .ok_or(BackupError::TotalOverflow)?;
        }
        limits.check_total_bytes(total)
    }

    /// Validates the carried signed Keep head chain structurally.
    fn validate_keep_head_chain(&self) -> Result<(), BackupError> {
        if self.keep_head_chain.len() > MAX_BACKUP_KEEP_HEADS {
            return Err(BackupError::InvalidKeepHeadChain {
                reason: "head chain exceeds the retained-head cap",
            });
        }
        let Some(tip) = self.keep_head_chain.last() else {
            return Ok(());
        };
        let expected_tip = self
            .records
            .iter()
            .find(|record| record.collection == "dev.keytog.keepHead" && record.rkey == "self")
            .map(|record| record.record_cid.as_str())
            .ok_or(BackupError::InvalidKeepHeadChain {
                reason: "manifest carries a Keep chain without a keepHead record",
            })?;
        let mut previous: Option<&BackupKeepHead> = None;
        for entry in &self.keep_head_chain {
            if entry.head.vault_id() != self.vault_id {
                return Err(BackupError::InvalidKeepHeadChain {
                    reason: "head chain belongs to another vault",
                });
            }
            let cid = entry
                .head
                .record_cid()
                .map_err(|_| BackupError::InvalidKeepHeadChain {
                    reason: "head CID cannot be computed",
                })?
                .to_string();
            if cid != entry.cid {
                return Err(BackupError::InvalidKeepHeadChain {
                    reason: "head CID does not match its record",
                });
            }
            if let Some(previous) = previous {
                let expected = previous.head.head_seq().saturating_add(1);
                if entry.head.head_seq() != expected {
                    return Err(BackupError::InvalidKeepHeadChain {
                        reason: "head chain has a sequence gap or duplicate",
                    });
                }
                if entry.head.prev() != Some(previous.cid.as_str()) {
                    return Err(BackupError::InvalidKeepHeadChain {
                        reason: "head chain prev link does not match the previous CID",
                    });
                }
            }
            previous = Some(entry);
        }
        if tip.cid != expected_tip {
            return Err(BackupError::InvalidKeepHeadChain {
                reason: "head chain tip does not match the manifest keepHead CID",
            });
        }
        Ok(())
    }

    /// Serializes the manifest to its canonical JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`BackupError::Encoding`] if serialization fails.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, BackupError> {
        serde_json::to_vec(self).map_err(|_| BackupError::Encoding)
    }

    /// Finds missing blobs in `inventory` and returns their CIDs, sorted and
    /// deduplicated.
    #[must_use]
    pub fn missing_blobs<'a>(
        &self,
        references: impl IntoIterator<Item = &'a BlobReference>,
    ) -> Vec<String> {
        missing_blobs(references, &self.blobs)
    }
}

/// One blob reference discovered in a record, with owning-record metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobReference {
    /// Raw-codec CIDv1 with a SHA-256 multihash.
    pub blob_cid: String,
    /// Exact size declared by the record.
    pub size: u64,
    /// Collection that contains the referring record.
    pub collection: String,
    /// `objectId` declared by the record, when the collection carries one.
    pub object_id: Option<String>,
}

/// Checks that a collection is one of [`VAULT_COLLECTIONS`].
///
/// # Errors
///
/// Returns [`BackupError::UnknownCollection`].
pub fn validate_collection(collection: &str) -> Result<(), BackupError> {
    if VAULT_COLLECTIONS.contains(&collection) {
        Ok(())
    } else {
        Err(BackupError::UnknownCollection {
            collection: collection.to_string(),
        })
    }
}

/// Validates an ATProto record key.
///
/// # Errors
///
/// Returns [`BackupError::InvalidRecordKey`].
pub fn validate_rkey(rkey: &str) -> Result<(), BackupError> {
    if rkey.is_empty()
        || rkey.len() > 512
        || rkey == "."
        || rkey == ".."
        || !rkey.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'~' | b':' | b'-')
        })
    {
        return Err(BackupError::InvalidRecordKey);
    }
    Ok(())
}

/// Returns the canonical `<collection>/<rkey>` inventory path.
///
/// # Errors
///
/// Returns a collection or record-key error.
pub fn canonical_path(collection: &str, rkey: &str) -> Result<String, BackupError> {
    validate_collection(collection)?;
    validate_rkey(rkey)?;
    Ok(format!("{collection}/{rkey}"))
}

/// Extracts the raw blob CIDs referenced by a record, sorted and deduplicated.
///
/// The record `$type` must equal its collection. Blob references are read from
/// the `blobs` array of `citem`, `kitem`, and `keepIndex` records; the other
/// twelve collections carry no blob references and return an empty list.
///
/// # Errors
///
/// Returns [`BackupError::UnknownCollection`], [`BackupError::RecordTypeMismatch`],
/// [`BackupError::MissingBlobs`], or a malformed-blob-reference error.
pub fn referenced_blobs(collection: &str, value: &Value) -> Result<Vec<String>, BackupError> {
    Ok(referenced_blob_refs(collection, value)?
        .into_iter()
        .map(|reference| reference.blob_cid)
        .collect())
}

/// Extracts blob references with their owning-record metadata.
///
/// The record `$type` must equal its collection. Only `citem`, `kitem`, and
/// `keepIndex` carry blobs; `citem` and `kitem` must also declare `objectId`.
///
/// # Errors
///
/// Returns a collection, record-type, missing-blob, missing-objectId, duplicate
/// blob, or malformed-blob-reference error.
pub fn referenced_blob_refs(
    collection: &str,
    value: &Value,
) -> Result<Vec<BlobReference>, BackupError> {
    let object = expect_record_type(collection, value)?;
    if !COLLECTIONS_WITH_BLOBS.contains(&collection) {
        return Ok(Vec::new());
    }
    let object_id = record_object_id(collection, object)?;
    let blobs = object
        .get("blobs")
        .and_then(Value::as_array)
        .ok_or_else(|| BackupError::MissingBlobs {
            collection: collection.to_string(),
        })?;
    if blobs.is_empty() {
        return Err(BackupError::MissingBlobs {
            collection: collection.to_string(),
        });
    }
    let mut sizes: BTreeMap<String, u64> = BTreeMap::new();
    for blob in blobs {
        let reference = BlobRef::from_value(blob).map_err(BackupError::InvalidBlobRef)?;
        if reference.size == 0 {
            return Err(BackupError::InvalidBlobSize {
                blob_cid: reference.cid,
            });
        }
        match sizes.insert(reference.cid.clone(), reference.size) {
            Some(previous) if previous != reference.size => {
                return Err(BackupError::DuplicateBlob {
                    blob_cid: reference.cid,
                });
            }
            _ => {}
        }
    }
    Ok(sizes
        .into_iter()
        .map(|(blob_cid, size)| BlobReference {
            blob_cid,
            size,
            collection: collection.to_string(),
            object_id: object_id.clone(),
        })
        .collect())
}

/// Verifies one manifest entry against a record value.
///
/// Checks the canonical path, `$type`, any signed in-record `rkey`, the DRISL
/// record CID, and extracts the record's blob references. A record that omits
/// `rkey` (singletons) is accepted; a record that carries a different one is
/// rejected.
///
/// # Errors
///
/// Returns a path, record-type, record-key, record-CID, record-size, or blob
/// error.
pub fn verify_record_entry(
    entry: &BackupRecordEntry,
    value: &Value,
) -> Result<Vec<BlobReference>, BackupError> {
    verify_record_entry_with(entry, value, &BackupLimits::DEFAULT)
}

/// Verifies one manifest entry against a record value with explicit limits.
///
/// # Errors
///
/// Returns a path, record-type, record-key, record-CID, record-size, or blob
/// error.
pub fn verify_record_entry_with(
    entry: &BackupRecordEntry,
    value: &Value,
    limits: &BackupLimits,
) -> Result<Vec<BlobReference>, BackupError> {
    limits.validate()?;
    entry.validate()?;
    expect_record_type(&entry.collection, value)?;
    let bytes = serde_json::to_vec(value).map_err(|_| BackupError::Encoding)?;
    let size = u64::try_from(bytes.len()).map_err(|_| BackupError::Encoding)?;
    limits.check_record_size(&entry.collection, &entry.rkey, size)?;

    match value.get("rkey") {
        Some(Value::String(rkey)) if rkey == &entry.rkey => {}
        Some(_) => {
            return Err(BackupError::RecordKeyMismatch {
                collection: entry.collection.clone(),
                rkey: entry.rkey.clone(),
            });
        }
        None => {}
    }

    let actual = datamodel::record_cid(value).map_err(BackupError::InvalidRecord)?;
    let actual = actual.to_string();
    if actual != entry.record_cid {
        return Err(BackupError::RecordCidMismatch {
            expected: entry.record_cid.clone(),
            actual,
        });
    }
    referenced_blob_refs(&entry.collection, value)
}

/// Returns the CIDs in `references` absent from `inventory`, sorted and
/// deduplicated.
#[must_use]
pub fn missing_blobs<'a>(
    references: impl IntoIterator<Item = &'a BlobReference>,
    inventory: &[BackupBlobEntry],
) -> Vec<String> {
    let present: BTreeSet<&str> = inventory
        .iter()
        .map(|blob| blob.blob_cid.as_str())
        .collect();
    references
        .into_iter()
        .filter(|reference| !present.contains(reference.blob_cid.as_str()))
        .map(|reference| reference.blob_cid.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Requires every blob reference to be present in `inventory` at the recorded
/// size.
///
/// # Errors
///
/// Returns [`BackupError::MissingBlob`] naming the record's `objectId` when the
/// collection carries one, [`BackupError::MissingBlobForRecord`] for a
/// collection without one, or [`BackupError::BlobSizeMismatch`].
pub fn require_blob_inventory<'a>(
    references: impl IntoIterator<Item = &'a BlobReference>,
    inventory: &[BackupBlobEntry],
) -> Result<(), BackupError> {
    let sizes: BTreeMap<&str, u64> = inventory
        .iter()
        .map(|blob| (blob.blob_cid.as_str(), blob.size))
        .collect();
    for reference in references {
        let Some(recorded) = sizes.get(reference.blob_cid.as_str()) else {
            return Err(match &reference.object_id {
                Some(object_id) => BackupError::MissingBlob {
                    blob_cid: reference.blob_cid.clone(),
                    object_id: object_id.clone(),
                },
                None => BackupError::MissingBlobForRecord {
                    blob_cid: reference.blob_cid.clone(),
                    collection: reference.collection.clone(),
                },
            });
        };
        if *recorded != reference.size {
            return Err(BackupError::BlobSizeMismatch {
                blob_cid: reference.blob_cid.clone(),
                required: reference.size,
                found: *recorded,
            });
        }
    }
    Ok(())
}

/// Domain tag for restore-sample evidence.
///
/// The signer derives the evidence key with this info string, and every sample
/// HMAC starts with it, so an evidence key cannot be confused with another
/// TAK-derived key or a different evidence format.
pub const EVIDENCE_DOMAIN: &[u8] = b"keytog/evidence/v1";

/// Generation-bound HMAC-SHA-256 key for restore samples.
///
/// The key is derived from the signer TAK with HKDF-SHA-256. A sample HMAC
/// binds this domain, the vault ID, the manifest CID, the zone, the record key,
/// and the SHA-256 of the decrypted content, so a sample cannot be replayed
/// across vaults or backup generations. `Debug` redacts the key.
#[derive(Clone, Copy)]
pub struct EvidenceKey<'a> {
    key: &'a [u8; 32],
    vault_id: &'a str,
    manifest_cid: &'a str,
}

impl fmt::Debug for EvidenceKey<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EvidenceKey")
            .field("key", &"[REDACTED]")
            .field("vault_id", &self.vault_id)
            .field("manifest_cid", &self.manifest_cid)
            .finish()
    }
}

impl<'a> EvidenceKey<'a> {
    /// Binds one evidence key to a vault and one manifest generation.
    #[must_use]
    pub const fn new(key: &'a [u8; 32], vault_id: &'a str, manifest_cid: &'a str) -> Self {
        Self {
            key,
            vault_id,
            manifest_cid,
        }
    }

    /// Computes the sample HMAC for one decrypted private-zone object.
    ///
    /// # Errors
    ///
    /// Returns [`BackupError::InvalidRecordKey`] for a bad record key or
    /// [`BackupError::SampleDigest`] if the content digest cannot be computed.
    pub fn hmac(&self, zone: ZoneId, rkey: &str, content: &[u8]) -> Result<[u8; 32], BackupError> {
        validate_rkey(rkey)?;
        let digest = sample_sha256(content)?;
        let mac = evidence_mac(
            self.key,
            self.vault_id,
            self.manifest_cid,
            zone,
            rkey,
            &digest,
        )?;
        Ok(mac.finalize().into_bytes().into())
    }
}

/// Evidence that one private-zone object decrypted to the expected sample.
///
/// The comparison happens inside the constructor. Neither the expected digest
/// nor the computed digest is stored or returned, so no fingerprint can reach
/// `Debug`, `Display`, logs, or serialized output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleEvidence {
    zone: ZoneId,
    rkey: String,
    object_id: String,
    matched: bool,
}

impl SampleEvidence {
    /// Sample-comparison helper: computes the SHA-256 digest of `plaintext` and
    /// compares it to `expected_sha256`.
    ///
    /// The comparison uses ordinary equality: the digest is a local content
    /// fingerprint, not an authenticator, and comparison timing is outside the
    /// threat model.
    ///
    /// # Errors
    ///
    /// Returns [`BackupError::InvalidRecordKey`] for a bad record key or
    /// [`BackupError::InvalidObjectId`] for a bad object identifier, or
    /// [`BackupError::SampleDigest`] if the digest cannot be computed.
    pub fn verify(
        zone: ZoneId,
        rkey: impl Into<String>,
        object_id: impl Into<String>,
        plaintext: &[u8],
        expected_sha256: &[u8; 32],
    ) -> Result<Self, BackupError> {
        let rkey = rkey.into();
        validate_rkey(&rkey)?;
        let object_id = object_id.into();
        if !is_bounded_text(&object_id, 128) {
            return Err(BackupError::InvalidObjectId);
        }
        let actual = sample_sha256(plaintext)?;
        // Plain equality is deliberate and non-secret; see the rustdoc above.
        let matched = actual == *expected_sha256;
        Ok(Self {
            zone,
            rkey,
            object_id,
            matched,
        })
    }

    /// Verifies one sample against a generation-bound HMAC-SHA-256.
    ///
    /// The expected value is compared in constant time through the `hmac`
    /// crate. A wrong key, vault, manifest generation, zone, record key, or
    /// content produces a non-matching sample.
    ///
    /// # Errors
    ///
    /// Returns [`BackupError::InvalidRecordKey`] for a bad record key,
    /// [`BackupError::InvalidObjectId`] for a bad object identifier, or
    /// [`BackupError::SampleDigest`] if the content digest cannot be computed.
    pub fn verify_hmac(
        zone: ZoneId,
        rkey: impl Into<String>,
        object_id: impl Into<String>,
        plaintext: &[u8],
        expected_hmac: &[u8; 32],
        evidence: &EvidenceKey<'_>,
    ) -> Result<Self, BackupError> {
        let rkey = rkey.into();
        validate_rkey(&rkey)?;
        let object_id = object_id.into();
        if !is_bounded_text(&object_id, 128) {
            return Err(BackupError::InvalidObjectId);
        }
        let digest = sample_sha256(plaintext)?;
        let mac = evidence_mac(
            evidence.key,
            evidence.vault_id,
            evidence.manifest_cid,
            zone,
            &rkey,
            &digest,
        )?;
        let matched = mac.verify_slice(expected_hmac).is_ok();
        Ok(Self {
            zone,
            rkey,
            object_id,
            matched,
        })
    }

    /// Returns whether the sample matched.
    #[must_use]
    pub const fn matched(&self) -> bool {
        self.matched
    }

    /// Returns the sampled zone.
    #[must_use]
    pub const fn zone(&self) -> ZoneId {
        self.zone
    }

    /// Returns the sampled record key.
    #[must_use]
    pub fn rkey(&self) -> &str {
        &self.rkey
    }

    /// Returns the sampled object identifier.
    #[must_use]
    pub fn object_id(&self) -> &str {
        &self.object_id
    }

    /// Converts a matching sample into report evidence.
    #[must_use]
    pub fn into_verified_sample(self) -> Option<VerifiedSample> {
        self.matched.then_some(VerifiedSample {
            zone: self.zone,
            rkey: self.rkey,
            object_id: self.object_id,
        })
    }
}

/// One private-zone object that decrypted to an independently captured sample.
///
/// The type deliberately stores no digest: only the zone, record key, and object
/// identifier are reportable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSample {
    /// Zone the sample came from.
    pub zone: ZoneId,
    /// Record key of the sampled object.
    pub rkey: String,
    /// Object identifier the record declares.
    pub object_id: String,
}

impl VerifiedSample {
    /// Builds a sample result with a validated record key.
    ///
    /// # Errors
    ///
    /// Returns [`BackupError::InvalidRecordKey`] for a bad record key or
    /// [`BackupError::InvalidObjectId`] for a bad object identifier.
    pub fn new(
        zone: ZoneId,
        rkey: impl Into<String>,
        object_id: impl Into<String>,
    ) -> Result<Self, BackupError> {
        let rkey = rkey.into();
        validate_rkey(&rkey)?;
        let object_id = object_id.into();
        if !is_bounded_text(&object_id, 128) {
            return Err(BackupError::InvalidObjectId);
        }
        Ok(Self {
            zone,
            rkey,
            object_id,
        })
    }
}

/// Outcome of a restore operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreReport {
    /// Records written to the destination.
    pub records_restored: usize,
    /// Blobs written to the destination.
    pub blobs_restored: usize,
    /// Whether the restored inventory reproduces the manifest generation.
    ///
    /// This is byte/CID equivalence with the supplied manifest, not
    /// independently witnessed freshness.
    pub generation_equivalent: bool,
    /// Whether Town rollback was checked against a protected independent
    /// checkpoint, or `None` when no independent check was possible.
    pub town_rollback_checked: Option<bool>,
    /// Whether Castle rollback was checked against a protected independent
    /// checkpoint, or `None` when no independent check was possible.
    pub castle_rollback_checked: Option<bool>,
    /// Whether Keep rollback was checked against a protected independent
    /// checkpoint, or `None` when no independent check was possible.
    pub keep_rollback_checked: Option<bool>,
    /// Decrypted objects that matched independently captured samples.
    pub verified_samples: Vec<VerifiedSample>,
    /// Referenced blob CIDs absent from the destination.
    pub missing_blobs: Vec<String>,
}

/// Outcome of a replica sync operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncReport {
    /// Records synchronized to the destination.
    pub records_synced: usize,
    /// Blobs synchronized to the destination.
    pub blobs_synced: usize,
}

/// Errors from validating backup inventories and record references.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BackupError {
    /// The manifest version is not [`BackupManifest::VERSION`].
    #[error("unsupported backup manifest version {version}")]
    UnsupportedVersion {
        /// The rejected version.
        version: u32,
    },
    /// A manifest identity field is malformed.
    #[error("invalid backup identity field {field}")]
    InvalidIdentity {
        /// The field name, such as `vaultId`.
        field: &'static str,
    },
    /// A collection is not part of [`VAULT_COLLECTIONS`].
    #[error("collection {collection} is not part of a vault backup")]
    UnknownCollection {
        /// The rejected collection.
        collection: String,
    },
    /// One record path appears twice with different record CIDs.
    #[error("record path {collection}/{rkey} is duplicated with different CIDs")]
    DuplicateRecordPath {
        /// The duplicated collection.
        collection: String,
        /// The duplicated record key.
        rkey: String,
    },
    /// One blob CID appears twice with different sizes.
    #[error("blob {blob_cid} is listed more than once with different sizes")]
    DuplicateBlob {
        /// The duplicated blob CID.
        blob_cid: String,
    },
    /// A record CID is not a DRISL CIDv1 with a SHA-256 multihash.
    #[error("invalid record CID")]
    InvalidRecordCid,
    /// A blob CID is not a raw CIDv1 with a SHA-256 multihash.
    #[error("invalid blob CID")]
    InvalidBlobCid,
    /// A record key is not a valid ATProto record key.
    #[error("invalid record key")]
    InvalidRecordKey,
    /// An object identifier is empty, oversized, or not printable ASCII.
    #[error("invalid object identifier")]
    InvalidObjectId,
    /// A record `$type` does not match its collection.
    #[error("record type for collection {collection} is not {expected}")]
    RecordTypeMismatch {
        /// The collection that was scanned.
        collection: String,
        /// The required `$type`.
        expected: &'static str,
    },
    /// A record value is not a JSON object.
    #[error("record for {collection} is not a JSON object")]
    MalformedRecord {
        /// The collection that was scanned.
        collection: String,
    },
    /// A `citem` or `kitem` does not declare `objectId`.
    #[error("record for {collection} is missing a valid objectId")]
    MissingObjectId {
        /// The collection that was scanned.
        collection: String,
    },
    /// A blob-bearing record has no `blobs` array or an empty one.
    #[error("record for {collection} has no blob references")]
    MissingBlobs {
        /// The collection that was scanned.
        collection: String,
    },
    /// A blob reference is not the ATProto blob wire shape.
    #[error("malformed blob reference")]
    InvalidBlobRef(#[source] WireError),
    /// A blob reference declares a zero size.
    #[error("blob {blob_cid} is listed with size 0")]
    InvalidBlobSize {
        /// The blob CID with the bad size.
        blob_cid: String,
    },
    /// The record count exceeds the configured cap.
    #[error("too many records: {count} > {limit}")]
    TooManyRecords {
        /// Observed count.
        count: usize,
        /// Configured cap.
        limit: usize,
    },
    /// The blob count exceeds the configured cap.
    #[error("too many blobs: {count} > {limit}")]
    TooManyBlobs {
        /// Observed count.
        count: usize,
        /// Configured cap.
        limit: usize,
    },
    /// The source page count exceeds the configured cap.
    #[error("too many pages: {count} > {limit}")]
    TooManyPages {
        /// Observed count.
        count: usize,
        /// Configured cap.
        limit: usize,
    },
    /// The encoded manifest exceeds the configured cap.
    #[error("backup manifest is {size} bytes, over the {limit}-byte limit")]
    ManifestTooLarge {
        /// Observed size.
        size: u64,
        /// Configured cap.
        limit: u64,
    },
    /// One encoded record exceeds the configured cap.
    #[error("record {collection}/{rkey} is {size} bytes, over the {limit}-byte limit")]
    RecordTooLarge {
        /// The record's collection.
        collection: String,
        /// The record's key.
        rkey: String,
        /// Observed size.
        size: u64,
        /// Configured cap.
        limit: u64,
    },
    /// The cumulative backup exceeds the configured cap.
    #[error("backup total is {size} bytes, over the {limit}-byte limit")]
    TotalTooLarge {
        /// Observed size.
        size: u64,
        /// Configured cap.
        limit: u64,
    },
    /// The cumulative backup size overflowed `u64`.
    #[error("backup total size overflowed")]
    TotalOverflow,
    /// Retained record values plus the manifest exceed the memory cap.
    #[error("retained record values total {size} bytes, limit {limit}")]
    RecordBytesTotalTooLarge {
        /// Retained record-value bytes plus the encoded manifest.
        size: u64,
        /// Configured memory cap.
        limit: u64,
    },
    /// A backup limit is zero, oversized, or inconsistent.
    #[error("backup limit {field} is invalid")]
    InvalidLimit {
        /// The serialized field name, such as `maxRecords`.
        field: &'static str,
    },
    /// A blob reference is absent from the inventory.
    #[error("missing blob {blob_cid} referenced by objectId {object_id}")]
    MissingBlob {
        /// The missing blob CID.
        blob_cid: String,
        /// The referring record's object identifier.
        object_id: String,
    },
    /// A blob reference is absent from the inventory and the record has no
    /// object identifier.
    #[error("missing blob {blob_cid} referenced by a {collection} record")]
    MissingBlobForRecord {
        /// The missing blob CID.
        blob_cid: String,
        /// The referring collection.
        collection: String,
    },
    /// A blob reference and the inventory disagree about the blob size.
    #[error("blob {blob_cid} is {required} bytes in the record but {found} in the manifest")]
    BlobSizeMismatch {
        /// The referenced blob CID.
        blob_cid: String,
        /// Size declared by the record.
        required: u64,
        /// Size declared by the manifest.
        found: u64,
    },
    /// The record cannot be encoded under the ATProto data model.
    #[error("record cannot be encoded under the ATProto data model")]
    InvalidRecord(#[source] datamodel::DataModelError),
    /// A verified record has a different CID than its manifest entry.
    #[error("record CID mismatch: expected {expected}, computed {actual}")]
    RecordCidMismatch {
        /// CID from the manifest.
        expected: String,
        /// CID computed from the record value.
        actual: String,
    },
    /// A record's signed in-record key differs from its manifest path.
    #[error("record {collection}/{rkey} carries a different signed record key")]
    RecordKeyMismatch {
        /// The manifest collection.
        collection: String,
        /// The manifest record key.
        rkey: String,
    },
    /// The sample digest could not be computed.
    #[error("sample digest computation failed")]
    SampleDigest,
    /// The carried signed Keep head chain is malformed.
    #[error("invalid Keep head chain: {reason}")]
    InvalidKeepHeadChain {
        /// Why the chain was rejected.
        reason: &'static str,
    },
    /// JSON serialization failed.
    #[error("backup inventory encoding failed")]
    Encoding,
}

const COLLECTIONS_WITH_BLOBS: [&str; 3] = [
    "dev.keytog.citem",
    "dev.keytog.kitem",
    "dev.keytog.keepIndex",
];

/// Returns the expected `$type` for a vault collection.
fn expected_record_type(collection: &str) -> Result<&'static str, BackupError> {
    match collection {
        "dev.keytog.manifest" => Ok(crate::town::MANIFEST_TYPE),
        "dev.keytog.townHead" => Ok(crate::town::TOWN_HEAD_TYPE),
        "dev.keytog.entry" => Ok(crate::town::ENTRY_TYPE),
        "dev.keytog.castleHead" => Ok(crate::castle::CASTLE_HEAD_TYPE),
        "dev.keytog.cenvelope" => Ok(crate::castle::CENVELOPE_TYPE),
        "dev.keytog.deviceEnvelope" => Ok(crate::castle::DEVICE_ENVELOPE_TYPE),
        "dev.keytog.pukRotation" => Ok(crate::castle::PUK_ROTATION_TYPE),
        "dev.keytog.castleEpochLink" => Ok(crate::castle::CASTLE_EPOCH_LINK_TYPE),
        "dev.keytog.citem" => Ok(crate::castle::CITEM_TYPE),
        "dev.keytog.grant" => Ok(crate::castle::GRANT_TYPE),
        "dev.keytog.keepHead" => Ok(crate::keep::KEEP_HEAD_TYPE),
        "dev.keytog.kenvelope" => Ok(crate::keep::KENVELOPE_TYPE),
        "dev.keytog.keepEpochLink" => Ok(crate::keep::KEEP_EPOCH_LINK_TYPE),
        "dev.keytog.kitem" => Ok(crate::keep::KITEM_TYPE),
        "dev.keytog.keepIndex" => Ok(crate::keep::KEEP_INDEX_TYPE),
        _ => Err(BackupError::UnknownCollection {
            collection: collection.to_string(),
        }),
    }
}

/// Checks that `value` is an object with the collection's expected `$type`.
fn expect_record_type<'a>(
    collection: &str,
    value: &'a Value,
) -> Result<&'a serde_json::Map<String, Value>, BackupError> {
    let expected = expected_record_type(collection)?;
    let object = value
        .as_object()
        .ok_or_else(|| BackupError::MalformedRecord {
            collection: collection.to_string(),
        })?;
    if object.get("$type").and_then(Value::as_str) != Some(expected) {
        return Err(BackupError::RecordTypeMismatch {
            collection: collection.to_string(),
            expected,
        });
    }
    Ok(object)
}

/// Reads `objectId` for the item collections that require it.
fn record_object_id(
    collection: &str,
    object: &serde_json::Map<String, Value>,
) -> Result<Option<String>, BackupError> {
    if !matches!(collection, "dev.keytog.citem" | "dev.keytog.kitem") {
        return Ok(None);
    }
    let object_id = object
        .get("objectId")
        .and_then(Value::as_str)
        .filter(|id| is_bounded_text(id, 128))
        .ok_or_else(|| BackupError::MissingObjectId {
            collection: collection.to_string(),
        })?;
    Ok(Some(object_id.to_string()))
}

/// Returns a canonical collection rank.
fn collection_rank(collection: &str) -> Result<usize, BackupError> {
    VAULT_COLLECTIONS
        .iter()
        .position(|known| *known == collection)
        .ok_or_else(|| BackupError::UnknownCollection {
            collection: collection.to_string(),
        })
}

/// Validates, sorts, and deduplicates record entries.
fn normalize_records(
    records: Vec<BackupRecordEntry>,
) -> Result<Vec<BackupRecordEntry>, BackupError> {
    let mut keyed = Vec::with_capacity(records.len());
    for record in records {
        record.validate()?;
        keyed.push((collection_rank(&record.collection)?, record));
    }
    keyed.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then_with(|| left.1.rkey.cmp(&right.1.rkey))
    });
    let mut out: Vec<BackupRecordEntry> = Vec::with_capacity(keyed.len());
    for (_, record) in keyed {
        if let Some(previous) = out.last()
            && previous.collection == record.collection
            && previous.rkey == record.rkey
        {
            if previous.record_cid == record.record_cid {
                continue;
            }
            return Err(BackupError::DuplicateRecordPath {
                collection: record.collection,
                rkey: record.rkey,
            });
        }
        out.push(record);
    }
    Ok(out)
}

/// Validates, sorts, and deduplicates blob entries.
fn normalize_blobs(blobs: Vec<BackupBlobEntry>) -> Result<Vec<BackupBlobEntry>, BackupError> {
    let mut blobs = blobs;
    for blob in &blobs {
        blob.validate()?;
    }
    blobs.sort_by(|left, right| left.blob_cid.cmp(&right.blob_cid));
    let mut out: Vec<BackupBlobEntry> = Vec::with_capacity(blobs.len());
    for blob in blobs {
        if let Some(previous) = out.last()
            && previous.blob_cid == blob.blob_cid
        {
            if previous.size == blob.size {
                continue;
            }
            return Err(BackupError::DuplicateBlob {
                blob_cid: blob.blob_cid,
            });
        }
        out.push(blob);
    }
    Ok(out)
}

/// Validates a canonical UUID-shaped vault identifier.
fn validate_vault_id(vault_id: &str) -> Result<(), BackupError> {
    vault_id_from_string(vault_id)
        .map(|_| ())
        .map_err(|_| BackupError::InvalidIdentity { field: "vaultId" })
}

/// Validates a repository DID used in an inventory path.
fn validate_repository_did(did: &str) -> Result<(), BackupError> {
    if did.len() > 2048 {
        return Err(BackupError::InvalidIdentity {
            field: "repositoryDid",
        });
    }
    let Some(rest) = did.strip_prefix("did:") else {
        return Err(BackupError::InvalidIdentity {
            field: "repositoryDid",
        });
    };
    let Some((method, identifier)) = rest.split_once(':') else {
        return Err(BackupError::InvalidIdentity {
            field: "repositoryDid",
        });
    };
    if method.is_empty()
        || identifier.is_empty()
        || !method
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        || identifier
            .bytes()
            .any(|byte| byte.is_ascii_control() || matches!(byte, b'/' | b'\\' | b'?' | b'#'))
    {
        return Err(BackupError::InvalidIdentity {
            field: "repositoryDid",
        });
    }
    Ok(())
}

/// Validates the record namespace, such as `dev.keytog`.
fn validate_namespace(namespace: &str) -> Result<(), BackupError> {
    if namespace.is_empty() || namespace.len() > 253 {
        return Err(BackupError::InvalidIdentity { field: "namespace" });
    }
    let mut segments = 0;
    for segment in namespace.split('.') {
        segments += 1;
        let mut bytes = segment.bytes();
        if segment.is_empty()
            || segment.len() > 63
            || segment.ends_with('-')
            || !bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
            || !bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(BackupError::InvalidIdentity { field: "namespace" });
        }
    }
    if segments < 2 {
        return Err(BackupError::InvalidIdentity { field: "namespace" });
    }
    Ok(())
}

/// Validates a DRISL record CID: CIDv1, DAG-CBOR codec, SHA-256 multihash.
fn validate_record_cid(cid: &str) -> Result<(), BackupError> {
    let parsed: atproto_dasl::CidCore = cid.parse().map_err(|_| BackupError::InvalidRecordCid)?;
    let bytes = parsed.to_bytes();
    match bytes.first_chunk::<4>() {
        Some([0x01, 0x71, 0x12, 0x20]) if bytes.len() == 36 => Ok(()),
        _ => Err(BackupError::InvalidRecordCid),
    }
}

/// Validates a raw blob CID: CIDv1, raw codec, SHA-256 multihash.
fn validate_blob_cid(cid: &str) -> Result<(), BackupError> {
    let parsed: atproto_dasl::CidCore = cid.parse().map_err(|_| BackupError::InvalidBlobCid)?;
    let bytes = parsed.to_bytes();
    match bytes.first_chunk::<4>() {
        Some([0x01, 0x55, 0x12, 0x20]) if bytes.len() == 36 => Ok(()),
        _ => Err(BackupError::InvalidBlobCid),
    }
}

/// Returns true when `text` is non-empty, bounded, and ASCII graphic.
fn is_bounded_text(text: &str, max: usize) -> bool {
    !text.is_empty() && text.len() <= max && text.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

/// Builds the generation-bound sample MAC.
fn evidence_mac(
    key: &[u8; 32],
    vault_id: &str,
    manifest_cid: &str,
    zone: ZoneId,
    rkey: &str,
    content_sha256: &[u8; 32],
) -> Result<Hmac<Sha256>, BackupError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| BackupError::SampleDigest)?;
    mac.update(EVIDENCE_DOMAIN);
    mac.update(&[0]);
    update_len_prefixed(&mut mac, vault_id.as_bytes())?;
    update_len_prefixed(&mut mac, manifest_cid.as_bytes())?;
    mac.update(&[match zone {
        ZoneId::Castle => 1,
        ZoneId::Keep => 2,
        ZoneId::Guild => 3,
    }]);
    update_len_prefixed(&mut mac, rkey.as_bytes())?;
    mac.update(content_sha256);
    Ok(mac)
}

fn update_len_prefixed(mac: &mut Hmac<Sha256>, bytes: &[u8]) -> Result<(), BackupError> {
    let len = u32::try_from(bytes.len()).map_err(|_| BackupError::SampleDigest)?;
    mac.update(&len.to_be_bytes());
    mac.update(bytes);
    Ok(())
}

/// Computes the SHA-256 digest of `plaintext` through the raw CID codec.
///
/// `atproto_dasl` is already the record-hashing dependency and exposes the
/// SHA-256 multihash it computes for raw content, so this needs no new crate.
/// The enclosing raw CID is discarded; only the digest is compared.
fn sample_sha256(plaintext: &[u8]) -> Result<[u8; 32], BackupError> {
    let bytes = atproto_dasl::compute_raw_cid(plaintext).to_bytes();
    let digest: &[u8; 32] = bytes
        .get(4..36)
        .and_then(|digest| digest.try_into().ok())
        .ok_or(BackupError::SampleDigest)?;
    Ok(*digest)
}

impl fmt::Display for VerifiedSample {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{:?} sample {} (objectId {})",
            self.zone, self.rkey, self.object_id
        )
    }
}
