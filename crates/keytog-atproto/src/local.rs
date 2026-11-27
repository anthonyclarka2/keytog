//! Local directory replica and the record-only `LocalRecordArchiveV1`.
//!
//! The directory layout is:
//!
//! ```text
//! <root>/
//!   replica.json               # format version, vault ID, repository DID
//!   records/<nsid>/<rkey>.json # {"cid": "...", "value": {...}}
//!   blobs/<cid>                # raw bytes
//!   journal.json               # only while a batch is in flight
//! ```
//!
//! The archive is a CAR v1 whose root is a
//! `dev.keytog.localReplicaIndex` block. It is record-only, excludes blob
//! bytes, and is not an ATProto repository CAR.
//!
//! # Batch durability
//!
//! A batch writes `journal.json` with every pre-write value before touching a
//! record. Creates and puts are written through an fsynced atomic rename.
//! Deletions unlink the record files, then every affected collection directory
//! is fsynced once before the journal is durably removed. Recovery repeats the
//! rollback and the same directory flushes before retiring the journal. A
//! directory flush failure is an error that leaves the journal in place, so the
//! next open converges to the journal's pre-batch state instead of
//! acknowledging an unrecorded deletion. Directory flush support is not
//! optional.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use atproto_dasl::{CarBlock, CarHeader, Cid, Ipld};
use keytog_core::datamodel;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::fs::OpenOptions;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

use crate::lock::FileLock;
use crate::storage::{
    BlobRef, Placement, RecordPage, RecordRef, RecordWrite, StorageAdapter, StorageError,
    StoreRevision, StoredRecord, check_record_limits, parse_cid, parse_raw_cid, validate_path,
    validate_repository_did, validate_rkey,
};

/// Current local replica format version.
pub const REPLICA_FORMAT_VERSION: u64 = 1;

/// Current local record archive format version.
pub const LOCAL_RECORD_ARCHIVE_VERSION: u64 = 1;

/// NSID of the local record archive root block.
pub const LOCAL_RECORD_INDEX_NSID: &str = "dev.keytog.localReplicaIndex";

const RECORDS_DIR: &str = "records";
const BLOBS_DIR: &str = "blobs";
const METADATA_FILE: &str = "replica.json";
const JOURNAL_FILE: &str = "journal.json";
const LOCK_FILE: &str = ".keytog-lock";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
type SyncHook = Box<dyn FnMut(&Path) -> Result<(), StorageError>>;

#[cfg(test)]
thread_local! {
    static SYNC_HOOK: std::cell::RefCell<Option<SyncHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn run_sync_hook(path: &Path) -> Result<(), StorageError> {
    SYNC_HOOK.with(|hook| match hook.borrow_mut().as_mut() {
        Some(hook) => hook(path),
        None => Ok(()),
    })
}

/// Format tag for a full ATProto repository CAR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RepoFormat {
    /// Full `com.atproto.sync.getRepo` CAR v1: records, MST, signed commit.
    AtprotoRepoCarV1,
}

/// Format tag for a local record archive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalRecordArchiveFormat {
    /// Record-only CAR v1 with a `dev.keytog.localReplicaIndex` root.
    LocalRecordArchiveV1,
}

/// Untrusted full-repository CAR bytes returned by a PDS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoArchive {
    /// Archive format.
    pub format: RepoFormat,
    /// CAR bytes.
    pub bytes: Vec<u8>,
}

/// A record-only local archive, distinct from a PDS repo CAR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalRecordArchive {
    /// Archive format.
    pub format: LocalRecordArchiveFormat,
    /// CAR v1 bytes.
    pub bytes: Vec<u8>,
}

/// Limits applied before a local archive is written or read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalRecordArchiveLimits {
    /// Maximum archive size in bytes.
    pub max_archive_bytes: usize,
    /// Maximum number of records.
    pub max_records: usize,
    /// Maximum JSON depth of the index or any record.
    pub max_record_depth: usize,
    /// Maximum JSON node count of the index or any record.
    pub max_record_nodes: usize,
}

impl LocalRecordArchiveLimits {
    /// Creates limits, requiring every cap to be positive.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] when a cap is zero.
    pub fn new(
        max_archive_bytes: usize,
        max_records: usize,
        max_record_depth: usize,
        max_record_nodes: usize,
    ) -> Result<Self, StorageError> {
        let limits = Self {
            max_archive_bytes,
            max_records,
            max_record_depth,
            max_record_nodes,
        };
        limits.validate()?;
        Ok(limits)
    }

    /// Checks that every cap is positive.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] when a cap is zero.
    pub fn validate(&self) -> Result<(), StorageError> {
        if self.max_archive_bytes == 0
            || self.max_records == 0
            || self.max_record_depth == 0
            || self.max_record_nodes == 0
        {
            return Err(StorageError::Config("archive limits must be positive"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct ReplicaMetadata {
    #[serde(rename = "formatVersion")]
    format_version: u64,
    #[serde(rename = "vaultId")]
    vault_id: String,
    #[serde(rename = "repositoryDid")]
    repository_did: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct RecordFile {
    cid: String,
    value: Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Journal {
    version: u64,
    operations: Vec<JournalOperation>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct JournalOperation {
    collection: String,
    rkey: String,
    old: Option<RecordFile>,
}

#[derive(Serialize, Deserialize)]
struct LocalIndex {
    #[serde(rename = "$type")]
    index_type: String,
    version: u64,
    #[serde(rename = "vaultId")]
    vault_id: String,
    #[serde(rename = "repositoryDid")]
    repository_did: String,
    records: Vec<LocalIndexEntry>,
}

#[derive(Serialize, Deserialize)]
struct LocalIndexEntry {
    uri: String,
    record: Cid,
}

/// A local directory replica bound to one repository DID and vault.
///
/// Reads and writes take one instance-level lock, so a reader cannot observe a
/// half-applied batch from the same adapter. The adapter also holds an
/// exclusive interprocess [`FileLock`] on `<root>/.keytog-lock` for its whole
/// lifetime, so a second `open` of the same root — from this process or another
/// one — fails with [`StorageError::Conflict`] before metadata is read or the
/// journal is recovered.
#[derive(Debug)]
pub struct LocalReplicaAdapter {
    root: PathBuf,
    repository_did: String,
    vault_id: String,
    lock: Mutex<()>,
    // Held for the lifetime of the adapter; dropping it releases the lock.
    #[allow(dead_code)]
    file_lock: Option<FileLock>,
    read_only: bool,
    revision: AtomicU64,
}

impl LocalReplicaAdapter {
    /// Opens or creates a local replica rooted at `root`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] for a malformed DID or vault ID,
    /// [`StorageError::MalformedArchive`] when the metadata or a recovery
    /// journal is malformed, [`StorageError::Config`] when the directory
    /// belongs to another repository or vault, and [`StorageError::Conflict`]
    /// when another adapter holds `<root>/.keytog-lock`.
    pub async fn open(
        root: &Path,
        repository_did: &str,
        vault_id: &str,
    ) -> Result<Self, StorageError> {
        validate_repository_did(repository_did)?;
        validate_vault_id(vault_id)?;

        match tokio::fs::symlink_metadata(root).await {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(StorageError::InvalidPath);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                tokio::fs::create_dir_all(root).await?;
                set_dir_permissions(root).await?;
            }
            Err(error) => return Err(error.into()),
        }

        // Hold the interprocess lock before reading metadata or recovering the
        // journal so two writers cannot interleave on the same root.
        let file_lock = FileLock::acquire(&root.join(LOCK_FILE))?;

        let metadata_path = root.join(METADATA_FILE);
        match tokio::fs::read(&metadata_path).await {
            Ok(bytes) => {
                let metadata: ReplicaMetadata =
                    serde_json::from_slice(&bytes).map_err(|_| StorageError::MalformedArchive)?;
                if metadata.format_version != REPLICA_FORMAT_VERSION {
                    return Err(StorageError::MalformedArchive);
                }
                if metadata.repository_did != repository_did || metadata.vault_id != vault_id {
                    return Err(StorageError::Config(
                        "local replica belongs to another repository or vault",
                    ));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let metadata = ReplicaMetadata {
                    format_version: REPLICA_FORMAT_VERSION,
                    vault_id: vault_id.to_string(),
                    repository_did: repository_did.to_string(),
                };
                let bytes = serde_json::to_vec(&metadata)?;
                write_atomic(&metadata_path, &bytes).await?;
            }
            Err(error) => return Err(error.into()),
        }

        ensure_dir(&root.join(RECORDS_DIR)).await?;
        ensure_dir(&root.join(BLOBS_DIR)).await?;

        let adapter = Self {
            root: root.to_path_buf(),
            repository_did: repository_did.to_string(),
            vault_id: vault_id.to_string(),
            lock: Mutex::new(()),
            file_lock: Some(file_lock),
            read_only: false,
            revision: AtomicU64::new(0),
        };
        adapter.recover_journal().await?;
        Ok(adapter)
    }

    /// Opens an existing local replica without creating, repairing, or locking
    /// anything.
    ///
    /// Unlike [`Self::open`], this never creates the root, metadata, record, or
    /// blob directories, never recovers an in-flight journal, and never
    /// acquires the interprocess lock file. Mutating [`StorageAdapter`] methods
    /// return [`StorageError::Config`]. Use it for read-only inspection such as
    /// a `sync --noop` comparison. It does not exclude a concurrent writer, and
    /// its [`StorageAdapter::repo_revision`] is a constant sentinel, so a
    /// comparison is a point-in-time read rather than a fenced snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] for a malformed DID or vault ID or
    /// a non-directory root, [`StorageError::NotFound`] when the root or
    /// metadata is missing, [`StorageError::MalformedArchive`] for malformed
    /// metadata, and [`StorageError::Config`] when the replica belongs to
    /// another repository or vault.
    pub async fn open_read_only(
        root: &Path,
        repository_did: &str,
        vault_id: &str,
    ) -> Result<Self, StorageError> {
        validate_repository_did(repository_did)?;
        validate_vault_id(vault_id)?;

        match tokio::fs::symlink_metadata(root).await {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(StorageError::InvalidPath);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(StorageError::NotFound);
            }
            Err(error) => return Err(error.into()),
        }

        let metadata_path = root.join(METADATA_FILE);
        let bytes = match tokio::fs::read(&metadata_path).await {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(StorageError::Config("local replica metadata is missing"));
            }
            Err(error) => return Err(error.into()),
        };
        let metadata: ReplicaMetadata =
            serde_json::from_slice(&bytes).map_err(|_| StorageError::MalformedArchive)?;
        if metadata.format_version != REPLICA_FORMAT_VERSION {
            return Err(StorageError::MalformedArchive);
        }
        if metadata.repository_did != repository_did || metadata.vault_id != vault_id {
            return Err(StorageError::Config(
                "local replica belongs to another repository or vault",
            ));
        }

        Ok(Self {
            root: root.to_path_buf(),
            repository_did: repository_did.to_string(),
            vault_id: vault_id.to_string(),
            lock: Mutex::new(()),
            file_lock: None,
            read_only: true,
            revision: AtomicU64::new(0),
        })
    }

    fn reject_read_only(&self) -> Result<(), StorageError> {
        if self.read_only {
            return Err(StorageError::Config("local replica is open read-only"));
        }
        Ok(())
    }

    /// Returns the repository DID this replica is bound to.
    #[must_use]
    pub fn repository_did(&self) -> &str {
        &self.repository_did
    }

    /// Returns the vault ID this replica is bound to.
    #[must_use]
    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    /// Exports every record as a `LocalRecordArchiveV1`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::ResourceLimit`] when a limit is exceeded,
    /// [`StorageError::CidMismatch`] when a stored record does not hash to its
    /// CID, or [`StorageError::MalformedArchive`] for an unreadable record.
    pub async fn export_records(
        &self,
        limits: &LocalRecordArchiveLimits,
    ) -> Result<LocalRecordArchive, StorageError> {
        limits.validate()?;
        let _guard = self.lock.lock().await;

        let records = self.collect_records().await?;
        if records.len() > limits.max_records {
            return Err(StorageError::ResourceLimit);
        }

        let mut index_entries = Vec::with_capacity(records.len());
        let mut index_values = Vec::with_capacity(records.len());
        let mut blocks = Vec::with_capacity(records.len());
        for record in &records {
            check_record_limits(
                &record.value,
                limits.max_record_depth,
                limits.max_record_nodes,
            )?;
            self.parse_record_uri(&record.uri)?;
            let cid = parse_cid(&record.cid)?;
            index_entries.push(LocalIndexEntry {
                uri: record.uri.clone(),
                record: Cid(cid),
            });
            index_values.push(serde_json::json!({
                "uri": record.uri,
                "record": { "$link": record.cid },
            }));
            let bytes = datamodel::drisl_bytes(&record.value)?;
            blocks.push(CarBlock::new(cid, bytes));
        }

        let index = LocalIndex {
            index_type: LOCAL_RECORD_INDEX_NSID.to_string(),
            version: LOCAL_RECORD_ARCHIVE_VERSION,
            vault_id: self.vault_id.clone(),
            repository_did: self.repository_did.clone(),
            records: index_entries,
        };
        let index_value = serde_json::json!({
            "$type": LOCAL_RECORD_INDEX_NSID,
            "version": LOCAL_RECORD_ARCHIVE_VERSION,
            "vaultId": self.vault_id,
            "repositoryDid": self.repository_did,
            "records": index_values,
        });
        check_record_limits(
            &index_value,
            limits.max_record_depth,
            limits.max_record_nodes,
        )?;
        let index_bytes = atproto_dasl::to_vec(&index)?;
        let index_cid = atproto_dasl::compute_cid_for(&index)?;

        let header = CarHeader::new(vec![Cid(index_cid)]).map_err(StorageError::Car)?;
        let mut bytes = header.to_bytes().map_err(StorageError::Car)?;
        check_archive_size(bytes.len(), limits.max_archive_bytes)?;

        let mut writer = Vec::new();
        let root_block = CarBlock::new(index_cid, index_bytes);
        root_block.verify().map_err(StorageError::Car)?;
        root_block
            .write_to(&mut writer)
            .map_err(StorageError::Car)?;
        bytes.extend_from_slice(&writer);
        check_archive_size(bytes.len(), limits.max_archive_bytes)?;

        for block in blocks {
            let mut writer = Vec::new();
            block.write_to(&mut writer).map_err(StorageError::Car)?;
            bytes.extend_from_slice(&writer);
            check_archive_size(bytes.len(), limits.max_archive_bytes)?;
        }

        Ok(LocalRecordArchive {
            format: LocalRecordArchiveFormat::LocalRecordArchiveV1,
            bytes,
        })
    }

    /// Imports a `LocalRecordArchiveV1` into this replica.
    ///
    /// The archive is validated in full before any record is written. Existing
    /// paths make the import fail atomically with
    /// [`StorageError::AlreadyExists`].
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::MalformedArchive`] or
    /// [`StorageError::ResourceLimit`] for an invalid archive, and
    /// [`StorageError::Config`] when it belongs to another repository or vault.
    pub async fn import_records(
        &self,
        archive: &LocalRecordArchive,
        limits: &LocalRecordArchiveLimits,
    ) -> Result<(), StorageError> {
        limits.validate()?;
        self.reject_read_only()?;
        if archive.format != LocalRecordArchiveFormat::LocalRecordArchiveV1 {
            return Err(StorageError::MalformedArchive);
        }
        check_archive_size(archive.bytes.len(), limits.max_archive_bytes)?;

        let mut cursor = std::io::Cursor::new(archive.bytes.as_slice());
        let header = CarHeader::read_from(&mut cursor).map_err(StorageError::Car)?;
        if header.version != 1 || header.roots.len() != 1 {
            return Err(StorageError::MalformedArchive);
        }
        let root_cid = header.roots[0].to_string();

        let mut blocks: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut block_count = 0usize;
        loop {
            let block = CarBlock::read_from(&mut cursor).map_err(StorageError::Car)?;
            let Some(block) = block else {
                break;
            };
            block_count += 1;
            if block_count > limits.max_records.saturating_add(1) {
                return Err(StorageError::ResourceLimit);
            }
            block.verify().map_err(|_| StorageError::CidMismatch)?;
            let cid = block.cid.to_string();
            if blocks.insert(cid, block.data).is_some() {
                return Err(StorageError::MalformedArchive);
            }
        }

        let root_bytes = blocks
            .get(&root_cid)
            .ok_or(StorageError::MalformedArchive)?;
        let index: LocalIndex =
            atproto_dasl::from_slice(root_bytes).map_err(|_| StorageError::MalformedArchive)?;
        if index.index_type != LOCAL_RECORD_INDEX_NSID
            || index.version != LOCAL_RECORD_ARCHIVE_VERSION
            || index.repository_did != self.repository_did
            || index.vault_id != self.vault_id
        {
            return Err(StorageError::MalformedArchive);
        }
        if index.records.len() > limits.max_records {
            return Err(StorageError::ResourceLimit);
        }

        let mut writes = Vec::with_capacity(index.records.len());
        let mut seen = BTreeSet::new();
        for entry in &index.records {
            let (collection, rkey) = self.parse_record_uri(&entry.uri)?;
            if !seen.insert((collection.clone(), rkey.clone())) {
                return Err(StorageError::MalformedArchive);
            }
            let cid = entry.record.to_string();
            parse_cid(&cid)?;
            let data = blocks.get(&cid).ok_or(StorageError::MalformedArchive)?;
            let ipld: Ipld =
                atproto_dasl::from_slice(data).map_err(|_| StorageError::MalformedArchive)?;
            let value = ipld_to_value(ipld)?;
            check_record_limits(&value, limits.max_record_depth, limits.max_record_nodes)?;
            let computed = datamodel::record_cid(&value)?.to_string();
            if computed != cid {
                return Err(StorageError::CidMismatch);
            }
            writes.push(RecordWrite::Create {
                collection,
                rkey,
                value,
            });
        }

        self.apply_writes(&writes).await
    }

    fn uri(&self, collection: &str, rkey: &str) -> String {
        format!("at://{}/{collection}/{rkey}", self.repository_did)
    }

    fn record_path(&self, collection: &str, rkey: &str) -> PathBuf {
        self.root
            .join(RECORDS_DIR)
            .join(collection)
            .join(format!("{rkey}.json"))
    }

    fn blob_path(&self, cid: &str) -> PathBuf {
        self.root.join(BLOBS_DIR).join(cid)
    }

    fn journal_path(&self) -> PathBuf {
        self.root.join(JOURNAL_FILE)
    }

    async fn read_record_file(&self, path: &Path) -> Result<Option<RecordFile>, StorageError> {
        ensure_regular_file(path).await?;
        let bytes = match tokio::fs::read(path).await {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let record: RecordFile =
            serde_json::from_slice(&bytes).map_err(|_| StorageError::MalformedArchive)?;
        let computed = datamodel::record_cid(&record.value)?.to_string();
        if computed != record.cid {
            return Err(StorageError::CidMismatch);
        }
        Ok(Some(record))
    }

    async fn collect_records(&self) -> Result<Vec<StoredRecord>, StorageError> {
        let records_dir = self.root.join(RECORDS_DIR);
        ensure_regular_directory(&records_dir).await?;
        let mut collections = Vec::new();
        let mut entries = match tokio::fs::read_dir(&records_dir).await {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        while let Some(entry) = entries.next_entry().await? {
            let file_type = entry.file_type().await?;
            if file_type.is_symlink() || !file_type.is_dir() {
                return Err(StorageError::InvalidPath);
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            crate::storage::validate_collection(&name)?;
            collections.push(name);
        }
        collections.sort();

        let mut records = Vec::new();
        for collection in collections {
            let mut page_cursor: Option<String> = None;
            loop {
                let page = self
                    .list_records_locked(&collection, page_cursor.as_deref(), 100)
                    .await?;
                if page.records.is_empty() {
                    break;
                }
                page_cursor = page.cursor.clone();
                records.extend(page.records);
                if page_cursor.is_none() {
                    break;
                }
            }
        }
        Ok(records)
    }

    async fn recover_journal(&self) -> Result<(), StorageError> {
        let path = self.journal_path();
        let bytes = match tokio::fs::read(&path).await {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let journal: Journal =
            serde_json::from_slice(&bytes).map_err(|_| StorageError::MalformedArchive)?;
        if journal.version != REPLICA_FORMAT_VERSION {
            return Err(StorageError::MalformedArchive);
        }
        let mut deleted_directories = BTreeSet::new();
        for operation in journal.operations {
            validate_path(&operation.collection, &operation.rkey)?;
            let path = self.record_path(&operation.collection, &operation.rkey);
            match operation.old {
                Some(old) => {
                    let bytes = serde_json::to_vec(&old)?;
                    write_atomic(&path, &bytes).await?;
                }
                None => {
                    deleted_directories.insert(parent_directory(&path)?);
                    match tokio::fs::remove_file(&path).await {
                        Ok(()) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error.into()),
                    }
                }
            }
        }
        // The journal is the rollback record. Sync every directory whose
        // unlink it records before removing it, so a crash after retirement
        // cannot resurrect a deleted record.
        sync_directories(&deleted_directories).await?;
        remove_file_durable(&path).await?;
        Ok(())
    }

    async fn rollback(&self, operations: &[JournalOperation]) -> Result<(), StorageError> {
        let mut deleted_directories = BTreeSet::new();
        for operation in operations {
            validate_path(&operation.collection, &operation.rkey)?;
            let path = self.record_path(&operation.collection, &operation.rkey);
            match &operation.old {
                Some(old) => {
                    let bytes = serde_json::to_vec(old)?;
                    write_atomic(&path, &bytes).await?;
                }
                None => {
                    deleted_directories.insert(parent_directory(&path)?);
                    match tokio::fs::remove_file(&path).await {
                        Ok(()) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error.into()),
                    }
                }
            }
        }
        sync_directories(&deleted_directories).await
    }

    async fn write_blob(&self, cid: &str, bytes: &[u8]) -> Result<(), StorageError> {
        let path = self.blob_path(cid);
        match tokio::fs::read(&path).await {
            Ok(existing) => {
                if atproto_dasl::compute_raw_cid(&existing).to_string() != cid {
                    return Err(StorageError::CidMismatch);
                }
                if existing != bytes {
                    return Err(StorageError::Conflict);
                }
                return Ok(());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        write_atomic(&path, bytes).await
    }
}

impl LocalReplicaAdapter {
    async fn list_records_locked(
        &self,
        collection: &str,
        cursor: Option<&str>,
        limit: u8,
    ) -> Result<RecordPage, StorageError> {
        crate::storage::validate_collection(collection)?;
        crate::storage::validate_limit(limit)?;
        if let Some(cursor) = cursor {
            validate_rkey(cursor)?;
        }
        let directory = self.root.join(RECORDS_DIR).join(collection);
        ensure_regular_directory(&directory).await?;
        let mut keys = Vec::new();
        let mut entries = match tokio::fs::read_dir(&directory).await {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(RecordPage {
                    records: Vec::new(),
                    cursor: None,
                });
            }
            Err(error) => return Err(error.into()),
        };
        while let Some(entry) = entries.next_entry().await? {
            let file_type = entry.file_type().await?;
            if file_type.is_symlink() || !file_type.is_file() {
                return Err(StorageError::InvalidPath);
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(rkey) = name.strip_suffix(".json") else {
                return Err(StorageError::InvalidPath);
            };
            validate_rkey(rkey)?;
            if cursor.is_some_and(|cursor| rkey <= cursor) {
                continue;
            }
            keys.push(rkey.to_string());
        }
        keys.sort();

        let take = usize::from(limit);
        let has_more = keys.len() > take;
        keys.truncate(take);
        let mut records = Vec::with_capacity(keys.len());
        for rkey in &keys {
            let path = self.record_path(collection, rkey);
            let record = self
                .read_record_file(&path)
                .await?
                .ok_or(StorageError::NotFound)?;
            records.push(StoredRecord {
                uri: self.uri(collection, rkey),
                cid: record.cid,
                value: record.value,
            });
        }
        Ok(RecordPage {
            cursor: if has_more { keys.last().cloned() } else { None },
            records,
        })
    }

    async fn apply_writes_locked(&self, writes: &[RecordWrite]) -> Result<(), StorageError> {
        for write in writes {
            validate_path(write.collection(), write.rkey())?;
        }

        let mut seen = BTreeSet::new();
        let mut operations = Vec::with_capacity(writes.len());
        for write in writes {
            if !seen.insert((write.collection().to_string(), write.rkey().to_string())) {
                return Err(StorageError::InvalidRecord);
            }
            let path = self.record_path(write.collection(), write.rkey());
            let current = self.read_record_file(&path).await?;
            match write {
                RecordWrite::Create { .. } => {
                    if current.is_some() {
                        return Err(StorageError::AlreadyExists);
                    }
                }
                RecordWrite::Put { .. } | RecordWrite::Delete { .. } => {
                    if current.is_none() {
                        return Err(StorageError::NotFound);
                    }
                }
            }
            operations.push(JournalOperation {
                collection: write.collection().to_string(),
                rkey: write.rkey().to_string(),
                old: current,
            });
        }

        let journal = Journal {
            version: REPLICA_FORMAT_VERSION,
            operations: operations.clone(),
        };
        let journal_bytes = serde_json::to_vec(&journal)?;
        write_atomic(&self.journal_path(), &journal_bytes).await?;

        let mut deleted_directories = BTreeSet::new();
        for write in writes {
            let path = self.record_path(write.collection(), write.rkey());
            match write {
                RecordWrite::Create { value, .. } | RecordWrite::Put { value, .. } => {
                    let record = RecordFile {
                        cid: datamodel::record_cid(value)?.to_string(),
                        value: value.clone(),
                    };
                    let bytes = serde_json::to_vec(&record)?;
                    if let Err(error) = write_atomic(&path, &bytes).await {
                        self.rollback(&operations).await?;
                        remove_file_durable(&self.journal_path()).await?;
                        return Err(error);
                    }
                }
                RecordWrite::Delete { .. } => {
                    deleted_directories.insert(parent_directory(&path)?);
                    if let Err(error) = tokio::fs::remove_file(&path).await
                        && error.kind() != std::io::ErrorKind::NotFound
                    {
                        self.rollback(&operations).await?;
                        remove_file_durable(&self.journal_path()).await?;
                        return Err(error.into());
                    }
                }
            }
        }
        // Make every deletion durable before retiring the rollback journal. A
        // failed sync keeps the journal, so the next open rolls the batch back.
        sync_directories(&deleted_directories).await?;
        remove_file_durable(&self.journal_path()).await?;
        self.revision.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[async_trait]
impl StorageAdapter for LocalReplicaAdapter {
    fn repository_did(&self) -> Option<&str> {
        Some(&self.repository_did)
    }

    fn vault_id(&self) -> Option<&str> {
        Some(&self.vault_id)
    }

    fn placement(&self) -> Placement {
        Placement::Local
    }

    async fn get_record(
        &self,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<StoredRecord>, StorageError> {
        validate_path(collection, rkey)?;
        let _guard = self.lock.lock().await;
        let path = self.record_path(collection, rkey);
        Ok(self
            .read_record_file(&path)
            .await?
            .map(|record| StoredRecord {
                uri: self.uri(collection, rkey),
                cid: record.cid,
                value: record.value,
            }))
    }

    async fn list_records(
        &self,
        collection: &str,
        cursor: Option<&str>,
        limit: u8,
    ) -> Result<RecordPage, StorageError> {
        let _guard = self.lock.lock().await;
        self.list_records_locked(collection, cursor, limit).await
    }
    async fn create_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &Value,
    ) -> Result<RecordRef, StorageError> {
        self.reject_read_only()?;
        validate_path(collection, rkey)?;
        let cid = datamodel::record_cid(value)?.to_string();
        let record = RecordFile {
            cid: cid.clone(),
            value: value.clone(),
        };
        let bytes = serde_json::to_vec(&record)?;
        let _guard = self.lock.lock().await;
        let path = self.record_path(collection, rkey);
        ensure_regular_file(&path).await?;
        if tokio::fs::try_exists(&path).await? {
            return Err(StorageError::AlreadyExists);
        }
        write_atomic(&path, &bytes).await?;
        self.revision.fetch_add(1, Ordering::SeqCst);
        Ok(RecordRef {
            uri: self.uri(collection, rkey),
            cid,
        })
    }

    async fn put_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &Value,
        swap_cid: Option<&str>,
    ) -> Result<RecordRef, StorageError> {
        self.reject_read_only()?;
        validate_path(collection, rkey)?;
        let cid = datamodel::record_cid(value)?.to_string();
        let record = RecordFile {
            cid: cid.clone(),
            value: value.clone(),
        };
        let bytes = serde_json::to_vec(&record)?;
        let _guard = self.lock.lock().await;
        let path = self.record_path(collection, rkey);
        let current = self
            .read_record_file(&path)
            .await?
            .ok_or(StorageError::NotFound)?;
        if swap_cid.is_some_and(|expected| expected != current.cid) {
            return Err(StorageError::Conflict);
        }
        write_atomic(&path, &bytes).await?;
        self.revision.fetch_add(1, Ordering::SeqCst);
        Ok(RecordRef {
            uri: self.uri(collection, rkey),
            cid,
        })
    }

    async fn delete_record(&self, collection: &str, rkey: &str) -> Result<(), StorageError> {
        self.reject_read_only()?;
        validate_path(collection, rkey)?;
        let _guard = self.lock.lock().await;
        let path = self.record_path(collection, rkey);
        match tokio::fs::remove_file(&path).await {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(StorageError::NotFound);
            }
            Err(error) => return Err(error.into()),
        }
        self.revision.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn upload_blob(&self, bytes: &[u8], content_type: &str) -> Result<BlobRef, StorageError> {
        self.reject_read_only()?;
        crate::storage::validate_mime_type(content_type)?;
        let cid = atproto_dasl::compute_raw_cid(bytes).to_string();
        let _guard = self.lock.lock().await;
        self.write_blob(&cid, bytes).await?;
        Ok(BlobRef {
            cid,
            mime_type: content_type.to_string(),
            size: bytes.len() as u64,
        })
    }

    async fn get_blob(&self, cid: &str) -> Result<Vec<u8>, StorageError> {
        parse_raw_cid(cid)?;
        let _guard = self.lock.lock().await;
        let path = self.blob_path(cid);
        let bytes = match tokio::fs::read(&path).await {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(StorageError::NotFound);
            }
            Err(error) => return Err(error.into()),
        };
        if atproto_dasl::compute_raw_cid(&bytes).to_string() != cid {
            return Err(StorageError::CidMismatch);
        }
        Ok(bytes)
    }

    fn supports_atomic_conditional_batch(&self) -> bool {
        !self.read_only
    }

    async fn repo_revision(&self) -> Result<Option<StoreRevision>, StorageError> {
        if self.read_only {
            return Ok(Some(StoreRevision::new("read-only")));
        }
        Ok(Some(StoreRevision::new(
            self.revision.load(Ordering::SeqCst).to_string(),
        )))
    }

    async fn apply_writes(&self, writes: &[RecordWrite]) -> Result<(), StorageError> {
        self.reject_read_only()?;
        let _guard = self.lock.lock().await;
        self.apply_writes_locked(writes).await
    }

    async fn apply_writes_at(
        &self,
        expected: Option<&StoreRevision>,
        writes: &[RecordWrite],
    ) -> Result<(), StorageError> {
        self.reject_read_only()?;
        let expected = expected.ok_or(StorageError::Config("batch revision is required"))?;
        let _guard = self.lock.lock().await;
        if expected.as_str() != self.revision.load(Ordering::SeqCst).to_string() {
            return Err(StorageError::Conflict);
        }
        self.apply_writes_locked(writes).await
    }
}

fn check_archive_size(len: usize, max: usize) -> Result<(), StorageError> {
    if len > max {
        return Err(StorageError::ResourceLimit);
    }
    Ok(())
}

fn validate_vault_id(vault_id: &str) -> Result<(), StorageError> {
    if vault_id.is_empty()
        || vault_id.len() > 128
        || vault_id
            .bytes()
            .any(|byte| byte.is_ascii_control() || matches!(byte, b'/' | b'\\' | b'?' | b'#'))
    {
        return Err(StorageError::InvalidPath);
    }
    Ok(())
}

async fn ensure_dir(path: &Path) -> Result<(), StorageError> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(StorageError::InvalidPath);
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match tokio::fs::create_dir(path).await {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
            set_dir_permissions(path).await
        }
        Err(error) => Err(error.into()),
    }
}

async fn ensure_regular_directory(path: &Path) -> Result<(), StorageError> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(StorageError::InvalidPath);
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

async fn ensure_regular_file(path: &Path) -> Result<(), StorageError> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(StorageError::InvalidPath);
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

async fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
    let parent = path.parent().ok_or(StorageError::InvalidPath)?;
    ensure_dir(parent).await?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(StorageError::InvalidPath)?;
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp = parent.join(format!(".{file_name}.tmp.{}.{counter}", std::process::id()));

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        options.mode(0o600);
    }
    let mut file = options.open(&temp).await?;
    set_file_permissions(&temp).await?;
    file.write_all(bytes).await?;
    file.sync_all().await?;
    drop(file);
    tokio::fs::rename(&temp, path).await?;
    sync_directory(parent).await?;
    Ok(())
}

async fn remove_file_durable(path: &Path) -> Result<(), StorageError> {
    match tokio::fs::remove_file(path).await {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    }
    if let Some(parent) = path.parent() {
        sync_directory(parent).await?;
    }
    Ok(())
}

fn parent_directory(path: &Path) -> Result<PathBuf, StorageError> {
    path.parent()
        .map(Path::to_path_buf)
        .ok_or(StorageError::InvalidPath)
}

/// Syncs each distinct directory once, in path order.
async fn sync_directories(directories: &BTreeSet<PathBuf>) -> Result<(), StorageError> {
    for directory in directories {
        sync_directory(directory).await?;
    }
    Ok(())
}

async fn sync_directory(path: &Path) -> Result<(), StorageError> {
    #[cfg(test)]
    run_sync_hook(path)?;
    crate::anchor_store::sync_directory(path).await
}

#[cfg(unix)]
async fn set_file_permissions(path: &Path) -> Result<(), StorageError> {
    use std::os::unix::fs::PermissionsExt;
    tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .await
        .map_err(StorageError::from)
}

#[cfg(not(unix))]
async fn set_file_permissions(_path: &Path) -> Result<(), StorageError> {
    Ok(())
}

#[cfg(unix)]
async fn set_dir_permissions(path: &Path) -> Result<(), StorageError> {
    use std::os::unix::fs::PermissionsExt;
    tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .await
        .map_err(StorageError::from)
}

#[cfg(not(unix))]
async fn set_dir_permissions(_path: &Path) -> Result<(), StorageError> {
    Ok(())
}

fn ipld_to_value(ipld: Ipld) -> Result<Value, StorageError> {
    match ipld {
        Ipld::Null => Ok(Value::Null),
        Ipld::Bool(value) => Ok(Value::Bool(value)),
        Ipld::Integer(value) => {
            if let Ok(value) = i64::try_from(value) {
                Ok(Value::Number(value.into()))
            } else if let Ok(value) = u64::try_from(value) {
                Ok(Value::Number(value.into()))
            } else {
                Err(StorageError::MalformedArchive)
            }
        }
        Ipld::Float(_) => Err(StorageError::MalformedArchive),
        Ipld::String(value) => Ok(Value::String(value)),
        Ipld::Bytes(bytes) => Ok(serde_json::json!({
            "$bytes": data_encoding::BASE64.encode(&bytes),
        })),
        Ipld::List(items) => items
            .into_iter()
            .map(ipld_to_value)
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        Ipld::Map(map) => map
            .into_iter()
            .map(|(key, value)| Ok((key, ipld_to_value(value)?)))
            .collect::<Result<serde_json::Map<_, _>, StorageError>>()
            .map(Value::Object),
        Ipld::Link(cid) => Ok(serde_json::json!({ "$link": cid.to_string() })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Arc;
    use std::time::Duration;

    const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";
    const VAULT: &str = "0192f03a-7c8b-7000-8000-112233445566";
    const COLLECTION: &str = "dev.keytog.entry";

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "keytog-local-{name}-{}-{}",
                std::process::id(),
                TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            Self(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    async fn open_adapter(dir: &TestDir) -> LocalReplicaAdapter {
        LocalReplicaAdapter::open(&dir.0, REPOSITORY, VAULT)
            .await
            .expect("open")
    }

    fn install_sync_hook(hook: SyncHook) {
        SYNC_HOOK.with(|slot| *slot.borrow_mut() = Some(hook));
    }

    fn clear_sync_hook() {
        SYNC_HOOK.with(|slot| *slot.borrow_mut() = None);
    }

    fn collection_directory(dir: &TestDir, collection: &str) -> PathBuf {
        dir.0.join(RECORDS_DIR).join(collection)
    }

    #[tokio::test]
    async fn records_and_blobs_survive_reopen() {
        let dir = TestDir::new("reopen");
        let adapter = open_adapter(&dir).await;
        let value = json!({"$type": "dev.keytog.entry", "seq": 1});
        adapter
            .create_record(COLLECTION, "000000000001", &value)
            .await
            .expect("create");
        let blob = adapter
            .upload_blob(b"ciphertext", "application/octet-stream")
            .await
            .expect("upload");
        drop(adapter);

        let adapter = open_adapter(&dir).await;
        assert_eq!(
            adapter
                .get_record(COLLECTION, "000000000001")
                .await
                .expect("get")
                .expect("present")
                .value,
            value
        );
        assert_eq!(
            adapter.get_blob(&blob.cid).await.expect("blob"),
            b"ciphertext"
        );
    }

    #[tokio::test]
    async fn readers_wait_for_the_batch_lock() {
        let dir = TestDir::new("reader-lock");
        let adapter = Arc::new(open_adapter(&dir).await);
        adapter
            .create_record(COLLECTION, "000000000001", &json!({"seq": 1}))
            .await
            .expect("create");

        let guard = adapter.lock.lock().await;
        let reader = {
            let adapter = Arc::clone(&adapter);
            tokio::spawn(async move { adapter.get_record(COLLECTION, "000000000001").await })
        };
        let mut reader = reader;
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut reader)
                .await
                .is_err(),
            "reader bypassed the batch lock"
        );
        drop(guard);
        assert!(reader.await.expect("reader task").expect("read").is_some());
    }

    #[tokio::test]
    async fn reopen_rejects_another_repository_or_vault() {
        let dir = TestDir::new("mismatch");
        let _adapter = open_adapter(&dir).await;
        assert!(
            LocalReplicaAdapter::open(&dir.0, "did:plc:otherrepository00000000", VAULT)
                .await
                .is_err()
        );
        assert!(
            LocalReplicaAdapter::open(&dir.0, REPOSITORY, "other-vault")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn read_only_open_creates_and_repairs_nothing() {
        let dir = TestDir::new("read-only");
        let adapter = open_adapter(&dir).await;
        adapter
            .create_record(COLLECTION, "000000000001", &json!({"seq": 1}))
            .await
            .expect("create");
        drop(adapter);
        tokio::fs::remove_file(dir.0.join(LOCK_FILE))
            .await
            .expect("remove lock");
        tokio::fs::remove_dir_all(dir.0.join(BLOBS_DIR))
            .await
            .expect("remove blobs");

        let adapter = LocalReplicaAdapter::open_read_only(&dir.0, REPOSITORY, VAULT)
            .await
            .expect("read-only open");
        assert!(!dir.0.join(LOCK_FILE).exists(), "lock file was created");
        assert!(
            !dir.0.join(BLOBS_DIR).exists(),
            "blobs directory was created"
        );
        assert!(
            adapter
                .get_record(COLLECTION, "000000000001")
                .await
                .expect("read")
                .is_some()
        );
        assert!(!adapter.supports_atomic_conditional_batch());
        assert!(matches!(
            adapter
                .create_record(COLLECTION, "000000000002", &json!({"seq": 2}))
                .await,
            Err(StorageError::Config(_))
        ));
        assert!(matches!(
            adapter
                .upload_blob(b"ciphertext", "application/octet-stream")
                .await,
            Err(StorageError::Config(_))
        ));
    }

    #[tokio::test]
    async fn tampered_record_and_blob_are_rejected() {
        let dir = TestDir::new("tamper");
        let adapter = open_adapter(&dir).await;
        adapter
            .create_record(COLLECTION, "000000000001", &json!({"seq": 1}))
            .await
            .expect("create");
        let path = dir
            .0
            .join("records")
            .join(COLLECTION)
            .join("000000000001.json");
        let mut record: RecordFile =
            serde_json::from_slice(&tokio::fs::read(&path).await.expect("read")).expect("json");
        record.value = json!({"seq": 2});
        tokio::fs::write(&path, serde_json::to_vec(&record).expect("json"))
            .await
            .expect("write");
        assert!(matches!(
            adapter.get_record(COLLECTION, "000000000001").await,
            Err(StorageError::CidMismatch)
        ));

        let blob = adapter
            .upload_blob(b"ciphertext", "application/octet-stream")
            .await
            .expect("upload");
        tokio::fs::write(dir.0.join("blobs").join(&blob.cid), b"tampered")
            .await
            .expect("write");
        assert!(matches!(
            adapter.get_blob(&blob.cid).await,
            Err(StorageError::CidMismatch)
        ));
    }

    #[tokio::test]
    async fn apply_writes_is_atomic() {
        let dir = TestDir::new("batch");
        let adapter = open_adapter(&dir).await;
        adapter
            .create_record(COLLECTION, "000000000001", &json!({"seq": 1}))
            .await
            .expect("create");
        let writes = vec![
            RecordWrite::Create {
                collection: COLLECTION.to_string(),
                rkey: "000000000002".to_string(),
                value: json!({"seq": 2}),
            },
            RecordWrite::Put {
                collection: COLLECTION.to_string(),
                rkey: "000000000001".to_string(),
                value: json!({"seq": 3}),
            },
        ];
        adapter.apply_writes(&writes).await.expect("batch");
        assert_eq!(
            adapter
                .get_record(COLLECTION, "000000000002")
                .await
                .expect("get")
                .expect("present")
                .value,
            json!({"seq": 2})
        );

        let failing = vec![
            RecordWrite::Create {
                collection: COLLECTION.to_string(),
                rkey: "000000000003".to_string(),
                value: json!({"seq": 4}),
            },
            RecordWrite::Create {
                collection: COLLECTION.to_string(),
                rkey: "000000000001".to_string(),
                value: json!({"seq": 5}),
            },
        ];
        assert!(matches!(
            adapter.apply_writes(&failing).await,
            Err(StorageError::AlreadyExists)
        ));
        assert!(
            adapter
                .get_record(COLLECTION, "000000000003")
                .await
                .expect("get")
                .is_none()
        );
    }

    #[tokio::test]
    async fn journal_recovery_rolls_back_a_partial_batch() {
        let dir = TestDir::new("journal");
        let adapter = open_adapter(&dir).await;
        adapter
            .create_record(COLLECTION, "000000000001", &json!({"seq": 1}))
            .await
            .expect("create");
        drop(adapter);

        let old = RecordFile {
            cid: datamodel::record_cid(&json!({"seq": 1}))
                .expect("cid")
                .to_string(),
            value: json!({"seq": 1}),
        };
        let journal = Journal {
            version: REPLICA_FORMAT_VERSION,
            operations: vec![
                JournalOperation {
                    collection: COLLECTION.to_string(),
                    rkey: "000000000001".to_string(),
                    old: Some(old),
                },
                JournalOperation {
                    collection: COLLECTION.to_string(),
                    rkey: "000000000002".to_string(),
                    old: None,
                },
            ],
        };
        tokio::fs::write(
            dir.0.join(JOURNAL_FILE),
            serde_json::to_vec(&journal).expect("json"),
        )
        .await
        .expect("write journal");
        tokio::fs::write(
            dir.0
                .join("records")
                .join(COLLECTION)
                .join("000000000002.json"),
            serde_json::to_vec(&RecordFile {
                cid: datamodel::record_cid(&json!({"seq": 2}))
                    .expect("cid")
                    .to_string(),
                value: json!({"seq": 2}),
            })
            .expect("json"),
        )
        .await
        .expect("write record");

        let adapter = open_adapter(&dir).await;
        assert!(
            adapter
                .get_record(COLLECTION, "000000000002")
                .await
                .expect("get")
                .is_none()
        );
        assert_eq!(
            adapter
                .get_record(COLLECTION, "000000000001")
                .await
                .expect("get")
                .expect("present")
                .value,
            json!({"seq": 1})
        );
        assert!(!dir.0.join(JOURNAL_FILE).exists());
    }

    #[tokio::test]
    async fn batch_deletions_sync_each_affected_collection_directory_before_journal_removal() {
        let dir = TestDir::new("delete-sync");
        let other_collection = "dev.keytog.cenvelope";
        let adapter = open_adapter(&dir).await;
        adapter
            .create_record(COLLECTION, "000000000001", &json!({"seq": 1}))
            .await
            .expect("create");
        adapter
            .create_record(COLLECTION, "000000000002", &json!({"seq": 2}))
            .await
            .expect("create");
        adapter
            .create_record(other_collection, "000000000001", &json!({"seq": 3}))
            .await
            .expect("create");

        let syncs = Arc::new(std::sync::Mutex::new(Vec::new()));
        let journal = dir.0.join(JOURNAL_FILE);
        let recorded = Arc::clone(&syncs);
        install_sync_hook(Box::new(move |path| {
            recorded
                .lock()
                .expect("sync log")
                .push((path.to_path_buf(), journal.exists()));
            Ok(())
        }));
        adapter
            .apply_writes(&[
                RecordWrite::Delete {
                    collection: COLLECTION.to_string(),
                    rkey: "000000000001".to_string(),
                },
                RecordWrite::Delete {
                    collection: COLLECTION.to_string(),
                    rkey: "000000000002".to_string(),
                },
                RecordWrite::Delete {
                    collection: other_collection.to_string(),
                    rkey: "000000000001".to_string(),
                },
            ])
            .await
            .expect("batch");
        clear_sync_hook();

        assert!(
            !dir.0.join(JOURNAL_FILE).exists(),
            "journal was not retired"
        );
        let syncs = syncs.lock().expect("sync log");
        for collection in [COLLECTION, other_collection] {
            let directory = collection_directory(&dir, collection);
            let matches: Vec<_> = syncs
                .iter()
                .filter(|(path, _)| path == &directory)
                .collect();
            assert_eq!(matches.len(), 1, "{collection} synced {matches:?}");
            assert!(
                matches[0].1,
                "journal was gone before the {collection} directory sync"
            );
        }
    }

    #[tokio::test]
    async fn journal_recovery_syncs_a_deleted_collection_directory_before_journal_removal() {
        let dir = TestDir::new("recover-delete-sync");
        let adapter = open_adapter(&dir).await;
        adapter
            .create_record(COLLECTION, "000000000001", &json!({"seq": 1}))
            .await
            .expect("create");
        adapter
            .create_record(COLLECTION, "000000000002", &json!({"seq": 2}))
            .await
            .expect("create");
        drop(adapter);

        let journal = Journal {
            version: REPLICA_FORMAT_VERSION,
            operations: vec![JournalOperation {
                collection: COLLECTION.to_string(),
                rkey: "000000000002".to_string(),
                old: None,
            }],
        };
        tokio::fs::write(
            dir.0.join(JOURNAL_FILE),
            serde_json::to_vec(&journal).expect("json"),
        )
        .await
        .expect("write journal");

        let syncs = Arc::new(std::sync::Mutex::new(Vec::new()));
        let journal_path = dir.0.join(JOURNAL_FILE);
        let recorded = Arc::clone(&syncs);
        install_sync_hook(Box::new(move |path| {
            recorded
                .lock()
                .expect("sync log")
                .push((path.to_path_buf(), journal_path.exists()));
            Ok(())
        }));
        let adapter = open_adapter(&dir).await;
        clear_sync_hook();

        assert!(
            adapter
                .get_record(COLLECTION, "000000000002")
                .await
                .expect("get")
                .is_none()
        );
        assert!(
            !dir.0.join(JOURNAL_FILE).exists(),
            "journal was not retired"
        );
        let syncs = syncs.lock().expect("sync log");
        let matches: Vec<_> = syncs
            .iter()
            .filter(|(path, _)| path == &collection_directory(&dir, COLLECTION))
            .collect();
        assert!(!matches.is_empty(), "collection directory was never synced");
        assert!(
            matches.iter().any(|(_, journal_present)| *journal_present),
            "journal was gone before the collection directory sync"
        );
    }

    #[tokio::test]
    async fn failed_deletion_directory_sync_keeps_the_journal_for_recovery() {
        let dir = TestDir::new("delete-sync-fail");
        let adapter = open_adapter(&dir).await;
        adapter
            .create_record(COLLECTION, "000000000001", &json!({"seq": 1}))
            .await
            .expect("create");

        let failing = collection_directory(&dir, COLLECTION);
        install_sync_hook(Box::new(move |path| {
            if path == failing {
                return Err(StorageError::Io(std::io::Error::other(
                    "forced directory sync failure",
                )));
            }
            Ok(())
        }));
        let error = adapter
            .apply_writes(&[RecordWrite::Delete {
                collection: COLLECTION.to_string(),
                rkey: "000000000001".to_string(),
            }])
            .await
            .expect_err("sync failure");
        clear_sync_hook();
        assert!(matches!(error, StorageError::Io(_)));
        assert!(
            dir.0.join(JOURNAL_FILE).is_file(),
            "journal was retired after a failed sync"
        );
        assert!(
            adapter
                .get_record(COLLECTION, "000000000001")
                .await
                .expect("get")
                .is_none()
        );

        drop(adapter);
        let recovered = open_adapter(&dir).await;
        assert!(
            recovered
                .get_record(COLLECTION, "000000000001")
                .await
                .expect("get")
                .is_some(),
            "recovery did not roll the deletion back"
        );
        assert!(!dir.0.join(JOURNAL_FILE).exists());
    }

    #[tokio::test]
    async fn failed_recovery_directory_sync_keeps_the_journal() {
        let dir = TestDir::new("recover-sync-fail");
        let adapter = open_adapter(&dir).await;
        adapter
            .create_record(COLLECTION, "000000000001", &json!({"seq": 1}))
            .await
            .expect("create");
        adapter
            .create_record(COLLECTION, "000000000002", &json!({"seq": 2}))
            .await
            .expect("create");
        drop(adapter);

        let journal = Journal {
            version: REPLICA_FORMAT_VERSION,
            operations: vec![JournalOperation {
                collection: COLLECTION.to_string(),
                rkey: "000000000002".to_string(),
                old: None,
            }],
        };
        tokio::fs::write(
            dir.0.join(JOURNAL_FILE),
            serde_json::to_vec(&journal).expect("json"),
        )
        .await
        .expect("write journal");

        let failing = collection_directory(&dir, COLLECTION);
        install_sync_hook(Box::new(move |path| {
            if path == failing {
                return Err(StorageError::Io(std::io::Error::other(
                    "forced directory sync failure",
                )));
            }
            Ok(())
        }));
        let error = LocalReplicaAdapter::open(&dir.0, REPOSITORY, VAULT)
            .await
            .expect_err("sync failure");
        clear_sync_hook();
        assert!(matches!(error, StorageError::Io(_)));
        assert!(
            dir.0.join(JOURNAL_FILE).is_file(),
            "journal was retired after a failed recovery sync"
        );

        let adapter = open_adapter(&dir).await;
        assert!(
            adapter
                .get_record(COLLECTION, "000000000002")
                .await
                .expect("get")
                .is_none()
        );
        assert!(!dir.0.join(JOURNAL_FILE).exists());
    }

    #[tokio::test]
    async fn archive_round_trips_records_only() {
        let dir = TestDir::new("archive-src");
        let adapter = open_adapter(&dir).await;
        for seq in 1..=3 {
            adapter
                .create_record(
                    COLLECTION,
                    &format!("{seq:012}"),
                    &json!({"$type": "dev.keytog.entry", "seq": seq}),
                )
                .await
                .expect("create");
        }
        let limits = LocalRecordArchiveLimits::new(1_000_000, 10, 16, 1000).expect("limits");
        let archive = adapter.export_records(&limits).await.expect("export");

        let dir2 = TestDir::new("archive-dst");
        let adapter2 = open_adapter(&dir2).await;
        adapter2
            .import_records(&archive, &limits)
            .await
            .expect("import");
        for seq in 1..=3 {
            assert_eq!(
                adapter2
                    .get_record(COLLECTION, &format!("{seq:012}"))
                    .await
                    .expect("get")
                    .expect("present")
                    .value,
                json!({"$type": "dev.keytog.entry", "seq": seq})
            );
        }
        assert!(adapter2.import_records(&archive, &limits).await.is_err());
    }

    #[tokio::test]
    async fn archive_rejects_tampering_and_limits() {
        let dir = TestDir::new("archive-bad");
        let adapter = open_adapter(&dir).await;
        adapter
            .create_record(COLLECTION, "000000000001", &json!({"seq": 1}))
            .await
            .expect("create");
        let limits = LocalRecordArchiveLimits::new(1_000_000, 10, 16, 1000).expect("limits");
        let mut archive = adapter.export_records(&limits).await.expect("export");
        let last = archive.bytes.len() - 1;
        archive.bytes[last] ^= 1;
        let dir2 = TestDir::new("archive-bad-dst");
        let adapter2 = open_adapter(&dir2).await;
        assert!(adapter2.import_records(&archive, &limits).await.is_err());

        let tight = LocalRecordArchiveLimits::new(16, 10, 16, 1000).expect("limits");
        let archive = adapter.export_records(&limits).await.expect("export");
        assert!(matches!(
            adapter2.import_records(&archive, &tight).await,
            Err(StorageError::ResourceLimit)
        ));
    }

    #[tokio::test]
    async fn concurrent_puts_honor_swap_cid() {
        let dir = TestDir::new("swap");
        let adapter = Arc::new(open_adapter(&dir).await);
        let first = adapter
            .create_record(COLLECTION, "000000000001", &json!({"seq": 1}))
            .await
            .expect("create");
        let a = Arc::clone(&adapter);
        let b = Arc::clone(&adapter);
        let cid_a = first.cid.clone();
        let cid_b = first.cid.clone();
        let (result_a, result_b) = tokio::join!(
            async move {
                a.put_record(COLLECTION, "000000000001", &json!({"seq": 2}), Some(&cid_a))
                    .await
            },
            async move {
                b.put_record(COLLECTION, "000000000001", &json!({"seq": 3}), Some(&cid_b))
                    .await
            }
        );
        let successes = usize::from(result_a.is_ok()) + usize::from(result_b.is_ok());
        assert_eq!(successes, 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn files_and_directories_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TestDir::new("perms");
        let adapter = open_adapter(&dir).await;
        adapter
            .create_record(COLLECTION, "000000000001", &json!({"seq": 1}))
            .await
            .expect("create");
        let file_mode = tokio::fs::metadata(
            dir.0
                .join("records")
                .join(COLLECTION)
                .join("000000000001.json"),
        )
        .await
        .expect("metadata")
        .permissions()
        .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);
        let dir_mode = tokio::fs::metadata(dir.0.join("records"))
            .await
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_escapes_are_rejected() {
        let dir = TestDir::new("symlink");
        let adapter = open_adapter(&dir).await;
        let outside = TestDir::new("symlink-outside");
        tokio::fs::create_dir_all(&outside.0)
            .await
            .expect("outside");
        std::os::unix::fs::symlink(&outside.0, dir.0.join("records").join(COLLECTION))
            .expect("symlink");
        assert!(matches!(
            adapter.list_records(COLLECTION, None, 10).await,
            Err(StorageError::InvalidPath)
        ));
    }
}
