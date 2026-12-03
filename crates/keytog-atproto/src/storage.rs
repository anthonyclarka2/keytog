//! The `StorageAdapter` seam and in-memory adapter.
//!
//! Adapters return each page in ascending record-key order. The caller follows
//! cursors and enforces its own record and byte limits. Missing records return
//! `Ok(None)`; missing blobs return [`StorageError::NotFound`] or
//! [`StorageError::BlobNotFound`], and callers use
//! [`StorageError::is_blob_not_found`] to normalize remote not-found codes.

#[cfg(any(test, feature = "test-support"))]
use std::collections::BTreeMap;
#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use atproto_dasl::CidCore;
#[cfg(any(test, feature = "test-support"))]
use keytog_core::datamodel;
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(any(test, feature = "test-support"))]
use tokio::sync::RwLock;

pub use keytog_core::wire::BlobRef;

/// Largest page size an adapter accepts.
pub const MAX_PAGE_SIZE: u8 = 100;

/// Errors returned by a storage adapter.
///
/// Error text never contains credentials, tokens, or record plaintext.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StorageError {
    /// The requested record or blob does not exist.
    #[error("not found")]
    NotFound,
    /// A create collided with an existing record.
    #[error("record already exists")]
    AlreadyExists,
    /// A compare-and-swap write saw a different current CID.
    #[error("record conflict")]
    Conflict,
    /// A collection, record key, DID, or AT-URI is malformed.
    #[error("invalid record path")]
    InvalidPath,
    /// A record value is not acceptable for this store.
    #[error("invalid record value")]
    InvalidRecord,
    /// A record's signed rkey does not match the path that returned it.
    #[error("record rkey does not match its path")]
    RkeyMismatch,
    /// A Castle session plan cannot be satisfied by its objects.
    #[error("Castle session cadence is unsatisfiable")]
    CadenceUnsatisfiable,
    /// Stored bytes do not hash to their recorded CID.
    #[error("content ID mismatch")]
    CidMismatch,
    /// A caller-configured size, count, or depth limit was exceeded.
    #[error("resource limit exceeded")]
    ResourceLimit,
    /// The PDS reported a non-generic MIME type for a sealed ciphertext.
    #[error("blob MIME type is not application/octet-stream")]
    MimeNotGeneric,
    /// The PDS reported a size that differs from the uploaded ciphertext.
    #[error("blob size mismatch")]
    SizeMismatch,
    /// The configuration is invalid.
    #[error("invalid configuration: {0}")]
    Config(&'static str),
    /// An XRPC request failed.
    #[error("xrpc error {status}: {code}")]
    Xrpc {
        /// HTTP status code.
        status: u16,
        /// XRPC error code.
        code: String,
        /// Sanitized error message.
        message: String,
    },
    /// A transport-level request failed.
    #[error("http transport error")]
    Http,
    /// Authentication or session refresh failed.
    #[error("authentication failed")]
    Auth,
    /// The Space host reported that the space was deleted.
    #[error("space deleted")]
    SpaceDeleted,
    /// The Space host reported that the space does not exist.
    #[error("space not found")]
    SpaceNotFound,
    /// The Space host reported that the space already exists.
    #[error("space already exists")]
    SpaceAlreadyExists,
    /// The repository host reported that the repository was taken down.
    #[error("repository takendown")]
    RepoTakendown,
    /// The repository host reported that the repository was suspended.
    #[error("repository suspended")]
    RepoSuspended,
    /// The repository host reported that the repository was deactivated.
    #[error("repository deactivated")]
    RepoDeactivated,
    /// The Space host rejected or could not produce the requested space MAC.
    #[error("invalid space MAC")]
    InvalidSpaceMac,
    /// A Space policy is absent, unsupported, or less private than required.
    #[error("unsupported space policy")]
    UnsupportedPolicy,
    /// The Space host reported that the account is not authorized for the space.
    #[error("account not authorized for space")]
    AccountNotAuthorized,
    /// The Space host refused the request as unauthorized.
    #[error("not authorized")]
    NotAuthorized,
    /// The Space host reported that a blob is not referenced in the space.
    #[error("blob not found in space")]
    BlobNotFound,
    /// A CAR archive or record index is malformed.
    #[error("malformed archive")]
    MalformedArchive,
    /// An I/O operation failed.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// A JSON operation failed.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// The ATProto data model rejected a record.
    #[error("data model error: {0}")]
    DataModel(#[from] keytog_core::datamodel::DataModelError),
    /// A CAR operation failed.
    #[error("car error: {0}")]
    Car(#[from] atproto_dasl::CarError),
    /// DRISL encoding failed.
    #[error("drisl encoding failed: {0}")]
    Encode(#[from] atproto_dasl::EncodeError),
    /// Town record verification failed.
    #[error(transparent)]
    Town(#[from] keytog_core::town::TownError),
    /// Castle verification failed.
    #[error(transparent)]
    Castle(#[from] keytog_core::castle::CastleError),
    /// Keep verification failed.
    #[error(transparent)]
    Keep(#[from] keytog_core::keep::KeepError),
    /// Castle container opening failed.
    #[error(transparent)]
    Container(#[from] keytog_core::container::ContainerError),
    /// A backup inventory or transfer gate failed.
    #[error(transparent)]
    Backup(#[from] keytog_core::backup::BackupError),
    /// A required freshness checkpoint is missing or a gap is unchecked.
    #[error("rollback is not checked against a local checkpoint")]
    RollbackUnchecked,
    /// A stored format version is unsupported.
    #[error("unsupported format version")]
    FormatVersionMismatch,
    /// A decrypted sample did not match the independently captured digest.
    #[error("restore sample digest mismatch")]
    SampleMismatch,
    /// A CAR or STAR commit signature failed verification.
    #[error("repository commit verification failed")]
    CommitVerification,
    /// Space STAR, LtHash, HPKE-MAC, or RFC 9421 verification failed.
    #[error(transparent)]
    Star(#[from] keytog_core::star::StarError),
    /// A publication outbox state-machine transition failed.
    #[error(transparent)]
    Publication(#[from] keytog_core::publication::PublicationError),
}

impl StorageError {
    /// Returns whether this error means the requested blob is absent.
    ///
    /// Adapters normalize their own missing-blob responses where they can, but
    /// transfer callers also accept the documented XRPC not-found codes so an
    /// upload can proceed when a remote store reports the blob as missing.
    #[must_use]
    pub fn is_blob_not_found(&self) -> bool {
        match self {
            Self::NotFound | Self::BlobNotFound => true,
            Self::Xrpc { code, .. } => {
                matches!(code.as_str(), "BlobNotFound" | "RepoNotFound" | "NotFound")
            }
            _ => false,
        }
    }
}

/// A record returned by an adapter.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StoredRecord {
    /// AT-URI of the record.
    pub uri: String,
    /// Record CID reported by the store.
    pub cid: String,
    /// Record value.
    pub value: Value,
}

/// A record written by an adapter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordRef {
    /// AT-URI of the record.
    pub uri: String,
    /// CID of the written record.
    pub cid: String,
}

/// An opaque store revision used for optimistic batch commits.
///
/// The value is adapter-specific: a repository commit CID for a PDS, or a
/// monotonic counter for a local/in-memory store. Callers treat it as a token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreRevision(String);

impl StoreRevision {
    /// Wraps an adapter-supplied revision string.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Returns the revision string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One page of records in ascending record-key order.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RecordPage {
    /// Records in ascending rkey order.
    pub records: Vec<StoredRecord>,
    /// Cursor for the next page, if any.
    pub cursor: Option<String>,
}

/// A closed set of atomic write operations.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum RecordWrite {
    /// Create a record that must not already exist.
    Create {
        /// Collection NSID.
        collection: String,
        /// Record key.
        rkey: String,
        /// Record value.
        value: Value,
    },
    /// Replace an existing record.
    Put {
        /// Collection NSID.
        collection: String,
        /// Record key.
        rkey: String,
        /// Record value.
        value: Value,
    },
    /// Delete an existing record.
    Delete {
        /// Collection NSID.
        collection: String,
        /// Record key.
        rkey: String,
    },
}

impl RecordWrite {
    /// Returns the collection this write targets.
    #[must_use]
    pub fn collection(&self) -> &str {
        match self {
            Self::Create { collection, .. }
            | Self::Put { collection, .. }
            | Self::Delete { collection, .. } => collection,
        }
    }

    /// Returns the record key this write targets.
    #[must_use]
    pub fn rkey(&self) -> &str {
        match self {
            Self::Create { rkey, .. } | Self::Put { rkey, .. } | Self::Delete { rkey, .. } => rkey,
        }
    }
}

/// Where an adapter stores zone records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    /// A local replica directory.
    Local,
    /// A public ATProto repository.
    Public,
    /// An access-controlled ATProto Space.
    Space,
}

impl Placement {
    /// Returns whether two placements use the same transfer route family.
    ///
    /// Local and public adapters share the public `at://repo/collection/rkey`
    /// route. Space uses its own qualified route and is not interchangeable
    /// with either without an explicit Space transfer path.
    #[must_use]
    pub const fn transfer_compatible(self, other: Self) -> bool {
        match (self, other) {
            (Self::Space, Self::Space) => true,
            (Self::Space, _) | (_, Self::Space) => false,
            (Self::Local | Self::Public, Self::Local | Self::Public) => true,
        }
    }
}

/// A validated record path builder/parser for one storage placement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordRoute {
    /// `at://{repository_did}/{collection}/{rkey}`.
    Public {
        /// Repository DID that owns the record.
        repository_did: String,
    },
    /// `at:space/{space_did}/{space_type}/{skey}/{repository_did}/{collection}/{rkey}`.
    Space {
        /// Space DID.
        space_did: String,
        /// Space record type, such as `dev.keytog.castleSpace`.
        space_type: String,
        /// Space record key.
        skey: String,
        /// Repository DID that owns the record inside the Space.
        repository_did: String,
    },
}

impl RecordRoute {
    /// Builds a public repository route.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] for a malformed repository DID.
    pub fn public(repository_did: &str) -> Result<Self, StorageError> {
        validate_repository_did(repository_did)?;
        Ok(Self::Public {
            repository_did: repository_did.to_string(),
        })
    }

    /// Builds a Space-qualified route.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] for a malformed Space DID, type,
    /// key, or repository DID.
    pub fn space(
        space_did: &str,
        space_type: &str,
        skey: &str,
        repository_did: &str,
    ) -> Result<Self, StorageError> {
        validate_repository_did(space_did)?;
        validate_collection(space_type)?;
        validate_rkey(skey)?;
        validate_repository_did(repository_did)?;
        Ok(Self::Space {
            space_did: space_did.to_string(),
            space_type: space_type.to_string(),
            skey: skey.to_string(),
            repository_did: repository_did.to_string(),
        })
    }

    /// Returns the route's record-owning repository DID.
    #[must_use]
    pub fn repository_did(&self) -> &str {
        match self {
            Self::Public { repository_did } | Self::Space { repository_did, .. } => repository_did,
        }
    }

    /// Returns the route's placement.
    #[must_use]
    pub const fn placement(&self) -> Placement {
        match self {
            Self::Public { .. } => Placement::Public,
            Self::Space { .. } => Placement::Space,
        }
    }

    /// Returns whether this is a Space-qualified route.
    #[must_use]
    pub const fn is_space(&self) -> bool {
        matches!(self, Self::Space { .. })
    }

    /// Builds one record URI through this route.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] for a malformed collection or
    /// record key.
    pub fn record_uri(&self, collection: &str, rkey: &str) -> Result<String, StorageError> {
        validate_path(collection, rkey)?;
        Ok(match self {
            Self::Public { repository_did } => {
                format!("at://{repository_did}/{collection}/{rkey}")
            }
            Self::Space {
                space_did,
                space_type,
                skey,
                repository_did,
            } => format!(
                "at:space/{space_did}/{space_type}/{skey}/{repository_did}/{collection}/{rkey}"
            ),
        })
    }

    /// Parses one record URI and returns its collection and record key.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] for a malformed URI, a URI from
    /// another route, or a malformed collection/record key.
    pub fn parse_record_uri(&self, uri: &str) -> Result<(String, String), StorageError> {
        match self {
            Self::Public { repository_did } => {
                let path = uri.strip_prefix("at://").ok_or(StorageError::InvalidPath)?;
                let parts: Vec<&str> = path.split('/').collect();
                if parts.iter().any(|part| part.is_empty()) {
                    return Err(StorageError::InvalidPath);
                }
                let [repository, collection, rkey] = parts.as_slice() else {
                    return Err(StorageError::InvalidPath);
                };
                if repository != repository_did {
                    return Err(StorageError::InvalidPath);
                }
                validate_path(collection, rkey)?;
                Ok((collection.to_string(), rkey.to_string()))
            }
            Self::Space {
                space_did,
                space_type,
                skey,
                repository_did,
            } => {
                let path = uri
                    .strip_prefix("at:space/")
                    .ok_or(StorageError::InvalidPath)?;
                let parts: Vec<&str> = path.split('/').collect();
                if parts.iter().any(|part| part.is_empty()) {
                    return Err(StorageError::InvalidPath);
                }
                let [did, record_type, space_key, repository, collection, rkey] = parts.as_slice()
                else {
                    return Err(StorageError::InvalidPath);
                };
                if *did != space_did.as_str()
                    || *record_type != space_type.as_str()
                    || *space_key != skey.as_str()
                    || *repository != repository_did.as_str()
                {
                    return Err(StorageError::InvalidPath);
                }
                validate_path(collection, rkey)?;
                Ok((collection.to_string(), rkey.to_string()))
            }
        }
    }
}

/// Validates a vault identifier before using it as an adapter binding.
///
/// # Errors
///
/// Returns [`StorageError::InvalidPath`] for an empty, oversized, or
/// path/control-character-bearing identifier.
pub fn validate_vault_id(vault_id: &str) -> Result<(), StorageError> {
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

/// Persistence interface for records and blobs.
///
/// Implementations must make [`StorageAdapter::apply_writes`] atomic and must
/// return each [`RecordPage`] ordered by record key. `limit` is `1..=100`.
#[async_trait]
pub trait StorageAdapter: Send + Sync {
    /// Returns the repository DID this adapter writes, when it knows one.
    ///
    /// Keep bootstrap requires a bound DID so a signed genesis cannot be
    /// provisioned into a different repository. Backup, restore, and sync
    /// require an explicit value; adapters that cannot bind one leave this as
    /// `None` and are rejected before a transfer starts.
    fn repository_did(&self) -> Option<&str> {
        None
    }

    /// Returns the vault ID this adapter is bound to, when it knows one.
    ///
    /// Backup, restore, and sync must compare this against the pinned vault ID
    /// before any read or write. A value reported by a remote store is not
    /// trusted as a binding; adapters that cannot bind one leave this as `None`
    /// and are rejected before a transfer starts.
    fn vault_id(&self) -> Option<&str> {
        None
    }

    /// Returns the adapter's storage placement.
    ///
    /// The default is public; local and Space adapters override it.
    fn placement(&self) -> Placement {
        Placement::Public
    }

    /// Returns this adapter's validated record route.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] when the adapter has no bound
    /// repository identity.
    fn record_route(&self) -> Result<RecordRoute, StorageError> {
        let repository_did = self.repository_did().ok_or(StorageError::Config(
            "adapter repository identity is missing",
        ))?;
        RecordRoute::public(repository_did)
    }

    /// Builds one record URI through this adapter's route.
    ///
    /// # Errors
    ///
    /// Returns the route or path errors.
    fn record_uri(&self, collection: &str, rkey: &str) -> Result<String, StorageError> {
        self.record_route()?.record_uri(collection, rkey)
    }

    /// Parses one record URI through this adapter's route.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] when the URI is malformed or does
    /// not belong to this adapter's route.
    fn parse_record_uri(&self, uri: &str) -> Result<(String, String), StorageError> {
        self.record_route()?.parse_record_uri(uri)
    }

    /// Reads one record. Missing records return `Ok(None)`.
    async fn get_record(
        &self,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<StoredRecord>, StorageError>;

    /// Lists one page of records in ascending record-key order.
    async fn list_records(
        &self,
        collection: &str,
        cursor: Option<&str>,
        limit: u8,
    ) -> Result<RecordPage, StorageError>;

    /// Creates a record. An existing record returns [`StorageError::AlreadyExists`].
    async fn create_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &Value,
    ) -> Result<RecordRef, StorageError>;

    /// Replaces an existing record, optionally checking the current CID.
    async fn put_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &Value,
        swap_cid: Option<&str>,
    ) -> Result<RecordRef, StorageError>;

    /// Deletes an existing record.
    async fn delete_record(&self, collection: &str, rkey: &str) -> Result<(), StorageError>;

    /// Uploads bytes and returns the store-reported blob reference.
    async fn upload_blob(&self, bytes: &[u8], content_type: &str) -> Result<BlobRef, StorageError>;

    /// Reads blob bytes by CID.
    async fn get_blob(&self, cid: &str) -> Result<Vec<u8>, StorageError>;

    /// Applies a batch of creates, updates, and deletes atomically.
    async fn apply_writes(&self, writes: &[RecordWrite]) -> Result<(), StorageError>;

    /// Returns an opaque revision for the current repository state.
    ///
    /// Adapters with a revision API return `Some`. A revision alone does not
    /// establish support for atomic conditional batches.
    async fn repo_revision(&self) -> Result<Option<StoreRevision>, StorageError> {
        Ok(None)
    }

    /// Maximum record writes accepted in one atomic batch, when bounded.
    ///
    /// `None` means the adapter has no adapter-specific write-count bound.
    /// Transfer code chunks larger write sets so each publish remains within
    /// this bound and the caller's [`keytog_core::backup::BackupLimits`] caps.
    fn max_batch_writes(&self) -> Option<usize> {
        None
    }

    /// Maximum serialized bytes accepted in one atomic batch, when bounded.
    ///
    /// `None` means the adapter has no adapter-specific byte bound.
    fn max_batch_bytes(&self) -> Option<usize> {
        None
    }

    /// Whether [`Self::apply_writes_at`] checks the revision and applies the
    /// records as one atomic operation.
    ///
    /// A separate revision check followed by an unconditional write does not
    /// qualify. Implementations opting in must advance the revision on record
    /// changes and leave it unchanged when staging content-addressed blobs.
    fn supports_atomic_conditional_batch(&self) -> bool {
        false
    }

    /// Applies a batch guarded by `expected`.
    ///
    /// The check and write are atomic when
    /// [`Self::supports_atomic_conditional_batch`] returns true.
    ///
    /// Returns [`StorageError::Conflict`] when another writer advanced the
    /// store first. The default implementation rejects any non-`None`
    /// expectation instead of silently applying a stale batch.
    async fn apply_writes_at(
        &self,
        expected: Option<&StoreRevision>,
        writes: &[RecordWrite],
    ) -> Result<(), StorageError> {
        if expected.is_some() {
            return Err(StorageError::Config(
                "adapter does not support compare-and-swap batches",
            ));
        }
        self.apply_writes(writes).await
    }
}

/// An in-memory adapter for tests and pure integration paths.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug)]
pub struct MemoryAdapter {
    repository_did: String,
    vault_id: Option<String>,
    placement: Placement,
    route: RecordRoute,
    records: RwLock<BTreeMap<(String, String), (String, Value)>>,
    blobs: RwLock<BTreeMap<String, Vec<u8>>>,
    revision: AtomicU64,
}

#[cfg(any(test, feature = "test-support"))]
impl MemoryAdapter {
    /// Creates an empty adapter bound to `repository_did`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] for a malformed DID.
    pub fn new(repository_did: &str) -> Result<Self, StorageError> {
        validate_repository_did(repository_did)?;
        Ok(Self {
            repository_did: repository_did.to_string(),
            vault_id: None,
            placement: Placement::Public,
            route: RecordRoute::public(repository_did)?,
            records: RwLock::new(BTreeMap::new()),
            blobs: RwLock::new(BTreeMap::new()),
            revision: AtomicU64::new(0),
        })
    }

    /// Binds a vault ID for transfer identity checks.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] for a malformed vault ID.
    pub fn with_vault_id(mut self, vault_id: &str) -> Result<Self, StorageError> {
        validate_vault_id(vault_id)?;
        self.vault_id = Some(vault_id.to_string());
        Ok(self)
    }

    /// Uses a Space-qualified record route.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] for malformed Space route fields.
    pub fn with_space_route(
        mut self,
        space_did: &str,
        space_type: &str,
        skey: &str,
    ) -> Result<Self, StorageError> {
        self.route = RecordRoute::space(space_did, space_type, skey, &self.repository_did)?;
        self.placement = Placement::Space;
        Ok(self)
    }

    /// Returns the repository DID this adapter writes AT-URIs for.
    #[must_use]
    pub fn repository_did(&self) -> &str {
        &self.repository_did
    }

    fn uri(&self, collection: &str, rkey: &str) -> Result<String, StorageError> {
        self.route.record_uri(collection, rkey)
    }
}

#[cfg(any(test, feature = "test-support"))]
#[async_trait]
impl StorageAdapter for MemoryAdapter {
    fn repository_did(&self) -> Option<&str> {
        Some(&self.repository_did)
    }

    fn vault_id(&self) -> Option<&str> {
        self.vault_id.as_deref()
    }

    fn placement(&self) -> Placement {
        self.placement
    }

    fn record_route(&self) -> Result<RecordRoute, StorageError> {
        Ok(self.route.clone())
    }

    async fn get_record(
        &self,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<StoredRecord>, StorageError> {
        validate_path(collection, rkey)?;
        let uri = self.uri(collection, rkey)?;
        let records = self.records.read().await;
        Ok(records
            .get(&(collection.to_string(), rkey.to_string()))
            .map(|(cid, value)| StoredRecord {
                uri: uri.clone(),
                cid: cid.clone(),
                value: value.clone(),
            }))
    }

    async fn list_records(
        &self,
        collection: &str,
        cursor: Option<&str>,
        limit: u8,
    ) -> Result<RecordPage, StorageError> {
        validate_collection(collection)?;
        validate_limit(limit)?;
        let cursor = match cursor {
            Some(cursor) => {
                validate_rkey(cursor)?;
                Some(cursor.to_string())
            }
            None => None,
        };
        let records = self.records.read().await;
        let mut page = Vec::with_capacity(usize::from(limit));
        let mut next = None;
        for ((stored_collection, rkey), (cid, value)) in &*records {
            if stored_collection != collection {
                continue;
            }
            if cursor.as_ref().is_some_and(|cursor| rkey <= cursor) {
                continue;
            }
            if page.len() == usize::from(limit) {
                next = page.last().map(|record: &StoredRecord| {
                    record
                        .uri
                        .rsplit('/')
                        .next()
                        .unwrap_or_default()
                        .to_string()
                });
                break;
            }
            page.push(StoredRecord {
                uri: self.uri(collection, rkey)?,
                cid: cid.clone(),
                value: value.clone(),
            });
        }
        Ok(RecordPage {
            records: page,
            cursor: next,
        })
    }

    async fn create_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &Value,
    ) -> Result<RecordRef, StorageError> {
        validate_path(collection, rkey)?;
        let cid = datamodel::record_cid(value)?.to_string();
        let mut records = self.records.write().await;
        let key = (collection.to_string(), rkey.to_string());
        if records.contains_key(&key) {
            return Err(StorageError::AlreadyExists);
        }
        records.insert(key, (cid.clone(), value.clone()));
        self.revision.fetch_add(1, Ordering::SeqCst);
        Ok(RecordRef {
            uri: self.uri(collection, rkey)?,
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
        validate_path(collection, rkey)?;
        let cid = datamodel::record_cid(value)?.to_string();
        let mut records = self.records.write().await;
        let key = (collection.to_string(), rkey.to_string());
        let Some((current, _)) = records.get(&key) else {
            return Err(StorageError::NotFound);
        };
        if swap_cid.is_some_and(|expected| expected != current) {
            return Err(StorageError::Conflict);
        }
        records.insert(key, (cid.clone(), value.clone()));
        self.revision.fetch_add(1, Ordering::SeqCst);
        Ok(RecordRef {
            uri: self.uri(collection, rkey)?,
            cid,
        })
    }

    async fn delete_record(&self, collection: &str, rkey: &str) -> Result<(), StorageError> {
        validate_path(collection, rkey)?;
        let mut records = self.records.write().await;
        records
            .remove(&(collection.to_string(), rkey.to_string()))
            .map(|_| ())
            .ok_or(StorageError::NotFound)?;
        self.revision.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn upload_blob(&self, bytes: &[u8], content_type: &str) -> Result<BlobRef, StorageError> {
        validate_mime_type(content_type)?;
        let cid = atproto_dasl::compute_raw_cid(bytes).to_string();
        self.blobs.write().await.insert(cid.clone(), bytes.to_vec());
        Ok(BlobRef {
            cid,
            mime_type: content_type.to_string(),
            size: bytes.len() as u64,
        })
    }

    async fn get_blob(&self, cid: &str) -> Result<Vec<u8>, StorageError> {
        parse_raw_cid(cid)?;
        self.blobs
            .read()
            .await
            .get(cid)
            .cloned()
            .ok_or(StorageError::NotFound)
    }

    fn supports_atomic_conditional_batch(&self) -> bool {
        true
    }

    async fn repo_revision(&self) -> Result<Option<StoreRevision>, StorageError> {
        Ok(Some(StoreRevision::new(
            self.revision.load(Ordering::SeqCst).to_string(),
        )))
    }

    async fn apply_writes(&self, writes: &[RecordWrite]) -> Result<(), StorageError> {
        let mut committed = self.records.write().await;
        apply_writes_to(&mut committed, writes)?;
        self.revision.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn apply_writes_at(
        &self,
        expected: Option<&StoreRevision>,
        writes: &[RecordWrite],
    ) -> Result<(), StorageError> {
        let expected = expected.ok_or(StorageError::Config("batch revision is required"))?;
        let mut committed = self.records.write().await;
        let current = self.revision.load(Ordering::SeqCst).to_string();
        if expected.as_str() != current {
            return Err(StorageError::Conflict);
        }
        apply_writes_to(&mut committed, writes)?;
        self.revision.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

impl From<keytog_core::wire::WireError> for StorageError {
    fn from(_: keytog_core::wire::WireError) -> Self {
        Self::InvalidRecord
    }
}

#[cfg(any(test, feature = "test-support"))]
fn apply_writes_to(
    records: &mut BTreeMap<(String, String), (String, Value)>,
    writes: &[RecordWrite],
) -> Result<(), StorageError> {
    for write in writes {
        validate_path(write.collection(), write.rkey())?;
    }
    // Validate and mutate the snapshot before replacing the committed map, so
    // a failed batch leaves no partial state.
    let mut next = records.clone();
    for write in writes {
        let key = (write.collection().to_string(), write.rkey().to_string());
        match write {
            RecordWrite::Create { value, .. } => {
                if next.contains_key(&key) {
                    return Err(StorageError::AlreadyExists);
                }
                next.insert(
                    key,
                    (datamodel::record_cid(value)?.to_string(), value.clone()),
                );
            }
            RecordWrite::Put { value, .. } => {
                if !next.contains_key(&key) {
                    return Err(StorageError::NotFound);
                }
                next.insert(
                    key,
                    (datamodel::record_cid(value)?.to_string(), value.clone()),
                );
            }
            RecordWrite::Delete { .. } => {
                if next.remove(&key).is_none() {
                    return Err(StorageError::NotFound);
                }
            }
        }
    }
    *records = next;
    Ok(())
}

/// Validates an ATProto NSID collection name.
///
/// The final name segment starts with an ASCII letter and contains only ASCII
/// letters and digits. Earlier authority segments are DNS labels.
///
/// # Errors
///
/// Returns [`StorageError::InvalidPath`] for a malformed NSID.
pub fn validate_collection(collection: &str) -> Result<(), StorageError> {
    if collection.is_empty() || collection.len() > 317 || collection.contains('/') {
        return Err(StorageError::InvalidPath);
    }
    let mut segments = collection.split('.').peekable();
    let mut count = 0;
    while let Some(segment) = segments.next() {
        count += 1;
        if segments.peek().is_none() {
            let mut bytes = segment.bytes();
            if !bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
                || !bytes.all(|byte| byte.is_ascii_alphanumeric())
            {
                return Err(StorageError::InvalidPath);
            }
        } else if segment.is_empty()
            || segment.len() > 63
            || !segment
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_alphabetic())
            || !segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || segment.ends_with('-')
        {
            return Err(StorageError::InvalidPath);
        }
    }
    if count < 3 {
        return Err(StorageError::InvalidPath);
    }
    Ok(())
}

/// Validates an ATProto record key.
///
/// Record keys are 1–512 ASCII bytes from `[A-Za-z0-9._~:-]` and are not `.`
/// or `..`.
///
/// # Errors
///
/// Returns [`StorageError::InvalidPath`] for a malformed record key.
pub fn validate_rkey(rkey: &str) -> Result<(), StorageError> {
    if rkey.is_empty()
        || rkey.len() > 512
        || rkey == "."
        || rkey == ".."
        || !rkey.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'~' | b':' | b'-')
        })
    {
        return Err(StorageError::InvalidPath);
    }
    Ok(())
}

/// Validates a repository DID for path construction.
///
/// # Errors
///
/// Returns [`StorageError::InvalidPath`] for a malformed DID.
pub fn validate_repository_did(did: &str) -> Result<(), StorageError> {
    let Some(rest) = did.strip_prefix("did:") else {
        return Err(StorageError::InvalidPath);
    };
    let Some((method, identifier)) = rest.split_once(':') else {
        return Err(StorageError::InvalidPath);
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
        return Err(StorageError::InvalidPath);
    }
    Ok(())
}

/// Validates an `at://` URI and returns its collection and record key.
///
/// # Errors
///
/// Returns [`StorageError::InvalidPath`] when the URI is malformed, belongs to
/// another repository, or has too many path segments.
pub fn parse_at_uri(uri: &str, repository_did: &str) -> Result<(String, String), StorageError> {
    RecordRoute::public(repository_did)?.parse_record_uri(uri)
}

/// Validates a collection and record key before path construction.
///
/// # Errors
///
/// Returns [`StorageError::InvalidPath`] for either malformed component.
pub fn validate_path(collection: &str, rkey: &str) -> Result<(), StorageError> {
    validate_collection(collection)?;
    validate_rkey(rkey)
}

/// Validates a page size.
///
/// # Errors
///
/// Returns [`StorageError::Config`] outside `1..=100`.
pub fn validate_limit(limit: u8) -> Result<(), StorageError> {
    if limit == 0 || limit > MAX_PAGE_SIZE {
        return Err(StorageError::Config("page size must be 1..=100"));
    }
    Ok(())
}

/// Parses a CID and requires CIDv1 with the DRISL codec and SHA-256.
///
/// # Errors
///
/// Returns [`StorageError::InvalidRecord`] for a malformed or unsupported CID.
pub fn parse_cid(cid: &str) -> Result<CidCore, StorageError> {
    let parsed: CidCore = cid.parse().map_err(|_| StorageError::InvalidRecord)?;
    let bytes = parsed.to_bytes();
    match bytes.as_slice() {
        [0x01, 0x71, 0x12, 0x20, ..] if bytes.len() == 36 => Ok(parsed),
        _ => Err(StorageError::InvalidRecord),
    }
}

/// Parses a raw-codec CID used for blob references.
///
/// # Errors
///
/// Returns [`StorageError::InvalidRecord`] for a malformed or non-raw CID.
pub fn parse_raw_cid(cid: &str) -> Result<CidCore, StorageError> {
    let parsed: CidCore = cid.parse().map_err(|_| StorageError::InvalidRecord)?;
    let bytes = parsed.to_bytes();
    match bytes.as_slice() {
        [0x01, 0x55, 0x12, 0x20, ..] if bytes.len() == 36 => Ok(parsed),
        _ => Err(StorageError::InvalidRecord),
    }
}

/// Validates a MIME type for a blob reference.
///
/// # Errors
///
/// Returns [`StorageError::InvalidRecord`] for an empty, oversized, or
/// control-character-bearing MIME type.
pub fn validate_mime_type(mime_type: &str) -> Result<(), StorageError> {
    if mime_type.is_empty()
        || mime_type.len() > 255
        || mime_type
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return Err(StorageError::InvalidRecord);
    }
    Ok(())
}

/// Returns the depth of a JSON value, counting the root as depth 1.
#[must_use]
pub fn json_depth(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.iter().map(json_depth).max().unwrap_or(0),
        Value::Object(object) => 1 + object.values().map(json_depth).max().unwrap_or(0),
        _ => 1,
    }
}

/// Counts every node in a JSON value, including the root.
#[must_use]
pub fn json_nodes(value: &Value) -> usize {
    1 + match value {
        Value::Array(items) => items.iter().map(json_nodes).sum::<usize>(),
        Value::Object(object) => object.values().map(json_nodes).sum::<usize>(),
        _ => 0,
    }
}

/// Checks a value against record depth and node limits.
///
/// # Errors
///
/// Returns [`StorageError::ResourceLimit`] when either limit is exceeded.
pub fn check_record_limits(
    value: &Value,
    max_depth: usize,
    max_nodes: usize,
) -> Result<(), StorageError> {
    if json_depth(value) > max_depth || json_nodes(value) > max_nodes {
        return Err(StorageError::ResourceLimit);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Arc;

    const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";
    const COLLECTION: &str = "dev.keytog.entry";

    #[test]
    fn collection_and_rkey_validation() {
        assert!(validate_collection("dev.keytog.entry").is_ok());
        assert!(validate_collection("com.example.thing").is_ok());
        for bad in [
            "",
            "dev.keytog",
            "dev..entry",
            "dev.keytog.entry/x",
            "dev.keytog.ent-ry",
            "1dev.keytog.entry",
            "dev.keytog.entry\n",
        ] {
            assert!(
                validate_collection(bad).is_err(),
                "accepted collection {bad:?}"
            );
        }

        assert!(validate_rkey("000000000042").is_ok());
        assert!(validate_rkey("self").is_ok());
        for bad in ["", ".", "..", "a/b", "a\\b", "a b", "a\n"] {
            assert!(validate_rkey(bad).is_err(), "accepted rkey {bad:?}");
        }
    }

    #[test]
    fn at_uri_must_match_the_repository() {
        assert_eq!(
            parse_at_uri(
                "at://did:plc:abcdefghijklmnopqrstuvwx/dev.keytog.entry/000000000001",
                REPOSITORY
            )
            .expect("valid uri"),
            (COLLECTION.to_string(), "000000000001".to_string())
        );
        assert!(
            parse_at_uri(
                "at://did:plc:otherrepository00000000/dev.keytog.entry/000000000001",
                REPOSITORY
            )
            .is_err()
        );
        assert!(parse_at_uri("at://x/dev.keytog.entry", REPOSITORY).is_err());
    }

    #[test]
    fn blob_ref_round_trips_the_atproto_shape() {
        let reference = BlobRef {
            cid: atproto_dasl::compute_raw_cid(b"blob").to_string(),
            mime_type: "application/octet-stream".to_string(),
            size: 4,
        };
        let value = reference.to_value();
        assert_eq!(value["$type"], "blob");
        assert_eq!(value["ref"]["$link"], reference.cid);
        assert_eq!(BlobRef::from_value(&value).expect("parse"), reference);

        let mut bad = value;
        bad["size"] = json!(5);
        assert!(BlobRef::from_value(&bad).is_ok());
        bad["ref"] = json!({});
        assert!(BlobRef::from_value(&bad).is_err());
    }

    #[tokio::test]
    async fn memory_adapter_round_trips_blobs_by_raw_cid() {
        let adapter = MemoryAdapter::new(REPOSITORY).expect("memory");
        let blob = adapter
            .upload_blob(b"ciphertext", "application/octet-stream")
            .await
            .expect("upload");
        assert_eq!(
            adapter.get_blob(&blob.cid).await.expect("get"),
            b"ciphertext"
        );
    }

    #[tokio::test]
    async fn concurrent_batches_do_not_lose_commits() {
        const BATCHES: u32 = 32;
        let adapter = Arc::new(MemoryAdapter::new(REPOSITORY).expect("memory"));
        let mut tasks = Vec::with_capacity(BATCHES as usize);
        for index in 0..BATCHES {
            let adapter = Arc::clone(&adapter);
            tasks.push(tokio::spawn(async move {
                adapter
                    .apply_writes(&[RecordWrite::Create {
                        collection: COLLECTION.to_string(),
                        rkey: format!("{index:012}"),
                        value: json!({"$type": COLLECTION, "index": index}),
                    }])
                    .await
                    .expect("batch");
            }));
        }
        for task in tasks {
            task.await.expect("task");
        }
        for index in 0..BATCHES {
            assert!(
                adapter
                    .get_record(COLLECTION, &format!("{index:012}"))
                    .await
                    .expect("get")
                    .is_some(),
                "batch {index} was lost"
            );
        }
    }

    #[tokio::test]
    async fn stale_revisions_are_rejected() {
        let adapter = MemoryAdapter::new(REPOSITORY).expect("memory");
        let revision = adapter
            .repo_revision()
            .await
            .expect("revision")
            .expect("supported");
        adapter
            .create_record(COLLECTION, "first", &json!({"$type": COLLECTION}))
            .await
            .expect("first");

        let stale = adapter
            .apply_writes_at(
                Some(&revision),
                &[RecordWrite::Create {
                    collection: COLLECTION.to_string(),
                    rkey: "stale".to_string(),
                    value: json!({"$type": COLLECTION}),
                }],
            )
            .await;
        assert!(matches!(stale, Err(StorageError::Conflict)));
        assert!(
            adapter
                .get_record(COLLECTION, "stale")
                .await
                .expect("get")
                .is_none()
        );

        let current = adapter
            .repo_revision()
            .await
            .expect("revision")
            .expect("supported");
        adapter
            .apply_writes_at(
                Some(&current),
                &[RecordWrite::Create {
                    collection: COLLECTION.to_string(),
                    rkey: "committed".to_string(),
                    value: json!({"$type": COLLECTION}),
                }],
            )
            .await
            .expect("fresh revision commits");
    }

    #[tokio::test]
    async fn failed_batches_leave_no_partial_state() {
        let adapter = MemoryAdapter::new(REPOSITORY).expect("memory");
        adapter
            .create_record(COLLECTION, "existing", &json!({"$type": COLLECTION}))
            .await
            .expect("existing");
        let result = adapter
            .apply_writes(&[
                RecordWrite::Create {
                    collection: COLLECTION.to_string(),
                    rkey: "new".to_string(),
                    value: json!({"$type": COLLECTION}),
                },
                RecordWrite::Create {
                    collection: COLLECTION.to_string(),
                    rkey: "existing".to_string(),
                    value: json!({"$type": COLLECTION}),
                },
            ])
            .await;
        assert!(matches!(result, Err(StorageError::AlreadyExists)));
        assert!(
            adapter
                .get_record(COLLECTION, "new")
                .await
                .expect("get")
                .is_none()
        );
    }

    #[test]
    fn unbounded_adapters_report_no_batch_caps() {
        let adapter = MemoryAdapter::new(REPOSITORY).expect("memory");
        assert_eq!(adapter.max_batch_writes(), None);
        assert_eq!(adapter.max_batch_bytes(), None);
    }

    #[test]
    fn blob_not_found_codes_are_normalized() {
        for error in [
            StorageError::NotFound,
            StorageError::BlobNotFound,
            StorageError::Xrpc {
                status: 404,
                code: "BlobNotFound".to_string(),
                message: String::new(),
            },
            StorageError::Xrpc {
                status: 404,
                code: "RepoNotFound".to_string(),
                message: String::new(),
            },
        ] {
            assert!(error.is_blob_not_found(), "{error:?}");
        }
        assert!(
            !StorageError::Xrpc {
                status: 500,
                code: "InternalServerError".to_string(),
                message: String::new(),
            }
            .is_blob_not_found()
        );
    }

    #[test]
    fn record_routes_round_trip_and_reject_foreign_paths() {
        let public = RecordRoute::public(REPOSITORY).expect("public route");
        let public_uri = public.record_uri(COLLECTION, "self").expect("public uri");
        assert_eq!(public_uri, format!("at://{REPOSITORY}/{COLLECTION}/self"));
        assert_eq!(
            public.parse_record_uri(&public_uri).expect("public parse"),
            (COLLECTION.to_string(), "self".to_string())
        );

        let space_did = "did:plc:zyxwvutsrqponmlkjihgfedcba";
        let space_type = "dev.keytog.castleSpace";
        let space =
            RecordRoute::space(space_did, space_type, "self", REPOSITORY).expect("space route");
        let space_uri = space.record_uri(COLLECTION, "self").expect("space uri");
        assert_eq!(
            space_uri,
            format!("at:space/{space_did}/{space_type}/self/{REPOSITORY}/{COLLECTION}/self")
        );
        assert_eq!(
            space.parse_record_uri(&space_uri).expect("space parse"),
            (COLLECTION.to_string(), "self".to_string())
        );
        assert!(public.parse_record_uri(&space_uri).is_err());
        assert!(space.parse_record_uri(&public_uri).is_err());
        for bad in [
            format!("at:space/{space_did}/{space_type}/self/{REPOSITORY}/{COLLECTION}"),
            format!("at:space/{space_did}/{space_type}/self/{REPOSITORY}/{COLLECTION}/self/extra"),
            format!(
                "at:space/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/{space_type}/self/{REPOSITORY}/{COLLECTION}/self"
            ),
            format!("at://{space_did}/repo/{space_type}/self/{REPOSITORY}/{COLLECTION}/self"),
            format!(
                "at:space/{space_did}/dev.keytog.keepSpace/self/{REPOSITORY}/{COLLECTION}/self"
            ),
            format!("at:space/{space_did}/{space_type}/other/{REPOSITORY}/{COLLECTION}/self"),
            format!(
                "at:space/{space_did}/{space_type}/self/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/{COLLECTION}/self"
            ),
            format!("at:space/{space_did}/{space_type}/self/{REPOSITORY}/{COLLECTION}/"),
            format!("at://{space_did}/space/{space_type}/self/{REPOSITORY}/{COLLECTION}/self"),
        ] {
            assert!(
                space.parse_record_uri(&bad).is_err(),
                "accepted foreign URI {bad}"
            );
        }
    }

    #[test]
    fn record_limits_count_depth_and_nodes() {
        let value = json!({"a": [1, {"b": 2}]});
        assert_eq!(json_depth(&value), 4);
        assert_eq!(json_nodes(&value), 5);
        assert!(check_record_limits(&value, 4, 5).is_ok());
        assert!(check_record_limits(&value, 3, 5).is_err());
        assert!(check_record_limits(&value, 4, 4).is_err());
    }
}
