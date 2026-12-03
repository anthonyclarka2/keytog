//! ATProto storage adapters and record handling (Seam 2).
//!
//! Phase 2 provides the object-safe [`StorageAdapter`] seam, an in-memory
//! adapter, a local directory replica with a record-only CAR archive, a
//! fault-injecting hostile wrapper, a public PDS XRPC client, and the blocking
//! upload MIME/reseal gate.

pub mod anchor_store;
mod append_log;
pub mod backup;
pub mod beta_access_store;
pub use beta_access_store::content as beta_content;
pub mod beta_content_https;
pub mod beta_enrollment_https;
pub mod beta_enrollment_sessions;
pub mod beta_identity;
pub mod beta_restore;
pub mod castle_checkpoint;
pub mod castle_repo;
pub mod castle_session;
#[cfg(any(test, feature = "test-support"))]
pub mod chaos;
#[cfg(any(test, feature = "test-support"))]
pub mod hostile;
pub mod keep_checkpoint;
pub mod keep_repo;
pub mod keep_session;
pub mod local;
pub mod lock;
pub mod mime;
pub mod oauth;
pub mod pds;
pub mod publication_outbox;
pub mod s3;
pub mod space;
pub mod storage;
pub mod sync;
pub mod tls;
pub mod town_repo;

pub use anchor_store::{AnchorPublisher, FileAnchorPublisher};
pub use backup::{
    CastleRestoreVerify, KeepRestoreVerify, RestoreVerifyContext, TransferVerifyContext,
    backup_vault, backup_vault_with_chain, plan_backup, plan_backup_with_chain, restore_vault,
    validate_keep_head_chain, verify_backup, verify_restored_vault,
};
pub use castle_checkpoint::{
    CastleHeadStore, FileCastleHeadStore, MAX_CASTLE_HEAD_LOG_BYTES, StoredCastleHead,
};
pub use castle_repo::{
    CastleGrantAuthorizationEvaluator, CastleKeySource, CastleLoadLimits, CastleObject,
    CastleRepository, CastleState, CastleUpdate, CheckedCastleState, StoredCitem,
};
pub use castle_session::{
    CastleExistingObject, CastleRealObject, CastleSessionExecutor, SessionDelay, SessionOutcome,
    TokioSessionDelay,
};
#[cfg(any(test, feature = "test-support"))]
pub use chaos::{
    ChaosFault, ChaosPlan, ChaosReport, ChaosStep, ChaosStepReport, TestDeployment, run_chaos,
    simulate_deployment,
};
#[cfg(any(test, feature = "test-support"))]
pub use hostile::{HostileMutation, HostilePdsAdapter, RecordPath};
pub use keep_checkpoint::{
    FileKeepHeadStore, FileKeepIndexStore, KeepHeadStore, KeepIndexStore,
    MAX_KEEP_CHECKPOINT_BYTES, StoredKeepHead, StoredKeepIndex,
};
pub use keep_repo::{
    CheckedKeepState, DEFAULT_MAX_HEAD_CHAIN, KeepKeySource, KeepLoadLimits, KeepObject,
    KeepRebuild, KeepRepository, KeepState, KeepUpdate, LiveKeepObjects, MAX_KEEP_UPDATE_RECORDS,
};
pub use keep_session::{
    KeepExistingObject, KeepRealObject, KeepSessionExecutor, KeepSessionOutcome,
};
pub use keytog_core::backup::EvidenceKey;
pub use keytog_core::star::extract_atproto_kem_key;
pub use local::{
    LOCAL_RECORD_ARCHIVE_VERSION, LOCAL_RECORD_INDEX_NSID, LocalRecordArchive,
    LocalRecordArchiveFormat, LocalRecordArchiveLimits, LocalReplicaAdapter,
    REPLICA_FORMAT_VERSION, RepoArchive, RepoFormat,
};
pub use lock::FileLock;
pub use mime::{
    DEFAULT_MIME_ATTEMPTS, GENERIC_MIME, create_record_with_fixed_mime_attempts,
    create_record_with_sealed_blob, store_blob_with_mime_gate,
    store_object_with_fixed_mime_attempts,
};
pub use oauth::{
    DpopKey, DpopSession, OAUTH_SESSION_STORE_VERSION, OAuthLoginBegin, OAuthLoginConfig,
    OAuthLoginPending, OAuthSessionRecord, OAuthSessionStore, PdsAuth, SessionStatus, SessionV2,
    oauth_login_begin, oauth_login_complete, space_scope,
};
pub use pds::{PdsConfig, PdsTimeouts, PublicPdsAdapter, ResponseLimits, extract_atproto_repo_key};
pub use publication_outbox::{
    AuthorizationEvaluator, FilePublicationOutbox, MAX_PUBLICATION_OUTBOX_BYTES,
    MemoryPublicationOutbox, PublicationExecutor, PublicationOutboxStore,
};
pub use s3::{
    S3_LEASE_FORMAT_VERSION, S3_LEASE_MAX_SKEW, S3_LEASE_TTL, S3Clock, S3LeasePolicy, S3Limits,
    S3ReplicaAdapter, S3ReplicaConfig, S3Timeouts,
};
pub use space::{
    CASTLE_SPACE_TYPE, KEEP_SPACE_TYPE, SPACE_MATRIX_BRANCH_COMMIT, SPACE_MATRIX_CHECKED_DATE,
    SPACE_MATRIX_CHECKED_UNIX, SPACE_MATRIX_MAX_AGE_SECONDS, SPACE_MATRIX_TARGET_RELEASE_DATE,
    SpaceCapabilities, SpaceCommitMacHeaders, SpaceCompat, SpaceCompatStatus, SpaceConfig,
    SpaceCredential, SpaceHealth, SpaceInfo, SpaceMacContext, SpaceMember, SpacePdsAdapter,
    SpacePolicy, SpacesMigrationHealth, probe_space_capabilities, probe_space_health,
    probe_space_health_with_ca, space_compat, space_compat_for, space_compat_for_capabilities,
    space_compat_for_with_ca, space_host_supported, space_origin_unsupported_reason,
    space_unsupported_reason,
};
#[cfg(any(test, feature = "test-support"))]
pub use storage::MemoryAdapter;
pub use storage::{
    BlobRef, MAX_PAGE_SIZE, Placement, RecordPage, RecordRef, RecordRoute, RecordWrite,
    StorageAdapter, StorageError, StoreRevision, StoredRecord, check_record_limits, json_depth,
    json_nodes, parse_at_uri, parse_cid, parse_raw_cid, validate_collection, validate_limit,
    validate_mime_type, validate_path, validate_repository_did, validate_rkey, validate_vault_id,
};
pub use sync::{replicas_match, sync_replica};
pub use tls::{CA_FILE_LIMIT, CaTrust};
pub use town_repo::{TownLoadLimits, TownRepository};
