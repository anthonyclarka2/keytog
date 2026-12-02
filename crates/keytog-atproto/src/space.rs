//! ATProto Spaces storage adapter (SM-28).
//!
//! This module targets the 2026-11-12 `com.atproto.space.*` and
//! `com.atproto.memberspace.*` Lexicons. It is deliberately a Space-only
//! adapter: it never falls back to the public repository when a Space endpoint
//! is absent, incompatible, or rejects the request.
//!
//! # Zone profiles (OD-3)
//!
//! Keep uses `dev.keytog.keepSpace` with `com.atproto.personalspace.policy`.
//! Castle uses `dev.keytog.castleSpace` with `com.atproto.memberspace.policy`
//! and requires `publicRead`, `publicWrite`, `publishPolicy`, and
//! `publishMembers` to be `false`. Town stays in the public broadcast repo and
//! must not use this adapter. An unknown space type is rejected at configuration
//! time.
//!
//! # Compare-and-swap gap (OD-2)
//!
//! `com.atproto.space.{putRecord,deleteRecord,applyWrites}` do not accept
//! `swapRecord` or `swapCommit`. Per-object creates remain atomic through
//! `createRecord` and its `RecordAlreadyExists` error. Mutable Space singletons
//! (`rkey == "self"`) rely on the adapter's exclusive [`FileLock`], a pre-write
//! `getLatestCommit` check, and a post-write record CID read-back. This detects
//! many races but cannot make an unguarded third-party writer or a dishonest
//! Space host obey single-writer discipline; see `SECURITY.md`. Generic
//! backup, restore, and sync therefore reject a Space publication target.
//!
//! # Credentials (OD-1, OD-5)
//!
//! Owner operations use OAuth 2.1 with DPoP. [`SpacePdsAdapter::authorize_space_sync`]
//! exchanges a delegation token for a short-lived Space credential bound to a
//! fresh ephemeral P-256 `did:key`. Credential-authenticated reads send
//! `Authorization: Atproto-Space-Credential <jwt>`,
//! `Atproto-Space-Audience: <did>`, and an RFC 9421
//! `ecdsa-p256-sha256` signature over `("authorization"
//! "atproto-space-audience")` with tag `atproto-space-credential`. The adapter
//! signs with low-S; RFC 9421 verifiers must accept low-S and high-S.
//!
//! # Export caveat
//!
//! [`SpacePdsAdapter::export_repo`] returns the raw `com.atproto.space.getRepo`
//! STAR bytes plus the MAC-bearing response headers. Those bytes and headers are
//! **unverified — do not claim a verified restore from them**. Verification
//! requires `keytog-core::star` and is wired separately.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use atproto_dasl::CidCore;
use data_encoding::{BASE64, BASE64URL, BASE64URL_NOPAD};
use keytog_core::datamodel::record_cid;
use reqwest::Url;
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::lock::FileLock;
use crate::mime::GENERIC_MIME;
use crate::oauth::{DpopKey, DpopSession, OAuthSessionStore, PdsAuth, unix_now};
use crate::pds::{PdsTimeouts, ResponseLimits, parse_xrpc_error, read_bounded};
use crate::storage::{
    BlobRef, Placement, RecordPage, RecordRef, RecordRoute, RecordWrite, StorageAdapter,
    StorageError, StoreRevision, StoredRecord, parse_raw_cid, validate_collection, validate_limit,
    validate_mime_type, validate_path, validate_repository_did, validate_rkey,
};
use crate::tls::CaTrust;
use keytog_core::star::{
    KemVerifyingKey, MacProfile, StarError, StarLimits, VerifiedSpaceStar, derive_space_mac_secret,
    format_space_mac_request, verify_space_repo_star_with_key_id,
};

/// Keep's Space type NSID.
pub const KEEP_SPACE_TYPE: &str = "dev.keytog.keepSpace";
/// Castle's Space type NSID.
pub const CASTLE_SPACE_TYPE: &str = "dev.keytog.castleSpace";

const CREATE_SPACE: &str = "com.atproto.space.createSpace";
const GET_SPACE: &str = "com.atproto.space.getSpace";
const UPDATE_SPACE: &str = "com.atproto.space.updateSpace";
const DELETE_SPACE: &str = "com.atproto.space.deleteSpace";
const LIST_SPACES: &str = "com.atproto.space.listSpaces";
const CREATE_RECORD: &str = "com.atproto.space.createRecord";
const PUT_RECORD: &str = "com.atproto.space.putRecord";
const DELETE_RECORD: &str = "com.atproto.space.deleteRecord";
const APPLY_WRITES: &str = "com.atproto.space.applyWrites";
const CLEAR_RECORDS: &str = "com.atproto.space.clearRecords";
const GET_RECORD: &str = "com.atproto.space.getRecord";
const LIST_RECORDS: &str = "com.atproto.space.listRecords";
const GET_BLOB: &str = "com.atproto.space.getBlob";
const UPLOAD_BLOB: &str = "com.atproto.repo.uploadBlob";
const GET_LATEST_COMMIT: &str = "com.atproto.space.getLatestCommit";
const GET_REPO: &str = "com.atproto.space.getRepo";
const EXPORT_SPACE_META: &str = "com.atproto.space.exportSpaceMeta";
const GET_DELEGATION_TOKEN: &str = "com.atproto.space.getDelegationToken";
const AUTHORIZE_SPACE_SYNC: &str = "com.atproto.space.authorizeSpaceSync";
const PUT_MEMBERS: &str = "com.atproto.memberspace.putMembers";
const REMOVE_MEMBERS: &str = "com.atproto.memberspace.removeMembers";
const LIST_MEMBERS: &str = "com.atproto.memberspace.listMembers";

const SINGLETON_RKEY: &str = "self";
const CREDENTIAL_SIGNATURE_PARAMS: &str =
    "(\"authorization\" \"atproto-space-audience\");tag=\"atproto-space-credential\"";
const CREDENTIAL_SIGNATURE_INPUT: &str =
    "sig=(\"authorization\" \"atproto-space-audience\");tag=\"atproto-space-credential\"";
const MAX_MEMBERS: usize = 100;
const MAX_MEMBER_PAGES: usize = 100;
const MAX_SPACES: usize = 100;

/// A parsed `at:space/{spaceDid}/{spaceType}/{skey}` reference.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SpaceRef {
    did: String,
    space_type: String,
    skey: String,
}

impl SpaceRef {
    fn parse(value: &str) -> Result<Self, StorageError> {
        let path = value
            .strip_prefix("at:space/")
            .ok_or(StorageError::Config("invalid space reference"))?;
        let mut parts = path.split('/');
        let did = parts
            .next()
            .ok_or(StorageError::Config("invalid space reference"))?;
        let space_type = parts
            .next()
            .ok_or(StorageError::Config("invalid space reference"))?;
        let skey = parts
            .next()
            .ok_or(StorageError::Config("invalid space reference"))?;
        if parts.next().is_some() {
            return Err(StorageError::Config("invalid space reference"));
        }
        validate_repository_did(did).map_err(|_| StorageError::Config("invalid space DID"))?;
        validate_collection(space_type).map_err(|_| StorageError::Config("invalid space type"))?;
        validate_rkey(skey).map_err(|_| StorageError::Config("invalid space key"))?;
        Ok(Self {
            did: did.to_string(),
            space_type: space_type.to_string(),
            skey: skey.to_string(),
        })
    }

    fn as_string(&self) -> String {
        format!("at:space/{}/{}/{}", self.did, self.space_type, self.skey)
    }
}

/// A Space policy profile.
///
/// The JSON representation carries the ATProto `$type` discriminator and, for
/// memberspaces, the boolean fields at the top level:
/// `{"$type":"com.atproto.memberspace.policy","publicRead":false,...}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpacePolicy {
    /// Owner-only personal Space policy (`com.atproto.personalspace.policy`).
    Personal,
    /// Member-list Space policy (`com.atproto.memberspace.policy`).
    Member {
        /// If true, anyone may read the Space.
        public_read: bool,
        /// If true, any account's writes are tracked.
        public_write: bool,
        /// If set, only these OAuth client IDs may read the Space.
        allowed_apps: Option<Vec<String>>,
        /// Publish the policy record in the Space.
        publish_policy: bool,
        /// Publish the member list in the Space.
        publish_members: bool,
    },
}

impl Serialize for SpacePolicy {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(None)?;
        match self {
            Self::Personal => {
                map.serialize_entry("$type", "com.atproto.personalspace.policy")?;
            }
            Self::Member {
                public_read,
                public_write,
                allowed_apps,
                publish_policy,
                publish_members,
            } => {
                map.serialize_entry("$type", "com.atproto.memberspace.policy")?;
                map.serialize_entry("publicRead", public_read)?;
                map.serialize_entry("publicWrite", public_write)?;
                if let Some(allowed_apps) = allowed_apps {
                    map.serialize_entry("allowedApps", allowed_apps)?;
                }
                map.serialize_entry("publishPolicy", publish_policy)?;
                map.serialize_entry("publishMembers", publish_members)?;
            }
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for SpacePolicy {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawPolicy {
            #[serde(rename = "$type")]
            policy_type: String,
            #[serde(rename = "publicRead", default)]
            public_read: bool,
            #[serde(rename = "publicWrite", default)]
            public_write: bool,
            #[serde(rename = "allowedApps", default)]
            allowed_apps: Option<Vec<String>>,
            #[serde(rename = "publishPolicy", default)]
            publish_policy: bool,
            #[serde(rename = "publishMembers", default)]
            publish_members: bool,
        }
        let raw = RawPolicy::deserialize(deserializer)?;
        match raw.policy_type.as_str() {
            "com.atproto.personalspace.policy" => Ok(Self::Personal),
            "com.atproto.memberspace.policy" => Ok(Self::Member {
                public_read: raw.public_read,
                public_write: raw.public_write,
                allowed_apps: raw.allowed_apps,
                publish_policy: raw.publish_policy,
                publish_members: raw.publish_members,
            }),
            _ => Err(serde::de::Error::unknown_variant(
                &raw.policy_type,
                &[
                    "com.atproto.personalspace.policy",
                    "com.atproto.memberspace.policy",
                ],
            )),
        }
    }
}

impl SpacePolicy {
    /// Returns the private Keep policy.
    #[must_use]
    pub fn personal() -> Self {
        Self::Personal
    }

    /// Returns the private Castle policy: every boolean is `false` and no app
    /// allow-list is configured.
    #[must_use]
    pub fn castle() -> Self {
        Self::Member {
            public_read: false,
            public_write: false,
            allowed_apps: None,
            publish_policy: false,
            publish_members: false,
        }
    }

    /// Checks that this policy is the required private profile for
    /// `space_type`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::UnsupportedPolicy`] for a policy/zone mismatch
    /// or a membersphere policy with a public or publishing boolean enabled.
    pub fn validate_for_type(&self, space_type: &str) -> Result<(), StorageError> {
        match (space_type, self) {
            (KEEP_SPACE_TYPE, Self::Personal) => Ok(()),
            (
                CASTLE_SPACE_TYPE,
                Self::Member {
                    public_read: false,
                    public_write: false,
                    publish_policy: false,
                    publish_members: false,
                    ..
                },
            ) => Ok(()),
            _ => Err(StorageError::UnsupportedPolicy),
        }
    }
}

/// A Space description returned by lifecycle calls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceInfo {
    /// Canonical `at:space/{spaceDid}/{spaceType}/{skey}` reference.
    pub space: String,
    /// Policy when the response supplied one.
    pub policy: Option<SpacePolicy>,
    /// The account's current repository revision in the Space, when reported.
    pub repo_rev: Option<String>,
    /// The Space authority's current revision, when reported.
    pub space_rev: Option<String>,
}

/// A memberspace member entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceMember {
    /// Member DID.
    pub did: String,
    /// Whether the member may read the Space.
    pub read: bool,
    /// Whether the member may write to the Space.
    pub write: bool,
}

impl SpaceMember {
    /// Creates a validated member entry.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] for a malformed DID.
    pub fn new(did: impl Into<String>, read: bool, write: bool) -> Result<Self, StorageError> {
        let did = did.into();
        validate_repository_did(&did)?;
        Ok(Self { did, read, write })
    }
}

/// A short-lived Space credential for reader-side sync.
///
/// The JWT is stored in a [`Zeroizing`] buffer and is never rendered by
/// `Debug`. The ephemeral P-256 key that the credential is bound to is kept for
/// RFC 9421 signing and is dropped with the credential.
#[derive(Clone)]
pub struct SpaceCredential {
    credential: Zeroizing<String>,
    expires_at: u64,
    space_rev: Option<String>,
    audience: String,
    key: Arc<DpopKey>,
}

impl SpaceCredential {
    /// Returns the credential expiry as Unix seconds.
    #[must_use]
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Reports whether the credential has expired at `now`.
    #[must_use]
    pub fn is_expired_at(&self, now: u64) -> bool {
        now >= self.expires_at
    }

    /// Reports whether the credential has expired now.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.is_expired_at(unix_now())
    }

    /// Returns the Space revision reported with the credential, when present.
    #[must_use]
    pub fn space_rev(&self) -> Option<&str> {
        self.space_rev.as_deref()
    }

    fn signed_headers(&self) -> Result<CredentialHeaders, StorageError> {
        let authorization = Zeroizing::new(format!(
            "Atproto-Space-Credential {}",
            self.credential.as_str()
        ));
        let audience = self.audience.clone();
        let signature_base = Zeroizing::new(format!(
            "\"authorization\": {}\n\"atproto-space-audience\": {audience}\n\"@signature-params\": {CREDENTIAL_SIGNATURE_PARAMS}",
            authorization.as_str()
        ));
        let signature = self.key.sign_es256(signature_base.as_bytes())?;
        let signature = format!("sig=:{}:", BASE64.encode(&signature));
        let mut authorization =
            HeaderValue::from_str(authorization.as_str()).map_err(|_| StorageError::Auth)?;
        authorization.set_sensitive(true);
        Ok(CredentialHeaders {
            authorization,
            audience: HeaderValue::from_str(&audience).map_err(|_| StorageError::Auth)?,
            signature_input: HeaderValue::from_static(CREDENTIAL_SIGNATURE_INPUT),
            signature: HeaderValue::from_str(&signature).map_err(|_| StorageError::Auth)?,
        })
    }
}

impl fmt::Debug for SpaceCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SpaceCredential")
            .field("credential", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .field("space_rev", &self.space_rev)
            .field("audience", &self.audience)
            .field("key", &"[redacted]")
            .finish()
    }
}

struct CredentialHeaders {
    authorization: HeaderValue,
    audience: HeaderValue,
    signature_input: HeaderValue,
    signature: HeaderValue,
}

/// MAC-bearing headers returned with `getLatestCommit`, `getRepo`, or
/// `getRecord` responses.
///
/// The values are unverified and must be checked by `keytog-core::star` against
/// the author's `#atproto_kem` HPKE Secret Export before trusting the bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpaceCommitMacHeaders {
    /// `Atproto-Space-Commit` structured-field dictionary.
    pub atproto_space_commit: Option<String>,
    /// `Signature-Input` header.
    pub signature_input: Option<String>,
    /// `Signature` header.
    pub signature: Option<String>,
}

impl SpaceCommitMacHeaders {
    fn from_headers(headers: &HeaderMap) -> Self {
        Self {
            atproto_space_commit: header_text(headers, "atproto-space-commit"),
            signature_input: header_text(headers, "signature-input"),
            signature: header_text(headers, "signature"),
        }
    }
}

/// Configuration for a [`SpacePdsAdapter`].
///
/// `Debug` redacts authentication material.
pub struct SpaceConfig {
    pds_url: String,
    space_authority_url: String,
    expected_did: String,
    space_ref: String,
    vault_id: Option<String>,
    auth: PdsAuth,
    session_store: Option<OAuthSessionStore>,
    local_lock_path: PathBuf,
    limits: ResponseLimits,
    timeouts: PdsTimeouts,
    ca: Option<CaTrust>,
}

impl SpaceConfig {
    /// Creates a configuration bound to separate owner-PDS and Space-authority
    /// origins plus one Space reference.
    ///
    /// `pds_url` serves account-authenticated queries and record/blob reads.
    /// `space_authority_url` is the explicitly pinned Space host used for
    /// [`SpacePdsAdapter::authorize_space_sync`]; it must not silently fall back
    /// to the PDS. The Space type in `space_ref` must be [`KEEP_SPACE_TYPE`] or
    /// [`CASTLE_SPACE_TYPE`]. Both origins require HTTPS outside loopback. The
    /// lock file's parent directory must already exist when
    /// [`SpacePdsAdapter::connect`] runs.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] for an invalid URL, DID, Space
    /// reference, Space type, lock path, vault ID, or response limits.
    pub fn new(
        pds_url: &str,
        space_authority_url: &str,
        expected_did: &str,
        space_ref: &str,
        auth: PdsAuth,
        local_lock_path: impl Into<PathBuf>,
        limits: ResponseLimits,
    ) -> Result<Self, StorageError> {
        crate::pds::validate_base_url(pds_url)?;
        crate::pds::validate_base_url(space_authority_url)?;
        validate_repository_did(expected_did)?;
        let parsed = SpaceRef::parse(space_ref)?;
        if parsed.space_type != KEEP_SPACE_TYPE && parsed.space_type != CASTLE_SPACE_TYPE {
            return Err(StorageError::Config("unsupported space type"));
        }
        limits.validate()?;
        let local_lock_path = local_lock_path.into();
        if local_lock_path.as_os_str().is_empty() {
            return Err(StorageError::Config("local lock path is required"));
        }
        Ok(Self {
            pds_url: pds_url.trim_end_matches('/').to_string(),
            space_authority_url: space_authority_url.trim_end_matches('/').to_string(),
            expected_did: expected_did.to_string(),
            space_ref: parsed.as_string(),
            vault_id: None,
            auth,
            session_store: None,
            local_lock_path,
            limits,
            timeouts: PdsTimeouts::default(),
            ca: None,
        })
    }

    /// Sets the vault ID reported by [`StorageAdapter::vault_id`].
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] for an empty vault ID.
    pub fn with_vault_id(mut self, vault_id: impl Into<String>) -> Result<Self, StorageError> {
        let vault_id = vault_id.into();
        if vault_id.is_empty() {
            return Err(StorageError::Config("vault ID must not be empty"));
        }
        self.vault_id = Some(vault_id);
        Ok(self)
    }

    /// Sets custom connect and request timeouts.
    #[must_use]
    pub fn with_timeouts(mut self, timeouts: PdsTimeouts) -> Self {
        self.timeouts = timeouts;
        self
    }

    /// Adds private CA trust anchors while keeping the built-in roots.
    #[must_use]
    pub fn with_ca_trust(mut self, ca: CaTrust) -> Self {
        self.ca = Some(ca);
        self
    }

    /// Sets the protected rotating OAuth session store.
    #[must_use]
    pub fn with_session_store(mut self, session_store: Option<OAuthSessionStore>) -> Self {
        self.session_store = session_store;
        self
    }
}

impl fmt::Debug for SpaceConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SpaceConfig")
            .field("pds_url", &self.pds_url)
            .field("space_authority_url", &self.space_authority_url)
            .field("expected_did", &self.expected_did)
            .field("space_ref", &self.space_ref)
            .field("vault_id", &self.vault_id)
            .field("auth", &"[redacted]")
            .field(
                "session_store",
                &self.session_store.as_ref().map(OAuthSessionStore::path),
            )
            .field("local_lock_path", &self.local_lock_path)
            .field("limits", &self.limits)
            .field("timeouts", &self.timeouts)
            .field("ca", &self.ca)
            .finish()
    }
}

/// A per-export Space commit MAC context.
///
/// Holds the ephemeral P-256 key share and HPKE secret derived from the
/// independently resolved author `#atproto_kem` key. The secret is zeroizing
/// and never rendered by `Debug`; the key share may be shown. A context is
/// bound to one repository, Space reference, and the
/// `atproto-space-commit` profile, so it cannot verify a different export.
pub struct SpaceMacContext {
    key_id: String,
    secret: Zeroizing<[u8; 32]>,
    repository_did: String,
    space_ref: String,
    profile: MacProfile,
}

impl SpaceMacContext {
    /// Derives a fresh MAC secret for one `getRepo` export.
    ///
    /// `author_kem` must be resolved independently from the author's DID
    /// document; it must not be taken from the export response.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidPath`] for a malformed repository DID or
    /// Space reference, and [`StorageError::Star`] for an unusable author key or
    /// HPKE failure.
    pub fn derive(
        author_kem: &KemVerifyingKey,
        repository_did: &str,
        space_ref: &str,
    ) -> Result<Self, StorageError> {
        validate_repository_did(repository_did)?;
        let space = SpaceRef::parse(space_ref)?;
        let (key_id, secret) = derive_space_mac_secret(author_kem).map_err(StorageError::from)?;
        Ok(Self {
            key_id,
            secret,
            repository_did: repository_did.to_string(),
            space_ref: space.as_string(),
            profile: MacProfile::Commit,
        })
    }

    /// Returns the ephemeral key share sent as `Accept-Signature` `keyid`.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Returns the request's `Accept-Signature` value.
    fn accept_signature(&self) -> Result<String, StorageError> {
        if self.profile != MacProfile::Commit {
            return Err(StorageError::Config(
                "Space MAC context is not a commit profile",
            ));
        }
        format_space_mac_request(self.profile, &self.key_id).map_err(StorageError::from)
    }

    fn ensure_bound(&self, repository_did: &str, space_ref: &str) -> Result<(), StorageError> {
        if self.repository_did != repository_did || self.space_ref != space_ref {
            return Err(StorageError::Config(
                "Space MAC context is bound to a different repository or Space",
            ));
        }
        Ok(())
    }

    fn secret(&self) -> &Zeroizing<[u8; 32]> {
        &self.secret
    }
}

impl fmt::Debug for SpaceMacContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SpaceMacContext")
            .field("key_id", &self.key_id)
            .field("secret", &"[redacted]")
            .field("repository_did", &self.repository_did)
            .field("space_ref", &self.space_ref)
            .field("profile", &self.profile)
            .finish()
    }
}

/// A `StorageAdapter` for one Space repository.
///
/// `connect` takes an exclusive [`FileLock`] for the adapter's lifetime, refuses
/// app-password auth, and creates a DPoP session. The effective Space policy is
/// read with `getSpace` before the first private write.
pub struct SpacePdsAdapter {
    pds_url: String,
    space_authority_url: String,
    repository_did: String,
    space_ref: String,
    space_did: String,
    space_type: String,
    skey: String,
    vault_id: Option<String>,
    session: DpopSession,
    credential_client: reqwest::Client,
    credential: Mutex<Option<SpaceCredential>>,
    local_lock: FileLock,
    limits: ResponseLimits,
    deleted: AtomicBool,
}

impl fmt::Debug for SpacePdsAdapter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SpacePdsAdapter")
            .field("pds_url", &self.pds_url)
            .field("space_authority_url", &self.space_authority_url)
            .field("repository_did", &self.repository_did)
            .field("space_ref", &self.space_ref)
            .field("space_did", &self.space_did)
            .field("space_type", &self.space_type)
            .field("skey", &self.skey)
            .field("vault_id", &self.vault_id)
            .field("session", &"[redacted]")
            .field("credential_client", &"[reqwest::Client]")
            .field("credential", &"[redacted]")
            .field("local_lock", &self.local_lock)
            .field("limits", &self.limits)
            .field("deleted", &self.deleted)
            .finish()
    }
}

impl SpacePdsAdapter {
    /// Connects to a Space with OAuth DPoP and an exclusive local lock.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] for app-password auth or an invalid
    /// configuration, [`StorageError::Conflict`] when another handle holds the
    /// lock, and the usual session or I/O errors.
    pub async fn connect(config: SpaceConfig) -> Result<Self, StorageError> {
        if matches!(config.auth, PdsAuth::AppPassword { .. }) {
            return Err(StorageError::Config(
                "SpacePdsAdapter requires OAuth DPoP auth; app passwords are rejected",
            ));
        }
        let parsed = SpaceRef::parse(&config.space_ref)?;
        let local_lock = FileLock::acquire(&config.local_lock_path)?;
        let session = DpopSession::open_with_session_store_and_trust(
            &config.pds_url,
            &config.expected_did,
            config.auth,
            config.limits,
            config.timeouts,
            config.session_store,
            config.ca.as_ref(),
        )
        .await?;
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(config.timeouts.connect())
            .timeout(config.timeouts.request());
        if let Some(ca) = &config.ca {
            builder = ca.apply(builder);
        }
        let credential_client = builder.build().map_err(|_| StorageError::Http)?;
        Ok(Self {
            pds_url: config.pds_url,
            space_authority_url: config.space_authority_url,
            repository_did: config.expected_did,
            space_ref: parsed.as_string(),
            space_did: parsed.did,
            space_type: parsed.space_type,
            skey: parsed.skey,
            vault_id: config.vault_id,
            session,
            credential_client,
            credential: Mutex::new(None),
            local_lock,
            limits: config.limits,
            deleted: AtomicBool::new(false),
        })
    }

    /// Returns the repository DID this adapter writes.
    #[must_use]
    pub fn repository_did(&self) -> &str {
        &self.repository_did
    }

    /// Returns the configured Space reference.
    #[must_use]
    pub fn space_ref(&self) -> &str {
        &self.space_ref
    }

    /// Creates this adapter's configured Space.
    ///
    /// `space_type` and `skey` must match the configured reference. The policy
    /// must be the private profile for that Space type. `createSpace` returns
    /// only the created reference; `policy` is echoed in the result.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::UnsupportedPolicy`] for a non-private policy,
    /// [`StorageError::SpaceAlreadyExists`] for an existing Space, and XRPC or
    /// transport errors otherwise.
    pub async fn create_space(
        &self,
        space_type: &str,
        skey: Option<&str>,
        policy: &SpacePolicy,
    ) -> Result<SpaceInfo, StorageError> {
        self.ensure_not_deleted()?;
        if space_type != self.space_type {
            return Err(StorageError::Config(
                "space type does not match the configured space",
            ));
        }
        if skey.is_some_and(|skey| skey != self.skey) {
            return Err(StorageError::Config(
                "space key does not match the configured space",
            ));
        }
        policy.validate_for_type(space_type)?;
        let mut body = json!({
            "spaceType": space_type,
            "policy": serde_json::to_value(policy)?,
        });
        if let Some(skey) = skey {
            body["skey"] = json!(skey);
        }
        let bytes = self.send_json(CREATE_SPACE, &body).await?;
        let response: SpaceResponse =
            serde_json::from_slice(&bytes).map_err(|_| StorageError::InvalidRecord)?;
        if response.space != self.space_ref {
            return Err(StorageError::Config(
                "created space does not match the configured space reference",
            ));
        }
        // `createSpace` only confirms the reference. Read back the effective
        // policy so writes are authorized by the host's applied profile, not
        // by the request echo.
        let info = self.get_space().await?;
        let effective = info
            .policy
            .as_ref()
            .ok_or(StorageError::UnsupportedPolicy)?;
        effective.validate_for_type(&self.space_type)?;
        Ok(info)
    }

    /// Fetches the configured Space and its effective policy.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::SpaceNotFound`] or [`StorageError::SpaceDeleted`]
    /// when the host reports that state, [`StorageError::UnsupportedPolicy`] for
    /// an unknown policy type, and XRPC or transport errors otherwise.
    pub async fn get_space(&self) -> Result<SpaceInfo, StorageError> {
        self.ensure_not_deleted()?;
        let query = [("space", self.space_ref.as_str())];
        let bytes = self
            .session
            .get(GET_SPACE, &query, self.limits.max_json_bytes)
            .await
            .map_err(map_space_error)?;
        self.parse_space_info(&bytes)
    }

    /// Replaces the configured Space's policy wholesale.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::UnsupportedPolicy`] for a non-private policy and
    /// XRPC or transport errors otherwise.
    pub async fn update_space(&self, policy: &SpacePolicy) -> Result<(), StorageError> {
        self.ensure_not_deleted()?;
        policy.validate_for_type(&self.space_type)?;
        let body = json!({
            "space": self.space_ref.as_str(),
            "policy": serde_json::to_value(policy)?,
        });
        self.send_json(UPDATE_SPACE, &body).await?;
        Ok(())
    }

    /// Deletes the configured Space and drops its local credential.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::SpaceNotFound`] when absent and XRPC or
    /// transport errors otherwise.
    pub async fn delete_space(&self) -> Result<(), StorageError> {
        self.ensure_not_deleted()?;
        let body = json!({"space": self.space_ref.as_str()});
        self.send_json(DELETE_SPACE, &body).await?;
        self.deleted.store(true, Ordering::SeqCst);
        *self.credential.lock().await = None;
        Ok(())
    }

    /// Lists one page of Spaces visible to the account.
    ///
    /// This requests the maximum page size (100) and does not follow a cursor.
    ///
    /// # Errors
    ///
    /// Returns XRPC or transport errors.
    pub async fn list_spaces(&self) -> Result<Vec<SpaceInfo>, StorageError> {
        self.ensure_not_deleted()?;
        let limit = MAX_SPACES.to_string();
        let query = [("limit", limit.as_str())];
        let bytes = self
            .session
            .get(LIST_SPACES, &query, self.limits.max_json_bytes)
            .await
            .map_err(map_space_error)?;
        let response: ListSpacesResponse =
            serde_json::from_slice(&bytes).map_err(|_| StorageError::InvalidRecord)?;
        let mut spaces = Vec::with_capacity(response.spaces.len());
        for view in response.spaces {
            SpaceRef::parse(&view.space)?;
            spaces.push(SpaceInfo {
                space: view.space,
                policy: None,
                repo_rev: view.repo_rev,
                space_rev: view.space_rev,
            });
        }
        Ok(spaces)
    }

    /// Lists all members of the configured memberspace.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::UnsupportedPolicy`] outside a Castle Space,
    /// [`StorageError::UnsupportedPolicy`] for `PolicyMismatch`, and XRPC or
    /// transport errors otherwise.
    pub async fn list_members(&self) -> Result<Vec<SpaceMember>, StorageError> {
        self.ensure_castle()?;
        self.ensure_not_deleted()?;
        let mut members = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_MEMBER_PAGES {
            let limit = "1000";
            let mut query = vec![("space", self.space_ref.as_str()), ("limit", limit)];
            if let Some(cursor) = cursor.as_deref() {
                query.push(("cursor", cursor));
            }
            let bytes = self
                .session
                .get(LIST_MEMBERS, &query, self.limits.max_json_bytes)
                .await
                .map_err(map_space_error)?;
            let page: ListMembersResponse =
                serde_json::from_slice(&bytes).map_err(|_| StorageError::InvalidRecord)?;
            for member in page.members {
                validate_repository_did(&member.did)?;
                members.push(member);
            }
            match page.cursor {
                Some(next) if Some(next.as_str()) != cursor.as_deref() => cursor = Some(next),
                _ => return Ok(members),
            }
        }
        Err(StorageError::ResourceLimit)
    }

    /// Adds or updates members in one commit.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::UnsupportedPolicy`] outside a Castle Space,
    /// [`StorageError::InvalidPath`] for a malformed DID,
    /// [`StorageError::ResourceLimit`] for more than 100 members, and XRPC or
    /// transport errors otherwise.
    pub async fn put_members(&self, members: &[SpaceMember]) -> Result<(), StorageError> {
        self.ensure_castle()?;
        self.ensure_policy().await?;
        if members.len() > MAX_MEMBERS {
            return Err(StorageError::ResourceLimit);
        }
        for member in members {
            validate_repository_did(&member.did)?;
        }
        let body = json!({
            "space": self.space_ref.as_str(),
            "members": members,
        });
        self.send_json(PUT_MEMBERS, &body).await?;
        Ok(())
    }

    /// Removes members in one commit.
    ///
    /// Unknown DIDs are ignored by the host. A `PolicyMismatch` is reported as
    /// [`StorageError::UnsupportedPolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::UnsupportedPolicy`] outside a Castle Space,
    /// [`StorageError::InvalidPath`] for a malformed DID,
    /// [`StorageError::ResourceLimit`] for more than 100 DIDs, and XRPC or
    /// transport errors otherwise.
    pub async fn remove_members(&self, member_dids: &[String]) -> Result<(), StorageError> {
        self.ensure_castle()?;
        self.ensure_policy().await?;
        if member_dids.len() > MAX_MEMBERS {
            return Err(StorageError::ResourceLimit);
        }
        for did in member_dids {
            validate_repository_did(did)?;
        }
        let body = json!({
            "space": self.space_ref.as_str(),
            "dids": member_dids,
        });
        self.send_json(REMOVE_MEMBERS, &body).await?;
        Ok(())
    }

    /// Authorizes reader-side Space sync and returns a short-lived credential.
    ///
    /// The flow is `getDelegationToken` followed by `authorizeSpaceSync` with a
    /// fresh ephemeral P-256 `credentialKey`. The returned credential is stored
    /// in a zeroizing buffer and used by `export_repo`, `export_space_meta`, and
    /// other credential-authenticated reads until it expires.
    ///
    /// The credential JWT is decoded only to check `iss`, `sub`, `cnf.kid`, and
    /// `exp`; this adapter does not verify the Space host's JWT signature.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Auth`] for a malformed or mismatched credential,
    /// and the mapped XRPC errors for the exchange.
    pub async fn authorize_space_sync(&self) -> Result<SpaceCredential, StorageError> {
        self.ensure_not_deleted()?;
        let query = [("space", self.space_ref.as_str())];
        let bytes = self
            .session
            .get(GET_DELEGATION_TOKEN, &query, self.limits.max_json_bytes)
            .await
            .map_err(map_space_error)?;
        let delegation: DelegationResponse =
            serde_json::from_slice(&bytes).map_err(|_| StorageError::Auth)?;
        if delegation.token.is_empty() {
            return Err(StorageError::Auth);
        }
        let delegation_token = Zeroizing::new(delegation.token);
        let key = DpopKey::generate()?;
        let credential_key = key.did_key();
        let body = json!({
            "space": self.space_ref.as_str(),
            "credentialKey": credential_key.as_str(),
            "delegationToken": delegation_token.as_str(),
        });
        let bytes = self
            .post_authority_json(AUTHORIZE_SPACE_SYNC, &body, &[delegation_token.as_str()])
            .await
            .map_err(map_space_error)?;
        let response: CredentialResponse =
            serde_json::from_slice(&bytes).map_err(|_| StorageError::Auth)?;
        if response.credential.is_empty() {
            return Err(StorageError::Auth);
        }
        let claims = decode_jwt_claims(&response.credential)?;
        let exp = claims
            .get("exp")
            .and_then(Value::as_u64)
            .ok_or(StorageError::Auth)?;
        if exp <= unix_now()
            || claims.get("sub").and_then(Value::as_str) != Some(self.space_ref.as_str())
            || claims.get("iss").and_then(Value::as_str) != Some(self.space_did.as_str())
            || claims
                .get("cnf")
                .and_then(|cnf| cnf.get("kid"))
                .and_then(Value::as_str)
                != Some(credential_key.as_str())
        {
            return Err(StorageError::Auth);
        }
        let credential = SpaceCredential {
            credential: Zeroizing::new(response.credential),
            expires_at: exp,
            space_rev: response.space_rev,
            audience: self.repository_did.clone(),
            key: Arc::new(key),
        };
        *self.credential.lock().await = Some(credential.clone());
        Ok(credential)
    }

    /// Derives a per-request MAC context and exports the raw
    /// `atproto-space-repo` STAR archive.
    ///
    /// `author_kem` must be independently resolved from the author's DID
    /// document. The method sends the matching `Accept-Signature` key share and
    /// returns the response bytes, MAC headers, and context for
    /// [`Self::export_repo_verified`]. The bytes and headers are **unverified**
    /// until that call succeeds.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidSpaceMac`] when the host rejects the
    /// requested MAC, [`StorageError::Auth`] when a stored credential expired,
    /// and XRPC or transport errors otherwise.
    pub async fn export_repo(
        &self,
        author_kem: &KemVerifyingKey,
    ) -> Result<(Vec<u8>, SpaceCommitMacHeaders, SpaceMacContext), StorageError> {
        self.ensure_not_deleted()?;
        let context = SpaceMacContext::derive(author_kem, &self.repository_did, &self.space_ref)?;
        let accept_signature = context.accept_signature()?;
        let mut extra_headers = HeaderMap::new();
        extra_headers.insert(
            "accept-signature",
            HeaderValue::from_str(&accept_signature)
                .map_err(|_| StorageError::Config("invalid Accept-Signature value"))?,
        );
        let query = [
            ("space", self.space_ref.as_str()),
            ("repo", self.repository_did.as_str()),
        ];
        let (bytes, headers) = self
            .read_with_credential_or_dpop_extra(
                GET_REPO,
                &query,
                self.limits.max_repo_car_bytes,
                &extra_headers,
            )
            .await
            .map_err(map_space_error)?;
        Ok((
            bytes,
            SpaceCommitMacHeaders::from_headers(&headers),
            context,
        ))
    }

    /// Verifies raw `getRepo` STAR bytes against the per-request MAC context,
    /// response headers, and LtHash evidence.
    ///
    /// The context must have been created by this adapter's [`Self::export_repo`]
    /// for the same repository and Space. An optional response `keyid` must
    /// equal the context's ephemeral key share; a missing `keyid` remains
    /// acceptable.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] when the context belongs to another
    /// repository or Space, [`StorageError::InvalidSpaceMac`] for a mismatched
    /// `keyid` or missing MAC headers, and [`StorageError::Star`] for framing,
    /// MAC, LtHash, or metadata failures.
    pub fn export_repo_verified<'a>(
        &self,
        bytes: &'a [u8],
        mac_headers: &SpaceCommitMacHeaders,
        context: &SpaceMacContext,
        limits: &StarLimits,
    ) -> Result<VerifiedSpaceStar<'a>, StorageError> {
        context.ensure_bound(&self.repository_did, &self.space_ref)?;
        let signature_input = mac_headers
            .signature_input
            .clone()
            .ok_or(StorageError::InvalidSpaceMac)?;
        let signature = mac_headers
            .signature
            .clone()
            .ok_or(StorageError::InvalidSpaceMac)?;
        let headers = keytog_core::star::SpaceCommitMacHeaders {
            signature_input,
            signature,
            atproto_space_commit: mac_headers.atproto_space_commit.clone(),
            atproto_space_record: None,
        };
        verify_space_repo_star_with_key_id(
            bytes,
            &self.repository_did,
            &self.space_ref,
            &headers,
            context.secret(),
            Some(context.key_id()),
            limits,
        )
        .map_err(|error| match error {
            StarError::KeyIdMismatch => StorageError::InvalidSpaceMac,
            other => StorageError::from(other),
        })
    }

    /// Exports the raw `atproto-space-meta` STAR archive.
    ///
    /// The bytes are unverified.
    ///
    /// # Errors
    ///
    /// Returns XRPC or transport errors.
    pub async fn export_space_meta(&self) -> Result<Vec<u8>, StorageError> {
        self.ensure_not_deleted()?;
        let query = [("space", self.space_ref.as_str())];
        self.read_with_credential_or_dpop(EXPORT_SPACE_META, &query, self.limits.max_json_bytes)
            .await
            .map(|(bytes, _)| bytes)
            .map_err(map_space_error)
    }

    /// Deletes all non-policy records in this adapter's Space repo.
    ///
    /// The Space authority's policy records are retained by the host. This
    /// advances the Space revision and resets its LtHash.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::UnsupportedPolicy`] before a policy check fails
    /// and XRPC or transport errors otherwise.
    pub async fn clear_records(&self) -> Result<(), StorageError> {
        self.ensure_not_deleted()?;
        self.ensure_policy().await?;
        let body = json!({
            "space": self.space_ref.as_str(),
            "repo": self.repository_did.as_str(),
        });
        self.send_json(CLEAR_RECORDS, &body).await?;
        Ok(())
    }

    fn parse_space_info(&self, bytes: &[u8]) -> Result<SpaceInfo, StorageError> {
        let response: SpacePolicyResponse =
            serde_json::from_slice(bytes).map_err(|_| StorageError::InvalidRecord)?;
        if response.space != self.space_ref {
            return Err(StorageError::InvalidRecord);
        }
        let policy = decode_policy(response.policy.ok_or(StorageError::UnsupportedPolicy)?)?;
        Ok(SpaceInfo {
            space: response.space,
            policy: Some(policy),
            repo_rev: None,
            space_rev: None,
        })
    }

    fn ensure_not_deleted(&self) -> Result<(), StorageError> {
        if self.deleted.load(Ordering::SeqCst) {
            Err(StorageError::SpaceDeleted)
        } else {
            Ok(())
        }
    }

    fn ensure_castle(&self) -> Result<(), StorageError> {
        if self.space_type == CASTLE_SPACE_TYPE {
            Ok(())
        } else {
            Err(StorageError::UnsupportedPolicy)
        }
    }

    async fn send_json(&self, xrpc: &str, body: &Value) -> Result<Vec<u8>, StorageError> {
        self.session
            .post_json(xrpc, body)
            .await
            .map_err(map_space_error)
    }

    /// Sends one unauthenticated JSON request to the explicitly pinned Space
    /// authority. The owner PDS access token is never sent to this origin; the
    /// delegation token in the body authorizes the exchange.
    async fn post_authority_json(
        &self,
        xrpc: &str,
        body: &Value,
        secrets: &[&str],
    ) -> Result<Vec<u8>, StorageError> {
        let url = Url::parse(&format!("{}/xrpc/{xrpc}", self.space_authority_url))
            .map_err(|_| StorageError::Config("invalid Space authority URL"))?;
        let body = serde_json::to_vec(body)?;
        let response = self
            .credential_client
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|_| StorageError::Http)?;
        let status = response.status();
        let bytes = read_bounded(response, self.limits.max_json_bytes).await?;
        if status.is_success() {
            return Ok(bytes);
        }
        let (code, message) = parse_xrpc_error(&bytes);
        Err(StorageError::Xrpc {
            status: status.as_u16(),
            code: crate::pds::redact(&code, secrets),
            message: crate::pds::redact(&message, secrets),
        })
    }

    async fn ensure_policy(&self) -> Result<(), StorageError> {
        // Re-read the effective policy before each mutation. A host-side policy
        // change therefore invalidates the next write; there is no indefinite
        // authorization cache.
        let info = self.get_space().await?;
        let policy = info.policy.ok_or(StorageError::UnsupportedPolicy)?;
        policy.validate_for_type(&self.space_type)?;
        Ok(())
    }

    async fn latest_commit_rev(&self) -> Result<String, StorageError> {
        let query = [
            ("space", self.space_ref.as_str()),
            ("repo", self.repository_did.as_str()),
        ];
        let bytes = self
            .session
            .get(GET_LATEST_COMMIT, &query, self.limits.max_json_bytes)
            .await
            .map_err(map_space_error)?;
        let response: LatestCommitResponse =
            serde_json::from_slice(&bytes).map_err(|_| StorageError::InvalidRecord)?;
        let commit = response.commit;
        if commit.ver != 1
            || commit.repo != self.repository_did
            || commit.space != self.space_ref
            || commit.rev.is_empty()
        {
            return Err(StorageError::InvalidRecord);
        }
        Ok(commit.rev)
    }

    async fn read_with_credential_or_dpop(
        &self,
        xrpc: &str,
        query: &[(&str, &str)],
        max_bytes: usize,
    ) -> Result<(Vec<u8>, HeaderMap), StorageError> {
        self.read_with_credential_or_dpop_extra(xrpc, query, max_bytes, &HeaderMap::new())
            .await
    }

    async fn read_with_credential_or_dpop_extra(
        &self,
        xrpc: &str,
        query: &[(&str, &str)],
        max_bytes: usize,
        extra_headers: &HeaderMap,
    ) -> Result<(Vec<u8>, HeaderMap), StorageError> {
        let credential = self.credential.lock().await.clone();
        match credential {
            Some(credential) if !credential.is_expired() => {
                self.credential_request(&credential, xrpc, query, max_bytes, extra_headers)
                    .await
            }
            Some(_) => Err(StorageError::Auth),
            None => {
                self.session
                    .get_with_headers_and(xrpc, query, max_bytes, extra_headers)
                    .await
            }
        }
    }

    async fn credential_request(
        &self,
        credential: &SpaceCredential,
        xrpc: &str,
        query: &[(&str, &str)],
        max_bytes: usize,
        extra_headers: &HeaderMap,
    ) -> Result<(Vec<u8>, HeaderMap), StorageError> {
        let mut url = Url::parse(&format!("{}/xrpc/{xrpc}", self.pds_url))
            .map_err(|_| StorageError::Config("invalid base URL"))?;
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in query {
                pairs.append_pair(key, value);
            }
        }
        let headers = credential.signed_headers()?;
        let response = self
            .credential_client
            .get(url)
            .header(AUTHORIZATION, headers.authorization)
            .header("Atproto-Space-Audience", headers.audience)
            .header("Signature-Input", headers.signature_input)
            .header("Signature", headers.signature)
            .headers(extra_headers.clone())
            .send()
            .await
            .map_err(|_| StorageError::Http)?;
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = read_bounded(response, max_bytes).await?;
        if status.is_success() {
            return Ok((bytes, headers));
        }
        let (code, message) = parse_xrpc_error(&bytes);
        let error = StorageError::Xrpc {
            status: status.as_u16(),
            code: crate::pds::redact(&code, &[credential.credential.as_str()]),
            message: crate::pds::redact(&message, &[credential.credential.as_str()]),
        };
        Err(error)
    }

    async fn put_record_inner(
        &self,
        collection: &str,
        rkey: &str,
        value: &Value,
        swap_cid: Option<&str>,
    ) -> Result<RecordRef, StorageError> {
        let expected_cid = record_cid(value)?;
        self.ensure_policy().await?;
        let verify_readback = swap_cid.is_some() || rkey == SINGLETON_RKEY;
        if let Some(swap_cid) = swap_cid {
            let current = self
                .get_record(collection, rkey)
                .await?
                .ok_or(StorageError::NotFound)?;
            if current.cid != swap_cid {
                return Err(StorageError::Conflict);
            }
        }
        if rkey == SINGLETON_RKEY {
            // The FileLock is held for the adapter's lifetime. This check
            // narrows the window but cannot provide server-side atomicity.
            let _ = self.latest_commit_rev().await?;
        }
        let body = json!({
            "space": self.space_ref.as_str(),
            "repo": self.repository_did.as_str(),
            "collection": collection,
            "rkey": rkey,
            "record": value,
            "validate": false,
        });
        let bytes = self.send_json(PUT_RECORD, &body).await?;
        let response: RecordResponse =
            serde_json::from_slice(&bytes).map_err(|_| StorageError::InvalidRecord)?;
        let expected = self.record_uri(collection, rkey)?;
        if response.uri != expected {
            return Err(StorageError::InvalidRecord);
        }
        verify_record_cid(&response.cid, &expected_cid)?;
        if verify_readback {
            let readback = self
                .get_record(collection, rkey)
                .await?
                .ok_or(StorageError::CidMismatch)?;
            verify_record_cid(&readback.cid, &expected_cid)?;
        }
        Ok(RecordRef {
            uri: response.uri,
            cid: response.cid,
        })
    }

    fn apply_write_value(write: &RecordWrite) -> Value {
        match write {
            RecordWrite::Create {
                collection,
                rkey,
                value,
            } => json!({
                "$type": "com.atproto.space.applyWrites#create",
                "collection": collection,
                "rkey": rkey,
                "value": value,
            }),
            RecordWrite::Put {
                collection,
                rkey,
                value,
            } => json!({
                "$type": "com.atproto.space.applyWrites#update",
                "collection": collection,
                "rkey": rkey,
                "value": value,
            }),
            RecordWrite::Delete { collection, rkey } => json!({
                "$type": "com.atproto.space.applyWrites#delete",
                "collection": collection,
                "rkey": rkey,
            }),
        }
    }
}

#[async_trait]
impl StorageAdapter for SpacePdsAdapter {
    fn repository_did(&self) -> Option<&str> {
        Some(&self.repository_did)
    }

    fn vault_id(&self) -> Option<&str> {
        self.vault_id.as_deref()
    }

    fn placement(&self) -> Placement {
        Placement::Space
    }

    fn record_route(&self) -> Result<RecordRoute, StorageError> {
        RecordRoute::space(
            &self.space_did,
            &self.space_type,
            &self.skey,
            &self.repository_did,
        )
    }

    async fn get_record(
        &self,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<StoredRecord>, StorageError> {
        self.ensure_not_deleted()?;
        validate_path(collection, rkey)?;
        let query = [
            ("space", self.space_ref.as_str()),
            ("repo", self.repository_did.as_str()),
            ("collection", collection),
            ("rkey", rkey),
        ];
        match self
            .read_with_credential_or_dpop(GET_RECORD, &query, self.limits.max_json_bytes)
            .await
        {
            Ok((bytes, _)) => {
                let response: RecordResponse =
                    serde_json::from_slice(&bytes).map_err(|_| StorageError::InvalidRecord)?;
                let expected = self.record_uri(collection, rkey)?;
                if response.uri != expected {
                    return Err(StorageError::InvalidRecord);
                }
                let value = response.value.ok_or(StorageError::InvalidRecord)?;
                verify_record_cid(&response.cid, &record_cid(&value)?)?;
                Ok(Some(StoredRecord {
                    uri: response.uri,
                    cid: response.cid,
                    value,
                }))
            }
            Err(StorageError::Xrpc { code, .. }) if code == "RecordNotFound" => Ok(None),
            Err(error) => Err(map_space_error(error)),
        }
    }

    async fn list_records(
        &self,
        collection: &str,
        cursor: Option<&str>,
        limit: u8,
    ) -> Result<RecordPage, StorageError> {
        self.ensure_not_deleted()?;
        validate_collection(collection)?;
        validate_limit(limit)?;
        let limit_text = limit.to_string();
        let mut query = vec![
            ("space", self.space_ref.as_str()),
            ("repo", self.repository_did.as_str()),
            ("collection", collection),
            ("limit", limit_text.as_str()),
        ];
        if let Some(cursor) = cursor {
            query.push(("cursor", cursor));
        }
        let bytes = self
            .read_with_credential_or_dpop(LIST_RECORDS, &query, self.limits.max_json_bytes)
            .await
            .map(|(bytes, _)| bytes)
            .map_err(map_space_error)?;
        let page: ListRecordsResponse =
            serde_json::from_slice(&bytes).map_err(|_| StorageError::InvalidRecord)?;
        let mut records = Vec::with_capacity(page.records.len());
        let mut previous: Option<String> = None;
        for record in page.records {
            if let Some(record_collection) = record.collection.as_deref()
                && record_collection != collection
            {
                return Err(StorageError::InvalidRecord);
            }
            validate_rkey(&record.rkey)?;
            if previous
                .as_deref()
                .is_some_and(|previous| previous >= record.rkey.as_str())
            {
                return Err(StorageError::InvalidRecord);
            }
            let value = record.value.ok_or(StorageError::InvalidRecord)?;
            verify_record_cid(&record.cid, &record_cid(&value)?)?;
            let uri = self.record_uri(collection, &record.rkey)?;
            previous = Some(record.rkey.clone());
            records.push(StoredRecord {
                uri,
                cid: record.cid,
                value,
            });
        }
        Ok(RecordPage {
            records,
            cursor: page.cursor,
        })
    }

    async fn create_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &Value,
    ) -> Result<RecordRef, StorageError> {
        self.ensure_not_deleted()?;
        validate_path(collection, rkey)?;
        let expected_cid = record_cid(value)?;
        self.ensure_policy().await?;
        let body = json!({
            "space": self.space_ref.as_str(),
            "repo": self.repository_did.as_str(),
            "collection": collection,
            "rkey": rkey,
            "record": value,
            "validate": false,
        });
        let bytes = self.send_json(CREATE_RECORD, &body).await?;
        let response: RecordResponse =
            serde_json::from_slice(&bytes).map_err(|_| StorageError::InvalidRecord)?;
        let expected = self.record_uri(collection, rkey)?;
        if response.uri != expected {
            return Err(StorageError::InvalidRecord);
        }
        verify_record_cid(&response.cid, &expected_cid)?;
        Ok(RecordRef {
            uri: response.uri,
            cid: response.cid,
        })
    }

    async fn put_record(
        &self,
        collection: &str,
        rkey: &str,
        value: &Value,
        swap_cid: Option<&str>,
    ) -> Result<RecordRef, StorageError> {
        self.ensure_not_deleted()?;
        validate_path(collection, rkey)?;
        self.put_record_inner(collection, rkey, value, swap_cid)
            .await
    }

    async fn delete_record(&self, collection: &str, rkey: &str) -> Result<(), StorageError> {
        self.ensure_not_deleted()?;
        validate_path(collection, rkey)?;
        self.ensure_policy().await?;
        if rkey == SINGLETON_RKEY {
            // Deletes have no server-side swap condition and cannot be read
            // back. Keep the pre-write commit check for single-writer
            // discipline; SECURITY.md documents the residual race.
            let _ = self.latest_commit_rev().await?;
        }
        let body = json!({
            "space": self.space_ref.as_str(),
            "repo": self.repository_did.as_str(),
            "collection": collection,
            "rkey": rkey,
        });
        self.send_json(DELETE_RECORD, &body).await?;
        Ok(())
    }

    async fn upload_blob(&self, bytes: &[u8], content_type: &str) -> Result<BlobRef, StorageError> {
        self.ensure_not_deleted()?;
        validate_mime_type(content_type)?;
        if content_type != GENERIC_MIME {
            return Err(StorageError::MimeNotGeneric);
        }
        self.ensure_policy().await?;
        let body = self
            .session
            .post_bytes(UPLOAD_BLOB, content_type, bytes, self.limits.max_json_bytes)
            .await
            .map_err(map_space_error)?;
        let response: UploadBlobResponse =
            serde_json::from_slice(&body).map_err(|_| StorageError::InvalidRecord)?;
        let reference = BlobRef::from_value(&response.blob)?;
        if reference.mime_type != GENERIC_MIME {
            return Err(StorageError::MimeNotGeneric);
        }
        if reference.size != bytes.len() as u64 {
            return Err(StorageError::SizeMismatch);
        }
        if reference.cid != atproto_dasl::compute_raw_cid(bytes).to_string() {
            return Err(StorageError::CidMismatch);
        }
        Ok(reference)
    }

    async fn get_blob(&self, cid: &str) -> Result<Vec<u8>, StorageError> {
        self.ensure_not_deleted()?;
        parse_raw_cid(cid)?;
        let query = [
            ("space", self.space_ref.as_str()),
            ("repo", self.repository_did.as_str()),
            ("cid", cid),
        ];
        let bytes = match self
            .read_with_credential_or_dpop(GET_BLOB, &query, self.limits.max_blob_bytes)
            .await
        {
            Ok((bytes, _)) => bytes,
            Err(error) if error.is_blob_not_found() => return Err(StorageError::NotFound),
            Err(error) => return Err(map_space_error(error)),
        };
        if atproto_dasl::compute_raw_cid(&bytes).to_string() != cid {
            return Err(StorageError::CidMismatch);
        }
        Ok(bytes)
    }

    async fn repo_revision(&self) -> Result<Option<StoreRevision>, StorageError> {
        self.ensure_not_deleted()?;
        Ok(Some(StoreRevision::new(self.latest_commit_rev().await?)))
    }

    async fn apply_writes(&self, writes: &[RecordWrite]) -> Result<(), StorageError> {
        self.ensure_not_deleted()?;
        for write in writes {
            validate_path(write.collection(), write.rkey())?;
        }
        self.ensure_policy().await?;
        let body = json!({
            "space": self.space_ref.as_str(),
            "repo": self.repository_did.as_str(),
            "validate": false,
            "writes": writes.iter().map(Self::apply_write_value).collect::<Vec<_>>(),
        });
        self.send_json(APPLY_WRITES, &body).await?;
        Ok(())
    }

    async fn apply_writes_at(
        &self,
        expected: Option<&StoreRevision>,
        writes: &[RecordWrite],
    ) -> Result<(), StorageError> {
        self.ensure_not_deleted()?;
        let expected = expected.ok_or(StorageError::Config("batch revision is required"))?;
        let current = self.latest_commit_rev().await?;
        if current != expected.as_str() {
            return Err(StorageError::Conflict);
        }
        self.apply_writes(writes).await
    }
}

/// Maps Space XRPC error codes to typed [`StorageError`] values.
fn map_space_error(error: StorageError) -> StorageError {
    match error {
        StorageError::Xrpc {
            status,
            code,
            message,
        } => match code.as_str() {
            "SpaceDeleted" => StorageError::SpaceDeleted,
            "SpaceNotFound" => StorageError::SpaceNotFound,
            "SpaceAlreadyExists" => StorageError::SpaceAlreadyExists,
            "RepoTakendown" => StorageError::RepoTakendown,
            "RepoSuspended" => StorageError::RepoSuspended,
            "RepoDeactivated" => StorageError::RepoDeactivated,
            "InvalidSpaceMac" => StorageError::InvalidSpaceMac,
            "UnsupportedPolicy" | "PolicyMismatch" => StorageError::UnsupportedPolicy,
            "RecordAlreadyExists" => StorageError::AlreadyExists,
            "RecordNotFound" | "RepoNotFound" => StorageError::NotFound,
            "BlobNotFound" => StorageError::BlobNotFound,
            "AccountNotAuthorized" | "AppNotAuthorized" => StorageError::AccountNotAuthorized,
            "NotAuthorized" => StorageError::NotAuthorized,
            _ => StorageError::Xrpc {
                status,
                code,
                message,
            },
        },
        other => other,
    }
}

fn decode_policy(value: Value) -> Result<SpacePolicy, StorageError> {
    serde_json::from_value(value).map_err(|_| StorageError::UnsupportedPolicy)
}

fn decode_jwt_claims(jwt: &str) -> Result<Value, StorageError> {
    let mut parts = jwt.split('.');
    let _header = parts.next().ok_or(StorageError::Auth)?;
    let payload = parts.next().ok_or(StorageError::Auth)?;
    let _signature = parts.next().ok_or(StorageError::Auth)?;
    if parts.next().is_some() {
        return Err(StorageError::Auth);
    }
    let bytes = BASE64URL_NOPAD
        .decode(payload.as_bytes())
        .or_else(|_| BASE64URL.decode(payload.as_bytes()))
        .map_err(|_| StorageError::Auth)?;
    serde_json::from_slice(&bytes).map_err(|_| StorageError::Auth)
}

fn verify_record_cid(reported: &str, expected: &CidCore) -> Result<(), StorageError> {
    if crate::storage::parse_cid(reported)? != *expected {
        return Err(StorageError::CidMismatch);
    }
    Ok(())
}

fn header_text(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

/// Release commit of the reference PDS Spaces implementation verified by the
/// matrix (`@atproto/pds@0.6.1`, `fe4a2fe44c68303678977f40a54aa5656421ab9a`,
/// merged via `atproto#6031` `209184efa72f`). The matrix targets the
/// 2026-12-01 Public Beta release and ages from its verification instant.
pub const SPACE_MATRIX_BRANCH_COMMIT: &str = "fe4a2fe4";

/// The Public Beta release date the matrix targets. Informational only: it is
/// deliberately not the staleness clock, because the facts were verified
/// separately and must age from verification.
pub const SPACE_MATRIX_TARGET_RELEASE_DATE: &str = "2026-12-01";

/// Date the matrix facts were actually verified.
pub const SPACE_MATRIX_CHECKED_DATE: &str = "2026-12-02";

/// `2026-12-02T00:00:00Z` as Unix seconds: the real verification instant.
pub const SPACE_MATRIX_CHECKED_UNIX: i64 = 1_796_169_600;

/// A pinned matrix ages out 30 days after verification. Re-verify before
/// trusting an older matrix.
pub const SPACE_MATRIX_MAX_AGE_SECONDS: i64 = 30 * 24 * 60 * 60;

/// Hosted alpha PDSes retired by the Public Beta rollout.
pub const SPACE_RETIRED_ALPHA_HOSTS: &[&str] = &["spaces-alpha.host.bsky.network"];

/// Lifetime of a `com.atproto.space.authorizeSpaceSync` credential in
/// `@atproto/pds@0.6.1` (`packages/space/src/credential.ts`, `expiresInSec = 600`).
/// Delegation tokens and client attestations expire in 60 seconds with 5-second
/// clock skew (`CLOCK_SKEW_SEC = 5`).
pub const SPACE_TOKEN_LIFETIME_SECONDS: u64 = 600;

/// XRPC methods verified on 2026-12-02 against `@atproto/pds@0.6.1`
/// (`fe4a2fe44c68303678977f40a54aa5656421ab9a`).
pub static SPACE_MATRIX_METHODS: &[&str] = &[
    "com.atproto.space.createSpace",
    "com.atproto.space.getSpace",
    "com.atproto.space.updateSpace",
    "com.atproto.space.deleteSpace",
    "com.atproto.space.listSpaces",
    "com.atproto.space.createRecord",
    "com.atproto.space.putRecord",
    "com.atproto.space.deleteRecord",
    "com.atproto.space.applyWrites",
    "com.atproto.space.clearRecords",
    "com.atproto.space.getRecord",
    "com.atproto.space.listRecords",
    "com.atproto.space.getBlob",
    "com.atproto.space.listBlobs",
    "com.atproto.space.getLatestCommit",
    "com.atproto.space.getRepo",
    "com.atproto.space.importRepo",
    "com.atproto.space.listRepoOps",
    "com.atproto.space.getDelegationToken",
    "com.atproto.space.authorizeSpaceSync",
    "com.atproto.space.confirmRegistration",
    "com.atproto.space.listWriters",
    "com.atproto.space.removeWriter",
    "com.atproto.space.notifyCredentialsRevoked",
    "com.atproto.space.notifyRepoUpdate",
    "com.atproto.space.notifySpaceUpdate",
    "com.atproto.space.exportSpaceMeta",
    "com.atproto.space.importSpaceMeta",
    "com.atproto.repo.uploadBlob",
    "com.atproto.memberspace.putMembers",
    "com.atproto.memberspace.removeMembers",
    "com.atproto.memberspace.listMembers",
];

/// Pinned Spaces Public Beta compatibility facts (SM-36).
///
/// The fields are deliberately static: they describe what this build checked,
/// not what a live PDS advertises. The matrix targets `@atproto/pds@0.6.1`
/// (2026-12-01 Public Beta) and ages from [`SPACE_MATRIX_CHECKED_UNIX`]
/// (2026-12-02), the instant the facts were verified. Age the matrix out with
/// [`SpaceCompatStatus::StaleMatrix`] instead of claiming live compatibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpaceCompat {
    /// Release or branch commit of the reference PDS implementation.
    pub branch_commit: &'static str,
    /// Checked date (`YYYY-MM-DD`).
    pub checked_date: &'static str,
    /// Checked instant as Unix seconds.
    pub checked_unix: i64,
    /// Maximum accepted age in seconds.
    pub max_age_seconds: i64,
    /// XRPC methods present in the checked Lexicon revision.
    pub methods: &'static [&'static str],
    /// `com.atproto.memberspace.policy.publicRead` default.
    pub public_read_default: bool,
    /// `com.atproto.memberspace.policy.publishMembers` default.
    pub publish_members_default: bool,
    /// Confirmed `space_record_blob` isolation from public sync blob methods.
    pub blob_isolation_verified: bool,
    /// Space credential lifetime in seconds.
    pub token_lifetime_seconds: u64,
}

/// The compatibility verdict for one PDS origin and instant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpaceCompatStatus {
    /// The origin (and capabilities, when probed) is eligible and the matrix is fresh.
    Supported(SpaceCompat),
    /// The origin is eligible but the matrix has aged out.
    StaleMatrix(SpaceCompat),
    /// The origin or runtime capabilities do not support Public Beta Spaces.
    UnsupportedHost,
}

impl SpaceCompatStatus {
    /// Returns the pinned matrix, when the host is eligible.
    #[must_use]
    pub fn compat(&self) -> Option<SpaceCompat> {
        match self {
            Self::Supported(compat) | Self::StaleMatrix(compat) => Some(*compat),
            Self::UnsupportedHost => None,
        }
    }

    /// Reports whether the host and matrix are usable without a refresh.
    #[must_use]
    pub fn is_supported(&self) -> bool {
        matches!(self, Self::Supported(_))
    }

    /// Reports whether the host is eligible but the matrix has aged out.
    #[must_use]
    pub fn is_stale(&self) -> bool {
        matches!(self, Self::StaleMatrix(_))
    }

    /// Reports whether the origin or capabilities failed eligibility.
    #[must_use]
    pub fn is_unsupported_host(&self) -> bool {
        matches!(self, Self::UnsupportedHost)
    }
}

/// Returns the pinned matrix.
#[must_use]
pub fn space_compat() -> SpaceCompat {
    SpaceCompat {
        branch_commit: SPACE_MATRIX_BRANCH_COMMIT,
        checked_date: SPACE_MATRIX_CHECKED_DATE,
        checked_unix: SPACE_MATRIX_CHECKED_UNIX,
        max_age_seconds: SPACE_MATRIX_MAX_AGE_SECONDS,
        methods: SPACE_MATRIX_METHODS,
        public_read_default: false,
        publish_members_default: false,
        blob_isolation_verified: true,
        token_lifetime_seconds: SPACE_TOKEN_LIFETIME_SECONDS,
    }
}

/// Evaluates the pinned matrix against `pds_url` at `now_unix` using public
/// origin rules (`allow_private_ca = false`).
///
/// The function performs no I/O. An ineligible origin is
/// [`SpaceCompatStatus::UnsupportedHost`]; an eligible origin whose matrix is
/// older than `checked_unix + max_age_seconds` is
/// [`SpaceCompatStatus::StaleMatrix`]. The boundary instant itself is still
/// supported; staleness requires the clock to be strictly later.
#[must_use]
pub fn space_compat_for(pds_url: &str, now_unix: i64) -> SpaceCompatStatus {
    space_compat_for_with_ca(pds_url, false, now_unix)
}

/// Evaluates the pinned matrix against `pds_url` at `now_unix`, optionally
/// permitting private-CA lab TLDs when `allow_private_ca` is true.
#[must_use]
pub fn space_compat_for_with_ca(
    pds_url: &str,
    allow_private_ca: bool,
    now_unix: i64,
) -> SpaceCompatStatus {
    if space_origin_unsupported_reason(pds_url, allow_private_ca).is_some() {
        return SpaceCompatStatus::UnsupportedHost;
    }
    let compat = space_compat();
    if now_unix > compat.checked_unix.saturating_add(compat.max_age_seconds) {
        SpaceCompatStatus::StaleMatrix(compat)
    } else {
        SpaceCompatStatus::Supported(compat)
    }
}

/// Reports whether `pds_url` passes public Spaces origin validation.
#[must_use]
pub fn space_host_supported(pds_url: &str) -> bool {
    space_unsupported_reason(pds_url).is_none()
}

/// Returns the reason `pds_url` fails public Spaces origin validation.
#[must_use]
pub fn space_unsupported_reason(pds_url: &str) -> Option<&'static str> {
    space_origin_unsupported_reason(pds_url, false)
}

/// Returns the reason `pds_url` fails Spaces origin validation.
///
/// Origin policy: an absolute `https` origin on the default HTTPS port with no
/// credentials, query, fragment, or path; a non-loopback host; not a retired
/// alpha host; and not `.invalid`. When `allow_private_ca` is false, RFC 2606
/// documentation/test domains (`.example`, `example.com`, `example.net`,
/// `example.org`, `.test`) are also rejected; private labs opt in via
/// `--ca-file`.
#[must_use]
pub fn space_origin_unsupported_reason(
    pds_url: &str,
    allow_private_ca: bool,
) -> Option<&'static str> {
    let Ok(url) = Url::parse(pds_url) else {
        return Some("PDS URL is not an absolute URL");
    };
    if url.scheme() != "https" {
        return Some("Spaces requires an HTTPS PDS origin");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Some("PDS URL must not embed credentials");
    }
    if url.query().is_some() || url.fragment().is_some() || !matches!(url.path(), "" | "/") {
        return Some("PDS URL must be a base origin");
    }
    // `Url::parse` removes the scheme's default port, so an explicit `:443`
    // normalizes to `None` and only unverified non-default ports survive.
    if url.port().is_some() {
        return Some("PDS URL must use the default HTTPS port");
    }
    let Some(host) = url.host_str() else {
        return Some("PDS URL has no host");
    };
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        return Some("PDS URL has no host");
    }
    if host == "localhost"
        || host.ends_with(".localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
    {
        return Some("loopback PDS origins cannot host Public Beta Spaces");
    }
    if SPACE_RETIRED_ALPHA_HOSTS.contains(&host.as_str()) {
        return Some("the hosted Spaces alpha PDS is retired");
    }
    if host == "invalid" || host.ends_with(".invalid") {
        return Some("documentation or reserved PDS hosts cannot host Spaces");
    }
    if !allow_private_ca && is_reserved_non_public_host(&host) {
        return Some("reserved test or example PDS hosts require a private CA opt-in");
    }
    None
}

fn is_reserved_non_public_host(host: &str) -> bool {
    host == "example"
        || host.ends_with(".example")
        || matches!(host, "example.com" | "example.net" | "example.org")
        || host.ends_with(".example.com")
        || host.ends_with(".example.net")
        || host.ends_with(".example.org")
        || host == "test"
        || host.ends_with(".test")
}

/// Typed `spacesMigration` object emitted by `/xrpc/_health` in `@atproto/pds@0.6.1`
/// (`atproto#5981`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpacesMigrationHealth {
    /// Publisher migration state (always emitted by `@atproto/pds@0.6.1`).
    pub publisher: String,
    /// Total accounts tracked by the migration, while migration is in progress.
    pub total: Option<u64>,
    /// Accounts whose actor store migration is complete.
    pub stores_migrated: Option<u64>,
    /// Accounts whose `#atproto_kem` key has been published.
    pub keys_published: Option<u64>,
    /// Accounts whose `#atproto_kem` key cannot be published.
    pub unpublishable: Option<u64>,
    /// Deactivated accounts parked until reactivation.
    pub deactivated: Option<u64>,
    /// Accounts whose last key-publication attempt failed.
    pub failing: Option<u64>,
    /// Accounts whose actor-store sweep is failing.
    pub sweep_failing: Option<u64>,
}

/// Raw `/xrpc/_health` fields relevant to Spaces (`atproto#5981`).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Deserialize)]
pub struct SpaceHealth {
    /// `spacesMigration` field, when the host reports one.
    #[serde(rename = "spacesMigration", default)]
    pub spaces_migration: Option<Value>,
}

impl SpaceHealth {
    /// Parses the `spacesMigration` payload when present and valid.
    #[must_use]
    pub fn migration(&self) -> Option<SpacesMigrationHealth> {
        let value = self.spaces_migration.as_ref()?;
        let parsed: SpacesMigrationHealth = serde_json::from_value(value.clone()).ok()?;
        if parsed.publisher.trim().is_empty() {
            return None;
        }
        Some(parsed)
    }

    /// Reports whether `/xrpc/_health` advertises Spaces support.
    #[must_use]
    pub fn supports_spaces(&self) -> bool {
        self.migration().is_some()
    }
}

/// Runtime capabilities gathered from a DID document and PDS `/xrpc/_health`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceCapabilities {
    /// Whether the account's DID document publishes a valid `#atproto_kem` key.
    pub has_atproto_kem: bool,
    /// Parsed `/xrpc/_health` response from the PDS.
    pub health: SpaceHealth,
}

impl SpaceCapabilities {
    /// Extracts `#atproto_kem` presence from `did_document` for `expected_did`
    /// and pairs it with the PDS `health` response.
    #[must_use]
    pub fn from_did_document(
        did_document: &Value,
        expected_did: &str,
        health: SpaceHealth,
    ) -> Self {
        Self {
            has_atproto_kem: keytog_core::star::extract_atproto_kem_key(did_document, expected_did)
                .is_ok(),
            health,
        }
    }
}

/// Evaluates origin policy, runtime `#atproto_kem` + `/xrpc/_health`
/// capabilities, and matrix freshness at `now_unix`.
#[must_use]
pub fn space_compat_for_capabilities(
    pds_url: &str,
    capabilities: &SpaceCapabilities,
    allow_private_ca: bool,
    now_unix: i64,
) -> SpaceCompatStatus {
    if !capabilities.has_atproto_kem || !capabilities.health.supports_spaces() {
        return SpaceCompatStatus::UnsupportedHost;
    }
    space_compat_for_with_ca(pds_url, allow_private_ca, now_unix)
}

/// Probes `/xrpc/_health` for the optional `spacesMigration` signal.
///
/// This helper sends no credentials, follows no redirects, and bounds the
/// response by `max_bytes`.
///
/// # Errors
///
/// Returns [`StorageError::Config`] for an invalid base URL,
/// [`StorageError::Http`] for transport failures, [`StorageError::Xrpc`] for a
/// non-success response, and [`StorageError::InvalidRecord`] for malformed
/// JSON.
pub async fn probe_space_health(
    pds_url: &str,
    timeouts: PdsTimeouts,
    max_bytes: usize,
) -> Result<SpaceHealth, StorageError> {
    probe_space_health_with_ca(pds_url, timeouts, max_bytes, None).await
}

/// Probes `/xrpc/_health` with an optional private CA trust bundle.
///
/// # Errors
///
/// Returns [`StorageError::Config`] for an invalid base URL,
/// [`StorageError::Http`] for transport failures, [`StorageError::Xrpc`] for a
/// non-success response, and [`StorageError::InvalidRecord`] for malformed
/// JSON.
pub async fn probe_space_health_with_ca(
    pds_url: &str,
    timeouts: PdsTimeouts,
    max_bytes: usize,
    ca_trust: Option<&CaTrust>,
) -> Result<SpaceHealth, StorageError> {
    crate::pds::validate_base_url(pds_url)?;
    let builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(timeouts.connect())
        .timeout(timeouts.request());
    let builder = match ca_trust {
        Some(trust) => trust.apply(builder),
        None => builder,
    };
    let client = builder.build().map_err(|_| StorageError::Http)?;
    let url = format!("{}/xrpc/_health", pds_url.trim_end_matches('/'));
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|_| StorageError::Http)?;
    let status = response.status();
    let bytes = read_bounded(response, max_bytes).await?;
    if !status.is_success() {
        let (code, message) = parse_xrpc_error(&bytes);
        return Err(StorageError::Xrpc {
            status: status.as_u16(),
            code,
            message,
        });
    }
    serde_json::from_slice(&bytes).map_err(|_| StorageError::InvalidRecord)
}

/// Probes `/xrpc/_health` and evaluates full runtime Spaces compatibility
/// against `did_document`, `expected_did`, origin policy, and `now_unix`.
///
/// # Errors
///
/// Propagates HTTP, XRPC, and JSON decoding errors from
/// [`probe_space_health_with_ca`].
pub async fn probe_space_capabilities(
    pds_url: &str,
    did_document: &Value,
    expected_did: &str,
    timeouts: PdsTimeouts,
    max_bytes: usize,
    ca_trust: Option<&CaTrust>,
    now_unix: i64,
) -> Result<SpaceCompatStatus, StorageError> {
    let health = probe_space_health_with_ca(pds_url, timeouts, max_bytes, ca_trust).await?;
    let capabilities = SpaceCapabilities::from_did_document(did_document, expected_did, health);
    Ok(space_compat_for_capabilities(
        pds_url,
        &capabilities,
        ca_trust.is_some(),
        now_unix,
    ))
}

#[derive(Deserialize)]
struct SpaceResponse {
    space: String,
}

#[derive(Deserialize)]
struct SpacePolicyResponse {
    space: String,
    policy: Option<Value>,
}

#[derive(Deserialize)]
struct SpaceView {
    space: String,
    #[serde(rename = "repoRev")]
    repo_rev: Option<String>,
    #[serde(rename = "spaceRev")]
    space_rev: Option<String>,
}

#[derive(Deserialize)]
struct ListSpacesResponse {
    spaces: Vec<SpaceView>,
}

#[derive(Deserialize)]
struct RecordResponse {
    uri: String,
    cid: String,
    value: Option<Value>,
}

#[derive(Deserialize)]
struct ListRecord {
    #[serde(default)]
    collection: Option<String>,
    rkey: String,
    cid: String,
    #[serde(default)]
    value: Option<Value>,
}

#[derive(Deserialize)]
struct ListRecordsResponse {
    records: Vec<ListRecord>,
    cursor: Option<String>,
}

#[derive(Deserialize)]
struct ListMembersResponse {
    members: Vec<SpaceMember>,
    cursor: Option<String>,
}

#[derive(Deserialize)]
struct UploadBlobResponse {
    blob: Value,
}

#[derive(Deserialize)]
struct DelegationResponse {
    token: String,
}

#[derive(Deserialize)]
struct CredentialResponse {
    credential: String,
    #[serde(rename = "spaceRev")]
    space_rev: Option<String>,
}

#[derive(Deserialize)]
struct CommitResponse {
    ver: u64,
    repo: String,
    space: String,
    rev: String,
}

#[derive(Deserialize)]
struct LatestCommitResponse {
    commit: CommitResponse,
}
