//! Owner-only JSON vault configuration and protected secret inputs.
//!
//! The vault file pins enrollment values: vault ID, repository DID, PDS URL,
//! namespace, TAK and principal device keys, recovery public key, and local
//! checkpoint paths. It never contains secret material. Secrets come from
//! protected files or stdin and are held in zeroizing buffers.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use keytog_core::container::VaultId;
use keytog_core::keys::{XWING_PUBLIC_KEY_LEN, XWingPublicKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::CliError;

/// Version of the vault file format.
pub const VAULT_VERSION: u32 = 1;
/// Compiled-in placeholder namespace. Production writes are blocked.
pub const PLACEHOLDER_NAMESPACE: &str = "dev.keytog";
/// Exact copy shown when a vault is placed in a Space.
pub const SPACE_CONFIDENTIALITY_CAVEAT: &str =
    "Access control only. The Space host can still read the bytes.";
/// Canonical standard-base64 alphabet.
const BASE64: data_encoding::Encoding = data_encoding::BASE64;
/// Maximum vault file size accepted from disk.
pub const VAULT_FILE_LIMIT: usize = 64 * 1024;
/// Maximum signer file size accepted from disk.
pub const SIGNER_FILE_LIMIT: usize = 16 * 1024;
/// Maximum protected secret text (base64 seeds and tokens) accepted from disk.
pub const SECRET_TEXT_LIMIT: usize = 4 * 1024;
/// Maximum recovery-share file size accepted from disk.
pub const RECOVERY_SHARE_LIMIT: usize = 4 * 1024;
/// Maximum backup manifest size accepted from disk (64 MiB, matching
/// `keytog_core::backup::BackupLimits::DEFAULT.max_manifest_bytes`).
pub const BACKUP_MANIFEST_LIMIT: usize = 64 * 1024 * 1024;
/// Default cap for callers that do not supply a format-specific limit.
const DEFAULT_OWNER_ONLY_LIMIT: usize = VAULT_FILE_LIMIT;

/// Intended ATProto placement metadata recorded by `vault init`.
///
/// Zone data operations always use the local replica in this release; the
/// placement is reported by `doctor`/`status` and reserved for a future
/// PDS-backed zone-data session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum StoragePlacement {
    /// Public ATProto repository storage.
    #[default]
    Public,
    /// ATProto Space storage (access control, not confidentiality).
    Space,
}

impl StoragePlacement {
    /// Returns the serialized name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Space => "space",
        }
    }
}

/// The pinned local vault configuration.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VaultConfig {
    /// Format version; must be [`VAULT_VERSION`].
    pub version: u32,
    /// Stable vault identifier.
    pub vault_id: String,
    /// Repository DID that owns every record.
    pub repository_did: String,
    /// PDS base URL.
    pub pds_url: String,
    /// Space DID when the vault is Space-hosted.
    #[serde(default)]
    pub space_did: Option<String>,
    /// Selected storage placement. Older vaults without the field load as
    /// [`StoragePlacement::Public`].
    #[serde(default)]
    pub storage: StoragePlacement,
    /// Why `vault init` fell back from Space to public storage, when it did.
    #[serde(default)]
    pub storage_fallback_reason: Option<String>,
    /// Whether this vault was explicitly initialized to write `dev.keytog.*`
    /// placeholder records. Defaults to `false` for older vaults.
    #[serde(default)]
    pub allow_placeholder_namespace: bool,
    /// Record namespace.
    pub namespace: String,
    /// Pinned Town Authentication Key `did:key`.
    pub tak_did_key: String,
    /// Pinned principal device `did:key`.
    pub principal_device_did_key: String,
    /// Standard-base64 XWing recovery public key.
    pub pk_recovery: String,
    /// Local replica root.
    pub replica_path: PathBuf,
    /// Town anchor log.
    pub anchor_path: PathBuf,
    /// Castle head checkpoint log.
    pub castle_checkpoint_path: PathBuf,
    /// Keep head checkpoint log.
    pub keep_checkpoint_path: PathBuf,
    /// Keep index checkpoint log.
    pub keep_index_path: PathBuf,
    /// Recovery share set identifier.
    #[serde(default)]
    pub recovery_set_id: Option<String>,
    /// Recovery threshold.
    #[serde(default)]
    pub recovery_threshold: u8,
    /// Recovery share count.
    #[serde(default)]
    pub recovery_share_count: u8,
    /// Human labels for the recovery holders.
    #[serde(default)]
    pub recovery_holders: Vec<String>,
    /// Last successful restore drill timestamp.
    #[serde(default)]
    pub last_restore_drill_at: Option<String>,
    /// Last backup verification timestamp.
    #[serde(default)]
    pub last_backup_verified_at: Option<String>,
    /// Last verified backup manifest.
    #[serde(default)]
    pub last_backup_manifest_path: Option<PathBuf>,
}

impl VaultConfig {
    /// Validates pinned values and path shapes.
    ///
    /// Relative paths are rejected: a non-TTY process cannot resolve them
    /// unambiguously. Symlinked or non-absolute paths are reported as config
    /// errors.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] with exit code `config` for any invalid field.
    pub fn validate(&self) -> Result<(), CliError> {
        if self.version != VAULT_VERSION {
            return Err(CliError::config("unsupported vault format version"));
        }
        parse_vault_id(&self.vault_id)?;
        if self.repository_did.is_empty()
            || self.repository_did.len() > 256
            || self.repository_did.chars().any(char::is_control)
        {
            return Err(CliError::config("invalid repository DID"));
        }
        if self.namespace.is_empty() || self.namespace.chars().any(char::is_control) {
            return Err(CliError::config("invalid namespace"));
        }
        if let Some(space_did) = &self.space_did {
            keytog_atproto::validate_repository_did(space_did)
                .map_err(|_| CliError::config("invalid Space DID"))?;
        }
        if self.storage == StoragePlacement::Space && self.space_did.is_none() {
            return Err(CliError::config(
                "Space storage requires a pinned Space DID",
            ));
        }
        if let Some(reason) = &self.storage_fallback_reason
            && (reason.is_empty() || reason.chars().any(char::is_control) || reason.len() > 512)
        {
            return Err(CliError::config("invalid storage fallback reason"));
        }
        if self.tak_did_key.is_empty() || self.principal_device_did_key.is_empty() {
            return Err(CliError::config("missing pinned key"));
        }
        if self.recovery_threshold == 0
            || self.recovery_share_count == 0
            || self.recovery_threshold > self.recovery_share_count
        {
            return Err(CliError::config("invalid recovery threshold"));
        }
        let recovery = decode_pk_recovery(&self.pk_recovery)?;
        XWingPublicKey::try_from(recovery.as_slice())
            .map_err(|_| CliError::config("invalid pkRecovery"))?;
        for path in [
            &self.replica_path,
            &self.anchor_path,
            &self.castle_checkpoint_path,
            &self.keep_checkpoint_path,
            &self.keep_index_path,
        ] {
            if !path.is_absolute() {
                return Err(CliError::config("vault paths must be absolute"));
            }
        }
        Ok(())
    }

    /// Reports whether the configured namespace is the compiled
    /// `dev.keytog.*` placeholder.
    #[must_use]
    pub fn is_placeholder_namespace(&self) -> bool {
        self.namespace == PLACEHOLDER_NAMESPACE || self.namespace.starts_with("dev.keytog.")
    }

    /// Rejects production writes and placeholder writes that the vault was not
    /// explicitly initialized to allow.
    ///
    /// A missing `allowPlaceholderNamespace` field loads as `false`, so an
    /// older vault keeps writing blocked until it is replaced. This method is
    /// used by every mutating session; read-only reports do not call it.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] with exit code `config`.
    pub fn require_writable_namespace(&self, production: bool) -> Result<(), CliError> {
        if production {
            return Err(CliError::config(
                "production writes are blocked while the dev.keytog namespace is compiled in",
            ));
        }
        if self.is_placeholder_namespace() {
            if !self.allow_placeholder_namespace {
                return Err(CliError::config(
                    "dev.keytog.* placeholder writes require a vault initialized with --allow-placeholder-namespace",
                ));
            }
            return Ok(());
        }
        Err(CliError::config(
            "unsupported namespace; the dev.keytog placeholder is compiled in",
        ))
    }

    /// Validates the namespace for a read-only session.
    ///
    /// Reads are allowed on a placeholder vault even when writes were not
    /// enabled; only `--production` fails closed. Mutating sessions must call
    /// [`VaultConfig::require_writable_namespace`] instead.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] with exit code `config` when `--production` is set
    /// while the placeholder is compiled in.
    pub fn require_readable_namespace(&self, production: bool) -> Result<(), CliError> {
        if production {
            return Err(CliError::config(
                "production writes are blocked while the dev.keytog namespace is compiled in",
            ));
        }
        Ok(())
    }

    /// Prints the prominent placeholder warning on every mutating session.
    pub fn warn_placeholder_namespace(&self) {
        if self.is_placeholder_namespace() && self.allow_placeholder_namespace {
            eprintln!(
                "keytog: WARNING: writing dev.keytog.* placeholder records; this namespace is not production-safe"
            );
        }
    }

    /// Returns the parsed vault identifier.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] with exit code `config` when the text is malformed.
    pub fn vault_id_parsed(&self) -> Result<VaultId, CliError> {
        parse_vault_id(&self.vault_id)
    }

    /// Serializes the configuration as canonical JSON with a trailing newline.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] on serialization failure.
    pub fn to_json(&self) -> Result<Vec<u8>, CliError> {
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

/// Reads and validates an owner-only vault file without following symlinks.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `config` for a missing, symlinked,
/// non-regular, group/world-accessible, or malformed file.
pub fn open_vault(path: &Path) -> Result<VaultConfig, CliError> {
    let bytes = read_owner_only(path, "vault file")?;
    let config: VaultConfig = serde_json::from_slice(bytes.as_slice())
        .map_err(|_| CliError::config("malformed vault file"))?;
    config.validate()?;
    Ok(config)
}

/// Returns the destination directory, treating an empty parent as the current
/// directory so a bare relative file name works.
pub(crate) fn parent_directory(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// Writes a new vault file atomically without clobbering an existing path.
///
/// The file is staged owner-only (`0600`), fully written and `fsync`ed, then
/// published by hard link. An existing path is never replaced.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `conflict` when the path exists and
/// `internal` for I/O failures.
pub fn write_new_vault(path: &Path, config: &VaultConfig) -> Result<(), CliError> {
    config.validate()?;
    let parent = parent_directory(path);
    if !parent.is_dir() {
        return Err(CliError::config("vault parent directory is missing"));
    }
    if path.exists() {
        return Err(CliError::conflict("vault file already exists"));
    }
    let bytes = Zeroizing::new(config.to_json()?);
    write_new_owner_only(path, bytes.as_slice(), "vault file")?;
    Ok(())
}

/// A vault replacement staged in the target directory and published by an
/// atomic rename.
///
/// Dropping an unpublished value removes the temporary file. The target must be
/// a regular file (or absent); symlinks are refused.
pub struct StagedVault {
    temp: PathBuf,
    target: PathBuf,
    published: bool,
}

impl StagedVault {
    /// Atomically replaces the target with the staged file.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] with exit code `config` for an unsafe target or
    /// `internal` for an I/O failure. The temporary file is removed on failure.
    pub fn publish(mut self) -> Result<(), CliError> {
        if let Ok(metadata) = std::fs::symlink_metadata(&self.target)
            && !metadata.file_type().is_file()
        {
            return Err(CliError::config("vault path is not a regular file"));
        }
        std::fs::rename(&self.temp, &self.target)
            .map_err(|error| CliError::internal(format!("cannot publish vault file: {error}")))?;
        sync_parent(&self.target)?;
        self.published = true;
        Ok(())
    }
}

impl Drop for StagedVault {
    fn drop(&mut self) {
        if !self.published {
            let _ = std::fs::remove_file(&self.temp);
        }
    }
}

/// Stages a new vault file beside `path` for an atomic replacement.
///
/// The staged file is owner-only and is never published by this function; call
/// [`StagedVault::publish`] after the operation that must commit first.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `config` for an invalid configuration or
/// unsafe target and `internal` for an I/O failure.
pub fn stage_vault_replace(path: &Path, config: &VaultConfig) -> Result<StagedVault, CliError> {
    config.validate()?;
    let parent = parent_directory(path);
    if !parent.is_dir() {
        return Err(CliError::config("vault parent directory is missing"));
    }
    if let Ok(metadata) = std::fs::symlink_metadata(path)
        && !metadata.file_type().is_file()
    {
        return Err(CliError::config("vault path is not a regular file"));
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| CliError::config("vault path has no file name"))?;
    let bytes = Zeroizing::new(config.to_json()?);
    for attempt in 0..16u32 {
        let temp = parent.join(format!(".{name}.staged-{}-{attempt}", std::process::id()));
        if temp.exists() {
            continue;
        }
        match write_new_owner_only(&temp, bytes.as_slice(), "vault file") {
            Ok(()) => {
                return Ok(StagedVault {
                    temp,
                    target: path.to_path_buf(),
                    published: false,
                });
            }
            Err(error) if error.code() == crate::error::ExitCode::Conflict => continue,
            Err(error) => return Err(error),
        }
    }
    Err(CliError::internal("cannot stage the vault file"))
}

/// Reads an owner-only regular file without following a symlink.
///
/// The default cap is [`VAULT_FILE_LIMIT`]. Prefer
/// [`read_owner_only_bounded`] for formats with a smaller cap.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `config` for an unsafe file,
/// `resource-limit` when the file exceeds the default cap, and `internal` for
/// I/O failures.
pub fn read_owner_only(path: &Path, label: &str) -> Result<Zeroizing<Vec<u8>>, CliError> {
    read_owner_only_bounded(path, label, DEFAULT_OWNER_ONLY_LIMIT)
}

/// Reads an owner-only regular file without following a symlink and rejects
/// input larger than `limit` bytes.
///
/// The descriptor is validated before any read, and the read is capped at
/// `limit + 1` bytes so a file that grows after validation cannot exhaust
/// memory. Oversize input returns exit code `resource-limit`; an unsafe file
/// returns `config`.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `config` for an unsafe file,
/// `resource-limit` for oversize input, and `internal` for I/O failures.
pub fn read_owner_only_bounded(
    path: &Path,
    label: &str,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let file = open_owner_only(path, label)?;
    read_bounded(file, label, limit)
}

/// Reads at most `limit` bytes from `reader`.
pub(crate) fn read_bounded(
    reader: impl Read,
    label: &str,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let cap = u64::try_from(limit.saturating_add(1)).map_err(|_| {
        CliError::new(
            crate::error::ExitCode::ResourceLimit,
            "read limit is invalid",
        )
    })?;
    let mut bytes = Zeroizing::new(Vec::new());
    reader
        .take(cap)
        .read_to_end(bytes.as_mut())
        .map_err(|error| CliError::internal(format!("cannot read {label}: {error}")))?;
    if bytes.len() > limit {
        return Err(CliError::new(
            crate::error::ExitCode::ResourceLimit,
            format!("{label} exceeds the read limit"),
        ));
    }
    Ok(bytes)
}

/// A protected file staged beside its destination.
///
/// Dropping an unpublished value removes the temporary file. [`publish`]
/// hard-links the staged file onto the destination, which refuses to replace an
/// existing name.
///
/// [`publish`]: StagedFile::publish
pub(crate) struct StagedFile {
    temp: PathBuf,
    target: PathBuf,
    label: String,
    published: bool,
}

impl StagedFile {
    /// Atomically replaces the target with the staged file.
    ///
    /// A symlink or non-regular target is refused. The staged file is
    /// owner-only (`0600`) and the parent directory is synced after the rename.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] with exit code `config` for an unsafe target and
    /// `internal` for an I/O failure.
    pub(crate) fn replace(mut self) -> Result<(), CliError> {
        if let Ok(metadata) = std::fs::symlink_metadata(&self.target)
            && !metadata.file_type().is_file()
        {
            return Err(CliError::config(format!(
                "{} path is not a regular file",
                self.label
            )));
        }
        std::fs::rename(&self.temp, &self.target).map_err(|error| {
            CliError::internal(format!("cannot publish {}: {error}", self.label))
        })?;
        sync_parent(&self.target)?;
        self.published = true;
        Ok(())
    }

    /// Publishes the staged file without replacing an existing path.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] with exit code `conflict` when the target exists
    /// and `internal` for an I/O failure. The temporary file is removed on
    /// failure.
    pub(crate) fn publish(mut self) -> Result<(), CliError> {
        match std::fs::hard_link(&self.temp, &self.target) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(CliError::conflict(format!("{} already exists", self.label)));
            }
            Err(error) => {
                return Err(CliError::internal(format!(
                    "cannot publish {}: {error}",
                    self.label
                )));
            }
        }
        std::fs::remove_file(&self.temp).map_err(|error| {
            CliError::internal(format!("cannot remove staged {}: {error}", self.label))
        })?;
        self.published = true;
        sync_parent(&self.target)
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if !self.published {
            let _ = std::fs::remove_file(&self.temp);
        }
    }
}

/// Stages `bytes` in an owner-only temporary file beside `path`.
///
/// The file is fully written and `fsync`ed before return. The target is not
/// created or replaced until [`StagedFile::publish`].
///
/// # Errors
///
/// Returns [`CliError`] with exit code `config` for a missing parent or file
/// name and `internal` for an I/O failure.
pub(crate) fn stage_owner_only(
    path: &Path,
    bytes: &[u8],
    label: &str,
) -> Result<StagedFile, CliError> {
    let parent = parent_directory(path);
    if !parent.is_dir() {
        return Err(CliError::config(format!(
            "{label} parent directory is missing"
        )));
    }
    if path.file_name().is_none() {
        return Err(CliError::config(format!("{label} path has no file name")));
    }
    for _ in 0..16u32 {
        // Random names keep a shared destination directory from predicting the
        // staged path that `hard_link` later publishes.
        let mut suffix = [0u8; 16];
        getrandom::fill(&mut suffix)
            .map_err(|_| CliError::internal(format!("cannot generate staged {label} name")))?;
        let temp = parent.join(format!(
            ".keytog-staged-{}.tmp",
            data_encoding::HEXLOWER.encode(&suffix)
        ));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
            options.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = match options.open(&temp) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(CliError::internal(format!(
                    "cannot create {label}: {error}"
                )));
            }
        };
        let staged = StagedFile {
            temp,
            target: path.to_path_buf(),
            label: label.to_string(),
            published: false,
        };
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|error| CliError::internal(format!("cannot write {label}: {error}")))?;
        drop(file);
        return Ok(staged);
    }
    Err(CliError::internal(format!("cannot stage {label}")))
}

/// Preflights a new owner-only output without creating it.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `config` when the parent is missing and
/// `conflict` when the path already exists.
pub fn preflight_new_owner_only(path: &Path, label: &str) -> Result<(), CliError> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    if !parent.is_dir() {
        return Err(CliError::config(format!(
            "{label} parent directory is missing"
        )));
    }
    if path.file_name().is_none() {
        return Err(CliError::config(format!("{label} path has no file name")));
    }
    match std::fs::symlink_metadata(path) {
        Ok(_) => return Err(CliError::conflict(format!("{label} already exists"))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(CliError::internal(format!(
                "cannot inspect {label}: {error}"
            )));
        }
    }
    Ok(())
}

/// Writes a new owner-only file atomically without clobbering an existing path.
///
/// The bytes are staged owner-only (`0600`), written and `fsync`ed, then
/// published by hard link. An existing path is never replaced.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `conflict` when the path exists,
/// `config` for an unsafe destination, and `internal` for I/O failures.
pub fn write_new_owner_only(path: &Path, bytes: &[u8], label: &str) -> Result<(), CliError> {
    stage_owner_only(path, bytes, label)?.publish()
}

/// Atomically replaces an owner-only file.
///
/// The bytes are staged owner-only (`0600`), written and `fsync`ed, then
/// published by atomic rename. A symlink or non-regular target is refused.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `config` for an unsafe destination and
/// `internal` for I/O failures.
pub(crate) fn write_replace_owner_only(
    path: &Path,
    bytes: &[u8],
    label: &str,
) -> Result<(), CliError> {
    stage_owner_only(path, bytes, label)?.replace()
}

/// Opens a regular file without following symlinks or blocking on a FIFO.
///
/// Nonblocking open plus descriptor validation means a FIFO, socket, or device
/// is rejected after `open(2)` returns instead of waiting for a writer.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `config` when the file is a symlink or
/// not a regular file and `internal` for I/O failures.
pub(crate) fn open_regular_no_follow(path: &Path, label: &str) -> Result<std::fs::File, CliError> {
    let file = open_read_no_follow(path, label)?;
    let metadata = file
        .metadata()
        .map_err(|_| CliError::config(format!("cannot inspect {label}")))?;
    if !metadata.is_file() {
        return Err(CliError::config(format!("{label} is not a regular file")));
    }
    Ok(file)
}

fn open_read_no_follow(path: &Path, label: &str) -> Result<std::fs::File, CliError> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options
        .open(path)
        .map_err(|_| CliError::config(format!("cannot open {label}")))
}

/// Opens an owner-only regular file without following symlinks or blocking on
/// a FIFO.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `config` when the file is a symlink,
/// not a regular file, not owned by the effective user, or group/world
/// accessible.
pub fn open_owner_only(path: &Path, label: &str) -> Result<std::fs::File, CliError> {
    let file = open_read_no_follow(path, label)?;
    let metadata = file
        .metadata()
        .map_err(|_| CliError::config(format!("cannot inspect {label}")))?;
    validate_owner_only_metadata(&metadata, label)?;
    Ok(file)
}

fn validate_owner_only_metadata(metadata: &std::fs::Metadata, label: &str) -> Result<(), CliError> {
    if !metadata.is_file() {
        return Err(CliError::config(format!("{label} is not a regular file")));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !uid_is_effective_owner(metadata.uid(), rustix::process::geteuid().as_raw()) {
            return Err(CliError::config(format!(
                "{label} is not owned by the effective user"
            )));
        }
        if metadata.mode() & 0o077 != 0 {
            return Err(CliError::config(format!(
                "{label} must be owner-only (0600)"
            )));
        }
    }
    Ok(())
}

#[cfg(unix)]
const fn uid_is_effective_owner(uid: u32, effective_uid: u32) -> bool {
    uid == effective_uid
}

/// Reads a protected secret text file and trims one trailing newline.
///
/// The default cap is [`SECRET_TEXT_LIMIT`].
///
/// # Errors
///
/// Returns [`CliError`] with exit code `config` for an unsafe or empty file and
/// `resource-limit` for oversize input.
pub fn read_secret_text(path: &Path, label: &str) -> Result<Zeroizing<String>, CliError> {
    read_secret_text_bounded(path, label, SECRET_TEXT_LIMIT)
}

/// Reads a protected secret text file with an explicit byte cap.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `config` for an unsafe or empty file and
/// `resource-limit` for oversize input.
pub fn read_secret_text_bounded(
    path: &Path,
    label: &str,
    limit: usize,
) -> Result<Zeroizing<String>, CliError> {
    let bytes = read_owner_only_bounded(path, label, limit)?;
    let text = std::str::from_utf8(bytes.as_slice())
        .map_err(|_| CliError::config(format!("{label} is not UTF-8")))?;
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
    if trimmed.is_empty() {
        return Err(CliError::config(format!("{label} is empty")));
    }
    Ok(Zeroizing::new(trimmed.to_string()))
}

/// Parses a canonical hyphenated vault ID.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `config` for malformed text.
pub fn parse_vault_id(text: &str) -> Result<VaultId, CliError> {
    let compact: String = text.chars().filter(|character| *character != '-').collect();
    if compact.len() != 32
        || !compact
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    {
        return Err(CliError::config("invalid vault ID"));
    }
    let mut bytes = [0u8; 16];
    for (index, chunk) in compact.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let pair = std::str::from_utf8(chunk).map_err(|_| CliError::config("invalid vault ID"))?;
        bytes[index] =
            u8::from_str_radix(pair, 16).map_err(|_| CliError::config("invalid vault ID"))?;
    }
    Ok(VaultId::new(bytes))
}

/// Decodes the standard-base64 recovery public key.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `config` for malformed or wrong-length
/// input.
pub fn decode_pk_recovery(text: &str) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let bytes = BASE64
        .decode(text.as_bytes())
        .map_err(|_| CliError::config("invalid pkRecovery base64"))?;
    if bytes.len() != XWING_PUBLIC_KEY_LEN {
        return Err(CliError::config("invalid pkRecovery length"));
    }
    Ok(Zeroizing::new(bytes))
}

/// Encodes bytes as canonical standard base64.
#[must_use]
pub fn encode_base64(bytes: &[u8]) -> String {
    BASE64.encode(bytes)
}

fn sync_parent(path: &Path) -> Result<(), CliError> {
    sync_directory(&parent_directory(path))
}

/// Flushes one directory entry set to stable storage.
pub(crate) fn sync_directory(path: &Path) -> Result<(), CliError> {
    #[cfg(unix)]
    {
        let directory = std::fs::File::open(path)
            .map_err(|error| CliError::internal(format!("cannot open directory: {error}")))?;
        directory
            .sync_all()
            .map_err(|error| CliError::internal(format!("cannot sync directory: {error}")))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs;
    use std::io::Cursor;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "keytog-vault-read-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).expect("temp dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    fn write_with_mode(path: &Path, bytes: &[u8], mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::write(path, bytes).expect("write test file");
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("test file mode");
    }

    fn directory_names(path: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(path)
            .expect("read test directory")
            .map(|entry| {
                entry
                    .expect("directory entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    fn sample() -> VaultConfig {
        VaultConfig {
            version: VAULT_VERSION,
            vault_id: "0192f03a-7c8b-7000-8000-112233445566".into(),
            repository_did: "did:plc:abcdefghijklmnopqrstuvwx".into(),
            pds_url: "https://example.invalid".into(),
            space_did: None,
            storage: StoragePlacement::Public,
            storage_fallback_reason: None,
            allow_placeholder_namespace: false,
            namespace: PLACEHOLDER_NAMESPACE.into(),
            tak_did_key: "did:key:zDnae".into(),
            principal_device_did_key: "did:key:zDnaf".into(),
            pk_recovery: encode_base64(&[7u8; XWING_PUBLIC_KEY_LEN]),
            replica_path: PathBuf::from("/tmp/replica"),
            anchor_path: PathBuf::from("/tmp/anchors.jsonl"),
            castle_checkpoint_path: PathBuf::from("/tmp/castle.jsonl"),
            keep_checkpoint_path: PathBuf::from("/tmp/keep.head.jsonl"),
            keep_index_path: PathBuf::from("/tmp/keep.index.jsonl"),
            recovery_set_id: None,
            recovery_threshold: 3,
            recovery_share_count: 5,
            recovery_holders: Vec::new(),
            last_restore_drill_at: None,
            last_backup_verified_at: None,
            last_backup_manifest_path: None,
        }
    }

    #[test]
    fn vault_id_round_trip() {
        let id = parse_vault_id("0192f03a-7c8b-7000-8000-112233445566").expect("parse");
        assert_eq!(
            keytog_core::town::vault_id_to_string(id),
            "0192f03a-7c8b-7000-8000-112233445566"
        );
    }

    #[test]
    fn relative_paths_are_rejected() {
        let mut config = sample();
        config.replica_path = PathBuf::from("relative");
        assert!(config.validate().is_err());
    }

    #[test]
    fn production_namespace_is_blocked() {
        let mut config = sample();
        config.allow_placeholder_namespace = true;
        assert!(config.require_writable_namespace(true).is_err());
        let mut config = sample();
        config.namespace = "com.example".into();
        assert!(config.require_writable_namespace(false).is_err());
    }

    #[test]
    fn placeholder_writes_require_the_init_flag() {
        let mut config = sample();
        assert!(config.is_placeholder_namespace());
        assert!(matches!(
            config.require_writable_namespace(false),
            Err(error) if error.code() == crate::error::ExitCode::Config
        ));
        config.allow_placeholder_namespace = true;
        assert!(config.require_writable_namespace(false).is_ok());
    }

    #[test]
    fn older_vaults_default_to_public_storage_and_blocked_placeholder_writes() {
        let mut value = serde_json::to_value(sample()).expect("json");
        let object = value.as_object_mut().expect("object");
        object.remove("storage");
        object.remove("storageFallbackReason");
        object.remove("allowPlaceholderNamespace");
        let config: VaultConfig = serde_json::from_value(value).expect("older vault");
        assert_eq!(config.storage, StoragePlacement::Public);
        assert_eq!(config.storage_fallback_reason, None);
        assert!(!config.allow_placeholder_namespace);
        assert!(config.require_writable_namespace(false).is_err());
    }

    #[test]
    fn space_storage_requires_a_valid_space_did() {
        let mut config = sample();
        config.storage = StoragePlacement::Space;
        assert!(config.validate().is_err());
        config.space_did = Some("not-a-did".into());
        assert!(config.validate().is_err());
        config.space_did = Some("did:plc:abcdefghijklmnopqrstuvwx".into());
        assert!(config.validate().is_ok());
    }

    #[test]
    fn space_caveat_is_exact() {
        assert_eq!(
            SPACE_CONFIDENTIALITY_CAVEAT,
            "Access control only. The Space host can still read the bytes."
        );
    }

    #[test]
    fn bounded_read_accepts_exactly_the_limit_and_rejects_one_more() {
        let exact = read_bounded(Cursor::new(vec![7u8; 16]), "secret text", 16).expect("exact");
        assert_eq!(exact.len(), 16);
        let error =
            read_bounded(Cursor::new(vec![7u8; 17]), "secret text", 16).expect_err("oversize");
        assert_eq!(error.code(), crate::error::ExitCode::ResourceLimit);
    }

    #[cfg(unix)]
    #[test]
    fn owner_only_read_rejects_a_symlink() {
        let dir = TempDir::new();
        let target = dir.path().join("target.json");
        write_with_mode(&target, b"{}", 0o600);
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        let error =
            read_owner_only_bounded(&link, "vault file", VAULT_FILE_LIMIT).expect_err("symlink");
        assert_eq!(error.code(), crate::error::ExitCode::Config);
    }

    #[cfg(unix)]
    #[test]
    fn owner_only_read_rejects_group_access() {
        let dir = TempDir::new();
        let path = dir.path().join("vault.json");
        write_with_mode(&path, b"{}", 0o644);
        let error = read_owner_only_bounded(&path, "vault file", VAULT_FILE_LIMIT)
            .expect_err("group access");
        assert_eq!(error.code(), crate::error::ExitCode::Config);
    }

    #[cfg(unix)]
    #[test]
    fn owner_only_read_rejects_a_directory() {
        let dir = TempDir::new();
        let error = read_owner_only_bounded(dir.path(), "vault file", VAULT_FILE_LIMIT)
            .expect_err("directory");
        assert_eq!(error.code(), crate::error::ExitCode::Config);
    }

    #[cfg(unix)]
    #[test]
    fn owner_only_read_accepts_the_effective_owner() {
        let dir = TempDir::new();
        let path = dir.path().join("vault.json");
        write_with_mode(&path, b"{}", 0o600);
        assert_eq!(
            read_owner_only_bounded(&path, "vault file", VAULT_FILE_LIMIT)
                .expect("owner-only file")
                .as_slice(),
            b"{}"
        );
        assert!(uid_is_effective_owner(501, 501));
        assert!(!uid_is_effective_owner(501, 502));
    }

    #[cfg(unix)]
    #[test]
    fn owner_only_read_rejects_a_different_owner_when_privileged() {
        if rustix::process::geteuid().as_raw() != 0 {
            // A non-root process cannot create a 0600 file owned by another
            // user, so the pure owner predicate above covers this branch.
            return;
        }
        let dir = TempDir::new();
        let path = dir.path().join("vault.json");
        write_with_mode(&path, b"{}", 0o600);
        std::os::unix::fs::chown(&path, Some(1), None).expect("chown");
        let error = read_owner_only_bounded(&path, "vault file", VAULT_FILE_LIMIT)
            .expect_err("foreign owner");
        assert_eq!(error.code(), crate::error::ExitCode::Config);
    }

    #[cfg(unix)]
    #[test]
    fn valid_vault_over_the_format_limit_is_a_resource_limit() {
        let dir = TempDir::new();
        let path = dir.path().join("vault.json");
        let mut bytes = sample().to_json().expect("vault json");
        bytes.extend(std::iter::repeat_n(b' ', VAULT_FILE_LIMIT));
        write_with_mode(&path, &bytes, 0o600);
        let error = open_vault(&path).expect_err("oversize vault");
        assert_eq!(error.code(), crate::error::ExitCode::ResourceLimit);
    }

    #[test]
    fn backup_manifest_limit_matches_the_core_default() {
        assert_eq!(
            BACKUP_MANIFEST_LIMIT,
            usize::try_from(keytog_core::backup::BackupLimits::DEFAULT.max_manifest_bytes)
                .expect("core manifest limit fits usize")
        );
    }

    #[cfg(unix)]
    #[test]
    fn secret_text_over_the_format_limit_is_a_resource_limit() {
        let dir = TempDir::new();
        let path = dir.path().join("secret.txt");
        write_with_mode(&path, &[b'a'; SECRET_TEXT_LIMIT + 1], 0o600);
        let error = read_secret_text(&path, "secret text").expect_err("oversize secret");
        assert_eq!(error.code(), crate::error::ExitCode::ResourceLimit);
    }

    #[test]
    fn staged_owner_only_file_dropped_before_publish_leaves_no_paths() {
        let dir = TempDir::new();
        let target = dir.path().join("out.json");
        let staged = stage_owner_only(&target, b"secret", "private output").expect("stage");
        assert!(!target.exists());
        let names = directory_names(dir.path());
        assert_eq!(names.len(), 1, "{names:?}");
        assert!(
            names[0].starts_with(".keytog-staged-"),
            "unexpected temp name {names:?}"
        );

        drop(staged);

        assert!(!target.exists());
        assert!(directory_names(dir.path()).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn publishing_over_an_existing_path_is_conflict_and_preserves_bytes() {
        let dir = TempDir::new();
        let target = dir.path().join("out.json");
        write_with_mode(&target, b"original", 0o600);
        let error = write_new_owner_only(&target, b"replacement", "private output")
            .expect_err("existing path");
        assert_eq!(error.code(), crate::error::ExitCode::Conflict);
        assert_eq!(fs::read(&target).expect("original bytes"), b"original");
        assert_eq!(directory_names(dir.path()), vec!["out.json"]);

        // A race after staging must still fail at the atomic publish and clean
        // the temporary file.
        let staged = stage_owner_only(&target, b"replacement", "private output").expect("stage");
        let error = staged.publish().expect_err("existing path");
        assert_eq!(error.code(), crate::error::ExitCode::Conflict);
        assert_eq!(fs::read(&target).expect("original bytes"), b"original");
        assert_eq!(directory_names(dir.path()), vec!["out.json"]);
    }

    #[cfg(unix)]
    #[test]
    fn write_new_owner_only_writes_owner_only_bytes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let target = dir.path().join("out.json");
        write_new_owner_only(&target, b"secret", "private output").expect("write");
        assert_eq!(fs::read(&target).expect("bytes"), b"secret");
        let mode = fs::metadata(&target)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(directory_names(dir.path()), vec!["out.json"]);
    }
}
