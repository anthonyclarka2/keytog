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

/// Storage placement recorded by `vault init`.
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

/// Writes a new vault file atomically without clobbering an existing path.
///
/// The file is created owner-only (`0600`), fully written and `fsync`ed, then
/// its parent directory is `fsync`ed. An existing path is never replaced.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `conflict` when the path exists and
/// `internal` for I/O failures.
pub fn write_new_vault(path: &Path, config: &VaultConfig) -> Result<(), CliError> {
    config.validate()?;
    let parent = path
        .parent()
        .ok_or_else(|| CliError::config("vault path has no parent"))?;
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
    let parent = path
        .parent()
        .ok_or_else(|| CliError::config("vault path has no parent"))?;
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
/// # Errors
///
/// Returns [`CliError`] with exit code `config` for an unsafe file and
/// `internal` for I/O failures.
pub fn read_owner_only(path: &Path, label: &str) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let mut file = open_owner_only(path, label)?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.read_to_end(bytes.as_mut())
        .map_err(|error| CliError::internal(format!("cannot read {label}: {error}")))?;
    Ok(bytes)
}

/// Writes a new owner-only file atomically without clobbering an existing path.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `conflict` when the path exists and
/// `internal` for I/O failures.
pub fn write_new_owner_only(path: &Path, bytes: &[u8], label: &str) -> Result<(), CliError> {
    if path.exists() {
        return Err(CliError::conflict(format!("{label} already exists")));
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options
        .open(path)
        .map_err(|error| CliError::internal(format!("cannot create {label}: {error}")))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|error| CliError::internal(format!("cannot write {label}: {error}")))?;
    sync_parent(path)?;
    Ok(())
}

/// Opens an owner-only regular file without following symlinks.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `config` when the file is a symlink,
/// not a regular file, not owned by the effective user, or group/world
/// accessible.
pub fn open_owner_only(path: &Path, label: &str) -> Result<std::fs::File, CliError> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options
        .open(path)
        .map_err(|_| CliError::config(format!("cannot open {label}")))?;
    let metadata = file
        .metadata()
        .map_err(|_| CliError::config(format!("cannot inspect {label}")))?;
    if !metadata.is_file() {
        return Err(CliError::config(format!("{label} is not a regular file")));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o077 != 0 {
            return Err(CliError::config(format!(
                "{label} must be owner-only (0600)"
            )));
        }
    }
    Ok(file)
}

/// Reads a protected secret text file and trims one trailing newline.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `config` for an unsafe or empty file.
pub fn read_secret_text(path: &Path, label: &str) -> Result<Zeroizing<String>, CliError> {
    let bytes = read_owner_only(path, label)?;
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
    let parent = path
        .parent()
        .ok_or_else(|| CliError::config("path has no parent"))?;
    #[cfg(unix)]
    {
        let directory = std::fs::File::open(parent)
            .map_err(|error| CliError::internal(format!("cannot open directory: {error}")))?;
        directory
            .sync_all()
            .map_err(|error| CliError::internal(format!("cannot sync directory: {error}")))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
