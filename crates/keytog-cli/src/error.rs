//! Frozen exit-code contract and redacted diagnostics.
//!
//! Data belongs on stdout; every [`CliError`] is rendered to stderr with
//! control characters stripped, known secrets removed, and a bounded length.

use std::fmt;

use keytog_atproto::StorageError;

/// The frozen Phase 5 exit-code table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitCode {
    /// The operation completed and verified.
    Success = 0,
    /// Bad argv, unknown flag, missing required flag, or non-TTY prompt.
    Usage = 1,
    /// Missing or invalid vault file, namespace block, or identity mismatch.
    Config = 2,
    /// Authentication, token, dead session, or HTTP policy failure.
    Auth = 3,
    /// Signature, CID, AAD, audit, rollback, or archive verification failure.
    Verification = 4,
    /// Already exists, CAS conflict, stale head, or lock contention.
    Conflict = 5,
    /// A configured page, blob, count, depth, or node cap was exceeded.
    ResourceLimit = 6,
    /// A record or blob is missing.
    NotFound = 7,
    /// Transport, XRPC, or timeout failure.
    Transport = 8,
    /// Invariant, canonicalization, or unknown internal failure.
    Internal = 9,
}

impl ExitCode {
    /// Returns the process status code.
    #[must_use]
    pub const fn code(self) -> i32 {
        self as i32
    }
}

/// A CLI failure carrying the exit code and a sanitized diagnostic.
pub struct CliError {
    code: ExitCode,
    message: String,
}

impl CliError {
    /// Creates an error with an explicit code.
    #[must_use]
    pub fn new(code: ExitCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: sanitize(&message.into()),
        }
    }

    /// Creates a usage error.
    #[must_use]
    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(ExitCode::Usage, message)
    }

    /// Creates a configuration error.
    #[must_use]
    pub fn config(message: impl Into<String>) -> Self {
        Self::new(ExitCode::Config, message)
    }

    /// Creates a verification error.
    #[must_use]
    pub fn verification(message: impl Into<String>) -> Self {
        Self::new(ExitCode::Verification, message)
    }

    /// Creates a conflict error.
    #[must_use]
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(ExitCode::Conflict, message)
    }

    /// Creates an internal error.
    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ExitCode::Internal, message)
    }

    /// Creates an error with a larger repair-instruction bound.
    ///
    /// Repair diagnostics sometimes must include a full public key so an
    /// operator can restore a vault pin. The message is still sanitized,
    /// control-stripped, and bounded.
    #[must_use]
    pub fn new_repair(code: ExitCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: sanitize_with_limit(&message.into(), MAX_REPAIR_MESSAGE_CHARS),
        }
    }

    /// Returns the exit code.
    #[must_use]
    pub const fn code(&self) -> ExitCode {
        self.code
    }

    /// Returns the sanitized diagnostic.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Debug for CliError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CliError")
            .field("code", &self.code)
            .field("message", &self.message)
            .finish()
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

impl From<StorageError> for CliError {
    fn from(error: StorageError) -> Self {
        let code = exit_code_for(&error);
        Self::new(code, error.to_string())
    }
}

impl From<std::io::Error> for CliError {
    fn from(error: std::io::Error) -> Self {
        Self::new(ExitCode::Internal, format!("i/o error: {error}"))
    }
}

impl From<serde_json::Error> for CliError {
    fn from(error: serde_json::Error) -> Self {
        Self::new(ExitCode::Internal, format!("json error: {error}"))
    }
}

macro_rules! core_error {
    ($type:ty) => {
        impl From<$type> for CliError {
            fn from(error: $type) -> Self {
                Self::new(ExitCode::Verification, error.to_string())
            }
        }
    };
}

core_error!(keytog_core::town::TownError);
core_error!(keytog_core::castle::CastleError);
core_error!(keytog_core::keep::KeepError);
core_error!(keytog_core::keys::KeyError);
core_error!(keytog_core::shamir::ShamirError);
core_error!(keytog_core::datamodel::DataModelError);
core_error!(keytog_core::container::ContainerError);
core_error!(keytog_core::wire::WireError);
core_error!(keytog_core::backup::BackupError);

/// Maps a storage error to the frozen exit-code table.
#[must_use]
pub fn exit_code_for(error: &StorageError) -> ExitCode {
    match error {
        StorageError::NotFound | StorageError::SpaceNotFound | StorageError::BlobNotFound => {
            ExitCode::NotFound
        }
        StorageError::AlreadyExists | StorageError::Conflict | StorageError::SpaceAlreadyExists => {
            ExitCode::Conflict
        }
        StorageError::InvalidPath
        | StorageError::Config(_)
        | StorageError::FormatVersionMismatch
        | StorageError::UnsupportedPolicy => ExitCode::Config,
        StorageError::Auth
        | StorageError::RepoTakendown
        | StorageError::RepoSuspended
        | StorageError::RepoDeactivated
        | StorageError::AccountNotAuthorized
        | StorageError::NotAuthorized => ExitCode::Auth,
        StorageError::ResourceLimit => ExitCode::ResourceLimit,
        StorageError::Http => ExitCode::Transport,
        StorageError::Xrpc { status, .. } => match status {
            401 | 403 => ExitCode::Auth,
            409 | 412 => ExitCode::Conflict,
            _ => ExitCode::Transport,
        },
        StorageError::CidMismatch
        | StorageError::SizeMismatch
        | StorageError::MimeNotGeneric
        | StorageError::MalformedArchive
        | StorageError::InvalidRecord
        | StorageError::RkeyMismatch
        | StorageError::DataModel(_)
        | StorageError::Encode(_)
        | StorageError::Car(_)
        | StorageError::Town(_)
        | StorageError::Castle(_)
        | StorageError::Keep(_)
        | StorageError::Container(_)
        | StorageError::Backup(_)
        | StorageError::RollbackUnchecked
        | StorageError::SampleMismatch
        | StorageError::CommitVerification
        | StorageError::InvalidSpaceMac
        | StorageError::Star(_) => ExitCode::Verification,
        StorageError::Io(_) | StorageError::Json(_) => ExitCode::Internal,
        _ => ExitCode::Internal,
    }
}

const MAX_MESSAGE_CHARS: usize = 512;
/// Larger bound for repair instructions that must include a public key.
const MAX_REPAIR_MESSAGE_CHARS: usize = 4096;

/// Strips control characters, redacts credential-bearing prefixes, and bounds
/// the diagnostic length.
#[must_use]
pub fn sanitize(message: &str) -> String {
    sanitize_with_limit(message, MAX_MESSAGE_CHARS)
}

fn sanitize_with_limit(message: &str, limit: usize) -> String {
    let mut cleaned = String::with_capacity(message.len().min(limit));
    for character in message.chars() {
        if character.is_control() {
            if character == '\n' || character == '\t' {
                cleaned.push(' ');
            }
        } else {
            cleaned.push(character);
        }
        if cleaned.chars().count() >= limit {
            break;
        }
    }
    let cleaned = redact_credentials(&cleaned);
    if cleaned.chars().count() >= limit {
        let mut truncated: String = cleaned.chars().take(limit).collect();
        truncated.push('…');
        truncated
    } else {
        cleaned
    }
}

fn redact_credentials(message: &str) -> String {
    const MARKERS: [&str; 5] = [
        "Bearer ",
        "DPoP ",
        "Atproto-Space-Credential ",
        "app-password=",
        "password=",
    ];
    let mut result = message.to_string();
    let mut cursor = 0usize;
    while cursor < result.len() {
        let Some((index, marker)) = MARKERS
            .iter()
            .filter_map(|marker| {
                result[cursor..]
                    .find(marker)
                    .map(|offset| (cursor + offset, *marker))
            })
            .min_by_key(|(index, _)| *index)
        else {
            break;
        };
        let start = index + marker.len();
        let end = result[start..]
            .find(|character: char| character.is_whitespace() || character == '"')
            .map_or(result.len(), |offset| start + offset);
        if end == start {
            cursor = start;
            continue;
        }
        result.replace_range(start..end, "[redacted]");
        cursor = start + "[redacted]".len();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_are_frozen() {
        assert_eq!(ExitCode::Success.code(), 0);
        assert_eq!(ExitCode::Usage.code(), 1);
        assert_eq!(ExitCode::Config.code(), 2);
        assert_eq!(ExitCode::Auth.code(), 3);
        assert_eq!(ExitCode::Verification.code(), 4);
        assert_eq!(ExitCode::Conflict.code(), 5);
        assert_eq!(ExitCode::ResourceLimit.code(), 6);
        assert_eq!(ExitCode::NotFound.code(), 7);
        assert_eq!(ExitCode::Transport.code(), 8);
        assert_eq!(ExitCode::Internal.code(), 9);
    }

    #[test]
    fn storage_errors_map_to_the_frozen_table() {
        assert_eq!(exit_code_for(&StorageError::NotFound), ExitCode::NotFound);
        assert_eq!(
            exit_code_for(&StorageError::AlreadyExists),
            ExitCode::Conflict
        );
        assert_eq!(exit_code_for(&StorageError::Conflict), ExitCode::Conflict);
        assert_eq!(exit_code_for(&StorageError::InvalidPath), ExitCode::Config);
        assert_eq!(exit_code_for(&StorageError::Auth), ExitCode::Auth);
        assert_eq!(
            exit_code_for(&StorageError::ResourceLimit),
            ExitCode::ResourceLimit
        );
        assert_eq!(exit_code_for(&StorageError::Http), ExitCode::Transport);
        assert_eq!(
            exit_code_for(&StorageError::CidMismatch),
            ExitCode::Verification
        );
        assert_eq!(
            exit_code_for(&StorageError::Xrpc {
                status: 401,
                code: "AuthRequired".into(),
                message: String::new()
            }),
            ExitCode::Auth
        );
        assert_eq!(
            exit_code_for(&StorageError::Xrpc {
                status: 409,
                code: "Conflict".into(),
                message: String::new()
            }),
            ExitCode::Conflict
        );
        assert_eq!(
            exit_code_for(&StorageError::Xrpc {
                status: 502,
                code: "Down".into(),
                message: String::new()
            }),
            ExitCode::Transport
        );
    }

    #[test]
    fn diagnostics_strip_controls_and_redact_tokens() {
        let message = sanitize("bad\u{7} token Bearer abc.def\npassword=hunter2 done");
        assert!(!message.contains('\u{7}'));
        assert!(!message.contains("abc.def"));
        assert!(!message.contains("hunter2"));
        assert!(message.contains("bad token"));
    }

    #[test]
    fn diagnostics_are_bounded() {
        let message = sanitize(&"x".repeat(10_000));
        assert!(message.chars().count() <= MAX_MESSAGE_CHARS + 1);
    }
}
