//! Protected Keep recovery keyring files.
//!
//! A keyring is the output of recovery-only `keep recover`. It holds every
//! Keep epoch key needed to read the retained history, bound to the vault ID
//! and the exact verified Keep head. The file is owner-only and never printed;
//! a recovered keyring can read content but cannot sign head transitions.

use std::path::Path;

use keytog_core::keep::KeepKeyring;
use keytog_core::keys::EpochKey;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::CliError;
use crate::vault::{VaultConfig, read_owner_only_bounded};

use keytog_atproto::KeepState;

/// Keep recovery keyring format version.
pub const KEYRING_VERSION: u32 = 1;

/// Maximum encoded keyring size.
pub const KEYRING_LIMIT: usize = 8 * 1024 * 1024;

/// Maximum epoch count accepted from a keyring.
pub const MAX_KEYRING_EPOCHS: usize = 100_000;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct KeyringFile {
    version: u32,
    vault_id: String,
    head_seq: u64,
    head_cid: String,
    epochs: Vec<KeyringEpoch>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct KeyringEpoch {
    epoch: u64,
    key: Zeroizing<String>,
}

/// Writes one recovered keyring bound to the current verified Keep head.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `verification` when the recovered
/// keyring has a gap or the wrong coverage, `conflict` when the output exists,
/// or `config`/`internal` for an unsafe path or I/O failure.
pub(crate) fn write_keyring(
    path: &Path,
    keyring: &KeepKeyring,
    config: &VaultConfig,
    state: &KeepState,
) -> Result<(), CliError> {
    let head_epoch = state.head().epoch();
    let expected = usize::try_from(head_epoch).map_err(|_| CliError::internal("Keep epoch"))?;
    if expected == 0 || expected > MAX_KEYRING_EPOCHS || keyring.len() != expected {
        return Err(CliError::verification(
            "recovered keyring does not cover the full Keep epoch history",
        ));
    }
    let mut epochs = Vec::with_capacity(expected);
    for epoch in 1..=head_epoch {
        let key = keyring
            .epoch(epoch)
            .ok_or_else(|| CliError::verification("recovered keyring has an epoch gap"))?;
        epochs.push(KeyringEpoch {
            epoch,
            key: Zeroizing::new(crate::vault::encode_base64(key.expose_secret())),
        });
    }
    let file = KeyringFile {
        version: KEYRING_VERSION,
        vault_id: config.vault_id.clone(),
        head_seq: state.head().head_seq(),
        head_cid: state.head_cid().to_string(),
        epochs,
    };
    let mut bytes = Zeroizing::new(serde_json::to_vec_pretty(&file)?);
    bytes.push(b'\n');
    crate::commands::write_protected_output(path, &bytes)
}

/// Reads and validates a keyring against the vault pin and verified Keep head.
///
/// # Errors
///
/// Returns [`CliError`] with exit code `config` for an unsafe, malformed,
/// unsupported, wrong-vault, wrong-head, truncated, incomplete, or
/// non-contiguous keyring, and `verification` for an invalid epoch key.
pub(crate) fn read_keyring(
    path: &Path,
    config: &VaultConfig,
    state: &KeepState,
) -> Result<KeepKeyring, CliError> {
    let bytes = read_owner_only_bounded(path, "Keep recovery keyring", KEYRING_LIMIT)?;
    let file: KeyringFile = serde_json::from_slice(bytes.as_slice())
        .map_err(|_| CliError::config("malformed Keep recovery keyring"))?;
    if file.version != KEYRING_VERSION {
        return Err(CliError::config(format!(
            "unsupported Keep recovery keyring version {}",
            file.version
        )));
    }
    if file.vault_id != config.vault_id {
        return Err(CliError::config(
            "Keep recovery keyring belongs to a different vault",
        ));
    }
    if file.head_cid != state.head_cid() || file.head_seq != state.head().head_seq() {
        return Err(CliError::config(
            "Keep recovery keyring does not match the verified Keep head",
        ));
    }

    let head_epoch = state.head().epoch();
    let expected = usize::try_from(head_epoch).map_err(|_| CliError::internal("Keep epoch"))?;
    if expected == 0 || expected > MAX_KEYRING_EPOCHS || file.epochs.len() != expected {
        return Err(CliError::config(
            "Keep recovery keyring does not cover the full epoch history",
        ));
    }

    let mut keyring = KeepKeyring::new();
    for (index, entry) in file.epochs.iter().enumerate() {
        let position = u64::try_from(index)
            .map_err(|_| CliError::internal("Keep epoch"))?
            .saturating_add(1);
        if entry.epoch != position {
            return Err(CliError::config(
                "Keep recovery keyring epochs are incomplete",
            ));
        }
        let decoded = Zeroizing::new(
            data_encoding::BASE64
                .decode(entry.key.as_bytes())
                .map_err(|_| CliError::config("Keep recovery keyring key is not base64"))?,
        );
        if decoded.len() != 32 {
            return Err(CliError::config(
                "Keep recovery keyring key must be 32 bytes",
            ));
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&decoded);
        keyring
            .insert(EpochKey::from_bytes(entry.epoch, *key))
            .map_err(|_| CliError::verification("Keep recovery keyring has an invalid key"))?;
    }
    if keyring.latest_epoch() != Some(head_epoch) {
        return Err(CliError::config(
            "Keep recovery keyring does not cover the full epoch history",
        ));
    }
    Ok(keyring)
}
