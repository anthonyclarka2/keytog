//! Protected signer-key file for Town, Castle, and Keep operations.
//!
//! The file is owner-only JSON holding 32-byte seeds encoded as standard
//! base64 plus the canonical Castle/Keep identifiers created during
//! `vault init`. `Debug` never renders seed material.

use std::fmt;
use std::path::Path;

use keytog_core::castle::{CastleId, DeviceSigningKey, DeviceWrapKey};
use keytog_core::keep::KeepId;
use keytog_core::town::{PublisherSigningKey, TakSigningKey};
use serde::{Deserialize, Serialize};

use crate::error::CliError;
use crate::vault::{encode_base64, read_owner_only, write_new_owner_only};

/// Version of the signer-key file.
pub const SIGNER_VERSION: u32 = 1;
const BASE64: data_encoding::Encoding = data_encoding::BASE64;

/// Owner-only signer key material.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignerFile {
    /// Format version.
    pub version: u32,
    /// TAK signing seed.
    pub tak_seed: String,
    /// Publisher signing seed.
    pub publisher_seed: String,
    /// Principal device signing seed.
    pub device_signing_seed: String,
    /// Principal device XWing wrap seed.
    pub device_wrap_seed: String,
    /// Castle principal member identifier.
    pub castle_member_id: String,
    /// Castle principal device identifier.
    pub castle_device_id: String,
    /// Keep principal device identifier.
    pub keep_device_id: String,
}

impl fmt::Debug for SignerFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SignerFile")
            .field("version", &self.version)
            .field("tak_seed", &"[redacted]")
            .field("publisher_seed", &"[redacted]")
            .field("device_signing_seed", &"[redacted]")
            .field("device_wrap_seed", &"[redacted]")
            .field("castle_member_id", &self.castle_member_id)
            .field("castle_device_id", &self.castle_device_id)
            .field("keep_device_id", &self.keep_device_id)
            .finish()
    }
}

impl SignerFile {
    /// Generates a fresh signer file.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] when the OS CSPRNG or identifier generation fails.
    pub fn generate() -> Result<Self, CliError> {
        let mut seeds = [[0u8; 32]; 4];
        for seed in &mut seeds {
            getrandom::fill(seed.as_mut_slice())
                .map_err(|_| CliError::internal("operating-system entropy is unavailable"))?;
        }
        let castle_member_id = CastleId::generate()
            .map_err(|_| CliError::internal("operating-system entropy is unavailable"))?;
        let castle_device_id = CastleId::generate()
            .map_err(|_| CliError::internal("operating-system entropy is unavailable"))?;
        let keep_device_id = KeepId::generate()
            .map_err(|_| CliError::internal("operating-system entropy is unavailable"))?;
        Ok(Self {
            version: SIGNER_VERSION,
            tak_seed: encode_base64(&seeds[0]),
            publisher_seed: encode_base64(&seeds[1]),
            device_signing_seed: encode_base64(&seeds[2]),
            device_wrap_seed: encode_base64(&seeds[3]),
            castle_member_id: castle_member_id.to_text(),
            castle_device_id: castle_device_id.to_text(),
            keep_device_id: keep_device_id.to_text(),
        })
    }

    /// Reads and validates an owner-only signer file.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] for an unsafe, malformed, or unsupported file.
    pub fn read(path: &Path) -> Result<Self, CliError> {
        let bytes = read_owner_only(path, "signer file")?;
        let signer: Self = serde_json::from_slice(bytes.as_slice())
            .map_err(|_| CliError::config("malformed signer file"))?;
        if signer.version != SIGNER_VERSION {
            return Err(CliError::config("unsupported signer file version"));
        }
        signer.castle_member()?;
        signer.castle_device()?;
        signer.keep_device()?;
        Ok(signer)
    }

    /// Writes a new owner-only signer file without clobbering.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] on an existing path or I/O failure.
    pub fn write_new(&self, path: &Path) -> Result<(), CliError> {
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        write_new_owner_only(path, &bytes, "signer file")
    }

    /// Returns the TAK signing key.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] for malformed seed material.
    pub fn tak(&self) -> Result<TakSigningKey, CliError> {
        TakSigningKey::from_seed(&self.seed(&self.tak_seed, "takSeed")?)
            .map_err(|_| CliError::config("invalid TAK seed"))
    }

    /// Returns the Publisher signing key.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] for malformed seed material.
    pub fn publisher(&self) -> Result<PublisherSigningKey, CliError> {
        PublisherSigningKey::from_seed(&self.seed(&self.publisher_seed, "publisherSeed")?)
            .map_err(|_| CliError::config("invalid Publisher seed"))
    }

    /// Returns the principal device signing key.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] for malformed seed material.
    pub fn device_signing(&self) -> Result<DeviceSigningKey, CliError> {
        DeviceSigningKey::from_seed(&self.seed(&self.device_signing_seed, "deviceSigningSeed")?)
            .map_err(|_| CliError::config("invalid device signing seed"))
    }

    /// Returns the principal device wrap key.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] for malformed seed material.
    pub fn device_wrap(&self) -> Result<DeviceWrapKey, CliError> {
        Ok(DeviceWrapKey::from_seed(
            &self.seed(&self.device_wrap_seed, "deviceWrapSeed")?,
        ))
    }

    /// Returns the Castle principal member identifier.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] for malformed identifier text.
    pub fn castle_member(&self) -> Result<CastleId, CliError> {
        CastleId::from_text(&self.castle_member_id)
            .map_err(|_| CliError::config("invalid castleMemberId"))
    }

    /// Returns the Castle principal device identifier.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] for malformed identifier text.
    pub fn castle_device(&self) -> Result<CastleId, CliError> {
        CastleId::from_text(&self.castle_device_id)
            .map_err(|_| CliError::config("invalid castleDeviceId"))
    }

    /// Returns the Keep principal device identifier.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] for malformed identifier text.
    pub fn keep_device(&self) -> Result<KeepId, CliError> {
        KeepId::from_text(&self.keep_device_id)
            .map_err(|_| CliError::config("invalid keepDeviceId"))
    }

    fn seed(&self, text: &str, label: &str) -> Result<[u8; 32], CliError> {
        let bytes = BASE64
            .decode(text.as_bytes())
            .map_err(|_| CliError::config(format!("invalid {label}")))?;
        bytes
            .try_into()
            .map_err(|_| CliError::config(format!("invalid {label} length")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_file_round_trips_ids_and_seeds() {
        let signer = SignerFile::generate().expect("generate");
        assert_eq!(signer.version, SIGNER_VERSION);
        let text = signer.castle_member_id.clone();
        assert_eq!(signer.castle_member().expect("member").to_text(), text);
        assert!(signer.tak().is_ok());
        assert!(signer.device_wrap().is_ok());
    }
}
