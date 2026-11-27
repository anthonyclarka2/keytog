//! Protected online signer-key file for Town, Castle, and Keep operations.
//!
//! Version 2 is owner-only JSON holding the Publisher and principal-device
//! seeds encoded as standard base64 plus the canonical Castle/Keep identifiers
//! created during `vault init`. The offline Town Authentication Key lives in a
//! separate [`crate::authority::AuthorityFile`]. A version-1 file may still
//! carry a legacy TAK seed for migration; version 2 never does. `Debug` never
//! renders seed material.

use std::fmt;
use std::path::Path;

use keytog_core::castle::{CastleId, DeviceSigningKey, DeviceWrapKey};
use keytog_core::keep::KeepId;
use keytog_core::town::{PublisherSigningKey, TakSigningKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::authority::{decode_seed, evidence_key_from_seed};
use crate::error::CliError;
use crate::vault::{
    SIGNER_FILE_LIMIT, encode_base64, read_owner_only_bounded, write_new_owner_only,
};

/// Version of the signer-key file.
pub const SIGNER_VERSION: u32 = 2;

/// Version-1 signer file accepted for migration.
pub const LEGACY_SIGNER_VERSION: u32 = 1;

const BASE64: data_encoding::Encoding = data_encoding::BASE64;

/// Owner-only online signer key material.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignerFile {
    /// Format version.
    pub version: u32,
    /// Legacy TAK signing seed. Present only in migrated version-1 files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tak_seed: Option<Zeroizing<String>>,
    /// Publisher signing seed.
    pub publisher_seed: Zeroizing<String>,
    /// Principal device signing seed.
    pub device_signing_seed: Zeroizing<String>,
    /// Principal device XWing wrap seed.
    pub device_wrap_seed: Zeroizing<String>,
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
            .field("legacy_tak", &self.tak_seed.is_some())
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
    /// Generates a fresh version-2 signer file without a TAK seed.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] when the OS CSPRNG or identifier generation fails.
    pub fn generate() -> Result<Self, CliError> {
        let mut seeds = Zeroizing::new([[0u8; 32]; 3]);
        for seed in &mut *seeds {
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
            tak_seed: None,
            publisher_seed: Zeroizing::new(encode_base64(&seeds[0])),
            device_signing_seed: Zeroizing::new(encode_base64(&seeds[1])),
            device_wrap_seed: Zeroizing::new(encode_base64(&seeds[2])),
            castle_member_id: castle_member_id.to_text(),
            castle_device_id: castle_device_id.to_text(),
            keep_device_id: keep_device_id.to_text(),
        })
    }

    /// Reads and validates an owner-only signer file.
    ///
    /// Accepts format version 1 for migration. A version-2 file carrying a
    /// `takSeed` is rejected so the offline authority key cannot be re-colocated
    /// with online credentials.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] for an unsafe, malformed, or unsupported file.
    pub fn read(path: &Path) -> Result<Self, CliError> {
        let bytes = read_owner_only_bounded(path, "signer file", SIGNER_FILE_LIMIT)?;
        let signer: Self = serde_json::from_slice(bytes.as_slice())
            .map_err(|_| CliError::config("malformed signer file"))?;
        match signer.version {
            SIGNER_VERSION => {
                if signer.tak_seed.is_some() {
                    return Err(CliError::config(
                        "version 2 signer file must not contain a TAK seed",
                    ));
                }
            }
            LEGACY_SIGNER_VERSION => {}
            _ => return Err(CliError::config("unsupported signer file version")),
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
    /// Returns [`CliError`] on an existing path, an unsupported version, or an
    /// I/O failure.
    pub fn write_new(&self, path: &Path) -> Result<(), CliError> {
        match self.version {
            SIGNER_VERSION if self.tak_seed.is_none() => {}
            LEGACY_SIGNER_VERSION => {}
            SIGNER_VERSION => {
                return Err(CliError::config(
                    "version 2 signer file must not contain a TAK seed",
                ));
            }
            _ => return Err(CliError::config("unsupported signer file version")),
        }
        let mut bytes = Zeroizing::new(serde_json::to_vec_pretty(self)?);
        bytes.push(b'\n');
        write_new_owner_only(path, bytes.as_slice(), "signer file")
    }

    /// Returns the legacy version-1 TAK key, when present.
    ///
    /// This is the migration fallback for a vault whose authority file has not
    /// yet been created. Version-2 files always return `None`.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] for malformed legacy seed material.
    pub(crate) fn legacy_tak(&self) -> Option<Result<TakSigningKey, CliError>> {
        self.tak_seed.as_ref().map(|seed| {
            decode_seed(seed.as_str()).and_then(|seed| {
                TakSigningKey::from_seed(&seed).map_err(|_| CliError::config("invalid TAK seed"))
            })
        })
    }

    /// Derives the backup evidence key from a legacy version-1 TAK seed.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] for malformed legacy seed material.
    pub(crate) fn legacy_evidence_key(&self) -> Option<Result<Zeroizing<[u8; 32]>, CliError>> {
        self.tak_seed
            .as_ref()
            .map(|seed| decode_seed(seed.as_str()).and_then(|seed| evidence_key_from_seed(&seed)))
    }

    /// Returns the Publisher signing key.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] for malformed seed material.
    pub fn publisher(&self) -> Result<PublisherSigningKey, CliError> {
        PublisherSigningKey::from_seed(&*self.seed(self.publisher_seed.as_str(), "publisherSeed")?)
            .map_err(|_| CliError::config("invalid Publisher seed"))
    }

    /// Returns the principal device signing key.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] for malformed seed material.
    pub fn device_signing(&self) -> Result<DeviceSigningKey, CliError> {
        DeviceSigningKey::from_seed(
            &*self.seed(self.device_signing_seed.as_str(), "deviceSigningSeed")?,
        )
        .map_err(|_| CliError::config("invalid device signing seed"))
    }

    /// Returns the principal device wrap key.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] for malformed seed material.
    pub fn device_wrap(&self) -> Result<DeviceWrapKey, CliError> {
        Ok(DeviceWrapKey::from_seed(
            &*self.seed(self.device_wrap_seed.as_str(), "deviceWrapSeed")?,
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

    fn seed(&self, text: &str, label: &str) -> Result<Zeroizing<[u8; 32]>, CliError> {
        let bytes = Zeroizing::new(
            BASE64
                .decode(text.as_bytes())
                .map_err(|_| CliError::config(format!("invalid {label}")))?,
        );
        if bytes.len() != 32 {
            return Err(CliError::config(format!("invalid {label} length")));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&bytes);
        Ok(seed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_v2_file_has_no_tak_and_round_trips_ids_and_seeds() {
        let signer = SignerFile::generate().expect("generate");
        assert_eq!(signer.version, SIGNER_VERSION);
        assert!(signer.tak_seed.is_none());
        let text = signer.castle_member_id.as_str().to_string();
        assert_eq!(signer.castle_member().expect("member").to_text(), text);
        assert!(signer.device_wrap().is_ok());
        let json = serde_json::to_vec(&signer).expect("serialize");
        assert!(
            !String::from_utf8_lossy(&json).contains("takSeed"),
            "v2 serialization must omit takSeed"
        );
        let read: SignerFile = serde_json::from_slice(&json).expect("deserialize");
        assert!(read.tak_seed.is_none());
        assert_eq!(
            read.device_signing_seed.as_str(),
            signer.device_signing_seed.as_str()
        );
        assert!(read.device_wrap().is_ok());
    }

    #[test]
    fn v1_tak_seed_remains_a_legacy_fallback() {
        let mut signer = SignerFile::generate().expect("generate");
        signer.version = LEGACY_SIGNER_VERSION;
        signer.tak_seed = Some(Zeroizing::new(encode_base64(&[0x5A; 32])));
        let json = serde_json::to_vec(&signer).expect("serialize");
        let read: SignerFile = serde_json::from_slice(&json).expect("deserialize");
        let tak = read.legacy_tak().expect("legacy seed").expect("legacy TAK");
        let key = read
            .legacy_evidence_key()
            .expect("legacy seed")
            .expect("legacy evidence key");
        assert_eq!(
            data_encoding::HEXLOWER.encode(&*key),
            "d7df5b58ba24bbad1968e044f71062006ca7a1750aba4d73d921c7c4c711c38a"
        );
        assert!(tak.did_key().starts_with("did:key:"));
    }

    #[test]
    fn v2_file_rejects_a_colocated_tak_seed() {
        let mut signer = SignerFile::generate().expect("generate");
        signer.tak_seed = Some(Zeroizing::new(encode_base64(&[0x5A; 32])));
        assert!(signer.write_new(Path::new("/nonexistent")).is_err());
    }

    #[test]
    fn debug_redacts_all_seed_material() {
        let signer = SignerFile::generate().expect("generate");
        let debug = format!("{signer:?}");
        for seed in [
            signer.publisher_seed.as_str(),
            signer.device_signing_seed.as_str(),
            signer.device_wrap_seed.as_str(),
        ] {
            assert!(!debug.contains(seed), "debug output leaked a seed");
        }
        let mut legacy = SignerFile::generate().expect("generate");
        legacy.tak_seed = Some(Zeroizing::new(encode_base64(&[0x5A; 32])));
        let debug = format!("{legacy:?}");
        assert!(!debug.contains("WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo="));
    }
}
