//! Protected offline Town authority key file.
//!
//! The authority file is separate from the online signer so routine operations
//! do not need the TAK. It is owner-only JSON holding one 32-byte TAK seed
//! encoded as standard base64. `Debug` never renders the seed.

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};

use keytog_core::town::TakSigningKey;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::CliError;
use crate::vault::{
    SIGNER_FILE_LIMIT, encode_base64, read_owner_only_bounded, write_new_owner_only,
};

/// Version of the Town authority file.
pub const AUTHORITY_VERSION: u32 = 1;

/// Maximum authority file size accepted from disk.
pub const AUTHORITY_FILE_LIMIT: usize = SIGNER_FILE_LIMIT;

const BASE64: data_encoding::Encoding = data_encoding::BASE64;

/// Owner-only offline Town authority key material.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorityFile {
    /// Format version.
    pub version: u32,
    /// TAK signing seed.
    pub tak_seed: Zeroizing<String>,
}

impl fmt::Debug for AuthorityFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthorityFile")
            .field("version", &self.version)
            .field("tak_seed", &"[redacted]")
            .finish()
    }
}

impl AuthorityFile {
    /// Generates a fresh authority file.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] when the OS CSPRNG fails.
    pub fn generate() -> Result<Self, CliError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut_slice())
            .map_err(|_| CliError::internal("operating-system entropy is unavailable"))?;
        Ok(Self {
            version: AUTHORITY_VERSION,
            tak_seed: Zeroizing::new(encode_base64(&*seed)),
        })
    }

    /// Reads and validates an owner-only authority file.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] for an unsafe, malformed, unsupported, or
    /// out-of-bounds file.
    pub fn read(path: &Path) -> Result<Self, CliError> {
        let bytes = read_owner_only_bounded(path, "authority file", AUTHORITY_FILE_LIMIT)?;
        let authority: Self = serde_json::from_slice(bytes.as_slice())
            .map_err(|_| CliError::config("malformed authority file"))?;
        if authority.version != AUTHORITY_VERSION {
            return Err(CliError::config("unsupported authority file version"));
        }
        authority.tak()?;
        Ok(authority)
    }

    /// Writes a new owner-only authority file without clobbering.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] on an existing path or I/O failure.
    pub fn write_new(&self, path: &Path) -> Result<(), CliError> {
        if self.version != AUTHORITY_VERSION {
            return Err(CliError::config("unsupported authority file version"));
        }
        self.tak()?;
        let mut bytes = Zeroizing::new(serde_json::to_vec_pretty(self)?);
        bytes.push(b'\n');
        write_new_owner_only(path, bytes.as_slice(), "authority file")
    }

    /// Returns the TAK signing key.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] for malformed seed material.
    pub fn tak(&self) -> Result<TakSigningKey, CliError> {
        TakSigningKey::from_seed(&*self.seed()?).map_err(|_| CliError::config("invalid TAK seed"))
    }

    /// Derives the backup evidence key from the TAK seed.
    ///
    /// HKDF-SHA-256 with the [`keytog_core::backup::EVIDENCE_DOMAIN`] info
    /// string separates this key from every signing use of the TAK.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] for malformed seed material or a failed HKDF
    /// expansion.
    pub fn evidence_key(&self) -> Result<Zeroizing<[u8; 32]>, CliError> {
        evidence_key_from_seed(&*self.seed()?)
    }

    fn seed(&self) -> Result<Zeroizing<[u8; 32]>, CliError> {
        decode_seed(self.tak_seed.as_str())
    }
}

/// Returns the documented default authority path for a signer path.
///
/// The authority file is a sibling named `<signer file name>.authority.json`.
/// With no signer file name, the fallback is `keytog.authority.json` in the
/// signer path's directory.
#[must_use]
pub fn default_path(signer_path: &Path) -> PathBuf {
    let name = signer_path.file_name().map_or_else(
        || OsString::from("keytog.authority.json"),
        |name| {
            let mut name = name.to_os_string();
            name.push(".authority.json");
            name
        },
    );
    signer_path.with_file_name(name)
}

pub(crate) fn decode_seed(text: &str) -> Result<Zeroizing<[u8; 32]>, CliError> {
    let bytes = Zeroizing::new(
        BASE64
            .decode(text.as_bytes())
            .map_err(|_| CliError::config("invalid TAK seed"))?,
    );
    if bytes.len() != 32 {
        return Err(CliError::config("invalid TAK seed length"));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&bytes);
    Ok(seed)
}

pub(crate) fn evidence_key_from_seed(seed: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, CliError> {
    let hkdf = hkdf::Hkdf::<sha2::Sha256>::new(None, seed);
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf.expand(keytog_core::backup::EVIDENCE_DOMAIN, &mut *key)
        .map_err(|_| CliError::internal("evidence key derivation failed"))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_authority_round_trips_the_tak() {
        let authority = AuthorityFile::generate().expect("generate");
        assert_eq!(authority.version, AUTHORITY_VERSION);
        let text = authority.tak_seed.as_str().to_string();
        assert_eq!(
            *decode_seed(&text).expect("decode"),
            *authority.seed().expect("seed")
        );
        assert!(authority.tak().is_ok());
    }

    #[test]
    fn evidence_key_derivation_is_pinned_and_domain_separated() {
        let authority = AuthorityFile {
            version: AUTHORITY_VERSION,
            tak_seed: Zeroizing::new(encode_base64(&[0x5A; 32])),
        };
        let key = authority.evidence_key().expect("evidence key");
        // Regression pin for HKDF-SHA-256 with `keytog/evidence/v1`. Changing
        // the KDF or domain must bump the evidence format.
        assert_eq!(
            data_encoding::HEXLOWER.encode(&*key),
            "d7df5b58ba24bbad1968e044f71062006ca7a1750aba4d73d921c7c4c711c38a"
        );
        let other = AuthorityFile::generate().expect("generate");
        assert_ne!(*key, *other.evidence_key().expect("other evidence key"));
    }

    #[test]
    fn debug_redacts_the_seed_and_default_path_is_a_sibling() {
        let authority = AuthorityFile::generate().expect("generate");
        let debug = format!("{authority:?}");
        assert!(!debug.contains(authority.tak_seed.as_str()));
        assert!(debug.contains("[redacted]"));
        assert_eq!(
            default_path(Path::new("/tmp/keytog.signer.json")),
            PathBuf::from("/tmp/keytog.signer.json.authority.json")
        );
    }

    #[test]
    fn malformed_seed_lengths_and_versions_are_rejected() {
        assert!(decode_seed("not-base64!").is_err());
        assert!(decode_seed(&encode_base64(&[0u8; 31])).is_err());
        let mut authority = AuthorityFile::generate().expect("generate");
        authority.version = 2;
        assert!(authority.tak().is_ok());
        assert!(authority.write_new(Path::new("/nonexistent")).is_err());
    }
}
