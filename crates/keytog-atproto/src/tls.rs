//! Explicit private-CA trust for isolated PDS, OAuth, and Space endpoints.
//!
//! The default client configuration keeps the platform WebPKI roots. A caller
//! may add one or more private CA certificates from a protected owner-only PEM
//! bundle. The certificates are added as additional trust anchors; hostname,
//! expiry, and certificate-chain verification remain enabled.

use std::io::Read;
use std::path::Path;

use reqwest::{Certificate, ClientBuilder};

use crate::storage::StorageError;

/// Maximum accepted private-CA PEM bundle size.
pub const CA_FILE_LIMIT: usize = 1024 * 1024;

/// One or more private CA certificates added to a client's root store.
#[derive(Clone)]
pub struct CaTrust {
    certificates: Vec<Certificate>,
}

impl CaTrust {
    /// Reads a protected owner-only PEM CA bundle.
    ///
    /// On Unix the file must be a regular, non-symlink file owned by the
    /// effective user with no group/world permission bits. The read is bounded
    /// by [`CA_FILE_LIMIT`]. Empty or malformed bundles are rejected before any
    /// client is built or network request is sent.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] for an unsafe, missing, oversized, or
    /// malformed CA file.
    pub fn from_pem_file(path: &Path) -> Result<Self, StorageError> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = options
            .open(path)
            .map_err(|_| StorageError::Config("CA file is missing or unsafe"))?;
        let metadata = file
            .metadata()
            .map_err(|_| StorageError::Config("cannot inspect CA file"))?;
        if !metadata.is_file() {
            return Err(StorageError::Config("CA file is not a regular file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o077 != 0
            {
                return Err(StorageError::Config(
                    "CA file must be owner-only (0600 or stricter)",
                ));
            }
        }
        let mut bytes = Vec::new();
        file.take(u64::try_from(CA_FILE_LIMIT).unwrap_or(u64::MAX) + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| StorageError::Config("cannot read CA file"))?;
        if bytes.len() > CA_FILE_LIMIT {
            return Err(StorageError::Config("CA file exceeds the size limit"));
        }
        Self::from_pem(&bytes)
    }

    /// Parses a PEM CA bundle without touching the filesystem.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Config`] for an empty, oversized, or malformed
    /// bundle.
    pub fn from_pem(bytes: &[u8]) -> Result<Self, StorageError> {
        if bytes.len() > CA_FILE_LIMIT {
            return Err(StorageError::Config("CA file exceeds the size limit"));
        }
        let certificates = Certificate::from_pem_bundle(bytes)
            .map_err(|_| StorageError::Config("malformed CA certificate file"))?;
        if certificates.is_empty() {
            return Err(StorageError::Config("malformed CA certificate file"));
        }
        Ok(Self { certificates })
    }

    /// Returns the number of configured trust anchors.
    #[must_use]
    pub fn len(&self) -> usize {
        self.certificates.len()
    }

    /// Returns whether no trust anchors are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.certificates.is_empty()
    }

    /// Adds every configured CA certificate to one client builder.
    pub fn apply(&self, mut builder: ClientBuilder) -> ClientBuilder {
        for certificate in &self.certificates {
            builder = builder.add_root_certificate(certificate.clone());
        }
        builder
    }
}

impl std::fmt::Debug for CaTrust {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CaTrust")
            .field("certificate_count", &self.certificates.len())
            .finish()
    }
}
