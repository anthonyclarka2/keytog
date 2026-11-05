//! Black-box analyzer over sealed blobs and their public metadata.
//!
//! This module is the `tck-frame/v1` Adversary Byte Inspector. It answers
//! one question: given only the bytes a storage provider can see, plus the
//! metadata recorded alongside them, what could an attacker recover?
//!
//! The analyzer is deliberately independent of `container`. It never
//! decrypts, never inspects `tck-frame/v1` internals, and never needs a key.
//! Every blob is treated as an opaque byte string. The report is a count of
//! findings; `0` means the analyst extracted nothing.
//!
//! Findings reported by [`InspectionReport`]:
//!
//! - `plaintext_bytes_recovered` — total bytes recovered by matching the
//!   caller-supplied known-plaintext fragments against the blobs. Identical
//!   plaintexts sealed with different nonces share no ciphertext bytes, so
//!   this is `0` for honestly sealed objects.
//! - `exact_sizes_recovered` — number of records whose exact plaintext
//!   length is exposed by metadata (`declared_plaintext_len`). Buckets leak
//!   only an upper bound, so padded containers report `0`.
//! - `equality_classes_found` — number of groups of two or more
//!   byte-identical blobs. Distinct nonces defeat this for identical
//!   plaintexts.
//! - `mime_sniff_matches` — number of blobs whose bytes match a known
//!   `file-type`-style magic signature or an MPEG-TS sync pattern
//!   (`is_mpeg_ts_sync`). The built-in table is a spot check of offsets up
//!   to 262, not a copy of `file-type`; `scripts/file_type_oracle.mjs` run on
//!   full blobs is the authoritative sniff for release verification. Uniform
//!   random blobs can match a signature by chance, so only deterministic
//!   fixtures and the Phase 2 upload gate establish the MIME guarantee.
//! - `mime_label_leaks` — number of blobs whose public upload metadata declares
//!   a MIME type other than `application/octet-stream`.
//!
//! All counts saturate at `u64::MAX` rather than wrap.

use std::collections::HashMap;

/// Public, store-visible metadata for one blob.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct BlobInput<'a> {
    /// Blob bytes exactly as stored, including the nonce prefix.
    pub bytes: &'a [u8],
    /// CID or other stable identifier assigned by the store.
    pub cid: &'a str,
    /// MIME type declared at upload time, if any.
    ///
    /// Any value other than `application/octet-stream` is reported as a
    /// `mime_label_leaks` finding.
    pub declared_mime: Option<&'a str>,
    /// Exact plaintext length if a leaky record exposes one.
    ///
    /// `keytog` never sets this: plaintext lengths are encrypted inside
    /// chunk 0. The field exists so the inspector can report a metadata
    /// leak when some other writer records one.
    pub declared_plaintext_len: Option<u64>,
}

impl<'a> BlobInput<'a> {
    /// Builds an input with no declared MIME type or plaintext length.
    #[must_use]
    pub const fn new(bytes: &'a [u8], cid: &'a str) -> Self {
        Self {
            bytes,
            cid,
            declared_mime: None,
            declared_plaintext_len: None,
        }
    }

    /// Records the MIME type declared at upload time.
    #[must_use]
    pub const fn with_declared_mime(mut self, mime: &'a str) -> Self {
        self.declared_mime = Some(mime);
        self
    }

    /// Records an exact plaintext length exposed by the record metadata.
    #[must_use]
    pub const fn with_declared_plaintext_len(mut self, len: u64) -> Self {
        self.declared_plaintext_len = Some(len);
        self
    }
}

/// Outcome of an adversary analysis.
///
/// Every field is a count of findings. `0` across the board means the
/// analyst recovered nothing from the supplied blobs and metadata.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct InspectionReport {
    /// Bytes recovered via known-plaintext fragment matching.
    pub plaintext_bytes_recovered: u64,
    /// Records whose exact plaintext length is exposed by metadata.
    pub exact_sizes_recovered: u64,
    /// Groups of two or more byte-identical blobs.
    pub equality_classes_found: u64,
    /// Blobs matching a known MIME magic signature.
    pub mime_sniff_matches: u64,
    /// Blobs whose public metadata declares a non-generic MIME type.
    pub mime_label_leaks: u64,
}

impl InspectionReport {
    /// Returns `true` when the analysis recovered nothing.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.plaintext_bytes_recovered == 0
            && self.exact_sizes_recovered == 0
            && self.equality_classes_found == 0
            && self.mime_sniff_matches == 0
            && self.mime_label_leaks == 0
    }
}

/// Errors from adversary analysis.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AdversaryError {
    /// No blobs were supplied.
    #[error("at least one blob is required")]
    NoBlobs,
    /// A blob had zero bytes.
    #[error("blob {index} is empty")]
    EmptyBlob {
        /// Index of the offending blob.
        index: usize,
    },
    /// A blob carried an empty identifier.
    #[error("blob {index} has an empty cid")]
    EmptyCid {
        /// Index of the offending blob.
        index: usize,
    },
    /// A known-plaintext fragment was empty.
    #[error("known-plaintext fragment {index} is empty")]
    EmptyProbe {
        /// Index of the offending fragment.
        index: usize,
    },
}

/// Stateless entry point for adversary analysis.
///
/// The inspector holds no state and performs no I/O. It is a unit struct used
/// as a namespace: call [`AdversaryInspector::analyze`] directly.
#[derive(Clone, Copy, Debug)]
pub struct AdversaryInspector;

impl AdversaryInspector {
    /// Analyzes `blobs` and returns a finding report.
    ///
    /// `known_plaintexts` are fragments the analyst suspects are present,
    /// for example a document header of the sealed files. Pass an empty
    /// slice when none are known. Each fragment that occurs in a blob
    /// contributes `fragment.len()` bytes per occurrence to
    /// `plaintext_bytes_recovered`; non-overlapping occurrences are
    /// counted.
    ///
    /// # Errors
    ///
    /// - [`AdversaryError::NoBlobs`] when `blobs` is empty.
    /// - [`AdversaryError::EmptyBlob`] when a blob has no bytes.
    /// - [`AdversaryError::EmptyCid`] when a blob's `cid` is empty.
    /// - [`AdversaryError::EmptyProbe`] when a known-plaintext fragment
    ///   has no bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use keytog_core::adversary::{AdversaryInspector, BlobInput};
    ///
    /// let blobs = [BlobInput::new(b"opaque sealed bytes", "blob-cid")];
    /// let report = AdversaryInspector::analyze(&blobs, &[])?;
    /// assert!(report.is_clean());
    /// # Ok::<(), keytog_core::adversary::AdversaryError>(())
    /// ```
    pub fn analyze(
        blobs: &[BlobInput<'_>],
        known_plaintexts: &[&[u8]],
    ) -> Result<InspectionReport, AdversaryError> {
        if blobs.is_empty() {
            return Err(AdversaryError::NoBlobs);
        }
        for (index, blob) in blobs.iter().enumerate() {
            if blob.bytes.is_empty() {
                return Err(AdversaryError::EmptyBlob { index });
            }
            if blob.cid.is_empty() {
                return Err(AdversaryError::EmptyCid { index });
            }
        }
        for (index, probe) in known_plaintexts.iter().enumerate() {
            if probe.is_empty() {
                return Err(AdversaryError::EmptyProbe { index });
            }
        }

        Ok(InspectionReport {
            plaintext_bytes_recovered: count_plaintext_bytes(blobs, known_plaintexts),
            exact_sizes_recovered: count_exact_size_leaks(blobs),
            equality_classes_found: count_equality_classes(blobs),
            mime_sniff_matches: count_mime_matches(blobs),
            mime_label_leaks: count_mime_label_leaks(blobs),
        })
    }
}

/// Sums `probe.len()` over every non-overlapping occurrence of every probe
/// in every blob, saturating at `u64::MAX`.
fn count_plaintext_bytes(blobs: &[BlobInput<'_>], known_plaintexts: &[&[u8]]) -> u64 {
    let mut total = 0u64;
    for blob in blobs {
        for probe in known_plaintexts {
            if probe.len() > blob.bytes.len() {
                continue;
            }
            let mut offset = 0usize;
            while let Some(found) = find_subslice(&blob.bytes[offset..], probe) {
                total = total.saturating_add(probe.len() as u64);
                offset += found + probe.len();
            }
        }
    }
    total
}

/// Counts records whose metadata exposes an exact plaintext length.
fn count_exact_size_leaks(blobs: &[BlobInput<'_>]) -> u64 {
    blobs
        .iter()
        .filter(|blob| blob.declared_plaintext_len.is_some())
        .count() as u64
}

/// Counts groups of two or more byte-identical blobs.
///
/// Keys are borrowed slices, so no blob is copied. Counting is linear in the
/// total input bytes.
fn count_equality_classes(blobs: &[BlobInput<'_>]) -> u64 {
    let mut sizes: HashMap<&[u8], u64> = HashMap::with_capacity(blobs.len());
    for blob in blobs {
        *sizes.entry(blob.bytes).or_insert(0) += 1;
    }
    sizes.values().filter(|&&size| size >= 2).count() as u64
}

/// Counts blobs matching a known magic signature or an MPEG-TS sync pattern.
fn count_mime_matches(blobs: &[BlobInput<'_>]) -> u64 {
    blobs
        .iter()
        .filter(|blob| {
            is_mpeg_ts_sync(blob.bytes)
                || MAGIC_SIGNATURES.iter().any(|(offset, magic)| {
                    blob.bytes
                        .get(*offset..offset.saturating_add(magic.len()))
                        .is_some_and(|window| window == *magic)
                })
        })
        .count() as u64
}

/// Counts blobs whose public metadata declares a MIME type other than the
/// generic binary type.
///
/// `application/octet-stream` is the only safe public label. MIME types are
/// case-insensitive, so the comparison ignores ASCII case and surrounding
/// whitespace.
fn count_mime_label_leaks(blobs: &[BlobInput<'_>]) -> u64 {
    blobs
        .iter()
        .filter(|blob| {
            blob.declared_mime
                .is_some_and(|mime| !mime.trim().eq_ignore_ascii_case("application/octet-stream"))
        })
        .count() as u64
}

/// Matches `file-type`'s MPEG-TS checks: `0x47` at offsets 0 and 188 (raw
/// transport stream), or at 4 and 196 (BDAV, with a 4-byte timestamp prefix).
/// Uniform random bytes match the BDAV pair with probability 2^-16 per blob.
fn is_mpeg_ts_sync(bytes: &[u8]) -> bool {
    let at = |offset: usize| bytes.get(offset) == Some(&0x47);
    (at(0) && at(188)) || (at(4) && at(196))
}

/// Returns the offset of `needle` in `haystack`, or `None`.
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Magic signatures checked by [`count_mime_matches`].
///
/// This table is intentionally small: it covers the formats most likely to
/// appear in personal vaults and the low-byte prefixes historically
/// relevant to the PDS MIME-sniffing threat model. It is not a
/// re-implementation of `file-type`; `scripts/file_type_oracle.mjs`
/// performs the authoritative check against the real table.
const MAGIC_SIGNATURES: &[(usize, &[u8])] = &[
    (0, b"\x04\x22\x4d\x18"),  // LZ4 frame
    (0, b"\x06\x0e\x2b\x34"),  // MXF / KLV
    (0, b"\x0b\x77"),          // AC-3
    (0, b"\x89PNG\r\n\x1a\n"), // PNG
    (0, b"\xff\xd8\xff"),      // JPEG
    (0, b"%PDF-"),             // PDF
    (0, b"PK\x03\x04"),        // ZIP (local file header)
    (0, b"PK\x05\x06"),        // ZIP (empty archive)
    (0, b"PK\x07\x08"),        // ZIP (spanned archive)
    (0, b"\x1f\x8b"),          // gzip
    (0, b"\x7fELF"),           // ELF executable
    (0, b"SQLite format 3\0"), // SQLite
    (0, b"GIF87a"),            // GIF
    (0, b"GIF89a"),            // GIF
    (0, b"OggS"),              // Ogg container
    (0, b"ID3"),               // MP3 with ID3v2 tag
    (0, b"II*\x00"),           // TIFF (little endian)
    (0, b"MM\x00*"),           // TIFF (big endian)
    (0, b"RIFF"),              // RIFF container (WEBP/AVI/WAV)
    (0, b"\x1a\x45\xdf\xa3"),  // Matroska / WebM
    (0, b"%!PS-Adobe-"),       // PostScript
    (257, b"ustar"),           // tar archive
];
