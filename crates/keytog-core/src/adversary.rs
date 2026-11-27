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

use std::collections::{BTreeSet, HashMap, HashSet};

use serde_json::Value;

use crate::castle::{
    CASTLE_EPOCH_LINK_TYPE, CASTLE_HEAD_TYPE, CENVELOPE_TYPE, CITEM_TYPE, DEVICE_ENVELOPE_TYPE,
    GRANT_TYPE, PUK_ROTATION_TYPE,
};
use crate::keep::{
    KEEP_EPOCH_LINK_TYPE, KEEP_HEAD_TYPE, KEEP_INDEX_TYPE, KENVELOPE_TYPE, KITEM_TYPE,
};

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
    /// leak when some other writer records one. The Seam 2 harness sets it
    /// only as an analyzer-sensitivity input; it is not a deployment
    /// behavior of the signed record format.
    pub declared_plaintext_len: Option<u64>,
    /// Whether this blob belongs to a private Castle/Keep zone.
    ///
    /// Seam 2 labels every blob copied from a Castle/Keep record, including
    /// blobs the harness injects without a referencing record. The analyzer
    /// does not infer this from record paths, so an unreferenced private blob
    /// can still be marked and scanned.
    pub private: bool,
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
            private: false,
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

    /// Marks the blob as belonging to a private Castle/Keep zone.
    #[must_use]
    pub const fn with_private(mut self) -> Self {
        self.private = true;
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

/// Everything a hostile storage provider, its transcripts, and the local
/// anchors can show an attacker.
///
/// This is Seam 1 of the SPEC §17 harness: a snapshot of the public bytes and
/// metadata. The analyzer that consumes it performs no I/O and never
/// decrypts. Seam 2 (`keytog-atproto::chaos`) builds a real deployment and
/// supplies the snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttackerView<'a> {
    /// Every blob the store serves, one entry per object chunk reference.
    ///
    /// Duplicate references are intentionally kept: a hostile PDS that returns
    /// byte-identical chunks under two object references exposes an equality
    /// class even when the underlying store deduplicates the CID.
    pub blobs: Vec<BlobInput<'a>>,
    /// Every public record value the repository exposes, without paths.
    ///
    /// Records that carry a `blobs` array are treated as one object for the
    /// count-bucket metrics.
    pub records: Vec<Value>,
    /// Commit times in repository order, in milliseconds.
    ///
    /// Seam 2 supplies a simulated transcript because `MemoryAdapter` has no
    /// timestamped commit log. The real [`crate::castle::JitterPolicy`] path is
    /// exercised by its own tests and by the session executors.
    pub firehose_commit_times_ms: Vec<u64>,
    /// Repository CAR bytes when the attacker can export them.
    ///
    /// Seam 2 can supply either its default `LocalRecordArchiveV1` record-only
    /// CAR or a full `com.atproto.sync.getRepo` CAR with an MST and signed
    /// commit. Tests use [`crate::car::verify_repo_car`] before injecting a
    /// full export, so the "attacker has the full CAR" claim is exercised.
    /// `keytog-core` names only the byte view, not the adapter that produced
    /// it.
    pub repo_car_bytes: Option<&'a [u8]>,
    /// The repository DID document.
    pub did_document: Option<Value>,
    /// Whether local Town anchors were available to the attacker.
    ///
    /// Seam 2 persists a TAK-signed anchor in its local anchor log and reports
    /// whether that log exists. The analyzer does not currently score this; it
    /// is part of the §17.1 complete-download assumption.
    pub local_anchors_present: bool,
}

/// Countermeasure switches exercised by the SPEC §17.1 ablation matrix.
///
/// [`Default`] enables every countermeasure. Turning one field off models a
/// deployment that omitted exactly that protection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Countermeasures {
    /// Castle and Keep payloads are sealed with `tck-frame/v1` AEAD chunks.
    pub encryption: bool,
    /// Plaintext chunk counts are padded to powers of two.
    pub bucket_padding: bool,
    /// Session write times are jittered.
    pub jitter: bool,
    /// Uploaded blobs use the generic `application/octet-stream` MIME label.
    pub mime_gate: bool,
    /// Castle and Keep records carry verifier-checkable signatures and audit
    /// structure (envelopes, index, head coverage).
    pub audit_and_signatures: bool,
}

impl Default for Countermeasures {
    fn default() -> Self {
        Self {
            encryption: true,
            bucket_padding: true,
            jitter: true,
            mime_gate: true,
            audit_and_signatures: true,
        }
    }
}

/// One SPEC §17.1 adversary summary.
///
/// The CI harness fails when a Castle/Keep leak counter is non-zero with all
/// countermeasures enabled. `timestamps_jittered` must be `true`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AdversaryReport {
    /// Bytes recovered by matching known-plaintext probes in blob, record, CAR,
    /// or DID-document bytes.
    pub plaintext_bytes_recovered: u64,
    /// Blobs whose metadata exposes an exact plaintext length.
    ///
    /// This is an analyzer-sensitivity counter: Seam 2 supplies the metadata a
    /// leaky writer would publish; the signed record format never carries it.
    pub exact_sizes_recovered: u64,
    /// Groups of two or more byte-identical chunk references.
    ///
    /// Honest sealing uses a fresh 24-byte nonce per chunk, so the probability
    /// of a false equality class is negligible (2^-192 per chunk pair).
    pub equality_classes_found: u64,
    /// Blobs whose bytes match a known magic signature or MPEG-TS sync pair.
    pub mime_sniff_matches: u64,
    /// Blobs whose public upload label is not `application/octet-stream`.
    pub mime_label_leaks: u64,
    /// Number of distinct `blobs`-array lengths observed across records.
    ///
    /// Each record with a `blobs` array is one object; its array length is the
    /// published padded chunk count. An honest deployment therefore reports
    /// only power-of-two bucket sizes.
    pub distinct_count_buckets: u64,
    /// Objects whose published `blobs`-array length is not a power of two.
    pub non_power_of_two_object_counts: u64,
    /// Plaintext timestamp fields visible to the attacker.
    ///
    /// Counts `createdAt`/`issuedAt` keys in Castle/Keep records plus any
    /// RFC 3339-shaped string in a Castle/Keep record and in a private-zone
    /// blob. Blobs labeled [`BlobInput::private`] are scanned even when no
    /// Castle/Keep record references them, so an orphaned private blob cannot
    /// hide a timestamp. Town timestamps and Town blobs are public by design
    /// and are not counted.
    pub plaintext_private_timestamps: u64,
    /// Whether the commit transcript has at least two differing, non-zero
    /// consecutive gaps.
    pub timestamps_jittered: bool,
    /// Castle/Keep records whose public `signatures` shape is missing or
    /// malformed.
    pub signature_failures_detected: u64,
    /// Detectable Castle/Keep audit-shape failures (missing index, missing
    /// current-epoch envelope coverage, or an epoch mismatch).
    pub audit_failures_detected: u64,
}

/// Analyzes one attacker view and returns the SPEC §17.1 summary.
///
/// `known_plaintexts` are fragments the attacker suspects. Every non-empty
/// fragment is searched in blob, record, CAR, and DID-document bytes. The
/// analyzer never decrypts and never performs I/O.
///
/// # Errors
///
/// - [`AdversaryError::NoBlobs`] when the view has no blobs, records, CAR
///   bytes, or DID document.
/// - [`AdversaryError::EmptyBlob`] when a blob has no bytes.
/// - [`AdversaryError::EmptyCid`] when a blob's `cid` is empty.
/// - [`AdversaryError::EmptyProbe`] when a known-plaintext fragment is empty.
pub fn analyze_view(
    view: &AttackerView<'_>,
    known_plaintexts: &[&[u8]],
) -> Result<AdversaryReport, AdversaryError> {
    if view.blobs.is_empty()
        && view.records.is_empty()
        && view.repo_car_bytes.is_none()
        && view.did_document.is_none()
    {
        return Err(AdversaryError::NoBlobs);
    }
    for (index, blob) in view.blobs.iter().enumerate() {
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

    Ok(AdversaryReport {
        plaintext_bytes_recovered: count_view_plaintext(view, known_plaintexts),
        exact_sizes_recovered: count_exact_size_leaks(&view.blobs),
        equality_classes_found: count_equality_classes(&view.blobs),
        mime_sniff_matches: count_mime_matches(&view.blobs),
        mime_label_leaks: count_mime_label_leaks(&view.blobs),
        distinct_count_buckets: count_distinct_buckets(&view.records),
        non_power_of_two_object_counts: count_non_power_of_two_objects(&view.records),
        plaintext_private_timestamps: count_private_timestamps(view),
        timestamps_jittered: timestamps_are_jittered(&view.firehose_commit_times_ms),
        signature_failures_detected: count_signature_failures(&view.records),
        audit_failures_detected: count_audit_failures(&view.records),
    })
}

/// Sums known-plaintext occurrences across every public byte source.
fn count_view_plaintext(view: &AttackerView<'_>, known_plaintexts: &[&[u8]]) -> u64 {
    let mut total = count_plaintext_bytes(&view.blobs, known_plaintexts);
    if let Some(car) = view.repo_car_bytes {
        total = total.saturating_add(count_probe_bytes(car, known_plaintexts));
    }
    for record in &view.records {
        if let Ok(bytes) = serde_json::to_vec(record) {
            total = total.saturating_add(count_probe_bytes(&bytes, known_plaintexts));
        }
    }
    if let Some(document) = &view.did_document
        && let Ok(bytes) = serde_json::to_vec(document)
    {
        total = total.saturating_add(count_probe_bytes(&bytes, known_plaintexts));
    }
    total
}

/// Counts non-overlapping probe occurrences in a byte string.
fn count_probe_bytes(bytes: &[u8], known_plaintexts: &[&[u8]]) -> u64 {
    let mut total = 0u64;
    for probe in known_plaintexts {
        if probe.len() > bytes.len() {
            continue;
        }
        let mut offset = 0usize;
        while let Some(found) = find_subslice(&bytes[offset..], probe) {
            total = total.saturating_add(probe.len() as u64);
            offset += found + probe.len();
        }
    }
    total
}

/// Returns whether `value` is a Castle or Keep record type.
fn is_private_zone_record(value: &Value) -> bool {
    matches!(
        value.get("$type").and_then(Value::as_str),
        Some(
            CASTLE_HEAD_TYPE
                | CENVELOPE_TYPE
                | DEVICE_ENVELOPE_TYPE
                | PUK_ROTATION_TYPE
                | CASTLE_EPOCH_LINK_TYPE
                | CITEM_TYPE
                | GRANT_TYPE
                | KEEP_HEAD_TYPE
                | KENVELOPE_TYPE
                | KEEP_EPOCH_LINK_TYPE
                | KITEM_TYPE
                | KEEP_INDEX_TYPE
        )
    )
}

/// Counts distinct published `blobs`-array lengths.
fn count_distinct_buckets(records: &[Value]) -> u64 {
    let mut buckets = BTreeSet::new();
    for record in records {
        if let Some(blobs) = record.get("blobs").and_then(Value::as_array) {
            buckets.insert(blobs.len());
        }
    }
    u64::try_from(buckets.len()).unwrap_or(u64::MAX)
}

/// Counts objects whose published `blobs`-array length is not a power of two.
fn count_non_power_of_two_objects(records: &[Value]) -> u64 {
    let mut total = 0u64;
    for record in records {
        if let Some(blobs) = record.get("blobs").and_then(Value::as_array) {
            let count = blobs.len();
            if count == 0 || !count.is_power_of_two() {
                total = total.saturating_add(1);
            }
        }
    }
    total
}

/// Counts plaintext timestamps visible in private records and their blobs.
fn count_private_timestamps(view: &AttackerView<'_>) -> u64 {
    let mut total = 0u64;
    let mut private_blobs = HashSet::new();
    for record in &view.records {
        if !is_private_zone_record(record) {
            continue;
        }
        total = total.saturating_add(count_timestamp_fields(record));
        if let Some(blobs) = record.get("blobs").and_then(Value::as_array) {
            for blob in blobs {
                if let Some(cid) = blob
                    .get("ref")
                    .and_then(|reference| reference.get("$link"))
                    .and_then(Value::as_str)
                {
                    private_blobs.insert(cid);
                }
            }
        }
    }
    for blob in &view.blobs {
        if blob.private || private_blobs.contains(blob.cid) {
            total = total.saturating_add(count_rfc3339_prefixes(blob.bytes));
        }
    }
    total
}

/// Counts timestamp fields and RFC 3339-shaped strings inside one record.
fn count_timestamp_fields(value: &Value) -> u64 {
    let mut total = 0u64;
    match value {
        Value::Object(map) => {
            for (key, nested) in map {
                if key == "createdAt" || key == "issuedAt" {
                    total = total.saturating_add(1);
                    continue;
                }
                if let Value::String(text) = nested
                    && looks_like_rfc3339(text.as_bytes())
                {
                    total = total.saturating_add(1);
                    continue;
                }
                total = total.saturating_add(count_timestamp_fields(nested));
            }
        }
        Value::Array(items) => {
            for item in items {
                total = total.saturating_add(count_timestamp_fields(item));
            }
        }
        Value::String(text) if looks_like_rfc3339(text.as_bytes()) => total = 1,
        _ => {}
    }
    total
}

/// Counts RFC 3339-shaped `YYYY-MM-DDTHH:MM:SS` prefixes in raw bytes.
fn count_rfc3339_prefixes(bytes: &[u8]) -> u64 {
    let mut total = 0u64;
    let mut offset = 0usize;
    while offset + 19 <= bytes.len() {
        if looks_like_rfc3339(&bytes[offset..]) {
            total = total.saturating_add(1);
            offset += 19;
        } else {
            offset += 1;
        }
    }
    total
}

/// Returns whether `bytes` starts with the RFC 3339 date-time shape.
fn looks_like_rfc3339(bytes: &[u8]) -> bool {
    let Some(window) = bytes.get(..19) else {
        return false;
    };
    let digit = |index: usize| window[index].is_ascii_digit();
    digit(0)
        && digit(1)
        && digit(2)
        && digit(3)
        && window[4] == b'-'
        && digit(5)
        && digit(6)
        && window[7] == b'-'
        && digit(8)
        && digit(9)
        && window[10] == b'T'
        && digit(11)
        && digit(12)
        && window[13] == b':'
        && digit(14)
        && digit(15)
        && window[16] == b':'
        && digit(17)
        && digit(18)
}

/// Returns whether the commit transcript looks jittered.
///
/// The definition is deliberately deterministic: the view must contain at
/// least three commit times, every consecutive gap must be non-zero, and at
/// least two gaps must differ. A fixed cadence, a single commit, a repeated
/// millisecond, or a non-monotonic transcript reports `false`.
fn timestamps_are_jittered(times: &[u64]) -> bool {
    if times.len() < 3 {
        return false;
    }
    let mut first = None;
    let mut different = false;
    for pair in times.windows(2) {
        let gap = pair[1].saturating_sub(pair[0]);
        if gap == 0 {
            return false;
        }
        match first {
            None => first = Some(gap),
            Some(expected) if gap != expected => different = true,
            Some(_) => {}
        }
    }
    different
}

/// Counts Castle/Keep records with a missing or malformed signature shape.
fn count_signature_failures(records: &[Value]) -> u64 {
    records
        .iter()
        .filter(|record| is_private_zone_record(record) && !signature_shape_is_valid(record))
        .count() as u64
}

/// Checks the public signature shape without verifying cryptography.
fn signature_shape_is_valid(record: &Value) -> bool {
    let Some(signatures) = record.get("signatures").and_then(Value::as_array) else {
        return false;
    };
    if signatures.is_empty() {
        return false;
    }
    signatures.iter().all(|signature| {
        let record_type = signature.get("$type").and_then(Value::as_str);
        matches!(
            record_type,
            Some(crate::castle::CASTLE_SIGNATURE_TYPE | crate::keep::KEEP_SIGNATURE_TYPE)
        ) && signature
            .get("key")
            .and_then(Value::as_str)
            .is_some_and(|key| key.starts_with("did:key:"))
            && signature
                .get("cid")
                .and_then(Value::as_str)
                .is_some_and(|cid| !cid.is_empty())
            && signature
                .get("signature")
                .and_then(|bytes| bytes.get("$bytes"))
                .and_then(Value::as_str)
                .is_some_and(|bytes| !bytes.is_empty())
    })
}

/// Counts audit-shape failures visible without any key.
fn count_audit_failures(records: &[Value]) -> u64 {
    let mut total = 0u64;
    if let Some(head) = find_record_type(records, KEEP_HEAD_TYPE) {
        let head_epoch = head.get("epoch").and_then(Value::as_u64);
        let head_seq = head.get("headSeq").and_then(Value::as_u64).unwrap_or(0);
        match find_record_type(records, KEEP_INDEX_TYPE) {
            None => total = total.saturating_add(1),
            Some(index) if index.get("epoch").and_then(Value::as_u64) != head_epoch => {
                total = total.saturating_add(1);
            }
            Some(_) => {}
        }
        for record in records {
            let record_type = record.get("$type").and_then(Value::as_str);
            if matches!(record_type, Some(KITEM_TYPE | KENVELOPE_TYPE))
                && record.get("epoch").and_then(Value::as_u64) != head_epoch
            {
                total = total.saturating_add(1);
            }
        }
        total = total.saturating_add(count_missing_keep_device_envelopes(
            records, head, head_epoch, head_seq,
        ));
    }
    if let Some(head) = find_record_type(records, CASTLE_HEAD_TYPE) {
        let head_epoch = head.get("epoch").and_then(Value::as_u64);
        let has_current_envelope = records.iter().any(|record| {
            record.get("$type").and_then(Value::as_str) == Some(CENVELOPE_TYPE)
                && record.get("epoch").and_then(Value::as_u64) == head_epoch
        });
        if !has_current_envelope {
            total = total.saturating_add(1);
        }
        for record in records {
            let record_type = record.get("$type").and_then(Value::as_str);
            if matches!(
                record_type,
                Some(CITEM_TYPE | CENVELOPE_TYPE | DEVICE_ENVELOPE_TYPE)
            ) && record.get("epoch").and_then(Value::as_u64) != head_epoch
            {
                total = total.saturating_add(1);
            }
        }
    }
    total
}

/// Returns the first record with `$type == record_type`.
fn find_record_type<'a>(records: &'a [Value], record_type: &str) -> Option<&'a Value> {
    records
        .iter()
        .find(|record| record.get("$type").and_then(Value::as_str) == Some(record_type))
}

/// Counts missing device coverage in the Keep envelope set.
fn count_missing_keep_device_envelopes(
    records: &[Value],
    head: &Value,
    head_epoch: Option<u64>,
    head_seq: u64,
) -> u64 {
    let Some(devices) = head.get("devices").and_then(Value::as_array) else {
        return 0;
    };
    let active: HashSet<&str> = devices
        .iter()
        .filter(|device| {
            let added = device
                .get("addedAtSeq")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let removed = device.get("removedAtSeq").and_then(Value::as_u64);
            added <= head_seq && removed.is_none_or(|removed| removed > head_seq)
        })
        .filter_map(|device| device.get("deviceId").and_then(Value::as_str))
        .collect();
    if active.is_empty() {
        return 0;
    }
    let covered: HashSet<&str> = records
        .iter()
        .filter(|record| record.get("$type").and_then(Value::as_str) == Some(KENVELOPE_TYPE))
        .filter(|record| record.get("epoch").and_then(Value::as_u64) == head_epoch)
        .filter_map(|record| record.get("deviceId").and_then(Value::as_str))
        .collect();
    u64::from(active.iter().any(|device| !covered.contains(device)))
}
