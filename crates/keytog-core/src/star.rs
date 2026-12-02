//! DASL STAR archives, Space LtHash digests, HPKE Secret Export, and RFC 9421
//! HTTP Message Signature verification.
//!
//! This module implements the ATProto Spaces verification path that replaces
//! CAR/MST verification for Space repos (`5.A4b`, `SM-47`, OD-4). It has no
//! I/O: callers supply the exact STAR bytes, the expected repo and Space ref,
//! the RFC 9421 headers from the export response, and the HPKE-secret-export
//! output established for that request.
//!
//! # Trust model
//!
//! Space repo bytes are **untrusted** until [`verify_space_repo_star`] passes:
//! the canonical DRISL metadata is checked against the RFC 9421 Commit MAC, and
//! every canonical record is folded into a 2048-byte BLAKE3-XOF LtHash whose
//! SHA-256 digest must equal the commit's `data`. A caller must still resolve
//! the author's `#atproto_kem` key (see [`extract_atproto_kem_key`]) and
//! [`KemVerifyingKey`]) independently of the export host, derive one fresh
//! secret per request, and verify Keytog signatures and freshness before
//! trusting vault state.
//!
//! # STAR profile
//!
//! An `atproto-space-repo` archive starts with the magic bytes
//! `0x2A 0x6C 0x01 0x00`, a length-prefixed canonical DRISL metadata map, then
//! zero or more `0x01`-prefixed `{collection}/{rkey}` key / DRISL record pairs
//! in strict lexicographic byte order, and ends with exactly one `0x00` EOF
//! byte and no trailing data. `atproto-space-meta` archives use the same
//! framing with three ordered sections: `policy`, policy state, and
//! `writer/{did}` entries.
//!
//! Secrets ([`KemPrivateKey`], [`SpaceCredentialSigningKey`], and every
//! [`Zeroizing`] shared secret) are never rendered by `Debug` or `Display`.
//! HMAC comparisons use the `hmac` crate's constant-time verification.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

use atproto_dasl::Ipld;
use atproto_dasl::cid::compute_cid;
use data_encoding::BASE64;
use hmac::{Hmac, KeyInit, Mac};
use hpke::{
    Deserializable, OpModeR, OpModeS, Serializable, aead::ExportOnlyAead, kdf::HkdfSha256,
    kem::DhP256HkdfSha256, kem::Kem, setup_receiver, setup_sender,
};
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::town::didkey;

type HmacSha256 = Hmac<Sha256>;

/// STAR magic bytes: ascii `*l`, format version 1, and a null byte.
pub const STAR_MAGIC: [u8; 4] = [0x2A, 0x6C, 0x01, 0x00];

/// Profile metadata limit: 64 KiB.
pub const MAX_METADATA_BYTES: usize = 64 * 1024;

/// Profile key limit: 4 KiB.
pub const MAX_KEY_BYTES: usize = 4 * 1024;

/// Profile value limit: 1 MiB.
pub const MAX_VALUE_BYTES: usize = 1024 * 1024;

/// LtHash state size in bytes (1024 little-endian `u16` lanes).
pub const LT_HASH_STATE_BYTES: usize = 2048;

/// SHA-256 digest of the empty LtHash state.
pub const EMPTY_LT_HASH_DIGEST: [u8; 32] = [
    0xe5, 0xa0, 0x0a, 0xa9, 0x99, 0x1a, 0xc8, 0xa5, 0xee, 0x31, 0x09, 0x84, 0x4d, 0x84, 0xa5, 0x55,
    0x83, 0xbd, 0x20, 0x57, 0x2a, 0xd3, 0xff, 0xcd, 0x42, 0x79, 0x2f, 0x3c, 0x36, 0xb1, 0x83, 0xad,
];

/// HPKE `info` label for the Space MAC secret.
const MAC_INFO: &[u8] = b"atproto-mac";

/// Export-only AEAD id in RFC 9180 is `0xFFFF`; `L` is fixed at 32 bytes.
const MAC_SECRET_BYTES: usize = 32;

/// STAR record control byte: another key/value pair follows.
const CONTROL_PAIR: u8 = 0x01;
/// STAR control byte: end of archive.
const CONTROL_END: u8 = 0x00;

/// Bound on parsed RFC 9421 structured-field input.
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Hard ceilings accepted by [`StarLimits::validate`].
const HARD_MAX_STAR_BYTES: usize = 1024 * 1024 * 1024;
const HARD_MAX_METADATA_BYTES: usize = 16 * 1024 * 1024;
const HARD_MAX_KEY_BYTES: usize = 1024 * 1024;
const HARD_MAX_VALUE_BYTES: usize = 64 * 1024 * 1024;
const HARD_MAX_RECORDS: usize = 10_000_000;

/// Errors from STAR verification, HPKE secret export, and RFC 9421 checks.
///
/// No variant carries secret material.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StarError {
    /// The archive exceeds the caller's total byte limit.
    #[error("STAR archive exceeds the configured size limit")]
    ArchiveTooLarge,
    /// The four magic bytes are wrong.
    #[error("invalid STAR magic")]
    InvalidMagic,
    /// The archive ended before a required field was complete.
    #[error("truncated STAR archive")]
    Truncated,
    /// Bytes follow the `0x00` end marker.
    #[error("trailing bytes after the STAR end marker")]
    TrailingBytes,
    /// A length prefix is not a minimal 63-bit unsigned varint.
    #[error("invalid STAR varint")]
    InvalidVarint,
    /// A control byte is neither `0x01` nor `0x00`.
    #[error("invalid STAR control byte {0:#04x}")]
    InvalidControlByte(u8),
    /// A record key is empty or not a valid `{collection}/{rkey}` path.
    #[error("invalid STAR record key")]
    InvalidKey,
    /// Record keys are not in strict lexicographic byte order.
    #[error("STAR record keys are out of order")]
    KeyOrder,
    /// The same record key appears more than once.
    #[error("duplicate STAR record key")]
    DuplicateKey,
    /// The metadata block exceeds the configured limit.
    #[error("STAR metadata exceeds the configured size limit")]
    MetadataTooLarge,
    /// A record key exceeds the configured limit.
    #[error("STAR record key exceeds the configured size limit")]
    KeyTooLarge,
    /// A record value exceeds the configured limit.
    #[error("STAR record value exceeds the configured size limit")]
    ValueTooLarge,
    /// The archive has more records than the configured limit.
    #[error("STAR archive has too many records")]
    TooManyRecords,
    /// Bytes are not canonical DRISL.
    #[error("invalid or non-canonical DRISL data")]
    InvalidDrisl,
    /// The metadata `$type` is not a supported Space profile.
    #[error("unsupported STAR metadata profile")]
    UnsupportedMetadataType,
    /// The metadata `ver` is not supported.
    #[error("unsupported STAR metadata version")]
    UnsupportedMetadataVersion,
    /// A metadata field is missing, mistyped, or malformed.
    #[error("invalid STAR metadata")]
    InvalidMetadata,
    /// The metadata or commit names a different repo than expected.
    #[error("STAR repo does not match the expected repo")]
    RepoMismatch,
    /// The metadata or commit names a different Space than expected.
    #[error("STAR space does not match the expected space")]
    SpaceMismatch,
    /// The MACed commit header disagrees with the archive metadata.
    #[error("STAR commit header does not match the archive metadata")]
    CommitMismatch,
    /// A required `Atproto-Space-Commit` or `Atproto-Space-Record` header is absent.
    #[error("required Space MAC header is missing")]
    MissingMac,
    /// The HMAC over the RFC 9421 signature base does not match.
    #[error("Space MAC verification failed")]
    MacMismatch,
    /// A signature's optional `keyid` differs from the expected request key.
    #[error("Space MAC key identifier does not match the request")]
    KeyIdMismatch,
    /// The recomputed LtHash digest does not match the commit `data`.
    #[error("STAR LtHash digest mismatch")]
    LtHashMismatch,
    /// The caller's limits are zero or exceed the hard ceilings.
    #[error("invalid STAR limits")]
    InvalidLimits,
    /// A key is not a base58btc multicodec `0x1200` P-256 key.
    #[error("invalid P-256 did:key")]
    InvalidDidKey,
    /// A P-256 public or private key is invalid.
    #[error("invalid P-256 KEM key")]
    InvalidKemKey,
    /// The DID document has no `#atproto_kem` verification method.
    #[error("DID document has no #atproto_kem key")]
    MissingKemKey,
    /// More than one `#atproto_kem` verification method was found.
    #[error("DID document has multiple #atproto_kem keys")]
    AmbiguousKemKey,
    /// The DID document shape is invalid.
    #[error("invalid DID document")]
    InvalidDidDocument,
    /// HPKE key agreement or secret export failed.
    #[error("HPKE secret export failed")]
    Hpke,
    /// An RFC 9421 structured field or Signature-Input value is malformed.
    #[error("invalid RFC 9421 structured field")]
    InvalidSignatureInput,
    /// An `Atproto-Space-Commit` or `Atproto-Space-Record` header value is malformed.
    #[error("invalid Space MAC header value")]
    InvalidMacHeader,
    /// No signature in `Signature-Input` matched the required profile tag.
    #[error("required RFC 9421 signature is missing")]
    MissingSignature,
    /// The signature parameters are unknown, mistyped, or rejected by the profile.
    #[error("invalid RFC 9421 signature parameters")]
    InvalidSignatureParameters,
    /// The signature names an algorithm other than the profile's algorithm.
    #[error("unsupported RFC 9421 signature algorithm")]
    UnsupportedAlgorithm,
    /// The covered components do not match the profile exactly.
    #[error("RFC 9421 covered components do not match the profile")]
    WrongComponents,
    /// An ECDSA signature is malformed or does not verify.
    #[error("RFC 9421 signature verification failed")]
    SignatureMismatch,
    /// The `atproto-space-meta` sections are missing or out of order.
    #[error("invalid atproto-space-meta section ordering")]
    InvalidMetaSection,
}

/// Limits applied while parsing one STAR archive.
///
/// [`Default`] applies the profile's operational limits: 64 KiB metadata,
/// 4 KiB keys, 1 MiB values, 100,000 records, and 64 MiB total input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StarLimits {
    /// Maximum total archive size in bytes.
    pub max_star_bytes: usize,
    /// Maximum metadata block size in bytes.
    pub max_metadata_bytes: usize,
    /// Maximum record key size in bytes.
    pub max_key_bytes: usize,
    /// Maximum record value size in bytes.
    pub max_value_bytes: usize,
    /// Maximum number of records (or meta entries).
    pub max_records: usize,
}

impl Default for StarLimits {
    fn default() -> Self {
        Self {
            max_star_bytes: 64 * 1024 * 1024,
            max_metadata_bytes: MAX_METADATA_BYTES,
            max_key_bytes: MAX_KEY_BYTES,
            max_value_bytes: MAX_VALUE_BYTES,
            max_records: 100_000,
        }
    }
}

impl StarLimits {
    /// Checks that every limit is non-zero and within a hard ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`StarError::InvalidLimits`] when a limit is zero or exceeds the
    /// hard ceiling for that field.
    pub fn validate(&self) -> Result<(), StarError> {
        if self.max_star_bytes == 0
            || self.max_star_bytes > HARD_MAX_STAR_BYTES
            || self.max_metadata_bytes == 0
            || self.max_metadata_bytes > HARD_MAX_METADATA_BYTES
            || self.max_key_bytes == 0
            || self.max_key_bytes > HARD_MAX_KEY_BYTES
            || self.max_value_bytes == 0
            || self.max_value_bytes > HARD_MAX_VALUE_BYTES
            || self.max_records == 0
            || self.max_records > HARD_MAX_RECORDS
        {
            return Err(StarError::InvalidLimits);
        }
        Ok(())
    }
}

/// A P-256 `#atproto_kem` public key parsed from a Multikey `did:key`.
#[derive(Clone, PartialEq, Eq)]
pub struct KemVerifyingKey {
    key: PublicKey,
    sec1: [u8; 33],
    did_key: String,
}

impl KemVerifyingKey {
    /// Parses a compressed P-256 key from a `did:key`.
    ///
    /// # Errors
    ///
    /// Returns [`StarError::InvalidDidKey`] for a non-base58btc multibase, a
    /// multicodec other than `0x1200`, or a wrong-length point, and
    /// [`StarError::InvalidKemKey`] when the point is not on P-256.
    pub fn from_did_key(did_key: &str) -> Result<Self, StarError> {
        let sec1 = didkey::decode(did_key).map_err(|_| StarError::InvalidDidKey)?;
        Self::from_sec1(sec1)
    }

    /// Parses a `publicKeyMultibase` value from an `#atproto_kem` method.
    ///
    /// Accepts either a bare multibase string (normally `z...`) or a full
    /// `did:key` string.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`KemVerifyingKey::from_did_key`].
    pub fn from_multikey(multikey: &str) -> Result<Self, StarError> {
        if multikey.starts_with("did:key:") {
            return Self::from_did_key(multikey);
        }
        if !multikey.starts_with('z') {
            return Err(StarError::InvalidDidKey);
        }
        let did_key = format!("did:key:{multikey}");
        Self::from_did_key(&did_key)
    }

    /// Returns the canonical compressed P-256 `did:key`.
    #[must_use]
    pub fn did_key(&self) -> &str {
        &self.did_key
    }

    fn from_sec1(sec1: [u8; 33]) -> Result<Self, StarError> {
        let key = PublicKey::from_sec1_bytes(&sec1).map_err(|_| StarError::InvalidKemKey)?;
        Ok(Self {
            key,
            sec1,
            did_key: didkey::encode(&sec1),
        })
    }

    fn hpke_public_key(&self) -> Result<<DhP256HkdfSha256 as Kem>::PublicKey, StarError> {
        let encoded = self.key.to_sec1_point(false);
        <DhP256HkdfSha256 as Kem>::PublicKey::from_bytes(encoded.as_bytes())
            .map_err(|_| StarError::InvalidKemKey)
    }
}

impl fmt::Debug for KemVerifyingKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KemVerifyingKey")
            .field("did_key", &self.did_key)
            .finish_non_exhaustive()
    }
}

/// A zeroizing P-256 private key for `#atproto_kem` decapsulation.
///
/// The inner `p256::SecretKey` is `ZeroizeOnDrop`; this wrapper additionally
/// redacts `Debug` and never renders key bytes.
pub struct KemPrivateKey {
    inner: SecretKey,
}

impl KemPrivateKey {
    /// Builds a key from a 32-byte P-256 scalar.
    ///
    /// # Errors
    ///
    /// Returns [`StarError::InvalidKemKey`] when the scalar is zero or not
    /// below the P-256 group order.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, StarError> {
        SecretKey::from_slice(bytes)
            .map(|inner| Self { inner })
            .map_err(|_| StarError::InvalidKemKey)
    }

    /// Generates a fresh key from the operating-system CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`StarError::InvalidKemKey`] when entropy is unavailable or every
    /// sampled scalar is out of range.
    pub fn generate() -> Result<Self, StarError> {
        for _ in 0..4 {
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(seed.as_mut_slice()).map_err(|_| StarError::InvalidKemKey)?;
            if let Ok(key) = Self::from_bytes(&seed) {
                return Ok(key);
            }
        }
        Err(StarError::InvalidKemKey)
    }

    /// Returns the matching public key.
    #[must_use]
    pub fn verifying_key(&self) -> KemVerifyingKey {
        let sec1 = compressed_sec1(&self.inner.public_key());
        KemVerifyingKey {
            key: self.inner.public_key(),
            sec1,
            did_key: didkey::encode(&sec1),
        }
    }
}

impl fmt::Debug for KemPrivateKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KemPrivateKey")
            .finish_non_exhaustive()
    }
}

impl fmt::Display for KemPrivateKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

/// A zeroizing P-256 signing key for the `atproto-space-credential` profile.
///
/// The inner `p256::ecdsa::SigningKey` is `ZeroizeOnDrop`; this wrapper
/// redacts `Debug` and never renders key bytes.
pub struct SpaceCredentialSigningKey {
    inner: SigningKey,
}

impl SpaceCredentialSigningKey {
    /// Builds a signing key from a 32-byte P-256 scalar.
    ///
    /// # Errors
    ///
    /// Returns [`StarError::InvalidKemKey`] when the scalar is invalid.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, StarError> {
        SigningKey::from_slice(seed)
            .map(|inner| Self { inner })
            .map_err(|_| StarError::InvalidKemKey)
    }

    /// Generates a fresh signing key from the operating-system CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`StarError::InvalidKemKey`] when entropy is unavailable or every
    /// sampled scalar is out of range.
    pub fn generate() -> Result<Self, StarError> {
        for _ in 0..4 {
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(seed.as_mut_slice()).map_err(|_| StarError::InvalidKemKey)?;
            if let Ok(key) = Self::from_seed(&seed) {
                return Ok(key);
            }
        }
        Err(StarError::InvalidKemKey)
    }

    /// Returns the public verification key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        *self.inner.verifying_key()
    }
}

impl fmt::Debug for SpaceCredentialSigningKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SpaceCredentialSigningKey")
            .finish_non_exhaustive()
    }
}

impl fmt::Display for SpaceCredentialSigningKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

/// Derives a fresh Space MAC secret for a syncer request.
///
/// Uses HPKE Base mode with `DHKEM(P-256, HKDF-SHA256)`, `HKDF-SHA256`, the
/// export-only AEAD (`0xFFFF`), `info = "atproto-mac"`,
/// `exporter_context = ""`, and `L = 32`. The returned string is the ephemeral
/// compressed P-256 public key as a `did:key`, to be sent as the
/// `Accept-Signature` `keyid`.
///
/// # Errors
///
/// Returns [`StarError::InvalidKemKey`] for an unusable author key and
/// [`StarError::Hpke`] when HPKE encapsulation or export fails.
pub fn derive_space_mac_secret(
    author_kem: &KemVerifyingKey,
) -> Result<(String, Zeroizing<[u8; MAC_SECRET_BYTES]>), StarError> {
    let public = author_kem.hpke_public_key()?;
    let mode = OpModeS::<DhP256HkdfSha256>::Base;
    let (encapped, context) =
        setup_sender::<ExportOnlyAead, HkdfSha256, DhP256HkdfSha256>(&mode, &public, MAC_INFO)
            .map_err(|_| StarError::Hpke)?;
    let secret = export_secret(&context)?;

    let encoded = encapped.to_bytes();
    let ephemeral = PublicKey::from_sec1_bytes(encoded.as_slice()).map_err(|_| StarError::Hpke)?;
    let sec1 = compressed_sec1(&ephemeral);
    Ok((didkey::encode(&sec1), secret))
}

/// Derives the same Space MAC secret from the sender's ephemeral `did:key`.
///
/// This is the receiver half of [`derive_space_mac_secret`]. It exists so
/// readers and tests can reproduce a host's derivation; production syncers
/// normally call the sender helper.
///
/// # Errors
///
/// Returns [`StarError::InvalidDidKey`] for a malformed ephemeral key,
/// [`StarError::InvalidKemKey`] for an invalid point, and [`StarError::Hpke`]
/// when decapsulation or export fails.
pub fn derive_space_mac_secret_receive(
    ephemeral_key: &str,
    recipient_key: &KemPrivateKey,
) -> Result<Zeroizing<[u8; MAC_SECRET_BYTES]>, StarError> {
    let sec1 = didkey::decode(ephemeral_key).map_err(|_| StarError::InvalidDidKey)?;
    let ephemeral = PublicKey::from_sec1_bytes(&sec1).map_err(|_| StarError::InvalidKemKey)?;
    let encoded = ephemeral.to_sec1_point(false);
    let encapped = <DhP256HkdfSha256 as Kem>::EncappedKey::from_bytes(encoded.as_bytes())
        .map_err(|_| StarError::InvalidKemKey)?;
    let scalar = Zeroizing::new(recipient_key.inner.to_bytes());
    let private = <DhP256HkdfSha256 as Kem>::PrivateKey::from_bytes(scalar.as_slice())
        .map_err(|_| StarError::InvalidKemKey)?;
    let context = setup_receiver::<ExportOnlyAead, HkdfSha256, DhP256HkdfSha256>(
        &OpModeR::Base,
        &private,
        &encapped,
        MAC_INFO,
    )
    .map_err(|_| StarError::Hpke)?;
    export_secret(&context)
}

/// Extracts the `#atproto_kem` P-256 Multikey from a DID document.
///
/// Used by the `5.B5` Space adapter to pin the author's KEM key independently
/// of an export host. The document ID must match `expected_author_did`. The
/// method must have ID `{expected_author_did}#atproto_kem`, controller equal to
/// `expected_author_did`, type `Multikey`, and a compressed P-256
/// `publicKeyMultibase`.
///
/// # Errors
///
/// Returns [`StarError::InvalidDidDocument`] for a non-object document or a
/// missing or mismatched `id` or missing `verificationMethod`,
/// [`StarError::MissingKemKey`] when no
/// method matches, [`StarError::AmbiguousKemKey`] for duplicates, and
/// [`StarError::InvalidKemKey`]/[`StarError::InvalidDidKey`] for a malformed
/// method.
pub fn extract_atproto_kem_key(
    did_document: &serde_json::Value,
    expected_author_did: &str,
) -> Result<KemVerifyingKey, StarError> {
    let document = did_document
        .as_object()
        .ok_or(StarError::InvalidDidDocument)?;
    let did = document
        .get("id")
        .and_then(serde_json::Value::as_str)
        .ok_or(StarError::InvalidDidDocument)?;
    if did != expected_author_did || !is_valid_did(did) {
        return Err(StarError::InvalidDidDocument);
    }
    let methods = document
        .get("verificationMethod")
        .and_then(serde_json::Value::as_array)
        .ok_or(StarError::InvalidDidDocument)?;

    let mut found: Option<KemVerifyingKey> = None;
    for method in methods {
        let Some(method) = method.as_object() else {
            continue;
        };
        let Some(id) = method.get("id").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let matches =
            id.strip_prefix(did).and_then(|rest| rest.strip_prefix('#')) == Some("atproto_kem");
        if !matches {
            continue;
        }
        if found.is_some() {
            return Err(StarError::AmbiguousKemKey);
        }
        if method.get("type").and_then(serde_json::Value::as_str) != Some("Multikey") {
            return Err(StarError::InvalidKemKey);
        }
        if method.get("controller").and_then(serde_json::Value::as_str) != Some(did) {
            return Err(StarError::InvalidKemKey);
        }
        let multikey = method
            .get("publicKeyMultibase")
            .and_then(serde_json::Value::as_str)
            .ok_or(StarError::InvalidKemKey)?;
        found = Some(KemVerifyingKey::from_multikey(multikey)?);
    }
    found.ok_or(StarError::MissingKemKey)
}

/// The RFC 9421 headers returned with a Space commit or record operation.
///
/// Field names mirror the HTTP header names, so the type serializes directly
/// to the JSON shape used by adapters and fixtures. `Signature-Input` and
/// `Signature` are always present; the `Atproto-Space-*` values are present
/// for the profile they authenticate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceCommitMacHeaders {
    /// The `Signature-Input` header field value.
    #[serde(rename = "Signature-Input")]
    pub signature_input: String,
    /// The `Signature` header field value.
    #[serde(rename = "Signature")]
    pub signature: String,
    /// The `Atproto-Space-Commit` header field value, when the response carries a commit.
    #[serde(
        rename = "Atproto-Space-Commit",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub atproto_space_commit: Option<String>,
    /// The `Atproto-Space-Record` header field value, when the response carries one record.
    #[serde(
        rename = "Atproto-Space-Record",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub atproto_space_record: Option<String>,
}

impl SpaceCommitMacHeaders {
    /// Returns the `keyid` parameter of the signature selected by `tag`.
    ///
    /// When present, callers should compare it with the ephemeral `did:key`
    /// used to derive the request's shared secret.
    ///
    /// # Errors
    ///
    /// Returns the same parsing and selection errors as [`verify_hmac_sha256`].
    pub fn key_id(&self, tag: &str) -> Result<Option<String>, StarError> {
        let input = sf::parse_dictionary(self.signature_input.as_bytes())?;
        let (_, member) = select_signature(&input, tag)?;
        let sf::Member::InnerList(_, parameters) = member else {
            return Err(StarError::WrongComponents);
        };
        Ok(parameter_string(parameters, "keyid").map(str::to_string))
    }
}

/// One verified `atproto-space-repo` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSpaceRecord<'a> {
    /// The UTF-8 `{collection}/{rkey}` key.
    pub key: &'a str,
    /// The collection NSID parsed from the key.
    pub collection: &'a str,
    /// The record key parsed from the key.
    pub rkey: &'a str,
    /// The DASL DRISL CID string of the exact record bytes.
    pub cid: String,
    /// The exact canonical DRISL value bytes from the archive.
    pub value: &'a [u8],
}

/// A verified `atproto-space-repo` STAR archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSpaceStar<'a> {
    /// The author repository DID.
    pub repo: String,
    /// The Space ref.
    pub space: String,
    /// The commit revision TID.
    pub rev: String,
    /// The SHA-256 digest of the LtHash state.
    pub data: [u8; 32],
    /// Records in strict lexicographic key order.
    pub records: Vec<VerifiedSpaceRecord<'a>>,
}

/// One verified `atproto-space-meta` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceMetaEntry<'a> {
    /// The entry key (`{NSID}/{rkey}` or `writer/{did}`).
    pub key: &'a str,
    /// The exact canonical DRISL value bytes.
    pub value: &'a [u8],
}

/// A verified `atproto-space-meta` STAR archive.
///
/// The sections are validated for framing, canonical encoding, and ordering.
/// Policy and policy-state semantics remain the caller's responsibility.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSpaceMeta<'a> {
    /// The Space ref.
    pub space: String,
    /// The canonical DRISL policy object value.
    pub policy: &'a [u8],
    /// Policy state entries, in strict lexicographic key order.
    pub policy_state: Vec<SpaceMetaEntry<'a>>,
    /// `writer/{did}` entries, in strict lexicographic key order.
    pub writers: Vec<SpaceMetaEntry<'a>>,
}

/// Verifies an `atproto-space-repo` STAR archive and its Commit MAC.
///
/// The commit MAC is checked first against the canonical DRISL metadata, then
/// every record is validated and folded into the LtHash. The commit `data` is
/// trusted only after the digest matches.
///
/// # Errors
///
/// Returns [`StarError`] for invalid limits, framing, DRISL, ordering, MAC,
/// repo/Space mismatch, or LtHash mismatch. Any error rejects the whole
/// archive.
pub fn verify_space_repo_star<'a>(
    bytes: &'a [u8],
    expected_repo: &str,
    expected_space: &str,
    commit_mac_headers: &SpaceCommitMacHeaders,
    shared_secret: &Zeroizing<[u8; 32]>,
    limits: &StarLimits,
) -> Result<VerifiedSpaceStar<'a>, StarError> {
    verify_space_repo_star_with_key_id(
        bytes,
        expected_repo,
        expected_space,
        commit_mac_headers,
        shared_secret,
        None,
        limits,
    )
}

/// Verifies an `atproto-space-repo` STAR archive and its Commit MAC, requiring
/// an optional signature `keyid` to match the request key share when present.
///
/// The commit MAC is checked first against the canonical DRISL metadata, then
/// every record is validated and folded into the LtHash. The commit `data` is
/// trusted only after the digest matches.
///
/// # Errors
///
/// Returns [`StarError`] for invalid limits, framing, DRISL, ordering, MAC,
/// repo/Space mismatch, [`StarError::KeyIdMismatch`] for a mismatched signature
/// key identifier, or LtHash mismatch. Any error rejects the whole archive.
pub fn verify_space_repo_star_with_key_id<'a>(
    bytes: &'a [u8],
    expected_repo: &str,
    expected_space: &str,
    commit_mac_headers: &SpaceCommitMacHeaders,
    shared_secret: &Zeroizing<[u8; 32]>,
    expected_key_id: Option<&str>,
    limits: &StarLimits,
) -> Result<VerifiedSpaceStar<'a>, StarError> {
    limits.validate()?;
    if bytes.len() > limits.max_star_bytes {
        return Err(StarError::ArchiveTooLarge);
    }

    let mut reader = StarReader::new(bytes);
    reader.read_magic()?;
    let metadata_bytes =
        reader.read_length_prefixed(limits.max_metadata_bytes, StarError::MetadataTooLarge)?;
    let metadata = parse_metadata(metadata_bytes)?;
    let (repo, space, rev, data) = match metadata {
        Metadata::Repo(repo) => (repo.repo, repo.space, repo.rev, repo.data),
        Metadata::Meta(_) => return Err(StarError::UnsupportedMetadataType),
    };
    if repo != expected_repo {
        return Err(StarError::RepoMismatch);
    }
    if space != expected_space {
        return Err(StarError::SpaceMismatch);
    }

    verify_commit_header(
        commit_mac_headers,
        shared_secret,
        expected_key_id,
        &CommitHeader {
            ver: 1,
            repo: repo.clone(),
            space: space.clone(),
            rev: rev.clone(),
            data,
        },
    )?;

    let records = parse_repo_records(&mut reader, limits)?;
    let state = compute_lt_hash(
        records
            .iter()
            .map(|record| (record.key, record.cid.as_str())),
    );
    let digest = lt_hash_digest(&state);
    if digest != data {
        return Err(StarError::LtHashMismatch);
    }

    Ok(VerifiedSpaceStar {
        repo,
        space,
        rev,
        data,
        records,
    })
}

/// Verifies an `atproto-space-meta` STAR archive.
///
/// Meta archives are not MACed by the profile; this verifies framing, canonical
/// DRISL, the three required sections, and strict ordering within each section.
///
/// # Errors
///
/// Returns [`StarError`] for invalid limits, framing, DRISL, section ordering,
/// or a Space mismatch.
pub fn verify_space_meta_star<'a>(
    bytes: &'a [u8],
    expected_space: &str,
    limits: &StarLimits,
) -> Result<VerifiedSpaceMeta<'a>, StarError> {
    limits.validate()?;
    if bytes.len() > limits.max_star_bytes {
        return Err(StarError::ArchiveTooLarge);
    }

    let mut reader = StarReader::new(bytes);
    reader.read_magic()?;
    let metadata_bytes =
        reader.read_length_prefixed(limits.max_metadata_bytes, StarError::MetadataTooLarge)?;
    let metadata = parse_metadata(metadata_bytes)?;
    let space = match metadata {
        Metadata::Meta(meta) => meta.space,
        Metadata::Repo(_) => return Err(StarError::UnsupportedMetadataType),
    };
    if space != expected_space {
        return Err(StarError::SpaceMismatch);
    }

    let (policy, policy_state, writers) = parse_meta_records(&mut reader, limits)?;
    Ok(VerifiedSpaceMeta {
        space,
        policy,
        policy_state,
        writers,
    })
}

/// Folds one `{collection}/{rkey}/{record_cid}` element into an LtHash state.
///
/// The element is expanded to 2048 bytes with BLAKE3 XOF and added as 1024
/// little-endian `u16` lanes modulo `2^16`.
pub fn lt_hash_add(state: &mut [u8; LT_HASH_STATE_BYTES], key: &str, record_cid: &str) {
    apply_element(state, key, record_cid, false);
}

/// Subtracts one `{collection}/{rkey}/{record_cid}` element from an LtHash state.
pub fn lt_hash_remove(state: &mut [u8; LT_HASH_STATE_BYTES], key: &str, record_cid: &str) {
    apply_element(state, key, record_cid, true);
}

/// Computes an LtHash state from `({collection}/{rkey}, record_cid)` pairs.
///
/// The state depends only on the set of elements, not their order.
#[must_use]
pub fn compute_lt_hash<'a>(
    records: impl Iterator<Item = (&'a str, &'a str)>,
) -> Zeroizing<[u8; LT_HASH_STATE_BYTES]> {
    let mut state = Zeroizing::new([0u8; LT_HASH_STATE_BYTES]);
    for (key, record_cid) in records {
        lt_hash_add(&mut state, key, record_cid);
    }
    state
}

/// Returns the SHA-256 digest of a 2048-byte LtHash state.
#[must_use]
pub fn lt_hash_digest(state: &[u8; LT_HASH_STATE_BYTES]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(state);
    let digest = hasher.finalize();
    let mut output = [0u8; 32];
    output.copy_from_slice(&digest);
    output
}

/// The RFC 9421 MAC profile for a Space commit or record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacProfile {
    /// `tag="atproto-space-commit"`, covering `Atproto-Space-Commit`.
    Commit,
    /// `tag="atproto-space-record"`, covering `Atproto-Space-Record`.
    Record,
}

impl MacProfile {
    /// Returns the profile's RFC 9421 `tag` parameter value.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Commit => "atproto-space-commit",
            Self::Record => "atproto-space-record",
        }
    }

    /// Returns the covered header name.
    #[must_use]
    pub const fn header_name(self) -> &'static str {
        match self {
            Self::Commit => "atproto-space-commit",
            Self::Record => "atproto-space-record",
        }
    }
}

/// Formats the `Accept-Signature` request for one Space MAC profile.
///
/// The value is exactly `mac=("atproto-space-commit";sf);keyid="did:key:...";tag="atproto-space-commit"`
/// (or the record profile equivalent). `key_id` is the ephemeral P-256
/// `did:key` whose HPKE export keys the response MAC.
///
/// # Errors
///
/// Returns [`StarError::InvalidDidKey`] for a malformed key share and
/// [`StarError::InvalidSignatureInput`] when the structured field cannot be
/// serialized.
pub fn format_space_mac_request(profile: MacProfile, key_id: &str) -> Result<String, StarError> {
    didkey::decode(key_id).map_err(|_| StarError::InvalidDidKey)?;
    let items = vec![sf::Item {
        bare: sf::BareItem::String(profile.header_name().to_string()),
        params: vec![("sf".to_string(), sf::BareItem::Boolean(true))],
    }];
    let parameters = vec![
        (
            "keyid".to_string(),
            sf::BareItem::String(key_id.to_string()),
        ),
        (
            "tag".to_string(),
            sf::BareItem::String(profile.tag().to_string()),
        ),
    ];
    let member = sf::Member::InnerList(items, parameters);
    Ok(format!("mac={}", sf::serialize_member(&member)))
}

/// Signs an `hmac-sha256` RFC 9421 MAC over a `;sf`-normalized Space header.
///
/// Returns `(Signature-Input, Signature)` header field values. `key_id` is the
/// sender's ephemeral P-256 `did:key`. This helper exists for tests and for
/// hosts that need to produce fixture responses; clients only verify.
///
/// # Errors
///
/// Returns [`StarError::InvalidSignatureInput`] for an invalid label or header
/// value and [`StarError::InvalidMacHeader`] when the value is not a structured
/// field dictionary.
pub fn sign_hmac_sha256(
    profile: MacProfile,
    header_value: &str,
    shared_secret: &[u8; 32],
    key_id: Option<&str>,
    label: &str,
) -> Result<(String, String), StarError> {
    validate_sf_label(label)?;
    let mut parameters = Vec::new();
    if let Some(key_id) = key_id {
        parameters.push((
            "keyid".to_string(),
            sf::BareItem::String(key_id.to_string()),
        ));
    }
    parameters.push((
        "tag".to_string(),
        sf::BareItem::String(profile.tag().to_string()),
    ));
    let member = sf::Member::InnerList(
        vec![sf::Item {
            bare: sf::BareItem::String(profile.header_name().to_string()),
            params: vec![("sf".to_string(), sf::BareItem::Boolean(true))],
        }],
        parameters,
    );
    let signature_input = format!("{label}={}", sf::serialize_member(&member));
    let base = mac_signature_base(profile, &member, header_value)?;
    let mut mac = HmacSha256::new_from_slice(shared_secret)
        .map_err(|_| StarError::InvalidSignatureParameters)?;
    mac.update(base.as_bytes());
    let tag = mac.finalize().into_bytes();
    let signature = format!("{label}=:{}:", BASE64.encode(&tag));
    Ok((signature_input, signature))
}

/// Verifies an `hmac-sha256` RFC 9421 MAC over a `;sf`-normalized Space header.
///
/// Requires exactly one signature with the profile's tag, covering exactly the
/// profile's header with `;sf`, and an `alg` parameter of `hmac-sha256` when
/// present. Other signature parameters, including `created`, `expires`, and
/// `nonce`, are covered by the MAC but ignored. HMAC comparison is constant
/// time.
///
/// # Errors
///
/// Returns [`StarError::MissingSignature`], [`StarError::WrongComponents`],
/// [`StarError::InvalidSignatureParameters`], [`StarError::UnsupportedAlgorithm`],
/// [`StarError::InvalidSignatureInput`], or [`StarError::MacMismatch`].
pub fn verify_hmac_sha256(
    profile: MacProfile,
    signature_input: &str,
    signature: &str,
    header_value: &str,
    shared_secret: &[u8; 32],
) -> Result<(), StarError> {
    verify_hmac_sha256_with_key_id(
        profile,
        signature_input,
        signature,
        header_value,
        shared_secret,
        None,
    )
}

/// Verifies an `hmac-sha256` MAC and, when `expected_key_id` is present, an
/// optional signature `keyid` parameter.
///
/// A missing `keyid` is accepted for compatibility with hosts that omit the
/// optional identifier. A present `keyid` must equal `expected_key_id`;
/// otherwise [`StarError::KeyIdMismatch`] is returned.
///
/// # Errors
///
/// Returns the [`verify_hmac_sha256`] errors plus
/// [`StarError::KeyIdMismatch`] for a mismatched key identifier.
pub fn verify_hmac_sha256_with_key_id(
    profile: MacProfile,
    signature_input: &str,
    signature: &str,
    header_value: &str,
    shared_secret: &[u8; 32],
    expected_key_id: Option<&str>,
) -> Result<(), StarError> {
    let input = sf::parse_dictionary(signature_input.as_bytes())?;
    let (label, member) = select_signature(&input, profile.tag())?;
    let sf::Member::InnerList(items, parameters) = member else {
        return Err(StarError::WrongComponents);
    };
    if items.len() != 1 {
        return Err(StarError::WrongComponents);
    }
    validate_signature_parameters(parameters, profile.tag(), "hmac-sha256")?;
    if let Some(expected_key_id) = expected_key_id
        && let Some(actual) = parameter_string(parameters, "keyid")
        && actual != expected_key_id
    {
        return Err(StarError::KeyIdMismatch);
    }
    let base = mac_signature_base(profile, member, header_value)?;
    let signatures = sf::parse_dictionary(signature.as_bytes())?;
    let tag = signature_bytes(&signatures, label)?;
    let mut mac = HmacSha256::new_from_slice(shared_secret)
        .map_err(|_| StarError::InvalidSignatureParameters)?;
    mac.update(base.as_bytes());
    mac.verify_slice(tag).map_err(|_| StarError::MacMismatch)
}

/// Verifies the `atproto-space-commit` MAC in response headers.
///
/// This checks the header shape and the MAC only. [`verify_space_repo_star`]
/// additionally binds the header fields to the archive metadata.
///
/// # Errors
///
/// Returns the [`verify_hmac_sha256`] errors plus [`StarError::MissingMac`]
/// when the header is absent and [`StarError::InvalidMacHeader`] when the
/// commit dictionary is malformed.
pub fn verify_space_commit_mac(
    headers: &SpaceCommitMacHeaders,
    shared_secret: &[u8; 32],
) -> Result<(), StarError> {
    let header = headers
        .atproto_space_commit
        .as_deref()
        .ok_or(StarError::MissingMac)?;
    parse_commit_header(header)?;
    verify_hmac_sha256(
        MacProfile::Commit,
        &headers.signature_input,
        &headers.signature,
        header,
        shared_secret,
    )
}

/// Verifies the `atproto-space-record` MAC and binds it to a URI and CID.
///
/// # Errors
///
/// Returns [`StarError::MissingMac`] when the header is absent,
/// [`StarError::InvalidMacHeader`] for malformed values, and
/// [`StarError::CommitMismatch`] when the URI or CID differs from the
/// expected values, plus the HMAC errors.
pub fn verify_space_record_mac(
    headers: &SpaceCommitMacHeaders,
    expected_uri: &str,
    expected_cid: &str,
    shared_secret: &[u8; 32],
) -> Result<(), StarError> {
    let header = headers
        .atproto_space_record
        .as_deref()
        .ok_or(StarError::MissingMac)?;
    let record = parse_record_header(header)?;
    if record.uri != expected_uri || record.cid != expected_cid {
        return Err(StarError::CommitMismatch);
    }
    verify_hmac_sha256(
        MacProfile::Record,
        &headers.signature_input,
        &headers.signature,
        header,
        shared_secret,
    )
}

/// Signs an `atproto-space-credential` RFC 9421 credential presentation.
///
/// Covers `("authorization" "atproto-space-audience")` with
/// `tag="atproto-space-credential"` and `ecdsa-p256-sha256`. Returns
/// `(Signature-Input, Signature)` header field values. This helper exists for
/// tests and for hosts that need fixture responses.
///
/// # Errors
///
/// Returns [`StarError::InvalidSignatureInput`] for an invalid label, a value
/// that is not an `Atproto-Space-Credential` authorization (the scheme is
/// matched case-insensitively), or a non-DID audience.
pub fn sign_space_credential(
    authorization: &str,
    audience: &str,
    signing_key: &SpaceCredentialSigningKey,
    label: &str,
) -> Result<(String, String), StarError> {
    validate_sf_label(label)?;
    validate_credential_inputs(authorization, audience)?;
    let member = credential_member();
    let signature_input = format!("{label}={}", sf::serialize_member(&member));
    let base = credential_signature_base(&member, authorization, audience)?;
    let signature: Signature = signing_key.inner.sign(base.as_bytes());
    let bytes = signature.normalize_s().to_bytes();
    let signature = format!("{label}=:{}:", BASE64.encode(bytes.as_slice()));
    Ok((signature_input, signature))
}

/// Verifies an `atproto-space-credential` RFC 9421 credential presentation.
///
/// Requires the exact covered components `("authorization"
/// "atproto-space-audience")`, `tag="atproto-space-credential"`, and an `alg`
/// parameter of `ecdsa-p256-sha256` when present. Both low-S and high-S ECDSA
/// signatures are accepted, as the Space spec requires. The authorization
/// scheme is matched case-insensitively and must carry exactly one `token68`
/// credential. Signature parameters the profile does not interpret are ignored,
/// matching the proposal and the pinned upstream verifier.
///
/// When `expected_key_id` is present, a signature `keyid` must equal it; a
/// missing optional `keyid` is accepted. When `expected_key_id` is absent, a
/// present `keyid` is syntactically checked but not bound. Callers should pass
/// the credential's `cnf.kid` here.
///
/// This checks the HTTP signature only. The caller remains responsible for
/// validating the credential JWT's issuer, subject, `cnf`, expiry, and
/// revocation state.
///
/// # Errors
///
/// Returns [`StarError::MissingSignature`], [`StarError::WrongComponents`],
/// [`StarError::UnsupportedAlgorithm`], [`StarError::InvalidSignatureParameters`],
/// [`StarError::InvalidSignatureInput`], [`StarError::KeyIdMismatch`], or
/// [`StarError::SignatureMismatch`].
pub fn verify_space_credential(
    signature_input: &str,
    signature: &str,
    authorization: &str,
    audience: &str,
    verifying_key: &VerifyingKey,
    expected_key_id: Option<&str>,
) -> Result<(), StarError> {
    validate_credential_inputs(authorization, audience)?;
    let input = sf::parse_dictionary(signature_input.as_bytes())?;
    let (label, member) = select_signature(&input, "atproto-space-credential")?;
    let sf::Member::InnerList(items, parameters) = member else {
        return Err(StarError::WrongComponents);
    };
    if items.len() != 2 {
        return Err(StarError::WrongComponents);
    }
    validate_signature_parameters(parameters, "atproto-space-credential", "ecdsa-p256-sha256")?;
    if let Some(expected_key_id) = expected_key_id
        && let Some(actual) = parameter_string(parameters, "keyid")
        && actual != expected_key_id
    {
        return Err(StarError::KeyIdMismatch);
    }
    let base = credential_signature_base(member, authorization, audience)?;
    let signatures = sf::parse_dictionary(signature.as_bytes())?;
    let bytes = signature_bytes(&signatures, label)?;
    verify_ecdsa_sha256(base.as_bytes(), bytes, verifying_key)
}

/// Applies one LtHash add or subtract operation.
fn apply_element(
    state: &mut [u8; LT_HASH_STATE_BYTES],
    key: &str,
    record_cid: &str,
    subtract: bool,
) {
    let mut element = Vec::with_capacity(key.len() + record_cid.len() + 1);
    element.extend_from_slice(key.as_bytes());
    element.push(b'/');
    element.extend_from_slice(record_cid.as_bytes());
    apply_element_bytes(state, &element, subtract);
}

/// Applies one already-formatted LtHash element to the lane state.
fn apply_element_bytes(state: &mut [u8; LT_HASH_STATE_BYTES], element: &[u8], subtract: bool) {
    let mut hasher = blake3::Hasher::new();
    hasher.update(element);
    let mut lanes = [0u8; LT_HASH_STATE_BYTES];
    hasher.finalize_xof().fill(&mut lanes);

    for (state_lane, expanded) in state
        .as_chunks_mut::<2>()
        .0
        .iter_mut()
        .zip(lanes.as_chunks::<2>().0.iter())
    {
        let current = u16::from_le_bytes(*state_lane);
        let value = u16::from_le_bytes(*expanded);
        let updated = if subtract {
            current.wrapping_sub(value)
        } else {
            current.wrapping_add(value)
        };
        state_lane.copy_from_slice(&updated.to_le_bytes());
    }
}

/// Exports 32 bytes from an HPKE sender or receiver context.
fn export_secret(
    context: &impl ExportContext,
) -> Result<Zeroizing<[u8; MAC_SECRET_BYTES]>, StarError> {
    let mut secret = Zeroizing::new([0u8; MAC_SECRET_BYTES]);
    context
        .export_mac_secret(secret.as_mut_slice())
        .map_err(|_| StarError::Hpke)?;
    Ok(secret)
}

/// Small abstraction over the sender and receiver export methods.
trait ExportContext {
    fn export_mac_secret(&self, output: &mut [u8]) -> Result<(), hpke::HpkeError>;
}

impl ExportContext for hpke::aead::AeadCtxS<ExportOnlyAead, HkdfSha256, DhP256HkdfSha256> {
    fn export_mac_secret(&self, output: &mut [u8]) -> Result<(), hpke::HpkeError> {
        self.export(b"", output)
    }
}

impl ExportContext for hpke::aead::AeadCtxR<ExportOnlyAead, HkdfSha256, DhP256HkdfSha256> {
    fn export_mac_secret(&self, output: &mut [u8]) -> Result<(), hpke::HpkeError> {
        self.export(b"", output)
    }
}

/// Copies a compressed SEC1 point out of a P-256 public key.
fn compressed_sec1(key: &PublicKey) -> [u8; 33] {
    let point = key.to_sec1_point(true);
    let mut sec1 = [0u8; 33];
    sec1.copy_from_slice(point.as_bytes());
    sec1
}

/// A parsed STAR cursor with bounds checks.
struct StarReader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> StarReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn read_magic(&mut self) -> Result<(), StarError> {
        let magic = self.read_exact(STAR_MAGIC.len())?;
        if magic != STAR_MAGIC {
            return Err(StarError::InvalidMagic);
        }
        Ok(())
    }

    fn read_exact(&mut self, length: usize) -> Result<&'a [u8], StarError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(StarError::Truncated)?;
        let slice = self
            .bytes
            .get(self.position..end)
            .ok_or(StarError::Truncated)?;
        self.position = end;
        Ok(slice)
    }

    fn read_control_byte(&mut self) -> Result<u8, StarError> {
        let byte = self.read_exact(1)?;
        Ok(byte[0])
    }

    fn read_length_prefixed(
        &mut self,
        maximum: usize,
        oversize: StarError,
    ) -> Result<&'a [u8], StarError> {
        let (length, consumed) =
            atproto_dasl::varint::decode_varint_strict(&self.bytes[self.position..])
                .map_err(|_| StarError::InvalidVarint)?;
        self.position += consumed;
        let length = usize::try_from(length).map_err(|_| StarError::InvalidVarint)?;
        if length > maximum {
            return Err(oversize);
        }
        self.read_exact(length)
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.position)
    }
}

/// Canonical repo metadata fields.
struct RepoMetadata {
    repo: String,
    space: String,
    rev: String,
    data: [u8; 32],
}

/// Canonical meta metadata fields.
struct MetaMetadata {
    space: String,
}

/// A supported STAR metadata profile.
enum Metadata {
    Repo(RepoMetadata),
    Meta(MetaMetadata),
}

/// Parses and validates the canonical DRISL metadata map.
fn parse_metadata(bytes: &[u8]) -> Result<Metadata, StarError> {
    let value: Ipld = atproto_dasl::from_slice(bytes).map_err(|_| StarError::InvalidDrisl)?;
    let canonical = atproto_dasl::to_vec(&value).map_err(|_| StarError::InvalidDrisl)?;
    if canonical != bytes {
        return Err(StarError::InvalidDrisl);
    }
    let Ipld::Map(map) = value else {
        return Err(StarError::InvalidMetadata);
    };
    let profile = metadata_string(&map, "$type")?;
    let version = metadata_integer(&map, "ver")?;
    if version != 1 {
        return Err(StarError::UnsupportedMetadataVersion);
    }
    match profile {
        "atproto-space-repo" => {
            let repo = metadata_string(&map, "repo")?;
            if !is_valid_did(repo) {
                return Err(StarError::InvalidMetadata);
            }
            let space = metadata_string(&map, "space")?;
            if !is_valid_space_ref(space) {
                return Err(StarError::InvalidMetadata);
            }
            let rev = metadata_string(&map, "rev")?;
            if !is_valid_tid(rev) {
                return Err(StarError::InvalidMetadata);
            }
            let data = metadata_bytes(&map, "data")?;
            let data: [u8; 32] = data.try_into().map_err(|_| StarError::InvalidMetadata)?;
            Ok(Metadata::Repo(RepoMetadata {
                repo: repo.to_string(),
                space: space.to_string(),
                rev: rev.to_string(),
                data,
            }))
        }
        "atproto-space-meta" => {
            let space = metadata_string(&map, "space")?;
            if !is_valid_space_ref(space) {
                return Err(StarError::InvalidMetadata);
            }
            Ok(Metadata::Meta(MetaMetadata {
                space: space.to_string(),
            }))
        }
        _ => Err(StarError::UnsupportedMetadataType),
    }
}

fn metadata_string<'a>(map: &'a BTreeMap<String, Ipld>, key: &str) -> Result<&'a str, StarError> {
    match map.get(key) {
        Some(Ipld::String(value)) => Ok(value),
        _ => Err(StarError::InvalidMetadata),
    }
}

fn metadata_integer(map: &BTreeMap<String, Ipld>, key: &str) -> Result<i128, StarError> {
    match map.get(key) {
        Some(Ipld::Integer(value)) => Ok(*value),
        _ => Err(StarError::InvalidMetadata),
    }
}

fn metadata_bytes<'a>(map: &'a BTreeMap<String, Ipld>, key: &str) -> Result<&'a [u8], StarError> {
    match map.get(key) {
        Some(Ipld::Bytes(value)) => Ok(value),
        _ => Err(StarError::InvalidMetadata),
    }
}

/// Parses the repo body into verified records without hashing.
fn parse_repo_records<'a>(
    reader: &mut StarReader<'a>,
    limits: &StarLimits,
) -> Result<Vec<VerifiedSpaceRecord<'a>>, StarError> {
    let mut records: Vec<VerifiedSpaceRecord<'a>> = Vec::new();
    loop {
        match reader.read_control_byte()? {
            CONTROL_END => {
                if reader.remaining() != 0 {
                    return Err(StarError::TrailingBytes);
                }
                return Ok(records);
            }
            CONTROL_PAIR => {
                if records.len() >= limits.max_records {
                    return Err(StarError::TooManyRecords);
                }
                let key_bytes =
                    reader.read_length_prefixed(limits.max_key_bytes, StarError::KeyTooLarge)?;
                if key_bytes.is_empty() {
                    return Err(StarError::InvalidKey);
                }
                let key = std::str::from_utf8(key_bytes).map_err(|_| StarError::InvalidKey)?;
                let (collection, rkey) = validate_record_path(key)?;
                let value = reader
                    .read_length_prefixed(limits.max_value_bytes, StarError::ValueTooLarge)?;
                validate_drisl(value)?;
                if let Some(previous) = records.last() {
                    match previous.key.as_bytes().cmp(key_bytes) {
                        Ordering::Less => {}
                        Ordering::Equal => return Err(StarError::DuplicateKey),
                        Ordering::Greater => return Err(StarError::KeyOrder),
                    }
                }
                let cid = compute_cid(value).to_string();
                records.push(VerifiedSpaceRecord {
                    key,
                    collection,
                    rkey,
                    cid,
                    value,
                });
            }
            other => return Err(StarError::InvalidControlByte(other)),
        }
    }
}

/// One parsed set of `atproto-space-meta` sections.
type MetaSections<'a> = (&'a [u8], Vec<SpaceMetaEntry<'a>>, Vec<SpaceMetaEntry<'a>>);

/// Parses the three ordered `atproto-space-meta` sections.
fn parse_meta_records<'a>(
    reader: &mut StarReader<'a>,
    limits: &StarLimits,
) -> Result<MetaSections<'a>, StarError> {
    // Sections: 0 = before policy, 1 = policy state, 2 = writers.
    let mut section = 0u8;
    let mut policy: Option<&'a [u8]> = None;
    let mut policy_state: Vec<SpaceMetaEntry<'a>> = Vec::new();
    let mut writers: Vec<SpaceMetaEntry<'a>> = Vec::new();
    let mut entries = 0usize;

    loop {
        match reader.read_control_byte()? {
            CONTROL_END => {
                if reader.remaining() != 0 {
                    return Err(StarError::TrailingBytes);
                }
                return policy
                    .map(|policy| (policy, policy_state, writers))
                    .ok_or(StarError::InvalidMetaSection);
            }
            CONTROL_PAIR => {
                if entries >= limits.max_records {
                    return Err(StarError::TooManyRecords);
                }
                entries += 1;
                let key_bytes =
                    reader.read_length_prefixed(limits.max_key_bytes, StarError::KeyTooLarge)?;
                if key_bytes.is_empty() {
                    return Err(StarError::InvalidKey);
                }
                let key = std::str::from_utf8(key_bytes).map_err(|_| StarError::InvalidKey)?;
                let value = reader
                    .read_length_prefixed(limits.max_value_bytes, StarError::ValueTooLarge)?;
                validate_drisl(value)?;

                if key == "policy" {
                    if section != 0 || policy.is_some() {
                        return Err(StarError::InvalidMetaSection);
                    }
                    policy = Some(value);
                    section = 1;
                    continue;
                }

                if let Some(did) = key.strip_prefix("writer/") {
                    if section < 1 || !is_valid_did(did) {
                        return Err(StarError::InvalidMetaSection);
                    }
                    section = 2;
                    push_entry(&mut writers, key, value)?;
                } else {
                    if section == 0 || section == 2 {
                        return Err(StarError::InvalidMetaSection);
                    }
                    validate_record_path(key).map_err(|_| StarError::InvalidMetaSection)?;
                    push_entry(&mut policy_state, key, value)?;
                }
            }
            other => return Err(StarError::InvalidControlByte(other)),
        }
    }
}

/// Appends an entry while enforcing strictly ascending keys within a section.
fn push_entry<'a>(
    entries: &mut Vec<SpaceMetaEntry<'a>>,
    key: &'a str,
    value: &'a [u8],
) -> Result<(), StarError> {
    if let Some(previous) = entries.last() {
        match previous.key.as_bytes().cmp(key.as_bytes()) {
            Ordering::Less => {}
            Ordering::Equal => return Err(StarError::DuplicateKey),
            Ordering::Greater => return Err(StarError::KeyOrder),
        }
    }
    entries.push(SpaceMetaEntry { key, value });
    Ok(())
}

/// Checks that a value is canonical DRISL.
fn validate_drisl(bytes: &[u8]) -> Result<(), StarError> {
    if bytes.is_empty() {
        return Err(StarError::InvalidDrisl);
    }
    let value: Ipld = atproto_dasl::from_slice(bytes).map_err(|_| StarError::InvalidDrisl)?;
    let canonical = atproto_dasl::to_vec(&value).map_err(|_| StarError::InvalidDrisl)?;
    if canonical != bytes {
        return Err(StarError::InvalidDrisl);
    }
    Ok(())
}

/// Parsed `Atproto-Space-Commit` header fields.
#[derive(Debug, PartialEq, Eq)]
struct CommitHeader {
    ver: i128,
    repo: String,
    space: String,
    rev: String,
    data: [u8; 32],
}

/// Parses an `Atproto-Space-Commit` structured-field dictionary.
fn parse_commit_header(value: &str) -> Result<CommitHeader, StarError> {
    let dictionary = sf::parse_dictionary(value.as_bytes())?;
    if dictionary.members.len() != 5 {
        return Err(StarError::InvalidMacHeader);
    }
    let mut ver = None;
    let mut repo = None;
    let mut space = None;
    let mut rev = None;
    let mut data = None;
    for (key, member) in &dictionary.members {
        let sf::Member::Item(item) = member else {
            return Err(StarError::InvalidMacHeader);
        };
        if !item.params.is_empty() {
            return Err(StarError::InvalidMacHeader);
        }
        match key.as_str() {
            "ver" => ver = item.bare.as_integer(),
            "repo" => repo = item.bare.as_string().map(str::to_string),
            "space" => space = item.bare.as_string().map(str::to_string),
            "rev" => rev = item.bare.as_string().map(str::to_string),
            "data" => {
                data = item.bare.as_bytes().and_then(|bytes| {
                    let bytes: [u8; 32] = bytes.try_into().ok()?;
                    Some(bytes)
                });
            }
            _ => return Err(StarError::InvalidMacHeader),
        }
    }
    let header = CommitHeader {
        ver: ver.ok_or(StarError::InvalidMacHeader)?,
        repo: repo.ok_or(StarError::InvalidMacHeader)?,
        space: space.ok_or(StarError::InvalidMacHeader)?,
        rev: rev.ok_or(StarError::InvalidMacHeader)?,
        data: data.ok_or(StarError::InvalidMacHeader)?,
    };
    if header.ver != 1
        || !is_valid_did(&header.repo)
        || !is_valid_space_ref(&header.space)
        || !is_valid_tid(&header.rev)
    {
        return Err(StarError::InvalidMacHeader);
    }
    Ok(header)
}

/// Parsed `Atproto-Space-Record` header fields.
struct RecordHeader {
    uri: String,
    cid: String,
}

/// Parses an `Atproto-Space-Record` structured-field dictionary.
fn parse_record_header(value: &str) -> Result<RecordHeader, StarError> {
    let dictionary = sf::parse_dictionary(value.as_bytes())?;
    if dictionary.members.len() != 2 {
        return Err(StarError::InvalidMacHeader);
    }
    let mut uri = None;
    let mut cid = None;
    for (key, member) in &dictionary.members {
        let sf::Member::Item(item) = member else {
            return Err(StarError::InvalidMacHeader);
        };
        if !item.params.is_empty() {
            return Err(StarError::InvalidMacHeader);
        }
        match key.as_str() {
            "uri" => uri = item.bare.as_string().map(str::to_string),
            "cid" => cid = item.bare.as_string().map(str::to_string),
            _ => return Err(StarError::InvalidMacHeader),
        }
    }
    let uri = uri.ok_or(StarError::InvalidMacHeader)?;
    let cid = cid.ok_or(StarError::InvalidMacHeader)?;
    if (!uri.starts_with("at://") && !uri.starts_with("at:space/")) || cid.is_empty() {
        return Err(StarError::InvalidMacHeader);
    }
    Ok(RecordHeader { uri, cid })
}

/// Verifies the commit MAC and binds it to the archive metadata fields.
fn verify_commit_header(
    headers: &SpaceCommitMacHeaders,
    shared_secret: &[u8; 32],
    expected_key_id: Option<&str>,
    expected: &CommitHeader,
) -> Result<(), StarError> {
    let value = headers
        .atproto_space_commit
        .as_deref()
        .ok_or(StarError::MissingMac)?;
    let header = parse_commit_header(value)?;
    if &header != expected {
        return Err(StarError::CommitMismatch);
    }
    verify_hmac_sha256_with_key_id(
        MacProfile::Commit,
        &headers.signature_input,
        &headers.signature,
        value,
        shared_secret,
        expected_key_id,
    )
}

/// Builds a MAC signature base.
fn mac_signature_base(
    profile: MacProfile,
    member: &sf::Member,
    header_value: &str,
) -> Result<String, StarError> {
    let sf::Member::InnerList(items, _) = member else {
        return Err(StarError::WrongComponents);
    };
    if items.len() != 1 {
        return Err(StarError::WrongComponents);
    }
    let item = &items[0];
    if item.bare.as_string() != Some(profile.header_name()) || !has_only_sf_parameter(item) {
        return Err(StarError::WrongComponents);
    }
    let dictionary = sf::parse_dictionary(header_value.as_bytes())?;
    let normalized = sf::serialize_dictionary(&dictionary);
    sf::build_signature_base(member, |_| Ok(normalized.clone()))
}

/// Builds an `atproto-space-credential` signature base.
fn credential_signature_base(
    member: &sf::Member,
    authorization: &str,
    audience: &str,
) -> Result<String, StarError> {
    let sf::Member::InnerList(items, _) = member else {
        return Err(StarError::WrongComponents);
    };
    if items.len() != 2
        || items[0].bare.as_string() != Some("authorization")
        || items[1].bare.as_string() != Some("atproto-space-audience")
        || !items[0].params.is_empty()
        || !items[1].params.is_empty()
    {
        return Err(StarError::WrongComponents);
    }
    let authorization = canonical_field_value(authorization)?;
    let audience = canonical_field_value(audience)?;
    sf::build_signature_base(member, |item| match item.bare.as_string() {
        Some("authorization") => Ok(authorization.to_string()),
        Some("atproto-space-audience") => Ok(audience.to_string()),
        _ => Err(StarError::WrongComponents),
    })
}

/// Builds the fixed credential inner-list member.
fn credential_member() -> sf::Member {
    sf::Member::InnerList(
        vec![
            sf::Item {
                bare: sf::BareItem::String("authorization".to_string()),
                params: Vec::new(),
            },
            sf::Item {
                bare: sf::BareItem::String("atproto-space-audience".to_string()),
                params: Vec::new(),
            },
        ],
        vec![(
            "tag".to_string(),
            sf::BareItem::String("atproto-space-credential".to_string()),
        )],
    )
}

/// Selects exactly one signature-input member by profile tag.
fn select_signature<'a>(
    dictionary: &'a sf::Dictionary,
    tag: &str,
) -> Result<(&'a str, &'a sf::Member), StarError> {
    let mut selected = None;
    for (label, member) in &dictionary.members {
        // RFC 9421 signatures are inner lists. Other dictionary members are
        // unrelated fields and are ignored, matching the pinned verifier.
        let sf::Member::InnerList(_, parameters) = member else {
            continue;
        };
        if parameter_string(parameters, "tag") == Some(tag) {
            if selected.is_some() {
                return Err(StarError::InvalidSignatureInput);
            }
            selected = Some((label.as_str(), member));
        }
    }
    selected.ok_or(StarError::MissingSignature)
}

/// Extracts the base64 byte-sequence value for a signature label.
fn signature_bytes<'a>(dictionary: &'a sf::Dictionary, label: &str) -> Result<&'a [u8], StarError> {
    for (candidate, member) in &dictionary.members {
        if candidate != label {
            continue;
        }
        let sf::Member::Item(item) = member else {
            return Err(StarError::InvalidSignatureInput);
        };
        if !item.params.is_empty() {
            return Err(StarError::InvalidSignatureInput);
        }
        return item.bare.as_bytes().ok_or(StarError::InvalidSignatureInput);
    }
    Err(StarError::MissingSignature)
}

/// Validates the interpreted signature parameters for a profile.
///
/// RFC 9421 parameters that the profile does not interpret, such as `created`,
/// `expires`, `nonce`, and vendor extensions, are covered by the signature but
/// ignored here. The pinned verifier does the same; a caller must not attach
/// security meaning to them.
fn validate_signature_parameters(
    parameters: &[(String, sf::BareItem)],
    tag: &str,
    algorithm: &str,
) -> Result<(), StarError> {
    for (name, value) in parameters {
        match name.as_str() {
            "tag" => {
                if value.as_string() != Some(tag) {
                    return Err(StarError::InvalidSignatureParameters);
                }
            }
            "alg" => {
                let algorithm_value = value
                    .as_string()
                    .or_else(|| value.as_token())
                    .ok_or(StarError::InvalidSignatureParameters)?;
                if algorithm_value != algorithm {
                    return Err(StarError::UnsupportedAlgorithm);
                }
            }
            "keyid" if value.as_string().is_none() => {
                return Err(StarError::InvalidSignatureParameters);
            }
            _ => {}
        }
    }
    Ok(())
}

/// Returns a string parameter value.
fn parameter_string<'a>(parameters: &'a [(String, sf::BareItem)], name: &str) -> Option<&'a str> {
    parameters
        .iter()
        .find(|(key, _)| key == name)
        .and_then(|(_, value)| value.as_string())
}

/// Returns true when an item has exactly `;sf` (Boolean true).
fn has_only_sf_parameter(item: &sf::Item) -> bool {
    item.params.len() == 1
        && item.params[0].0 == "sf"
        && item.params[0].1 == sf::BareItem::Boolean(true)
}

/// Validates an `Atproto-Space-Credential` authorization and DID audience.
///
/// The scheme is compared case-insensitively as RFC 9110 requires, and the
/// credentials are exactly one `token68` value. The signed `Authorization`
/// field value is not normalized; the caller passes the exact received value to
/// the signature base.
fn validate_credential_inputs(authorization: &str, audience: &str) -> Result<(), StarError> {
    if !is_valid_did(audience) {
        return Err(StarError::InvalidSignatureInput);
    }
    if authorization
        .bytes()
        .any(|byte| (byte.is_ascii_control() && byte != b'\t') || byte >= 0x7F)
    {
        return Err(StarError::InvalidSignatureInput);
    }
    let trimmed = authorization.trim_matches([' ', '\t']);
    let (scheme, credentials) = trimmed
        .split_once([' ', '\t'])
        .ok_or(StarError::InvalidSignatureInput)?;
    if !scheme.eq_ignore_ascii_case("Atproto-Space-Credential") {
        return Err(StarError::InvalidSignatureInput);
    }
    let token = credentials.trim_matches([' ', '\t']);
    if !is_token68(token) {
        return Err(StarError::InvalidSignatureInput);
    }
    Ok(())
}

/// Returns true for an RFC 7235 `token68` value.
fn is_token68(value: &str) -> bool {
    let body = value.trim_end_matches('=');
    if body.is_empty() {
        return false;
    }
    if !body.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
    }) {
        return false;
    }
    value[body.len()..].bytes().all(|byte| byte == b'=')
}

/// Trims OWS and rejects control or non-ASCII bytes in a field value.
fn canonical_field_value(value: &str) -> Result<&str, StarError> {
    if value.bytes().any(|byte| {
        byte == b'\r' || byte == b'\n' || (byte < 0x20 && byte != b'\t') || byte >= 0x7F
    }) {
        return Err(StarError::InvalidSignatureInput);
    }
    let trimmed = value.trim_matches([' ', '\t']);
    if trimmed.is_empty() {
        return Err(StarError::InvalidSignatureInput);
    }
    Ok(trimmed)
}

/// Verifies `ecdsa-p256-sha256` over a signature base.
///
/// `p256` verification accepts both low-S and high-S scalars.
fn verify_ecdsa_sha256(
    base: &[u8],
    signature: &[u8],
    verifying_key: &VerifyingKey,
) -> Result<(), StarError> {
    let signature = Signature::from_slice(signature).map_err(|_| StarError::SignatureMismatch)?;
    verifying_key
        .verify(base, &signature)
        .map_err(|_| StarError::SignatureMismatch)
}

/// Validates an RFC 9421 structured-field key (signature label).
fn validate_sf_label(label: &str) -> Result<(), StarError> {
    if label.is_empty() {
        return Err(StarError::InvalidSignatureInput);
    }
    let mut bytes = label.bytes();
    let first = bytes.next().ok_or(StarError::InvalidSignatureInput)?;
    if !(first.is_ascii_lowercase() || first == b'*') {
        return Err(StarError::InvalidSignatureInput);
    }
    if bytes.any(|byte| {
        !(byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || matches!(byte, b'_' | b'-' | b'.' | b'*'))
    }) {
        return Err(StarError::InvalidSignatureInput);
    }
    Ok(())
}

/// Checks a DID's basic syntax.
fn is_valid_did(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("did:") else {
        return false;
    };
    if value.len() > 2048 || rest.is_empty() {
        return false;
    }
    let mut parts = rest.split(':');
    let method = parts.next().unwrap_or_default();
    let identifier = parts.next().unwrap_or_default();
    !method.is_empty()
        && !identifier.is_empty()
        && value
            .bytes()
            .all(|byte| !byte.is_ascii_control() && !byte.is_ascii_whitespace())
}

/// Checks an NSID: at least three dot-separated DNS-like labels.
fn is_valid_nsid(value: &str) -> bool {
    if value.is_empty() || value.len() > 317 {
        return false;
    }
    let mut count = 0usize;
    for segment in value.split('.') {
        count += 1;
        let bytes = segment.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return false;
        }
        if !bytes[0].is_ascii_alphabetic() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        {
            return false;
        }
    }
    count >= 3
}

/// Checks an ATProto record key.
fn is_valid_rkey(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && value != "."
        && value != ".."
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'~' | b':' | b'-')
        })
}

/// Checks a `{collection}/{rkey}` path and splits it.
fn validate_record_path(key: &str) -> Result<(&str, &str), StarError> {
    let (collection, rkey) = key.split_once('/').ok_or(StarError::InvalidKey)?;
    if rkey.contains('/') || !is_valid_nsid(collection) || !is_valid_rkey(rkey) {
        return Err(StarError::InvalidKey);
    }
    Ok((collection, rkey))
}

/// Checks an `at:space/{did}/{nsid}/{skey}` Space ref.
fn is_valid_space_ref(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("at:space/") else {
        return false;
    };
    let mut parts = rest.split('/');
    let (Some(did), Some(nsid), Some(skey), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    is_valid_did(did) && is_valid_nsid(nsid) && is_valid_rkey(skey)
}

/// Checks a TID: 13 base32-sortable characters.
pub(crate) fn is_valid_tid(value: &str) -> bool {
    value.len() == 13
        && value
            .bytes()
            .all(|byte| matches!(byte, b'2'..=b'7' | b'a'..=b'z'))
}

/// Minimal RFC 9651 structured-field support for the profiles in this module.
///
/// Only dictionaries, inner lists, and the bare-item types that appear in
/// RFC 9421 signature inputs and Space MAC headers are accepted: integers,
/// strings, tokens, byte sequences, and booleans. Decimals, dates, and display
/// strings are rejected as unsupported.
mod sf {
    use data_encoding::BASE64;

    use super::StarError;

    /// An RFC 9651 dictionary with ordered members.
    #[derive(Debug)]
    pub(super) struct Dictionary {
        pub(super) members: Vec<(String, Member)>,
    }

    /// A dictionary member: an item or an inner list, with parameters.
    #[derive(Debug)]
    pub(super) enum Member {
        Item(Item),
        InnerList(Vec<Item>, Vec<(String, BareItem)>),
    }

    /// An item: a bare item and its parameters.
    #[derive(Debug)]
    pub(super) struct Item {
        pub(super) bare: BareItem,
        pub(super) params: Vec<(String, BareItem)>,
    }

    /// A supported bare item.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(super) enum BareItem {
        Integer(i64),
        String(String),
        Token(String),
        Bytes(Vec<u8>),
        Boolean(bool),
    }

    impl BareItem {
        pub(super) fn as_integer(&self) -> Option<i128> {
            match self {
                Self::Integer(value) => Some(i128::from(*value)),
                _ => None,
            }
        }

        pub(super) fn as_string(&self) -> Option<&str> {
            match self {
                Self::String(value) => Some(value),
                _ => None,
            }
        }

        pub(super) fn as_token(&self) -> Option<&str> {
            match self {
                Self::Token(value) => Some(value),
                _ => None,
            }
        }

        pub(super) fn as_bytes(&self) -> Option<&[u8]> {
            match self {
                Self::Bytes(value) => Some(value),
                _ => None,
            }
        }
    }

    /// Parses a structured-field dictionary.
    pub(super) fn parse_dictionary(input: &[u8]) -> Result<Dictionary, StarError> {
        Parser::new(input).parse_dictionary()
    }

    /// Serializes a dictionary with strict RFC 9651 rules.
    pub(super) fn serialize_dictionary(dictionary: &Dictionary) -> String {
        dictionary
            .members
            .iter()
            .map(|(key, member)| match member {
                Member::Item(item) if item.bare == BareItem::Boolean(true) => {
                    format!("{key}{}", serialize_parameters(&item.params))
                }
                _ => format!("{key}={}", serialize_member(member)),
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Serializes an inner list or item member.
    pub(super) fn serialize_member(member: &Member) -> String {
        match member {
            Member::Item(item) => serialize_item(item),
            Member::InnerList(items, parameters) => {
                let values = items
                    .iter()
                    .map(serialize_item)
                    .collect::<Vec<_>>()
                    .join(" ");
                format!("({values}){}", serialize_parameters(parameters))
            }
        }
    }

    /// Builds an RFC 9421 signature base from an inner-list member.
    ///
    /// The resolver must validate each component's parameters and return its
    /// canonical value.
    pub(super) fn build_signature_base(
        member: &Member,
        mut resolve: impl FnMut(&Item) -> Result<String, StarError>,
    ) -> Result<String, StarError> {
        let Member::InnerList(items, _) = member else {
            return Err(StarError::InvalidSignatureInput);
        };
        if items.is_empty() {
            return Err(StarError::InvalidSignatureInput);
        }
        let mut base = String::new();
        let mut seen: Vec<&str> = Vec::new();
        for item in items {
            let name = item
                .bare
                .as_string()
                .ok_or(StarError::InvalidSignatureInput)?;
            if seen.contains(&name) {
                return Err(StarError::InvalidSignatureInput);
            }
            seen.push(name);
            base.push_str(&serialize_item(item));
            base.push_str(": ");
            base.push_str(&resolve(item)?);
            base.push('\n');
        }
        base.push_str("\"@signature-params\": ");
        base.push_str(&serialize_member(member));
        Ok(base)
    }

    fn serialize_item(item: &Item) -> String {
        format!(
            "{}{}",
            serialize_bare(&item.bare),
            serialize_parameters(&item.params)
        )
    }

    fn serialize_parameters(parameters: &[(String, BareItem)]) -> String {
        let mut output = String::new();
        for (name, value) in parameters {
            output.push(';');
            output.push_str(name);
            if *value != BareItem::Boolean(true) {
                output.push('=');
                output.push_str(&serialize_bare(value));
            }
        }
        output
    }

    fn serialize_bare(item: &BareItem) -> String {
        match item {
            BareItem::Integer(value) => value.to_string(),
            BareItem::String(value) => {
                let mut output = String::with_capacity(value.len() + 2);
                output.push('"');
                for character in value.chars() {
                    if character == '"' || character == '\\' {
                        output.push('\\');
                    }
                    output.push(character);
                }
                output.push('"');
                output
            }
            BareItem::Token(value) => value.clone(),
            BareItem::Bytes(value) => format!(":{}:", BASE64.encode(value)),
            BareItem::Boolean(value) => {
                if *value {
                    "?1".to_string()
                } else {
                    "?0".to_string()
                }
            }
        }
    }

    struct Parser<'a> {
        input: &'a [u8],
        position: usize,
    }

    impl<'a> Parser<'a> {
        fn new(input: &'a [u8]) -> Self {
            Self { input, position: 0 }
        }

        fn parse_dictionary(mut self) -> Result<Dictionary, StarError> {
            if self.input.is_empty() || self.input.len() > super::MAX_HEADER_BYTES {
                return Err(StarError::InvalidSignatureInput);
            }
            self.skip_ows();
            let mut members: Vec<(String, Member)> = Vec::new();
            loop {
                let key = self.parse_key()?;
                self.skip_ows();
                let member = if self.peek() == Some(b'=') {
                    self.position += 1;
                    self.skip_ows();
                    self.parse_member()?
                } else {
                    let params = self.parse_parameters()?;
                    Member::Item(Item {
                        bare: BareItem::Boolean(true),
                        params,
                    })
                };
                if members.iter().any(|(existing, _)| existing == &key) {
                    return Err(StarError::InvalidSignatureInput);
                }
                members.push((key, member));
                self.skip_ows();
                match self.peek() {
                    None => break,
                    Some(b',') => {
                        self.position += 1;
                        self.skip_ows();
                        if self.peek().is_none() {
                            return Err(StarError::InvalidSignatureInput);
                        }
                    }
                    Some(_) => return Err(StarError::InvalidSignatureInput),
                }
            }
            Ok(Dictionary { members })
        }

        fn parse_member(&mut self) -> Result<Member, StarError> {
            if self.peek() == Some(b'(') {
                let items = self.parse_inner_list()?;
                let parameters = self.parse_parameters()?;
                Ok(Member::InnerList(items, parameters))
            } else {
                Ok(Member::Item(self.parse_item()?))
            }
        }

        fn parse_inner_list(&mut self) -> Result<Vec<Item>, StarError> {
            self.expect(b'(')?;
            self.skip_spaces();
            let mut items = Vec::new();
            if self.peek() == Some(b')') {
                self.position += 1;
                return Ok(items);
            }
            loop {
                items.push(self.parse_item()?);
                let spaces = self.skip_spaces();
                match self.peek() {
                    Some(b')') => {
                        self.position += 1;
                        return Ok(items);
                    }
                    Some(_) if spaces > 0 => {}
                    _ => return Err(StarError::InvalidSignatureInput),
                }
            }
        }

        fn parse_item(&mut self) -> Result<Item, StarError> {
            let bare = self.parse_bare_item()?;
            let parameters = self.parse_parameters()?;
            Ok(Item {
                bare,
                params: parameters,
            })
        }

        fn parse_parameters(&mut self) -> Result<Vec<(String, BareItem)>, StarError> {
            let mut parameters: Vec<(String, BareItem)> = Vec::new();
            while self.peek() == Some(b';') {
                self.position += 1;
                let key = self.parse_key()?;
                let value = if self.peek() == Some(b'=') {
                    self.position += 1;
                    self.parse_bare_item()?
                } else {
                    BareItem::Boolean(true)
                };
                if parameters.iter().any(|(existing, _)| existing == &key) {
                    return Err(StarError::InvalidSignatureInput);
                }
                parameters.push((key, value));
            }
            Ok(parameters)
        }

        fn parse_key(&mut self) -> Result<String, StarError> {
            let start = self.position;
            match self.peek() {
                Some(b'a'..=b'z' | b'*') => self.position += 1,
                _ => return Err(StarError::InvalidSignatureInput),
            }
            while let Some(byte) = self.peek() {
                if byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'_' | b'-' | b'.' | b'*')
                {
                    self.position += 1;
                } else {
                    break;
                }
            }
            let key = std::str::from_utf8(&self.input[start..self.position])
                .map_err(|_| StarError::InvalidSignatureInput)?;
            Ok(key.to_string())
        }

        fn parse_bare_item(&mut self) -> Result<BareItem, StarError> {
            match self.peek() {
                Some(b'-' | b'0'..=b'9') => self.parse_integer(),
                Some(b'"') => self.parse_string(),
                Some(b':') => self.parse_bytes(),
                Some(b'?') => {
                    self.position += 1;
                    match self.peek() {
                        Some(b'0') => {
                            self.position += 1;
                            Ok(BareItem::Boolean(false))
                        }
                        Some(b'1') => {
                            self.position += 1;
                            Ok(BareItem::Boolean(true))
                        }
                        _ => Err(StarError::InvalidSignatureInput),
                    }
                }
                Some(b'*') | Some(b'a'..=b'z' | b'A'..=b'Z') => self.parse_token(),
                _ => Err(StarError::InvalidSignatureInput),
            }
        }

        fn parse_integer(&mut self) -> Result<BareItem, StarError> {
            let start = self.position;
            if self.peek() == Some(b'-') {
                self.position += 1;
            }
            let digits = self.position;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.position += 1;
            }
            if self.position == digits || self.peek() == Some(b'.') {
                return Err(StarError::InvalidSignatureInput);
            }
            let raw = std::str::from_utf8(&self.input[start..self.position])
                .map_err(|_| StarError::InvalidSignatureInput)?;
            if raw == "-0" || (raw.starts_with('0') && raw.len() > 1) {
                return Err(StarError::InvalidSignatureInput);
            }
            let value = raw
                .parse::<i64>()
                .map_err(|_| StarError::InvalidSignatureInput)?;
            Ok(BareItem::Integer(value))
        }

        fn parse_string(&mut self) -> Result<BareItem, StarError> {
            self.expect(b'"')?;
            let mut output = String::new();
            loop {
                let byte = self.next().ok_or(StarError::InvalidSignatureInput)?;
                match byte {
                    b'"' => return Ok(BareItem::String(output)),
                    b'\\' => {
                        let escaped = self.next().ok_or(StarError::InvalidSignatureInput)?;
                        match escaped {
                            b'"' => output.push('"'),
                            b'\\' => output.push('\\'),
                            _ => return Err(StarError::InvalidSignatureInput),
                        }
                    }
                    0x20..=0x7E => output.push(char::from(byte)),
                    _ => return Err(StarError::InvalidSignatureInput),
                }
            }
        }

        fn parse_bytes(&mut self) -> Result<BareItem, StarError> {
            self.expect(b':')?;
            let start = self.position;
            while let Some(byte) = self.peek() {
                if byte == b':' {
                    break;
                }
                if !(byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')) {
                    return Err(StarError::InvalidSignatureInput);
                }
                self.position += 1;
            }
            let encoded = std::str::from_utf8(&self.input[start..self.position])
                .map_err(|_| StarError::InvalidSignatureInput)?;
            self.expect(b':')?;
            let decoded = BASE64
                .decode(encoded.as_bytes())
                .map_err(|_| StarError::InvalidSignatureInput)?;
            if BASE64.encode(&decoded) != encoded {
                return Err(StarError::InvalidSignatureInput);
            }
            Ok(BareItem::Bytes(decoded))
        }

        fn parse_token(&mut self) -> Result<BareItem, StarError> {
            let start = self.position;
            self.position += 1;
            while let Some(byte) = self.peek() {
                if is_tchar(byte) {
                    self.position += 1;
                } else {
                    break;
                }
            }
            let token = std::str::from_utf8(&self.input[start..self.position])
                .map_err(|_| StarError::InvalidSignatureInput)?;
            Ok(BareItem::Token(token.to_string()))
        }

        fn skip_ows(&mut self) {
            while matches!(self.peek(), Some(b' ' | b'\t')) {
                self.position += 1;
            }
        }

        fn skip_spaces(&mut self) -> usize {
            let start = self.position;
            while self.peek() == Some(b' ') {
                self.position += 1;
            }
            self.position - start
        }

        fn expect(&mut self, expected: u8) -> Result<(), StarError> {
            if self.next() == Some(expected) {
                Ok(())
            } else {
                Err(StarError::InvalidSignatureInput)
            }
        }

        fn peek(&self) -> Option<u8> {
            self.input.get(self.position).copied()
        }

        fn next(&mut self) -> Option<u8> {
            let byte = self.peek()?;
            self.position += 1;
            Some(byte)
        }
    }

    fn is_tchar(byte: u8) -> bool {
        byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vector() -> serde_json::Value {
        serde_json::from_str(include_str!("../tests/vectors/spaces_vectors.json"))
            .expect("spaces vector JSON")
    }

    fn hex_field(value: &serde_json::Value, name: &str) -> Vec<u8> {
        hex::decode(value[name].as_str().expect("hex field")).expect("hex")
    }

    #[test]
    fn structured_fields_normalize_whitespace() {
        let dirty = b"a=1,    b=2;x=1;y=2,   c=(a   b   c)";
        let dictionary = sf::parse_dictionary(dirty).expect("parse");
        assert_eq!(
            sf::serialize_dictionary(&dictionary),
            "a=1, b=2;x=1;y=2, c=(a b c)"
        );
    }

    #[test]
    fn structured_fields_reject_non_minimal_integers() {
        assert!(sf::parse_dictionary(b"a=01").is_err());
        assert!(sf::parse_dictionary(b"a=-0").is_err());
        assert!(sf::parse_dictionary(b"a=1.5").is_err());
    }

    #[test]
    fn rfc9421_hmac_sha256_vector() {
        let vectors = vector();
        let vector = &vectors["rfc9421"]["hmac_sha256"];
        let base = vector["signature_base"].as_str().expect("base");
        let signature = vector["signature"].as_str().expect("signature");
        let key = vector["secret_base64"].as_str().expect("secret");
        let key = BASE64.decode(key.as_bytes()).expect("secret base64");
        let bytes = BASE64
            .decode(signature.as_bytes())
            .expect("signature base64");
        let mut mac = HmacSha256::new_from_slice(&key).expect("key");
        mac.update(base.as_bytes());
        mac.verify_slice(&bytes).expect("RFC 9421 B.2.5 MAC");
    }

    #[test]
    fn rfc9421_ecdsa_accepts_low_and_high_s() {
        let vectors = vector();
        let vector = &vectors["rfc9421"]["ecdsa_p256_sha256"];
        let public = hex_field(vector, "public_key_sec1");
        let key = VerifyingKey::from_sec1_bytes(&public).expect("P-256 key");
        let base = vector["signature_base"].as_str().expect("base");
        let low = hex_field(vector, "signature_low_s");
        let high = hex_field(vector, "signature_high_s");
        verify_ecdsa_sha256(base.as_bytes(), &low, &key).expect("low-S");
        verify_ecdsa_sha256(base.as_bytes(), &high, &key).expect("high-S");

        let mut mutated = low;
        mutated[0] ^= 0x01;
        assert!(matches!(
            verify_ecdsa_sha256(base.as_bytes(), &mutated, &key),
            Err(StarError::SignatureMismatch)
        ));
    }

    #[test]
    fn rfc9180_p256_export_only_vector() {
        let vectors = vector();
        let vector = &vectors["hpke"]["rfc9180_p256_export_only"];
        let key = hex_field(vector, "skRm");
        let enc = hex_field(vector, "enc");
        let info = hex_field(vector, "info");
        let expected = vector["exports"][0]["exported_value"]
            .as_str()
            .expect("exported value");

        let private = <DhP256HkdfSha256 as Kem>::PrivateKey::from_bytes(&key).expect("private");
        let encapped = <DhP256HkdfSha256 as Kem>::EncappedKey::from_bytes(&enc).expect("enc");
        let context = setup_receiver::<ExportOnlyAead, HkdfSha256, DhP256HkdfSha256>(
            &OpModeR::Base,
            &private,
            &encapped,
            &info,
        )
        .expect("context");
        let mut output = [0u8; 32];
        context.export(b"", &mut output).expect("export");
        assert_eq!(hex::encode(output), expected);
    }

    #[test]
    fn upstream_lthash_one_two_known_answer() {
        // Upstream `LtHash.add` takes raw elements. `compute_lt_hash` composes
        // `{collection}/{rkey}/{cid}`, so exercise the shared element path
        // directly for the pinned raw-element vector.
        let mut state = [0u8; LT_HASH_STATE_BYTES];
        apply_element_bytes(&mut state, b"one", false);
        apply_element_bytes(&mut state, b"two", false);
        assert_eq!(
            hex::encode(lt_hash_digest(&state)),
            "ae05cb6d224379d9710c290c8529945c5b0e0fde9ead30b9699057ce701c63e7"
        );
    }

    #[test]
    fn stale_sf_key_is_rejected() {
        assert!(sf::parse_dictionary(b"A=1").is_err());
        assert!(sf::parse_dictionary(b"a=1;tag=?2").is_err());
    }
}
