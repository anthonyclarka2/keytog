//! `tck-frame/v1` fixed-size chunk container.
//!
//! Every blob is exactly 1 MiB: a 24-byte nonce, 1,048,536 bytes of
//! XChaCha20-Poly1305 ciphertext, and a 16-byte tag. Chunk 0 carries a
//! 24-byte encrypted header followed by up to 1,048,512 bytes of plaintext.
//! Later chunks carry up to 1,048,536 bytes. Objects are padded to a
//! power-of-two chunk count with authenticated dummy chunks.

use std::fmt;

use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Key, Tag, XChaCha20Poly1305, XNonce};
use hpke::rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::entropy::{ByteSource, Entropy, OsEntropy};
use crate::keys::ObjectDek;
use crate::nonce::{NONCE_LEN, generate_nonce_with_rng};

/// Total size of one `tck-frame/v1` blob.
pub const CHUNK_TOTAL_LEN: usize = 1_048_576;

/// Poly1305 authentication tag length.
pub const TAG_LEN: usize = 16;

/// AEAD plaintext capacity of a non-header chunk.
pub const CHUNK_PLAINTEXT_LEN: usize = CHUNK_TOTAL_LEN - NONCE_LEN - TAG_LEN;

/// Encrypted object-header length.
pub const HEADER_LEN: usize = 24;

/// Payload capacity of chunk 0 after its encrypted header.
pub const FIRST_CHUNK_PAYLOAD_LEN: usize = CHUNK_PLAINTEXT_LEN - HEADER_LEN;

/// Fixed binary AAD length: prefix, vault ID, zone, epoch, object ID, chunk
/// index, padded chunk count, dummy flag, and nonce.
pub const AAD_LEN: usize = 16 + 16 + 1 + 8 + 16 + 4 + 4 + 1 + NONCE_LEN;

/// Maximum chunks in one record (67,106,280 bytes of plaintext).
pub const MAX_CHUNKS: u32 = 64;

/// Maximum plaintext length supported by one record.
pub const MAX_PLAINTEXT_LEN: u64 =
    FIRST_CHUNK_PAYLOAD_LEN as u64 + (MAX_CHUNKS as u64 - 1) * CHUNK_PLAINTEXT_LEN as u64;

// `padded_chunk_count` rounds up with `next_power_of_two`, so a non-power-of-two
// limit would let `seal` emit a bucket that `open` rejects.
const _: () = assert!(MAX_CHUNKS.is_power_of_two());

const HEADER_MAGIC: &[u8; 4] = b"TCK1";
const AAD_PREFIX: &[u8; 16] = b"tck/v1/chunk-aad";

/// Zone identifier bound into the chunk AAD.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZoneId {
    /// Family-shared Castle zone.
    Castle = 1,
    /// Principal-only Keep zone.
    Keep = 2,
    /// Guild or other scoped shared zone.
    Guild = 3,
    /// Restricted Town zone for beta items.
    RestrictedTown = 4,
}

impl ZoneId {
    /// Returns the byte this zone binds into the AAD.
    ///
    /// The `match` is exhaustive, so a new variant fails to compile until it has
    /// a wire value.
    pub(crate) const fn wire_byte(self) -> u8 {
        match self {
            Self::Castle => 1,
            Self::Keep => 2,
            Self::Guild => 3,
            Self::RestrictedTown => 4,
        }
    }
}

/// A 16-byte vault identifier bound into the chunk AAD.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VaultId([u8; 16]);

impl VaultId {
    /// Wraps 16 raw identifier bytes.
    #[must_use]
    pub const fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Returns the raw identifier bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// A 16-byte object identifier bound into the chunk AAD.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ObjectId([u8; 16]);

impl ObjectId {
    /// Wraps 16 raw identifier bytes.
    #[must_use]
    pub const fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Returns the raw identifier bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// Stable object context bound into every chunk's AAD.
///
/// The record key (`rkey`) and AT-URI are deliberately not fields: the AAD
/// binds `object_id`, not the record's current location. A hostile PDS can
/// therefore relocate an intact Castle/Keep record and it will still decrypt.
/// This is an accepted replay/relocation limitation, not a confidentiality
/// break; see the record-relocation row in `CONTEXT.md`. Treat `rkey` as an
/// opaque locator and the encrypted `object_id` as object identity.
///
/// This struct is version-locked to the frozen 90-byte AAD. Adding a field, or
/// changing a zone's wire byte, changes the format and needs a version bump
/// rather than `#[non_exhaustive]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectContext {
    /// Vault identifier, stable across DID and handle changes.
    pub vault_id: VaultId,
    /// Zone identifier.
    pub zone_id: ZoneId,
    /// Zone epoch.
    pub epoch: u64,
    /// Object identifier.
    pub object_id: ObjectId,
}

/// Decrypted `tck-frame/v1` object header.
///
/// `Debug` redacts `true_plaintext_len`: the exact length is metadata that
/// SPEC P2 keeps out of public records and blob metadata, and accidental
/// persistence is easy if it appears in logs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ObjectHeader {
    /// Exact plaintext length.
    pub(crate) true_plaintext_len: u64,
    /// Number of chunks that carry plaintext.
    pub(crate) true_chunk_count: u32,
    /// Number of chunks in the padded bucket.
    pub(crate) padded_chunk_count: u32,
}

impl fmt::Debug for ObjectHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObjectHeader")
            .field("true_plaintext_len", &"[REDACTED]")
            .field("true_chunk_count", &self.true_chunk_count)
            .field("padded_chunk_count", &self.padded_chunk_count)
            .finish()
    }
}

impl ObjectHeader {
    fn encode(&self) -> [u8; HEADER_LEN] {
        let mut encoded = [0u8; HEADER_LEN];
        encoded[..4].copy_from_slice(HEADER_MAGIC);
        encoded[4..12].copy_from_slice(&self.true_plaintext_len.to_be_bytes());
        encoded[12..16].copy_from_slice(&self.true_chunk_count.to_be_bytes());
        encoded[16..20].copy_from_slice(&self.padded_chunk_count.to_be_bytes());
        encoded[20..24].copy_from_slice(&0u32.to_be_bytes());
        encoded
    }

    fn decode(encoded: &[u8]) -> Result<Self, ContainerError> {
        let (magic, rest) = encoded
            .split_first_chunk::<4>()
            .ok_or(ContainerError::InvalidHeader)?;
        let (true_plaintext_len, rest) = rest
            .split_first_chunk::<8>()
            .ok_or(ContainerError::InvalidHeader)?;
        let (true_chunk_count, rest) = rest
            .split_first_chunk::<4>()
            .ok_or(ContainerError::InvalidHeader)?;
        let (padded_chunk_count, rest) = rest
            .split_first_chunk::<4>()
            .ok_or(ContainerError::InvalidHeader)?;
        let (flags, rest) = rest
            .split_first_chunk::<4>()
            .ok_or(ContainerError::InvalidHeader)?;

        if !rest.is_empty() || magic != HEADER_MAGIC || u32::from_be_bytes(*flags) != 0 {
            return Err(ContainerError::InvalidHeader);
        }

        Ok(Self {
            true_plaintext_len: u64::from_be_bytes(*true_plaintext_len),
            true_chunk_count: u32::from_be_bytes(*true_chunk_count),
            padded_chunk_count: u32::from_be_bytes(*padded_chunk_count),
        })
    }
}

/// A sealed object and its plaintext metadata.
pub struct SealedObject {
    header: ObjectHeader,
    chunks: Vec<Vec<u8>>,
}

impl SealedObject {
    /// Returns the exact 1 MiB blobs.
    #[must_use]
    pub fn chunks(&self) -> &[Vec<u8>] {
        &self.chunks
    }

    /// Consumes the object and returns its blobs.
    #[must_use]
    pub fn into_chunks(self) -> Vec<Vec<u8>> {
        self.chunks
    }
}

impl fmt::Debug for SealedObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedObject")
            .field("header", &self.header)
            .field("chunk_count", &self.chunks.len())
            .finish()
    }
}

/// Errors from `tck-frame/v1` sealing and opening.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ContainerError {
    /// The object exceeds one record's 64-chunk limit.
    #[error("object is too large for one record")]
    TooLarge,
    /// The chunk count is zero, non-power-of-two, or above the limit.
    #[error("invalid chunk count")]
    InvalidChunkCount,
    /// A requested minimum padding bucket is invalid or below the true count.
    #[error("invalid padding bucket")]
    InvalidPadding,
    /// A chunk is not exactly 1 MiB.
    #[error("invalid chunk length")]
    InvalidChunkLength,
    /// The encrypted header is malformed or inconsistent with the blob set.
    #[error("invalid object header")]
    InvalidHeader,
    /// AEAD authentication failed.
    #[error("chunk authentication failed")]
    Authentication,
    /// The reassembled plaintext length does not match the header.
    #[error("object length mismatch")]
    LengthMismatch,
    /// Encryption failed.
    #[error("chunk encryption failed")]
    Encrypt,
    /// The operating-system CSPRNG failed.
    #[error("operating-system entropy is unavailable")]
    Entropy,
}

/// Builds the fixed 90-byte binary AAD for one chunk.
#[must_use]
pub fn build_aad(
    context: &ObjectContext,
    chunk_index: u32,
    padded_chunk_count: u32,
    is_dummy: bool,
    nonce: &[u8; NONCE_LEN],
) -> [u8; AAD_LEN] {
    let mut aad = [0u8; AAD_LEN];
    aad[..16].copy_from_slice(AAD_PREFIX);
    aad[16..32].copy_from_slice(context.vault_id.as_bytes());
    aad[32] = context.zone_id.wire_byte();
    aad[33..41].copy_from_slice(&context.epoch.to_be_bytes());
    aad[41..57].copy_from_slice(context.object_id.as_bytes());
    aad[57..61].copy_from_slice(&chunk_index.to_be_bytes());
    aad[61..65].copy_from_slice(&padded_chunk_count.to_be_bytes());
    aad[65] = u8::from(is_dummy);
    aad[66..90].copy_from_slice(nonce);
    aad
}

/// Returns the number of real chunks needed for `len` plaintext bytes.
///
/// # Errors
///
/// Returns [`ContainerError::TooLarge`] when the object exceeds
/// [`MAX_PLAINTEXT_LEN`].
pub fn chunk_count_for_len(len: u64) -> Result<u32, ContainerError> {
    let first = FIRST_CHUNK_PAYLOAD_LEN as u64;
    let count = if len <= first {
        1
    } else {
        1 + (len - first).div_ceil(CHUNK_PLAINTEXT_LEN as u64)
    };

    if count > u64::from(MAX_CHUNKS) {
        return Err(ContainerError::TooLarge);
    }

    u32::try_from(count).map_err(|_| ContainerError::TooLarge)
}

/// Returns the power-of-two bucket for a real chunk count.
///
/// # Errors
///
/// Returns [`ContainerError::InvalidChunkCount`] for zero and
/// [`ContainerError::TooLarge`] above [`MAX_CHUNKS`].
pub fn padded_chunk_count(true_chunk_count: u32) -> Result<u32, ContainerError> {
    if true_chunk_count == 0 {
        return Err(ContainerError::InvalidChunkCount);
    }
    if true_chunk_count > MAX_CHUNKS {
        return Err(ContainerError::TooLarge);
    }

    let padded = true_chunk_count.next_power_of_two();
    if padded > MAX_CHUNKS {
        return Err(ContainerError::TooLarge);
    }
    Ok(padded)
}

/// Seals an object using the OS CSPRNG.
///
/// # Errors
///
/// Returns [`ContainerError::TooLarge`] when the plaintext exceeds one record,
/// [`ContainerError::Entropy`] when the OS CSPRNG fails, or an encryption error
/// when the AEAD fails.
///
/// # Examples
///
/// ```
/// use keytog_core::container::{
///     ObjectContext, ObjectId, VaultId, ZoneId, open_object, seal_object,
/// };
/// use keytog_core::keys::ObjectDek;
///
/// let dek = ObjectDek::from_bytes([7u8; 32]);
/// let context = ObjectContext {
///     vault_id: VaultId::new([0x11; 16]),
///     zone_id: ZoneId::Castle,
///     epoch: 1,
///     object_id: ObjectId::new([0x22; 16]),
/// };
/// let sealed = seal_object(b"hello", &dek, &context)?;
/// let opened = open_object(sealed.chunks(), &dek, &context)?;
/// assert_eq!(&*opened, b"hello");
/// # Ok::<(), keytog_core::container::ContainerError>(())
/// ```
pub fn seal_object(
    plaintext: &[u8],
    dek: &ObjectDek,
    context: &ObjectContext,
) -> Result<SealedObject, ContainerError> {
    seal_object_with_entropy(plaintext, dek, context, OsEntropy::os())
}

/// Seals an object with at least `min_padded_chunk_count` chunks.
///
/// The wire format is unchanged. The requested bucket must be a power of two,
/// no larger than [`MAX_CHUNKS`], and no smaller than the true chunk count. If
/// the natural bucket is already larger, the natural bucket wins. The encrypted
/// header keeps the real `true_chunk_count`; only dummy chunks grow.
///
/// # Errors
///
/// Returns [`ContainerError::InvalidPadding`] for a bad minimum,
/// [`ContainerError::TooLarge`], or an encryption/entropy error.
pub fn seal_object_with_min_padding(
    plaintext: &[u8],
    dek: &ObjectDek,
    context: &ObjectContext,
    min_padded_chunk_count: u32,
) -> Result<SealedObject, ContainerError> {
    let entropy = OsEntropy::os();
    entropy.run(
        |entropy| {
            seal_object_with_min_padding_rng(
                plaintext,
                dek,
                context,
                min_padded_chunk_count,
                entropy,
            )
        },
        ContainerError::Entropy,
    )
}

fn seal_object_with_min_padding_rng(
    plaintext: &[u8],
    dek: &ObjectDek,
    context: &ObjectContext,
    min_padded_chunk_count: u32,
    rng: &mut impl CryptoRng,
) -> Result<SealedObject, ContainerError> {
    let true_plaintext_len =
        u64::try_from(plaintext.len()).map_err(|_| ContainerError::TooLarge)?;
    let true_chunk_count = chunk_count_for_len(true_plaintext_len)?;
    let natural = padded_chunk_count(true_chunk_count)?;
    if min_padded_chunk_count < true_chunk_count
        || min_padded_chunk_count > MAX_CHUNKS
        || !min_padded_chunk_count.is_power_of_two()
    {
        return Err(ContainerError::InvalidPadding);
    }
    let padded = natural.max(min_padded_chunk_count);
    seal_object_with_counts(
        plaintext,
        dek,
        context,
        true_plaintext_len,
        true_chunk_count,
        padded,
        rng,
    )
}

fn seal_object_with_entropy<S>(
    plaintext: &[u8],
    dek: &ObjectDek,
    context: &ObjectContext,
    entropy: Entropy<S>,
) -> Result<SealedObject, ContainerError>
where
    S: ByteSource,
{
    entropy.run(
        |entropy| seal_object_with_rng(plaintext, dek, context, entropy),
        ContainerError::Entropy,
    )
}

/// Seals an object with an explicit RNG for nonces and padding.
///
/// Crate-private: a caller-chosen RNG can repeat nonces under one DEK. The
/// output is valid only if the RNG did not fail.
///
/// # Errors
///
/// Returns [`ContainerError::TooLarge`] when the plaintext exceeds one record,
/// or an encryption error when the AEAD fails.
pub(crate) fn seal_object_with_rng(
    plaintext: &[u8],
    dek: &ObjectDek,
    context: &ObjectContext,
    rng: &mut impl CryptoRng,
) -> Result<SealedObject, ContainerError> {
    let true_plaintext_len =
        u64::try_from(plaintext.len()).map_err(|_| ContainerError::TooLarge)?;
    let true_chunk_count = chunk_count_for_len(true_plaintext_len)?;
    let padded_chunk_count = padded_chunk_count(true_chunk_count)?;
    seal_object_with_counts(
        plaintext,
        dek,
        context,
        true_plaintext_len,
        true_chunk_count,
        padded_chunk_count,
        rng,
    )
}

#[allow(clippy::too_many_arguments)] // Split from the public wrappers for padding control.
fn seal_object_with_counts(
    plaintext: &[u8],
    dek: &ObjectDek,
    context: &ObjectContext,
    true_plaintext_len: u64,
    true_chunk_count: u32,
    padded_chunk_count: u32,
    rng: &mut impl CryptoRng,
) -> Result<SealedObject, ContainerError> {
    let padded_len = usize::try_from(padded_chunk_count).map_err(|_| ContainerError::TooLarge)?;
    let cipher = chunk_cipher(dek);

    let header = ObjectHeader {
        true_plaintext_len,
        true_chunk_count,
        padded_chunk_count,
    };

    let mut chunks = Vec::with_capacity(padded_len);
    let mut rest = plaintext;

    for index in 0..padded_chunk_count {
        let is_dummy = index >= true_chunk_count;
        let mut buffer = Zeroizing::new(vec![0u8; CHUNK_PLAINTEXT_LEN]);
        let payload_offset = if index == 0 { HEADER_LEN } else { 0 };

        if index == 0 {
            buffer
                .get_mut(..HEADER_LEN)
                .ok_or(ContainerError::TooLarge)?
                .copy_from_slice(&header.encode());
        }

        let capacity = CHUNK_PLAINTEXT_LEN - payload_offset;
        let take = rest.len().min(capacity);
        let (head, tail) = rest.split_at(take);
        rest = tail;
        buffer
            .get_mut(payload_offset..payload_offset + take)
            .ok_or(ContainerError::TooLarge)?
            .copy_from_slice(head);

        if take < capacity {
            let padding = buffer
                .get_mut(payload_offset + take..)
                .ok_or(ContainerError::TooLarge)?;
            rng.fill_bytes(padding);
        }

        let nonce = generate_nonce_with_rng(rng);
        let aad = build_aad(context, index, padded_chunk_count, is_dummy, &nonce);
        chunks.push(seal_chunk(&cipher, &nonce, &aad, &buffer)?);
    }

    if !rest.is_empty() {
        return Err(ContainerError::TooLarge);
    }

    Ok(SealedObject { header, chunks })
}

/// Opens a sealed object.
///
/// The header is read from chunk 0 and cross-checked against the observed
/// chunk count. No caller-supplied header is trusted. The plaintext is returned
/// in a zeroizing buffer, which is also wiped when opening fails partway.
///
/// # Errors
///
/// Returns [`ContainerError::InvalidChunkCount`],
/// [`ContainerError::InvalidChunkLength`], [`ContainerError::InvalidHeader`],
/// [`ContainerError::Authentication`], or [`ContainerError::LengthMismatch`].
pub fn open_object(
    chunks: &[Vec<u8>],
    dek: &ObjectDek,
    context: &ObjectContext,
) -> Result<Zeroizing<Vec<u8>>, ContainerError> {
    let observed_chunk_count =
        u32::try_from(chunks.len()).map_err(|_| ContainerError::InvalidChunkCount)?;
    if observed_chunk_count == 0
        || observed_chunk_count > MAX_CHUNKS
        || !observed_chunk_count.is_power_of_two()
    {
        return Err(ContainerError::InvalidChunkCount);
    }
    if chunks.iter().any(|chunk| chunk.len() != CHUNK_TOTAL_LEN) {
        return Err(ContainerError::InvalidChunkLength);
    }

    let first = chunks.first().ok_or(ContainerError::InvalidChunkCount)?;
    let cipher = chunk_cipher(dek);
    let mut scratch = Zeroizing::new(Vec::with_capacity(CHUNK_PLAINTEXT_LEN));

    let first_plaintext = open_chunk(
        &cipher,
        first,
        &mut scratch,
        context,
        0,
        observed_chunk_count,
        false,
    )?;
    let header = ObjectHeader::decode(
        first_plaintext
            .get(..HEADER_LEN)
            .ok_or(ContainerError::InvalidHeader)?,
    )?;

    if header.padded_chunk_count != observed_chunk_count
        || header.true_chunk_count == 0
        || header.true_chunk_count > observed_chunk_count
        || chunk_count_for_len(header.true_plaintext_len)
            .map_err(|_| ContainerError::InvalidHeader)?
            != header.true_chunk_count
    {
        return Err(ContainerError::InvalidHeader);
    }

    let true_len =
        usize::try_from(header.true_plaintext_len).map_err(|_| ContainerError::InvalidHeader)?;
    let mut output = Zeroizing::new(Vec::with_capacity(true_len));
    let first_take = true_len.min(FIRST_CHUNK_PAYLOAD_LEN);
    output.extend_from_slice(
        first_plaintext
            .get(HEADER_LEN..HEADER_LEN + first_take)
            .ok_or(ContainerError::InvalidHeader)?,
    );

    let mut taken = first_take;
    for (offset, chunk) in chunks.iter().enumerate().skip(1) {
        let index = u32::try_from(offset).map_err(|_| ContainerError::InvalidHeader)?;
        let is_dummy = index >= header.true_chunk_count;
        let plaintext = open_chunk(
            &cipher,
            chunk,
            &mut scratch,
            context,
            index,
            observed_chunk_count,
            is_dummy,
        )?;

        if !is_dummy {
            let take = true_len
                .checked_sub(taken)
                .ok_or(ContainerError::LengthMismatch)?
                .min(CHUNK_PLAINTEXT_LEN);
            output.extend_from_slice(
                plaintext
                    .get(..take)
                    .ok_or(ContainerError::LengthMismatch)?,
            );
            taken = taken
                .checked_add(take)
                .ok_or(ContainerError::LengthMismatch)?;
        }
    }

    if taken != true_len {
        return Err(ContainerError::LengthMismatch);
    }

    Ok(output)
}

fn chunk_cipher(dek: &ObjectDek) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(&Key::from(*dek.expose_secret()))
}

fn seal_chunk(
    cipher: &XChaCha20Poly1305,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8; AAD_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, ContainerError> {
    debug_assert_eq!(plaintext.len(), CHUNK_PLAINTEXT_LEN);

    let nonce = XNonce::from(*nonce);
    let mut chunk = Vec::with_capacity(CHUNK_TOTAL_LEN);
    chunk.extend_from_slice(nonce.as_slice());
    chunk.extend_from_slice(plaintext);
    let tag = cipher
        .encrypt_inout_detached(
            &nonce,
            aad,
            chunk
                .get_mut(NONCE_LEN..)
                .ok_or(ContainerError::Encrypt)?
                .into(),
        )
        .map_err(|_| ContainerError::Encrypt)?;
    chunk.extend_from_slice(tag.as_slice());
    Ok(chunk)
}

fn open_chunk<'a>(
    cipher: &XChaCha20Poly1305,
    chunk: &[u8],
    scratch: &'a mut Zeroizing<Vec<u8>>,
    context: &ObjectContext,
    chunk_index: u32,
    padded_chunk_count: u32,
    is_dummy: bool,
) -> Result<&'a [u8], ContainerError> {
    let (nonce, sealed) = chunk
        .split_first_chunk::<NONCE_LEN>()
        .ok_or(ContainerError::InvalidChunkLength)?;
    let (body, tag) = sealed
        .split_last_chunk::<TAG_LEN>()
        .ok_or(ContainerError::InvalidChunkLength)?;

    let aad = build_aad(context, chunk_index, padded_chunk_count, is_dummy, nonce);
    let nonce = XNonce::from(*nonce);
    scratch.clear();
    scratch.extend_from_slice(body);
    cipher
        .decrypt_inout_detached(
            &nonce,
            &aad,
            scratch.as_mut_slice().into(),
            &Tag::from(*tag),
        )
        .map_err(|_| ContainerError::Authentication)?;
    Ok(scratch.as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entropy::unavailable;
    use rand_chacha::ChaCha20Rng;
    use rand_chacha::rand_core::SeedableRng;
    use sha2::{Digest, Sha256};

    fn context() -> ObjectContext {
        ObjectContext {
            vault_id: VaultId::new([0x11; 16]),
            zone_id: ZoneId::Castle,
            epoch: 7,
            object_id: ObjectId::new([0x22; 16]),
        }
    }

    fn dek() -> ObjectDek {
        ObjectDek::from_bytes([0x42; 32])
    }

    fn rng() -> ChaCha20Rng {
        ChaCha20Rng::from_seed([0x33; 32])
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|index| (index % 251) as u8).collect()
    }

    fn seal(plaintext: &[u8]) -> SealedObject {
        seal_object_with_rng(plaintext, &dek(), &context(), &mut rng()).expect("seal")
    }

    #[test]
    fn aad_is_ninety_bytes_and_binds_every_field() {
        let nonce = [0xAA; NONCE_LEN];
        let aad = build_aad(&context(), 1, 8, true, &nonce);

        assert_eq!(aad.len(), AAD_LEN);
        assert_eq!(
            hex::encode(aad),
            concat!(
                "74636b2f76312f6368756e6b2d616164", // "tck/v1/chunk-aad"
                "11111111111111111111111111111111", // vault_id
                "01",                               // Castle
                "0000000000000007",                 // epoch
                "22222222222222222222222222222222", // object_id
                "00000001",                         // chunk_index
                "00000008",                         // padded_chunk_count
                "01",                               // dummy
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"  // nonce
            )
        );
    }

    #[test]
    fn header_encoding_is_a_known_answer() {
        let header = ObjectHeader {
            true_plaintext_len: 0x0102_0304_0506_0708,
            true_chunk_count: 2,
            padded_chunk_count: 4,
        };

        assert_eq!(
            hex::encode(header.encode()),
            "54434b310102030405060708000000020000000400000000"
        );
        assert_eq!(
            ObjectHeader::decode(&header.encode()).expect("decode"),
            header
        );
    }

    #[test]
    fn debug_output_redacts_the_exact_plaintext_length() {
        let sealed = seal(&pattern(4096));
        let rendered = format!("{sealed:?}");

        assert!(!rendered.contains("4096"), "{rendered}");
        assert!(rendered.contains("[REDACTED]"), "{rendered}");

        let header = ObjectHeader {
            true_plaintext_len: 4096,
            true_chunk_count: 1,
            padded_chunk_count: 1,
        };
        let rendered = format!("{header:?}");
        assert!(!rendered.contains("4096"), "{rendered}");
        assert!(rendered.contains("[REDACTED]"), "{rendered}");
    }

    #[test]
    fn header_rejects_bad_magic_flags_and_length() {
        let header = ObjectHeader {
            true_plaintext_len: 1,
            true_chunk_count: 1,
            padded_chunk_count: 1,
        };
        let mut encoded = header.encode();
        encoded[0] ^= 0x01;
        assert!(matches!(
            ObjectHeader::decode(&encoded),
            Err(ContainerError::InvalidHeader)
        ));

        let mut encoded = header.encode();
        encoded[23] = 1;
        assert!(matches!(
            ObjectHeader::decode(&encoded),
            Err(ContainerError::InvalidHeader)
        ));

        assert!(matches!(
            ObjectHeader::decode(&header.encode()[..20]),
            Err(ContainerError::InvalidHeader)
        ));
    }

    #[test]
    fn bucket_padding_uses_powers_of_two() {
        for (true_count, padded) in [(1, 1), (2, 2), (3, 4), (5, 8), (6, 8), (9, 16), (64, 64)] {
            assert_eq!(padded_chunk_count(true_count).expect("padding"), padded);
        }

        assert!(matches!(
            padded_chunk_count(0),
            Err(ContainerError::InvalidChunkCount)
        ));
        assert!(matches!(
            padded_chunk_count(MAX_CHUNKS + 1),
            Err(ContainerError::TooLarge)
        ));
    }

    #[test]
    fn min_padding_emits_the_requested_bucket_and_preserves_true_count() {
        let mut rng = rng();
        let sealed = seal_object_with_min_padding_rng(b"hello", &dek(), &context(), 4, &mut rng)
            .expect("seal");
        assert_eq!(sealed.header.true_chunk_count, 1);
        assert_eq!(sealed.header.padded_chunk_count, 4);
        assert_eq!(sealed.chunks().len(), 4);
        let opened = open_object(sealed.chunks(), &dek(), &context()).expect("open");
        assert_eq!(&*opened, b"hello");

        let large = pattern(FIRST_CHUNK_PAYLOAD_LEN + 1);
        let sealed = seal_object_with_min_padding_rng(&large, &dek(), &context(), 2, &mut rng)
            .expect("seal");
        assert_eq!(sealed.header.true_chunk_count, 2);
        assert_eq!(sealed.header.padded_chunk_count, 2);
    }

    #[test]
    fn public_min_padding_round_trips() {
        let sealed = seal_object_with_min_padding(b"x", &dek(), &context(), 2).expect("seal");
        assert_eq!(sealed.chunks().len(), 2);
        let opened = open_object(sealed.chunks(), &dek(), &context()).expect("open");
        assert_eq!(&*opened, b"x");
    }

    #[test]
    fn min_padding_rejects_invalid_buckets() {
        let mut rng = rng();
        assert!(matches!(
            seal_object_with_min_padding_rng(b"x", &dek(), &context(), 3, &mut rng),
            Err(ContainerError::InvalidPadding)
        ));
        assert!(matches!(
            seal_object_with_min_padding_rng(b"x", &dek(), &context(), 0, &mut rng),
            Err(ContainerError::InvalidPadding)
        ));
        let large = pattern(FIRST_CHUNK_PAYLOAD_LEN + 1);
        assert!(matches!(
            seal_object_with_min_padding_rng(&large, &dek(), &context(), 1, &mut rng),
            Err(ContainerError::InvalidPadding)
        ));
        assert!(matches!(
            seal_object_with_min_padding_rng(b"x", &dek(), &context(), MAX_CHUNKS * 2, &mut rng),
            Err(ContainerError::InvalidPadding)
        ));
    }

    #[test]
    fn resealing_uses_fresh_nonces_and_keeps_the_object_context() {
        let first = seal_object_with_rng(
            b"same plaintext",
            &dek(),
            &context(),
            &mut ChaCha20Rng::from_seed([1u8; 32]),
        )
        .expect("first");
        let second = seal_object_with_rng(
            b"same plaintext",
            &dek(),
            &context(),
            &mut ChaCha20Rng::from_seed([2u8; 32]),
        )
        .expect("second");
        assert_ne!(first.chunks()[0], second.chunks()[0]);
        assert_ne!(
            atproto_dasl::compute_raw_cid(first.chunks()[0].as_slice()),
            atproto_dasl::compute_raw_cid(second.chunks()[0].as_slice())
        );
        assert_eq!(
            &*open_object(first.chunks(), &dek(), &context()).expect("first"),
            b"same plaintext"
        );
        assert_eq!(
            &*open_object(second.chunks(), &dek(), &context()).expect("second"),
            b"same plaintext"
        );
    }

    #[test]
    fn every_valid_chunk_count_pads_within_the_limit() {
        for true_count in 1..=MAX_CHUNKS {
            let padded = padded_chunk_count(true_count).expect("valid count");
            assert!(padded >= true_count);
            assert!(padded.is_power_of_two());
            assert!(padded <= MAX_CHUNKS);
        }
    }

    #[test]
    fn chunk_count_accounts_for_the_header_chunk() {
        assert_eq!(chunk_count_for_len(0).expect("count"), 1);
        assert_eq!(chunk_count_for_len(1).expect("count"), 1);
        assert_eq!(
            chunk_count_for_len(FIRST_CHUNK_PAYLOAD_LEN as u64).expect("count"),
            1
        );
        assert_eq!(
            chunk_count_for_len(FIRST_CHUNK_PAYLOAD_LEN as u64 + 1).expect("count"),
            2
        );
        assert_eq!(
            chunk_count_for_len((5 * 1024 * 1024) as u64).expect("count"),
            6
        );
        assert_eq!(
            chunk_count_for_len(MAX_PLAINTEXT_LEN).expect("count"),
            MAX_CHUNKS
        );
        assert!(matches!(
            chunk_count_for_len(MAX_PLAINTEXT_LEN + 1),
            Err(ContainerError::TooLarge)
        ));
    }

    #[test]
    fn roundtrips_object_sizes_with_exact_chunk_lengths() {
        let cases: &[(usize, usize)] = &[
            (0, 1),
            (1, 1),
            (FIRST_CHUNK_PAYLOAD_LEN, 1),
            (FIRST_CHUNK_PAYLOAD_LEN + 1, 2),
            (5 * 1024 * 1024, 8),
        ];

        for &(len, expected_padded) in cases {
            let plaintext = pattern(len);
            let sealed = seal(&plaintext);

            assert_eq!(
                sealed.chunks().len(),
                expected_padded,
                "padded chunk count for {len} bytes"
            );
            assert!(
                sealed
                    .chunks()
                    .iter()
                    .all(|chunk| chunk.len() == CHUNK_TOTAL_LEN),
                "every blob must be exactly {CHUNK_TOTAL_LEN} bytes"
            );

            let opened = open_object(sealed.chunks(), &dek(), &context()).expect("open");
            assert_eq!(*opened, plaintext, "roundtrip for {len} bytes");
        }
    }

    #[test]
    fn header_reports_true_and_padded_counts() {
        let len = 5 * 1024 * 1024;
        let sealed = seal(&pattern(len));
        let header = sealed.header;

        assert_eq!(header.true_plaintext_len, len as u64);
        assert_eq!(header.true_chunk_count, 6);
        assert_eq!(header.padded_chunk_count, 8);
    }

    #[test]
    fn dummy_chunks_require_the_dummy_aad_flag() {
        let sealed = seal(&pattern(5 * 1024 * 1024));
        let header = sealed.header;

        for index in header.true_chunk_count..header.padded_chunk_count {
            let chunk = &sealed.chunks()[usize::try_from(index).expect("index")];
            let cipher = chunk_cipher(&dek());
            let mut scratch = Zeroizing::new(Vec::with_capacity(CHUNK_PLAINTEXT_LEN));
            let plaintext = open_chunk(
                &cipher,
                chunk,
                &mut scratch,
                &context(),
                index,
                header.padded_chunk_count,
                true,
            )
            .expect("dummy chunk opens");
            assert_eq!(plaintext.len(), CHUNK_PLAINTEXT_LEN);

            assert!(matches!(
                open_chunk(
                    &cipher,
                    chunk,
                    &mut scratch,
                    &context(),
                    index,
                    header.padded_chunk_count,
                    false
                ),
                Err(ContainerError::Authentication)
            ));
        }
    }

    #[test]
    fn deterministic_sealing_is_reproducible() {
        let plaintext = pattern(4096);
        let first = seal_object_with_rng(&plaintext, &dek(), &context(), &mut rng()).expect("seal");
        let second =
            seal_object_with_rng(&plaintext, &dek(), &context(), &mut rng()).expect("seal");

        assert_eq!(first.chunks(), second.chunks());
    }

    #[test]
    fn rejects_modified_nonce_ciphertext_and_tag() {
        let sealed = seal(&pattern(FIRST_CHUNK_PAYLOAD_LEN + 1));

        for offset in [0, NONCE_LEN, CHUNK_TOTAL_LEN - 1] {
            let mut chunks = sealed.chunks().to_vec();
            chunks[0][offset] ^= 0x01;
            assert!(matches!(
                open_object(&chunks, &dek(), &context()),
                Err(ContainerError::Authentication)
            ));
        }
    }

    #[test]
    fn rejects_swapped_duplicated_truncated_and_appended_chunks() {
        let sealed = seal(&pattern(FIRST_CHUNK_PAYLOAD_LEN + 1));

        let mut swapped = sealed.chunks().to_vec();
        swapped.swap(0, 1);
        assert!(matches!(
            open_object(&swapped, &dek(), &context()),
            Err(ContainerError::Authentication)
        ));

        let mut duplicated = sealed.chunks().to_vec();
        duplicated[1] = duplicated[0].clone();
        assert!(matches!(
            open_object(&duplicated, &dek(), &context()),
            Err(ContainerError::Authentication)
        ));

        let mut truncated = sealed.chunks().to_vec();
        truncated.pop();
        assert!(matches!(
            open_object(&truncated, &dek(), &context()),
            Err(ContainerError::Authentication)
        ));

        let mut appended = sealed.chunks().to_vec();
        appended.push(appended[0].clone());
        assert!(matches!(
            open_object(&appended, &dek(), &context()),
            Err(ContainerError::InvalidChunkCount)
        ));
    }

    #[test]
    fn drops_dummy_chunks_without_affecting_plaintext() {
        let plaintext = pattern(5 * 1024 * 1024);
        let sealed = seal(&plaintext);

        let mut missing_dummy = sealed.chunks().to_vec();
        missing_dummy.pop();
        assert!(matches!(
            open_object(&missing_dummy, &dek(), &context()),
            Err(ContainerError::InvalidChunkCount)
        ));

        let opened = open_object(sealed.chunks(), &dek(), &context()).expect("open");
        assert_eq!(*opened, plaintext);
    }

    #[test]
    fn rejects_context_transfer_and_wrong_dek() {
        let sealed = seal(&pattern(FIRST_CHUNK_PAYLOAD_LEN + 1));

        for changed in [
            ObjectContext {
                vault_id: VaultId::new([0x12; 16]),
                ..context()
            },
            ObjectContext {
                zone_id: ZoneId::Keep,
                ..context()
            },
            ObjectContext {
                epoch: 8,
                ..context()
            },
            ObjectContext {
                object_id: ObjectId::new([0x23; 16]),
                ..context()
            },
        ] {
            assert!(matches!(
                open_object(sealed.chunks(), &dek(), &changed),
                Err(ContainerError::Authentication)
            ));
        }

        let wrong_dek = ObjectDek::from_bytes([0x43; 32]);
        assert!(matches!(
            open_object(sealed.chunks(), &wrong_dek, &context()),
            Err(ContainerError::Authentication)
        ));
    }

    #[test]
    fn swapped_context_ids_are_rejected() {
        let sealed = seal(&pattern(4096));
        let swapped = ObjectContext {
            vault_id: VaultId::new(*context().object_id.as_bytes()),
            object_id: ObjectId::new(*context().vault_id.as_bytes()),
            ..context()
        };

        assert!(matches!(
            open_object(sealed.chunks(), &dek(), &swapped),
            Err(ContainerError::Authentication)
        ));
    }

    #[test]
    fn rejects_wrong_chunk_lengths_and_counts() {
        let sealed = seal(&pattern(FIRST_CHUNK_PAYLOAD_LEN + 1));

        let mut short_chunk = sealed.chunks().to_vec();
        short_chunk[0].pop();
        assert!(matches!(
            open_object(&short_chunk, &dek(), &context()),
            Err(ContainerError::InvalidChunkLength)
        ));

        assert!(matches!(
            open_object(&[], &dek(), &context()),
            Err(ContainerError::InvalidChunkCount)
        ));

        let three_chunks = vec![vec![0u8; CHUNK_TOTAL_LEN]; 3];
        assert!(matches!(
            open_object(&three_chunks, &dek(), &context()),
            Err(ContainerError::InvalidChunkCount)
        ));
    }

    #[test]
    fn rejects_oversized_objects() {
        let too_large = usize::try_from(MAX_PLAINTEXT_LEN + 1).expect("fits usize");
        assert!(matches!(
            seal_object_with_rng(&vec![0u8; too_large], &dek(), &context(), &mut rng()),
            Err(ContainerError::TooLarge)
        ));
    }

    #[test]
    fn entropy_failure_is_an_error_not_a_panic() {
        let result =
            seal_object_with_entropy(&pattern(16), &dek(), &context(), Entropy::new(unavailable));

        assert!(matches!(result, Err(ContainerError::Entropy)));
    }

    #[test]
    fn os_entropy_seal_roundtrips() {
        let plaintext = pattern(FIRST_CHUNK_PAYLOAD_LEN + 1);
        let sealed = seal_object(&plaintext, &dek(), &context()).expect("seal");

        assert_eq!(sealed.chunks().len(), 2);
        let opened: Zeroizing<Vec<u8>> =
            open_object(sealed.chunks(), &dek(), &context()).expect("open");
        assert_eq!(*opened, plaintext);
    }

    /// Regression pin, not an interoperability vector: no sibling implements
    /// `tck-frame/v1`, so this digest catches only unintended changes to the
    /// byte layout or to the order of RNG draws. Change it only with a format
    /// version bump.
    #[test]
    fn sealed_bytes_match_the_frozen_digest() {
        let plaintext = pattern(FIRST_CHUNK_PAYLOAD_LEN + CHUNK_PLAINTEXT_LEN + 1000);
        let sealed = seal(&plaintext);
        let header = sealed.header;
        assert_eq!((header.true_chunk_count, header.padded_chunk_count), (3, 4));

        let mut digest = Sha256::new();
        for chunk in sealed.chunks() {
            digest.update(chunk);
        }
        assert_eq!(
            hex::encode(digest.finalize()),
            "eb3b0074e54829da11d9041a03d6ce77ebb8ca71d04891147fcb95813cfb3b8e"
        );
    }

    #[test]
    fn trailing_chunks_forming_power_of_two_are_rejected() {
        let one = seal(b"one-chunk");
        assert_eq!(one.chunks().len(), 1);
        let mut one_to_two = one.chunks().to_vec();
        one_to_two.push(vec![0u8; CHUNK_TOTAL_LEN]);
        assert!(matches!(
            open_object(&one_to_two, &dek(), &context()),
            Err(ContainerError::Authentication)
        ));

        let two = seal(&pattern(FIRST_CHUNK_PAYLOAD_LEN + 1));
        assert_eq!(two.chunks().len(), 2);
        let mut two_to_four = two.chunks().to_vec();
        two_to_four.push(vec![0u8; CHUNK_TOTAL_LEN]);
        two_to_four.push(vec![0u8; CHUNK_TOTAL_LEN]);
        assert!(matches!(
            open_object(&two_to_four, &dek(), &context()),
            Err(ContainerError::Authentication)
        ));
    }

    #[test]
    fn tampering_dummy_padding_chunk_fails_authentication() {
        let plaintext = pattern(FIRST_CHUNK_PAYLOAD_LEN + CHUNK_PLAINTEXT_LEN + 1);
        let sealed = seal(&plaintext);
        assert_eq!(sealed.header.true_chunk_count, 3);
        assert_eq!(sealed.header.padded_chunk_count, 4);

        let mut chunks = sealed.chunks().to_vec();
        chunks[3][NONCE_LEN + 10] ^= 0x01;
        assert!(matches!(
            open_object(&chunks, &dek(), &context()),
            Err(ContainerError::Authentication)
        ));
    }

    #[test]
    fn two_to_three_chunk_boundary_roundtrips() {
        let exact_two = pattern(FIRST_CHUNK_PAYLOAD_LEN + CHUNK_PLAINTEXT_LEN);
        let sealed_two = seal(&exact_two);
        assert_eq!(sealed_two.header.true_chunk_count, 2);
        assert_eq!(sealed_two.header.padded_chunk_count, 2);
        assert_eq!(sealed_two.chunks().len(), 2);
        let opened_two = open_object(sealed_two.chunks(), &dek(), &context()).expect("open 2");
        assert_eq!(*opened_two, exact_two);

        let plus_one = pattern(FIRST_CHUNK_PAYLOAD_LEN + CHUNK_PLAINTEXT_LEN + 1);
        let sealed_three = seal(&plus_one);
        assert_eq!(sealed_three.header.true_chunk_count, 3);
        assert_eq!(sealed_three.header.padded_chunk_count, 4);
        assert_eq!(sealed_three.chunks().len(), 4);
        let opened_three =
            open_object(sealed_three.chunks(), &dek(), &context()).expect("open 3->4");
        assert_eq!(*opened_three, plus_one);
    }
}
