//! Verified ATProto repository CAR commits and MST traversal.
//!
//! [`verify_repo_car`] authenticates one commit and the records its MST reaches:
//!
//! 1. Parse the CAR v1 header and every block within [`CarLimits`], tolerating
//!    arbitrary block order and identical duplicate blocks. Every block's CID is
//!    recomputed from its exact bytes before any link is followed.
//! 2. Decode the single root as a v3 commit map, check the repository DID,
//!    version, TID revision, required nullable `prev`, and the 64-byte signature,
//!    then verify a low-S P-256 signature over the unsigned map. The map is
//!    cloned with only `"sig"` removed, preserving `"prev": null`.
//! 3. Walk the MST in order with cycle and diamond detection, canonical
//!    hash-derived layers, the `atproto#5975` pruned-tree invariants, canonical
//!    prefix compression, normalized NSID collections, and strict global key
//!    order.
//! 4. Require every MST value to name a present record block whose recomputed
//!    CID matches, and validate that block as canonical ATProto DRISL.
//!
//! The verifier proves one signed commit only. Zone authority and freshness are
//! separate inputs to transfer.
//!
//! # Limitations
//!
//! - The output borrows record bytes from the input; collection, rkey, revision,
//!   and `prev` text are owned.
//! - Non-root MST nodes that carry no entries are rejected even when they point
//!   at a subtree. The reference `atproto` writer can emit such nodes when a key
//!   lands more than one layer above the current root; this verifier is stricter
//!   and fails closed.
//! - Layers are derived from each key's SHA-256 leading zero pairs, matching
//!   `@atproto/repo`. Keys are valid ASCII repository paths, so all comparisons
//!   are bytewise.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::io::Cursor;

use atproto_dasl::CarError as DaslCarError;
use atproto_dasl::{
    CidCore, DecodeConfig, Ipld, cid::compute_cid, compute_raw_cid, from_slice_with_config, to_vec,
};

use crate::attest;
use crate::star::is_valid_tid;

/// A repository signing key bound to the expected DID before verification.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum RepoVerifyingKey {
    /// A P-256 public key from the `p256-pub` multicodec.
    P256(p256::ecdsa::VerifyingKey),
}

impl RepoVerifyingKey {
    /// Parses a `did:key` repository signing key.
    ///
    /// The input must be multibase base58btc (`z`) over an unsigned varint
    /// multicodec followed by a compressed SEC1 point. `0x1200` (`p256-pub`)
    /// constructs [`RepoVerifyingKey::P256`]; `0xe7` (`secp256k1-pub`) returns
    /// [`CarError::UnsupportedRepoKeyCurve`].
    ///
    /// # Errors
    ///
    /// Returns [`CarError::InvalidDidKey`] for a missing prefix, non-base58btc
    /// multibase, unknown codec, wrong length, or invalid point, and
    /// [`CarError::UnsupportedRepoKeyCurve`] for a known but unsupported curve.
    pub fn from_did_key(did_key: &str) -> Result<Self, CarError> {
        let encoded = did_key
            .strip_prefix("did:key:")
            .ok_or(CarError::InvalidDidKey)?;
        let (base, bytes) = multibase::decode(encoded).map_err(|_| CarError::InvalidDidKey)?;
        if base != multibase::Base::Base58Btc {
            return Err(CarError::InvalidDidKey);
        }
        let (codec, rest) =
            unsigned_varint::decode::u16(&bytes).map_err(|_| CarError::InvalidDidKey)?;
        match codec {
            0x1200 => {
                if rest.len() != 33 || !matches!(rest.first(), Some(0x02 | 0x03)) {
                    return Err(CarError::InvalidDidKey);
                }
                let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(rest)
                    .map_err(|_| CarError::InvalidDidKey)?;
                Ok(Self::P256(key))
            }
            0xe7 => Err(CarError::UnsupportedRepoKeyCurve),
            _ => Err(CarError::InvalidDidKey),
        }
    }
}

/// Resource limits for one CAR verification.
///
/// Every field must be non-zero. Depth limits are capped at
/// [`CarLimits::MAX_DEPTH`] so the bounded walk cannot exhaust the stack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarLimits {
    /// Maximum accepted CAR byte length.
    pub max_car_bytes: usize,
    /// Maximum number of framed blocks, including duplicates.
    pub max_blocks: usize,
    /// Maximum MST node levels from root to leaf.
    pub max_mst_depth: usize,
    /// Maximum number of MST record entries.
    pub max_records: usize,
    /// Maximum byte length of one record block.
    pub max_record_bytes: usize,
    /// Maximum record nesting depth.
    pub max_record_depth: usize,
    /// Maximum number of record values, including nested containers.
    pub max_record_nodes: usize,
}

impl CarLimits {
    /// Hard cap for [`CarLimits::max_mst_depth`] and
    /// [`CarLimits::max_record_depth`].
    pub const MAX_DEPTH: usize = 256;

    /// Checks that every limit is usable.
    ///
    /// # Errors
    ///
    /// Returns [`CarError::InvalidLimits`] for a zero limit or a depth above
    /// [`CarLimits::MAX_DEPTH`].
    pub fn validate(&self) -> Result<(), CarError> {
        let populated = self.max_car_bytes > 0
            && self.max_blocks > 0
            && self.max_mst_depth > 0
            && self.max_records > 0
            && self.max_record_bytes > 0
            && self.max_record_depth > 0
            && self.max_record_nodes > 0;
        let bounded =
            self.max_mst_depth <= Self::MAX_DEPTH && self.max_record_depth <= Self::MAX_DEPTH;
        if populated && bounded {
            Ok(())
        } else {
            Err(CarError::InvalidLimits)
        }
    }

    /// Sets [`CarLimits::max_car_bytes`].
    #[must_use]
    pub fn with_max_car_bytes(mut self, value: usize) -> Self {
        self.max_car_bytes = value;
        self
    }

    /// Sets [`CarLimits::max_blocks`].
    #[must_use]
    pub fn with_max_blocks(mut self, value: usize) -> Self {
        self.max_blocks = value;
        self
    }

    /// Sets [`CarLimits::max_mst_depth`].
    #[must_use]
    pub fn with_max_mst_depth(mut self, value: usize) -> Self {
        self.max_mst_depth = value;
        self
    }

    /// Sets [`CarLimits::max_records`].
    #[must_use]
    pub fn with_max_records(mut self, value: usize) -> Self {
        self.max_records = value;
        self
    }

    /// Sets [`CarLimits::max_record_bytes`].
    #[must_use]
    pub fn with_max_record_bytes(mut self, value: usize) -> Self {
        self.max_record_bytes = value;
        self
    }

    /// Sets [`CarLimits::max_record_depth`].
    #[must_use]
    pub fn with_max_record_depth(mut self, value: usize) -> Self {
        self.max_record_depth = value;
        self
    }

    /// Sets [`CarLimits::max_record_nodes`].
    #[must_use]
    pub fn with_max_record_nodes(mut self, value: usize) -> Self {
        self.max_record_nodes = value;
        self
    }
}

impl Default for CarLimits {
    fn default() -> Self {
        Self {
            max_car_bytes: 256 * 1024 * 1024,
            max_blocks: 1_000_000,
            max_mst_depth: 64,
            max_records: 500_000,
            max_record_bytes: 1024 * 1024,
            max_record_depth: 64,
            max_record_nodes: 100_000,
        }
    }
}

/// One record reached from a verified MST.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedRepoRecord<'a> {
    /// Collection NSID segment of the repository path.
    pub collection: String,
    /// Record key segment of the repository path.
    pub rkey: String,
    /// CID the MST entry names for this record.
    pub cid: CidCore,
    /// Exact record block bytes, borrowed from the CAR input.
    pub value: &'a [u8],
}

impl fmt::Debug for VerifiedRepoRecord<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedRepoRecord")
            .field("collection", &self.collection)
            .field("rkey", &self.rkey)
            .field("cid", &self.cid)
            .field("value_len", &self.value.len())
            .finish_non_exhaustive()
    }
}

/// The verified contents of one signed repository commit.
#[derive(Clone, Debug)]
pub struct VerifiedRepoCar<'a> {
    /// Repository DID from the signed commit.
    pub repository_did: String,
    /// Commit revision string.
    pub rev: String,
    /// Previous commit CID text when the commit carried a link.
    pub prev: Option<String>,
    /// MST root CID named by the commit.
    pub mst_root: CidCore,
    /// Records in strict in-order MST key order.
    pub records: Vec<VerifiedRepoRecord<'a>>,
}

/// Errors from repository CAR verification.
///
/// No variant carries secret material.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CarError {
    /// The repository signing key uses a known but unsupported curve.
    #[error("repository signing key curve is not supported")]
    UnsupportedRepoKeyCurve,
    /// The repository signing `did:key` is malformed.
    #[error("invalid repository signing did:key")]
    InvalidDidKey,
    /// The CAR framing, header, or block encoding is malformed.
    #[error("malformed repository CAR")]
    MalformedCar,
    /// A block's recomputed CID does not match its declared CID.
    #[error("block CID does not match its bytes")]
    CidMismatch,
    /// The commit signature is not a valid low-S P-256 signature.
    #[error("commit signature is not a valid low-S P-256 signature")]
    BadSignature,
    /// The commit DID differs from the expected repository DID.
    #[error("commit DID does not match the expected repository")]
    WrongDid,
    /// The commit version is not 3.
    #[error("commit version is not 3")]
    WrongVersion,
    /// The header does not have exactly one root, or that root is absent.
    #[error("repository CAR must have exactly one present root")]
    MissingRoot,
    /// Verification exceeded a resource limit.
    #[error("repository CAR exceeds a verification limit")]
    ResourceLimit,
    /// Two blocks declare the same CID with different bytes.
    #[error("conflicting bytes for the same block CID")]
    ConflictingBlock,
    /// A block referenced by the commit or MST is absent.
    #[error("referenced block is missing from the CAR")]
    MissingBlock,
    /// A block CID is not a DASL CIDv1 with SHA-256.
    #[error("block CID is not a DASL CIDv1")]
    InvalidCid,
    /// The root block is not a valid v3 commit map.
    #[error("commit block is malformed")]
    MalformedCommit,
    /// An MST node is malformed or violates a pruned-tree invariant.
    #[error("MST node is malformed")]
    MstNode,
    /// Two links reach the same MST node.
    #[error("MST node is referenced more than once")]
    MstDiamond,
    /// An MST link points back to an active ancestor.
    #[error("MST node links back to an active ancestor")]
    MstCycle,
    /// MST keys are not in strict global ascending order.
    #[error("MST keys are not in strict ascending order")]
    MstKeyOrder,
    /// An MST key is not a normalized `collection/rkey` repository path.
    #[error("MST key is not a valid normalized collection/rkey path")]
    MstKeySyntax,
    /// MST prefix compression is not canonical.
    #[error("MST key prefix compression is not canonical")]
    MstPrefix,
    /// An MST key is not on the layer its hash selects.
    #[error("MST key is not on the layer its hash selects")]
    MstLayer,
    /// A record block is not canonical ATProto DRISL.
    #[error("record block is not canonical ATProto DRISL")]
    RecordInvalid,
    /// The supplied limits are unusable.
    #[error("CAR limits are invalid")]
    InvalidLimits,
}

/// Verifies a repository CAR against one expected DID and signing key.
///
/// # Errors
///
/// Returns the first [`CarError`] from framing, CID, commit, signature, MST, or
/// record validation. Every failure is fail-closed.
///
/// # Examples
///
/// ```no_run
/// use keytog_core::car::{CarLimits, RepoVerifyingKey, verify_repo_car};
///
/// # fn example(
/// #     car: &[u8],
/// #     key: &RepoVerifyingKey,
/// # ) -> Result<(), keytog_core::car::CarError> {
/// let verified = verify_repo_car(
///     car,
///     "did:plc:abcdefghijklmnopqrstuvwx",
///     key,
///     &CarLimits::default(),
/// )?;
/// assert!(!verified.rev.is_empty());
/// # Ok(())
/// # }
/// ```
/// An owned repository verification result.
///
/// The borrowed [`VerifiedRepoCar`] ties record bytes to the CAR input. This
/// form copies exact record bytes so an adapter can return a verification
/// result without a self-referential lifetime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedVerifiedRepoCar {
    /// Repository DID from the signed commit.
    pub repository_did: String,
    /// Commit revision string.
    pub rev: String,
    /// Previous commit CID text when the commit carried a link.
    pub prev: Option<String>,
    /// MST root CID named by the commit.
    pub mst_root: CidCore,
    /// Records in strict in-order MST key order.
    pub records: Vec<OwnedVerifiedRepoRecord>,
}

/// One owned record from a verified repository CAR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedVerifiedRepoRecord {
    /// Collection NSID segment of the repository path.
    pub collection: String,
    /// Record key segment of the repository path.
    pub rkey: String,
    /// CID the MST entry names for this record.
    pub cid: CidCore,
    /// Exact record block bytes.
    pub value: Vec<u8>,
}

impl From<VerifiedRepoCar<'_>> for OwnedVerifiedRepoCar {
    fn from(verified: VerifiedRepoCar<'_>) -> Self {
        Self {
            repository_did: verified.repository_did,
            rev: verified.rev,
            prev: verified.prev,
            mst_root: verified.mst_root,
            records: verified
                .records
                .into_iter()
                .map(|record| OwnedVerifiedRepoRecord {
                    collection: record.collection,
                    rkey: record.rkey,
                    cid: record.cid,
                    value: record.value.to_vec(),
                })
                .collect(),
        }
    }
}

/// Verifies one repository CAR commit and its strictly ordered MST.
///
/// Consumes only blocks reachable from the single commit root and checks each
/// exact block CID before following a link.
///
/// # Errors
///
/// Returns [`CarError`] for a malformed CAR, unsupported key curve, bad commit
/// signature, non-canonical MST, missing record block, or exceeded limit.
pub fn verify_repo_car<'a>(
    bytes: &'a [u8],
    repository_did: &str,
    repo_signing_key: &RepoVerifyingKey,
    limits: &CarLimits,
) -> Result<VerifiedRepoCar<'a>, CarError> {
    limits.validate()?;
    let parsed = parse_car(bytes, limits)?;
    let commit_bytes = parsed
        .blocks
        .get(&parsed.root)
        .copied()
        .ok_or(CarError::MissingRoot)?;
    let commit = decode_commit(commit_bytes)?;
    let commit_map = match &commit {
        Ipld::Map(map) => map,
        _ => return Err(CarError::MalformedCommit),
    };

    let signed_did = match commit_map.get("did") {
        Some(Ipld::String(did)) => did,
        _ => return Err(CarError::MalformedCommit),
    };
    if signed_did != repository_did {
        return Err(CarError::WrongDid);
    }

    match commit_map.get("version") {
        Some(Ipld::Integer(3)) => {}
        Some(Ipld::Integer(_)) => return Err(CarError::WrongVersion),
        _ => return Err(CarError::MalformedCommit),
    }

    let rev = match commit_map.get("rev") {
        Some(Ipld::String(rev)) if is_valid_tid(rev) => rev.clone(),
        _ => return Err(CarError::MalformedCommit),
    };

    let prev = match commit_map.get("prev") {
        Some(Ipld::Null) => None,
        Some(Ipld::Link(cid)) => Some(cid.inner().to_string()),
        _ => return Err(CarError::MalformedCommit),
    };

    let mst_root = match commit_map.get("data") {
        Some(Ipld::Link(cid)) if is_dag_cbor_cid(cid.inner()) => *cid.inner(),
        _ => return Err(CarError::MalformedCommit),
    };

    let signature = match commit_map.get("sig") {
        Some(Ipld::Bytes(signature)) if signature.len() == 64 => signature,
        _ => return Err(CarError::MalformedCommit),
    };

    let mut unsigned = commit_map.clone();
    unsigned.remove("sig");
    let signed_bytes = to_vec(&Ipld::Map(unsigned)).map_err(|_| CarError::MalformedCommit)?;
    let public_key = match repo_signing_key {
        RepoVerifyingKey::P256(key) => key.to_sec1_bytes(),
    };
    attest::verify_low_s(&public_key, &signed_bytes, signature)
        .map_err(|_| CarError::BadSignature)?;

    let mut walk = MstWalk {
        blocks: &parsed.blocks,
        limits,
        visited: HashSet::new(),
        active: HashSet::new(),
        last_key: None,
        records: Vec::new(),
    };
    walk.walk(&mst_root, None, true)?;

    Ok(VerifiedRepoCar {
        repository_did: signed_did.clone(),
        rev,
        prev,
        mst_root,
        records: walk.records,
    })
}

struct ParsedCar<'a> {
    root: CidCore,
    blocks: BTreeMap<CidCore, &'a [u8]>,
}

fn parse_car<'a>(bytes: &'a [u8], limits: &CarLimits) -> Result<ParsedCar<'a>, CarError> {
    if bytes.len() > limits.max_car_bytes {
        return Err(CarError::ResourceLimit);
    }
    let (header, consumed) = atproto_dasl::CarHeader::from_bytes(bytes).map_err(|error| {
        if matches!(error, DaslCarError::NoRoots) {
            CarError::MissingRoot
        } else {
            CarError::MalformedCar
        }
    })?;
    let [root] = header.roots.as_slice() else {
        return Err(CarError::MissingRoot);
    };
    if !is_dag_cbor_cid(root.inner()) {
        return Err(CarError::InvalidCid);
    }
    let root = *root.inner();

    let mut blocks = BTreeMap::new();
    let mut offset = consumed;
    let mut count = 0_usize;
    while offset < bytes.len() {
        count += 1;
        if count > limits.max_blocks {
            return Err(CarError::ResourceLimit);
        }
        let (section_len, rest) =
            unsigned_varint::decode::usize(&bytes[offset..]).map_err(|_| CarError::MalformedCar)?;
        let prefix_len = bytes[offset..].len().saturating_sub(rest.len());
        offset = offset
            .checked_add(prefix_len)
            .ok_or(CarError::MalformedCar)?;
        let end = offset
            .checked_add(section_len)
            .ok_or(CarError::MalformedCar)?;
        if section_len == 0 || end > bytes.len() {
            return Err(CarError::MalformedCar);
        }
        let section = &bytes[offset..end];
        let (cid, cid_len) = parse_block_cid(section)?;
        let data = &section[cid_len..];
        let computed = match cid_codec(&cid)? {
            CidCodec::DagCbor => compute_cid(data),
            CidCodec::Raw => compute_raw_cid(data),
        };
        if computed != cid {
            return Err(CarError::CidMismatch);
        }
        if let Some(existing) = blocks.get(&cid) {
            if *existing != data {
                return Err(CarError::ConflictingBlock);
            }
        } else {
            blocks.insert(cid, data);
        }
        offset = end;
    }

    if !blocks.contains_key(&root) {
        return Err(CarError::MissingRoot);
    }
    Ok(ParsedCar { root, blocks })
}

fn parse_block_cid(bytes: &[u8]) -> Result<(CidCore, usize), CarError> {
    let mut cursor = Cursor::new(bytes);
    let cid = CidCore::read_bytes(&mut cursor).map_err(|_| CarError::MalformedCar)?;
    let consumed = usize::try_from(cursor.position()).map_err(|_| CarError::MalformedCar)?;
    if consumed == 0 || consumed > bytes.len() {
        return Err(CarError::MalformedCar);
    }
    if cid.to_bytes() != bytes[..consumed] {
        return Err(CarError::MalformedCar);
    }
    cid_codec(&cid)?;
    Ok((cid, consumed))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CidCodec {
    DagCbor,
    Raw,
}

fn cid_codec(cid: &CidCore) -> Result<CidCodec, CarError> {
    let bytes = cid.to_bytes();
    match bytes.as_slice() {
        [0x01, 0x71, 0x12, 0x20, ..] if bytes.len() == 36 => Ok(CidCodec::DagCbor),
        [0x01, 0x55, 0x12, 0x20, ..] if bytes.len() == 36 => Ok(CidCodec::Raw),
        _ => Err(CarError::InvalidCid),
    }
}

fn is_dag_cbor_cid(cid: &CidCore) -> bool {
    matches!(cid_codec(cid), Ok(CidCodec::DagCbor))
}

fn decode_commit(bytes: &[u8]) -> Result<Ipld, CarError> {
    from_slice_with_config(bytes, decode_config(32, true)).map_err(|error| match error {
        atproto_dasl::DecodeError::MaxDepthExceeded { .. } => CarError::ResourceLimit,
        _ => CarError::MalformedCommit,
    })
}

fn decode_node(bytes: &[u8]) -> Result<Ipld, CarError> {
    from_slice_with_config(bytes, decode_config(16, true)).map_err(|error| match error {
        atproto_dasl::DecodeError::MaxDepthExceeded { .. } => CarError::ResourceLimit,
        _ => CarError::MstNode,
    })
}

fn decode_config(max_depth: usize, no_floats: bool) -> DecodeConfig {
    DecodeConfig {
        max_depth,
        no_floats,
        ..DecodeConfig::default()
    }
}

struct MstWalk<'a, 'b> {
    blocks: &'b BTreeMap<CidCore, &'a [u8]>,
    limits: &'b CarLimits,
    visited: HashSet<CidCore>,
    active: HashSet<CidCore>,
    last_key: Option<Vec<u8>>,
    records: Vec<VerifiedRepoRecord<'a>>,
}

struct MstEntry {
    key: Vec<u8>,
    value: CidCore,
    right: Option<CidCore>,
}

impl<'a, 'b> MstWalk<'a, 'b> {
    fn walk(
        &mut self,
        cid: &CidCore,
        expected_layer: Option<usize>,
        is_root: bool,
    ) -> Result<(), CarError> {
        if !is_dag_cbor_cid(cid) {
            return Err(CarError::MstNode);
        }
        if !self.visited.insert(*cid) {
            return if self.active.contains(cid) {
                Err(CarError::MstCycle)
            } else {
                Err(CarError::MstDiamond)
            };
        }
        self.active.insert(*cid);

        let bytes = self
            .blocks
            .get(cid)
            .copied()
            .ok_or(CarError::MissingBlock)?;
        let node = decode_node(bytes)?;
        let (left, entries) = parse_node(&node)?;

        if entries.is_empty() {
            if is_root {
                // An empty repository is one empty leaf. The root may not be
                // only a pointer to a child, because that would skip a level.
                if left.is_some() {
                    return Err(CarError::MstNode);
                }
            } else if left.is_none() {
                // Empty non-root nodes are retained only as pruned-tree
                // intermediates with a child link.
                return Err(CarError::MstNode);
            }
        }

        let layer = match expected_layer {
            Some(layer) => layer,
            None => entries.first().map_or(0, |entry| entry_layer(&entry.key)),
        };
        if layer >= self.limits.max_mst_depth {
            return Err(CarError::ResourceLimit);
        }

        for entry in &entries {
            if entry_layer(&entry.key) != layer {
                return Err(CarError::MstLayer);
            }
        }

        let child_layer = layer.checked_sub(1);
        if let Some(left) = left {
            let Some(child_layer) = child_layer else {
                return Err(CarError::MstLayer);
            };
            self.walk(&left, Some(child_layer), false)?;
        }

        for entry in &entries {
            if let Some(last) = &self.last_key
                && entry.key <= *last
            {
                return Err(CarError::MstKeyOrder);
            }
            self.last_key = Some(entry.key.clone());
            self.push_record(&entry.key, &entry.value)?;
            if let Some(right) = entry.right {
                let Some(child_layer) = child_layer else {
                    return Err(CarError::MstLayer);
                };
                self.walk(&right, Some(child_layer), false)?;
            }
        }

        self.active.remove(cid);
        Ok(())
    }

    fn push_record(&mut self, key: &[u8], cid: &CidCore) -> Result<(), CarError> {
        if self.records.len() >= self.limits.max_records {
            return Err(CarError::ResourceLimit);
        }
        let (collection, rkey) = split_mst_key(key)?;
        if !is_normalized_nsid(collection) || !is_valid_rkey(rkey) {
            return Err(CarError::MstKeySyntax);
        }
        if !is_dag_cbor_cid(cid) {
            return Err(CarError::RecordInvalid);
        }
        let bytes = self
            .blocks
            .get(cid)
            .copied()
            .ok_or(CarError::MissingBlock)?;
        if bytes.len() > self.limits.max_record_bytes {
            return Err(CarError::ResourceLimit);
        }
        if compute_cid(bytes) != *cid {
            return Err(CarError::CidMismatch);
        }
        validate_record(bytes, self.limits)?;
        self.records.push(VerifiedRepoRecord {
            collection: collection.to_string(),
            rkey: rkey.to_string(),
            cid: *cid,
            value: bytes,
        });
        Ok(())
    }
}

fn parse_node(node: &Ipld) -> Result<(Option<CidCore>, Vec<MstEntry>), CarError> {
    let map = match node {
        Ipld::Map(map) => map,
        _ => return Err(CarError::MstNode),
    };
    if map.keys().any(|key| key != "l" && key != "e") {
        return Err(CarError::MstNode);
    }
    let mut left = None;
    let mut list = None;
    for (key, value) in map {
        match key.as_str() {
            "l" => left = parse_optional_link(value)?,
            "e" => match value {
                Ipld::List(items) => list = Some(items),
                _ => return Err(CarError::MstNode),
            },
            _ => return Err(CarError::MstNode),
        }
    }
    let list = list.ok_or(CarError::MstNode)?;

    let mut entries = Vec::with_capacity(list.len());
    let mut previous_key: Vec<u8> = Vec::new();
    for (index, item) in list.iter().enumerate() {
        let entry = match item {
            Ipld::Map(entry) => entry,
            _ => return Err(CarError::MstNode),
        };
        if entry
            .keys()
            .any(|key| !matches!(key.as_str(), "p" | "k" | "v" | "t"))
        {
            return Err(CarError::MstNode);
        }
        let prefix = match entry.get("p") {
            Some(Ipld::Integer(prefix)) if *prefix >= 0 => {
                usize::try_from(*prefix).map_err(|_| CarError::MstNode)?
            }
            _ => return Err(CarError::MstNode),
        };
        let suffix = match entry.get("k") {
            Some(Ipld::Bytes(bytes)) => bytes,
            _ => return Err(CarError::MstNode),
        };
        let value = match entry.get("v") {
            Some(Ipld::Link(cid)) => *cid.inner(),
            _ => return Err(CarError::MstNode),
        };
        let right = match entry.get("t") {
            None => None,
            Some(value) => parse_optional_link(value)?,
        };

        if index == 0 {
            if prefix != 0 {
                return Err(CarError::MstPrefix);
            }
        } else if prefix > previous_key.len() {
            return Err(CarError::MstPrefix);
        }
        let mut key = Vec::with_capacity(prefix + suffix.len());
        key.extend_from_slice(&previous_key[..prefix]);
        key.extend_from_slice(suffix);
        if index > 0 && common_prefix_len(&previous_key, &key) != prefix {
            return Err(CarError::MstPrefix);
        }
        if !is_valid_mst_key(&key) {
            return Err(CarError::MstKeySyntax);
        }
        previous_key.clone_from(&key);
        entries.push(MstEntry { key, value, right });
    }
    Ok((left, entries))
}

fn parse_optional_link(value: &Ipld) -> Result<Option<CidCore>, CarError> {
    match value {
        Ipld::Null => Ok(None),
        Ipld::Link(cid) if is_dag_cbor_cid(cid.inner()) => Ok(Some(*cid.inner())),
        _ => Err(CarError::MstNode),
    }
}

fn entry_layer(key: &[u8]) -> usize {
    let cid = compute_cid(key);
    leading_zero_pairs(cid.hash().digest())
}

fn leading_zero_pairs(digest: &[u8]) -> usize {
    let mut layer = 0;
    for byte in digest {
        if byte & 0b1100_0000 == 0 {
            layer += 1;
        }
        if byte & 0b1111_0000 == 0 {
            layer += 1;
        }
        if byte & 0b1111_1100 == 0 {
            layer += 1;
        }
        if *byte == 0 {
            layer += 1;
        } else {
            break;
        }
    }
    layer
}

fn common_prefix_len(left: &[u8], right: &[u8]) -> usize {
    left.iter()
        .zip(right)
        .take_while(|(left, right)| left == right)
        .count()
}

fn split_mst_key(key: &[u8]) -> Result<(&str, &str), CarError> {
    let text = std::str::from_utf8(key).map_err(|_| CarError::MstKeySyntax)?;
    let (collection, rkey) = text.split_once('/').ok_or(CarError::MstKeySyntax)?;
    if collection.is_empty() || rkey.is_empty() || rkey.contains('/') {
        return Err(CarError::MstKeySyntax);
    }
    Ok((collection, rkey))
}

fn is_valid_mst_key(key: &[u8]) -> bool {
    const MAX_KEY_LEN: usize = 1024;

    if key.is_empty() || key.len() > MAX_KEY_LEN {
        return false;
    }
    if !key.iter().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'~' | b'-' | b':' | b'.' | b'/')
    }) {
        return false;
    }
    let mut parts = key.split(|byte| *byte == b'/');
    let (Some(collection), Some(rkey), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    !collection.is_empty() && !rkey.is_empty()
}

fn is_normalized_nsid(nsid: &str) -> bool {
    const MAX_NSID_LEN: usize = 317;
    const MAX_SEGMENT_LEN: usize = 63;

    if nsid.is_empty() || nsid.len() > MAX_NSID_LEN {
        return false;
    }
    if !nsid
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
    {
        return false;
    }
    let segments: Vec<&str> = nsid.split('.').collect();
    if segments.len() < 3 {
        return false;
    }
    if segments
        .iter()
        .any(|segment| segment.is_empty() || segment.len() > MAX_SEGMENT_LEN)
    {
        return false;
    }
    if segments
        .iter()
        .any(|segment| segment.starts_with('-') || segment.ends_with('-'))
    {
        return false;
    }
    let Some(first) = segments.first() else {
        return false;
    };
    if !first
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphabetic)
    {
        return false;
    }

    let authority_len = segments.len().saturating_sub(1);
    for segment in &segments[..authority_len] {
        if !segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return false;
        }
        if segment.bytes().any(|byte| byte.is_ascii_uppercase()) {
            return false;
        }
    }

    let Some(name) = segments.last() else {
        return false;
    };
    if !name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
        return false;
    }
    name.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

fn is_valid_rkey(rkey: &str) -> bool {
    const MAX_RKEY_LEN: usize = 512;

    !rkey.is_empty()
        && rkey.len() <= MAX_RKEY_LEN
        && rkey != "."
        && rkey != ".."
        && rkey.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'~' | b':' | b'-')
        })
}

fn validate_record(bytes: &[u8], limits: &CarLimits) -> Result<(), CarError> {
    let value: Ipld = from_slice_with_config(bytes, decode_config(limits.max_record_depth, true))
        .map_err(|error| match error {
        atproto_dasl::DecodeError::MaxDepthExceeded { .. } => CarError::ResourceLimit,
        _ => CarError::RecordInvalid,
    })?;
    if !matches!(value, Ipld::Map(_)) {
        return Err(CarError::RecordInvalid);
    }

    const MAX_SAFE_INTEGER: i128 = (1_i128 << 53) - 1;
    let mut stack = vec![(&value, 1_usize)];
    let mut nodes = 0_usize;
    while let Some((node, depth)) = stack.pop() {
        if depth > limits.max_record_depth {
            return Err(CarError::ResourceLimit);
        }
        nodes += 1;
        if nodes > limits.max_record_nodes {
            return Err(CarError::ResourceLimit);
        }
        match node {
            Ipld::Null | Ipld::Bool(_) | Ipld::String(_) | Ipld::Bytes(_) => {}
            Ipld::Integer(number) => {
                if number.abs() > MAX_SAFE_INTEGER {
                    return Err(CarError::RecordInvalid);
                }
            }
            Ipld::Float(_) => return Err(CarError::RecordInvalid),
            Ipld::Link(cid) => {
                if !is_blessed_link(cid) {
                    return Err(CarError::RecordInvalid);
                }
            }
            Ipld::List(items) => {
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            Ipld::Map(map) => {
                for item in map.values() {
                    stack.push((item, depth + 1));
                }
            }
        }
    }
    Ok(())
}

fn is_blessed_link(cid: &CidCore) -> bool {
    let bytes = cid.to_bytes();
    bytes.len() == 36
        && bytes[0] == 0x01
        && matches!(bytes[1], 0x71 | 0x55)
        && bytes[2] == 0x12
        && bytes[3] == 0x20
}
