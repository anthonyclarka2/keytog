//! Integration tests for verified repository CAR commits and MST traversal.
//!
//! Every fixture is built locally with a fixed P-256 key. The canonical tree has
//! a layer-1 root with a left and a right layer-0 subtree; malformed fixtures
//! change exactly one rule.

use std::collections::BTreeMap;

use atproto_dasl::cid::compute_cid;
use atproto_dasl::{Cid, CidCore, Ipld};
use keytog_core::car::{CarError, CarLimits, RepoVerifyingKey, VerifiedRepoCar, verify_repo_car};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey, signature::Signer};
use unsigned_varint::encode;

const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const OTHER_DID: &str = "did:plc:zyxwvutsrqponmlkjihgfedc";
const REV: &str = "3lws4nqc22222";

fn signing_key() -> SigningKey {
    SigningKey::from_slice(&[7_u8; 32]).expect("fixed P-256 scalar")
}

fn verifying_key() -> VerifyingKey {
    *signing_key().verifying_key()
}

fn repo_key() -> RepoVerifyingKey {
    RepoVerifyingKey::P256(verifying_key())
}

fn sign(message: &[u8], key: &SigningKey) -> [u8; 64] {
    let signature: Signature = key.sign(message);
    signature
        .normalize_s()
        .to_bytes()
        .as_slice()
        .try_into()
        .expect("64-byte signature")
}

fn high_s(signature: &[u8; 64]) -> [u8; 64] {
    let low = Signature::from_slice(signature).expect("signature");
    let high = Signature::from_scalars(low.r(), -low.s()).expect("high-S signature");
    high.to_bytes()
        .as_slice()
        .try_into()
        .expect("64-byte signature")
}

fn verify<'a>(bytes: &'a [u8], limits: &CarLimits) -> Result<VerifiedRepoCar<'a>, CarError> {
    verify_repo_car(bytes, DID, &repo_key(), limits)
}

fn expect_error(bytes: &[u8], limits: &CarLimits) -> CarError {
    match verify(bytes, limits) {
        Ok(_) => panic!("repository CAR was accepted"),
        Err(error) => error,
    }
}

// Fixture graph --------------------------------------------------------------

struct Graph {
    root: CidCore,
    blocks: Vec<(CidCore, Vec<u8>)>,
    records: Vec<(String, Vec<u8>)>,
}

fn common_prefix_len(left: &[u8], right: &[u8]) -> usize {
    left.iter()
        .zip(right)
        .take_while(|(left, right)| left == right)
        .count()
}

fn layer_of(key: &str) -> usize {
    let digest = compute_cid(key.as_bytes());
    let mut layer = 0;
    for byte in digest.hash().digest() {
        for shift in [6, 4, 2, 0] {
            if (byte >> shift) & 0b11 != 0 {
                return layer;
            }
            layer += 1;
        }
    }
    layer
}

/// Finds two layer-0 keys, one layer-1 key between them, and three more layer-0
/// keys above it. The layer-1 key is the root entry; the lower and higher keys
/// form the left and right subtrees.
fn fixture_keys() -> (Vec<String>, usize) {
    let mut candidates = Vec::new();
    for index in 0..2000 {
        let key = format!("com.example.records/{index:04}");
        candidates.push(key);
    }

    for (position, key) in candidates.iter().enumerate() {
        if layer_of(key) != 1 {
            continue;
        }
        let lower: Vec<&String> = candidates[..position]
            .iter()
            .filter(|candidate| layer_of(candidate) == 0)
            .take(2)
            .collect();
        let higher: Vec<&String> = candidates[position + 1..]
            .iter()
            .filter(|candidate| layer_of(candidate) == 0)
            .take(3)
            .collect();
        if lower.len() == 2 && higher.len() == 3 {
            let mut keys: Vec<String> = lower.into_iter().cloned().collect();
            keys.push(key.clone());
            keys.extend(higher.into_iter().cloned());
            return (keys, 2);
        }
    }
    panic!("no suitable layer-1 fixture key");
}

fn record_bytes(collection: &str, rkey: &str) -> Vec<u8> {
    let value = serde_json::json!({
        "$type": collection,
        "rkey": rkey,
        "payload": { "kind": "test", "seq": 1 },
    });
    keytog_core::datamodel::drisl_bytes(&value).expect("record encodes")
}

struct NodeEntry {
    p: usize,
    k: Vec<u8>,
    v: CidCore,
    t: Option<CidCore>,
}

fn node_bytes(left: Option<CidCore>, entries: &[NodeEntry]) -> Vec<u8> {
    let mut list = Vec::with_capacity(entries.len());
    for entry in entries {
        let mut map = BTreeMap::new();
        map.insert("p".to_string(), Ipld::Integer(entry.p as i128));
        map.insert("k".to_string(), Ipld::Bytes(entry.k.clone()));
        map.insert("v".to_string(), Ipld::Link(Cid::new(entry.v)));
        map.insert(
            "t".to_string(),
            entry.t.map_or(Ipld::Null, |cid| Ipld::Link(Cid::new(cid))),
        );
        list.push(Ipld::Map(map));
    }
    let mut map = BTreeMap::new();
    map.insert(
        "l".to_string(),
        left.map_or(Ipld::Null, |cid| Ipld::Link(Cid::new(cid))),
    );
    map.insert("e".to_string(), Ipld::List(list));
    atproto_dasl::to_vec(&Ipld::Map(map)).expect("node encodes")
}

fn canonical_node(
    left: Option<CidCore>,
    entries: &[(String, CidCore, Option<CidCore>)],
) -> Vec<u8> {
    let mut previous = Vec::new();
    let raw: Vec<NodeEntry> = entries
        .iter()
        .enumerate()
        .map(|(index, (key, value, right))| {
            let key_bytes = key.as_bytes();
            let prefix = if index == 0 {
                0
            } else {
                common_prefix_len(&previous, key_bytes)
            };
            let suffix = key_bytes[prefix..].to_vec();
            previous = key_bytes.to_vec();
            NodeEntry {
                p: prefix,
                k: suffix,
                v: *value,
                t: *right,
            }
        })
        .collect();
    node_bytes(left, &raw)
}

fn add_block(blocks: &mut Vec<(CidCore, Vec<u8>)>, bytes: Vec<u8>) -> CidCore {
    let cid = compute_cid(&bytes);
    blocks.push((cid, bytes));
    cid
}

/// Builds a layer-2 root whose left subtree is a layer-1 node with no
/// entries, pointing at a layer-0 child. This is the valid pruned-tree shape
/// which must not be confused with an empty leaf.
fn empty_intermediate_graph() -> Graph {
    let candidates: Vec<String> = (0..4000)
        .map(|index| format!("com.example.records/{index:04}"))
        .collect();
    let child_key = candidates
        .iter()
        .find(|key| layer_of(key) == 0)
        .expect("layer-0 child")
        .clone();
    let root_key = candidates
        .iter()
        .find(|key| key.as_str() > child_key.as_str() && layer_of(key) == 2)
        .expect("layer-2 root")
        .clone();
    let child_bytes = record_bytes(
        "com.example.records",
        child_key.split_once('/').expect("key").1,
    );
    let root_bytes = record_bytes(
        "com.example.records",
        root_key.split_once('/').expect("key").1,
    );
    let child_value = compute_cid(&child_bytes);
    let root_value = compute_cid(&root_bytes);

    let mut blocks = vec![
        (child_value, child_bytes.clone()),
        (root_value, root_bytes.clone()),
    ];
    let child = add_block(
        &mut blocks,
        canonical_node(None, &[(child_key.clone(), child_value, None)]),
    );
    let empty = add_block(&mut blocks, node_bytes(Some(child), &[]));
    let root = add_block(
        &mut blocks,
        canonical_node(Some(empty), &[(root_key.clone(), root_value, None)]),
    );
    Graph {
        root,
        blocks,
        records: vec![(child_key, child_bytes), (root_key, root_bytes)],
    }
}

fn standard_graph() -> Graph {
    let (keys, root_index) = fixture_keys();
    let mut blocks = Vec::new();
    let mut records = Vec::new();
    let mut entries = Vec::new();
    for key in &keys {
        let (collection, rkey) = key.split_once('/').expect("collection/rkey");
        let bytes = record_bytes(collection, rkey);
        let cid = compute_cid(&bytes);
        blocks.push((cid, bytes.clone()));
        records.push((key.clone(), bytes));
        entries.push((key.clone(), cid, None));
    }

    let left_bytes = canonical_node(None, &entries[..root_index]);
    let left = add_block(&mut blocks, left_bytes);
    let right_bytes = canonical_node(None, &entries[root_index + 1..]);
    let right = add_block(&mut blocks, right_bytes);
    let root_entry = vec![(
        entries[root_index].0.clone(),
        entries[root_index].1,
        Some(right),
    )];
    let root_bytes = canonical_node(Some(left), &root_entry);
    let root = add_block(&mut blocks, root_bytes);

    Graph {
        root,
        blocks,
        records,
    }
}

// Commit and CAR builders ----------------------------------------------------

#[derive(Clone, Copy)]
enum Prev {
    Null,
    Absent,
    Link(CidCore),
}

fn commit_map(
    did: &str,
    version: i128,
    rev: &str,
    prev: Prev,
    data: CidCore,
) -> BTreeMap<String, Ipld> {
    let mut map = BTreeMap::new();
    map.insert("did".to_string(), Ipld::String(did.to_string()));
    map.insert("version".to_string(), Ipld::Integer(version));
    map.insert("rev".to_string(), Ipld::String(rev.to_string()));
    match prev {
        Prev::Null => {
            map.insert("prev".to_string(), Ipld::Null);
        }
        Prev::Absent => {}
        Prev::Link(cid) => {
            map.insert("prev".to_string(), Ipld::Link(Cid::new(cid)));
        }
    }
    map.insert("data".to_string(), Ipld::Link(Cid::new(data)));
    map
}

fn unsigned_commit_bytes(
    did: &str,
    version: i128,
    rev: &str,
    prev: Prev,
    data: CidCore,
) -> Vec<u8> {
    atproto_dasl::to_vec(&Ipld::Map(commit_map(did, version, rev, prev, data)))
        .expect("commit encodes")
}

fn build_commit(
    did: &str,
    version: i128,
    rev: &str,
    prev: Prev,
    data: CidCore,
    signature: Option<[u8; 64]>,
) -> (CidCore, Vec<u8>) {
    let mut map = commit_map(did, version, rev, prev, data);
    let unsigned = atproto_dasl::to_vec(&Ipld::Map(map.clone())).expect("unsigned commit encodes");
    let signature = signature.unwrap_or_else(|| sign(&unsigned, &signing_key()));
    map.insert("sig".to_string(), Ipld::Bytes(signature.to_vec()));
    let bytes = atproto_dasl::to_vec(&Ipld::Map(map)).expect("signed commit encodes");
    let cid = compute_cid(&bytes);
    (cid, bytes)
}

fn append_block(bytes: &mut Vec<u8>, cid: &CidCore, data: &[u8]) {
    let section_len = cid.to_bytes().len() + data.len();
    let mut buffer = encode::u64_buffer();
    let prefix = encode::u64(
        u64::try_from(section_len).expect("section fits"),
        &mut buffer,
    );
    bytes.extend_from_slice(prefix);
    bytes.extend_from_slice(&cid.to_bytes());
    bytes.extend_from_slice(data);
}

fn write_car(root: CidCore, blocks: &[(CidCore, Vec<u8>)]) -> Vec<u8> {
    let header = atproto_dasl::CarHeader::with_root(Cid::new(root));
    let mut bytes = header.to_bytes().expect("CAR header");
    for (cid, data) in blocks {
        append_block(&mut bytes, cid, data);
    }
    bytes
}

#[allow(clippy::too_many_arguments)]
fn car_from_blocks(
    header_root: Option<CidCore>,
    blocks: Vec<(CidCore, Vec<u8>)>,
    data_root: CidCore,
    did: &str,
    version: i128,
    prev: Prev,
    signature: Option<[u8; 64]>,
) -> Vec<u8> {
    let (commit_cid, commit_bytes) = build_commit(did, version, REV, prev, data_root, signature);
    let mut all = blocks;
    all.push((commit_cid, commit_bytes));
    write_car(header_root.unwrap_or(commit_cid), &all)
}

fn standard_car(graph: &Graph) -> Vec<u8> {
    car_from_blocks(
        None,
        graph.blocks.clone(),
        graph.root,
        DID,
        3,
        Prev::Null,
        None,
    )
}

// DID key helpers ------------------------------------------------------------

fn did_key(codec: u16, key: &[u8]) -> String {
    let mut buffer = encode::u16_buffer();
    let codec_bytes = encode::u16(codec, &mut buffer);
    let mut bytes = codec_bytes.to_vec();
    bytes.extend_from_slice(key);
    format!(
        "did:key:{}",
        multibase::encode(multibase::Base::Base58Btc, bytes)
    )
}

// Acceptance ----------------------------------------------------------------

#[test]
fn accepts_signed_repo_with_prev_null_and_duplicate_blocks() {
    let graph = standard_graph();
    let mut blocks = graph.blocks.clone();
    blocks.reverse();
    blocks.push(graph.blocks[0].clone());
    let car = car_from_blocks(None, blocks, graph.root, DID, 3, Prev::Null, None);

    let verified = verify(&car, &CarLimits::default()).expect("verified repository");
    assert_eq!(verified.repository_did, DID);
    assert_eq!(verified.rev, REV);
    assert_eq!(verified.prev, None);
    assert_eq!(verified.mst_root, graph.root);
    assert_eq!(verified.records.len(), graph.records.len());

    for (record, (key, bytes)) in verified.records.iter().zip(&graph.records) {
        let (collection, rkey) = key.split_once('/').expect("collection/rkey");
        assert_eq!(record.collection, collection);
        assert_eq!(record.rkey, rkey);
        assert_eq!(record.cid, compute_cid(bytes));
        assert_eq!(record.value, bytes.as_slice());
    }
}

#[test]
fn accepts_valid_empty_intermediate_mst_node() {
    let graph = empty_intermediate_graph();
    let car = standard_car(&graph);
    let verified = verify(&car, &CarLimits::default()).expect("empty intermediate node");
    assert_eq!(verified.mst_root, graph.root);
    assert_eq!(verified.records.len(), 2);
    for (record, (key, bytes)) in verified.records.iter().zip(&graph.records) {
        let (collection, rkey) = key.split_once('/').expect("key");
        assert_eq!(record.collection, collection);
        assert_eq!(record.rkey, rkey);
        assert_eq!(record.cid, compute_cid(bytes));
        assert_eq!(record.value, bytes.as_slice());
    }
    let (header, _) = atproto_dasl::CarHeader::from_bytes(&car).expect("CAR header");
    assert_eq!(header.roots.len(), 1);
    // Fixed P-256 test key (seed 7) and deterministic hand-encoded commit.
    assert_eq!(
        header.roots[0].to_string(),
        "bafyreidu2fppmwjkafe6b5wmi6g4c5hgtiw4bdodvtokri2zamip4fsaau"
    );
}

#[test]
fn accepts_empty_root_leaf() {
    let mut blocks = Vec::new();
    let root = add_block(&mut blocks, node_bytes(None, &[]));
    let car = car_from_blocks(None, blocks, root, DID, 3, Prev::Null, None);
    let verified = verify(&car, &CarLimits::default()).expect("empty root leaf");
    assert!(verified.records.is_empty());
    assert_eq!(verified.mst_root, root);
}

#[test]
fn rejects_level_inconsistent_empty_intermediate_node() {
    let graph = empty_intermediate_graph();
    let wrong_child_key = fixture_keys().0[2].clone();
    let wrong_child_bytes = record_bytes(
        "com.example.records",
        wrong_child_key.split_once('/').expect("key").1,
    );
    let (root_key, root_bytes) = &graph.records[1];
    let root_value = compute_cid(root_bytes);
    let mut blocks = vec![(root_value, root_bytes.clone())];
    let wrong_child_value = compute_cid(&wrong_child_bytes);
    blocks.push((wrong_child_value, wrong_child_bytes));
    let wrong_child = add_block(
        &mut blocks,
        canonical_node(None, &[(wrong_child_key, wrong_child_value, None)]),
    );
    let empty = add_block(&mut blocks, node_bytes(Some(wrong_child), &[]));
    let root = add_block(
        &mut blocks,
        canonical_node(Some(empty), &[(root_key.clone(), root_value, None)]),
    );
    let car = car_from_blocks(None, blocks, root, DID, 3, Prev::Null, None);
    assert!(matches!(
        expect_error(&car, &CarLimits::default()),
        CarError::MstLayer
    ));
}

#[test]
fn rejects_absent_prev() {
    let graph = standard_graph();
    let car = car_from_blocks(
        None,
        graph.blocks.clone(),
        graph.root,
        DID,
        3,
        Prev::Absent,
        None,
    );
    assert!(matches!(
        verify(&car, &CarLimits::default()),
        Err(CarError::MalformedCommit)
    ));
}

#[test]
fn rejects_non_tid_rev() {
    let graph = standard_graph();
    let (commit_cid, commit_bytes) =
        build_commit(DID, 3, "not-a-tid", Prev::Null, graph.root, None);
    let mut blocks = graph.blocks;
    blocks.push((commit_cid, commit_bytes));
    let car = write_car(commit_cid, &blocks);

    assert!(matches!(
        verify(&car, &CarLimits::default()),
        Err(CarError::MalformedCommit)
    ));
}

#[test]
fn accepts_cid_prev() {
    let graph = standard_graph();
    let car = car_from_blocks(
        None,
        graph.blocks.clone(),
        graph.root,
        DID,
        3,
        Prev::Link(graph.root),
        None,
    );
    let verified = verify(&car, &CarLimits::default()).expect("verified repository");
    assert_eq!(
        verified.prev.as_deref(),
        Some(graph.root.to_string().as_str())
    );
}

#[test]
fn prev_null_and_absent_produce_different_signed_bytes() {
    let graph = standard_graph();
    let null = unsigned_commit_bytes(DID, 3, REV, Prev::Null, graph.root);
    let absent = unsigned_commit_bytes(DID, 3, REV, Prev::Absent, graph.root);
    assert_ne!(null, absent);

    // A signature made over the absent form must not verify the null form.
    let signature = sign(&absent, &signing_key());
    let car = car_from_blocks(
        None,
        graph.blocks.clone(),
        graph.root,
        DID,
        3,
        Prev::Null,
        Some(signature),
    );
    assert!(matches!(
        expect_error(&car, &CarLimits::default()),
        CarError::BadSignature
    ));
}

// Commit rejections ----------------------------------------------------------

#[test]
fn rejects_flipped_payload_byte() {
    let graph = standard_graph();
    let mut blocks = graph.blocks.clone();
    blocks[0].1[20] ^= 0x01;
    let car = car_from_blocks(None, blocks, graph.root, DID, 3, Prev::Null, None);
    assert!(matches!(
        expect_error(&car, &CarLimits::default()),
        CarError::CidMismatch
    ));
}

#[test]
fn rejects_swapped_record_blocks() {
    let graph = standard_graph();
    let mut blocks = graph.blocks.clone();
    let first = blocks[0].1.clone();
    blocks[0].1 = blocks[1].1.clone();
    blocks[1].1 = first;
    let car = car_from_blocks(None, blocks, graph.root, DID, 3, Prev::Null, None);
    assert!(matches!(
        expect_error(&car, &CarLimits::default()),
        CarError::CidMismatch
    ));
}

#[test]
fn rejects_forged_signature() {
    let graph = standard_graph();
    let unsigned = unsigned_commit_bytes(DID, 3, REV, Prev::Null, graph.root);
    let other = SigningKey::from_slice(&[9_u8; 32]).expect("other key");
    let car = car_from_blocks(
        None,
        graph.blocks.clone(),
        graph.root,
        DID,
        3,
        Prev::Null,
        Some(sign(&unsigned, &other)),
    );
    assert!(matches!(
        expect_error(&car, &CarLimits::default()),
        CarError::BadSignature
    ));
}

#[test]
fn rejects_high_s_signature() {
    let graph = standard_graph();
    let unsigned = unsigned_commit_bytes(DID, 3, REV, Prev::Null, graph.root);
    let car = car_from_blocks(
        None,
        graph.blocks.clone(),
        graph.root,
        DID,
        3,
        Prev::Null,
        Some(high_s(&sign(&unsigned, &signing_key()))),
    );
    assert!(matches!(
        expect_error(&car, &CarLimits::default()),
        CarError::BadSignature
    ));
}

#[test]
fn rejects_wrong_did() {
    let graph = standard_graph();
    let car = car_from_blocks(
        None,
        graph.blocks.clone(),
        graph.root,
        OTHER_DID,
        3,
        Prev::Null,
        None,
    );
    assert!(matches!(
        expect_error(&car, &CarLimits::default()),
        CarError::WrongDid
    ));
}

#[test]
fn rejects_version_two() {
    let graph = standard_graph();
    let car = car_from_blocks(
        None,
        graph.blocks.clone(),
        graph.root,
        DID,
        2,
        Prev::Null,
        None,
    );
    assert!(matches!(
        expect_error(&car, &CarLimits::default()),
        CarError::WrongVersion
    ));
}

#[test]
fn rejects_missing_mst_root() {
    let graph = standard_graph();
    let absent = compute_cid(b"not a node");
    let car = car_from_blocks(None, graph.blocks, absent, DID, 3, Prev::Null, None);
    assert!(matches!(
        expect_error(&car, &CarLimits::default()),
        CarError::MissingBlock
    ));
}

#[test]
fn rejects_mst_root_that_is_not_a_node() {
    let graph = standard_graph();
    let record_cid = compute_cid(&graph.records[0].1);
    let car = car_from_blocks(None, graph.blocks, record_cid, DID, 3, Prev::Null, None);
    assert!(matches!(
        expect_error(&car, &CarLimits::default()),
        CarError::MstNode
    ));
}

#[test]
fn rejects_header_root_that_is_not_a_commit() {
    let graph = standard_graph();
    let record_cid = compute_cid(&graph.records[0].1);
    let car = car_from_blocks(
        Some(record_cid),
        graph.blocks.clone(),
        graph.root,
        DID,
        3,
        Prev::Null,
        None,
    );
    assert!(matches!(
        expect_error(&car, &CarLimits::default()),
        CarError::MalformedCommit
    ));
}

// MST structure rejections ---------------------------------------------------

#[test]
fn rejects_out_of_order_keys() {
    let graph = standard_graph();
    let (first_key, first_bytes) = &graph.records[0];
    let (second_key, second_bytes) = &graph.records[1];
    let first_cid = compute_cid(first_bytes);
    let second_cid = compute_cid(second_bytes);
    let node = canonical_node(
        None,
        &[
            (second_key.clone(), second_cid, None),
            (first_key.clone(), first_cid, None),
        ],
    );
    let mut blocks = vec![
        (first_cid, first_bytes.clone()),
        (second_cid, second_bytes.clone()),
    ];
    let root = add_block(&mut blocks, node);
    let car = car_from_blocks(None, blocks, root, DID, 3, Prev::Null, None);
    assert!(matches!(
        expect_error(&car, &CarLimits::default()),
        CarError::MstKeyOrder
    ));
}

#[test]
fn rejects_nonzero_first_prefix() {
    let graph = standard_graph();
    let (key, bytes) = &graph.records[0];
    let value = compute_cid(bytes);
    let node = node_bytes(
        None,
        &[NodeEntry {
            p: 1,
            k: key.as_bytes().to_vec(),
            v: value,
            t: None,
        }],
    );
    let mut blocks = vec![(value, bytes.clone())];
    let root = add_block(&mut blocks, node);
    let car = car_from_blocks(None, blocks, root, DID, 3, Prev::Null, None);
    assert!(matches!(
        expect_error(&car, &CarLimits::default()),
        CarError::MstPrefix
    ));
}

#[test]
fn rejects_over_and_under_compressed_prefixes() {
    let graph = standard_graph();
    let (first_key, first_bytes) = &graph.records[0];
    let (second_key, second_bytes) = &graph.records[1];
    let first = first_key.as_bytes();
    let second = second_key.as_bytes();
    let common = common_prefix_len(first, second);
    assert!(common >= 2, "fixture keys must share a prefix");

    let first_cid = compute_cid(first_bytes);
    let second_cid = compute_cid(second_bytes);

    let over = vec![
        NodeEntry {
            p: 0,
            k: first.to_vec(),
            v: first_cid,
            t: None,
        },
        NodeEntry {
            p: first.len() + 1,
            k: Vec::new(),
            v: second_cid,
            t: None,
        },
    ];
    let under = vec![
        NodeEntry {
            p: 0,
            k: first.to_vec(),
            v: first_cid,
            t: None,
        },
        NodeEntry {
            p: common - 1,
            k: second[common - 1..].to_vec(),
            v: second_cid,
            t: None,
        },
    ];

    for entries in [over, under] {
        let mut blocks = vec![
            (first_cid, first_bytes.clone()),
            (second_cid, second_bytes.clone()),
        ];
        let root = add_block(&mut blocks, node_bytes(None, &entries));
        let car = car_from_blocks(None, blocks, root, DID, 3, Prev::Null, None);
        assert!(matches!(
            expect_error(&car, &CarLimits::default()),
            CarError::MstPrefix
        ));
    }
}

#[test]
fn rejects_diamond_node_reuse() {
    let graph = standard_graph();
    let (child_key, child_bytes) = &graph.records[0];
    let (root_key, root_bytes) = &graph.records[2];
    let child_value = compute_cid(child_bytes);
    let root_value = compute_cid(root_bytes);

    let mut blocks = vec![
        (child_value, child_bytes.clone()),
        (root_value, root_bytes.clone()),
    ];
    let child = add_block(
        &mut blocks,
        canonical_node(None, &[(child_key.clone(), child_value, None)]),
    );
    let root = add_block(
        &mut blocks,
        canonical_node(Some(child), &[(root_key.clone(), root_value, Some(child))]),
    );
    let car = car_from_blocks(None, blocks, root, DID, 3, Prev::Null, None);
    assert!(matches!(
        expect_error(&car, &CarLimits::default()),
        CarError::MstDiamond
    ));
}

#[test]
fn rejects_empty_non_root_node() {
    let graph = standard_graph();
    let (root_key, root_bytes) = &graph.records[2];
    let root_value = compute_cid(root_bytes);

    let mut blocks = vec![(root_value, root_bytes.clone())];
    let empty = add_block(&mut blocks, node_bytes(None, &[]));
    let root = add_block(
        &mut blocks,
        canonical_node(Some(empty), &[(root_key.clone(), root_value, None)]),
    );
    let car = car_from_blocks(None, blocks, root, DID, 3, Prev::Null, None);
    assert!(matches!(
        expect_error(&car, &CarLimits::default()),
        CarError::MstNode
    ));
}

#[test]
fn rejects_root_that_is_only_a_left_subtree() {
    let graph = standard_graph();
    let (child_key, child_bytes) = &graph.records[0];
    let child_value = compute_cid(child_bytes);

    let mut blocks = vec![(child_value, child_bytes.clone())];
    let child = add_block(
        &mut blocks,
        canonical_node(None, &[(child_key.clone(), child_value, None)]),
    );
    let root = add_block(&mut blocks, node_bytes(Some(child), &[]));
    let car = car_from_blocks(None, blocks, root, DID, 3, Prev::Null, None);
    assert!(matches!(
        expect_error(&car, &CarLimits::default()),
        CarError::MstNode
    ));
}

#[test]
fn rejects_key_on_the_wrong_layer() {
    let graph = standard_graph();
    let (low_key, low_bytes) = &graph.records[0];
    let (high_key, high_bytes) = &graph.records[2];
    let low_value = compute_cid(low_bytes);
    let high_value = compute_cid(high_bytes);

    let mut blocks = vec![
        (low_value, low_bytes.clone()),
        (high_value, high_bytes.clone()),
    ];
    let root = add_block(
        &mut blocks,
        canonical_node(
            None,
            &[
                (low_key.clone(), low_value, None),
                (high_key.clone(), high_value, None),
            ],
        ),
    );
    assert_eq!(layer_of(low_key), 0);
    assert_eq!(layer_of(high_key), 1);
    let car = car_from_blocks(None, blocks, root, DID, 3, Prev::Null, None);
    assert!(matches!(
        expect_error(&car, &CarLimits::default()),
        CarError::MstLayer
    ));
}

#[test]
fn rejects_unnormalized_or_malformed_keys() {
    let graph = standard_graph();
    let (_, bytes) = &graph.records[0];
    let value = compute_cid(bytes);

    let cases = [
        "COM.example.records/0000",
        "com.example.records",
        "com.example.records/",
        "com.example.records/0000/extra",
        "com..records/0000",
        "com.example.records/bad key",
    ];
    for key in cases {
        let mut blocks = vec![(value, bytes.clone())];
        let root = add_block(
            &mut blocks,
            canonical_node(None, &[(key.to_string(), value, None)]),
        );
        let car = car_from_blocks(None, blocks, root, DID, 3, Prev::Null, None);
        assert!(
            matches!(
                expect_error(&car, &CarLimits::default()),
                CarError::MstKeySyntax
            ),
            "accepted {key}"
        );
    }
}

#[test]
fn rejects_missing_record_block() {
    let graph = standard_graph();
    let record_cid = compute_cid(&graph.records[0].1);
    let blocks: Vec<_> = graph
        .blocks
        .iter()
        .filter(|(cid, _)| *cid != record_cid)
        .cloned()
        .collect();
    let car = car_from_blocks(None, blocks, graph.root, DID, 3, Prev::Null, None);
    assert!(matches!(
        expect_error(&car, &CarLimits::default()),
        CarError::MissingBlock
    ));
}

// Record rejections ----------------------------------------------------------

fn record_with_value(value: &Ipld) -> Vec<u8> {
    atproto_dasl::to_vec(value).expect("record encodes")
}

#[test]
fn rejects_cidv0_link_in_record() {
    let mut cidv0_bytes = vec![0x12, 0x20];
    cidv0_bytes.extend_from_slice(&[0x11_u8; 32]);
    let cidv0 = CidCore::try_from(cidv0_bytes.as_slice()).expect("CIDv0");
    assert_eq!(cidv0.to_bytes().len(), 34);

    let mut map = BTreeMap::new();
    map.insert(
        "$type".to_string(),
        Ipld::String("com.example.records".to_string()),
    );
    map.insert("link".to_string(), Ipld::Link(Cid::new(cidv0)));
    let bytes = record_with_value(&Ipld::Map(map));
    let value = compute_cid(&bytes);

    let mut blocks = vec![(value, bytes)];
    let root = add_block(
        &mut blocks,
        canonical_node(
            None,
            &[("com.example.records/cidv0".to_string(), value, None)],
        ),
    );
    let car = car_from_blocks(None, blocks, root, DID, 3, Prev::Null, None);
    assert!(matches!(
        expect_error(&car, &CarLimits::default()),
        CarError::RecordInvalid
    ));
}

#[test]
fn rejects_floats_and_unsafe_integers_in_records() {
    let mut float_map = BTreeMap::new();
    float_map.insert(
        "$type".to_string(),
        Ipld::String("com.example.records".to_string()),
    );
    float_map.insert("score".to_string(), Ipld::Float(1.5));

    let mut integer_map = BTreeMap::new();
    integer_map.insert(
        "$type".to_string(),
        Ipld::String("com.example.records".to_string()),
    );
    integer_map.insert("score".to_string(), Ipld::Integer(1_i128 << 53));

    for (index, record) in [
        record_with_value(&Ipld::Map(float_map)),
        record_with_value(&Ipld::Map(integer_map)),
        record_with_value(&Ipld::Integer(1)),
    ]
    .into_iter()
    .enumerate()
    {
        let value = compute_cid(&record);
        let key = format!("com.example.records/bad{index}");
        let mut blocks = vec![(value, record)];
        let root = add_block(&mut blocks, canonical_node(None, &[(key, value, None)]));
        let car = car_from_blocks(None, blocks, root, DID, 3, Prev::Null, None);
        assert!(matches!(
            expect_error(&car, &CarLimits::default()),
            CarError::RecordInvalid
        ));
    }
}

// Limits and framing ---------------------------------------------------------

#[test]
fn rejects_over_limit_car() {
    let graph = standard_graph();
    let car = standard_car(&graph);
    let defaults = CarLimits::default();

    let cases = [
        defaults.clone().with_max_car_bytes(car.len() - 1),
        defaults.clone().with_max_blocks(1),
        defaults.clone().with_max_mst_depth(1),
        defaults.clone().with_max_records(graph.records.len() - 1),
        defaults.clone().with_max_record_bytes(8),
        defaults.clone().with_max_record_depth(1),
        defaults.clone().with_max_record_nodes(2),
    ];
    for limits in cases {
        assert!(
            matches!(expect_error(&car, &limits), CarError::ResourceLimit),
            "accepted limits {limits:?}"
        );
    }

    assert!(matches!(
        expect_error(&car, &defaults.clone().with_max_blocks(0)),
        CarError::InvalidLimits
    ));
    assert!(matches!(
        expect_error(&car, &defaults.with_max_mst_depth(CarLimits::MAX_DEPTH + 1)),
        CarError::InvalidLimits
    ));
}

#[test]
fn rejects_multiple_roots() {
    let graph = standard_graph();
    let (commit_cid, commit_bytes) = build_commit(DID, 3, REV, Prev::Null, graph.root, None);
    let header = atproto_dasl::CarHeader::new(vec![Cid::new(commit_cid), Cid::new(graph.root)])
        .expect("two-root header");
    let mut car = header.to_bytes().expect("CAR header");
    for (cid, data) in &graph.blocks {
        append_block(&mut car, cid, data);
    }
    append_block(&mut car, &commit_cid, &commit_bytes);
    assert!(matches!(
        expect_error(&car, &CarLimits::default()),
        CarError::MissingRoot
    ));
}

#[test]
fn rejects_truncated_car() {
    let graph = standard_graph();
    let car = standard_car(&graph);
    let truncated = &car[..car.len() - 1];
    assert!(matches!(
        expect_error(truncated, &CarLimits::default()),
        CarError::MalformedCar
    ));
}

#[test]
fn rejects_conflicting_duplicate_block() {
    let graph = standard_graph();
    let (commit_cid, commit_bytes) = build_commit(DID, 3, REV, Prev::Null, graph.root, None);
    let mut blocks = graph.blocks;
    blocks.push((commit_cid, commit_bytes));
    blocks.push((commit_cid, b"\xa0".to_vec()));
    let car = write_car(commit_cid, &blocks);
    assert!(matches!(
        expect_error(&car, &CarLimits::default()),
        CarError::CidMismatch | CarError::ConflictingBlock
    ));
}

// did:key parsing ------------------------------------------------------------

#[test]
fn from_did_key_accepts_p256_and_rejects_secp256k1() {
    let sec1 = verifying_key().to_sec1_point(true);
    let sec1 = sec1.as_bytes();
    assert_eq!(sec1.len(), 33);

    assert!(RepoVerifyingKey::from_did_key(&did_key(0x1200, sec1)).is_ok());
    assert!(matches!(
        RepoVerifyingKey::from_did_key(&did_key(0xe7, sec1)),
        Err(CarError::UnsupportedRepoKeyCurve)
    ));
    assert!(matches!(
        RepoVerifyingKey::from_did_key(&did_key(0x1201, sec1)),
        Err(CarError::InvalidDidKey)
    ));
    assert!(matches!(
        RepoVerifyingKey::from_did_key("did:web:example.com"),
        Err(CarError::InvalidDidKey)
    ));
    assert!(matches!(
        RepoVerifyingKey::from_did_key(&format!("did:key:z{}", "0OIl")),
        Err(CarError::InvalidDidKey)
    ));
    assert!(matches!(
        RepoVerifyingKey::from_did_key(&did_key(0x1200, &sec1[..32])),
        Err(CarError::InvalidDidKey)
    ));
}
