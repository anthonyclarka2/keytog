//! Minimal full-repository CAR fixture for the chaos harness.
//!
//! This builds one P-256-signed v3 commit with a one-entry MST and one record.
//! The builder is independent of the verifier: tests call
//! `keytog_core::car::verify_repo_car` on the result before using it.

use std::collections::BTreeMap;

use atproto_dasl::cid::compute_cid;
use atproto_dasl::{Cid, CidCore, Ipld};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey, signature::Signer};
use serde_json::json;

/// Repository DID used by the full-CAR fixture.
pub const FULL_CAR_DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";

/// TID-form revision containing the marker the analyzer must find.
pub const FULL_CAR_REV: &str = "3zebra2222222";

/// Marker present in the commit block and absent from the record and MST.
pub const FULL_CAR_MARKER: &[u8] = b"zebra";

/// A full repository CAR and the values needed to verify and inspect it.
pub struct FullRepoCar {
    /// CAR v1 bytes with record, MST, and signed-commit blocks.
    pub bytes: Vec<u8>,
    /// P-256 key that signed the commit.
    pub verifying_key: VerifyingKey,
    /// Repository DID from the signed commit.
    pub did: &'static str,
    /// Revision from the signed commit.
    pub rev: &'static str,
    /// `{collection}/{rkey}` key in the one-entry MST.
    pub record_key: String,
    /// CID of the record block.
    pub record_cid: CidCore,
    /// Canonical DRISL record bytes.
    pub record_bytes: Vec<u8>,
}

/// Builds the fixed full-repository CAR.
#[must_use]
pub fn full_repo_car() -> FullRepoCar {
    let signing_key = SigningKey::from_slice(&[9_u8; 32]).expect("fixed P-256 scalar");
    let verifying_key = *signing_key.verifying_key();
    let record_key = record_key();
    let record_bytes = keytog_core::datamodel::drisl_bytes(&json!({
        "$type": "com.example.records",
        "marker": "full car record",
    }))
    .expect("record encodes");
    let record_cid = compute_cid(&record_bytes);

    let node_bytes = mst_node(&record_key, record_cid);
    let node_cid = compute_cid(&node_bytes);

    let unsigned = commit_map(node_cid);
    let unsigned_bytes =
        atproto_dasl::to_vec(&Ipld::Map(unsigned.clone())).expect("commit encodes");
    let signature: Signature = signing_key.sign(&unsigned_bytes);
    let mut commit = unsigned;
    commit.insert(
        "sig".to_string(),
        Ipld::Bytes(signature.normalize_s().to_bytes().to_vec()),
    );
    let commit_bytes = atproto_dasl::to_vec(&Ipld::Map(commit)).expect("signed commit encodes");
    let commit_cid = compute_cid(&commit_bytes);

    let header = atproto_dasl::CarHeader::with_root(Cid::new(commit_cid));
    let mut bytes = header.to_bytes().expect("CAR header");
    for (cid, data) in [
        (record_cid, record_bytes.as_slice()),
        (node_cid, node_bytes.as_slice()),
        (commit_cid, commit_bytes.as_slice()),
    ] {
        let section_len = cid.to_bytes().len() + data.len();
        push_uvarint(
            &mut bytes,
            u64::try_from(section_len).expect("section fits"),
        );
        bytes.extend_from_slice(&cid.to_bytes());
        bytes.extend_from_slice(data);
    }

    FullRepoCar {
        bytes,
        verifying_key,
        did: FULL_CAR_DID,
        rev: FULL_CAR_REV,
        record_key,
        record_cid,
        record_bytes,
    }
}

fn record_key() -> String {
    for index in 0..1000_u32 {
        let key = format!("com.example.records/{index:04}");
        if layer_of(&key) == 0 {
            return key;
        }
    }
    panic!("no layer-0 fixture key");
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

fn mst_node(record_key: &str, record_cid: CidCore) -> Vec<u8> {
    let mut entry = BTreeMap::new();
    entry.insert("p".to_string(), Ipld::Integer(0));
    entry.insert("k".to_string(), Ipld::Bytes(record_key.as_bytes().to_vec()));
    entry.insert("v".to_string(), Ipld::Link(Cid::new(record_cid)));
    entry.insert("t".to_string(), Ipld::Null);

    let mut node = BTreeMap::new();
    node.insert("l".to_string(), Ipld::Null);
    node.insert("e".to_string(), Ipld::List(vec![Ipld::Map(entry)]));
    atproto_dasl::to_vec(&Ipld::Map(node)).expect("MST node encodes")
}

fn commit_map(mst_root: CidCore) -> BTreeMap<String, Ipld> {
    let mut map = BTreeMap::new();
    map.insert("did".to_string(), Ipld::String(FULL_CAR_DID.to_string()));
    map.insert("version".to_string(), Ipld::Integer(3));
    map.insert("rev".to_string(), Ipld::String(FULL_CAR_REV.to_string()));
    map.insert("prev".to_string(), Ipld::Null);
    map.insert("data".to_string(), Ipld::Link(Cid::new(mst_root)));
    map
}

fn push_uvarint(output: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = u8::try_from(value & 0x7f).expect("seven bits");
        value >>= 7;
        if value == 0 {
            output.push(byte);
            return;
        }
        output.push(byte | 0x80);
    }
}
