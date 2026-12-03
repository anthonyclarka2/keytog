//! Known-answer test for the ATProto data-model encoding.
//!
//! Vectors come from `@atproto/lex-json` and `@atproto/lex-cbor` 0.1.7 in strict
//! mode; `scripts/lex_cbor_vectors.mjs` regenerates them. A vector with `cid`
//! must hash to that CID. A vector with `error` must be rejected.

use keytog_core::datamodel::record_cid;
use serde_json::Value;

#[test]
fn record_cids_match_the_reference_implementation() {
    let file: Value = serde_json::from_str(include_str!("../vectors/atproto_record_cids.json"))
        .expect("vector file parses");
    let vectors = file["vectors"].as_array().expect("vectors array");
    assert!(!vectors.is_empty(), "no vectors");

    for vector in vectors {
        let name = vector["name"].as_str().expect("vector name");
        let result = record_cid(&vector["record"]);

        match vector["cid"].as_str() {
            Some(expected) => {
                let cid = result.unwrap_or_else(|error| panic!("{name} rejected: {error}"));
                assert_eq!(cid.to_string(), expected, "{name}");
            }
            None => assert!(result.is_err(), "{name} accepted; the reference rejects it"),
        }
    }
}
