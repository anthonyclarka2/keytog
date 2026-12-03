//! Known-answer tests for Castle record CIDs, signatures, and AAD.
//!
//! `scripts/castle_vectors.mjs` generates the fixture with
//! `@atproto/lex-json` / `@atproto/lex-cbor` 0.1.7 in strict mode. Record CIDs
//! are independent samples, not one consistent Castle chain.

use keytog_core::attest;
use keytog_core::castle::{
    CastleEpochLink, CastleHead, CastleSignature, Cenvelope, Citem, DeviceEnvelope,
    DevicePublicKey, Grant, PukRotation,
};
use keytog_core::datamodel::record_cid;
use serde_json::{Value, json};

#[test]
fn castle_records_match_the_reference_implementation() {
    let file: Value =
        serde_json::from_str(include_str!("../vectors/castle_vectors.json")).expect("vectors");
    let repository = file["repository"].as_str().expect("repository");
    let other_repository = file["otherRepository"].as_str().expect("other repository");

    for record in file["records"].as_array().expect("records") {
        let name = record["name"].as_str().expect("name");
        let value = &record["record"];
        let cid = record_cid(value).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(
            cid.to_string(),
            record["recordCid"].as_str().expect("record cid"),
            "{name} record CID"
        );

        match name {
            "castle-head" => round_trip::<CastleHead>(value, name),
            "cenvelope" => round_trip::<Cenvelope>(value, name),
            "device-envelope" => round_trip::<DeviceEnvelope>(value, name),
            "puk-rotation" => round_trip::<PukRotation>(value, name),
            "castle-epoch-link" => round_trip::<CastleEpochLink>(value, name),
            "citem" => round_trip::<Citem>(value, name),
            "grant" => round_trip::<Grant>(value, name),
            other => panic!("unknown vector record {other}"),
        }

        for content in record["contentCids"].as_array().expect("content cids") {
            verify_content(value, content, repository, name, true);
        }
        for content in record["otherRepositoryContentCids"]
            .as_array()
            .expect("other repository content cids")
        {
            verify_content(value, content, other_repository, name, false);
        }
    }
}

fn round_trip<T>(value: &Value, name: &str)
where
    T: serde::de::DeserializeOwned + serde::Serialize,
{
    let typed: T = serde_json::from_value(value.clone())
        .unwrap_or_else(|error| panic!("{name} does not match the Rust shape: {error}"));
    let encoded = serde_json::to_value(typed).unwrap_or_else(|error| panic!("{name}: {error}"));
    assert_eq!(&encoded, value, "{name} round-trip changed the record");
}

fn verify_content(
    value: &Value,
    content: &Value,
    repository: &str,
    name: &str,
    verify_signature: bool,
) {
    let key = content["key"].as_str().expect("key");
    let metadata = json!({
        "$type": "dev.keytog.castleSignature",
        "key": key,
    });
    let computed = attest::content_cid(value, &metadata, repository)
        .unwrap_or_else(|error| panic!("{name}: {error}"));
    assert_eq!(
        computed.to_string(),
        content["cid"].as_str().expect("content cid"),
        "{name} content CID for {key}"
    );

    if !verify_signature {
        return;
    }
    let signature = value["signatures"]
        .as_array()
        .expect("signatures")
        .iter()
        .find(|signature| signature["cid"] == content["cid"])
        .unwrap_or_else(|| panic!("{name}: missing signature for {key}"));
    let signature: CastleSignature =
        serde_json::from_value(signature.clone()).expect("signature shape");
    let verifier = DevicePublicKey::from_did_key(signature.key()).expect("did:key");
    verifier
        .verify_low_s(computed.to_bytes().as_slice(), signature.signature_bytes())
        .unwrap_or_else(|error| panic!("{name}: signature for {key}: {error}"));
}
