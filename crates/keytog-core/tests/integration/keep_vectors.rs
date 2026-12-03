//! Known-answer tests for Keep record CIDs, signatures, IDs, and AAD.
//!
//! `scripts/keep_vectors.mjs` generates the fixture with `@atproto/lex-json` /
//! `@atproto/lex-cbor` 0.1.7 in strict mode. Record CIDs are independent
//! samples, not one consistent Keep chain.

use keytog_core::attest;
use keytog_core::castle::DevicePublicKey;
use keytog_core::datamodel::record_cid;
use keytog_core::keep::{
    KeepEpochLink, KeepHead, KeepId, KeepIndex, KeepSignature, Kenvelope, Kitem,
};
use serde_json::{Value, json};

#[test]
fn keep_records_match_the_reference_implementation() {
    let file: Value =
        serde_json::from_str(include_str!("../vectors/keep_vectors.json")).expect("vectors");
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
            "keep-head" => round_trip::<KeepHead>(value, name),
            "kenvelope-device" | "kenvelope-recovery" => round_trip::<Kenvelope>(value, name),
            "keep-epoch-link" => round_trip::<KeepEpochLink>(value, name),
            "kitem" => round_trip::<Kitem>(value, name),
            "keep-index" => round_trip::<KeepIndex>(value, name),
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

#[test]
fn keep_ids_and_aad_fixtures_are_pinned() {
    let file: Value =
        serde_json::from_str(include_str!("../vectors/keep_vectors.json")).expect("vectors");
    let ids = file["ids"].as_object().expect("ids");
    for (name, id) in ids {
        let text = id["base32"].as_str().expect("base32");
        let raw = hex::decode(id["hex"].as_str().expect("hex")).expect("hex");
        let parsed = KeepId::from_text(text).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(parsed.as_bytes().as_slice(), raw.as_slice(), "{name}");
        assert_eq!(parsed.to_text(), text, "{name}");
    }
    assert_eq!(
        file["aad"]["indexObjectId"].as_str().expect("index id"),
        "6b65657069647831000000000000000c"
    );
    assert_eq!(
        file["principalDeviceDidKey"]
            .as_str()
            .expect("principal did:key"),
        DevicePublicKey::from_did_key(file["principalDeviceDidKey"].as_str().expect("principal"))
            .expect("valid")
            .did_key()
    );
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
        "$type": "dev.keytog.keepSignature",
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
    // Every signature whose `cid` matches the content entry must verify, not
    // just the first one a `.find` would return.
    let verified = verify_all_content_signatures(value, content, repository, name);
    assert!(verified > 0, "{name}: missing signature for {key}");
}

/// Verifies every signature entry whose `cid` matches `content` and returns
/// how many verified.
fn verify_all_content_signatures(
    value: &Value,
    content: &Value,
    repository: &str,
    name: &str,
) -> usize {
    let key = content["key"].as_str().expect("key");
    let metadata = json!({
        "$type": "dev.keytog.keepSignature",
        "key": key,
    });
    let computed = attest::content_cid(value, &metadata, repository)
        .unwrap_or_else(|error| panic!("{name}: {error}"));
    let mut verified = 0usize;
    for signature in value["signatures"].as_array().expect("signatures") {
        if signature["cid"] != content["cid"] {
            continue;
        }
        let signature: KeepSignature =
            serde_json::from_value(signature.clone()).expect("signature shape");
        let verifier = DevicePublicKey::from_did_key(signature.key()).expect("did:key");
        verifier
            .verify_low_s(computed.to_bytes().as_slice(), signature.signature_bytes())
            .unwrap_or_else(|error| panic!("{name}: signature for {key}: {error}"));
        verified += 1;
    }
    verified
}

#[test]
fn every_matching_vector_signature_verifies_and_a_corrupt_second_one_is_rejected() {
    let file: Value =
        serde_json::from_str(include_str!("../vectors/keep_vectors.json")).expect("vectors");
    let repository = file["repository"].as_str().expect("repository");
    let kitem = file["records"]
        .as_array()
        .expect("records")
        .iter()
        .find(|record| record["name"] == "kitem")
        .expect("kitem vector");

    // The fixture's kitem carries two signature entries over the same content
    // CID. Both must verify; the previous `.find` checked only the first.
    let signatures = kitem["record"]["signatures"]
        .as_array()
        .expect("signatures");
    assert_eq!(signatures.len(), 2);
    let content = &kitem["contentCids"][0];
    assert_eq!(
        verify_all_content_signatures(&kitem["record"], content, repository, "kitem"),
        2,
        "every matching signature verifies"
    );

    // Corrupting only the second signature must fail verification while the
    // first still passes.
    let mut tampered = kitem["record"].clone();
    let encoded = tampered["signatures"][1]["signature"]["$bytes"]
        .as_str()
        .expect("second signature");
    let mut bytes = data_encoding::BASE64
        .decode(encoded.as_bytes())
        .expect("base64");
    // Flip the low byte of `s`: the encoding stays valid and low-S, so the
    // failure can only be the signature itself.
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    tampered["signatures"][1]["signature"]["$bytes"] =
        serde_json::json!(data_encoding::BASE64.encode(&bytes));
    let key = content["key"].as_str().expect("key");
    let metadata = json!({
        "$type": "dev.keytog.keepSignature",
        "key": key,
    });
    let computed = attest::content_cid(&tampered, &metadata, repository).expect("content cid");
    let second: KeepSignature =
        serde_json::from_value(tampered["signatures"][1].clone()).expect("signature shape");
    let verifier = DevicePublicKey::from_did_key(second.key()).expect("did:key");
    assert!(matches!(
        verifier.verify_low_s(computed.to_bytes().as_slice(), second.signature_bytes()),
        Err(keytog_core::castle::CastleError::Attest(
            keytog_core::attest::AttestError::VerificationFailed
        ))
    ));
}
