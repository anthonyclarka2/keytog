//! STAR, LtHash, HPKE secret export, RFC 9421, and Space Type Lexicon tests.

use std::collections::BTreeMap;

use data_encoding::BASE64;
use hmac::{Hmac, KeyInit, Mac};
use hpke::Deserializable;
use keytog_core::datamodel::drisl_bytes;
use keytog_core::star::{
    EMPTY_LT_HASH_DIGEST, KemPrivateKey, MacProfile, SpaceCommitMacHeaders,
    SpaceCredentialSigningKey, StarError, StarLimits, compute_lt_hash, derive_space_mac_secret,
    derive_space_mac_secret_receive, extract_atproto_kem_key, format_space_mac_request,
    lt_hash_digest, sign_hmac_sha256, sign_space_credential, verify_hmac_sha256,
    verify_hmac_sha256_with_key_id, verify_space_credential, verify_space_meta_star,
    verify_space_record_mac, verify_space_repo_star, verify_space_repo_star_with_key_id,
};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use p256::elliptic_curve::PrimeField;
use p256::elliptic_curve::sec1::ToSec1Point;
use serde_json::{Value, json};
use sha2::Sha256;
use zeroize::Zeroizing;

const REPO: &str = "did:plc:alice00000000000000000";
const SPACE: &str = "at://did:web:forum.example/space/com.example.forum/general";
const REV: &str = "3mwcj3b6uak2f";
const EPHEMERAL_KEY: &str = "did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169";

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/spaces_vectors.json")).expect("vector JSON")
}

fn hex_field(vector: &Value, name: &str) -> Vec<u8> {
    hex::decode(vector[name].as_str().expect("hex field")).expect("hex")
}

fn records() -> BTreeMap<String, Vec<u8>> {
    let mut records = BTreeMap::new();
    records.insert(
        "dev.keytog.citem/3mwcj3b6uak2g".to_string(),
        drisl_bytes(&json!({
            "$type": "dev.keytog.citem",
            "objectId": "object-a",
            "ciphertext": {"$bytes": BASE64.encode(b"first ciphertext")},
        }))
        .expect("citem"),
    );
    records.insert(
        "dev.keytog.grant/3mwcj3b6uak2h".to_string(),
        drisl_bytes(&json!({
            "$type": "dev.keytog.grant",
            "memberId": "member-a",
        }))
        .expect("grant"),
    );
    records
}

fn push_varint(output: &mut Vec<u8>, value: usize) {
    let mut buffer = unsigned_varint::encode::u64_buffer();
    let encoded = unsigned_varint::encode::u64(u64::try_from(value).expect("usize"), &mut buffer);
    output.extend_from_slice(encoded);
}

/// Builds a STAR archive from exact metadata bytes and ordered key/value pairs.
fn raw_star(metadata: &[u8], pairs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut output = Vec::new();
    output.extend_from_slice(&[0x2A, 0x6C, 0x01, 0x00]);
    push_varint(&mut output, metadata.len());
    output.extend_from_slice(metadata);
    for (key, value) in pairs {
        output.push(0x01);
        push_varint(&mut output, key.len());
        output.extend_from_slice(key);
        push_varint(&mut output, value.len());
        output.extend_from_slice(value);
    }
    output.push(0x00);
    output
}

fn repo_metadata(data: [u8; 32], repo: &str, space: &str, rev: &str) -> Vec<u8> {
    drisl_bytes(&json!({
        "$type": "atproto-space-repo",
        "ver": 1,
        "repo": repo,
        "space": space,
        "rev": rev,
        "data": {"$bytes": BASE64.encode(&data)},
    }))
    .expect("repo metadata")
}

fn meta_metadata(space: &str) -> Vec<u8> {
    drisl_bytes(&json!({
        "$type": "atproto-space-meta",
        "ver": 1,
        "space": space,
    }))
    .expect("meta metadata")
}

fn repo_pairs(records: &BTreeMap<String, Vec<u8>>) -> Vec<(Vec<u8>, Vec<u8>)> {
    records
        .iter()
        .map(|(key, value)| (key.as_bytes().to_vec(), value.clone()))
        .collect()
}

fn repo_digest(records: &BTreeMap<String, Vec<u8>>) -> [u8; 32] {
    let cids: Vec<(String, String)> = records
        .iter()
        .map(|(key, value)| {
            (
                key.clone(),
                atproto_dasl::cid::compute_cid(value).to_string(),
            )
        })
        .collect();
    let state = compute_lt_hash(cids.iter().map(|(key, cid)| (key.as_str(), cid.as_str())));
    lt_hash_digest(&state)
}

fn build_repo(
    records: &BTreeMap<String, Vec<u8>>,
    data: Option<[u8; 32]>,
    repo: &str,
    space: &str,
    rev: &str,
) -> (Vec<u8>, [u8; 32]) {
    let data = data.unwrap_or_else(|| repo_digest(records));
    let metadata = repo_metadata(data, repo, space, rev);
    (raw_star(&metadata, &repo_pairs(records)), data)
}

fn commit_header(data: [u8; 32], repo: &str, space: &str, rev: &str) -> String {
    format!(
        "ver=1, repo=\"{repo}\", space=\"{space}\", rev=\"{rev}\", data=:{}:",
        BASE64.encode(&data)
    )
}

fn signed_headers(header: &str, secret: &[u8; 32], key_id: Option<&str>) -> SpaceCommitMacHeaders {
    let (signature_input, signature) =
        sign_hmac_sha256(MacProfile::Commit, header, secret, key_id, "mac").expect("sign MAC");
    SpaceCommitMacHeaders {
        signature_input,
        signature,
        atproto_space_commit: Some(header.to_string()),
        atproto_space_record: None,
    }
}

fn first_control_index(bytes: &[u8]) -> usize {
    let (length, consumed) =
        atproto_dasl::varint::decode_varint_strict(&bytes[4..]).expect("metadata length");
    let length = usize::try_from(length).expect("usize");
    4 + consumed + length
}

fn signature_payload(header: &str) -> Vec<u8> {
    let start = header.find("=:").expect("signature start") + 2;
    let end = header.rfind(':').expect("signature end");
    BASE64
        .decode(header.as_bytes()[start..end].as_ref())
        .expect("signature base64")
}

fn sign_credential_params(
    signing_key: &SigningKey,
    authorization: &str,
    audience: &str,
    params: &str,
) -> (String, String) {
    let base = format!(
        "\"authorization\": {authorization}\n\"atproto-space-audience\": {audience}\n\"@signature-params\": {params}"
    );
    let signature: Signature = signing_key.sign(base.as_bytes());
    (
        format!("sig={params}"),
        format!(
            "sig=:{}:",
            BASE64.encode(&signature.normalize_s().to_bytes())
        ),
    )
}

fn sign_mac_params(header: &str, secret: &[u8; 32], params: &str) -> (String, String) {
    let base = format!(
        "\"{}\";sf: {header}\n\"@signature-params\": {params}",
        MacProfile::Commit.header_name()
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC key");
    mac.update(base.as_bytes());
    (
        format!("mac={params}"),
        format!("mac=:{}:", BASE64.encode(&mac.finalize().into_bytes())),
    )
}

fn did_key_from_compressed(sec1: &[u8]) -> String {
    let mut buffer = unsigned_varint::encode::u16_buffer();
    let codec = unsigned_varint::encode::u16(0x1200, &mut buffer);
    let mut bytes = codec.to_vec();
    bytes.extend_from_slice(sec1);
    format!(
        "did:key:{}",
        multibase::encode(multibase::Base::Base58Btc, bytes)
    )
}

#[test]
fn empty_lt_hash_matches_spec_kat() {
    let state = compute_lt_hash(std::iter::empty());
    assert_eq!(lt_hash_digest(&state), EMPTY_LT_HASH_DIGEST);
    assert_eq!(
        hex::encode(EMPTY_LT_HASH_DIGEST),
        "e5a00aa9991ac8a5ee3109844d84a55583bd20572ad3ffcd42792f3c36b183ad"
    );
}

#[test]
fn lt_hash_is_commutative() {
    let elements = [
        ("dev.keytog.citem/one", "bafyone"),
        ("dev.keytog.citem/two", "bafytwo"),
        ("dev.keytog.grant/three", "bafythree"),
    ];
    let forward = compute_lt_hash(elements.iter().copied());
    let reverse = compute_lt_hash(elements.iter().rev().copied());
    assert_eq!(lt_hash_digest(&forward), lt_hash_digest(&reverse));
    assert_ne!(lt_hash_digest(&forward), EMPTY_LT_HASH_DIGEST);

    let mut state = Zeroizing::new([0u8; 2048]);
    for (key, cid) in elements {
        keytog_core::star::lt_hash_add(&mut state, key, cid);
    }
    assert_eq!(lt_hash_digest(&state), lt_hash_digest(&forward));
    for (key, cid) in elements {
        keytog_core::star::lt_hash_remove(&mut state, key, cid);
    }
    assert_eq!(lt_hash_digest(&state), EMPTY_LT_HASH_DIGEST);
}

#[test]
fn genuine_repo_star_verifies() {
    let secret = Zeroizing::new([0x11u8; 32]);
    let records = records();
    let (bytes, data) = build_repo(&records, None, REPO, SPACE, REV);
    let headers = signed_headers(
        &commit_header(data, REPO, SPACE, REV),
        &secret,
        Some(EPHEMERAL_KEY),
    );

    let verified = verify_space_repo_star(
        &bytes,
        REPO,
        SPACE,
        &headers,
        &secret,
        &StarLimits::default(),
    )
    .expect("verify");

    assert_eq!(verified.repo, REPO);
    assert_eq!(verified.space, SPACE);
    assert_eq!(verified.rev, REV);
    assert_eq!(verified.data, data);
    assert_eq!(verified.records.len(), 2);
    for record in &verified.records {
        assert_eq!(
            record.cid,
            atproto_dasl::cid::compute_cid(record.value).to_string()
        );
        assert_eq!(record.key, format!("{}/{}", record.collection, record.rkey));
    }
    assert!(verified.records[0].key < verified.records[1].key);
}

#[test]
fn empty_repo_star_verifies() {
    let secret = Zeroizing::new([0x12u8; 32]);
    let records = BTreeMap::new();
    let (bytes, data) = build_repo(&records, None, REPO, SPACE, REV);
    assert_eq!(data, EMPTY_LT_HASH_DIGEST);
    let headers = signed_headers(&commit_header(data, REPO, SPACE, REV), &secret, None);
    let verified = verify_space_repo_star(
        &bytes,
        REPO,
        SPACE,
        &headers,
        &secret,
        &StarLimits::default(),
    )
    .expect("verify");
    assert!(verified.records.is_empty());
}

#[test]
fn rejects_bad_magic() {
    let secret = Zeroizing::new([0x13u8; 32]);
    let (mut bytes, data) = build_repo(&records(), None, REPO, SPACE, REV);
    bytes[0] = 0;
    let headers = signed_headers(&commit_header(data, REPO, SPACE, REV), &secret, None);
    assert!(matches!(
        verify_space_repo_star(
            &bytes,
            REPO,
            SPACE,
            &headers,
            &secret,
            &StarLimits::default()
        ),
        Err(StarError::InvalidMagic)
    ));
}

#[test]
fn rejects_invalid_control_byte() {
    let secret = Zeroizing::new([0x14u8; 32]);
    let (mut bytes, data) = build_repo(&records(), None, REPO, SPACE, REV);
    let control = first_control_index(&bytes);
    bytes[control] = 0x02;
    let headers = signed_headers(&commit_header(data, REPO, SPACE, REV), &secret, None);
    assert!(matches!(
        verify_space_repo_star(
            &bytes,
            REPO,
            SPACE,
            &headers,
            &secret,
            &StarLimits::default()
        ),
        Err(StarError::InvalidControlByte(0x02))
    ));
}

#[test]
fn rejects_missing_end_marker_and_trailing_bytes() {
    let secret = Zeroizing::new([0x15u8; 32]);
    let (mut bytes, data) = build_repo(&records(), None, REPO, SPACE, REV);
    let headers = signed_headers(&commit_header(data, REPO, SPACE, REV), &secret, None);

    bytes.pop();
    assert!(matches!(
        verify_space_repo_star(
            &bytes,
            REPO,
            SPACE,
            &headers,
            &secret,
            &StarLimits::default()
        ),
        Err(StarError::Truncated)
    ));

    let (mut bytes, _) = build_repo(&records(), None, REPO, SPACE, REV);
    bytes.push(0x00);
    assert!(matches!(
        verify_space_repo_star(
            &bytes,
            REPO,
            SPACE,
            &headers,
            &secret,
            &StarLimits::default()
        ),
        Err(StarError::TrailingBytes)
    ));

    // Replacing a pair marker with 0x00 ends the archive early and leaves data.
    let (mut bytes, _) = build_repo(&records(), None, REPO, SPACE, REV);
    let control = first_control_index(&bytes);
    bytes[control] = 0x00;
    assert!(matches!(
        verify_space_repo_star(
            &bytes,
            REPO,
            SPACE,
            &headers,
            &secret,
            &StarLimits::default()
        ),
        Err(StarError::TrailingBytes)
    ));
}

#[test]
fn rejects_out_of_order_and_duplicate_keys() {
    let secret = Zeroizing::new([0x16u8; 32]);
    let records = records();
    let data = repo_digest(&records);
    let metadata = repo_metadata(data, REPO, SPACE, REV);
    let mut pairs = repo_pairs(&records);
    pairs.reverse();
    let bytes = raw_star(&metadata, &pairs);
    let headers = signed_headers(&commit_header(data, REPO, SPACE, REV), &secret, None);
    assert!(matches!(
        verify_space_repo_star(
            &bytes,
            REPO,
            SPACE,
            &headers,
            &secret,
            &StarLimits::default()
        ),
        Err(StarError::KeyOrder)
    ));

    let duplicate = vec![pairs[1].clone(), pairs[1].clone()];
    let bytes = raw_star(&metadata, &duplicate);
    assert!(matches!(
        verify_space_repo_star(
            &bytes,
            REPO,
            SPACE,
            &headers,
            &secret,
            &StarLimits::default()
        ),
        Err(StarError::DuplicateKey)
    ));
}

#[test]
fn rejects_oversize_fields() {
    let secret = Zeroizing::new([0x17u8; 32]);
    let (bytes, data) = build_repo(&records(), None, REPO, SPACE, REV);
    let headers = signed_headers(&commit_header(data, REPO, SPACE, REV), &secret, None);

    let tiny_metadata = StarLimits {
        max_metadata_bytes: 8,
        ..StarLimits::default()
    };
    assert!(matches!(
        verify_space_repo_star(&bytes, REPO, SPACE, &headers, &secret, &tiny_metadata),
        Err(StarError::MetadataTooLarge)
    ));

    let tiny_key = StarLimits {
        max_key_bytes: 4,
        ..StarLimits::default()
    };
    assert!(matches!(
        verify_space_repo_star(&bytes, REPO, SPACE, &headers, &secret, &tiny_key),
        Err(StarError::KeyTooLarge)
    ));

    let tiny_value = StarLimits {
        max_value_bytes: 4,
        ..StarLimits::default()
    };
    assert!(matches!(
        verify_space_repo_star(&bytes, REPO, SPACE, &headers, &secret, &tiny_value),
        Err(StarError::ValueTooLarge)
    ));

    let tiny_records = StarLimits {
        max_records: 1,
        ..StarLimits::default()
    };
    assert!(matches!(
        verify_space_repo_star(&bytes, REPO, SPACE, &headers, &secret, &tiny_records),
        Err(StarError::TooManyRecords)
    ));

    let tiny_archive = StarLimits {
        max_star_bytes: 16,
        ..StarLimits::default()
    };
    assert!(matches!(
        verify_space_repo_star(&bytes, REPO, SPACE, &headers, &secret, &tiny_archive),
        Err(StarError::ArchiveTooLarge)
    ));
}

#[test]
fn rejects_wrong_metadata_profile_and_repo_space() {
    let secret = Zeroizing::new([0x18u8; 32]);
    let records = records();
    let data = repo_digest(&records);
    let meta = raw_star(&meta_metadata(SPACE), &repo_pairs(&records));
    let headers = signed_headers(&commit_header(data, REPO, SPACE, REV), &secret, None);
    assert!(matches!(
        verify_space_repo_star(
            &meta,
            REPO,
            SPACE,
            &headers,
            &secret,
            &StarLimits::default()
        ),
        Err(StarError::UnsupportedMetadataType)
    ));

    let (bytes, data) = build_repo(&records, None, REPO, SPACE, REV);
    let headers = signed_headers(&commit_header(data, REPO, SPACE, REV), &secret, None);
    assert!(matches!(
        verify_space_repo_star(
            &bytes,
            "did:plc:mallory000000000000000",
            SPACE,
            &headers,
            &secret,
            &StarLimits::default()
        ),
        Err(StarError::RepoMismatch)
    ));
    assert!(matches!(
        verify_space_repo_star(
            &bytes,
            REPO,
            "at://did:web:other.example/space/com.example.forum/general",
            &headers,
            &secret,
            &StarLimits::default()
        ),
        Err(StarError::SpaceMismatch)
    ));
}

#[test]
fn rejects_mac_and_commit_mismatches() {
    let secret = Zeroizing::new([0x19u8; 32]);
    let (bytes, data) = build_repo(&records(), None, REPO, SPACE, REV);
    let headers = signed_headers(&commit_header(data, REPO, SPACE, REV), &secret, None);

    let wrong_secret = Zeroizing::new([0x20u8; 32]);
    assert!(matches!(
        verify_space_repo_star(
            &bytes,
            REPO,
            SPACE,
            &headers,
            &wrong_secret,
            &StarLimits::default()
        ),
        Err(StarError::MacMismatch)
    ));

    let wrong_rev = signed_headers(
        &commit_header(data, REPO, SPACE, "3mwcj3b6uak2g"),
        &secret,
        None,
    );
    assert!(matches!(
        verify_space_repo_star(
            &bytes,
            REPO,
            SPACE,
            &wrong_rev,
            &secret,
            &StarLimits::default()
        ),
        Err(StarError::CommitMismatch)
    ));

    let mut missing = headers;
    missing.atproto_space_commit = None;
    assert!(matches!(
        verify_space_repo_star(
            &bytes,
            REPO,
            SPACE,
            &missing,
            &secret,
            &StarLimits::default()
        ),
        Err(StarError::MissingMac)
    ));
}

#[test]
fn rejects_lt_hash_mismatch() {
    let secret = Zeroizing::new([0x21u8; 32]);
    let records = records();
    let bogus = [0xABu8; 32];
    let (bytes, data) = build_repo(&records, Some(bogus), REPO, SPACE, REV);
    assert_eq!(data, bogus);
    let headers = signed_headers(&commit_header(data, REPO, SPACE, REV), &secret, None);
    assert!(matches!(
        verify_space_repo_star(
            &bytes,
            REPO,
            SPACE,
            &headers,
            &secret,
            &StarLimits::default()
        ),
        Err(StarError::LtHashMismatch)
    ));
}

#[test]
fn rejects_truncated_varint_and_bad_metadata() {
    let secret = Zeroizing::new([0x22u8; 32]);
    let records = records();
    let data = repo_digest(&records);
    let headers = signed_headers(&commit_header(data, REPO, SPACE, REV), &secret, None);

    let metadata = repo_metadata(data, REPO, SPACE, REV);
    let mut truncated = Vec::from([0x2A, 0x6C, 0x01, 0x00]);
    push_varint(&mut truncated, metadata.len());
    truncated.extend_from_slice(&metadata);
    truncated.push(0x01);
    truncated.push(0x80);
    assert!(matches!(
        verify_space_repo_star(
            &truncated,
            REPO,
            SPACE,
            &headers,
            &secret,
            &StarLimits::default()
        ),
        Err(StarError::InvalidVarint)
    ));

    let bad_metadata = raw_star(&[0xFF], &[]);
    assert!(matches!(
        verify_space_repo_star(
            &bad_metadata,
            REPO,
            SPACE,
            &headers,
            &secret,
            &StarLimits::default()
        ),
        Err(StarError::InvalidDrisl)
    ));
}

#[test]
fn rejects_bad_record_drisl_and_path() {
    let secret = Zeroizing::new([0x23u8; 32]);
    let records = records();
    let data = repo_digest(&records);
    let metadata = repo_metadata(data, REPO, SPACE, REV);
    let headers = signed_headers(&commit_header(data, REPO, SPACE, REV), &secret, None);

    let pairs = vec![(b"dev.keytog.citem/key".to_vec(), vec![0xFF])];
    let bytes = raw_star(&metadata, &pairs);
    assert!(matches!(
        verify_space_repo_star(
            &bytes,
            REPO,
            SPACE,
            &headers,
            &secret,
            &StarLimits::default()
        ),
        Err(StarError::InvalidDrisl)
    ));

    let value = drisl_bytes(&json!({"$type": "dev.keytog.citem"})).expect("record");
    let pairs = vec![(b"not-a-path".to_vec(), value)];
    let bytes = raw_star(&metadata, &pairs);
    assert!(matches!(
        verify_space_repo_star(
            &bytes,
            REPO,
            SPACE,
            &headers,
            &secret,
            &StarLimits::default()
        ),
        Err(StarError::InvalidKey)
    ));
}

#[test]
fn verifies_space_meta_sections() {
    let policy = drisl_bytes(&json!({
        "$type": "com.atproto.memberspace.policy",
        "publicRead": false,
    }))
    .expect("policy");
    let member = drisl_bytes(&json!({
        "$type": "com.atproto.memberspace.member",
        "read": true,
        "write": true,
    }))
    .expect("member");
    let writer = drisl_bytes(&json!({
        "repoRev": "3mwcj3b6uak2g",
        "data": {"$bytes": BASE64.encode(&[0u8; 32])},
        "spaceRev": "3mwcj3b6uak2h",
    }))
    .expect("writer");

    let pairs = vec![
        (b"policy".to_vec(), policy.clone()),
        (
            b"com.atproto.memberspace.member/did:example:alice".to_vec(),
            member.clone(),
        ),
        (b"writer/did:example:alice".to_vec(), writer.clone()),
    ];
    let bytes = raw_star(&meta_metadata(SPACE), &pairs);
    let verified =
        verify_space_meta_star(&bytes, SPACE, &StarLimits::default()).expect("verify meta");
    assert_eq!(verified.space, SPACE);
    assert_eq!(verified.policy, policy.as_slice());
    assert_eq!(verified.policy_state.len(), 1);
    assert_eq!(verified.writers.len(), 1);
    assert_eq!(verified.writers[0].value, writer.as_slice());

    let out_of_order = vec![
        (b"policy".to_vec(), policy),
        (b"writer/did:example:bob".to_vec(), writer.clone()),
        (b"writer/did:example:alice".to_vec(), writer),
    ];
    let bytes = raw_star(&meta_metadata(SPACE), &out_of_order);
    assert!(matches!(
        verify_space_meta_star(&bytes, SPACE, &StarLimits::default()),
        Err(StarError::KeyOrder)
    ));

    let no_policy = vec![(b"writer/did:example:alice".to_vec(), member)];
    let bytes = raw_star(&meta_metadata(SPACE), &no_policy);
    assert!(matches!(
        verify_space_meta_star(&bytes, SPACE, &StarLimits::default()),
        Err(StarError::InvalidMetaSection)
    ));

    let repo_star = raw_star(&repo_metadata([0u8; 32], REPO, SPACE, REV), &[]);
    assert!(matches!(
        verify_space_meta_star(&repo_star, SPACE, &StarLimits::default()),
        Err(StarError::UnsupportedMetadataType)
    ));
}

#[test]
fn rfc9180_p256_export_only_kat_and_receiver_pin() {
    let vectors = vectors();
    let vector = &vectors["hpke"]["rfc9180_p256_export_only"];
    let private_bytes = hex_field(vector, "skRm");
    let enc = hex_field(vector, "enc");
    let info = hex_field(vector, "info");
    let expected = vector["exports"][0]["exported_value"]
        .as_str()
        .expect("exported value");

    let private =
        <hpke::kem::DhP256HkdfSha256 as hpke::kem::Kem>::PrivateKey::from_bytes(&private_bytes)
            .expect("private");
    let encapped = <hpke::kem::DhP256HkdfSha256 as hpke::kem::Kem>::EncappedKey::from_bytes(&enc)
        .expect("encapped");
    let context = hpke::setup_receiver::<
        hpke::aead::ExportOnlyAead,
        hpke::kdf::HkdfSha256,
        hpke::kem::DhP256HkdfSha256,
    >(&hpke::OpModeR::Base, &private, &encapped, &info)
    .expect("context");
    let mut output = [0u8; 32];
    context.export(b"", &mut output).expect("export");
    assert_eq!(hex::encode(output), expected);

    let pin = &vectors["hpke"]["atproto_mac_export_pin"];
    let private_bytes: [u8; 32] = hex_field(pin, "private_key")
        .try_into()
        .expect("32-byte key");
    let recipient = KemPrivateKey::from_bytes(&private_bytes).expect("recipient");
    let ephemeral = did_key_from_compressed(&hex_field(pin, "ephemeral_compressed"));
    let secret = derive_space_mac_secret_receive(&ephemeral, &recipient).expect("derive");
    assert_eq!(
        hex::encode(*secret),
        pin["exported"].as_str().expect("exported")
    );
}

#[test]
fn hpke_sender_receiver_roundtrip() {
    let recipient = KemPrivateKey::generate().expect("recipient");
    let author = recipient.verifying_key();
    let (ephemeral, sender_secret) = derive_space_mac_secret(&author).expect("sender");
    assert!(ephemeral.starts_with("did:key:z"));
    let receiver_secret =
        derive_space_mac_secret_receive(&ephemeral, &recipient).expect("receiver");
    assert_eq!(&*sender_secret, &*receiver_secret);
}

#[test]
fn rfc9421_hmac_sf_vector_and_rejections() {
    let vectors = vectors();
    let vector = &vectors["rfc9421"]["hmac_sha256_sf"];
    let secret: [u8; 32] = hex_field(vector, "secret_hex").try_into().expect("secret");
    let header = vector["header_value"].as_str().expect("header");
    let dirty = vector["dirty_header_value"].as_str().expect("dirty header");
    let input = vector["signature_input"].as_str().expect("input");
    let signature = vector["signature"].as_str().expect("signature");

    verify_hmac_sha256(MacProfile::Commit, input, signature, header, &secret).expect("MAC");
    verify_hmac_sha256(MacProfile::Commit, input, signature, dirty, &secret)
        .expect("normalized MAC");

    let wrong_header = commit_header([0u8; 32], REPO, SPACE, REV);
    assert!(matches!(
        verify_hmac_sha256(MacProfile::Commit, input, signature, &wrong_header, &secret),
        Err(StarError::MacMismatch)
    ));

    let wrong_component = r#"mac=("atproto-space-record";sf);keyid="did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169";tag="atproto-space-commit""#;
    assert!(matches!(
        verify_hmac_sha256(
            MacProfile::Commit,
            wrong_component,
            signature,
            header,
            &secret
        ),
        Err(StarError::WrongComponents)
    ));

    let wrong_tag = r#"mac=("atproto-space-commit";sf);tag="atproto-space-record""#;
    assert!(matches!(
        verify_hmac_sha256(MacProfile::Commit, wrong_tag, signature, header, &secret),
        Err(StarError::MissingSignature)
    ));

    let wrong_alg =
        r#"mac=("atproto-space-commit";sf);alg="rsa-pss-sha512";tag="atproto-space-commit""#;
    assert!(matches!(
        verify_hmac_sha256(MacProfile::Commit, wrong_alg, signature, header, &secret),
        Err(StarError::UnsupportedAlgorithm)
    ));
}

#[test]
fn commit_mac_accepts_pinned_uninterpreted_parameters() {
    let secret = [0x51u8; 32];
    let header = commit_header([0u8; 32], REPO, SPACE, REV);
    let params = [
        r#"("atproto-space-commit";sf);tag="atproto-space-commit";created=1700000000"#,
        r#"("atproto-space-commit";sf);created=1700000000;keyid="did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169";tag="atproto-space-commit""#,
        r#"("atproto-space-commit";sf);tag="atproto-space-commit";alg="hmac-sha256""#,
        r#"("atproto-space-commit";sf);expires=1700000600;nonce="request-nonce";tag="atproto-space-commit";x-vendor="ignored""#,
    ];
    for params in params {
        let (input, signature) = sign_mac_params(&header, &secret, params);
        verify_hmac_sha256(MacProfile::Commit, &input, &signature, &header, &secret)
            .unwrap_or_else(|error| panic!("{params}: {error}"));
    }

    let malformed_keyid = r#"("atproto-space-commit";sf);keyid=42;tag="atproto-space-commit""#;
    let (malformed_input, malformed_signature) = sign_mac_params(&header, &secret, malformed_keyid);
    assert!(matches!(
        verify_hmac_sha256_with_key_id(
            MacProfile::Commit,
            &malformed_input,
            &malformed_signature,
            &header,
            &secret,
            Some(EPHEMERAL_KEY),
        ),
        Err(StarError::InvalidSignatureParameters)
    ));
}

#[test]
fn hmac_sign_verify_and_record_mac() {
    let secret = [0x31u8; 32];
    let header = commit_header([0u8; 32], REPO, SPACE, REV);
    let (input, signature) = sign_hmac_sha256(
        MacProfile::Commit,
        &header,
        &secret,
        Some(EPHEMERAL_KEY),
        "mac",
    )
    .expect("sign");
    verify_hmac_sha256(MacProfile::Commit, &input, &signature, &header, &secret).expect("verify");
    let commit_headers = SpaceCommitMacHeaders {
        signature_input: input,
        signature,
        atproto_space_commit: Some(header),
        atproto_space_record: None,
    };
    assert_eq!(
        commit_headers
            .key_id(MacProfile::Commit.tag())
            .expect("key id")
            .as_deref(),
        Some(EPHEMERAL_KEY)
    );

    let uri = format!("{SPACE}/{REPO}/dev.keytog.citem/3mwcj3b6uak2g");
    let cid = "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let record_header = format!("uri=\"{uri}\", cid=\"{cid}\"");
    let (input, signature) =
        sign_hmac_sha256(MacProfile::Record, &record_header, &secret, None, "mac")
            .expect("sign record");
    let headers = SpaceCommitMacHeaders {
        signature_input: input,
        signature,
        atproto_space_commit: None,
        atproto_space_record: Some(record_header),
    };
    verify_space_record_mac(&headers, &uri, cid, &secret).expect("record MAC");
    assert!(matches!(
        verify_space_record_mac(
            &headers,
            &uri,
            "bafyreibbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            &secret
        ),
        Err(StarError::CommitMismatch)
    ));
}

#[test]
fn credential_signatures_accept_low_and_high_s() {
    let signer = SpaceCredentialSigningKey::from_seed(&[0x41u8; 32]).expect("signer");
    let key = signer.verifying_key();
    let authorization = "Atproto-Space-Credential eyJhbGciOiJFUzI1NiJ9.e30.c2ln";
    let (input, signature) =
        sign_space_credential(authorization, REPO, &signer, "sig").expect("sign");
    verify_space_credential(&input, &signature, authorization, REPO, &key, None).expect("verify");

    let low = Signature::from_slice(&signature_payload(&signature)).expect("signature");
    let (r, s) = low.split_scalars();
    let high = Signature::from_scalars(r.to_repr(), (-*s).to_repr()).expect("high-S");
    let high_header = format!("sig=:{}:", BASE64.encode(&high.to_bytes()));
    verify_space_credential(&input, &high_header, authorization, REPO, &key, None)
        .expect("high-S accepted");

    let other = "did:plc:bob000000000000000000000";
    assert!(matches!(
        verify_space_credential(&input, &signature, authorization, other, &key, None),
        Err(StarError::SignatureMismatch)
    ));

    let wrong_component = r#"sig=("authorization");tag="atproto-space-credential""#;
    assert!(matches!(
        verify_space_credential(wrong_component, &signature, authorization, REPO, &key, None),
        Err(StarError::WrongComponents)
    ));

    let wrong_tag = r#"sig=("authorization" "atproto-space-audience");tag="atproto-space-commit""#;
    assert!(matches!(
        verify_space_credential(wrong_tag, &signature, authorization, REPO, &key, None),
        Err(StarError::MissingSignature)
    ));

    let wrong_alg = r#"sig=("authorization" "atproto-space-audience");alg="rsa-pss-sha512";tag="atproto-space-credential""#;
    assert!(matches!(
        verify_space_credential(wrong_alg, &signature, authorization, REPO, &key, None),
        Err(StarError::UnsupportedAlgorithm)
    ));
}

#[test]
fn credential_scheme_is_case_insensitive_and_token_bounded() {
    let signing_key = SigningKey::from_slice(&[0x41u8; 32]).expect("fixed P-256 scalar");
    let key = *signing_key.verifying_key();
    let token = "eyJhbGciOiJFUzI1NiJ9.e30.c2ln";
    let params = r#"("authorization" "atproto-space-audience");tag="atproto-space-credential""#;
    let accepted = [
        format!("Atproto-Space-Credential {token}"),
        format!("atproto-space-credential {token}"),
        format!("AtPrOtO-SpAcE-CrEdEnTiAl {token}"),
        format!("Atproto-Space-Credential  {token}"),
        format!("Atproto-Space-Credential\t{token}"),
    ];
    for authorization in accepted {
        let (input, signature) = sign_credential_params(&signing_key, &authorization, REPO, params);
        verify_space_credential(&input, &signature, &authorization, REPO, &key, None)
            .unwrap_or_else(|error| panic!("{authorization}: {error}"));
    }

    let rejected = [
        "Atproto-Space-Credential".to_string(),
        "Atproto-Space-Credential ".to_string(),
        format!("Atproto-Space-Credential {token} extra"),
        format!("Atproto-Space-Credential {token}\nnext"),
        "Atproto-Space-Credential \"quoted\"".to_string(),
        format!("Bearer {token}"),
        format!("Atproto-Space-Credential {token},"),
        format!("Atproto-Space-Credential {token}\u{7f}"),
    ];
    for authorization in rejected {
        let (input, signature) = sign_credential_params(&signing_key, &authorization, REPO, params);
        assert!(
            matches!(
                verify_space_credential(&input, &signature, &authorization, REPO, &key, None),
                Err(StarError::InvalidSignatureInput)
            ),
            "{authorization:?}"
        );
    }
}

#[test]
fn credential_binds_optional_keyid_to_expected_key() {
    let signing_key = SigningKey::from_slice(&[0x43u8; 32]).expect("fixed P-256 scalar");
    let key = *signing_key.verifying_key();
    let authorization = "Atproto-Space-Credential eyJhbGciOiJFUzI1NiJ9.e30.c2ln";
    let with_keyid = format!(
        r#"("authorization" "atproto-space-audience");keyid="{EPHEMERAL_KEY}";tag="atproto-space-credential""#
    );
    let (input, signature) = sign_credential_params(&signing_key, authorization, REPO, &with_keyid);
    verify_space_credential(
        &input,
        &signature,
        authorization,
        REPO,
        &key,
        Some(EPHEMERAL_KEY),
    )
    .expect("matching keyid");
    assert!(matches!(
        verify_space_credential(
            &input,
            &signature,
            authorization,
            REPO,
            &key,
            Some("did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2168"),
        ),
        Err(StarError::KeyIdMismatch)
    ));
    verify_space_credential(&input, &signature, authorization, REPO, &key, None)
        .expect("unbound verification");

    let params = r#"("authorization" "atproto-space-audience");tag="atproto-space-credential""#;
    let (input, signature) = sign_credential_params(&signing_key, authorization, REPO, params);
    verify_space_credential(
        &input,
        &signature,
        authorization,
        REPO,
        &key,
        Some(EPHEMERAL_KEY),
    )
    .expect("absent optional keyid");

    let malformed_keyid =
        r#"("authorization" "atproto-space-audience");keyid=42;tag="atproto-space-credential""#;
    let (input, signature) =
        sign_credential_params(&signing_key, authorization, REPO, malformed_keyid);
    assert!(matches!(
        verify_space_credential(
            &input,
            &signature,
            authorization,
            REPO,
            &key,
            Some(EPHEMERAL_KEY),
        ),
        Err(StarError::InvalidSignatureParameters)
    ));
}

#[test]
fn credential_ignores_uninterpreted_signature_parameters() {
    let signing_key = SigningKey::from_slice(&[0x42u8; 32]).expect("fixed P-256 scalar");
    let key = *signing_key.verifying_key();
    let authorization = "Atproto-Space-Credential eyJhbGciOiJFUzI1NiJ9.e30.c2ln";
    let params = [
        r#"("authorization" "atproto-space-audience");tag="atproto-space-credential";created=1700000000"#,
        r#"("authorization" "atproto-space-audience");created=1700000000;expires=1700000600;nonce="n";tag="atproto-space-credential""#,
        r#"("authorization" "atproto-space-audience");tag="atproto-space-credential";x-vendor="ignored""#,
        r#"("authorization" "atproto-space-audience");alg="ecdsa-p256-sha256";tag="atproto-space-credential";unknown-token=abc"#,
    ];
    for params in params {
        let (input, signature) = sign_credential_params(&signing_key, authorization, REPO, params);
        verify_space_credential(&input, &signature, authorization, REPO, &key, None)
            .unwrap_or_else(|error| panic!("{params}: {error}"));
    }

    let malformed_alg =
        r#"("authorization" "atproto-space-audience");alg=42;tag="atproto-space-credential""#;
    let (input, signature) =
        sign_credential_params(&signing_key, authorization, REPO, malformed_alg);
    assert!(matches!(
        verify_space_credential(&input, &signature, authorization, REPO, &key, None),
        Err(StarError::InvalidSignatureParameters)
    ));
}

#[test]
fn extracts_atproto_kem_key_from_did_document() {
    let keys = vectors();
    let public = keys["rfc9421"]["ecdsa_p256_sha256"]["public_key_sec1"]
        .as_str()
        .expect("public key");
    let public = hex::decode(public).expect("hex");
    let compressed = p256::PublicKey::from_sec1_bytes(&public)
        .expect("P-256")
        .to_sec1_point(true);
    let multikey = did_key_from_compressed(compressed.as_bytes())
        .strip_prefix("did:key:")
        .expect("did:key")
        .to_string();
    let document = json!({
        "id": REPO,
        "verificationMethod": [{
            "id": format!("{REPO}#atproto_kem"),
            "controller": REPO,
            "type": "Multikey",
            "publicKeyMultibase": multikey,
        }],
    });
    let key = extract_atproto_kem_key(&document, REPO).expect("extract");
    assert_eq!(
        key.did_key(),
        did_key_from_compressed(compressed.as_bytes())
    );

    let missing = json!({"id": REPO, "verificationMethod": []});
    assert!(matches!(
        extract_atproto_kem_key(&missing, REPO),
        Err(StarError::MissingKemKey)
    ));
    let wrong_controller = json!({
        "id": REPO,
        "verificationMethod": [{
            "id": format!("{REPO}#atproto_kem"),
            "controller": "did:plc:someone0000000000000000",
            "type": "Multikey",
            "publicKeyMultibase": multikey,
        }],
    });
    assert!(matches!(
        extract_atproto_kem_key(&wrong_controller, REPO),
        Err(StarError::InvalidKemKey)
    ));
}

#[test]
fn rejects_atproto_kem_methods_without_an_author_controller() {
    let multikey = EPHEMERAL_KEY.strip_prefix("did:key:").expect("did:key");
    let mut method = json!({
        "id": format!("{REPO}#atproto_kem"),
        "type": "Multikey",
        "publicKeyMultibase": multikey,
    });

    let document = json!({"id": REPO, "verificationMethod": [method]});
    assert!(matches!(
        extract_atproto_kem_key(&document, REPO),
        Err(StarError::InvalidKemKey)
    ));

    for controller in [json!(null), json!(123)] {
        method["controller"] = controller;
        let document = json!({"id": REPO, "verificationMethod": [method]});
        assert!(matches!(
            extract_atproto_kem_key(&document, REPO),
            Err(StarError::InvalidKemKey)
        ));
    }
}

#[test]
fn rejects_atproto_kem_documents_for_another_author() {
    let other_did = "did:plc:someone0000000000000000";
    let document = json!({
        "id": other_did,
        "verificationMethod": [{
            "id": format!("{other_did}#atproto_kem"),
            "controller": other_did,
            "type": "Multikey",
            "publicKeyMultibase": EPHEMERAL_KEY.strip_prefix("did:key:").expect("did:key"),
        }],
    });
    assert!(matches!(
        extract_atproto_kem_key(&document, REPO),
        Err(StarError::InvalidDidDocument)
    ));
}

#[test]
fn space_commit_headers_roundtrip_as_http_names() {
    let headers = SpaceCommitMacHeaders {
        signature_input: "a".to_string(),
        signature: "b".to_string(),
        atproto_space_commit: Some("c".to_string()),
        atproto_space_record: None,
    };
    let value = serde_json::to_value(&headers).expect("serialize");
    assert_eq!(value["Signature-Input"], "a");
    assert_eq!(value["Signature"], "b");
    assert_eq!(value["Atproto-Space-Commit"], "c");
    assert!(value.get("Atproto-Space-Record").is_none());
    let decoded: SpaceCommitMacHeaders = serde_json::from_value(value).expect("deserialize");
    assert_eq!(decoded, headers);
}

#[test]
fn space_type_lexicons_are_exact() {
    let castle: Value = serde_json::from_str(include_str!(
        "../../../lexicons/dev/keytog/castle_space.json"
    ))
    .expect("castle lexicon");
    assert_eq!(castle["lexicon"], 1);
    assert_eq!(castle["id"], "dev.keytog.castleSpace");
    assert_eq!(castle["defs"]["main"]["type"], "space");
    assert_eq!(castle["defs"]["main"]["key"], "any");
    assert_eq!(
        castle["defs"]["main"]["collections"],
        json!([
            "dev.keytog.castleHead",
            "dev.keytog.cenvelope",
            "dev.keytog.deviceEnvelope",
            "dev.keytog.pukRotation",
            "dev.keytog.castleEpochLink",
            "dev.keytog.citem",
            "dev.keytog.grant"
        ])
    );

    let keep: Value =
        serde_json::from_str(include_str!("../../../lexicons/dev/keytog/keep_space.json"))
            .expect("keep lexicon");
    assert_eq!(keep["lexicon"], 1);
    assert_eq!(keep["id"], "dev.keytog.keepSpace");
    assert_eq!(keep["defs"]["main"]["type"], "space");
    assert_eq!(keep["defs"]["main"]["key"], "literal:self");
    assert_eq!(
        keep["defs"]["main"]["collections"],
        json!([
            "dev.keytog.keepHead",
            "dev.keytog.keepIndex",
            "dev.keytog.kenvelope",
            "dev.keytog.keepEpochLink",
            "dev.keytog.kitem"
        ])
    );

    for lexicon in [castle, keep] {
        for collection in lexicon["defs"]["main"]["collections"]
            .as_array()
            .expect("collections")
        {
            let collection = collection.as_str().expect("string");
            assert!(!collection.contains('*'), "wildcard collection");
            assert!(collection.starts_with("dev.keytog."));
        }
    }
}

#[test]
fn star_limits_reject_zero_and_excessive_values() {
    let zero = StarLimits {
        max_records: 0,
        ..StarLimits::default()
    };
    assert!(matches!(zero.validate(), Err(StarError::InvalidLimits)));
    let excessive = StarLimits {
        max_value_bytes: usize::MAX,
        ..StarLimits::default()
    };
    assert!(matches!(
        excessive.validate(),
        Err(StarError::InvalidLimits)
    ));
}

#[test]
fn space_mac_request_format_and_optional_key_id_binding() {
    assert_eq!(
        format_space_mac_request(MacProfile::Commit, EPHEMERAL_KEY).expect("request"),
        format!(
            "mac=(\"atproto-space-commit\";sf);keyid=\"{EPHEMERAL_KEY}\";tag=\"atproto-space-commit\""
        )
    );
    assert!(matches!(
        format_space_mac_request(MacProfile::Commit, "not-a-did-key"),
        Err(StarError::InvalidDidKey)
    ));

    let secret = [0x42u8; 32];
    let header = commit_header([0u8; 32], REPO, SPACE, REV);
    let (input, signature) = sign_hmac_sha256(
        MacProfile::Commit,
        &header,
        &secret,
        Some(EPHEMERAL_KEY),
        "mac",
    )
    .expect("sign");
    verify_hmac_sha256_with_key_id(
        MacProfile::Commit,
        &input,
        &signature,
        &header,
        &secret,
        Some(EPHEMERAL_KEY),
    )
    .expect("matching keyid");
    assert!(matches!(
        verify_hmac_sha256_with_key_id(
            MacProfile::Commit,
            &input,
            &signature,
            &header,
            &secret,
            Some("did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2168"),
        ),
        Err(StarError::KeyIdMismatch)
    ));
    verify_hmac_sha256_with_key_id(
        MacProfile::Commit,
        &input,
        &signature,
        &header,
        &secret,
        None,
    )
    .expect("no expected keyid");

    let (input_without, signature_without) =
        sign_hmac_sha256(MacProfile::Commit, &header, &secret, None, "mac").expect("sign");
    verify_hmac_sha256_with_key_id(
        MacProfile::Commit,
        &input_without,
        &signature_without,
        &header,
        &secret,
        Some(EPHEMERAL_KEY),
    )
    .expect("absent optional keyid");

    let malformed_keyid = r#"mac=("atproto-space-commit";sf);keyid=42;tag="atproto-space-commit""#;
    assert!(matches!(
        verify_hmac_sha256_with_key_id(
            MacProfile::Commit,
            malformed_keyid,
            &signature,
            &header,
            &secret,
            Some(EPHEMERAL_KEY),
        ),
        Err(StarError::InvalidSignatureParameters)
    ));
}

#[test]
fn repo_star_verification_binds_the_optional_key_id() {
    let secret = Zeroizing::new([0x19u8; 32]);
    let (bytes, data) = build_repo(&records(), None, REPO, SPACE, REV);
    let header = commit_header(data, REPO, SPACE, REV);
    let headers = signed_headers(&header, &secret, Some(EPHEMERAL_KEY));

    verify_space_repo_star_with_key_id(
        &bytes,
        REPO,
        SPACE,
        &headers,
        &secret,
        Some(EPHEMERAL_KEY),
        &StarLimits::default(),
    )
    .expect("matching keyid");
    assert!(matches!(
        verify_space_repo_star_with_key_id(
            &bytes,
            REPO,
            SPACE,
            &headers,
            &secret,
            Some("did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2168"),
            &StarLimits::default(),
        ),
        Err(StarError::KeyIdMismatch)
    ));

    let headers_without = signed_headers(&header, &secret, None);
    verify_space_repo_star_with_key_id(
        &bytes,
        REPO,
        SPACE,
        &headers_without,
        &secret,
        Some(EPHEMERAL_KEY),
        &StarLimits::default(),
    )
    .expect("absent optional keyid");
    assert!(matches!(
        verify_space_repo_star_with_key_id(
            &bytes,
            REPO,
            SPACE,
            &headers,
            &Zeroizing::new([0x20u8; 32]),
            Some(EPHEMERAL_KEY),
            &StarLimits::default(),
        ),
        Err(StarError::MacMismatch)
    ));
}
