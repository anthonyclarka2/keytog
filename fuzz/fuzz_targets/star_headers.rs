#![no_main]

use keytog_core::star::{
    MacProfile, SpaceCommitMacHeaders, StarLimits, verify_hmac_sha256, verify_space_commit_mac,
    verify_space_record_mac, verify_space_repo_star,
};
use libfuzzer_sys::fuzz_target;
use zeroize::Zeroizing;

const REPOSITORY_DID: &str = "did:plc:alice00000000000000000";
const SPACE: &str = "at://did:web:forum.example/space/com.example.forum/general";
const SECRET: [u8; 32] = [0x11; 32];
const EXPECTED_RECORD_URI: &str =
    "at://did:plc:alice00000000000000000/dev.keytog.citem/aaaaaaaaaaaaaaaaaaaaaaaaaa";
const EXPECTED_RECORD_CID: &str = "bafyreia6qa2teau3eqtzgzkxd3t6ngel5ndtdl7o2nqv22a4mrmer6qq3i";

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap_or_default()
}

/// Splits one fuzz input into archive bytes and RFC 9421 header values.
///
/// Layout: a big-endian `u32` archive length, the archive bytes, then
/// NUL-separated `Signature-Input`, `Signature`, and `Atproto-Space-Commit`
/// values. A declared length past the input clamps to the remaining bytes so
/// arbitrary inputs still explore the archive parser.
fn split_input(data: &[u8]) -> (&[u8], SpaceCommitMacHeaders) {
    let Some(prefix) = data.get(..4) else {
        return (
            data,
            SpaceCommitMacHeaders {
                signature_input: String::new(),
                signature: String::new(),
                atproto_space_commit: Some(String::new()),
                atproto_space_record: None,
            },
        );
    };
    let declared = u32::from_be_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]) as usize;
    let rest = data.get(4..).unwrap_or_default();
    let archive_len = declared.min(rest.len());
    let (archive, header_bytes) = rest.split_at(archive_len);

    let mut fields = header_bytes.splitn(3, |byte| *byte == 0);
    let signature_input = text(fields.next().unwrap_or_default());
    let signature = text(fields.next().unwrap_or_default());
    let commit = text(fields.next().unwrap_or_default());
    (
        archive,
        SpaceCommitMacHeaders {
            signature_input: signature_input.to_string(),
            signature: signature.to_string(),
            atproto_space_commit: Some(commit.to_string()),
            atproto_space_record: None,
        },
    )
}

fuzz_target!(|data: &[u8]| {
    let secret = Zeroizing::new(SECRET);
    let limits = StarLimits::default();
    let (archive, headers) = split_input(data);
    let commit_header = headers.atproto_space_commit.as_deref().unwrap_or_default();

    // Archive framing, metadata, commit MAC, records, and LtHash. A seed with a
    // valid MAC under SECRET reaches the records section.
    let _ = verify_space_repo_star(archive, REPOSITORY_DID, SPACE, &headers, &secret, &limits);

    let _ = verify_hmac_sha256(
        MacProfile::Commit,
        &headers.signature_input,
        &headers.signature,
        commit_header,
        &SECRET,
    );
    let _ = verify_hmac_sha256(
        MacProfile::Record,
        &headers.signature_input,
        &headers.signature,
        commit_header,
        &SECRET,
    );

    let _ = verify_space_commit_mac(&headers, &SECRET);
    let _ = headers.key_id("mac");

    let record_headers = SpaceCommitMacHeaders {
        signature_input: headers.signature_input.clone(),
        signature: headers.signature.clone(),
        atproto_space_commit: None,
        atproto_space_record: Some(commit_header.to_string()),
    };
    let _ = verify_space_record_mac(
        &record_headers,
        EXPECTED_RECORD_URI,
        EXPECTED_RECORD_CID,
        &SECRET,
    );
    let _ = record_headers.key_id(MacProfile::Record.tag());
});
