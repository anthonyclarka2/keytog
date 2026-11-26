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

fuzz_target!(|data: &[u8]| {
    let secret = Zeroizing::new(SECRET);
    let limits = StarLimits::default();
    let no_headers = SpaceCommitMacHeaders {
        signature_input: String::new(),
        signature: String::new(),
        atproto_space_commit: None,
        atproto_space_record: None,
    };

    // Archive framing and metadata parsing. Header parsing is reached only after
    // the archive metadata matches; the direct header checks below cover it.
    let _ = verify_space_repo_star(data, REPOSITORY_DID, SPACE, &no_headers, &secret, &limits);

    let mut fields = data.splitn(3, |byte| *byte == 0);
    let signature_input = text(fields.next().unwrap_or_default());
    let signature = text(fields.next().unwrap_or_default());
    let header = text(fields.next().unwrap_or_default());

    let _ = verify_hmac_sha256(
        MacProfile::Commit,
        signature_input,
        signature,
        header,
        &SECRET,
    );
    let _ = verify_hmac_sha256(
        MacProfile::Record,
        signature_input,
        signature,
        header,
        &SECRET,
    );

    let commit_headers = SpaceCommitMacHeaders {
        signature_input: signature_input.to_string(),
        signature: signature.to_string(),
        atproto_space_commit: Some(header.to_string()),
        atproto_space_record: None,
    };
    let _ = verify_space_commit_mac(&commit_headers, &SECRET);
    let _ = commit_headers.key_id("mac");

    let record_headers = SpaceCommitMacHeaders {
        signature_input: signature_input.to_string(),
        signature: signature.to_string(),
        atproto_space_commit: None,
        atproto_space_record: Some(header.to_string()),
    };
    let _ = verify_space_record_mac(
        &record_headers,
        EXPECTED_RECORD_URI,
        EXPECTED_RECORD_CID,
        &SECRET,
    );
    let _ = record_headers.key_id(MacProfile::Record.tag());
});
