#![no_main]

use keytog_atproto::oauth::parse_token_response;
use keytog_atproto::space::{CASTLE_SPACE_TYPE, KEEP_SPACE_TYPE, SpaceMember, SpacePolicy};
use keytog_atproto::space_scope;
use libfuzzer_sys::fuzz_target;

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap_or_default()
}

fuzz_target!(|data: &[u8]| {
    let _ = parse_token_response(data);

    if let Ok(policy) = serde_json::from_slice::<SpacePolicy>(data) {
        let _ = policy.validate_for_type(KEEP_SPACE_TYPE);
        let _ = policy.validate_for_type(CASTLE_SPACE_TYPE);
    }

    if let Ok(member) = serde_json::from_slice::<SpaceMember>(data) {
        let _ = SpaceMember::new(member.did.as_str(), member.read, member.write);
    }

    // OAuth `space:` scope construction. Fields are NUL-separated so the fuzzer
    // can drive every validated component without inventing a JSON schema.
    let fields: Vec<&str> = data.split(|byte| *byte == 0).map(text).collect();
    if let Some(head) = fields.get(..3) {
        let tail = fields.get(3..).unwrap_or_default();
        let _ = space_scope(head[0], head[1], head[2], tail, tail, tail);
    }
});
