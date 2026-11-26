#![no_main]

use keytog_core::castle::CastlePayloadHeader;
use keytog_core::keep::{KeepIndexPayloadV1, KeepPayloadHeader};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = CastlePayloadHeader::decode(data);
    let _ = KeepPayloadHeader::decode(data);
    let _ = KeepIndexPayloadV1::decode(data);
});
