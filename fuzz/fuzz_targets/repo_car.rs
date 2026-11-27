#![no_main]

use keytog_core::car::{CarLimits, RepoVerifyingKey, verify_repo_car};
use libfuzzer_sys::fuzz_target;

const REPOSITORY_DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";

/// W3C P-256 `did:key` example used as the fixed verifying key. Verification
/// still fails for arbitrary bytes; the key only removes key parsing from the
/// input space.
const REPO_DID_KEY: &str = "did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169";

fuzz_target!(|data: &[u8]| {
    let Ok(key) = RepoVerifyingKey::from_did_key(REPO_DID_KEY) else {
        return;
    };
    let limits = CarLimits::default();
    let _ = verify_repo_car(data, REPOSITORY_DID, &key, &limits);
});
