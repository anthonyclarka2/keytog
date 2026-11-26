#![no_main]

use keytog_core::backup::{BackupLimits, BackupManifest};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(manifest) = serde_json::from_slice::<BackupManifest>(data) {
        let _ = manifest.validate_with(&BackupLimits::DEFAULT);
    }
});
