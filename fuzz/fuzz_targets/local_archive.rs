#![no_main]

use std::sync::{Mutex, OnceLock};

use keytog_atproto::local::{
    LocalRecordArchive, LocalRecordArchiveFormat, LocalRecordArchiveLimits, LocalReplicaAdapter,
};
use libfuzzer_sys::fuzz_target;
use tokio::runtime::Runtime;

const REPOSITORY_DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const VAULT_ID: &str = "0192f03a-7c8b-7000-8000-112233445566";
const MAX_ARCHIVE_BYTES: usize = 4 * 1024 * 1024;
const MAX_RECORDS: usize = 64;
const MAX_RECORD_DEPTH: usize = 32;
const MAX_RECORD_NODES: usize = 4096;

fn runtime() -> Option<&'static Runtime> {
    static RUNTIME: OnceLock<Option<Runtime>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()
        })
        .as_ref()
}

fn adapter() -> Option<&'static Mutex<LocalReplicaAdapter>> {
    static ADAPTER: OnceLock<Option<Mutex<LocalReplicaAdapter>>> = OnceLock::new();
    ADAPTER
        .get_or_init(|| {
            let runtime = runtime()?;
            let root = std::env::temp_dir()
                .join(format!("keytog-fuzz-local-archive-{}", std::process::id()));
            runtime
                .block_on(LocalReplicaAdapter::open(&root, REPOSITORY_DID, VAULT_ID))
                .ok()
                .map(Mutex::new)
        })
        .as_ref()
}

fuzz_target!(|data: &[u8]| {
    let Some(runtime) = runtime() else {
        return;
    };
    let Some(adapter) = adapter() else {
        return;
    };
    let Ok(adapter) = adapter.lock() else {
        return;
    };
    let Ok(limits) = LocalRecordArchiveLimits::new(
        MAX_ARCHIVE_BYTES,
        MAX_RECORDS,
        MAX_RECORD_DEPTH,
        MAX_RECORD_NODES,
    ) else {
        return;
    };
    let archive = LocalRecordArchive {
        format: LocalRecordArchiveFormat::LocalRecordArchiveV1,
        bytes: data.to_vec(),
    };
    let _ = runtime.block_on(adapter.import_records(&archive, &limits));
});
