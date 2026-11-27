#![no_main]

use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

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

fn runtime() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("fuzz runtime must initialize")
    })
}

/// A unique replica root removed when the iteration finishes.
struct TempReplica(PathBuf);

impl TempReplica {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "keytog-fuzz-local-archive-{}-{counter}",
            std::process::id()
        ));
        // A previous process with a reused pid may have left this root behind.
        let _ = std::fs::remove_dir_all(&path);
        Self(path)
    }
}

impl Drop for TempReplica {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fuzz_target!(|data: &[u8]| {
    let limits = LocalRecordArchiveLimits::new(
        MAX_ARCHIVE_BYTES,
        MAX_RECORDS,
        MAX_RECORD_DEPTH,
        MAX_RECORD_NODES,
    )
    .expect("fixed archive limits");
    let directory = TempReplica::new();
    let adapter = runtime()
        .block_on(LocalReplicaAdapter::open(
            &directory.0,
            REPOSITORY_DID,
            VAULT_ID,
        ))
        .expect("fuzz replica must initialize");
    let archive = LocalRecordArchive {
        format: LocalRecordArchiveFormat::LocalRecordArchiveV1,
        bytes: data.to_vec(),
    };
    let _ = runtime().block_on(adapter.import_records(&archive, &limits));
});
