//! Ignored live-PDS smoke test.
//!
//! Run only against a dedicated test account:
//!
//! ```sh
//! KEYTOG_TEST_PDS_URL=https://bsky.social \
//! KEYTOG_TEST_PDS_IDENTIFIER=alice.example \
//! KEYTOG_TEST_PDS_EXPECTED_DID=did:plc:replace-with-dedicated-test-did \
//! KEYTOG_TEST_PDS_APP_PASSWORD_FILE="$HOME/.config/keytog/test-pds-app-password" \
//!   cargo test -p keytog-atproto --test live_pds -- --ignored --nocapture
//! ```
//!
//! The environment contains a path to a protected password file, never the
//! password itself. Blob deletion is best-effort: the PDS garbage-collects an
//! unreferenced blob after its grace window.

use std::error::Error;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use keytog_atproto::{
    AnchorPublisher, BlobRef, CastleKeySource, CastleLoadLimits, CastleRepository, CastleUpdate,
    FileAnchorPublisher, FileCastleHeadStore, FileKeepHeadStore, FileKeepIndexStore, KeepKeySource,
    KeepLoadLimits, KeepRepository, KeepUpdate, LiveKeepObjects, PdsConfig, PublicPdsAdapter,
    ResponseLimits, StorageAdapter, StorageError, TownLoadLimits, TownRepository,
    store_blob_with_mime_gate, store_object_with_fixed_mime_attempts,
};
use keytog_core::castle::{
    CASTLE_EPOCH_LINK_TYPE, CASTLE_HEAD_TYPE, CENVELOPE_TYPE, CITEM_TYPE, CastleDevice, CastleHead,
    CastleId, CastleMember, CastlePayloadHeader, CastleRotationParams, Cenvelope, Citem,
    DEVICE_ENVELOPE_TYPE, DeviceEnvelope, DeviceSigningKey, DeviceWrapKey, Puk,
};
use keytog_core::container::{ObjectContext, ObjectId, VaultId, ZoneId, open_object, seal_object};
use keytog_core::keys::{EpochKey, ObjectDek};
use keytog_core::town::{
    ENTRY_TYPE, MANIFEST_TYPE, PublisherDelegation, PublisherSigningKey, TOWN_HEAD_TYPE,
    TakSigningKey, TownAnchor, TownHead, TownManifest, TownTrustPin, TownWriter,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

const TEST_COLLECTION: &str = "dev.keytog.test";

#[tokio::test]
#[ignore = "requires KEYTOG_TEST_PDS_* and a dedicated test account"]
async fn live_pds_smoke() -> Result<(), Box<dyn Error>> {
    let Some(url) = std::env::var("KEYTOG_TEST_PDS_URL").ok() else {
        eprintln!("skip: KEYTOG_TEST_PDS_URL is unset");
        return Ok(());
    };
    let Some(identifier) = std::env::var("KEYTOG_TEST_PDS_IDENTIFIER").ok() else {
        eprintln!("skip: KEYTOG_TEST_PDS_IDENTIFIER is unset");
        return Ok(());
    };
    let Some(expected_did) = std::env::var("KEYTOG_TEST_PDS_EXPECTED_DID").ok() else {
        eprintln!("skip: KEYTOG_TEST_PDS_EXPECTED_DID is unset");
        return Ok(());
    };
    let Some(password_path) = std::env::var("KEYTOG_TEST_PDS_APP_PASSWORD_FILE").ok() else {
        eprintln!("skip: KEYTOG_TEST_PDS_APP_PASSWORD_FILE is unset");
        return Ok(());
    };
    let password_path = PathBuf::from(password_path);
    check_password_file(&password_path)?;
    // Move the raw file contents straight into the zeroizing buffer, then
    // trim in place: no unzeroized intermediate ever holds the password.
    let mut password = Zeroizing::new(std::fs::read_to_string(&password_path)?);
    let leading = password.len() - password.trim_start().len();
    password.drain(..leading);
    let end = password.trim_end().len();
    password.truncate(end);
    if password.is_empty() {
        return Err("app password file is empty".into());
    }

    let limits = ResponseLimits::new(8 * 1024 * 1024, 4 * 1024 * 1024, 64 * 1024 * 1024)?;
    let adapter = PublicPdsAdapter::login(PdsConfig::new(
        &url,
        &identifier,
        password.as_str(),
        &expected_did,
        limits,
        false,
    )?)
    .await?;
    assert_eq!(adapter.repository_did(), expected_did);

    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    blob_smoke(&adapter, now).await?;
    town_smoke(&adapter, &expected_did, now).await?;
    castle_smoke(&adapter, &expected_did, now).await?;
    Ok(())
}

async fn blob_smoke(adapter: &PublicPdsAdapter, now: u64) -> Result<(), Box<dyn Error>> {
    let dek = ObjectDek::generate()?;
    let context = ObjectContext {
        vault_id: VaultId::new([0x42; 16]),
        zone_id: ZoneId::Castle,
        epoch: 1,
        object_id: ObjectId::new([0x24; 16]),
    };
    let plaintext = vec![0xA5u8; 1_000_000];
    let mut sealer = || -> Result<Vec<u8>, StorageError> {
        let sealed = seal_object(&plaintext, &dek, &context)
            .map_err(|_| StorageError::Config("sealing failed"))?;
        sealed
            .into_chunks()
            .into_iter()
            .next()
            .ok_or(StorageError::Config("sealed object has no chunks"))
    };
    let blob = store_blob_with_mime_gate(adapter, &mut sealer, 3).await?;
    assert_eq!(blob.mime_type, "application/octet-stream");
    assert_eq!(blob.size, 1_048_576);

    let rkey = format!("live-{}-{now}", std::process::id());
    let created = adapter
        .create_record(
            TEST_COLLECTION,
            &rkey,
            &json!({
                "$type": TEST_COLLECTION,
                "blob": blob.to_value(),
            }),
        )
        .await?;
    assert!(!created.cid.is_empty());

    let stored = adapter
        .get_record(TEST_COLLECTION, &rkey)
        .await?
        .ok_or("blob record missing after create")?;
    let stored_blob = BlobRef::from_value(&stored.value["blob"])?;
    assert_eq!(stored_blob.cid, blob.cid);
    assert_eq!(stored_blob.size, blob.size);
    let bytes = adapter.get_blob(&stored_blob.cid).await?;
    let opened = open_object(&[bytes], &dek, &context)?;
    assert_eq!(opened.as_slice(), plaintext.as_slice());

    adapter.delete_record(TEST_COLLECTION, &rkey).await?;
    Ok(())
}

async fn castle_smoke(
    adapter: &PublicPdsAdapter,
    repository_did: &str,
    now: u64,
) -> Result<(), Box<dyn Error>> {
    let vault = VaultId::new([0x43; 16]);
    let tak = TakSigningKey::generate()?;
    let pin = TownTrustPin::new(repository_did, vault, &tak.did_key())?;
    let puk = Puk::from_seed(&[0x51; 32]);
    let principal = CastleMember::new(
        CastleId::from_bytes([0x51; 16]),
        CastleId::from_bytes([0x52; 16]),
        &puk.public_key(),
        1,
        1,
    );
    let signing = DeviceSigningKey::from_seed(&[0x53; 32])?;
    let wrapping = DeviceWrapKey::from_seed(&[0x54; 32]);
    let device = CastleDevice::new(
        CastleId::from_bytes([0x55; 16]),
        principal.member_id(),
        &signing.public_key(),
        &wrapping.public_key(),
        1,
    );
    let head = CastleHead::genesis(&pin, &tak, principal.clone(), vec![device.clone()])?;
    let epoch_key = EpochKey::generate(1)?;
    let verified = head.verified(&pin)?;
    let cenvelopes = vec![Cenvelope::seal(
        &pin,
        &verified,
        &signing,
        principal.member_id(),
        &epoch_key,
    )?];
    let device_envelopes = vec![DeviceEnvelope::seal(
        &pin,
        &verified,
        &signing,
        device.device_id(),
        &puk,
    )?];
    let checkpoint_path = std::env::temp_dir().join(format!(
        "keytog-live-castle-{}-{now}.jsonl",
        std::process::id()
    ));
    let checkpoint = FileCastleHeadStore::open(&checkpoint_path, &pin).await?;
    CastleRepository::initialize(
        adapter,
        &pin,
        &checkpoint,
        &head,
        &cenvelopes,
        &device_envelopes,
        &[],
    )
    .await?;
    let limits = CastleLoadLimits::default();
    let state = CastleRepository::load_state(adapter, &pin, &checkpoint, &limits).await?;
    let checked = state.require_checked()?;

    let object_id = CastleId::from_bytes([0x56; 16]);
    let dek = ObjectDek::generate()?;
    let mut header = CastlePayloadHeader::from_unix(now, "file")?;
    header.name = Some("live-castle.txt".to_string());
    let plaintext = header.encode_with_content(b"live castle object")?;
    let context = ObjectContext {
        vault_id: pin.vault_id(),
        zone_id: ZoneId::Castle,
        epoch: 1,
        object_id: ObjectId::new(*object_id.as_bytes()),
    };
    let blobs = {
        let mut sealer = || {
            seal_object(&plaintext, &dek, &context)
                .map(keytog_core::container::SealedObject::into_chunks)
                .map_err(|_| StorageError::Config("castle sealing failed"))
        };
        store_object_with_fixed_mime_attempts(adapter, &mut sealer, 3).await?
    };
    let item = Citem::seal(
        &pin, &verified, &signing, object_id, &epoch_key, &dek, blobs,
    )?;
    CastleRepository::append_item(adapter, &pin, &checked, &item).await?;

    let next_key = EpochKey::from_bytes(2, [0x57; 32]);
    let plan = verified.rotate_epoch(CastleRotationParams {
        trust_pin: &pin,
        tak: &tak,
        principal_signer: &signing,
        current_epoch_key: &epoch_key,
        next_epoch_key: &next_key,
    })?;
    CastleRepository::update_head(
        adapter,
        &pin,
        &checkpoint,
        &checked,
        CastleUpdate {
            head: plan.head(),
            cenvelopes: plan.cenvelopes(),
            device_envelopes: &[],
            rotations: &[],
            epoch_links: std::slice::from_ref(plan.epoch_link()),
        },
    )
    .await?;
    let state = CastleRepository::load_state(adapter, &pin, &checkpoint, &limits).await?;
    let object = CastleRepository::load_object(
        adapter,
        &pin,
        &state,
        &item.rkey().to_text(),
        &CastleKeySource {
            epoch_key: &next_key,
            member_id: principal.member_id(),
            puk: &puk,
        },
        &limits,
    )
    .await?;
    assert_eq!(object.content(), b"live castle object");

    let _ = adapter
        .delete_record(CITEM_TYPE, &item.rkey().to_text())
        .await;
    for envelope in &cenvelopes {
        let _ = adapter
            .delete_record(CENVELOPE_TYPE, &envelope.rkey().to_text())
            .await;
    }
    for envelope in &device_envelopes {
        let _ = adapter
            .delete_record(DEVICE_ENVELOPE_TYPE, &envelope.rkey().to_text())
            .await;
    }
    let _ = adapter
        .delete_record(CASTLE_EPOCH_LINK_TYPE, &plan.epoch_link().rkey().to_text())
        .await;
    let _ = adapter.delete_record(CASTLE_HEAD_TYPE, "self").await;
    let _ = std::fs::remove_file(checkpoint_path);
    Ok(())
}

async fn town_smoke(
    adapter: &PublicPdsAdapter,
    repository_did: &str,
    now: u64,
) -> Result<(), Box<dyn Error>> {
    let vault = VaultId::new([0x42; 16]);
    let tak = TakSigningKey::generate()?;
    let publisher = PublisherSigningKey::generate()?;
    let pin = TownTrustPin::new(repository_did, vault, &tak.did_key())?;
    let vault_text = pin.vault_id_text().to_string();
    let load_limits = TownLoadLimits::new(100, 10_000, 16 * 1024 * 1024, 64, 100_000)?;
    cleanup_vault(adapter, &vault_text, &load_limits).await?;

    let delegation = PublisherDelegation::new(
        vault,
        repository_did,
        &publisher.public_key(),
        now.saturating_sub(60),
        now + 3_600,
        &tak,
    )?;
    let manifest = TownManifest::new(&pin, 1, now, &tak, vec![delegation])?;
    let genesis = TownHead::genesis(&manifest, &pin, now, &tak)?;
    TownRepository::initialize(adapter, &pin, &manifest, &genesis).await?;

    let mut writer = TownWriter::with_publisher(manifest.clone(), pin.clone(), &publisher)?;
    let (entry, head) = writer.append(
        &genesis,
        json!({"$type": "dev.keytog.test.note", "text": "live smoke"}),
        now + 1,
    )?;
    TownRepository::append(adapter, &pin, &entry, &head).await?;

    let anchor_path = std::env::temp_dir().join(format!(
        "keytog-live-anchors-{}-{now}.jsonl",
        std::process::id()
    ));
    let anchors = FileAnchorPublisher::open(&anchor_path).await?;
    let anchor = TownAnchor::new(&manifest, &head, &pin, now + 2, &tak)?;
    anchors.append(&anchor).await?;
    let summary = TownRepository::load(adapter, &anchors, &pin, &load_limits).await?;
    assert_eq!(summary.manifest_seq, 1);
    assert_eq!(summary.entry_seq, 1);
    assert_eq!(summary.entry_count, 1);
    assert!(summary.rollback_checked);

    let _ = adapter.delete_record(ENTRY_TYPE, entry.rkey()).await;
    let _ = adapter.delete_record(TOWN_HEAD_TYPE, "self").await;
    let _ = adapter.delete_record(MANIFEST_TYPE, "self").await;
    let _ = std::fs::remove_file(anchor_path);
    Ok(())
}

async fn cleanup_vault(
    adapter: &PublicPdsAdapter,
    vault_text: &str,
    limits: &TownLoadLimits,
) -> Result<(), Box<dyn Error>> {
    for collection in [MANIFEST_TYPE, TOWN_HEAD_TYPE, ENTRY_TYPE] {
        let mut cursor: Option<String> = None;
        loop {
            let page = adapter
                .list_records(collection, cursor.as_deref(), limits.page_size)
                .await?;
            for record in &page.records {
                if record.value.get("vaultId").and_then(Value::as_str) == Some(vault_text) {
                    let rkey = record
                        .uri
                        .rsplit('/')
                        .next()
                        .ok_or("record URI has no rkey")?;
                    let _ = adapter.delete_record(collection, rkey).await;
                }
            }
            match page.cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
    }
    Ok(())
}

fn check_password_file(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    let metadata = std::fs::metadata(path)?;
    if !metadata.is_file() {
        return Err("app password path is not a file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "app password file must be owner-only",
            )
            .into());
        }
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires KEYTOG_TEST_PDS_* and a dedicated test account"]
async fn live_pds_keep_smoke() -> Result<(), Box<dyn Error>> {
    let Some(url) = std::env::var("KEYTOG_TEST_PDS_URL").ok() else {
        eprintln!("skip: KEYTOG_TEST_PDS_URL is unset");
        return Ok(());
    };
    let Some(identifier) = std::env::var("KEYTOG_TEST_PDS_IDENTIFIER").ok() else {
        eprintln!("skip: KEYTOG_TEST_PDS_IDENTIFIER is unset");
        return Ok(());
    };
    let Some(expected_did) = std::env::var("KEYTOG_TEST_PDS_EXPECTED_DID").ok() else {
        eprintln!("skip: KEYTOG_TEST_PDS_EXPECTED_DID is unset");
        return Ok(());
    };
    let Some(password_path) = std::env::var("KEYTOG_TEST_PDS_APP_PASSWORD_FILE").ok() else {
        eprintln!("skip: KEYTOG_TEST_PDS_APP_PASSWORD_FILE is unset");
        return Ok(());
    };
    let password_path = PathBuf::from(password_path);
    check_password_file(&password_path)?;
    // Move the raw file contents straight into the zeroizing buffer, then
    // trim in place: no unzeroized intermediate ever holds the password.
    let mut password = Zeroizing::new(std::fs::read_to_string(&password_path)?);
    let leading = password.len() - password.trim_start().len();
    password.drain(..leading);
    let end = password.trim_end().len();
    password.truncate(end);
    if password.is_empty() {
        return Err("app password file is empty".into());
    }
    let limits = ResponseLimits::new(8 * 1024 * 1024, 4 * 1024 * 1024, 64 * 1024 * 1024)?;
    let adapter = Arc::new(
        PublicPdsAdapter::login(PdsConfig::new(
            &url,
            &identifier,
            password.as_str(),
            &expected_did,
            limits,
            false,
        )?)
        .await?,
    );
    keep_smoke(&adapter, &expected_did).await
}

/// Records and local logs created by the Keep live smoke test. Dropping the
/// guard removes local files immediately and performs best-effort remote
/// deletes on a dedicated runtime, so every success and failure path cleans up
/// before the test returns.
struct KeepSmokeCleanup {
    adapter: Arc<PublicPdsAdapter>,
    records: Vec<(String, String)>,
    files: Vec<PathBuf>,
}

impl KeepSmokeCleanup {
    fn new(adapter: &Arc<PublicPdsAdapter>) -> Self {
        Self {
            adapter: Arc::clone(adapter),
            records: Vec::new(),
            files: Vec::new(),
        }
    }

    fn record(&mut self, collection: &str, rkey: &str) {
        let record = (collection.to_string(), rkey.to_string());
        if !self.records.contains(&record) {
            self.records.push(record);
        }
    }

    fn file(&mut self, path: PathBuf) {
        self.files.push(path);
    }
}

impl Drop for KeepSmokeCleanup {
    fn drop(&mut self) {
        for path in &self.files {
            let _ = std::fs::remove_file(path);
        }
        if self.records.is_empty() {
            return;
        }

        // `Drop` cannot await, so run the deletes on a helper thread with its
        // own runtime. Joining guarantees cleanup completes on every exit path;
        // per-delete timeouts bound the wait when the PDS is unavailable.
        let adapter = Arc::clone(&self.adapter);
        let records = std::mem::take(&mut self.records);
        let handle = std::thread::spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            runtime.block_on(async move {
                let mut tasks = tokio::task::JoinSet::new();
                for (collection, rkey) in records {
                    let adapter = Arc::clone(&adapter);
                    tasks.spawn(async move {
                        let _ = tokio::time::timeout(
                            std::time::Duration::from_secs(20),
                            adapter.delete_record(&collection, &rkey),
                        )
                        .await;
                    });
                }
                while tasks.join_next().await.is_some() {}
            });
        });
        let _ = handle.join();
    }
}

async fn keep_smoke(
    adapter: &Arc<PublicPdsAdapter>,
    repository_did: &str,
) -> Result<(), Box<dyn Error>> {
    let mut cleanup = KeepSmokeCleanup::new(adapter);
    let adapter: &PublicPdsAdapter = adapter.as_ref();

    use keytog_core::keep::{
        KEEP_HEAD_TYPE, KEEP_INDEX_TYPE, KENVELOPE_TYPE, KeepDevice, KeepGenesis, KeepId,
        KeepIndex, KeepIndexEntry, KeepIndexPayloadV1, KeepPayloadHeader, Kitem, SINGLETON_RKEY,
    };

    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    // A fresh vault per run prevents collisions and stale singleton records
    // from a previous failed run from poisoning this one.
    let vault = VaultId::new(*KeepId::generate()?.as_bytes());
    let principal = DeviceSigningKey::generate()?;
    let wrapping = DeviceWrapKey::generate()?;
    let device = KeepDevice::new(
        KeepId::generate()?,
        &principal.public_key(),
        &wrapping.public_key(),
        1,
    );
    let plan = KeepGenesis::generate(repository_did, vault, &principal, vec![device])?;
    let pin = plan.pin().clone();
    let epoch_key =
        EpochKey::from_bytes(plan.epoch_key().epoch(), *plan.epoch_key().expose_secret());
    let verified = plan.head().verified(&pin)?;

    // The genesis index is an empty KIP1 object through the fixed-attempt gate.
    let index_dek = ObjectDek::generate()?;
    let plaintext = KeepIndexPayloadV1::encode(Vec::new())?;
    let context = ObjectContext {
        vault_id: vault,
        zone_id: ZoneId::Keep,
        epoch: 1,
        object_id: KeepIndex::object_id(1),
    };
    let blobs = store_object_with_fixed_mime_attempts(
        adapter,
        || {
            let sealed = seal_object(&plaintext, &index_dek, &context)
                .map_err(|_| StorageError::Config("keep index sealing failed"))?;
            Ok(sealed.into_chunks())
        },
        3,
    )
    .await?;
    let index = KeepIndex::seal(
        &pin, &verified, &principal, 1, &epoch_key, &index_dek, blobs,
    )?;

    let head_path = std::env::temp_dir().join(format!(
        "keytog-live-keep-heads-{}-{now}.jsonl",
        std::process::id()
    ));
    let index_path = std::env::temp_dir().join(format!(
        "keytog-live-keep-index-{}-{now}.jsonl",
        std::process::id()
    ));
    cleanup.file(head_path.clone());
    cleanup.file(index_path.clone());
    let head_store = FileKeepHeadStore::open(&head_path, &pin).await?;
    let index_store = FileKeepIndexStore::open(&index_path, &pin).await?;
    let envelopes = plan.envelopes().into_iter().cloned().collect::<Vec<_>>();
    cleanup.record(KEEP_HEAD_TYPE, SINGLETON_RKEY);
    cleanup.record(KEEP_INDEX_TYPE, SINGLETON_RKEY);
    for envelope in &envelopes {
        cleanup.record(KENVELOPE_TYPE, &envelope.rkey().to_text());
    }
    KeepRepository::initialize(
        adapter,
        &pin,
        &head_store,
        &index_store,
        plan.head(),
        &envelopes,
        &index,
    )
    .await?;
    let limits = KeepLoadLimits::default();
    let state =
        KeepRepository::load_state(adapter, &pin, &head_store, &index_store, &limits).await?;
    let checked = state.require_checked()?;
    assert_eq!(checked.head().head_seq(), 1);

    // One fixed-attempt kitem, then one trailing index version.
    let item_dek = ObjectDek::generate()?;
    let object_id = KeepId::generate()?;
    let header = KeepPayloadHeader::from_unix(now, "note")?;
    let item_plaintext = header.encode_with_content(b"live keep")?;
    let item_context = ObjectContext {
        vault_id: vault,
        zone_id: ZoneId::Keep,
        epoch: 1,
        object_id: ObjectId::new(*object_id.as_bytes()),
    };
    let item_blobs = store_object_with_fixed_mime_attempts(
        adapter,
        || {
            let sealed = seal_object(&item_plaintext, &item_dek, &item_context)
                .map_err(|_| StorageError::Config("keep item sealing failed"))?;
            Ok(sealed.into_chunks())
        },
        3,
    )
    .await?;
    let item = Kitem::seal(
        &pin, &verified, &principal, object_id, &epoch_key, &item_dek, item_blobs,
    )?;
    cleanup.record(keytog_core::keep::KITEM_TYPE, &item.rkey().to_text());
    KeepRepository::append_item(adapter, &pin, &checked, &item, &LiveKeepObjects::default())
        .await?;

    let next_dek = ObjectDek::generate()?;
    let entries = vec![KeepIndexEntry::new(object_id, item.rkey())];
    let entries_plaintext = KeepIndexPayloadV1::encode(entries)?;
    let index_context = ObjectContext {
        vault_id: vault,
        zone_id: ZoneId::Keep,
        epoch: 1,
        object_id: KeepIndex::object_id(2),
    };
    let index_blobs = store_object_with_fixed_mime_attempts(
        adapter,
        || {
            let sealed = seal_object(&entries_plaintext, &next_dek, &index_context)
                .map_err(|_| StorageError::Config("keep index sealing failed"))?;
            Ok(sealed.into_chunks())
        },
        3,
    )
    .await?;
    let next_index = KeepIndex::seal(
        &pin,
        &verified,
        &principal,
        2,
        &epoch_key,
        &next_dek,
        index_blobs,
    )?;
    KeepRepository::put_index(adapter, &pin, &index_store, &checked, &next_index).await?;

    let state =
        KeepRepository::load_state(adapter, &pin, &head_store, &index_store, &limits).await?;
    let key_source = KeepKeySource {
        epoch_key: &epoch_key,
    };
    let objects = KeepRepository::list_objects(adapter, &pin, &state, &key_source, &limits).await?;
    assert_eq!(objects.len(), 1);
    let object = KeepRepository::load_object(
        adapter,
        &pin,
        &state,
        &item.rkey().to_text(),
        &key_source,
        &limits,
    )
    .await?;
    assert_eq!(object.content(), b"live keep");

    // Use the state refreshed after index sequence 2; the original checked
    // state still names the superseded singleton index CID.
    let checked = state.require_checked()?;

    // Rotate to epoch 2 with a signed backward keepEpochLink. The new head and
    // envelopes commit atomically through the same checked-state gate.
    let rotation = checked.verified_head(&pin)?.rotate_epoch(
        &pin,
        &principal,
        &checked.head().record_cid()?,
        &epoch_key,
        EpochKey::generate(2)?,
    )?;
    let rotation_envelopes = rotation
        .envelopes()
        .into_iter()
        .cloned()
        .collect::<Vec<_>>();
    for envelope in &rotation_envelopes {
        cleanup.record(KENVELOPE_TYPE, &envelope.rkey().to_text());
    }
    cleanup.record(
        keytog_core::keep::KEEP_EPOCH_LINK_TYPE,
        &rotation.epoch_link().rkey().to_text(),
    );
    KeepRepository::update_head(
        adapter,
        &pin,
        &head_store,
        &checked,
        KeepUpdate {
            head: rotation.head(),
            envelopes: &rotation_envelopes,
            epoch_links: std::slice::from_ref(rotation.epoch_link()),
        },
    )
    .await?;

    // Seal the next index under epoch 2, then prove that an epoch-1 item still
    // opens through the backward link using only the epoch-2 key.
    let state =
        KeepRepository::load_state(adapter, &pin, &head_store, &index_store, &limits).await?;
    assert_eq!(state.epoch_links().len(), 1);
    let checked = state.require_checked()?;
    assert_eq!(checked.head().head_seq(), 2);
    assert_eq!(checked.head().epoch(), 2);

    let rotated_dek = ObjectDek::generate()?;
    let entries_plaintext =
        KeepIndexPayloadV1::encode(vec![KeepIndexEntry::new(object_id, item.rkey())])?;
    let rotated_context = ObjectContext {
        vault_id: vault,
        zone_id: ZoneId::Keep,
        epoch: 2,
        object_id: KeepIndex::object_id(3),
    };
    let rotated_blobs = store_object_with_fixed_mime_attempts(
        adapter,
        || {
            let sealed = seal_object(&entries_plaintext, &rotated_dek, &rotated_context)
                .map_err(|_| StorageError::Config("rotated keep index sealing failed"))?;
            Ok(sealed.into_chunks())
        },
        3,
    )
    .await?;
    let verified2 = checked.verified_head(&pin)?;
    let rotated_index = KeepIndex::seal(
        &pin,
        &verified2,
        &principal,
        3,
        rotation.next_epoch_key(),
        &rotated_dek,
        rotated_blobs,
    )?;
    KeepRepository::put_index(adapter, &pin, &index_store, &checked, &rotated_index).await?;

    let state =
        KeepRepository::load_state(adapter, &pin, &head_store, &index_store, &limits).await?;
    let key_source = KeepKeySource {
        epoch_key: rotation.next_epoch_key(),
    };
    let objects = KeepRepository::list_objects(adapter, &pin, &state, &key_source, &limits).await?;
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].object_id(), object_id);
    let object = KeepRepository::load_object(
        adapter,
        &pin,
        &state,
        &item.rkey().to_text(),
        &key_source,
        &limits,
    )
    .await?;
    assert_eq!(object.content(), b"live keep");

    // The Drop guard deletes every registered record and local log on return.
    Ok(())
}
