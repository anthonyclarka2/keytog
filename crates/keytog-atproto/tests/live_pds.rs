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
use std::time::{SystemTime, UNIX_EPOCH};

use keytog_atproto::{
    AnchorPublisher, BlobRef, FileAnchorPublisher, PdsConfig, PublicPdsAdapter, ResponseLimits,
    StorageAdapter, StorageError, TownLoadLimits, TownRepository, store_blob_with_mime_gate,
};
use keytog_core::container::{ObjectContext, ObjectId, VaultId, ZoneId, open_object, seal_object};
use keytog_core::keys::ObjectDek;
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
    let password = Zeroizing::new(std::fs::read_to_string(&password_path)?.trim().to_string());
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
