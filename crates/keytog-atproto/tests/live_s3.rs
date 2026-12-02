//! Ignored live-profile probe for S3-compatible replicas (B2 / R2 / MinIO).

use std::error::Error;
use std::io::Read;
use std::path::{Path, PathBuf};

use keytog_atproto::{
    CaTrust, RecordWrite, S3ReplicaAdapter, S3ReplicaConfig, StorageAdapter, StorageError,
};
use serde::Deserialize;
use serde_json::json;

const MAX_CONFIG_BYTES: usize = 16 * 1024;
const DEFAULT_DID: &str = "did:plc:s3liveprobeaaaaaaaaaaaa";
const DEFAULT_VAULT_ID: &str = "33333333-3333-3333-3333-333333333333";
const COLLECTION: &str = "dev.keytog.liveProbe";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LiveS3Profile {
    endpoint: String,
    bucket: String,
    prefix: String,
    region: String,
    credentials_file: PathBuf,
    ca_file: Option<PathBuf>,
    repository_did: Option<String>,
    vault_id: Option<String>,
}

fn load_s3_profile(path: &Path) -> Result<LiveS3Profile, Box<dyn Error>> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_CONFIG_BYTES as u64 {
        return Err("S3 profile must be a bounded regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o077 != 0 {
            return Err("S3 profile must be owner-only (0600)".into());
        }
    }
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err("S3 profile exceeds 16 KiB limit".into());
    }
    Ok(serde_json::from_slice(&bytes)?)
}

fn profile_from_env() -> Result<LiveS3Profile, Box<dyn Error>> {
    let path = std::env::var_os("KEYTOG_TEST_S3_CONFIG_FILE")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or("KEYTOG_TEST_S3_CONFIG_FILE must name an owner-only JSON profile file")?;
    load_s3_profile(&path)
}

#[tokio::test]
#[ignore = "requires KEYTOG_TEST_S3_CONFIG_FILE pointing to an owner-only JSON profile"]
async fn live_s3_probe() -> Result<(), Box<dyn Error>> {
    let profile = profile_from_env()?;
    let did = profile.repository_did.as_deref().unwrap_or(DEFAULT_DID);
    let vault_id = profile.vault_id.as_deref().unwrap_or(DEFAULT_VAULT_ID);
    let run_prefix = format!(
        "{}/probe-{}",
        profile.prefix.trim_end_matches('/'),
        std::process::id()
    );

    let mut config = S3ReplicaConfig::new(
        &profile.endpoint,
        &profile.bucket,
        &run_prefix,
        &profile.credentials_file,
        &profile.region,
        did,
        vault_id,
    )?;
    if let Some(ca_file) = &profile.ca_file {
        config = config.with_ca_trust(CaTrust::from_pem(&std::fs::read(ca_file)?)?);
    }

    let adapter = S3ReplicaAdapter::open(config).await?;

    // 1. Create + read round-trip.
    let v1 = json!({ "$type": COLLECTION, "step": 1, "note": "initial" });
    let created = adapter.create_record(COLLECTION, "alpha", &v1).await?;
    let fetched = adapter
        .get_record(COLLECTION, "alpha")
        .await?
        .ok_or("created record missing on get_record")?;
    assert_eq!(fetched.cid, created.cid);
    assert_eq!(fetched.value, v1);

    // Duplicate create fails closed.
    assert!(matches!(
        adapter.create_record(COLLECTION, "alpha", &v1).await,
        Err(StorageError::AlreadyExists)
    ));

    // 2. Conditional put (If-Match / ETag quoting) + stale swap rejection.
    let v2 = json!({ "$type": COLLECTION, "step": 2, "note": "updated" });
    assert!(matches!(
        adapter
            .put_record(COLLECTION, "alpha", &v2, Some("bafkreiinvalidstale"))
            .await,
        Err(StorageError::Conflict)
    ));
    let updated = adapter
        .put_record(COLLECTION, "alpha", &v2, Some(&created.cid))
        .await?;
    assert_ne!(updated.cid, created.cid);
    assert_eq!(
        adapter
            .get_record(COLLECTION, "alpha")
            .await?
            .ok_or("updated record missing")?
            .value,
        v2
    );

    // 3. Atomic apply_writes + conflict rollback check.
    let batch_ok = vec![
        RecordWrite::Put {
            collection: COLLECTION.to_owned(),
            rkey: "alpha".to_owned(),
            value: json!({ "$type": COLLECTION, "step": 3 }),
        },
        RecordWrite::Create {
            collection: COLLECTION.to_owned(),
            rkey: "beta".to_owned(),
            value: json!({ "$type": COLLECTION, "step": 1 }),
        },
    ];
    adapter.apply_writes(&batch_ok).await?;

    let batch_conflict = vec![
        RecordWrite::Put {
            collection: COLLECTION.to_owned(),
            rkey: "alpha".to_owned(),
            value: json!({ "$type": COLLECTION, "step": 99 }),
        },
        RecordWrite::Create {
            collection: COLLECTION.to_owned(),
            rkey: "beta".to_owned(),
            value: json!({ "$type": COLLECTION, "step": 99 }),
        },
    ];
    assert!(adapter.apply_writes(&batch_conflict).await.is_err());
    assert_eq!(
        adapter
            .get_record(COLLECTION, "alpha")
            .await?
            .ok_or("alpha missing after rolled-back batch")?
            .value["step"],
        3
    );

    // 4. Blob upload + readback.
    let blob_bytes = b"keytog-live-s3-blob-payload-0123456789".to_vec();
    let blob_ref = adapter
        .upload_blob(&blob_bytes, "application/octet-stream")
        .await?;
    let downloaded = adapter.get_blob(&blob_ref.cid).await?;
    assert_eq!(downloaded, blob_bytes);

    // 5. Pagination + URL-encoded rkeys.
    let rkeys = ["item-01", "item.02", "item:03", "item_04", "item~05"];
    for (idx, rkey) in rkeys.iter().enumerate() {
        adapter
            .create_record(
                COLLECTION,
                rkey,
                &json!({ "$type": COLLECTION, "idx": idx }),
            )
            .await?;
    }
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let page = adapter
            .list_records(COLLECTION, cursor.as_deref(), 2)
            .await?;
        for record in page.records {
            if let Some((_, rkey)) = record.uri.rsplit_once('/') {
                seen.push(rkey.to_owned());
            }
        }
        cursor = page.cursor;
        if cursor.is_none() {
            break;
        }
    }
    for rkey in &rkeys {
        assert!(seen.iter().any(|found| found == rkey), "missing {rkey}");
    }

    // 6. Delete + verify absence.
    for rkey in ["alpha", "beta"].into_iter().chain(rkeys.iter().copied()) {
        adapter.delete_record(COLLECTION, rkey).await?;
        assert!(adapter.get_record(COLLECTION, rkey).await?.is_none());
    }

    println!(
        "LIVE S3 PROBE PASS: endpoint={} bucket={} (create/get, conditional put/If-Match, apply_writes rollback, blob, pagination)",
        profile.endpoint, profile.bucket
    );
    Ok(())
}

#[test]
fn live_s3_profile_rejects_missing_or_world_readable_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("missing.json");
    assert!(load_s3_profile(&missing).is_err());

    let profile_path = dir.path().join("profile.json");
    std::fs::write(
        &profile_path,
        br#"{"endpoint":"https://127.0.0.1:9000","bucket":"test","prefix":"p","region":"us-east-1","credentialsFile":"/tmp/creds"}"#,
    )
    .expect("write");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&profile_path, std::fs::Permissions::from_mode(0o644))
            .expect("chmod");
        assert!(load_s3_profile(&profile_path).is_err());

        std::fs::set_permissions(&profile_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod");
        let parsed = load_s3_profile(&profile_path).expect("owner-only profile");
        assert_eq!(parsed.bucket, "test");
    }
}
