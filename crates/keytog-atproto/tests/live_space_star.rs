//! Ignored STAR compatibility test for the isolated Spaces preview.

use std::error::Error;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use data_encoding::BASE64;
use keytog_atproto::{CaTrust, DpopKey, PdsAuth, ResponseLimits, SpaceConfig, SpacePdsAdapter};
use keytog_core::star::{StarLimits, extract_atproto_kem_key};
use serde_json::Value;
use zeroize::Zeroizing;

const PDS: &str = "https://pds-space1.atmosbox.test";
const PLC: &str = "https://plc.atmosbox.test";
const CLIENT: &str = "https://keytog.atmosbox.internal/oauth-client-metadata.json";

#[tokio::test]
#[ignore = "requires the isolated reference Spaces lab"]
async fn live_space_star() -> Result<(), Box<dyn Error>> {
    let fixture = std::env::var_os("KEYTOG_SPACE_STAR_FIXTURE")
        .map(PathBuf::from)
        .ok_or("KEYTOG_SPACE_STAR_FIXTURE must name the private fixture directory")?;
    let owner = fixture.join("owner");
    let did = std::fs::read_to_string(owner.join("did"))?;
    let did = did.trim();
    if !did.strip_prefix("did:plc:").is_some_and(|id| {
        id.len() == 24
            && id
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
    }) {
        return Err("expected a private PLC DID".into());
    }
    let space = std::fs::read_to_string(fixture.join("space-ref"))?;
    let space = space.trim();
    let rkey = std::fs::read_to_string(fixture.join("record-key"))?;
    let rkey = rkey.trim();
    let encoded_key = read_secret(&owner.join("dpop-key"))?;
    let seed_bytes = Zeroizing::new(BASE64.decode(encoded_key.as_bytes())?);
    let seed = seed_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "wrong ES256 key length")?;
    let auth = PdsAuth::OAuthDpop {
        issuer: PDS.into(),
        client_id: CLIENT.into(),
        token_endpoint: format!("{PDS}/oauth/token"),
        dpop_key: DpopKey::from_seed(seed)?,
        initial_access_token: read_secret(&owner.join("access-token"))?,
        initial_refresh_token: read_secret(&owner.join("refresh-token"))?,
        as_nonce: None,
        pds_nonce: None,
    };
    let ca = CaTrust::from_pem(&std::fs::read("/ca/root.crt")?)?;
    let client = ca
        .apply(reqwest::Client::builder())
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()?;
    let doc: Value = client
        .get(format!("{PLC}/{did}"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let kem = extract_atproto_kem_key(&doc, did)?;

    let limits = ResponseLimits::new(1024 * 1024, 1024 * 1024, 1024 * 1024)?;
    let adapter = SpacePdsAdapter::connect(
        SpaceConfig::new(
            PDS,
            PDS,
            did,
            space,
            auth,
            fixture.join("space.lock"),
            limits,
        )?
        .with_ca_trust(ca),
    )
    .await?;
    let (bytes, headers, context) = adapter.export_repo(&kem).await?;
    let limits = StarLimits::default();
    let archive = adapter.export_repo_verified(&bytes, &headers, &context, &limits)?;
    assert!(
        archive
            .records
            .iter()
            .any(|record| { record.collection == "dev.keytog.citem" && record.rkey == rkey }),
        "fixture record must appear in the verified STAR"
    );
    let mut corrupt = bytes;
    let last = corrupt.last_mut().ok_or("STAR response was empty")?;
    *last ^= 1;
    assert!(
        adapter
            .export_repo_verified(&corrupt, &headers, &context, &limits)
            .is_err()
    );
    println!("STAR commit MAC, LtHash and record verified. Corrupted archive rejected.");
    Ok(())
}

fn read_secret(path: &Path) -> Result<Zeroizing<String>, Box<dyn Error>> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > 8192 {
        return Err("credential must be a bounded regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
            return Err("credential must be owner-only".into());
        }
    }
    let mut text = Zeroizing::new(String::new());
    file.take(8193).read_to_string(&mut text)?;
    if text.len() > 8192 || text.trim().is_empty() {
        return Err("credential was empty or oversized".into());
    }
    let leading = text.len() - text.trim_start().len();
    text.drain(..leading);
    let end = text.trim_end().len();
    text.truncate(end);
    Ok(text)
}
