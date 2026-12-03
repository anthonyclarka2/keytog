//! Async future-depth guard for `keytog-app` and `keytog-api`.
//!
//! Halves rustc's default recursion limit so deep async future nesting fails
//! here first rather than surfacing as "queries overflow the depth limit" in
//! downstream callers.

#![recursion_limit = "64"]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use keytog_api::{AppApiConfig, AppApiServer};
use keytog_app::commands::{PublishAudience, PublishItemCommand, RedactedBytes};
use keytog_app::{AppError, AppSession, DeviceKeyProvider, StorageLocationView};
use keytog_atproto::MemoryAdapter;
use keytog_atproto::beta_access_store::AccessStore;
use keytog_atproto::beta_access_store::content::ProtectedContent;
use keytog_core::beta_access::Zone;
use keytog_core::beta_enrollment::BetaDeviceEnrollment;
use keytog_core::beta_item::{ItemAudience, ItemContext, ProtectedItem};
use keytog_core::castle::{DeviceSigningKey, DeviceWrapKey};
use keytog_core::container::ObjectId;
use keytog_core::town::vault_id_from_string;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const OWNER_DID: &str = "did:plc:depthowneraaaaaaaaaaaaa";
const VAULT_ID: &str = "33333333-3333-3333-3333-333333333333";

struct DepthDeviceProvider;

impl DeviceKeyProvider for DepthDeviceProvider {
    fn load_device_keys(
        &self,
        account: &str,
    ) -> Result<Option<(DeviceSigningKey, DeviceWrapKey)>, AppError> {
        if account == OWNER_DID {
            let signer = DeviceSigningKey::from_seed(&[0x51; 32]).expect("owner");
            let wrap = DeviceWrapKey::from_seed(&[0x52; 32]);
            return Ok(Some((signer, wrap)));
        }
        Ok(None)
    }
}

#[tokio::test]
async fn app_session_and_api_futures_compile_within_halved_recursion_limit() {
    let temp = TempDir::new().expect("temp");
    let auth_dir = temp.path().join("authority");
    let owner_signer = DeviceSigningKey::from_seed(&[0x51; 32]).expect("owner");
    let owner_wrap = DeviceWrapKey::from_seed(&[0x52; 32]);
    let owner_req = BetaDeviceEnrollment::sign(
        VAULT_ID,
        OWNER_DID,
        1,
        &owner_signer,
        &owner_wrap.public_key(),
    )
    .expect("owner req");
    let authority = Arc::new(
        AccessStore::initialize_with_owner_keys(&auth_dir, &owner_req)
            .await
            .expect("init"),
    );
    let replica = Arc::new(
        MemoryAdapter::new(OWNER_DID)
            .expect("mem")
            .with_vault_id(VAULT_ID)
            .expect("vault"),
    );
    let content = ProtectedContent::new(&authority, replica.as_ref()).expect("content");
    let owner_local = keytog_atproto::beta_access_store::content::LocalDevice {
        account: OWNER_DID,
        signer: &owner_signer,
        wrapping: &owner_wrap,
    };
    let obj_id = ObjectId::new([0x99; 16]);
    let ctx = ItemContext::new(
        vault_id_from_string(VAULT_ID).expect("vid"),
        obj_id,
        1,
        ItemAudience::Castle,
    )
    .expect("ctx");
    let recipients = authority
        .current()
        .await
        .expect("cur")
        .protected_device_recipients(ctx.audience())
        .expect("recips");
    let (manifest, sealed) =
        ProtectedItem::seal(&ctx, b"depth-check", &owner_signer, &recipients).expect("seal");
    content
        .publish(1, &owner_local, &manifest, sealed.chunks())
        .await
        .expect("publish");

    let mut session = AppSession::new(
        VAULT_ID,
        OWNER_DID,
        Some(Arc::clone(&authority)),
        replica,
        None,
        StorageLocationView::LocalReplica {
            path: "/tmp/depth-replica".to_owned(),
        },
    )
    .with_device_provider(Arc::new(DepthDeviceProvider));
    session
        .select_registered_account(OWNER_DID)
        .await
        .expect("select");
    let _ = session.account_matrix().await.expect("matrix");
    let _ = session.inspect_zone(Zone::Castle).await.expect("zone");
    let _ = session.open_item(obj_id).await.expect("open");
    session.check_open_item_freshness().await.expect("fresh");
    let preview = session
        .preview_publish(&PublishAudience::Castle)
        .await
        .expect("preview");
    let _ = session
        .execute(PublishItemCommand {
            audience: PublishAudience::Castle,
            plaintext: RedactedBytes::new(b"depth-exec".to_vec()),
            acknowledged_preview: true,
            expected_binding: preview.binding,
        })
        .await
        .expect("execute publish");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let api = Arc::new(
        AppApiServer::new(
            AppApiConfig {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                allowed_origins: vec![],
            },
            port,
            Arc::new(Mutex::new(session)),
        )
        .expect("api"),
    );
    let token = api.bearer_token().to_owned();
    let task = tokio::spawn(Arc::clone(&api).serve(listener));
    let resp = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{port}/v1/matrix"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("matrix");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    task.abort();
}
