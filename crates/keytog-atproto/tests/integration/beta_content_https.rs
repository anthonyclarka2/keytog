//! Real-TLS integration tests for authenticated beta HTTPS content transport.

use std::sync::Arc;
use std::time::Duration;

use data_encoding::BASE64URL_NOPAD;
use keytog_atproto::beta_access_store::content::{ContentError, LocalDevice};
use keytog_atproto::beta_access_store::{AccessStore, PolicyChange};
use keytog_atproto::beta_content_https::{BetaContentHttps, RemoteBetaClient};
use keytog_atproto::beta_enrollment_sessions::EnrollmentSessions;
use keytog_atproto::beta_identity::{EnrollmentOAuthRoute, EnrollmentResolver};
use keytog_atproto::oauth::VerifiedDeviceEnrollment;
use keytog_atproto::{CaTrust, MemoryAdapter, PdsTimeouts};
use keytog_core::beta_access::{Admission, Revocation};
use keytog_core::beta_enrollment::BetaDeviceEnrollment;
use keytog_core::beta_item::ItemAudience;
use keytog_core::beta_transport::SignedContentRequest;
use keytog_core::castle::{DeviceSigningKey, DeviceWrapKey};
use keytog_core::container::ObjectId;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use serde_json::json;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::ring;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const OWNER_DID: &str = "did:plc:owneraaaaaaaaaaaaaaaaaaa";
const MEMBER_DID: &str = "did:plc:memberaaaaaaaaaaaaaaaaaa";
const OUTSIDER_DID: &str = "did:plc:outsideraaaaaaaaaaaaaaaa";
const VAULT_ID: &str = "11111111-1111-1111-1111-111111111111";

fn tls_setup() -> (CaTrust, TlsAcceptor) {
    let _ = ring::default_provider().install_default();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");

    let server_params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).expect("srv params");
    let server_key = KeyPair::generate().expect("srv key");
    let server_cert = server_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .expect("srv cert");

    let ca_trust = CaTrust::from_pem(ca_cert.pem().as_bytes()).expect("ca trust");
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(server_cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
        )
        .expect("server config");
    (ca_trust, TlsAcceptor::from(Arc::new(config)))
}

async fn verify_enrollment(request: BetaDeviceEnrollment) -> VerifiedDeviceEnrollment {
    let did = request.account().to_owned();
    let plc = MockServer::start().await;
    let pds = MockServer::start().await;
    let issuer = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path(format!("/{did}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": did,
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": pds.uri()
            }]
        })))
        .expect(1)
        .mount(&plc)
        .await;
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-protected-resource"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resource": pds.uri(),
            "authorization_servers": [issuer.uri()]
        })))
        .expect(1)
        .mount(&pds)
        .await;
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-authorization-server"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": issuer.uri(),
            "token_endpoint": format!("{}/token", issuer.uri()),
            "authorization_endpoint": format!("{}/authorize", issuer.uri()),
            "pushed_authorization_request_endpoint": format!("{}/oauth/par", issuer.uri())
        })))
        .mount(&issuer)
        .await;
    Mock::given(method("POST"))
        .and(path("/oauth/par"))
        .respond_with(
            ResponseTemplate::new(201)
                .insert_header("DPoP-Nonce", "par-nonce")
                .set_body_json(json!({
                    "request_uri": "urn:ietf:params:oauth:request_uri:fixture"
                })),
        )
        .expect(1)
        .mount(&issuer)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("DPoP-Nonce", "token-nonce")
                .set_body_json(json!({
                    "access_token": "fixture-token",
                    "token_type": "DPoP",
                    "sub": did,
                    "scope": "atproto"
                })),
        )
        .expect(1)
        .mount(&issuer)
        .await;

    let resolver = EnrollmentResolver::new(&plc.uri(), &[]).expect("resolver");
    let route = EnrollmentOAuthRoute {
        pds: &pds.uri(),
        issuer: &issuer.uri(),
        client_id: "https://client.example/client.json",
        redirect_uri: "https://authority.example/enrollment/callback",
    };
    let sessions = EnrollmentSessions::new();
    let login = sessions
        .begin(&resolver, &route, request)
        .await
        .expect("begin");

    let requests = issuer.received_requests().await.expect("requests");
    let par = requests
        .iter()
        .find(|req| req.url.path() == "/oauth/par")
        .expect("par");
    let mut url = reqwest::Url::parse("https://fixture.example").expect("url");
    url.set_query(Some(std::str::from_utf8(&par.body).expect("utf8")));
    let state = url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .expect("state")
        .1
        .into_owned();
    let callback = format!(
        "https://authority.example/enrollment/callback?code=auth-code&state={state}&iss={}",
        urlencoding_encode(&issuer.uri())
    );
    sessions
        .complete(login.handle(), &callback)
        .await
        .expect("complete")
}

fn urlencoding_encode(value: &str) -> String {
    let mut form = reqwest::Url::parse("https://fixture.example").expect("url");
    form.query_pairs_mut().append_pair("v", value);
    form.query()
        .expect("query")
        .strip_prefix("v=")
        .expect("prefix")
        .to_owned()
}

#[tokio::test]
async fn remote_https_content_enforces_signing_replay_revocation_and_anti_oracle() {
    let temp = TempDir::new().expect("temp");
    let auth_dir = temp.path().join("authority");
    let owner_signer = DeviceSigningKey::from_seed(&[0x11; 32]).expect("owner signer");
    let owner_wrap = DeviceWrapKey::from_seed(&[0x12; 32]);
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

    let member_signer = DeviceSigningKey::from_seed(&[0x21; 32]).expect("member signer");
    let member_wrap = DeviceWrapKey::from_seed(&[0x22; 32]);
    let outsider_signer = DeviceSigningKey::from_seed(&[0x31; 32]).expect("outsider signer");
    let outsider_wrap = DeviceWrapKey::from_seed(&[0x32; 32]);

    let member_req = BetaDeviceEnrollment::sign(
        VAULT_ID,
        MEMBER_DID,
        1,
        &member_signer,
        &member_wrap.public_key(),
    )
    .expect("member req");
    let member_verified = verify_enrollment(member_req).await;
    let snap = authority
        .edit(
            1,
            OWNER_DID,
            &owner_signer.did_key(),
            PolicyChange::ApproveVerifiedDevice(member_verified),
        )
        .await
        .expect("approve member");
    let snap = authority
        .edit(
            snap.revision(),
            OWNER_DID,
            &owner_signer.did_key(),
            PolicyChange::IssueAdmission {
                account: MEMBER_DID,
                admission: Admission::Castle,
            },
        )
        .await
        .expect("admit member");

    let outsider_req = BetaDeviceEnrollment::sign(
        VAULT_ID,
        OUTSIDER_DID,
        snap.revision(),
        &outsider_signer,
        &outsider_wrap.public_key(),
    )
    .expect("outsider req");
    let outsider_verified = verify_enrollment(outsider_req).await;
    let snap = authority
        .edit(
            snap.revision(),
            OWNER_DID,
            &owner_signer.did_key(),
            PolicyChange::ApproveVerifiedDevice(outsider_verified),
        )
        .await
        .expect("approve outsider");

    let replica = Arc::new(
        MemoryAdapter::new(OWNER_DID)
            .expect("mem")
            .with_vault_id(VAULT_ID)
            .expect("vault"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let origin = format!("https://127.0.0.1:{}", addr.port());
    let (ca_trust, acceptor) = tls_setup();
    let server = Arc::new(
        BetaContentHttps::new(&origin, Arc::clone(&authority), replica).expect("https server"),
    );
    let server_task = tokio::spawn(Arc::clone(&server).serve(listener, acceptor));

    let timeouts = PdsTimeouts::new(Duration::from_secs(2), Duration::from_secs(5)).expect("to");
    let client =
        RemoteBetaClient::new(&origin, VAULT_ID, timeouts, Some(&ca_trust)).expect("client");

    let owner = LocalDevice {
        account: OWNER_DID,
        signer: &owner_signer,
        wrapping: &owner_wrap,
    };
    let member = LocalDevice {
        account: MEMBER_DID,
        signer: &member_signer,
        wrapping: &member_wrap,
    };
    let outsider = LocalDevice {
        account: OUTSIDER_DID,
        signer: &outsider_signer,
        wrapping: &outsider_wrap,
    };

    let state = client.fetch_state(&member).await.expect("member state");
    assert_eq!(state.revision, snap.revision());
    assert!(state.actor.can_read_castle);

    let obj_id = ObjectId::new([0x55; 16]);
    let receipt = client
        .publish_item(
            &owner,
            obj_id,
            1,
            ItemAudience::CastleAccounts(vec![MEMBER_DID.to_owned(), OWNER_DID.to_owned()]),
            b"remote castle payload",
        )
        .await
        .expect("publish");
    assert_eq!(receipt.revision, snap.revision() + 1);

    let member_items = client.list_items(&member).await.expect("member list");
    assert_eq!(member_items.len(), 1);
    let opened = client
        .read_item(&member, obj_id)
        .await
        .expect("member read");
    assert_eq!(&*opened, b"remote castle payload");

    assert!(
        client
            .list_items(&outsider)
            .await
            .expect("outsider list")
            .is_empty()
    );
    let err_excluded = client
        .read_item(&outsider, obj_id)
        .await
        .expect_err("excluded");
    let err_missing = client
        .read_item(&outsider, ObjectId::new([0x99; 16]))
        .await
        .expect_err("missing");
    assert!(matches!(err_excluded, ContentError::Denied));
    assert!(matches!(err_missing, ContentError::Denied));

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_secs();
    let signed = SignedContentRequest::sign(
        VAULT_ID,
        MEMBER_DID,
        "GET",
        "/v1/state",
        &[],
        now,
        &member_signer,
    )
    .expect("sign");
    let auth_header = BASE64URL_NOPAD.encode(&serde_json::to_vec(&signed).expect("json"));
    let raw_http = ca_trust
        .apply(reqwest::Client::builder())
        .build()
        .expect("http");
    let first = raw_http
        .get(format!("{origin}/v1/state"))
        .header("x-keytog-auth", &auth_header)
        .send()
        .await
        .expect("first");
    assert_eq!(first.status(), reqwest::StatusCode::OK);
    assert_beta_security_headers(first.headers());
    let replay = raw_http
        .get(format!("{origin}/v1/state"))
        .header("x-keytog-auth", &auth_header)
        .send()
        .await
        .expect("replay");
    assert_eq!(replay.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert_beta_security_headers(replay.headers());

    authority
        .edit(
            receipt.revision,
            OWNER_DID,
            &owner_signer.did_key(),
            PolicyChange::BeginRevocation {
                account: MEMBER_DID,
                kind: Revocation::Account,
            },
        )
        .await
        .expect("begin revocation");
    let fenced = client.read_item(&owner, obj_id).await.expect_err("fenced");
    assert!(matches!(fenced, ContentError::Conflict));

    // Unauthorized caller in a fenced zone must receive uniform Denied (403), not Conflict (409).
    let outsider_fenced = client
        .read_item(&outsider, obj_id)
        .await
        .expect_err("outsider fenced");
    assert!(
        matches!(outsider_fenced, ContentError::Denied),
        "expected ContentError::Denied for unauthorized caller in fenced zone, got {outsider_fenced:?}"
    );

    server_task.abort();
}

#[tokio::test]
async fn remote_https_per_chunk_binary_eight_chunk_roundtrip_and_chunk_n_corruption() {
    use async_trait::async_trait;
    use keytog_atproto::{
        RecordPage, RecordRef, RecordWrite, StorageAdapter, StorageError, StoreRevision,
        StoredRecord,
    };
    use keytog_core::container::{CHUNK_PLAINTEXT_LEN, FIRST_CHUNK_PAYLOAD_LEN};
    use keytog_core::wire::BlobRef;
    use serde_json::Value;
    use tokio::sync::Mutex;

    struct CorruptingBlobReplica {
        inner: MemoryAdapter,
        uploaded_cids: Mutex<Vec<String>>,
        corrupt_cid: Mutex<Option<String>>,
    }

    #[async_trait]
    impl StorageAdapter for CorruptingBlobReplica {
        fn repository_did(&self) -> Option<&str> {
            Some(self.inner.repository_did())
        }
        fn vault_id(&self) -> Option<&str> {
            self.inner.vault_id()
        }
        async fn get_record(
            &self,
            collection: &str,
            rkey: &str,
        ) -> Result<Option<StoredRecord>, StorageError> {
            self.inner.get_record(collection, rkey).await
        }
        async fn list_records(
            &self,
            collection: &str,
            cursor: Option<&str>,
            limit: u8,
        ) -> Result<RecordPage, StorageError> {
            self.inner.list_records(collection, cursor, limit).await
        }
        async fn create_record(
            &self,
            collection: &str,
            rkey: &str,
            value: &Value,
        ) -> Result<RecordRef, StorageError> {
            self.inner.create_record(collection, rkey, value).await
        }
        async fn put_record(
            &self,
            collection: &str,
            rkey: &str,
            value: &Value,
            swap_cid: Option<&str>,
        ) -> Result<RecordRef, StorageError> {
            self.inner
                .put_record(collection, rkey, value, swap_cid)
                .await
        }
        async fn delete_record(&self, collection: &str, rkey: &str) -> Result<(), StorageError> {
            self.inner.delete_record(collection, rkey).await
        }
        async fn upload_blob(
            &self,
            bytes: &[u8],
            content_type: &str,
        ) -> Result<BlobRef, StorageError> {
            let blob = self.inner.upload_blob(bytes, content_type).await?;
            self.uploaded_cids.lock().await.push(blob.cid.clone());
            Ok(blob)
        }
        async fn get_blob(&self, cid: &str) -> Result<Vec<u8>, StorageError> {
            let mut bytes = self.inner.get_blob(cid).await?;
            if self.corrupt_cid.lock().await.as_deref() == Some(cid) && !bytes.is_empty() {
                let mid = bytes.len() / 2;
                bytes[mid] ^= 0xff;
            }
            Ok(bytes)
        }
        async fn apply_writes(&self, writes: &[RecordWrite]) -> Result<(), StorageError> {
            self.inner.apply_writes(writes).await
        }
        async fn repo_revision(&self) -> Result<Option<StoreRevision>, StorageError> {
            self.inner.repo_revision().await
        }
        async fn apply_writes_at(
            &self,
            expected: Option<&StoreRevision>,
            writes: &[RecordWrite],
        ) -> Result<(), StorageError> {
            self.inner.apply_writes_at(expected, writes).await
        }
    }

    let temp = TempDir::new().expect("temp");
    let auth_dir = temp.path().join("authority");
    let owner_signer = DeviceSigningKey::from_seed(&[0x11; 32]).expect("owner");
    let owner_wrap = DeviceWrapKey::from_seed(&[0x12; 32]);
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

    let replica = Arc::new(CorruptingBlobReplica {
        inner: MemoryAdapter::new(OWNER_DID)
            .expect("mem")
            .with_vault_id(VAULT_ID)
            .expect("vault"),
        uploaded_cids: Mutex::new(Vec::new()),
        corrupt_cid: Mutex::new(None),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let origin = format!("https://127.0.0.1:{}", addr.port());
    let (ca_trust, acceptor) = tls_setup();
    let server = Arc::new(
        BetaContentHttps::new(
            &origin,
            Arc::clone(&authority),
            Arc::clone(&replica) as Arc<dyn StorageAdapter + Send + Sync>,
        )
        .expect("server"),
    );
    let server_task = tokio::spawn(server.serve(listener, acceptor));

    let timeouts = PdsTimeouts::new(Duration::from_secs(2), Duration::from_secs(5)).expect("to");
    let client =
        RemoteBetaClient::new(&origin, VAULT_ID, timeouts, Some(&ca_trust)).expect("client");
    let owner = LocalDevice {
        account: OWNER_DID,
        signer: &owner_signer,
        wrapping: &owner_wrap,
    };

    // 5 chunks of plaintext -> padded to 8 chunks (> 5 MiB plaintext).
    let payload_len = FIRST_CHUNK_PAYLOAD_LEN + 4 * CHUNK_PLAINTEXT_LEN + 128;
    let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
    let obj_id = ObjectId::new([0x88; 16]);
    let receipt = client
        .publish_item(&owner, obj_id, 1, ItemAudience::Castle, &payload)
        .await
        .expect("publish 8-chunk item");
    assert_eq!(receipt.object_id, hex::encode(obj_id.as_bytes()));

    let opened = client
        .read_item(&owner, obj_id)
        .await
        .expect("read 8-chunk item");
    assert_eq!(&*opened, &payload);

    // Corrupt chunk N (the 8th chunk) in the replica and verify zero plaintext delivery.
    let cids = replica.uploaded_cids.lock().await.clone();
    assert_eq!(cids.len(), 8);
    *replica.corrupt_cid.lock().await = Some(cids[7].clone());

    let err = client
        .read_item(&owner, obj_id)
        .await
        .expect_err("corrupted chunk 7 must fail");
    assert!(
        !matches!(err, ContentError::Conflict),
        "expected auth/storage failure on corrupted chunk, got {err:?}"
    );

    server_task.abort();
}

fn assert_beta_security_headers(headers: &reqwest::header::HeaderMap) {
    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
}
