//! Real-TLS tests for explicit private-CA trust.
//!
//! Certificates are generated in memory for each test run. No private key is
//! written to disk; only the public CA certificate is materialized when a test
//! exercises `CaTrust::from_pem_file`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use data_encoding::BASE64URL_NOPAD;
use keytog_atproto::{
    CA_FILE_LIMIT, CaTrust, DpopKey, OAuthLoginConfig, PdsAuth, PdsConfig, PublicPdsAdapter,
    ResponseLimits, SpaceConfig, SpacePdsAdapter, StorageAdapter, oauth_login_begin,
};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
    date_time_ymd,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use zeroize::Zeroizing;

const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const SPACE_REF: &str = "at://did:plc:abcdefghijklmnopqrstuvwx/space/dev.keytog.castleSpace/self";
const SPACE_DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const COLLECTION: &str = "dev.keytog.citem";
const RKEY: &str = "000000000001";
static COUNTER: AtomicU64 = AtomicU64::new(0);

fn limits() -> ResponseLimits {
    ResponseLimits::new(64 * 1024, 64 * 1024, 64 * 1024).expect("limits")
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "keytog-tls-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct TestPki {
    ca_pem: String,
    ca_cert: rcgen::Certificate,
    ca_key: KeyPair,
}

impl TestPki {
    fn new() -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
        params.not_before = date_time_ymd(2020, 1, 1);
        params.not_after = date_time_ymd(2120, 1, 1);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_key = KeyPair::generate().expect("ca key");
        let ca_cert = params.self_signed(&ca_key).expect("ca cert");
        Self {
            ca_pem: ca_cert.pem(),
            ca_cert,
            ca_key,
        }
    }

    fn server_certificate(
        &self,
        sans: &[&str],
        not_before: (i32, u8, u8),
        not_after: (i32, u8, u8),
    ) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let mut params = CertificateParams::new(
            sans.iter()
                .map(|san| (*san).to_string())
                .collect::<Vec<_>>(),
        )
        .expect("server params");
        params.not_before = date_time_ymd(not_before.0, not_before.1, not_before.2);
        params.not_after = date_time_ymd(not_after.0, not_after.1, not_after.2);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let key = KeyPair::generate().expect("server key");
        let cert = params
            .signed_by(&key, &self.ca_cert, &self.ca_key)
            .expect("server cert");
        (
            cert.der().clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
    }
}

fn install_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    });
}

fn tls_config(cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> Arc<ServerConfig> {
    install_crypto_provider();
    Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("server config"),
    )
}

async fn start_tls_server(config: Arc<ServerConfig>) -> (String, tokio::task::JoinHandle<()>) {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let port = listener.local_addr().expect("addr").port();
        let _ = sender.send(port);
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let config = config.clone();
            tokio::spawn(async move {
                let _ = handle_connection(stream, config, port).await;
            });
        }
    });
    let port = receiver.await.expect("server port");
    (format!("https://localhost:{port}"), handle)
}

async fn handle_connection(
    stream: TcpStream,
    config: Arc<ServerConfig>,
    port: u16,
) -> std::io::Result<()> {
    let acceptor = TlsAcceptor::from(config);
    let mut stream = acceptor.accept(stream).await?;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(index) = find_bytes(&buffer, b"\r\n\r\n") {
            break index + 4;
        }
        if buffer.len() > 128 * 1024 {
            return Ok(());
        }
    };
    let headers = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let request_line = headers.lines().next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let _method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or("/");
    let path = target.split('?').next().unwrap_or("/");
    let content_length = headers
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .and_then(|value| value.trim().parse::<usize>().ok())
        })
        .unwrap_or(0);
    let mut body = buffer[header_end..].to_vec();
    while body.len() < content_length {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    let (status, response) = route(path, &body, port);
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nDPoP-Nonce: tls-nonce\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        response.len(),
        response
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn route(path: &str, body: &[u8], port: u16) -> (&'static str, String) {
    let issuer = format!("https://localhost:{port}");
    match path {
        "/.well-known/oauth-authorization-server" => (
            "200 OK",
            json!({
                "issuer": issuer,
                "token_endpoint": format!("{issuer}/oauth/token"),
                "authorization_endpoint": format!("{issuer}/oauth/authorize"),
                "pushed_authorization_request_endpoint": format!("{issuer}/oauth/par"),
            })
            .to_string(),
        ),
        "/oauth/token" => (
            "200 OK",
            json!({
                "access_token": "tls-access",
                "refresh_token": "tls-refresh",
                "token_type": "DPoP",
                "sub": DID,
            })
            .to_string(),
        ),
        "/oauth/par" => (
            "200 OK",
            json!({"request_uri": "urn:ietf:params:oauth:request_uri:tls", "expires_in": 60})
                .to_string(),
        ),
        "/xrpc/com.atproto.server.createSession" => (
            "200 OK",
            json!({"accessJwt": "tls-access", "refreshJwt": "tls-refresh", "did": DID}).to_string(),
        ),
        "/xrpc/com.atproto.space.getSpace" => (
            "200 OK",
            json!({
                "space": SPACE_REF,
                "policy": {
                    "$type": "com.atproto.memberspace.policy",
                    "publicRead": false,
                    "publicWrite": false,
                    "publishPolicy": false,
                    "publishMembers": false,
                },
            })
            .to_string(),
        ),
        "/xrpc/com.atproto.space.getDelegationToken" => {
            ("200 OK", json!({"token": "delegation"}).to_string())
        }
        "/xrpc/com.atproto.space.authorizeSpaceSync" => {
            let credential_key = serde_json::from_slice::<Value>(body)
                .ok()
                .and_then(|value| {
                    value
                        .get("credentialKey")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .unwrap_or_default();
            let payload = json!({
                "exp": u64::MAX / 2,
                "sub": SPACE_REF,
                "iss": SPACE_DID,
                "cnf": {"kid": credential_key},
            });
            let header = BASE64URL_NOPAD.encode(b"{}");
            let payload = BASE64URL_NOPAD.encode(payload.to_string().as_bytes());
            (
                "200 OK",
                json!({"credential": format!("{header}.{payload}.signature")}).to_string(),
            )
        }
        "/xrpc/com.atproto.space.getRecord" => {
            let value = json!({"$type": COLLECTION, "tls": "trusted"});
            let cid = keytog_core::datamodel::record_cid(&value)
                .expect("record cid")
                .to_string();
            let uri = format!(
                "at://{SPACE_DID}/space/dev.keytog.castleSpace/self/{DID}/{COLLECTION}/{RKEY}"
            );
            (
                "200 OK",
                json!({"uri": uri, "cid": cid, "value": value}).to_string(),
            )
        }
        _ => (
            "404 Not Found",
            json!({"error": "NotFound", "message": "no route"}).to_string(),
        ),
    }
}

fn oauth_auth(base_url: &str) -> PdsAuth {
    PdsAuth::OAuthDpop {
        issuer: base_url.to_string(),
        client_id: "https://client.example/client.json".to_string(),
        token_endpoint: format!("{base_url}/oauth/token"),
        dpop_key: DpopKey::from_seed(&[7u8; 32]).expect("dpop"),
        initial_access_token: Zeroizing::new("tls-access".to_string()),
        initial_refresh_token: Zeroizing::new("tls-refresh".to_string()),
        as_nonce: None,
        pds_nonce: None,
    }
}

async fn pds_login(
    ca: Option<CaTrust>,
    base_url: &str,
) -> Result<PublicPdsAdapter, keytog_atproto::StorageError> {
    let mut config =
        PdsConfig::new(base_url, "alice", "password", DID, limits(), false).expect("pds config");
    if let Some(ca) = ca {
        config = config.with_ca_trust(ca);
    }
    PublicPdsAdapter::login(config).await
}

#[tokio::test]
async fn trusted_private_ca_enables_pds_xrpc() {
    let pki = TestPki::new();
    let (cert, key) =
        pki.server_certificate(&["localhost", "127.0.0.1"], (2020, 1, 1), (2120, 1, 1));
    let (base, handle) = start_tls_server(tls_config(cert, key)).await;
    let ca = CaTrust::from_pem(pki.ca_pem.as_bytes()).expect("ca trust");
    let adapter = pds_login(Some(ca), &base).await.expect("trusted login");
    assert_eq!(adapter.repository_did(), DID);
    handle.abort();
}

#[tokio::test]
async fn pds_xrpc_rejects_unknown_ca() {
    let pki = TestPki::new();
    let (cert, key) =
        pki.server_certificate(&["localhost", "127.0.0.1"], (2020, 1, 1), (2120, 1, 1));
    let (base, handle) = start_tls_server(tls_config(cert, key)).await;
    let error = pds_login(None, &base).await.expect_err("unknown CA");
    assert!(
        matches!(error, keytog_atproto::StorageError::Http),
        "{error}"
    );
    handle.abort();
}

#[tokio::test]
async fn pds_xrpc_rejects_a_wrong_hostname() {
    let pki = TestPki::new();
    let (cert, key) = pki.server_certificate(&["wrong.example"], (2020, 1, 1), (2120, 1, 1));
    let (base, handle) = start_tls_server(tls_config(cert, key)).await;
    let ca = CaTrust::from_pem(pki.ca_pem.as_bytes()).expect("ca trust");
    let error = pds_login(Some(ca), &base).await.expect_err("wrong host");
    assert!(
        matches!(error, keytog_atproto::StorageError::Http),
        "{error}"
    );
    handle.abort();
}

#[tokio::test]
async fn pds_xrpc_rejects_an_expired_certificate() {
    let pki = TestPki::new();
    let (cert, key) =
        pki.server_certificate(&["localhost", "127.0.0.1"], (2020, 1, 1), (2021, 1, 1));
    let (base, handle) = start_tls_server(tls_config(cert, key)).await;
    let ca = CaTrust::from_pem(pki.ca_pem.as_bytes()).expect("ca trust");
    let error = pds_login(Some(ca), &base).await.expect_err("expired cert");
    assert!(
        matches!(error, keytog_atproto::StorageError::Http),
        "{error}"
    );
    handle.abort();
}

#[tokio::test]
async fn private_ca_is_shared_by_oauth_and_space_clients() {
    let pki = TestPki::new();
    let (cert, key) =
        pki.server_certificate(&["localhost", "127.0.0.1"], (2020, 1, 1), (2120, 1, 1));
    let (base, handle) = start_tls_server(tls_config(cert, key)).await;
    let ca = CaTrust::from_pem(pki.ca_pem.as_bytes()).expect("ca trust");

    let login = OAuthLoginConfig::new(
        &base,
        "https://client.example/client.json",
        "https://client.example/callback",
        DID,
        "space:at://did:plc:abcdefghijklmnopqrstuvwx/space/dev.keytog.castleSpace/self",
    )
    .expect("login config")
    .with_ca_trust(ca.clone());
    let begin = oauth_login_begin(login, &DpopKey::from_seed(&[7u8; 32]).expect("dpop"))
        .await
        .expect("oauth begin");
    assert!(
        begin
            .authorization_url()
            .starts_with(&format!("{base}/oauth/authorize"))
    );

    let temp = TempDir::new();
    let config = SpaceConfig::new(
        &base,
        &base,
        DID,
        SPACE_REF,
        oauth_auth(&base),
        temp.path().join("space.lock"),
        limits(),
    )
    .expect("space config")
    .with_vault_id("11111111-1111-1111-1111-111111111111")
    .expect("vault")
    .with_ca_trust(ca);
    let adapter = SpacePdsAdapter::connect(config)
        .await
        .expect("space connect");
    let space = adapter.get_space().await.expect("get space");
    assert_eq!(space.space, SPACE_REF);
    adapter.authorize_space_sync().await.expect("authorize");
    let record = adapter
        .get_record(COLLECTION, RKEY)
        .await
        .expect("credential read")
        .expect("record");
    assert_eq!(
        record.uri,
        format!("at://{SPACE_DID}/space/dev.keytog.castleSpace/self/{DID}/{COLLECTION}/{RKEY}")
    );
    handle.abort();
}

#[test]
fn ca_file_validation_rejects_unsafe_malformed_and_oversized_inputs() {
    let temp = TempDir::new();
    let malformed = temp.path().join("malformed.pem");
    fs::write(&malformed, b"not a certificate").expect("write");
    fs::set_permissions(&malformed, fs::Permissions::from_mode(0o600)).expect("chmod");
    assert!(CaTrust::from_pem_file(&malformed).is_err());

    let pki = TestPki::new();
    let valid = temp.path().join("valid.pem");
    fs::write(&valid, pki.ca_pem.as_bytes()).expect("write");
    fs::set_permissions(&valid, fs::Permissions::from_mode(0o644)).expect("chmod");
    assert!(CaTrust::from_pem_file(&valid).is_err());

    let oversized = temp.path().join("oversized.pem");
    fs::write(&oversized, vec![b'A'; CA_FILE_LIMIT + 1]).expect("write");
    fs::set_permissions(&oversized, fs::Permissions::from_mode(0o600)).expect("chmod");
    assert!(CaTrust::from_pem_file(&oversized).is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let link = temp.path().join("link.pem");
        symlink(&valid, &link).expect("symlink");
        assert!(CaTrust::from_pem_file(&link).is_err());
    }
}
