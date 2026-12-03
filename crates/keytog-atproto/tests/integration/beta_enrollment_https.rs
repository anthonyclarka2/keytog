//! Enrollment over the authority's real HTTPS boundary.

use std::sync::Arc;

use keytog_atproto::beta_access_store::{AccessStore, PolicyChange};
use keytog_atproto::beta_enrollment_https::EnrollmentHttps;
use keytog_atproto::beta_identity::EnrollmentResolver;
use keytog_core::beta_enrollment::BetaDeviceEnrollment;
use keytog_core::castle::DeviceSigningKey;
use keytog_core::keys::{RootSeed, XWingPrivateKey};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::{
    ServerConfig,
    crypto::ring,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const OWNER: &str = "did:plc:zyxwvutsrqponmlkjihgfedc";
const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";

#[tokio::test]
async fn https_enrollment_releases_a_candidate_only_after_the_browser_callback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    let plc = MockServer::start().await;
    let pds = MockServer::start().await;
    let issuer = MockServer::start().await;
    mount_identity(&plc, &pds, &issuer).await;

    let pki = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let (cert, key) = (pki.cert, pki.key_pair);
    let _ = ring::default_provider().install_default();
    let tls = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    let (candidate_tx, mut candidate_rx) = tokio::sync::mpsc::channel(1);
    let held_slot = candidate_tx.clone().try_reserve_owned().unwrap();
    let resolver = EnrollmentResolver::new(&plc.uri(), &[]).unwrap();
    let parent = tempfile::tempdir().unwrap();
    let store = Arc::new(
        AccessStore::initialize(
            &parent.path().join("authority"),
            OWNER,
            "vault",
            "owner-device",
        )
        .await
        .unwrap(),
    );
    let server = Arc::new(
        EnrollmentHttps::new(
            &origin,
            &pds.uri(),
            &issuer.uri(),
            "https://keytog.example/client.json",
            resolver,
            Arc::clone(&store),
            candidate_tx,
        )
        .unwrap(),
    );
    let task = tokio::spawn(server.serve(listener, TlsAcceptor::from(Arc::new(tls))));
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .add_root_certificate(reqwest::Certificate::from_der(cert.der()).unwrap())
        .build()
        .unwrap();

    let page = client
        .get(format!("{origin}/enrollment"))
        .send()
        .await
        .unwrap();
    assert_eq!(page.status(), 200);
    assert_eq!(page.headers()["content-type"], "text/html; charset=utf-8");
    assert!(
        page.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'")
    );
    assert!(page.text().await.unwrap().contains("Signed request file"));
    let script = client
        .get(format!("{origin}/enrollment/client.js"))
        .send()
        .await
        .unwrap();
    assert_eq!(script.status(), 200);
    assert!(script.text().await.unwrap().contains("/enrollment/begin"));

    let signer = DeviceSigningKey::from_seed(&[3; 32]).unwrap();
    let wrap = XWingPrivateKey::from_root_seed(&RootSeed::from_bytes([4; 32])).public_key();
    let request = BetaDeviceEnrollment::sign("vault", DID, 1, &signer, &wrap).unwrap();

    let begin_url = format!("{origin}/enrollment/begin");
    let cross_origin = client
        .post(&begin_url)
        .header("Origin", "https://other.example")
        .json(&request)
        .send()
        .await
        .unwrap();
    assert_eq!(cross_origin.status(), 403);

    let wrong_host = client
        .post(&begin_url)
        .header("Host", "wrong.example")
        .header("Origin", &origin)
        .json(&request)
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_host.status(), 400);
    let oversized = client
        .post(&begin_url)
        .header("Origin", &origin)
        .header("Content-Type", "application/json")
        .body(" ".repeat(32 * 1024))
        .send()
        .await
        .unwrap();
    assert_eq!(oversized.status(), 413);

    for (vault, revision) in [("other", 1), ("vault", 2)] {
        let mismatched = BetaDeviceEnrollment::sign(vault, DID, revision, &signer, &wrap).unwrap();
        let response = client
            .post(&begin_url)
            .header("Origin", &origin)
            .json(&mismatched)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 409);
    }
    assert!(plc.received_requests().await.unwrap().is_empty());

    let begin = client
        .post(&begin_url)
        .header("Origin", &origin)
        .json(&request)
        .send()
        .await
        .unwrap();
    assert_eq!(begin.status(), 200);
    assert_eq!(begin.headers()["cache-control"], "no-store");
    let set_cookie = begin.headers()["set-cookie"].to_str().unwrap().to_owned();
    assert!(set_cookie.contains("; Secure; HttpOnly; SameSite=Lax"));
    let cookie = set_cookie.split(';').next().unwrap();
    let body: Value = begin.json().await.unwrap();
    let url = body["authorizationUrl"].as_str().unwrap();
    assert!(url.starts_with(&issuer.uri()));
    assert!(!url.contains(cookie.split_once('=').unwrap().1));
    assert!(candidate_rx.try_recv().is_err());

    let state = par_state(&issuer).await;
    let mut callback_url = reqwest::Url::parse(&format!("{origin}/enrollment/callback")).unwrap();
    callback_url
        .query_pairs_mut()
        .append_pair("state", &state)
        .append_pair("code", "fixture-code")
        .append_pair("iss", &issuer.uri());
    let no_cookie = client.get(callback_url.clone()).send().await.unwrap();
    assert_eq!(no_cookie.status(), 401);
    let full_queue = client
        .get(callback_url.clone())
        .header("Cookie", cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(full_queue.status(), 503);
    assert!(!full_queue.headers().contains_key("set-cookie"));
    assert!(
        issuer
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|req| req.url.path() != "/token")
    );
    drop(held_slot);

    let completed = client
        .get(callback_url.clone())
        .header("Cookie", cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(completed.status(), 202);
    assert!(
        completed.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    let candidate = candidate_rx.try_recv().unwrap();
    assert_eq!(candidate.account(), DID);
    assert_eq!(candidate.request().signing_key(), signer.did_key());

    assert!(
        store
            .current()
            .await
            .unwrap()
            .device_key(&signer.did_key())
            .is_none()
    );
    store
        .edit(
            1,
            OWNER,
            "owner-device",
            PolicyChange::ApproveVerifiedDevice(&candidate),
        )
        .await
        .unwrap();
    assert!(
        store
            .current()
            .await
            .unwrap()
            .device_key(&signer.did_key())
            .is_some()
    );

    let replay = client
        .get(callback_url)
        .header("Cookie", cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), 401);
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
}

async fn par_state(issuer: &MockServer) -> String {
    let requests = issuer.received_requests().await.unwrap();
    let par = requests
        .iter()
        .find(|request| request.url.path() == "/oauth/par")
        .unwrap();
    let mut url = reqwest::Url::parse("https://fixture.example").unwrap();
    url.set_query(Some(std::str::from_utf8(&par.body).unwrap()));
    url.query_pairs()
        .find(|(key, _)| key == "state")
        .unwrap()
        .1
        .into_owned()
}

async fn mount_identity(plc: &MockServer, pds: &MockServer, issuer: &MockServer) {
    Mock::given(method("GET"))
        .and(path(format!("/{DID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": DID,
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": pds.uri()
            }]
        })))
        .expect(1)
        .mount(plc)
        .await;
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-protected-resource"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resource": pds.uri(), "authorization_servers": [issuer.uri()]
        })))
        .expect(1)
        .mount(pds)
        .await;
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-authorization-server"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "issuer": issuer.uri(), "token_endpoint": format!("{}/token", issuer.uri()),
            "authorization_endpoint": format!("{}/authorize", issuer.uri()),
            "pushed_authorization_request_endpoint": format!("{}/oauth/par", issuer.uri())
        })))
        .mount(issuer)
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
        .mount(issuer)
        .await;
    Mock::given(method("POST")).and(path("/token")).respond_with(
        ResponseTemplate::new(200).insert_header("DPoP-Nonce", "token-nonce").set_body_json(json!({
            "access_token": "fixture-token", "token_type": "DPoP", "sub": DID, "scope": "atproto"
        }))
    ).expect(1).mount(issuer).await;
}
