//! Trusted account resolution for beta enrollment.

use keytog_atproto::StorageError;
use keytog_atproto::beta_identity::EnrollmentResolver;
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const OTHER_DID: &str = "did:plc:zyxwvutsrqponmlkjihgfedc";

#[tokio::test]
async fn a_plc_lookup_uses_only_the_configured_directory_and_checks_the_subject() {
    let plc = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/{DID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": DID})))
        .expect(1)
        .mount(&plc)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/{OTHER_DID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": DID})))
        .expect(1)
        .mount(&plc)
        .await;
    let resolver = EnrollmentResolver::new(&plc.uri(), &[]).unwrap();

    assert_eq!(resolver.resolve(DID).await.unwrap()["id"], DID);
    assert!(matches!(
        resolver.resolve(OTHER_DID).await,
        Err(StorageError::Auth)
    ));
    assert!(resolver.resolve("did:plc:../../escape").await.is_err());
    assert!(resolver.resolve("did:key:zNotAnAccount").await.is_err());
    assert_eq!(plc.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn web_resolution_is_host_only_allowlisted_and_does_not_follow_redirects() {
    let plc = MockServer::start().await;
    let web = MockServer::start().await;
    let destination = MockServer::start().await;
    let local_web = web.uri().replace("127.0.0.1", "localhost");
    let did = format!("did:web:localhost%3A{}", web.address().port());
    Mock::given(method("GET"))
        .and(path("/.well-known/did.json"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", destination.uri()))
        .expect(1)
        .mount(&web)
        .await;
    let resolver = EnrollmentResolver::new(&plc.uri(), &[&local_web]).unwrap();
    assert!(resolver.resolve(&did).await.is_err());
    assert!(resolver.resolve(&format!("{did}:extra")).await.is_err());
    assert!(
        resolver
            .resolve("did:web:unapproved.example")
            .await
            .is_err()
    );
    assert!(destination.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn resolver_rejects_oversized_did_documents() {
    let plc = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/{DID}")))
        .respond_with(ResponseTemplate::new(200).set_body_string("x".repeat(256 * 1024)))
        .expect(1)
        .mount(&plc)
        .await;
    let resolver = EnrollmentResolver::new(&plc.uri(), &[]).unwrap();
    assert!(matches!(
        resolver.resolve(DID).await,
        Err(StorageError::ResourceLimit)
    ));
}

#[tokio::test]
async fn approved_web_origin_can_resolve_its_own_subject() {
    let plc = MockServer::start().await;
    let web = MockServer::start().await;
    let local_web = web.uri().replace("127.0.0.1", "localhost");
    let did = format!("did:web:localhost%3A{}", web.address().port());
    Mock::given(method("GET"))
        .and(path("/.well-known/did.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": did})))
        .expect(1)
        .mount(&web)
        .await;
    let resolver = EnrollmentResolver::new(&plc.uri(), &[&local_web]).unwrap();
    assert_eq!(resolver.resolve(&did).await.unwrap()["id"], did);
    assert!(plc.received_requests().await.unwrap().is_empty());
}
