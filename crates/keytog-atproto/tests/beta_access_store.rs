//! Durable beta access policy through the authority's local store.

use keytog_atproto::beta_access_store::{AccessStore, AccessStoreError};
use tempfile::tempdir;

const OWNER: &str = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";

#[tokio::test]
async fn authority_open_refuses_an_alpha_replica() {
    let parent = tempdir().unwrap();
    let path = parent.path().join("alpha");
    let alpha = keytog_atproto::local::LocalReplicaAdapter::open(&path, OWNER, "alpha-vault")
        .await
        .unwrap();
    drop(alpha);

    let result = AccessStore::open(&path, OWNER, "alpha-vault").await;
    assert!(matches!(result, Err(AccessStoreError::UnsupportedFormat)));
}
