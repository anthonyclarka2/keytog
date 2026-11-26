//! Offline tests for the pinned Spaces Public Beta compatibility matrix (SM-36).

use std::time::Duration;

use keytog_atproto::space::{
    SPACE_MATRIX_BRANCH_COMMIT, SPACE_MATRIX_CHECKED_DATE, SPACE_MATRIX_CHECKED_UNIX,
    SPACE_MATRIX_MAX_AGE_SECONDS, SPACE_MATRIX_TARGET_RELEASE_DATE, SpaceCompatStatus,
    probe_space_health, space_compat, space_compat_for, space_host_supported,
    space_unsupported_reason,
};
use keytog_atproto::{PdsTimeouts, StorageError};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn timeouts() -> PdsTimeouts {
    PdsTimeouts::new(Duration::from_secs(2), Duration::from_secs(5)).expect("timeouts")
}

#[test]
fn the_matrix_is_pinned_to_the_verification_instant() {
    let compat = space_compat();
    assert_eq!(compat.branch_commit, SPACE_MATRIX_BRANCH_COMMIT);
    assert_eq!(compat.branch_commit, "9ded2074");
    assert_eq!(SPACE_MATRIX_TARGET_RELEASE_DATE, "2026-12-01");
    assert_eq!(compat.checked_date, SPACE_MATRIX_CHECKED_DATE);
    assert_eq!(compat.checked_date, "2026-11-26");
    assert_eq!(compat.checked_unix, SPACE_MATRIX_CHECKED_UNIX);
    assert_eq!(compat.checked_unix, 1_795_651_200);
    assert_eq!(compat.max_age_seconds, SPACE_MATRIX_MAX_AGE_SECONDS);
    assert_eq!(compat.max_age_seconds, 30 * 24 * 60 * 60);
    assert!(!compat.public_read_default);
    assert!(!compat.publish_members_default);
    assert!(compat.blob_isolation_verified);
    assert_eq!(compat.token_lifetime_seconds, 3_600);
    for method in [
        "com.atproto.space.createSpace",
        "com.atproto.space.getSpace",
        "com.atproto.space.updateSpace",
        "com.atproto.space.deleteSpace",
        "com.atproto.space.listSpaces",
        "com.atproto.space.createRecord",
        "com.atproto.space.putRecord",
        "com.atproto.space.deleteRecord",
        "com.atproto.space.applyWrites",
        "com.atproto.space.clearRecords",
        "com.atproto.space.getRecord",
        "com.atproto.space.listRecords",
        "com.atproto.space.getBlob",
        "com.atproto.space.listBlobs",
        "com.atproto.space.getLatestCommit",
        "com.atproto.space.getRepo",
        "com.atproto.space.importRepo",
        "com.atproto.space.listRepoOps",
        "com.atproto.space.getDelegationToken",
        "com.atproto.space.authorizeSpaceSync",
        "com.atproto.space.listWriters",
        "com.atproto.space.removeWriter",
        "com.atproto.space.exportSpaceMeta",
        "com.atproto.space.importSpaceMeta",
        "com.atproto.repo.uploadBlob",
        "com.atproto.memberspace.putMembers",
        "com.atproto.memberspace.removeMembers",
        "com.atproto.memberspace.listMembers",
    ] {
        assert!(
            compat.methods.contains(&method),
            "matrix is missing {method}"
        );
    }
}

#[test]
fn the_supported_host_set_is_explicit_and_documented() {
    assert!(space_host_supported("https://bsky.social"));
    assert!(space_host_supported("https://BSKY.SOCIAL"));
    assert!(space_host_supported("https://bsky.social."));
    assert_eq!(space_unsupported_reason("https://bsky.social"), None);
    assert!(
        !space_host_supported("https://bsky.social:8443"),
        "an unverified non-default origin must not be Supported"
    );
    assert!(
        space_unsupported_reason("https://bsky.social:8443")
            .is_some_and(|reason| reason.contains("default HTTPS port"))
    );
    assert!(
        space_host_supported("https://bsky.social:443"),
        "the default port normalizes away"
    );
    assert_eq!(space_unsupported_reason("https://bsky.social:443"), None);
    assert!(matches!(
        space_compat_for("https://bsky.social:443", SPACE_MATRIX_CHECKED_UNIX),
        SpaceCompatStatus::Supported(_)
    ));
    assert!(matches!(
        space_compat_for("https://bsky.social:8443", SPACE_MATRIX_CHECKED_UNIX),
        SpaceCompatStatus::UnsupportedHost
    ));
}

#[test]
fn the_reference_host_is_supported_at_the_checked_date_and_boundary() {
    let status = space_compat_for("https://bsky.social", SPACE_MATRIX_CHECKED_UNIX);
    let SpaceCompatStatus::Supported(compat) = status else {
        panic!("expected Supported, got {status:?}");
    };
    assert_eq!(compat.branch_commit, "9ded2074");

    let boundary = SPACE_MATRIX_CHECKED_UNIX + SPACE_MATRIX_MAX_AGE_SECONDS;
    assert!(matches!(
        space_compat_for("https://bsky.social", boundary),
        SpaceCompatStatus::Supported(_)
    ));
}

#[test]
fn an_aged_out_matrix_is_stale() {
    let after = SPACE_MATRIX_CHECKED_UNIX + SPACE_MATRIX_MAX_AGE_SECONDS + 1;
    let status = space_compat_for("https://bsky.social", after);
    let SpaceCompatStatus::StaleMatrix(compat) = status else {
        panic!("expected StaleMatrix, got {status:?}");
    };
    assert_eq!(compat.branch_commit, "9ded2074");
    assert_eq!(compat.checked_date, "2026-11-26");
}

#[test]
fn insecure_loopback_retired_and_unlisted_hosts_are_unsupported() {
    for url in [
        "http://bsky.social",
        "https://localhost",
        "https://localhost:8443",
        "https://127.0.0.1",
        "https://127.0.0.1:8080",
        "https://[::1]",
        "https://[::1]:8080",
        "https://spaces-alpha.host.bsky.network",
        "https://pds.example",
        "https://example.invalid",
        "not a url",
        "https://user:pass@bsky.social",
        "https://bsky.social/path",
        "https://bsky.social?x=1",
    ] {
        assert!(
            !space_host_supported(url),
            "{url} must not be treated as a supported Public Beta host"
        );
        assert!(matches!(
            space_compat_for(url, SPACE_MATRIX_CHECKED_UNIX),
            SpaceCompatStatus::UnsupportedHost
        ));
    }
    assert!(
        space_unsupported_reason("https://spaces-alpha.host.bsky.network")
            .is_some_and(|reason| reason.contains("retired"))
    );
    assert!(space_unsupported_reason("http://bsky.social").is_some());
}

#[tokio::test]
async fn the_optional_health_probe_reads_spaces_migration_without_auth() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/xrpc/_health"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "version": "0.0.0",
            "spacesMigration": {"status": "complete"},
        })))
        .expect(1)
        .mount(&server)
        .await;
    let health = probe_space_health(&server.uri(), timeouts(), 64 * 1024)
        .await
        .expect("health");
    assert_eq!(
        health.spaces_migration,
        Some(serde_json::json!({"status": "complete"}))
    );
    let requests = server.received_requests().await.expect("requests");
    assert!(requests[0].headers.get("authorization").is_none());

    let empty = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/xrpc/_health"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"version": "0"})))
        .expect(1)
        .mount(&empty)
        .await;
    let health = probe_space_health(&empty.uri(), timeouts(), 64 * 1024)
        .await
        .expect("health");
    assert_eq!(health.spaces_migration, None);

    assert!(matches!(
        probe_space_health("http://example.com", timeouts(), 64 * 1024).await,
        Err(StorageError::Config(_))
    ));
}
