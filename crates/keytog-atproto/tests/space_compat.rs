//! Offline tests for the pinned Spaces Public Beta compatibility matrix (SM-36).

use std::time::Duration;

use keytog_atproto::space::{
    SPACE_MATRIX_BRANCH_COMMIT, SPACE_MATRIX_CHECKED_DATE, SPACE_MATRIX_CHECKED_UNIX,
    SPACE_MATRIX_MAX_AGE_SECONDS, SPACE_MATRIX_TARGET_RELEASE_DATE, SpaceCapabilities,
    SpaceCompatStatus, SpaceHealth, probe_space_capabilities, probe_space_health,
    probe_space_health_with_ca, space_compat, space_compat_for, space_compat_for_capabilities,
    space_compat_for_with_ca, space_host_supported, space_origin_unsupported_reason,
    space_unsupported_reason,
};
use keytog_atproto::{PdsTimeouts, StorageError};
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn timeouts() -> PdsTimeouts {
    PdsTimeouts::new(Duration::from_secs(2), Duration::from_secs(5)).expect("timeouts")
}

fn did_doc_with_kem(did: &str) -> serde_json::Value {
    json!({
        "id": did,
        "verificationMethod": [
            {
                "id": format!("{did}#atproto_kem"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": "zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169"
            }
        ]
    })
}

fn did_doc_without_kem(did: &str) -> serde_json::Value {
    json!({
        "id": did,
        "verificationMethod": []
    })
}

#[test]
fn the_matrix_is_pinned_to_the_public_beta_release() {
    let compat = space_compat();
    assert_eq!(compat.branch_commit, SPACE_MATRIX_BRANCH_COMMIT);
    assert_eq!(compat.branch_commit, "fe4a2fe4");
    assert_eq!(SPACE_MATRIX_TARGET_RELEASE_DATE, "2026-12-01");
    assert_eq!(compat.checked_date, SPACE_MATRIX_CHECKED_DATE);
    assert_eq!(compat.checked_date, "2026-12-02");
    assert_eq!(compat.checked_unix, SPACE_MATRIX_CHECKED_UNIX);
    assert_eq!(compat.checked_unix, 1_796_169_600);
    assert_eq!(compat.max_age_seconds, SPACE_MATRIX_MAX_AGE_SECONDS);
    assert_eq!(compat.max_age_seconds, 30 * 24 * 60 * 60);
    assert!(!compat.public_read_default);
    assert!(!compat.publish_members_default);
    assert!(compat.blob_isolation_verified);
    assert_eq!(compat.token_lifetime_seconds, 600);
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
        "com.atproto.space.confirmRegistration",
        "com.atproto.space.listWriters",
        "com.atproto.space.removeWriter",
        "com.atproto.space.notifyCredentialsRevoked",
        "com.atproto.space.notifyRepoUpdate",
        "com.atproto.space.notifySpaceUpdate",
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
fn federated_public_beta_origins_are_eligible_and_non_default_ports_are_rejected() {
    for url in [
        "https://bsky.social",
        "https://BSKY.SOCIAL",
        "https://bsky.social.",
        "https://bsky.social:443",
        "https://mushroom.us-east.host.bsky.network",
        "https://blackskyweb.xyz",
        "https://eurosky.social",
        "https://northsky.social",
        "https://selfhosted.social",
    ] {
        assert!(space_host_supported(url), "{url} must be eligible");
        assert_eq!(space_unsupported_reason(url), None);
        assert!(matches!(
            space_compat_for(url, SPACE_MATRIX_CHECKED_UNIX),
            SpaceCompatStatus::Supported(_)
        ));
    }

    assert!(
        !space_host_supported("https://bsky.social:8443"),
        "an unverified non-default origin must not be Supported"
    );
    assert!(
        space_unsupported_reason("https://bsky.social:8443")
            .is_some_and(|reason| reason.contains("default HTTPS port"))
    );
    assert!(matches!(
        space_compat_for("https://bsky.social:8443", SPACE_MATRIX_CHECKED_UNIX),
        SpaceCompatStatus::UnsupportedHost
    ));
}

#[test]
fn private_lab_origins_require_private_ca_opt_in() {
    let lab = "https://pds-space1.atmosbox.test";
    assert!(!space_host_supported(lab));
    assert!(matches!(
        space_compat_for_with_ca(lab, false, SPACE_MATRIX_CHECKED_UNIX),
        SpaceCompatStatus::UnsupportedHost
    ));
    assert_eq!(space_origin_unsupported_reason(lab, true), None);
    assert!(matches!(
        space_compat_for_with_ca(lab, true, SPACE_MATRIX_CHECKED_UNIX),
        SpaceCompatStatus::Supported(_)
    ));
}

#[test]
fn the_reference_host_is_supported_at_the_checked_date_and_boundary() {
    let status = space_compat_for("https://bsky.social", SPACE_MATRIX_CHECKED_UNIX);
    let SpaceCompatStatus::Supported(compat) = status else {
        panic!("expected Supported, got {status:?}");
    };
    assert_eq!(compat.branch_commit, "fe4a2fe4");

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
    assert_eq!(compat.branch_commit, "fe4a2fe4");
    assert_eq!(compat.checked_date, "2026-12-02");
}

#[test]
fn insecure_loopback_retired_and_documentation_hosts_are_unsupported() {
    for url in [
        "http://bsky.social",
        "https://localhost",
        "https://sub.localhost",
        "https://localhost:8443",
        "https://127.0.0.1",
        "https://127.0.0.1:8080",
        "https://[::1]",
        "https://[::1]:8080",
        "https://spaces-alpha.host.bsky.network",
        "https://pds.example",
        "https://example.com",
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
    assert!(space_origin_unsupported_reason("https://example.invalid", true).is_some());
}

#[test]
fn space_capabilities_require_both_kem_and_spaces_migration_health() {
    let did = "did:plc:abcdefghijklmnopqrstuvwx";
    let complete_health = SpaceHealth {
        spaces_migration: Some(json!({"publisher": "idle"})),
    };
    let active_health = SpaceHealth {
        spaces_migration: Some(json!({
            "publisher": "running",
            "total": 100,
            "storesMigrated": 90,
            "keysPublished": 85,
            "unpublishable": 1,
            "deactivated": 2,
            "failing": 0,
            "sweepFailing": 0
        })),
    };
    let empty_publisher = SpaceHealth {
        spaces_migration: Some(json!({"publisher": ""})),
    };
    let no_migration = SpaceHealth {
        spaces_migration: None,
    };

    assert!(complete_health.supports_spaces());
    assert!(active_health.supports_spaces());
    assert!(!empty_publisher.supports_spaces());
    assert!(!no_migration.supports_spaces());

    let ready = SpaceCapabilities::from_did_document(&did_doc_with_kem(did), did, complete_health);
    assert!(matches!(
        space_compat_for_capabilities(
            "https://eurosky.social",
            &ready,
            false,
            SPACE_MATRIX_CHECKED_UNIX
        ),
        SpaceCompatStatus::Supported(_)
    ));
    let after = SPACE_MATRIX_CHECKED_UNIX + SPACE_MATRIX_MAX_AGE_SECONDS + 1;
    assert!(matches!(
        space_compat_for_capabilities("https://eurosky.social", &ready, false, after),
        SpaceCompatStatus::StaleMatrix(_)
    ));

    let missing_kem =
        SpaceCapabilities::from_did_document(&did_doc_without_kem(did), did, active_health);
    assert!(matches!(
        space_compat_for_capabilities(
            "https://eurosky.social",
            &missing_kem,
            false,
            SPACE_MATRIX_CHECKED_UNIX
        ),
        SpaceCompatStatus::UnsupportedHost
    ));

    let missing_health =
        SpaceCapabilities::from_did_document(&did_doc_with_kem(did), did, no_migration);
    assert!(matches!(
        space_compat_for_capabilities(
            "https://eurosky.social",
            &missing_health,
            false,
            SPACE_MATRIX_CHECKED_UNIX
        ),
        SpaceCompatStatus::UnsupportedHost
    ));
}

#[tokio::test]
async fn the_optional_health_probe_reads_spaces_migration_without_auth() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/xrpc/_health"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "version": "0.6.1",
            "spacesMigration": {
                "publisher": "idle",
                "total": 10,
                "storesMigrated": 10,
                "keysPublished": 10,
                "unpublishable": 0,
                "deactivated": 0,
                "failing": 0,
                "sweepFailing": 0
            },
        })))
        .expect(3)
        .mount(&server)
        .await;
    let health = probe_space_health(&server.uri(), timeouts(), 64 * 1024)
        .await
        .expect("health");
    let migration = health.migration().expect("migration");
    assert_eq!(migration.publisher, "idle");
    assert_eq!(migration.keys_published, Some(10));
    assert!(health.supports_spaces());
    let requests = server.received_requests().await.expect("requests");
    assert!(requests[0].headers.get("authorization").is_none());

    let health_ca = probe_space_health_with_ca(&server.uri(), timeouts(), 64 * 1024, None)
        .await
        .expect("health ca");
    assert!(health_ca.supports_spaces());

    // Loopback mock server still fails origin validation in space_compat_for_capabilities.
    let did = "did:plc:abcdefghijklmnopqrstuvwx";
    let status = probe_space_capabilities(
        &server.uri(),
        &did_doc_with_kem(did),
        did,
        timeouts(),
        64 * 1024,
        None,
        SPACE_MATRIX_CHECKED_UNIX,
    )
    .await
    .expect("probe capabilities");
    assert!(matches!(status, SpaceCompatStatus::UnsupportedHost));

    let empty = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/xrpc/_health"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"version": "0"})))
        .expect(1)
        .mount(&empty)
        .await;
    let health = probe_space_health(&empty.uri(), timeouts(), 64 * 1024)
        .await
        .expect("health");
    assert_eq!(health.spaces_migration, None);
    assert!(!health.supports_spaces());

    assert!(matches!(
        probe_space_health("http://example.com", timeouts(), 64 * 1024).await,
        Err(StorageError::Config(_))
    ));
}
