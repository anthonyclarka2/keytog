//! Unit tests for per-request P-256 signed beta content transport authentication.

use keytog_core::beta_transport::{
    CONTENT_REQUEST_MAX_SKEW_SECONDS, SignedContentRequest, TransportAuthError,
};
use keytog_core::castle::DeviceSigningKey;

const VAULT_ID: &str = "11111111-1111-1111-1111-111111111111";
const ACCOUNT: &str = "did:plc:alice00000000000000000";

#[test]
fn signed_content_request_verifies_and_rejects_tampering() {
    let signer = DeviceSigningKey::from_seed(&[0x21; 32]).expect("signer");
    let body = br#"{"hello":"world"}"#;
    let now = 1_796_200_000;

    let req =
        SignedContentRequest::sign(VAULT_ID, ACCOUNT, "POST", "/v1/items", body, now, &signer)
            .expect("sign");
    assert_eq!(req.vault_id(), VAULT_ID);
    assert_eq!(req.account(), ACCOUNT);
    assert_eq!(req.signing_key(), signer.did_key());
    assert_eq!(req.nonce().len(), 32);

    assert_eq!(
        req.verify(
            VAULT_ID,
            "POST",
            "/v1/items",
            body,
            now + CONTENT_REQUEST_MAX_SKEW_SECONDS
        ),
        Ok(now)
    );

    assert_eq!(
        req.verify("other-vault", "POST", "/v1/items", body, now),
        Err(TransportAuthError)
    );
    assert_eq!(
        req.verify(VAULT_ID, "GET", "/v1/items", body, now),
        Err(TransportAuthError)
    );
    assert_eq!(
        req.verify(VAULT_ID, "POST", "/v1/state", body, now),
        Err(TransportAuthError)
    );
    assert_eq!(
        req.verify(VAULT_ID, "POST", "/v1/items", b"{}", now),
        Err(TransportAuthError)
    );
    assert_eq!(
        req.verify(
            VAULT_ID,
            "POST",
            "/v1/items",
            body,
            now + CONTENT_REQUEST_MAX_SKEW_SECONDS + 1
        ),
        Err(TransportAuthError)
    );
}
