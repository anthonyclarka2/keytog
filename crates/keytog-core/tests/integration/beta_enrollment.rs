//! Device request binding at the beta enrollment boundary.

use keytog_core::beta_enrollment::BetaDeviceEnrollment;
use keytog_core::castle::DeviceSigningKey;
use keytog_core::keys::{RootSeed, XWingPrivateKey};
use serde_json::json;

#[test]
fn changing_any_public_binding_invalidates_the_device_signature() {
    let signer = DeviceSigningKey::from_seed(&[3; 32]).unwrap();
    let wrap_key = XWingPrivateKey::from_root_seed(&RootSeed::from_bytes([4; 32])).public_key();
    let request = BetaDeviceEnrollment::sign(
        "vault",
        "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa",
        1,
        &signer,
        &wrap_key,
    )
    .unwrap();
    assert!(request.verify().is_ok());
    let encoded = serde_json::to_value(request).unwrap();
    let other_signer = DeviceSigningKey::from_seed(&[5; 32]).unwrap();
    let other_wrap = XWingPrivateKey::from_root_seed(&RootSeed::from_bytes([6; 32])).public_key();
    let other_request = BetaDeviceEnrollment::sign(
        "vault",
        "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa",
        1,
        &signer,
        &other_wrap,
    )
    .unwrap();
    let other_encoded = serde_json::to_value(other_request).unwrap();

    for (field, changed) in [
        ("vaultId", json!("different-vault")),
        ("account", json!("did:plc:bbbbbbbbbbbbbbbbbbbbbbbb")),
        ("revision", json!("2")),
        ("signingKey", json!(other_signer.did_key())),
        ("wrapKey", other_encoded["wrapKey"].clone()),
    ] {
        let mut modified = encoded.clone();
        modified[field] = changed;
        let modified: BetaDeviceEnrollment = serde_json::from_value(modified).unwrap();
        assert!(modified.verify().is_err(), "{field}");
    }
}

#[test]
fn verifies_independent_atproto_and_p256_enrollment_vector() {
    use keytog_core::town::Bytes;

    let hpke: serde_json::Value =
        serde_json::from_str(include_str!("../vectors/hpke_xwing_chacha.json")).unwrap();
    let wrap_key = hex::decode(hpke["pkRm"].as_str().unwrap()).unwrap();
    // Encoded independently with @atproto/lex-cbor 0.1.7 and signed by
    // Node crypto using the Castle vector's P-256 scalar, with S normalized.
    let request: BetaDeviceEnrollment = serde_json::from_value(json!({
        "version": 1,
        "vaultId": "vault",
        "account": "did:plc:abcdefghijklmnopqrstuvwx",
        "revision": "7",
        "signingKey": "did:key:zDnaeQa8zprPhHA7Yuxcgc2Uh6XNQgaKjmFZE4EaA9fk5svmJ",
        "wrapKey": Bytes::new(wrap_key),
        "signature": {
            "$bytes": "XfA+NM+YJd25EhLVBHhjie7uHqAoRmY5qIuJus4h75kAadAMorPOP2V70nkpw+Mq1JWPTmsjoAaVR0XHdpl5qg=="
        }
    }))
    .unwrap();
    request.verify().unwrap();
}

#[test]
fn malformed_device_request_identifiers_are_rejected() {
    let signer = DeviceSigningKey::from_seed(&[3; 32]).unwrap();
    let wrap_key = XWingPrivateKey::from_root_seed(&RootSeed::from_bytes([4; 32])).public_key();

    for (vault, account) in [
        ("vault", "did:"),
        ("vault", "did:web:"),
        ("vault", "did:UPPER:account"),
        ("vault", "did:web:account.example/bad"),
        ("vault/bad", "did:web:account.example"),
    ] {
        assert!(BetaDeviceEnrollment::sign(vault, account, 1, &signer, &wrap_key).is_err());
    }
}
