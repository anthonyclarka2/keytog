//! Known-answer test for the XWing HPKE primitive.
//!
//! The vector is `draft-ietf-hpke-pq-03` XWing with HKDF-SHA256 and
//! ChaCha20Poly1305 in Base mode, as its `note` field states. `hpke 0.15.1`
//! cites several X-Wing revisions across its docs; CONTEXT.md records the
//! mismatch before any interop claim.

use hpke::{
    Deserializable, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    kem::Kem, kem::XWing, setup_receiver, setup_sender_with_rng,
};
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use serde_json::Value;

fn field(vector: &Value, name: &str) -> Vec<u8> {
    let encoded = vector[name]
        .as_str()
        .unwrap_or_else(|| panic!("missing hex field {name}"));
    hex::decode(encoded).unwrap_or_else(|error| panic!("invalid hex in {name}: {error}"))
}

#[test]
fn xwing_hpke_base_mode_kat() {
    let vector: Value =
        serde_json::from_str(include_str!("vectors/hpke_xwing_chacha.json")).expect("vector");

    assert_eq!(vector["mode"], 0, "Base mode");
    assert_eq!(vector["kem_id"], 0x647a, "X-Wing (MLKEM768-X25519)");
    assert_eq!(vector["kdf_id"], 1, "HKDF-SHA256");
    assert_eq!(vector["aead_id"], 3, "ChaCha20Poly1305");

    let encoded_private = field(&vector, "skRm");
    let encoded_public = field(&vector, "pkRm");
    let private = <XWing as Kem>::PrivateKey::from_bytes(&encoded_private).expect("private key");
    let public = <XWing as Kem>::PublicKey::from_bytes(&encoded_public).expect("public key");

    assert_eq!(<XWing as Kem>::sk_to_pk(&private), public);

    let (derived_private, derived_public) = <XWing as Kem>::derive_keypair(&field(&vector, "ikmR"));
    assert_eq!(derived_private.to_bytes().as_ref(), encoded_private);
    assert_eq!(derived_public.to_bytes().as_ref(), encoded_public);

    let encapsulated =
        <XWing as Kem>::EncappedKey::from_bytes(&field(&vector, "enc")).expect("encapsulated key");
    let info = field(&vector, "info");
    let aad = field(&vector, "aad");
    let ciphertext = field(&vector, "ct");
    let expected_plaintext = field(&vector, "pt");

    let mut receiver = setup_receiver::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeR::Base,
        &private,
        &encapsulated,
        &info,
    )
    .expect("receiver context");

    let plaintext = receiver.open(&ciphertext, &aad).expect("open");

    assert_eq!(plaintext, expected_plaintext);
}

/// `hpke 0.15.1` has no authenticated encapsulation for X-Wing. It asserts
/// (panics) instead of returning `HpkeError`, so keytog must never pass
/// `OpModeS::Auth` or `OpModeR::Auth`. Sender authentication therefore needs a
/// separate signature (ROADMAP Phase 3). This test fails if upstream adds the
/// mode, which would reopen that choice, or changes the panic.
#[test]
#[should_panic(expected = "X-Wing doesn't support authenticated encapsulation")]
fn xwing_panics_on_authenticated_encapsulation() {
    let (sender_private, sender_public) = <XWing as Kem>::derive_keypair(&[7u8; 32]);
    let (_, recipient_public) = <XWing as Kem>::derive_keypair(&[8u8; 32]);

    let _ = setup_sender_with_rng::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeS::Auth((sender_private, sender_public)),
        &recipient_public,
        b"keytog/test/auth",
        &mut ChaCha20Rng::from_seed([0x44; 32]),
    );
}
