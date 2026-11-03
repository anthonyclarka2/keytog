//! Known-answer test for the XWing HPKE primitive.

use hpke::{
    Deserializable, OpModeR, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::Kem,
    kem::XWing, setup_receiver,
};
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
