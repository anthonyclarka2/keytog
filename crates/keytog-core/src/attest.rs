//! `badge.blue` content CIDs and strict low-S P-256 verification.
//!
//! The content CID covers the record without its `signatures` field plus a
//! `$sig` metadata object with `repository` bound in. The record is encoded
//! under the ATProto data model (`datamodel`), so `$link` is CID tag 42,
//! floats and out-of-range integers are rejected, and the serializer sorts map
//! keys. The reference `atproto-attestation` 0.14.5 encodes raw JSON, which
//! agrees with us for records without `$link`, floats, or unsafe integers.

use atproto_dasl::CidCore;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use serde_json::{Map, Value};

use crate::datamodel::{self, DataModelError};

/// Errors from attestation CID construction and signature verification.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AttestError {
    /// The record is not a JSON object.
    #[error("attestation record must be a JSON object")]
    RecordMustBeObject,
    /// The record has no non-empty `$type`.
    #[error("attestation record must have a non-empty $type")]
    RecordMissingType,
    /// The metadata is not a JSON object.
    #[error("attestation metadata must be a JSON object")]
    MetadataMustBeObject,
    /// The metadata has no non-empty `$type`.
    #[error("attestation metadata must have a non-empty $type")]
    MetadataMissingType,
    /// The record cannot be encoded under the ATProto data model.
    #[error(transparent)]
    DataModel(#[from] DataModelError),
    /// The public key is not a valid SEC1 P-256 point.
    #[error("invalid attestation public key")]
    InvalidPublicKey,
    /// The signature is not 64-byte `r || s` ECDSA.
    #[error("invalid attestation signature encoding")]
    InvalidSignature,
    /// The signature uses a high-S scalar.
    #[error("attestation signature is not low-S")]
    HighS,
    /// The signature does not verify.
    #[error("attestation signature verification failed")]
    VerificationFailed,
}

/// Computes a `badge.blue` content CID.
///
/// The record's `signatures` field is excluded, and the metadata's `cid` and
/// `signature` fields are excluded before `repository` is bound in and the
/// metadata is attached as `$sig`.
///
/// # Errors
///
/// Returns [`AttestError::RecordMustBeObject`],
/// [`AttestError::MetadataMustBeObject`], [`AttestError::RecordMissingType`],
/// [`AttestError::MetadataMissingType`], or [`AttestError::DataModel`] for
/// floats, out-of-range integers, unsupported `$bytes`, and malformed `$link`
/// values.
///
/// # Examples
///
/// ```
/// use keytog_core::attest::content_cid;
/// use serde_json::json;
///
/// let record = json!({"$type": "dev.keytog.entry", "seq": 1});
/// let metadata = json!({"$type": "dev.keytog.signature"});
/// let cid = content_cid(&record, &metadata, "did:plc:example000000000000000")?;
/// assert!(!cid.to_string().is_empty());
/// # Ok::<(), keytog_core::attest::AttestError>(())
/// ```
pub fn content_cid(
    record: &Value,
    metadata: &Value,
    repository: &str,
) -> Result<CidCore, AttestError> {
    let record_object = record.as_object().ok_or(AttestError::RecordMustBeObject)?;
    if !has_type(record_object) {
        return Err(AttestError::RecordMissingType);
    }

    let metadata_object = metadata
        .as_object()
        .ok_or(AttestError::MetadataMustBeObject)?;
    if !has_type(metadata_object) {
        return Err(AttestError::MetadataMissingType);
    }

    // Only the small metadata object is copied. The record is borrowed through
    // an object view, so a large record is not cloned to strip `signatures`.
    let mut sig = metadata_object.clone();
    sig.remove("cid");
    sig.remove("signature");
    sig.insert(
        "repository".to_string(),
        Value::String(repository.to_string()),
    );
    let sig = Value::Object(sig);

    datamodel::record_cid_from_object(record_object, &["signatures", "$sig"], Some(("$sig", &sig)))
        .map_err(AttestError::from)
}

/// Verifies a P-256 signature and rejects high-S encodings.
///
/// `signature` must be 64 bytes in IEEE P1363 `r || s` form. `message` is the
/// raw message: ECDSA hashes it with SHA-256 internally, which matches badge.blue
/// signing the CID bytes. The low-S check
/// happens before verification: `atproto-attestation` normalizes signatures on
/// signing, and its verification path accepts high-S, so strictness belongs
/// here.
///
/// # Errors
///
/// Returns [`AttestError::InvalidSignature`] for a malformed encoding,
/// [`AttestError::HighS`] for `s > n/2`, [`AttestError::InvalidPublicKey`] for
/// a bad SEC1 key, or [`AttestError::VerificationFailed`] when the signature
/// does not verify.
pub fn verify_low_s(
    public_key_sec1: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), AttestError> {
    let signature = Signature::from_slice(signature).map_err(|_| AttestError::InvalidSignature)?;

    if signature.normalize_s().is_some() {
        return Err(AttestError::HighS);
    }

    let verifying_key = VerifyingKey::from_sec1_bytes(public_key_sec1)
        .map_err(|_| AttestError::InvalidPublicKey)?;
    verifying_key
        .verify(message, &signature)
        .map_err(|_| AttestError::VerificationFailed)
}

fn has_type(object: &Map<String, Value>) -> bool {
    object
        .get("$type")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer;
    use serde_json::json;

    const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";

    fn record() -> serde_json::Value {
        json!({
            "$type": "dev.keytog.entry",
            "vaultId": "0192f03a-7c8b-7000-8000-112233445566",
            "zone": "town",
            "rkey": "000000000042",
            "seq": 42,
            "prev": null,
            "payload": { "kind": "post", "text": "hello" },
            "signatures": [{
                "$type": "dev.keytog.signature",
                "key": "did:key:zExample",
                "signature": { "$bytes": "AAAA" }
            }]
        })
    }

    fn metadata() -> serde_json::Value {
        json!({
            "$type": "dev.keytog.signature",
            "key": "did:key:zExample",
            "signature": { "$bytes": "AAAA" },
            "repository": "did:plc:ignored",
            "cid": "bafyignored"
        })
    }

    #[test]
    fn content_cid_known_answer() {
        // Matches atproto-attestation 0.14.5 `create_attestation_cid` for this
        // record (checked 2026-11-03 in a scratch crate). The record has no
        // `$link`, `$bytes`, or floats, so the data-model rules leave it
        // unchanged. Keep this vector stable: it is the badge.blue interop
        // anchor for Phase 2.
        let cid = content_cid(&record(), &metadata(), REPOSITORY).expect("cid");

        assert_eq!(
            cid.to_string(),
            "bafyreiezfiv2kquv52fyefq2eqg7fwbybo2dfkkjbrho72mwh5mm44u7zq"
        );
        assert_eq!(
            hex::encode(cid.to_bytes()),
            "01711220992a2ba54295ee8b82161a240df2d8380bb432a9490c4eefe9963f58ce729fcc"
        );
    }

    #[test]
    fn content_cid_is_independent_of_existing_signatures() {
        let mut unsigned = record();
        unsigned
            .as_object_mut()
            .expect("object")
            .remove("signatures");

        let with_signatures = content_cid(&record(), &metadata(), REPOSITORY).expect("cid");
        let without_signatures = content_cid(&unsigned, &metadata(), REPOSITORY).expect("cid");

        assert_eq!(with_signatures, without_signatures);
    }

    #[test]
    fn content_cid_replaces_an_existing_sig_field() {
        let mut with_sig = record();
        with_sig["$sig"] = json!({"$type": "dev.keytog.signature", "stale": true});

        let base = content_cid(&record(), &metadata(), REPOSITORY).expect("cid");
        let replaced = content_cid(&with_sig, &metadata(), REPOSITORY).expect("cid");

        assert_eq!(base, replaced);
    }

    #[test]
    fn content_cid_binds_repository_rkey_and_seq() {
        let base = content_cid(&record(), &metadata(), REPOSITORY).expect("cid");

        let other_repository =
            content_cid(&record(), &metadata(), "did:plc:otherrepository00000000").expect("cid");
        assert_ne!(base, other_repository);

        let mut other_rkey = record();
        other_rkey["rkey"] = json!("000000000043");
        assert_ne!(
            base,
            content_cid(&other_rkey, &metadata(), REPOSITORY).expect("cid")
        );

        let mut other_seq = record();
        other_seq["seq"] = json!(43);
        assert_ne!(
            base,
            content_cid(&other_seq, &metadata(), REPOSITORY).expect("cid")
        );
    }

    #[test]
    fn content_cid_rejects_missing_type() {
        let mut no_type = record();
        no_type.as_object_mut().expect("object").remove("$type");

        assert!(matches!(
            content_cid(&no_type, &metadata(), REPOSITORY),
            Err(AttestError::RecordMissingType)
        ));
    }

    #[test]
    fn floats_are_rejected_before_hashing() {
        let mut record = record();
        record["score"] = json!(1.5);

        assert!(matches!(
            content_cid(&record, &metadata(), REPOSITORY),
            Err(AttestError::DataModel(DataModelError::FloatNotAllowed))
        ));
    }

    #[test]
    fn low_s_signature_verifies() {
        let cid = content_cid(&record(), &metadata(), REPOSITORY).expect("cid");
        let message = cid.to_bytes();
        let signing_key = signing_key();
        let signature = normalize(signing_key.sign(&message));
        let public_key = signing_key.verifying_key().to_sec1_bytes();

        verify_low_s(&public_key, &message, signature.to_bytes().as_ref())
            .expect("valid low-S signature");
    }

    #[test]
    fn high_s_signature_is_rejected() {
        let cid = content_cid(&record(), &metadata(), REPOSITORY).expect("cid");
        let message = cid.to_bytes();
        let signing_key = signing_key();
        let low = normalize(signing_key.sign(&message));
        let high =
            p256::ecdsa::Signature::from_scalars(low.r(), -low.s()).expect("high-S signature");
        let public_key = signing_key.verifying_key().to_sec1_bytes();

        assert!(matches!(
            verify_low_s(&public_key, &message, high.to_bytes().as_ref()),
            Err(AttestError::HighS)
        ));
    }

    #[test]
    fn modified_message_and_wrong_key_are_rejected() {
        let cid = content_cid(&record(), &metadata(), REPOSITORY).expect("cid");
        let mut message = cid.to_bytes();
        let signing_key = signing_key();
        let signature = normalize(signing_key.sign(&message));
        let public_key = signing_key.verifying_key().to_sec1_bytes();

        message[0] ^= 0x01;
        assert!(matches!(
            verify_low_s(&public_key, &message, signature.to_bytes().as_ref()),
            Err(AttestError::VerificationFailed)
        ));

        message[0] ^= 0x01;
        let other_signing_key = p256::ecdsa::SigningKey::from_slice(&[2u8; 32]).expect("key");
        assert!(matches!(
            verify_low_s(
                &other_signing_key.verifying_key().to_sec1_bytes(),
                &message,
                signature.to_bytes().as_ref()
            ),
            Err(AttestError::VerificationFailed)
        ));
    }

    #[test]
    fn rfc6979_p256_known_answer_rejects_high_s_and_accepts_low_s() {
        // RFC 6979 A.2.5, P-256 with SHA-256, message "sample". The RFC's
        // signature has high S; n - S is the equivalent low-S encoding.
        let public_key = hex::decode(concat!(
            "04",
            "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6",
            "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299"
        ))
        .expect("public key");
        let high_s = hex::decode(concat!(
            "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
            "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"
        ))
        .expect("high-S signature");
        let low_s = hex::decode(concat!(
            "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
            "0834E36AD29A83BF2BC9385E491D6099C8FDF9D1ED67AA7EA5F51F93782857A9"
        ))
        .expect("low-S signature");

        assert!(matches!(
            verify_low_s(&public_key, b"sample", &high_s),
            Err(AttestError::HighS)
        ));
        verify_low_s(&public_key, b"sample", &low_s).expect("low-S signature verifies");
    }

    #[test]
    fn malformed_signature_is_rejected() {
        let signing_key = signing_key();
        assert!(matches!(
            verify_low_s(
                &signing_key.verifying_key().to_sec1_bytes(),
                b"message",
                &[0u8; 63]
            ),
            Err(AttestError::InvalidSignature)
        ));
    }

    fn signing_key() -> p256::ecdsa::SigningKey {
        p256::ecdsa::SigningKey::from_slice(&[1u8; 32]).expect("valid scalar")
    }

    fn normalize(signature: p256::ecdsa::Signature) -> p256::ecdsa::Signature {
        signature.normalize_s().unwrap_or(signature)
    }
}
