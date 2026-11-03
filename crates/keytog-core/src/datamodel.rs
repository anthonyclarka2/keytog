//! ATProto data model encoding for hashed and signed records.
//!
//! Records are hashed as DRISL-CBOR under the ATProto data model. `{"$link":
//! cid}` becomes CID tag 42 (blessed CIDv1 only), and `{"$bytes": base64}`
//! becomes a CBOR byte string. The encoder sorts map keys length-first. Encoding
//! raw `serde_json` values instead writes both reserved objects as ordinary
//! text-keyed maps, so the CID would not match the data model. Floats are not
//! allowed in atproto records. Record CIDs (for `prev` chains) cover signature
//! bytes; content CIDs strip `signatures` first.
//!
//! Settled 2026-11-03 against `@atproto/lex-json` and `@atproto/lex-cbor` 0.1.7
//! in strict mode: identical CIDs for every case except `$link` CIDv0, which the
//! reference accepts and the data model does not bless. The reference's default
//! (non-strict) mode hashes malformed `$bytes` as maps; keytog rejects them.

use std::collections::BTreeMap;

use atproto_dasl::{Cid, CidCore};
use serde::Serialize;
use serde_json::{Map, Number, Value};

/// Errors from encoding a record under the ATProto data model.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DataModelError {
    /// Floats are not allowed in atproto records.
    #[error("floats are not allowed in the ATProto data model")]
    FloatNotAllowed,
    /// A `$bytes` value is not base64 (RFC 4648 section 4, padding optional).
    #[error("$bytes value is not valid base64")]
    InvalidBytes,
    /// A `$link` value is not a CIDv1 with DRISL or raw codec and SHA-256.
    #[error("$link value is not a supported CIDv1")]
    InvalidLink,
    /// A `$link` or `$bytes` object carries keys other than that one key.
    #[error("$link and $bytes objects must contain only that key")]
    MixedReservedKeys,
    /// DRISL encoding failed.
    #[error("DRISL encoding failed")]
    Encoding,
}

/// Encodes a JSON record as DRISL-CBOR under the ATProto data model.
///
/// # Errors
///
/// Returns [`DataModelError`] for floats, malformed `$bytes` or `$link` values,
/// and `$link` or `$bytes` objects with other keys.
pub fn drisl_bytes(value: &Value) -> Result<Vec<u8>, DataModelError> {
    let model = DataModel::from_json(value)?;
    atproto_dasl::to_vec(&model).map_err(|_| DataModelError::Encoding)
}

/// Computes the CIDv1 (DRISL codec, SHA-256) of a record's DRISL-CBOR.
///
/// # Errors
///
/// Returns the same errors as [`drisl_bytes`].
pub fn record_cid(value: &Value) -> Result<CidCore, DataModelError> {
    let model = DataModel::from_json(value)?;
    atproto_dasl::compute_cid_for(&model).map_err(|_| DataModelError::Encoding)
}

/// A JSON value converted to the data model, ready for DRISL encoding.
enum DataModel {
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Bytes(Vec<u8>),
    Link(Cid),
    Array(Vec<DataModel>),
    Map(BTreeMap<String, DataModel>),
}

impl DataModel {
    fn from_json(value: &Value) -> Result<Self, DataModelError> {
        match value {
            Value::Null => Ok(Self::Null),
            Value::Bool(flag) => Ok(Self::Bool(*flag)),
            Value::Number(number) if number.is_f64() => Err(DataModelError::FloatNotAllowed),
            Value::Number(number) => Ok(Self::Number(number.clone())),
            Value::String(text) => Ok(Self::String(text.clone())),
            Value::Array(items) => items
                .iter()
                .map(Self::from_json)
                .collect::<Result<_, _>>()
                .map(Self::Array),
            Value::Object(object) => Self::from_object(object),
        }
    }

    fn from_object(object: &Map<String, Value>) -> Result<Self, DataModelError> {
        let reserved = object.contains_key("$link") || object.contains_key("$bytes");
        if reserved {
            if object.len() != 1 {
                return Err(DataModelError::MixedReservedKeys);
            }
            if let Some(link) = object.get("$link") {
                let text = link.as_str().ok_or(DataModelError::InvalidLink)?;
                return parse_link(text).map(Self::Link);
            }
            let text = object
                .get("$bytes")
                .and_then(Value::as_str)
                .ok_or(DataModelError::InvalidBytes)?;
            return decode_base64(text).map(Self::Bytes);
        }

        object
            .iter()
            .map(|(key, value)| Ok((key.clone(), Self::from_json(value)?)))
            .collect::<Result<BTreeMap<_, _>, DataModelError>>()
            .map(Self::Map)
    }
}

impl Serialize for DataModel {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(flag) => serializer.serialize_bool(*flag),
            Self::Number(number) => number.serialize(serializer),
            Self::String(text) => serializer.serialize_str(text),
            Self::Bytes(bytes) => serializer.serialize_bytes(bytes),
            Self::Link(cid) => cid.serialize(serializer),
            Self::Array(items) => items.serialize(serializer),
            Self::Map(entries) => entries.serialize(serializer),
        }
    }
}

/// Accepts CIDv1 with the DRISL (`0x71`) or raw (`0x55`) codec and SHA-256,
/// the blessed set in the data model. Byte layout: version `01`, codec, multihash
/// `12 20` (SHA-256, 32 bytes).
fn parse_link(text: &str) -> Result<Cid, DataModelError> {
    let cid: CidCore = text.parse().map_err(|_| DataModelError::InvalidLink)?;
    let bytes = cid.to_bytes();
    match bytes.as_slice() {
        [0x01, 0x71 | 0x55, 0x12, 0x20, ..] if bytes.len() == 36 => Ok(Cid(cid)),
        _ => Err(DataModelError::InvalidLink),
    }
}

/// Decodes standard base64 (RFC 4648 section 4). Padding is optional: input that
/// contains `=` must be fully padded, and input without it must be unpadded.
/// Non-zero trailing bits are ignored, as in the TypeScript reference, so
/// non-canonical strings decode to the same bytes.
fn decode_base64(text: &str) -> Result<Vec<u8>, DataModelError> {
    let base = if text.ends_with('=') {
        data_encoding::BASE64
    } else {
        data_encoding::BASE64_NOPAD
    };
    let mut specification = base.specification();
    specification.check_trailing_bits = false;
    let encoding = specification
        .encoding()
        .map_err(|_| DataModelError::InvalidBytes)?;
    encoding
        .decode(text.as_bytes())
        .map_err(|_| DataModelError::InvalidBytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CID: &str = "bafyreiezfiv2kquv52fyefq2eqg7fwbybo2dfkkjbrho72mwh5mm44u7zq";

    #[test]
    fn link_is_encoded_as_cbor_tag_42_with_identity_prefix() {
        let record = json!({"link": {"$link": CID}});
        let expected = concat!(
            "a1",         // map(1)
            "646c696e6b", // "link"
            "d82a",       // tag 42
            "5825",       // byte string of 37 bytes
            "00",         // multibase identity prefix
            "01711220992a2ba54295ee8b82161a240df2d8380bb432a9490c4eefe9963f58ce729fcc",
        );

        assert_eq!(hex::encode(drisl_bytes(&record).expect("encode")), expected);
    }

    #[test]
    fn raw_codec_blob_links_are_accepted() {
        let raw = atproto_dasl::compute_raw_cid(b"blob bytes").to_string();
        let record = json!({"ref": {"$link": raw}});

        let encoded = hex::encode(drisl_bytes(&record).expect("encode"));
        assert!(encoded.contains("d82a5825"), "expected tag 42: {encoded}");
    }

    #[test]
    fn map_keys_are_sorted_length_first() {
        let record = json!({"prev": null, "seq": 1});
        let expected = concat!(
            "a2",         // map(2)
            "63736571",   // "seq" (length 3 sorts first)
            "01",         // 1
            "6470726576", // "prev"
            "f6",         // null
        );

        assert_eq!(hex::encode(drisl_bytes(&record).expect("encode")), expected);
    }

    #[test]
    fn floats_are_rejected() {
        assert!(matches!(
            drisl_bytes(&json!({"score": 1.5})),
            Err(DataModelError::FloatNotAllowed)
        ));
    }

    #[test]
    fn integral_float_literals_are_rejected_not_normalized() {
        let parsed: serde_json::Value =
            serde_json::from_str(r#"{"x": 1.0, "y": 1e2}"#).expect("json");

        assert!(matches!(
            drisl_bytes(&parsed),
            Err(DataModelError::FloatNotAllowed)
        ));
    }

    #[test]
    fn bytes_are_encoded_as_cbor_byte_strings() {
        let record = json!({"b": {"$bytes": "AAECAw=="}});
        let expected = concat!(
            "a1",   // map(1)
            "6162", // "b"
            "44",   // byte string of 4 bytes
            "00010203",
        );

        assert_eq!(hex::encode(drisl_bytes(&record).expect("encode")), expected);
    }

    #[test]
    fn unpadded_bytes_encode_like_padded_bytes() {
        let padded = drisl_bytes(&json!({"b": {"$bytes": "AAECAw=="}})).expect("padded");
        let unpadded = drisl_bytes(&json!({"b": {"$bytes": "AAECAw"}})).expect("unpadded");

        assert_eq!(unpadded, padded);
    }

    #[test]
    fn empty_bytes_are_an_empty_byte_string() {
        let record = json!({"b": {"$bytes": ""}});
        let expected = concat!(
            "a1",   // map(1)
            "6162", // "b"
            "40",   // empty byte string
        );

        assert_eq!(hex::encode(drisl_bytes(&record).expect("encode")), expected);
    }

    #[test]
    fn non_zero_trailing_bits_decode_like_the_reference() {
        let canonical = drisl_bytes(&json!({"b": {"$bytes": "AAECAw=="}})).expect("canonical");
        let trailing = drisl_bytes(&json!({"b": {"$bytes": "AAECAx=="}})).expect("trailing");

        assert_eq!(trailing, canonical);
    }

    #[test]
    fn malformed_base64_is_rejected() {
        for text in ["AAEC!w==", "AAECAw=", "AAECAw==="] {
            assert!(
                matches!(
                    drisl_bytes(&json!({"b": {"$bytes": text}})),
                    Err(DataModelError::InvalidBytes)
                ),
                "accepted {text}"
            );
        }
        assert!(matches!(
            drisl_bytes(&json!({"b": {"$bytes": 5}})),
            Err(DataModelError::InvalidBytes)
        ));
    }

    #[test]
    fn bytes_objects_with_other_keys_are_rejected() {
        assert!(matches!(
            drisl_bytes(&json!({"b": {"$bytes": "AAEC", "x": 1}})),
            Err(DataModelError::MixedReservedKeys)
        ));
    }

    #[test]
    fn record_cid_covers_signature_bytes() {
        let signed = json!({
            "signatures": [{"key": "did:key:zExample", "signature": {"$bytes": "AAECAw=="}}]
        });

        assert!(record_cid(&signed).is_ok());
    }

    #[test]
    fn link_objects_with_other_keys_are_rejected() {
        assert!(matches!(
            drisl_bytes(&json!({"x": {"$link": CID, "y": 1}})),
            Err(DataModelError::MixedReservedKeys)
        ));
    }

    #[test]
    fn links_must_be_supported_cidv1() {
        assert!(matches!(
            drisl_bytes(&json!({"x": {"$link": "not-a-cid"}})),
            Err(DataModelError::InvalidLink)
        ));
        assert!(matches!(
            drisl_bytes(&json!({"x": {"$link": "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"}})),
            Err(DataModelError::InvalidLink)
        ));
    }
}
