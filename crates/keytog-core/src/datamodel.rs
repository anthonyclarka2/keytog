//! ATProto data model encoding for hashed and signed records.
//!
//! Records are hashed as DRISL-CBOR under the ATProto data model. `{"$link":
//! cid}` becomes CID tag 42, and the encoder sorts map keys length-first. Encoding
//! raw `serde_json` values instead writes `$link` as an ordinary text-keyed map,
//! so the CID would not match the data model. Floats are not allowed in atproto
//! records. `{"$bytes": ...}` is rejected until base64 decoding is added:
//! attestation inputs carry no bytes, because `signature` objects are stripped
//! before hashing.

use std::collections::BTreeMap;

use atproto_dasl::{Cid, CidCore};
use serde::Serialize;
use serde_json::{Map, Number, Value};

/// Errors from encoding a record under the ATProto data model.
#[derive(Debug, thiserror::Error)]
pub enum DataModelError {
    /// Floats are not allowed in atproto records.
    #[error("floats are not allowed in the ATProto data model")]
    FloatNotAllowed,
    /// `$bytes` objects need base64 decoding, which keytog does not support yet.
    #[error("$bytes values are not supported in hashed records yet")]
    UnsupportedBytes,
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
/// Returns [`DataModelError`] for floats, `$bytes` objects, malformed or
/// unsupported `$link` values, and `$link` objects with other keys.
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
            return match object.get("$link") {
                Some(link) => {
                    parse_link(link.as_str().ok_or(DataModelError::InvalidLink)?).map(Self::Link)
                }
                None => Err(DataModelError::UnsupportedBytes),
            };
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
    fn bytes_objects_are_rejected_until_base64_is_supported() {
        assert!(matches!(
            drisl_bytes(&json!({"b": {"$bytes": "AAAA"}})),
            Err(DataModelError::UnsupportedBytes)
        ));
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
