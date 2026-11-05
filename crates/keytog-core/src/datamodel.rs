//! ATProto data model encoding for hashed and signed records.
//!
//! Records are hashed as DRISL-CBOR under the ATProto data model. `{"$link":
//! cid}` becomes CID tag 42 (blessed CIDv1 only), and `{"$bytes": base64}`
//! becomes a CBOR byte string. The encoder sorts map keys itself, so the model
//! keeps entries in input order. Encoding raw `serde_json` values instead writes
//! both reserved objects as ordinary text-keyed maps, so the CID would not match
//! the data model. Floats are not allowed in atproto records, and integers must
//! be JavaScript-safe (±(2^53 - 1)); larger values are rejected, matching the
//! reference in strict mode (checked 2026-11-05). Record CIDs (for `prev` chains)
//! cover signature bytes; content CIDs strip `signatures` first.
//!
//! The model borrows strings, numbers, and keys from the input. Only tree nodes,
//! decoded `$bytes` values, and `$link` CIDs are owned.
//!
//! Settled 2026-11-03 against `@atproto/lex-json` and `@atproto/lex-cbor` 0.1.7
//! in strict mode: identical CIDs for every case except `$link` CIDv0, which the
//! reference accepts and the data model does not bless. The reference's default
//! (non-strict) mode hashes malformed `$bytes` as maps; keytog rejects them.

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
    /// An integer is outside the JavaScript-safe range, ±(2^53 - 1).
    #[error("integer is outside the ATProto data model range")]
    IntegerOutOfRange,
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
    Encoding(#[source] atproto_dasl::EncodeError),
}

/// Largest integer magnitude the data model accepts (2^53 - 1).
const MAX_SAFE_INTEGER: i128 = (1i128 << 53) - 1;

/// Encodes a JSON record as DRISL-CBOR under the ATProto data model.
///
/// # Errors
///
/// Returns [`DataModelError`] for floats, malformed `$bytes` or `$link` values,
/// and `$link` or `$bytes` objects with other keys.
pub fn drisl_bytes(value: &Value) -> Result<Vec<u8>, DataModelError> {
    let model = DataModelRef::from_json(value)?;
    atproto_dasl::to_vec(&model).map_err(DataModelError::Encoding)
}

/// Computes the CIDv1 (DRISL codec, SHA-256) of a record's DRISL-CBOR.
///
/// # Errors
///
/// Returns the same errors as [`drisl_bytes`].
///
/// # Examples
///
/// ```
/// use keytog_core::datamodel::record_cid;
/// use serde_json::json;
///
/// let cid = record_cid(&json!({"$type": "dev.keytog.entry", "seq": 1}))?;
/// assert!(cid.to_string().starts_with("bafyrei"));
/// # Ok::<(), keytog_core::datamodel::DataModelError>(())
/// ```
pub fn record_cid(value: &Value) -> Result<CidCore, DataModelError> {
    let model = DataModelRef::from_json(value)?;
    atproto_dasl::compute_cid_for(&model).map_err(DataModelError::Encoding)
}

/// Computes a record CID from an object view, skipping `skip` keys and adding
/// `extra` if present.
///
/// The record is borrowed, not cloned. Callers that strip fields use this
/// instead of cloning the whole record.
pub(crate) fn record_cid_from_object(
    object: &Map<String, Value>,
    skip: &[&str],
    extra: Option<(&str, &Value)>,
) -> Result<CidCore, DataModelError> {
    let entries = object_view(object, skip, extra)?;
    atproto_dasl::compute_cid_for(&DataModelRef::Map(entries)).map_err(DataModelError::Encoding)
}

/// Builds map entries from `object`, dropping `skip` keys and appending `extra`.
fn object_view<'a>(
    object: &'a Map<String, Value>,
    skip: &[&str],
    extra: Option<(&'a str, &'a Value)>,
) -> Result<Vec<(&'a str, DataModelRef<'a>)>, DataModelError> {
    let mut entries = Vec::with_capacity(object.len() + usize::from(extra.is_some()));
    for (key, value) in object {
        if skip.contains(&key.as_str()) {
            continue;
        }
        entries.push((key.as_str(), DataModelRef::from_json(value)?));
    }
    if let Some((key, value)) = extra {
        entries.push((key, DataModelRef::from_json(value)?));
    }
    Ok(entries)
}

/// A JSON value borrowed into the data model, ready for DRISL encoding.
///
/// Strings, numbers, and map keys borrow from the input. The DRISL serializer
/// sorts map keys, so entries stay in input order.
enum DataModelRef<'a> {
    Null,
    Bool(bool),
    Number(&'a Number),
    String(&'a str),
    Bytes(Vec<u8>),
    Link(Cid),
    Array(Vec<DataModelRef<'a>>),
    Map(Vec<(&'a str, DataModelRef<'a>)>),
}

impl<'a> DataModelRef<'a> {
    fn from_json(value: &'a Value) -> Result<Self, DataModelError> {
        match value {
            Value::Null => Ok(Self::Null),
            Value::Bool(flag) => Ok(Self::Bool(*flag)),
            Value::Number(number) if number.is_f64() => Err(DataModelError::FloatNotAllowed),
            Value::Number(number) => {
                check_integer_range(number)?;
                Ok(Self::Number(number))
            }
            Value::String(text) => Ok(Self::String(text)),
            Value::Array(items) => items
                .iter()
                .map(Self::from_json)
                .collect::<Result<_, _>>()
                .map(Self::Array),
            Value::Object(object) => Self::from_object(object),
        }
    }

    fn from_object(object: &'a Map<String, Value>) -> Result<Self, DataModelError> {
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
            .map(|(key, value)| Ok((key.as_str(), Self::from_json(value)?)))
            .collect::<Result<Vec<_>, DataModelError>>()
            .map(Self::Map)
    }
}

impl Serialize for DataModelRef<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(flag) => serializer.serialize_bool(*flag),
            Self::Number(number) => number.serialize(serializer),
            Self::String(text) => serializer.serialize_str(text),
            Self::Bytes(bytes) => serializer.serialize_bytes(bytes),
            Self::Link(cid) => cid.serialize(serializer),
            Self::Array(items) => items.serialize(serializer),
            Self::Map(entries) => {
                serializer.collect_map(entries.iter().map(|(key, value)| (*key, value)))
            }
        }
    }
}

/// Rejects integers outside the JavaScript-safe range the data model allows.
fn check_integer_range(number: &Number) -> Result<(), DataModelError> {
    let value = if let Some(value) = number.as_i64() {
        i128::from(value)
    } else if let Some(value) = number.as_u64() {
        i128::from(value)
    } else {
        return Err(DataModelError::IntegerOutOfRange);
    };

    if value.abs() > MAX_SAFE_INTEGER {
        return Err(DataModelError::IntegerOutOfRange);
    }
    Ok(())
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

    #[test]
    fn integers_outside_the_safe_range_are_rejected() {
        for value in [9_007_199_254_740_992u64, u64::MAX] {
            assert!(
                matches!(
                    drisl_bytes(&json!({ "x": value })),
                    Err(DataModelError::IntegerOutOfRange)
                ),
                "accepted {value}"
            );
        }
        for value in [-9_007_199_254_740_992i64, i64::MIN] {
            assert!(
                matches!(
                    drisl_bytes(&json!({ "x": value })),
                    Err(DataModelError::IntegerOutOfRange)
                ),
                "accepted {value}"
            );
        }
    }

    #[test]
    fn safe_integer_boundaries_encode() {
        for value in [9_007_199_254_740_991u64, 0, u64::from(u32::MAX)] {
            assert!(
                drisl_bytes(&json!({ "x": value })).is_ok(),
                "rejected {value}"
            );
        }
        for value in [-9_007_199_254_740_991i64, -1] {
            assert!(
                drisl_bytes(&json!({ "x": value })).is_ok(),
                "rejected {value}"
            );
        }
    }
}
