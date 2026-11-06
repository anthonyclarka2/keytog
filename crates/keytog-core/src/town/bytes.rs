//! The `$bytes` wire newtype.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

/// Bytes encoded as the ATProto `{"$bytes": "<base64>"}` object.
///
/// Standard base64 (RFC 4648 section 4) is used for encoding. Decoding accepts
/// the same optional-padding rules as [`crate::datamodel`]: padded input must
/// be fully padded, and unpadded input must contain no `=`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Bytes(Vec<u8>);

impl Bytes {
    /// Wraps raw bytes.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Borrows the decoded bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Returns the number of bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns whether there are no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Bytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Bytes").field(&self.0.len()).finish()
    }
}

impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        BytesWire {
            value: data_encoding::BASE64.encode(&self.0),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = BytesWire::deserialize(deserializer)?;
        decode_base64(&wire.value)
            .map(Self)
            .map_err(|()| de::Error::custom("invalid $bytes base64"))
    }
}

/// Decodes standard base64 with the data model's optional-padding rules.
fn decode_base64(text: &str) -> Result<Vec<u8>, ()> {
    let base = if text.ends_with('=') {
        data_encoding::BASE64
    } else {
        data_encoding::BASE64_NOPAD
    };
    let mut specification = base.specification();
    specification.check_trailing_bits = false;
    let encoding = specification.encoding().map_err(|_| ())?;
    encoding.decode(text.as_bytes()).map_err(|_| ())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BytesWire {
    #[serde(rename = "$bytes")]
    value: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_serialize_as_the_reserved_object() {
        let bytes = Bytes::new(vec![0, 1, 2, 3]);
        assert_eq!(
            serde_json::to_value(&bytes).expect("serialize"),
            serde_json::json!({"$bytes": "AAECAw=="})
        );
    }

    #[test]
    fn bytes_round_trip_with_optional_padding() {
        for text in ["AAECAw==", "AAECAw"] {
            let bytes: Bytes =
                serde_json::from_value(serde_json::json!({"$bytes": text})).expect("decode");
            assert_eq!(bytes.as_slice(), &[0, 1, 2, 3]);
        }
    }

    #[test]
    fn malformed_bytes_are_rejected() {
        for value in [
            serde_json::json!({"$bytes": "AAEC!w=="}),
            serde_json::json!({"$bytes": "AAECAw="}),
            serde_json::json!({"$bytes": "AAECAw==="}),
            serde_json::json!({"$bytes": 5}),
            serde_json::json!({"$bytes": "AAEC", "extra": true}),
            serde_json::json!({"$other": "AAEC"}),
        ] {
            assert!(
                serde_json::from_value::<Bytes>(value.clone()).is_err(),
                "accepted {value}"
            );
        }
    }
}
