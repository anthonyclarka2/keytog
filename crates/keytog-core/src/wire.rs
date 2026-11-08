//! Shared ATProto wire types.
//!
//! [`BlobRef`] is the `{ref, mimeType, size}` blob object used by both Town and
//! Castle records. It lives here so the Castle core and the storage adapters
//! share one codec.

use std::fmt;

use atproto_dasl::CidCore;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

/// Errors from shared wire types.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WireError {
    /// The value is not an ATProto blob object.
    #[error("invalid ATProto blob reference")]
    InvalidBlobRef,
    /// The blob CID is not a blessed raw CIDv1.
    #[error("invalid raw CID")]
    InvalidCid,
    /// The MIME type is empty, oversized, or contains bytes that may not appear
    /// in a header value.
    #[error("invalid MIME type")]
    InvalidMimeType,
}

/// An ATProto blob reference with the MIME type and size the store reported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobRef {
    /// Raw-codec CID of the blob bytes.
    pub cid: String,
    /// MIME type returned by the store.
    pub mime_type: String,
    /// Exact blob size in bytes.
    pub size: u64,
}

impl BlobRef {
    /// Builds the ATProto blob object this reference serializes to.
    #[must_use]
    pub fn to_value(&self) -> Value {
        serde_json::json!({
            "$type": "blob",
            "ref": { "$link": self.cid },
            "mimeType": self.mime_type,
            "size": self.size,
        })
    }

    /// Validates an already-constructed blob reference.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::InvalidCid`] when the CID is not a blessed raw
    /// CIDv1 and [`WireError::InvalidMimeType`] for an unusable MIME label.
    pub fn validate(&self) -> Result<(), WireError> {
        parse_raw_cid(&self.cid)?;
        validate_mime_type(&self.mime_type)
    }

    /// Parses the ATProto blob shape.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::InvalidBlobRef`] for a missing or malformed
    /// `ref.$link`, MIME type, or size, [`WireError::InvalidCid`] when the CID is
    /// not a blessed raw CIDv1, and [`WireError::InvalidMimeType`] for an
    /// unusable MIME label.
    pub fn from_value(value: &Value) -> Result<Self, WireError> {
        let object = value.as_object().ok_or(WireError::InvalidBlobRef)?;
        if object.get("$type").and_then(Value::as_str) != Some("blob") {
            return Err(WireError::InvalidBlobRef);
        }
        let cid = object
            .get("ref")
            .and_then(Value::as_object)
            .and_then(|reference| reference.get("$link"))
            .and_then(Value::as_str)
            .ok_or(WireError::InvalidBlobRef)?;
        let mime_type = object
            .get("mimeType")
            .and_then(Value::as_str)
            .ok_or(WireError::InvalidBlobRef)?;
        let size = object
            .get("size")
            .and_then(Value::as_u64)
            .ok_or(WireError::InvalidBlobRef)?;
        let blob = Self {
            cid: cid.to_string(),
            mime_type: mime_type.to_string(),
            size,
        };
        blob.validate()?;
        Ok(blob)
    }
}

impl Serialize for BlobRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_value().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for BlobRef {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        Self::from_value(&value).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for BlobRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} ({}, {} bytes)",
            self.cid, self.mime_type, self.size
        )
    }
}

/// Parses a blessed raw-codec CIDv1 with SHA-256.
fn parse_raw_cid(cid: &str) -> Result<CidCore, WireError> {
    let parsed: CidCore = cid.parse().map_err(|_| WireError::InvalidCid)?;
    let bytes = parsed.to_bytes();
    match bytes.as_slice() {
        [0x01, 0x55, 0x12, 0x20, ..] if bytes.len() == 36 => Ok(parsed),
        _ => Err(WireError::InvalidCid),
    }
}

/// Validates a MIME type for a blob reference.
fn validate_mime_type(mime_type: &str) -> Result<(), WireError> {
    if mime_type.is_empty()
        || mime_type.len() > 255
        || mime_type
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return Err(WireError::InvalidMimeType);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_ref_round_trips_the_atproto_shape() {
        let reference = BlobRef {
            cid: atproto_dasl::compute_raw_cid(b"blob").to_string(),
            mime_type: "application/octet-stream".to_string(),
            size: 4,
        };
        let value = reference.to_value();
        assert_eq!(value["$type"], "blob");
        assert_eq!(value["ref"]["$link"], reference.cid);
        assert_eq!(BlobRef::from_value(&value).expect("parse"), reference);

        let mut bad = value;
        bad["ref"] = serde_json::json!({});
        assert!(matches!(
            BlobRef::from_value(&bad),
            Err(WireError::InvalidBlobRef)
        ));
    }

    #[test]
    fn non_raw_cids_are_rejected() {
        let record = crate::datamodel::record_cid(&serde_json::json!({})).expect("cid");
        let value = serde_json::json!({
            "$type": "blob",
            "ref": { "$link": record.to_string() },
            "mimeType": "application/octet-stream",
            "size": 1,
        });
        assert!(matches!(
            BlobRef::from_value(&value),
            Err(WireError::InvalidCid)
        ));
    }
}
