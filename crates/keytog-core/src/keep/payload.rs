//! The encrypted `KBP1` Keep payload header.
//!
//! The header is the first bytes of the ciphertext plaintext:
//!
//! ```text
//! "KBP1" || header_len (u32 big-endian) || JSON header || content
//! ```
//!
//! Every header field is encrypted with the object. The public `kitem` carries
//! no logical timestamps, names, or media types.

use serde::{Deserialize, Serialize};

use crate::keep::{KeepError, KeepId};
use crate::town::{format_timestamp, parse_timestamp_nanos};

/// Magic bytes that identify the version 1 Keep payload header.
pub const KEEP_PAYLOAD_MAGIC: [u8; 4] = *b"KBP1";

/// Maximum encoded JSON header length.
pub const MAX_KEEP_HEADER_LEN: usize = 4096;

/// Maximum `name` length in UTF-8 bytes.
pub const MAX_KEEP_NAME_LEN: usize = 255;

/// Maximum `mediaType` length in bytes.
pub const MAX_KEEP_MEDIA_TYPE_LEN: usize = 255;

/// Maximum `kind` length in bytes.
pub const MAX_KEEP_KIND_LEN: usize = 32;

/// Logical metadata carried inside a Keep ciphertext.
///
/// `logicalCreatedAt` and `logicalUpdatedAt` use the canonical UTC RFC 3339
/// millisecond format from [`crate::town::format_timestamp`]. `nextPart` names
/// the next `objectId` in a multi-part object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeepPayloadHeader {
    /// Caller-asserted logical creation time.
    pub logical_created_at: String,
    /// Caller-asserted logical update time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_updated_at: Option<String>,
    /// Optional display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional media type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    /// Optional next part, named by its `objectId`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_part: Option<KeepId>,
    /// Caller-asserted content kind, such as `file` or `message`.
    pub kind: String,
}

impl KeepPayloadHeader {
    /// Builds a header with a canonical creation timestamp and kind.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::InvalidHeader`] when the timestamp is not canonical
    /// or the kind is malformed.
    pub fn new(logical_created_at: String, kind: String) -> Result<Self, KeepError> {
        let header = Self {
            logical_created_at,
            logical_updated_at: None,
            name: None,
            media_type: None,
            next_part: None,
            kind,
        };
        header.validate()?;
        Ok(header)
    }

    /// Builds a header from Unix seconds using the canonical timestamp format.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::InvalidHeader`] for an out-of-range time or a
    /// malformed kind.
    pub fn from_unix(logical_created_at: u64, kind: &str) -> Result<Self, KeepError> {
        let timestamp =
            format_timestamp(logical_created_at).map_err(|_| KeepError::InvalidHeader)?;
        Self::new(timestamp, kind.to_string())
    }

    /// Validates every header field.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::InvalidHeader`] when a timestamp is not canonical,
    /// the update precedes creation, or a text field is empty, oversized, or
    /// contains control characters.
    pub fn validate(&self) -> Result<(), KeepError> {
        let created = parse_timestamp_nanos(&self.logical_created_at)
            .map_err(|_| KeepError::InvalidHeader)?;
        if let Some(updated) = &self.logical_updated_at {
            let updated = parse_timestamp_nanos(updated).map_err(|_| KeepError::InvalidHeader)?;
            if updated < created {
                return Err(KeepError::InvalidHeader);
            }
        }
        if let Some(name) = &self.name {
            validate_text(name, MAX_KEEP_NAME_LEN)?;
        }
        if let Some(media_type) = &self.media_type
            && !valid_media_type(media_type)
        {
            return Err(KeepError::InvalidHeader);
        }
        if self.kind.is_empty()
            || self.kind.len() > MAX_KEEP_KIND_LEN
            || !self.kind.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
            })
        {
            return Err(KeepError::InvalidHeader);
        }
        Ok(())
    }

    /// Encodes the header without content.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::InvalidHeader`] for invalid fields or a header above
    /// [`MAX_KEEP_HEADER_LEN`], or [`KeepError::Encoding`] when JSON
    /// serialization fails.
    pub fn encode(&self) -> Result<Vec<u8>, KeepError> {
        self.encode_with_content(&[])
    }

    /// Encodes the header followed by `content`.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::InvalidHeader`] for invalid fields or a header above
    /// [`MAX_KEEP_HEADER_LEN`], or [`KeepError::Encoding`] when JSON
    /// serialization fails.
    pub fn encode_with_content(&self, content: &[u8]) -> Result<Vec<u8>, KeepError> {
        self.validate()?;
        let json = serde_json::to_vec(self).map_err(|_| KeepError::Encoding)?;
        if json.is_empty() || json.len() > MAX_KEEP_HEADER_LEN {
            return Err(KeepError::InvalidHeader);
        }
        let length = u32::try_from(json.len()).map_err(|_| KeepError::InvalidHeader)?;
        let mut encoded = Vec::with_capacity(8 + json.len() + content.len());
        encoded.extend_from_slice(&KEEP_PAYLOAD_MAGIC);
        encoded.extend_from_slice(&length.to_be_bytes());
        encoded.extend_from_slice(&json);
        encoded.extend_from_slice(content);
        Ok(encoded)
    }

    /// Decodes the header and returns it with the remaining content.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::InvalidHeader`] for a bad magic value, a truncated
    /// or oversized header, trailing garbage, unknown JSON fields, or invalid
    /// values.
    pub fn decode(plaintext: &[u8]) -> Result<(Self, &[u8]), KeepError> {
        let prefix = plaintext.get(..8).ok_or(KeepError::InvalidHeader)?;
        if prefix.get(..4) != Some(KEEP_PAYLOAD_MAGIC.as_slice()) {
            return Err(KeepError::InvalidHeader);
        }
        let length = u32::from_be_bytes(
            prefix
                .get(4..8)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(KeepError::InvalidHeader)?,
        );
        let length = usize::try_from(length).map_err(|_| KeepError::InvalidHeader)?;
        if length == 0 || length > MAX_KEEP_HEADER_LEN {
            return Err(KeepError::InvalidHeader);
        }
        let end = 8usize
            .checked_add(length)
            .filter(|end| *end <= plaintext.len())
            .ok_or(KeepError::InvalidHeader)?;
        let header: Self =
            serde_json::from_slice(&plaintext[8..end]).map_err(|_| KeepError::InvalidHeader)?;
        header.validate()?;
        Ok((header, &plaintext[end..]))
    }
}

fn validate_text(text: &str, max_len: usize) -> Result<(), KeepError> {
    if text.is_empty() || text.len() > max_len || text.chars().any(char::is_control) {
        return Err(KeepError::InvalidHeader);
    }
    Ok(())
}

fn valid_media_type(media_type: &str) -> bool {
    media_type.len() <= MAX_KEEP_MEDIA_TYPE_LEN
        && media_type.contains('/')
        && media_type
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'"')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> KeepPayloadHeader {
        KeepPayloadHeader {
            logical_created_at: "2026-11-08T12:00:00.000Z".to_string(),
            logical_updated_at: Some("2026-11-08T12:30:00.000Z".to_string()),
            name: Some("notes.txt".to_string()),
            media_type: Some("text/plain".to_string()),
            next_part: Some(KeepId::from_bytes([7u8; 16])),
            kind: "file".to_string(),
        }
    }

    #[test]
    fn header_round_trips_with_content() {
        let header = header();
        let encoded = header.encode_with_content(b"payload").expect("encode");
        assert_eq!(&encoded[..4], b"KBP1");
        let (decoded, content) = KeepPayloadHeader::decode(&encoded).expect("decode");
        assert_eq!(decoded, header);
        assert_eq!(content, b"payload");
    }

    #[test]
    fn optional_fields_are_omitted_when_absent() {
        let header = KeepPayloadHeader::new(
            "2026-11-08T12:00:00.000Z".to_string(),
            "message".to_string(),
        )
        .expect("header");
        let json = serde_json::to_value(&header).expect("json");
        assert!(json.get("logicalUpdatedAt").is_none());
        assert!(json.get("name").is_none());
        assert!(json.get("mediaType").is_none());
        assert!(json.get("nextPart").is_none());
    }

    #[test]
    fn bad_magic_length_and_truncation_are_rejected() {
        let encoded = header().encode().expect("encode");
        let mut bad_magic = encoded.clone();
        bad_magic[0] = b'X';
        assert!(KeepPayloadHeader::decode(&bad_magic).is_err());
        assert!(KeepPayloadHeader::decode(&encoded[..7]).is_err());
    }

    #[test]
    fn update_before_creation_within_one_second_is_rejected() {
        let mut header = header();
        header.logical_created_at = "2026-11-08T12:00:00.900Z".to_string();
        header.logical_updated_at = Some("2026-11-08T12:00:00.100Z".to_string());
        assert!(matches!(header.validate(), Err(KeepError::InvalidHeader)));
        assert!(header.encode().is_err());
    }

    #[test]
    fn unknown_fields_and_caps_are_rejected() {
        let json = br#"{"logicalCreatedAt":"2026-11-08T12:00:00.000Z","kind":"file","extra":1}"#;
        assert!(serde_json::from_slice::<KeepPayloadHeader>(json).is_err());
        let mut header = header();
        header.name = Some("n".repeat(MAX_KEEP_NAME_LEN + 1));
        assert!(header.encode().is_err());
    }
}
