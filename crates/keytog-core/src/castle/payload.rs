//! The encrypted `CKP1` Castle payload header.
//!
//! The header is the first bytes of the ciphertext plaintext:
//!
//! ```text
//! "CKP1" || header_len (u32 big-endian) || JSON header || content
//! ```
//!
//! Every header field is encrypted with the object. The public `citem` carries
//! no logical timestamps, names, or media types.

use serde::{Deserialize, Serialize};

use crate::castle::{CastleError, CastleId};
use crate::town::{format_timestamp, parse_timestamp};

/// Magic bytes that identify the version 1 Castle payload header.
pub const CASTLE_PAYLOAD_MAGIC: [u8; 4] = *b"CKP1";

/// Maximum encoded JSON header length.
pub const MAX_CASTLE_HEADER_LEN: usize = 4096;

/// Maximum `name` length in UTF-8 bytes.
pub const MAX_CASTLE_NAME_LEN: usize = 255;

/// Maximum `mediaType` length in bytes.
pub const MAX_CASTLE_MEDIA_TYPE_LEN: usize = 255;

/// Maximum `kind` length in bytes.
pub const MAX_CASTLE_KIND_LEN: usize = 32;

/// Logical metadata carried inside a Castle ciphertext.
///
/// `logicalCreatedAt` and `logicalUpdatedAt` use the canonical UTC RFC 3339
/// millisecond format from [`crate::town::format_timestamp`]. `nextPart` names
/// the next `objectId` in a multi-part object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CastlePayloadHeader {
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
    pub next_part: Option<CastleId>,
    /// Caller-asserted content kind, such as `file` or `message`.
    pub kind: String,
}

impl CastlePayloadHeader {
    /// Builds a header with a canonical creation timestamp and kind.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::InvalidHeader`] when the timestamp is not
    /// canonical or the kind is malformed.
    pub fn new(logical_created_at: String, kind: String) -> Result<Self, CastleError> {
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
    /// Returns [`CastleError::InvalidHeader`] for an out-of-range time or a
    /// malformed kind.
    pub fn from_unix(logical_created_at: u64, kind: &str) -> Result<Self, CastleError> {
        let timestamp =
            format_timestamp(logical_created_at).map_err(|_| CastleError::InvalidHeader)?;
        Self::new(timestamp, kind.to_string())
    }

    /// Validates every header field.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::InvalidHeader`] when a timestamp is not canonical,
    /// the update precedes creation, or a text field is empty, oversized, or
    /// contains control characters.
    pub fn validate(&self) -> Result<(), CastleError> {
        parse_timestamp(&self.logical_created_at).map_err(|_| CastleError::InvalidHeader)?;
        if let Some(updated) = &self.logical_updated_at {
            let updated = parse_timestamp(updated).map_err(|_| CastleError::InvalidHeader)?;
            let created = parse_timestamp(&self.logical_created_at)
                .map_err(|_| CastleError::InvalidHeader)?;
            if updated < created {
                return Err(CastleError::InvalidHeader);
            }
        }
        if let Some(name) = &self.name {
            validate_text(name, MAX_CASTLE_NAME_LEN)?;
        }
        if let Some(media_type) = &self.media_type
            && !valid_media_type(media_type)
        {
            return Err(CastleError::InvalidHeader);
        }
        if self.kind.is_empty()
            || self.kind.len() > MAX_CASTLE_KIND_LEN
            || !self.kind.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
            })
        {
            return Err(CastleError::InvalidHeader);
        }
        Ok(())
    }

    /// Encodes the header without content.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::InvalidHeader`] for invalid fields or a header
    /// above [`MAX_CASTLE_HEADER_LEN`], or [`CastleError::Encoding`] when JSON
    /// serialization fails.
    pub fn encode(&self) -> Result<Vec<u8>, CastleError> {
        self.encode_with_content(&[])
    }

    /// Encodes the header followed by `content`.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::InvalidHeader`] for invalid fields or a header
    /// above [`MAX_CASTLE_HEADER_LEN`], or [`CastleError::Encoding`] when JSON
    /// serialization fails.
    pub fn encode_with_content(&self, content: &[u8]) -> Result<Vec<u8>, CastleError> {
        self.validate()?;
        let json = serde_json::to_vec(self).map_err(|_| CastleError::Encoding)?;
        if json.is_empty() || json.len() > MAX_CASTLE_HEADER_LEN {
            return Err(CastleError::InvalidHeader);
        }
        let length = u32::try_from(json.len()).map_err(|_| CastleError::InvalidHeader)?;
        let mut encoded = Vec::with_capacity(8 + json.len() + content.len());
        encoded.extend_from_slice(&CASTLE_PAYLOAD_MAGIC);
        encoded.extend_from_slice(&length.to_be_bytes());
        encoded.extend_from_slice(&json);
        encoded.extend_from_slice(content);
        Ok(encoded)
    }

    /// Decodes the header and returns it with the remaining content.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::InvalidHeader`] for a bad magic value, a truncated
    /// or oversized header, trailing garbage, unknown JSON fields, or invalid
    /// values.
    pub fn decode(plaintext: &[u8]) -> Result<(Self, &[u8]), CastleError> {
        let prefix = plaintext.get(..8).ok_or(CastleError::InvalidHeader)?;
        if prefix.get(..4) != Some(CASTLE_PAYLOAD_MAGIC.as_slice()) {
            return Err(CastleError::InvalidHeader);
        }
        let length = u32::from_be_bytes(
            prefix
                .get(4..8)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(CastleError::InvalidHeader)?,
        );
        let length = usize::try_from(length).map_err(|_| CastleError::InvalidHeader)?;
        if length == 0 || length > MAX_CASTLE_HEADER_LEN {
            return Err(CastleError::InvalidHeader);
        }
        let end = 8usize
            .checked_add(length)
            .filter(|end| *end <= plaintext.len())
            .ok_or(CastleError::InvalidHeader)?;
        let header: Self =
            serde_json::from_slice(&plaintext[8..end]).map_err(|_| CastleError::InvalidHeader)?;
        header.validate()?;
        Ok((header, &plaintext[end..]))
    }
}

fn validate_text(text: &str, max_len: usize) -> Result<(), CastleError> {
    if text.is_empty() || text.len() > max_len || text.chars().any(char::is_control) {
        return Err(CastleError::InvalidHeader);
    }
    Ok(())
}

fn valid_media_type(media_type: &str) -> bool {
    media_type.len() <= MAX_CASTLE_MEDIA_TYPE_LEN
        && media_type.contains('/')
        && media_type
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'"')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> CastlePayloadHeader {
        CastlePayloadHeader {
            logical_created_at: "2026-11-08T12:00:00.000Z".to_string(),
            logical_updated_at: Some("2026-11-08T12:30:00.000Z".to_string()),
            name: Some("notes.txt".to_string()),
            media_type: Some("text/plain".to_string()),
            next_part: Some(CastleId::from_bytes([7u8; 16])),
            kind: "file".to_string(),
        }
    }

    #[test]
    fn header_round_trips_with_content() {
        let header = header();
        let encoded = header.encode_with_content(b"payload").expect("encode");
        assert_eq!(&encoded[..4], b"CKP1");
        let (decoded, content) = CastlePayloadHeader::decode(&encoded).expect("decode");
        assert_eq!(decoded, header);
        assert_eq!(content, b"payload");
    }

    #[test]
    fn optional_fields_are_omitted_when_absent() {
        let header = CastlePayloadHeader::new(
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
        assert!(CastlePayloadHeader::decode(&bad_magic).is_err());

        assert!(CastlePayloadHeader::decode(&encoded[..7]).is_err());
        assert!(CastlePayloadHeader::decode(&encoded[..encoded.len() - 1]).is_err());

        let mut oversized = Vec::from(*b"CKP1");
        oversized.extend_from_slice(
            &u32::try_from(MAX_CASTLE_HEADER_LEN + 1)
                .unwrap()
                .to_be_bytes(),
        );
        assert!(CastlePayloadHeader::decode(&oversized).is_err());
    }

    #[test]
    fn invalid_fields_are_rejected() {
        let mut bad_time = header();
        bad_time.logical_created_at = "2026-11-08T12:00:00Z".to_string();
        assert!(bad_time.validate().is_err());

        let mut reversed = header();
        reversed.logical_updated_at = Some("2026-11-08T11:59:59.000Z".to_string());
        assert!(reversed.validate().is_err());

        let mut wrong_kind = header();
        wrong_kind.kind = "File".to_string();
        assert!(wrong_kind.validate().is_err());

        let mut bad_media = header();
        bad_media.media_type = Some("plain".to_string());
        assert!(bad_media.validate().is_err());
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let json = br#"{"logicalCreatedAt":"2026-11-08T12:00:00.000Z","kind":"file","extra":1}"#;
        assert!(serde_json::from_slice::<CastlePayloadHeader>(json).is_err());
    }

    #[test]
    fn header_length_cap_is_enforced() {
        let mut header = header();
        header.name = Some("n".repeat(MAX_CASTLE_NAME_LEN + 1));
        assert!(header.encode().is_err());
    }
}
