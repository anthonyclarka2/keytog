//! Canonical 16-byte Castle identifiers and record keys.
//!
//! A Castle member, device, PUK, or object identifier is 16 random bytes
//! encoded as 26 lowercase base32 characters (`[a-z2-7]`, no padding). Per-object
//! record keys use the same generator. Sixteen zero bytes encode to 26 `a`s.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::castle::CastleError;

/// Length of a canonical Castle identifier.
pub const CASTLE_ID_TEXT_LEN: usize = 26;

/// A 16-byte Castle identifier with a canonical base32 text form.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CastleId([u8; 16]);

impl CastleId {
    /// Wraps 16 raw identifier bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Generates a random identifier from the operating-system CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::Entropy`] when the OS CSPRNG fails.
    pub fn generate() -> Result<Self, CastleError> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|_| CastleError::Entropy)?;
        Ok(Self(bytes))
    }

    /// Returns the raw identifier bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Encodes the canonical 26-character lowercase base32 form.
    #[must_use]
    pub fn to_text(&self) -> String {
        data_encoding::BASE32_NOPAD
            .encode(&self.0)
            .to_ascii_lowercase()
    }

    /// Parses a canonical 26-character lowercase base32 identifier.
    ///
    /// Decoding rejects uppercase, padding, a non-canonical trailing character,
    /// and any character outside `[a-z2-7]`.
    ///
    /// # Errors
    ///
    /// Returns [`CastleError::InvalidId`] for any non-canonical input.
    pub fn from_text(text: &str) -> Result<Self, CastleError> {
        let bytes = text.as_bytes();
        if bytes.len() != CASTLE_ID_TEXT_LEN
            || !bytes
                .iter()
                .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(byte))
        {
            return Err(CastleError::InvalidId);
        }
        let upper = text.to_ascii_uppercase();
        let decoded = data_encoding::BASE32_NOPAD
            .decode(upper.as_bytes())
            .map_err(|_| CastleError::InvalidId)?;
        let id: [u8; 16] = decoded.try_into().map_err(|_| CastleError::InvalidId)?;
        let id = Self(id);
        if id.to_text() != text {
            return Err(CastleError::InvalidId);
        }
        Ok(id)
    }
}

impl fmt::Debug for CastleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CastleId({})", self.to_text())
    }
}

impl fmt::Display for CastleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_text())
    }
}

impl Serialize for CastleId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_text())
    }
}

impl<'de> Deserialize<'de> for CastleId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::from_text(&text).map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_bytes_encode_to_twenty_six_a_characters() {
        let id = CastleId::from_bytes([0u8; 16]);
        assert_eq!(id.to_text(), "a".repeat(CASTLE_ID_TEXT_LEN));
        assert_eq!(
            CastleId::from_text(&id.to_text()).expect("parse"),
            id,
            "the zero vector must round-trip"
        );
    }

    #[test]
    fn uppercase_and_noncanonical_trailing_bits_are_rejected() {
        assert!(matches!(
            CastleId::from_text("AAAAAAAAAAAAAAAAAAAAAAAAAA"),
            Err(CastleError::InvalidId)
        ));
        assert!(matches!(
            CastleId::from_text("aaaaaaaaaaaaaaaaaaaaaaaaab"),
            Err(CastleError::InvalidId)
        ));
    }
}
