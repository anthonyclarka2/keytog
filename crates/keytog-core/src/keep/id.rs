//! Canonical Keep identifiers.
//!
//! A Keep device, object, or record key is 16 random bytes encoded as 26
//! lowercase base32 characters, exactly like a Castle identifier. The codec and
//! generator are delegated to the single canonical Castle implementation.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::castle::CastleId;
use crate::keep::KeepError;

/// Length of a canonical Keep identifier.
pub const KEEP_ID_TEXT_LEN: usize = 26;

/// A 16-byte Keep identifier with a canonical base32 text form.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeepId(CastleId);

impl KeepId {
    /// Wraps 16 raw identifier bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(CastleId::from_bytes(bytes))
    }

    /// Generates a random identifier from the operating-system CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::Entropy`] when the OS CSPRNG fails.
    pub fn generate() -> Result<Self, KeepError> {
        CastleId::generate()
            .map(Self)
            .map_err(|_| KeepError::Entropy)
    }

    /// Returns the raw identifier bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 16] {
        self.0.as_bytes()
    }

    /// Encodes the canonical 26-character lowercase base32 form.
    #[must_use]
    pub fn to_text(&self) -> String {
        self.0.to_text()
    }

    /// Parses a canonical 26-character lowercase base32 identifier.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::InvalidId`] for any non-canonical input.
    pub fn from_text(text: &str) -> Result<Self, KeepError> {
        CastleId::from_text(text)
            .map(Self)
            .map_err(|_| KeepError::InvalidId)
    }
}

impl fmt::Debug for KeepId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeepId({})", self.to_text())
    }
}

impl fmt::Display for KeepId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_text())
    }
}

impl Serialize for KeepId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_text())
    }
}

impl<'de> Deserialize<'de> for KeepId {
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
        let id = KeepId::from_bytes([0u8; 16]);
        assert_eq!(id.to_text(), "a".repeat(KEEP_ID_TEXT_LEN));
        assert_eq!(KeepId::from_text(&id.to_text()).expect("parse"), id);
    }

    #[test]
    fn uppercase_and_noncanonical_trailing_bits_are_rejected() {
        assert!(matches!(
            KeepId::from_text("AAAAAAAAAAAAAAAAAAAAAAAAAA"),
            Err(KeepError::InvalidId)
        ));
        assert!(matches!(
            KeepId::from_text("aaaaaaaaaaaaaaaaaaaaaaaaab"),
            Err(KeepError::InvalidId)
        ));
    }
}
