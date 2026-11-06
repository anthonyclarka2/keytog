//! Canonical string form for the 16-byte [`VaultId`].
//!
//! The Town wire format carries `vaultId` as a lowercase hyphenated UUID-shaped
//! string. [`VaultId`] itself stays the 16-byte type used by `tck-frame/v1`.

use crate::container::VaultId;
use crate::town::TownError;

/// Formats a vault ID as `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`.
///
/// # Examples
///
/// ```
/// use keytog_core::container::VaultId;
/// use keytog_core::town::vault_id_to_string;
///
/// assert_eq!(
///     vault_id_to_string(VaultId::new([0x11; 16])),
///     "11111111-1111-1111-1111-111111111111"
/// );
/// ```
#[must_use]
pub fn vault_id_to_string(vault_id: VaultId) -> String {
    let bytes = vault_id.as_bytes();
    let mut text = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        text.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        text.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    text
}

/// Parses a canonical UUID-shaped vault ID string.
///
/// Uppercase hex is accepted; [`vault_id_to_string`] always emits lowercase.
///
/// # Errors
///
/// Returns [`TownError::InvalidVaultId`] unless the input has hyphens at the
/// canonical positions and 32 hexadecimal digits.
pub fn vault_id_from_string(text: &str) -> Result<VaultId, TownError> {
    let bytes = text.as_bytes();
    if bytes.len() != 36 {
        return Err(TownError::InvalidVaultId);
    }
    let mut out = [0u8; 16];
    let mut out_index = 0;
    let mut index = 0;
    while index < bytes.len() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if bytes[index] != b'-' {
                return Err(TownError::InvalidVaultId);
            }
            index += 1;
            continue;
        }
        let high = hex_nibble(bytes[index]).ok_or(TownError::InvalidVaultId)?;
        let low = hex_nibble(bytes[index + 1]).ok_or(TownError::InvalidVaultId)?;
        if out_index >= out.len() {
            return Err(TownError::InvalidVaultId);
        }
        out[out_index] = (high << 4) | low;
        out_index += 1;
        index += 2;
    }
    if out_index != out.len() {
        return Err(TownError::InvalidVaultId);
    }
    Ok(VaultId::new(out))
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_the_canonical_form() {
        let vault = VaultId::new([
            0x01, 0x92, 0xf0, 0x3a, 0x7c, 0x8b, 0x70, 0x00, 0x80, 0x00, 0x11, 0x22, 0x33, 0x44,
            0x55, 0x66,
        ]);
        assert_eq!(
            vault_id_to_string(vault),
            "0192f03a-7c8b-7000-8000-112233445566"
        );
        assert_eq!(
            vault_id_from_string(&vault_id_to_string(vault)).expect("parse"),
            vault
        );
    }

    #[test]
    fn accepts_uppercase_but_emits_lowercase() {
        let vault = vault_id_from_string("0192F03A-7C8B-7000-8000-112233445566").expect("vault");
        assert_eq!(
            vault_id_to_string(vault),
            "0192f03a-7c8b-7000-8000-112233445566"
        );
    }

    #[test]
    fn rejects_bad_shapes() {
        for text in [
            "",
            "0192f03a7c8b70008000112233445566",
            "0192f03a-7c8b-7000-8000-11223344556",
            "0192f03a-7c8b-7000-8000-1122334455667",
            "0192f03a_7c8b_7000_8000_112233445566",
            "g192f03a-7c8b-7000-8000-112233445566",
            "0192f03a-7c8b-7000-8000-11223344556z",
        ] {
            assert!(
                matches!(vault_id_from_string(text), Err(TownError::InvalidVaultId)),
                "accepted {text}"
            );
        }
    }
}
