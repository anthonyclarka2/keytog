//! P-256 `did:key` encoding and decoding.
//!
//! A P-256 `did:key` is multibase base58btc (`z`) over the unsigned-varint
//! multicodec `p256-pub` (`0x1200`) followed by the 33-byte compressed SEC1
//! point. Decoding accepts only that codec, length, and point encoding.

use multibase::Base;
use unsigned_varint::{decode, encode};

use crate::town::TownError;

/// Multicodec code for a compressed P-256 public key.
const P256_PUB_CODEC: u16 = 0x1200;
/// Length of a compressed P-256 SEC1 point.
const SEC1_COMPRESSED_LEN: usize = 33;

/// Encodes a compressed SEC1 point as `did:key`.
pub(crate) fn encode(sec1: &[u8; SEC1_COMPRESSED_LEN]) -> String {
    let mut codec_buffer = encode::u16_buffer();
    let codec = encode::u16(P256_PUB_CODEC, &mut codec_buffer);
    let mut bytes = Vec::with_capacity(codec.len() + sec1.len());
    bytes.extend_from_slice(codec);
    bytes.extend_from_slice(sec1);
    format!("did:key:{}", multibase::encode(Base::Base58Btc, bytes))
}

/// Decodes a `did:key` into a compressed SEC1 point.
///
/// # Errors
///
/// Returns [`TownError::InvalidDidKey`] for a missing `did:key:` prefix, a
/// non-base58btc multibase, a codec other than `0x1200`, a point that is not
/// exactly 33 bytes, or trailing bytes.
pub(crate) fn decode(did_key: &str) -> Result<[u8; SEC1_COMPRESSED_LEN], TownError> {
    let encoded = did_key
        .strip_prefix("did:key:")
        .ok_or(TownError::InvalidDidKey)?;
    let (base, bytes) = multibase::decode(encoded).map_err(|_| TownError::InvalidDidKey)?;
    if base != Base::Base58Btc {
        return Err(TownError::InvalidDidKey);
    }
    let (codec, rest) = decode::u16(&bytes).map_err(|_| TownError::InvalidDidKey)?;
    if codec != P256_PUB_CODEC {
        return Err(TownError::InvalidDidKey);
    }
    if rest.len() != SEC1_COMPRESSED_LEN {
        return Err(TownError::InvalidDidKey);
    }
    if !matches!(rest.first(), Some(0x02 | 0x03)) {
        return Err(TownError::InvalidDidKey);
    }
    rest.try_into().map_err(|_| TownError::InvalidDidKey)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// W3C did:key P-256 example.
    const W3C_DID_KEY: &str = "did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169";

    #[test]
    fn w3c_p256_example_decodes_to_codec_and_compressed_point() {
        let sec1 = decode(W3C_DID_KEY).expect("decode");
        assert_eq!(
            hex::encode(sec1),
            "037f235830dd3defa722ef1aa249d6a0ddbba4f990b0817538933f573640653542"
        );
        assert_eq!(encode(&sec1), W3C_DID_KEY);
    }

    #[test]
    fn rejects_wrong_codec_length_and_trailing_bytes() {
        let sec1 = decode(W3C_DID_KEY).expect("decode");

        let mut wrong_codec = encode::u16_buffer();
        let codec = encode::u16(0x1201, &mut wrong_codec);
        let mut bytes = Vec::from(codec);
        bytes.extend_from_slice(&sec1);
        assert!(matches!(
            decode(&format!(
                "did:key:{}",
                multibase::encode(Base::Base58Btc, bytes)
            )),
            Err(TownError::InvalidDidKey)
        ));

        let mut short = Vec::from(encode::u16(0x1200, &mut encode::u16_buffer()));
        short.extend_from_slice(&sec1[..32]);
        assert!(matches!(
            decode(&format!(
                "did:key:{}",
                multibase::encode(Base::Base58Btc, short)
            )),
            Err(TownError::InvalidDidKey)
        ));

        let mut trailing = Vec::from(encode::u16(0x1200, &mut encode::u16_buffer()));
        trailing.extend_from_slice(&sec1);
        trailing.push(0);
        assert!(matches!(
            decode(&format!(
                "did:key:{}",
                multibase::encode(Base::Base58Btc, trailing)
            )),
            Err(TownError::InvalidDidKey)
        ));
    }

    #[test]
    fn rejects_non_base58btc_and_missing_prefix() {
        let sec1 = decode(W3C_DID_KEY).expect("decode");
        let mut bytes = Vec::from(encode::u16(0x1200, &mut encode::u16_buffer()));
        bytes.extend_from_slice(&sec1);

        assert!(matches!(
            decode(&format!(
                "did:key:{}",
                multibase::encode(Base::Base64, &bytes)
            )),
            Err(TownError::InvalidDidKey)
        ));
        assert!(matches!(
            decode(&multibase::encode(Base::Base58Btc, &bytes)),
            Err(TownError::InvalidDidKey)
        ));
    }
}
