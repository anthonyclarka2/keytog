//! Frozen, type-specific Castle AAD encoders.
//!
//! Every builder emits the ASCII domain label, one `0x00` byte, then the
//! listed fixed-width fields with no separators or length prefixes. Integers
//! are unsigned 64-bit big-endian. Callers must use these encoders rather than
//! reconstructing AAD at a call site.

use crate::castle::CastleId;
use crate::container::{VaultId, ZoneId};

const CENVELOPE_LABEL: &[u8] = b"keytog/v1/castle/cenvelope\0";
const DEVICE_ENVELOPE_LABEL: &[u8] = b"keytog/v1/castle/device-envelope\0";
const PUK_ROTATION_LABEL: &[u8] = b"keytog/v1/castle/puk-rotation\0";
const CASTLE_EPOCH_LINK_LABEL: &[u8] = b"keytog/v1/castle/epoch-link\0";
const GRANT_LABEL: &[u8] = b"keytog/v1/castle/grant\0";
const CASTLE_DEK_LABEL: &[u8] = b"keytog/v1/castle/dek-wrap\0";

/// Builds the `CenvelopeAad` byte string.
pub(crate) fn cenvelope_aad(
    vault_id: VaultId,
    epoch: u64,
    member_id: CastleId,
    puk_id: CastleId,
    puk_generation: u64,
    sender_device_id: CastleId,
    sender_head_seq: u64,
) -> Vec<u8> {
    build(&[
        CENVELOPE_LABEL,
        vault_id.as_bytes(),
        zone(),
        &counter(epoch),
        member_id.as_bytes(),
        puk_id.as_bytes(),
        &counter(puk_generation),
        sender_device_id.as_bytes(),
        &counter(sender_head_seq),
    ])
}

/// Builds the `DeviceEnvelopeAad` byte string.
pub(crate) fn device_envelope_aad(
    vault_id: VaultId,
    member_id: CastleId,
    device_id: CastleId,
    puk_id: CastleId,
    puk_generation: u64,
    sender_device_id: CastleId,
    sender_head_seq: u64,
) -> Vec<u8> {
    build(&[
        DEVICE_ENVELOPE_LABEL,
        vault_id.as_bytes(),
        zone(),
        member_id.as_bytes(),
        device_id.as_bytes(),
        puk_id.as_bytes(),
        &counter(puk_generation),
        sender_device_id.as_bytes(),
        &counter(sender_head_seq),
    ])
}

/// Builds the `PukRotationAad` byte string.
pub(crate) fn puk_rotation_aad(
    vault_id: VaultId,
    member_id: CastleId,
    from_puk_id: CastleId,
    to_puk_id: CastleId,
    generation: u64,
    head_seq: u64,
) -> Vec<u8> {
    build(&[
        PUK_ROTATION_LABEL,
        vault_id.as_bytes(),
        zone(),
        member_id.as_bytes(),
        from_puk_id.as_bytes(),
        to_puk_id.as_bytes(),
        &counter(generation),
        &counter(head_seq),
    ])
}

/// Builds the `CastleEpochLinkAad` byte string.
pub(crate) fn castle_epoch_link_aad(
    vault_id: VaultId,
    from_epoch: u64,
    to_epoch: u64,
    sender_device_id: CastleId,
    sender_head_seq: u64,
) -> Vec<u8> {
    build(&[
        CASTLE_EPOCH_LINK_LABEL,
        vault_id.as_bytes(),
        zone(),
        &counter(from_epoch),
        &counter(to_epoch),
        sender_device_id.as_bytes(),
        &counter(sender_head_seq),
    ])
}

/// Builds the `GrantAad` byte string.
#[allow(clippy::too_many_arguments)] // The frozen AAD layout has eight fields.
pub(crate) fn grant_aad(
    vault_id: VaultId,
    object_id: CastleId,
    epoch: u64,
    member_id: CastleId,
    puk_id: CastleId,
    puk_generation: u64,
    sender_device_id: CastleId,
    sender_head_seq: u64,
) -> Vec<u8> {
    build(&[
        GRANT_LABEL,
        vault_id.as_bytes(),
        zone(),
        object_id.as_bytes(),
        &counter(epoch),
        member_id.as_bytes(),
        puk_id.as_bytes(),
        &counter(puk_generation),
        sender_device_id.as_bytes(),
        &counter(sender_head_seq),
    ])
}

/// Builds the `CastleDekAad` byte string for an inline object-DEK wrap.
pub(crate) fn castle_dek_aad(vault_id: VaultId, epoch: u64, object_id: CastleId) -> Vec<u8> {
    build(&[
        CASTLE_DEK_LABEL,
        vault_id.as_bytes(),
        zone(),
        &counter(epoch),
        object_id.as_bytes(),
    ])
}

fn build(parts: &[&[u8]]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(parts.iter().map(|part| part.len()).sum());
    for part in parts {
        aad.extend_from_slice(part);
    }
    aad
}

fn zone() -> &'static [u8] {
    const CASTLE: [u8; 1] = [ZoneId::Castle.wire_byte()];
    &CASTLE
}

fn counter(value: u64) -> [u8; 8] {
    value.to_be_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault() -> VaultId {
        VaultId::new([0x11; 16])
    }

    fn id(byte: u8) -> CastleId {
        CastleId::from_bytes([byte; 16])
    }

    #[test]
    fn cenvelope_aad_is_pinned() {
        let aad = cenvelope_aad(vault(), 3, id(0x22), id(0x33), 2, id(0x44), 7);
        assert_eq!(
            hex::encode(&aad),
            concat!(
                "6b6579746f672f76312f636173746c652f63656e76656c6f706500",
                "11111111111111111111111111111111",
                "01",
                "0000000000000003",
                "22222222222222222222222222222222",
                "33333333333333333333333333333333",
                "0000000000000002",
                "44444444444444444444444444444444",
                "0000000000000007"
            )
        );
        assert_eq!(aad.len(), 116);
    }

    #[test]
    fn device_envelope_aad_is_pinned() {
        let aad = device_envelope_aad(vault(), id(0x22), id(0x55), id(0x33), 2, id(0x44), 7);
        assert_eq!(
            hex::encode(&aad),
            concat!(
                "6b6579746f672f76312f636173746c652f6465766963652d656e76656c6f706500",
                "11111111111111111111111111111111",
                "01",
                "22222222222222222222222222222222",
                "55555555555555555555555555555555",
                "33333333333333333333333333333333",
                "0000000000000002",
                "44444444444444444444444444444444",
                "0000000000000007"
            )
        );
        assert_eq!(aad.len(), 130);
    }

    #[test]
    fn puk_rotation_aad_is_pinned() {
        let aad = puk_rotation_aad(vault(), id(0x22), id(0x33), id(0x66), 2, 8);
        assert_eq!(
            hex::encode(&aad),
            concat!(
                "6b6579746f672f76312f636173746c652f70756b2d726f746174696f6e00",
                "11111111111111111111111111111111",
                "01",
                "22222222222222222222222222222222",
                "33333333333333333333333333333333",
                "66666666666666666666666666666666",
                "0000000000000002",
                "0000000000000008"
            )
        );
        assert_eq!(aad.len(), 111);
    }

    #[test]
    fn epoch_link_aad_is_pinned() {
        let aad = castle_epoch_link_aad(vault(), 2, 3, id(0x44), 7);
        assert_eq!(
            hex::encode(&aad),
            concat!(
                "6b6579746f672f76312f636173746c652f65706f63682d6c696e6b00",
                "11111111111111111111111111111111",
                "01",
                "0000000000000002",
                "0000000000000003",
                "44444444444444444444444444444444",
                "0000000000000007"
            )
        );
        assert_eq!(aad.len(), 85);
    }

    #[test]
    fn castle_vector_aad_matches_the_reference_fixture() {
        use serde_json::Value;

        let file: Value =
            serde_json::from_str(include_str!("../../tests/vectors/castle_vectors.json"))
                .expect("vectors");
        let vault_hex = file["vaultId"].as_str().expect("vault").replace('-', "");
        let vault_bytes: [u8; 16] = hex::decode(vault_hex)
            .expect("vault hex")
            .try_into()
            .expect("16 bytes");
        let vault = VaultId::new(vault_bytes);
        let id = |name: &str| {
            let text = file["ids"][name]["base32"].as_str().expect("base32");
            let parsed = CastleId::from_text(text).expect("id");
            let raw = hex::decode(file["ids"][name]["hex"].as_str().expect("raw id"))
                .expect("raw id hex");
            assert_eq!(parsed.as_bytes().as_slice(), raw.as_slice(), "{name}");
            parsed
        };
        let aad = &file["aad"];
        let epoch = aad["epoch"].as_u64().expect("epoch");
        let generation = aad["pukGeneration"].as_u64().expect("generation");
        let sender_head_seq = aad["senderHeadSeq"].as_u64().expect("sender seq");
        let from_epoch = aad["fromEpoch"].as_u64().expect("from epoch");
        let to_epoch = aad["toEpoch"].as_u64().expect("to epoch");
        let rotation_head_seq = aad["rotationHeadSeq"].as_u64().expect("rotation seq");

        assert_eq!(
            hex::encode(cenvelope_aad(
                vault,
                epoch,
                id("memberId"),
                id("pukId"),
                generation,
                id("deviceId"),
                sender_head_seq,
            )),
            aad["cenvelope"].as_str().expect("cenvelope aad")
        );
        assert_eq!(
            hex::encode(device_envelope_aad(
                vault,
                id("memberId"),
                id("deviceId"),
                id("pukId"),
                generation,
                id("deviceId"),
                sender_head_seq,
            )),
            aad["deviceEnvelope"].as_str().expect("device aad")
        );
        assert_eq!(
            hex::encode(puk_rotation_aad(
                vault,
                id("memberId"),
                id("pukId"),
                id("nextPukId"),
                generation,
                rotation_head_seq,
            )),
            aad["pukRotation"].as_str().expect("rotation aad")
        );
        assert_eq!(
            hex::encode(castle_epoch_link_aad(
                vault,
                from_epoch,
                to_epoch,
                id("deviceId"),
                sender_head_seq,
            )),
            aad["epochLink"].as_str().expect("epoch link aad")
        );
        assert_eq!(
            hex::encode(grant_aad(
                vault,
                id("objectId"),
                epoch,
                id("memberId"),
                id("pukId"),
                generation,
                id("deviceId"),
                sender_head_seq,
            )),
            aad["grant"].as_str().expect("grant aad")
        );
        assert_eq!(
            hex::encode(castle_dek_aad(vault, epoch, id("objectId"))),
            aad["castleDek"].as_str().expect("dek aad")
        );
    }

    #[test]
    fn grant_aad_is_pinned() {
        let aad = grant_aad(vault(), id(0x77), 3, id(0x22), id(0x33), 2, id(0x44), 7);
        assert_eq!(
            hex::encode(&aad),
            concat!(
                "6b6579746f672f76312f636173746c652f6772616e7400",
                "11111111111111111111111111111111",
                "01",
                "77777777777777777777777777777777",
                "0000000000000003",
                "22222222222222222222222222222222",
                "33333333333333333333333333333333",
                "0000000000000002",
                "44444444444444444444444444444444",
                "0000000000000007"
            )
        );
        assert_eq!(aad.len(), 128);
    }

    #[test]
    fn castle_dek_aad_is_pinned() {
        let aad = castle_dek_aad(vault(), 3, id(0x77));
        assert_eq!(
            hex::encode(&aad),
            concat!(
                "6b6579746f672f76312f636173746c652f64656b2d7772617000",
                "11111111111111111111111111111111",
                "01",
                "0000000000000003",
                "77777777777777777777777777777777"
            )
        );
        assert_eq!(aad.len(), 67);
    }
}

#[cfg(test)]
mod binding_tests {
    use super::*;
    use crate::keys::XWingPrivateKey;
    use crate::wrap::{open_secret, seal_secret};

    fn key() -> XWingPrivateKey {
        XWingPrivateKey::from_seed_bytes(&[7u8; 32])
    }

    fn id(byte: u8) -> CastleId {
        CastleId::from_bytes([byte; 16])
    }

    #[test]
    fn every_cenvelope_field_is_bound() {
        let vault = VaultId::new([0x11; 16]);
        let aad = cenvelope_aad(vault, 3, id(0x22), id(0x33), 2, id(0x44), 7);
        let secret = [0x5Au8; 32];
        let envelope = seal_secret(&key().public_key(), &secret, &aad).expect("seal");
        assert_eq!(
            open_secret(&key(), &envelope, &aad)
                .expect("open")
                .as_slice(),
            &secret
        );

        let mutations = [
            cenvelope_aad(
                VaultId::new([0x12; 16]),
                3,
                id(0x22),
                id(0x33),
                2,
                id(0x44),
                7,
            ),
            cenvelope_aad(vault, 4, id(0x22), id(0x33), 2, id(0x44), 7),
            cenvelope_aad(vault, 3, id(0x23), id(0x33), 2, id(0x44), 7),
            cenvelope_aad(vault, 3, id(0x22), id(0x34), 2, id(0x44), 7),
            cenvelope_aad(vault, 3, id(0x22), id(0x33), 3, id(0x44), 7),
            cenvelope_aad(vault, 3, id(0x22), id(0x33), 2, id(0x45), 7),
            cenvelope_aad(vault, 3, id(0x22), id(0x33), 2, id(0x44), 8),
        ];
        for swapped in mutations {
            assert!(open_secret(&key(), &envelope, &swapped).is_err());
        }
    }

    #[test]
    fn every_device_envelope_field_is_bound() {
        let vault = VaultId::new([0x11; 16]);
        let aad = device_envelope_aad(vault, id(0x22), id(0x55), id(0x33), 2, id(0x44), 7);
        let secret = [0x5Au8; 32];
        let envelope = seal_secret(&key().public_key(), &secret, &aad).expect("seal");

        let mutations = [
            device_envelope_aad(
                VaultId::new([0x12; 16]),
                id(0x22),
                id(0x55),
                id(0x33),
                2,
                id(0x44),
                7,
            ),
            device_envelope_aad(vault, id(0x23), id(0x55), id(0x33), 2, id(0x44), 7),
            device_envelope_aad(vault, id(0x22), id(0x56), id(0x33), 2, id(0x44), 7),
            device_envelope_aad(vault, id(0x22), id(0x55), id(0x34), 2, id(0x44), 7),
            device_envelope_aad(vault, id(0x22), id(0x55), id(0x33), 3, id(0x44), 7),
            device_envelope_aad(vault, id(0x22), id(0x55), id(0x33), 2, id(0x45), 7),
            device_envelope_aad(vault, id(0x22), id(0x55), id(0x33), 2, id(0x44), 8),
        ];
        for swapped in mutations {
            assert!(open_secret(&key(), &envelope, &swapped).is_err());
        }
    }

    #[test]
    fn puk_rotation_and_epoch_link_fields_are_bound() {
        let vault = VaultId::new([0x11; 16]);
        let key = key();
        let secret = [0x5Au8; 32];

        let rotation = puk_rotation_aad(vault, id(0x22), id(0x33), id(0x66), 2, 8);
        let envelope = seal_secret(&key.public_key(), &secret, &rotation).expect("seal");
        for swapped in [
            puk_rotation_aad(vault, id(0x23), id(0x33), id(0x66), 2, 8),
            puk_rotation_aad(vault, id(0x22), id(0x34), id(0x66), 2, 8),
            puk_rotation_aad(vault, id(0x22), id(0x33), id(0x67), 2, 8),
            puk_rotation_aad(vault, id(0x22), id(0x33), id(0x66), 3, 8),
            puk_rotation_aad(vault, id(0x22), id(0x33), id(0x66), 2, 9),
        ] {
            assert!(open_secret(&key, &envelope, &swapped).is_err());
        }

        let link = castle_epoch_link_aad(vault, 2, 3, id(0x44), 7);
        let envelope = seal_secret(&key.public_key(), &secret, &link).expect("seal");
        for swapped in [
            castle_epoch_link_aad(vault, 3, 3, id(0x44), 7),
            castle_epoch_link_aad(vault, 2, 4, id(0x44), 7),
            castle_epoch_link_aad(vault, 2, 3, id(0x45), 7),
            castle_epoch_link_aad(vault, 2, 3, id(0x44), 8),
        ] {
            assert!(open_secret(&key, &envelope, &swapped).is_err());
        }
    }
}
