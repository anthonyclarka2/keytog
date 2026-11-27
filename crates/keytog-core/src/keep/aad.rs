//! Frozen, type-specific Keep AAD encoders.
//!
//! Every builder emits the ASCII domain label, one `0x00` byte, then the listed
//! fixed-width fields with no separators or length prefixes. Integers are
//! unsigned 64-bit big-endian. Callers must use these encoders rather than
//! reconstructing AAD at a call site.

use crate::container::{ObjectId, VaultId, ZoneId};
use crate::keep::KeepId;

const KENVELOPE_LABEL: &[u8] = b"keytog/v1/keep/kenvelope\0";
const KENVELOPE_RECOVERY_LABEL: &[u8] = b"keytog/v1/keep/kenvelope-recovery\0";
const KEEP_EPOCH_LINK_LABEL: &[u8] = b"keytog/v1/keep/epoch-link\0";
const KEEP_DEK_LABEL: &[u8] = b"keytog/v1/keep/dek-wrap\0";
const KEEP_INDEX_LABEL: &[u8] = b"keytog/v1/keep/index-dek-wrap\0";

const KEEP_INDEX_OBJECT_PREFIX: &[u8; 8] = b"keepidx1";

/// Builds the `KenvelopeAad` byte string for a device recipient.
pub(crate) fn kenvelope_aad(
    vault_id: VaultId,
    epoch: u64,
    device_id: KeepId,
    sender_device_id: KeepId,
    sender_head_seq: u64,
) -> Vec<u8> {
    build(&[
        KENVELOPE_LABEL,
        vault_id.as_bytes(),
        zone(),
        &counter(epoch),
        device_id.as_bytes(),
        sender_device_id.as_bytes(),
        &counter(sender_head_seq),
    ])
}

/// Builds the `KenvelopeRecoveryAad` byte string for the recovery recipient.
pub(crate) fn kenvelope_recovery_aad(
    vault_id: VaultId,
    epoch: u64,
    sender_device_id: KeepId,
    sender_head_seq: u64,
) -> Vec<u8> {
    build(&[
        KENVELOPE_RECOVERY_LABEL,
        vault_id.as_bytes(),
        zone(),
        &counter(epoch),
        sender_device_id.as_bytes(),
        &counter(sender_head_seq),
    ])
}

/// Builds the `KeepEpochLinkAad` byte string.
pub(crate) fn keep_epoch_link_aad(
    vault_id: VaultId,
    from_epoch: u64,
    to_epoch: u64,
    sender_device_id: KeepId,
    sender_head_seq: u64,
) -> Vec<u8> {
    build(&[
        KEEP_EPOCH_LINK_LABEL,
        vault_id.as_bytes(),
        zone(),
        &counter(from_epoch),
        &counter(to_epoch),
        sender_device_id.as_bytes(),
        &counter(sender_head_seq),
    ])
}

/// Builds the `KeepDekAad` byte string for an inline object-DEK wrap.
pub(crate) fn keep_dek_aad(vault_id: VaultId, epoch: u64, object_id: KeepId) -> Vec<u8> {
    build(&[
        KEEP_DEK_LABEL,
        vault_id.as_bytes(),
        zone(),
        &counter(epoch),
        object_id.as_bytes(),
    ])
}

/// Builds the `KeepIndexAad` byte string for an index-DEK wrap.
pub(crate) fn keep_index_aad(vault_id: VaultId, epoch: u64, index_seq: u64) -> Vec<u8> {
    build(&[
        KEEP_INDEX_LABEL,
        vault_id.as_bytes(),
        zone(),
        &counter(epoch),
        &counter(index_seq),
    ])
}

/// Builds the deterministic `tck-frame/v1` object ID for one index version.
pub(crate) fn keep_index_object_id(index_seq: u64) -> ObjectId {
    let mut bytes = [0u8; 16];
    let (prefix, sequence) = bytes.split_at_mut(KEEP_INDEX_OBJECT_PREFIX.len());
    prefix.copy_from_slice(KEEP_INDEX_OBJECT_PREFIX);
    sequence.copy_from_slice(&index_seq.to_be_bytes());
    ObjectId::new(bytes)
}

fn build(parts: &[&[u8]]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(parts.iter().map(|part| part.len()).sum());
    for part in parts {
        aad.extend_from_slice(part);
    }
    aad
}

fn zone() -> &'static [u8] {
    const KEEP: [u8; 1] = [ZoneId::Keep.wire_byte()];
    &KEEP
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

    fn id(byte: u8) -> KeepId {
        KeepId::from_bytes([byte; 16])
    }

    #[test]
    fn kenvelope_aad_is_pinned() {
        let aad = kenvelope_aad(vault(), 3, id(0x22), id(0x44), 7);
        assert_eq!(
            hex::encode(&aad),
            "6b6579746f672f76312f6b6565702f6b656e76656c6f706500\
             11111111111111111111111111111111\
             02\
             0000000000000003\
             22222222222222222222222222222222\
             44444444444444444444444444444444\
             0000000000000007"
        );
        assert_eq!(aad.len(), 90);
    }

    #[test]
    fn kenvelope_recovery_aad_is_pinned() {
        let aad = kenvelope_recovery_aad(vault(), 3, id(0x44), 7);
        assert_eq!(
            hex::encode(&aad),
            "6b6579746f672f76312f6b6565702f6b656e76656c6f70652d7265636f7665727900\
             11111111111111111111111111111111\
             02\
             0000000000000003\
             44444444444444444444444444444444\
             0000000000000007"
        );
        assert_eq!(aad.len(), 83);
    }

    #[test]
    fn keep_epoch_link_aad_is_pinned() {
        let aad = keep_epoch_link_aad(vault(), 2, 3, id(0x44), 7);
        assert_eq!(
            hex::encode(&aad),
            "6b6579746f672f76312f6b6565702f65706f63682d6c696e6b00\
             11111111111111111111111111111111\
             02\
             0000000000000002\
             0000000000000003\
             44444444444444444444444444444444\
             0000000000000007"
        );
        assert_eq!(aad.len(), 83);
    }

    #[test]
    fn keep_dek_aad_is_pinned() {
        let aad = keep_dek_aad(vault(), 3, id(0x77));
        assert_eq!(
            hex::encode(&aad),
            "6b6579746f672f76312f6b6565702f64656b2d7772617000\
             11111111111111111111111111111111\
             02\
             0000000000000003\
             77777777777777777777777777777777"
        );
        assert_eq!(aad.len(), 65);
    }

    #[test]
    fn keep_index_aad_is_pinned() {
        let aad = keep_index_aad(vault(), 3, 12);
        assert_eq!(
            hex::encode(&aad),
            "6b6579746f672f76312f6b6565702f696e6465782d64656b2d7772617000\
             11111111111111111111111111111111\
             02\
             0000000000000003\
             000000000000000c"
        );
        assert_eq!(aad.len(), 63);
    }

    #[test]
    fn keep_index_object_id_is_pinned() {
        assert_eq!(
            hex::encode(keep_index_object_id(12).as_bytes()),
            "6b65657069647831000000000000000c"
        );
        assert_eq!(
            hex::encode(keep_index_object_id(0).as_bytes()),
            "6b656570696478310000000000000000"
        );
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

    fn id(byte: u8) -> KeepId {
        KeepId::from_bytes([byte; 16])
    }

    #[test]
    fn every_kenvelope_field_is_bound() {
        let vault = VaultId::new([0x11; 16]);
        let aad = kenvelope_aad(vault, 3, id(0x22), id(0x44), 7);
        let secret = [0x5Au8; 32];
        let envelope = seal_secret(&key().public_key(), &secret, &aad).expect("seal");
        assert_eq!(
            open_secret(&key(), &envelope, &aad)
                .expect("open")
                .as_slice(),
            &secret
        );

        for swapped in [
            kenvelope_aad(VaultId::new([0x12; 16]), 3, id(0x22), id(0x44), 7),
            kenvelope_aad(vault, 4, id(0x22), id(0x44), 7),
            kenvelope_aad(vault, 3, id(0x23), id(0x44), 7),
            kenvelope_aad(vault, 3, id(0x22), id(0x45), 7),
            kenvelope_aad(vault, 3, id(0x22), id(0x44), 8),
            kenvelope_recovery_aad(vault, 3, id(0x44), 7),
        ] {
            assert!(open_secret(&key(), &envelope, &swapped).is_err());
        }
    }

    #[test]
    fn keep_dek_and_index_aad_fields_are_bound() {
        let vault = VaultId::new([0x11; 16]);
        let secret = [0x5Au8; 32];

        let dek = keep_dek_aad(vault, 3, id(0x77));
        let envelope = seal_secret(&key().public_key(), &secret, &dek).expect("seal");
        for swapped in [
            keep_dek_aad(VaultId::new([0x12; 16]), 3, id(0x77)),
            keep_dek_aad(vault, 4, id(0x77)),
            keep_dek_aad(vault, 3, id(0x78)),
            keep_index_aad(vault, 3, 119),
        ] {
            assert!(open_secret(&key(), &envelope, &swapped).is_err());
        }

        let index = keep_index_aad(vault, 3, 12);
        let envelope = seal_secret(&key().public_key(), &secret, &index).expect("seal");
        for swapped in [
            keep_index_aad(VaultId::new([0x12; 16]), 3, 12),
            keep_index_aad(vault, 4, 12),
            keep_index_aad(vault, 3, 13),
            keep_dek_aad(vault, 3, id(0x0c)),
        ] {
            assert!(open_secret(&key(), &envelope, &swapped).is_err());
        }
    }

    #[test]
    fn recovery_and_link_fields_are_bound() {
        let vault = VaultId::new([0x11; 16]);
        let secret = [0x5Au8; 32];

        let recovery = kenvelope_recovery_aad(vault, 3, id(0x44), 7);
        let envelope = seal_secret(&key().public_key(), &secret, &recovery).expect("seal");
        for swapped in [
            kenvelope_recovery_aad(VaultId::new([0x12; 16]), 3, id(0x44), 7),
            kenvelope_recovery_aad(vault, 4, id(0x44), 7),
            kenvelope_recovery_aad(vault, 3, id(0x45), 7),
            kenvelope_recovery_aad(vault, 3, id(0x44), 8),
        ] {
            assert!(open_secret(&key(), &envelope, &swapped).is_err());
        }

        let link = keep_epoch_link_aad(vault, 2, 3, id(0x44), 7);
        let envelope = seal_secret(&key().public_key(), &secret, &link).expect("seal");
        for swapped in [
            keep_epoch_link_aad(vault, 3, 3, id(0x44), 7),
            keep_epoch_link_aad(vault, 2, 4, id(0x44), 7),
            keep_epoch_link_aad(vault, 2, 3, id(0x45), 7),
            keep_epoch_link_aad(vault, 2, 3, id(0x44), 8),
        ] {
            assert!(open_secret(&key(), &envelope, &swapped).is_err());
        }
    }
}

#[cfg(test)]
mod vector_tests {
    use super::*;

    #[test]
    fn keep_vector_aad_and_object_id_match_the_reference_fixture() {
        use serde_json::Value;

        let file: Value =
            serde_json::from_str(include_str!("../../tests/vectors/keep_vectors.json"))
                .expect("vectors");
        let vault_hex = file["vaultId"].as_str().expect("vault").replace('-', "");
        let vault_bytes: [u8; 16] = hex::decode(vault_hex)
            .expect("vault hex")
            .try_into()
            .expect("16 bytes");
        let vault = VaultId::new(vault_bytes);
        let recipient = KeepId::from_text(
            file["ids"]["recipientDeviceId"]["base32"]
                .as_str()
                .expect("recipient"),
        )
        .expect("id");
        let sender = KeepId::from_bytes([0x44; 16]);
        let object = KeepId::from_text(file["ids"]["objectId"]["base32"].as_str().expect("object"))
            .expect("id");
        let aad = &file["aad"];

        assert_eq!(
            hex::encode(kenvelope_aad(vault, 3, recipient, sender, 7)),
            aad["kenvelope"].as_str().expect("kenvelope aad")
        );
        assert_eq!(
            hex::encode(kenvelope_recovery_aad(vault, 3, sender, 7)),
            aad["kenvelopeRecovery"].as_str().expect("recovery aad")
        );
        assert_eq!(
            hex::encode(keep_epoch_link_aad(vault, 2, 3, sender, 7)),
            aad["epochLink"].as_str().expect("epoch link aad")
        );
        assert_eq!(
            hex::encode(keep_dek_aad(vault, 3, object)),
            aad["dek"].as_str().expect("dek aad")
        );
        assert_eq!(
            hex::encode(keep_index_aad(vault, 3, 12)),
            aad["index"].as_str().expect("index aad")
        );
        assert_eq!(
            hex::encode(keep_index_object_id(12).as_bytes()),
            aad["indexObjectId"].as_str().expect("index object id")
        );
    }
}
