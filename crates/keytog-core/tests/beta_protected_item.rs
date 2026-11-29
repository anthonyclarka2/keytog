//! Beta encrypted framing, audience binding and copied-key behavior.

use std::collections::BTreeMap;

use keytog_core::beta_item::{ItemAudience, ItemContext, ProtectedItem};
use keytog_core::castle::{DeviceSigningKey, DeviceWrapKey};
use keytog_core::container::{ObjectId, VaultId};

#[test]
fn signed_item_rejects_a_changed_audience_revision_or_signer() {
    let author = DeviceSigningKey::from_seed(&[1; 32]).unwrap();
    let reader = DeviceSigningKey::from_seed(&[2; 32]).unwrap();
    let wrap = DeviceWrapKey::from_seed(&[3; 32]);
    let recipients = BTreeMap::from([(reader.did_key(), wrap.public_key())]);
    let context = ItemContext::new(
        VaultId::new([4; 16]),
        ObjectId::new([5; 16]),
        1,
        ItemAudience::Castle,
    )
    .unwrap();
    let (item, sealed) = ProtectedItem::seal(&context, b"fixture", &author, &recipients).unwrap();
    assert_eq!(
        &*item
            .open(
                &context,
                &author.public_key(),
                &reader.did_key(),
                &wrap.private_key(),
                sealed.chunks()
            )
            .unwrap(),
        b"fixture"
    );

    let wrong_author = DeviceSigningKey::from_seed(&[7; 32]).unwrap();
    assert!(
        item.open(
            &context,
            &wrong_author.public_key(),
            &reader.did_key(),
            &wrap.private_key(),
            sealed.chunks()
        )
        .is_err()
    );
    let other = ItemContext::new(
        VaultId::new([4; 16]),
        ObjectId::new([5; 16]),
        2,
        ItemAudience::Castle,
    )
    .unwrap();
    assert!(
        item.open(
            &other,
            &author.public_key(),
            &reader.did_key(),
            &wrap.private_key(),
            sealed.chunks()
        )
        .is_err()
    );

    let mut document = serde_json::to_value(item).unwrap();
    document["context"]["audience"] = serde_json::json!({"kind": "restrictedTown"});
    let modified: ProtectedItem = serde_json::from_value(document).unwrap();
    let other_audience = ItemContext::new(
        VaultId::new([4; 16]),
        ObjectId::new([5; 16]),
        1,
        ItemAudience::RestrictedTown,
    )
    .unwrap();
    assert!(
        modified
            .open(
                &other_audience,
                &author.public_key(),
                &reader.did_key(),
                &wrap.private_key(),
                sealed.chunks()
            )
            .is_err()
    );
}

#[test]
fn replaced_restricted_town_revision_requires_a_new_wrap() {
    let author = DeviceSigningKey::from_seed(&[1; 32]).unwrap();
    let departed = DeviceSigningKey::from_seed(&[2; 32]).unwrap();
    let reader = DeviceSigningKey::from_seed(&[3; 32]).unwrap();
    let departed_wrap = DeviceWrapKey::from_seed(&[4; 32]);
    let reader_wrap = DeviceWrapKey::from_seed(&[5; 32]);
    let previous = ItemContext::new(
        VaultId::new([6; 16]),
        ObjectId::new([7; 16]),
        1,
        ItemAudience::RestrictedTown,
    )
    .unwrap();
    let current = ItemContext::new(
        VaultId::new([6; 16]),
        ObjectId::new([7; 16]),
        2,
        ItemAudience::RestrictedTown,
    )
    .unwrap();
    let old_recipients = BTreeMap::from([
        (departed.did_key(), departed_wrap.public_key()),
        (reader.did_key(), reader_wrap.public_key()),
    ]);
    let new_recipients = BTreeMap::from([(reader.did_key(), reader_wrap.public_key())]);
    let (old, old_chunks) =
        ProtectedItem::seal(&previous, b"historical item", &author, &old_recipients).unwrap();
    let (new, new_chunks) =
        ProtectedItem::seal(&current, b"historical item", &author, &new_recipients).unwrap();
    assert!(
        old.open(
            &previous,
            &author.public_key(),
            &departed.did_key(),
            &departed_wrap.private_key(),
            old_chunks.chunks()
        )
        .is_ok()
    );
    assert!(
        new.open(
            &current,
            &author.public_key(),
            &departed.did_key(),
            &departed_wrap.private_key(),
            new_chunks.chunks()
        )
        .is_err()
    );
    assert!(
        new.open(
            &current,
            &author.public_key(),
            &reader.did_key(),
            &departed_wrap.private_key(),
            new_chunks.chunks()
        )
        .is_err()
    );
    assert!(
        new.open(
            &current,
            &author.public_key(),
            &reader.did_key(),
            &reader_wrap.private_key(),
            old_chunks.chunks()
        )
        .is_err()
    );
    assert_eq!(
        &*new
            .open(
                &current,
                &author.public_key(),
                &reader.did_key(),
                &reader_wrap.private_key(),
                new_chunks.chunks()
            )
            .unwrap(),
        b"historical item"
    );
}
