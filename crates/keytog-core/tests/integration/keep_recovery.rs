//! Keep genesis and Shamir disaster recovery.

use crate::keep_support;

use keep_support::{REPOSITORY, device, signing, vault};
use keytog_core::castle::DeviceSigningKey;
use keytog_core::keep::{
    KeepError, KeepGenesis, KeepTrustPin, recover_all_epochs, recover_latest_epoch,
};
use keytog_core::keys::{EpochKey, RootSeed, XWingPrivateKey};
use keytog_core::shamir::{self, Share};

struct Ceremony {
    plan: KeepGenesis,
    principal: DeviceSigningKey,
}

fn ceremony() -> Ceremony {
    let principal = signing(3);
    let plan = KeepGenesis::generate(REPOSITORY, vault(), &principal, vec![device(3, 3, 103, 1)])
        .expect("genesis");
    Ceremony { plan, principal }
}

#[test]
fn three_of_five_recovers_the_latest_epoch_and_the_whole_chain() {
    let ceremony = ceremony();
    let plan = &ceremony.plan;
    let root =
        shamir::combine(&plan.shares()[..3], plan.pin().pk_recovery()).expect("recover root");
    assert_eq!(
        XWingPrivateKey::from_root_seed(&root)
            .public_key()
            .to_bytes(),
        plan.pin().pk_recovery().to_bytes()
    );

    let verified = plan.head().verified(plan.pin()).expect("head");
    let latest = recover_latest_epoch(
        &plan.shares()[..3],
        plan.pin(),
        plan.recovery_envelope(),
        &verified,
    )
    .expect("latest epoch");
    assert_eq!(latest.expose_secret(), plan.epoch_key().expose_secret());

    // Rotate twice so the whole chain has to be walked.
    let epoch2 = EpochKey::generate(2).expect("epoch");
    let rotation2 = verified
        .rotate_epoch(
            plan.pin(),
            &ceremony.principal,
            &plan.head().record_cid().expect("cid"),
            plan.epoch_key(),
            epoch2,
        )
        .expect("rotation 2");
    let verified2 = rotation2
        .head()
        .verified_successor(plan.pin(), &verified)
        .expect("successor 2");
    let epoch3 = EpochKey::generate(3).expect("epoch");
    let rotation3 = verified2
        .rotate_epoch(
            plan.pin(),
            &ceremony.principal,
            &rotation2.head().record_cid().expect("cid"),
            rotation2.next_epoch_key(),
            epoch3,
        )
        .expect("rotation 3");
    let verified3 = rotation3
        .head()
        .verified_successor(plan.pin(), &verified2)
        .expect("successor 3");

    let links = [
        rotation2.epoch_link().clone(),
        rotation3.epoch_link().clone(),
    ];
    let keyring = recover_all_epochs(
        &plan.shares()[..3],
        plan.pin(),
        rotation3.recovery_envelope(),
        &links,
        &verified3,
    )
    .expect("all epochs");
    assert_eq!(keyring.len(), 3);
    assert_eq!(
        keyring.epoch(1).expect("epoch 1").expose_secret(),
        plan.epoch_key().expose_secret()
    );
    assert_eq!(
        keyring.epoch(2).expect("epoch 2").expose_secret(),
        rotation2.next_epoch_key().expose_secret()
    );
    assert_eq!(
        keyring.epoch(3).expect("epoch 3").expose_secret(),
        rotation3.next_epoch_key().expose_secret()
    );

    // No serialized record contains the root seed or an epoch key, in any
    // wire spelling: neither as hex text nor as base64 `$bytes`.
    let root_secret = root.expose_secret();
    let epoch_secret = plan.epoch_key().expose_secret();
    let secrets: [&[u8]; 2] = [root_secret, epoch_secret];
    for record in [
        serde_json::to_value(plan.head()).expect("head"),
        serde_json::to_value(plan.recovery_envelope()).expect("envelope"),
        serde_json::to_value(&links[0]).expect("link"),
    ] {
        assert_record_hides(&record, &secrets);
    }
}

#[test]
fn recovery_share_failures_are_distinct() {
    let fixture = ceremony();
    let plan = &fixture.plan;
    let verified = plan.head().verified(plan.pin()).expect("head");

    assert!(matches!(
        recover_latest_epoch(&[], plan.pin(), plan.recovery_envelope(), &verified),
        Err(KeepError::Shamir(shamir::ShamirError::NotEnoughShares))
    ));
    assert!(matches!(
        recover_latest_epoch(
            &plan.shares()[..4],
            plan.pin(),
            plan.recovery_envelope(),
            &verified
        ),
        Err(KeepError::Shamir(
            shamir::ShamirError::WrongShareCount { .. }
        ))
    ));

    // Duplicate identifiers are rejected.
    let duplicate = [
        plan.shares()[0].clone(),
        plan.shares()[0].clone(),
        plan.shares()[1].clone(),
    ];
    assert!(matches!(
        recover_latest_epoch(&duplicate, plan.pin(), plan.recovery_envelope(), &verified),
        Err(KeepError::Shamir(shamir::ShamirError::InvalidShareId))
    ));

    // A second ceremony supplies a different set.
    let other = ceremony();
    let mixed = [
        plan.shares()[0].clone(),
        other.plan.shares()[1].clone(),
        other.plan.shares()[2].clone(),
    ];
    assert!(matches!(
        recover_latest_epoch(&mixed, plan.pin(), plan.recovery_envelope(), &verified),
        Err(KeepError::Shamir(shamir::ShamirError::ShareSetMismatch))
    ));

    // A forged share with a valid CRC still fails the recovery-key check.
    let forged = forged_share(plan.shares()[0].encode().as_slice());
    let forged_set = [forged, plan.shares()[1].clone(), plan.shares()[2].clone()];
    assert!(matches!(
        recover_latest_epoch(&forged_set, plan.pin(), plan.recovery_envelope(), &verified),
        Err(KeepError::Shamir(shamir::ShamirError::RecoveryKeyMismatch))
    ));
}

#[test]
fn wrong_pin_and_wrong_epoch_envelope_are_rejected() {
    let ceremony = ceremony();
    let plan = &ceremony.plan;
    let verified = plan.head().verified(plan.pin()).expect("head");

    let other_root = RootSeed::from_bytes([0x99; 32]);
    let other_recovery = XWingPrivateKey::from_root_seed(&other_root).public_key();
    let wrong_pin = KeepTrustPin::new(
        REPOSITORY,
        vault(),
        &other_recovery,
        &ceremony.principal.did_key(),
    )
    .expect("pin");
    assert!(matches!(
        recover_latest_epoch(
            &plan.shares()[..3],
            &wrong_pin,
            plan.recovery_envelope(),
            &verified
        ),
        Err(KeepError::RecoveryKeyMismatch)
    ));

    let wrong_epoch = keep_support::mutate(plan.recovery_envelope(), |value| {
        value["epoch"] = serde_json::json!(2);
    });
    assert!(matches!(
        recover_latest_epoch(&plan.shares()[..3], plan.pin(), &wrong_epoch, &verified),
        Err(KeepError::EpochMismatch)
    ));
    let device_envelope = &plan.device_envelopes()[0];
    assert!(matches!(
        recover_latest_epoch(&plan.shares()[..3], plan.pin(), device_envelope, &verified),
        Err(KeepError::RecipientKindMismatch)
    ));
}

#[test]
fn a_broken_or_branched_chain_blocks_full_recovery() {
    let ceremony = ceremony();
    let plan = &ceremony.plan;
    let verified = plan.head().verified(plan.pin()).expect("head");
    let epoch2 = EpochKey::generate(2).expect("epoch");
    let rotation = verified
        .rotate_epoch(
            plan.pin(),
            &ceremony.principal,
            &plan.head().record_cid().expect("cid"),
            plan.epoch_key(),
            epoch2,
        )
        .expect("rotation");
    let verified2 = rotation
        .head()
        .verified_successor(plan.pin(), &verified)
        .expect("successor");
    let fork = verified
        .rotate_epoch(
            plan.pin(),
            &ceremony.principal,
            &plan.head().record_cid().expect("cid"),
            plan.epoch_key(),
            EpochKey::generate(2).expect("fork epoch 2"),
        )
        .expect("independent rotation");
    assert_ne!(
        rotation.next_epoch_key().expose_secret(),
        fork.next_epoch_key().expose_secret()
    );
    assert_ne!(rotation.epoch_link().rkey(), fork.epoch_link().rkey());
    for candidate in [&rotation, &fork] {
        candidate
            .epoch_link()
            .verify(plan.pin(), &verified2)
            .expect("valid fork link");
        let previous = candidate
            .epoch_link()
            .open_previous_verified(plan.pin(), &verified2, candidate.next_epoch_key())
            .expect("fork link opens epoch 1");
        assert_eq!(previous.expose_secret(), plan.epoch_key().expose_secret());
    }
    let branched_links = [rotation.epoch_link().clone(), fork.epoch_link().clone()];

    assert!(matches!(
        recover_all_epochs(
            &plan.shares()[..3],
            plan.pin(),
            rotation.recovery_envelope(),
            &[],
            &verified2,
        ),
        Err(KeepError::ChainBroken)
    ));
    assert!(matches!(
        recover_all_epochs(
            &plan.shares()[..3],
            plan.pin(),
            rotation.recovery_envelope(),
            &branched_links,
            &verified2,
        ),
        Err(KeepError::ChainBranch)
    ));
}

#[test]
fn a_matching_pin_does_not_make_a_zero_root_recoverable() {
    let principal = signing(3);
    let zero_root = RootSeed::from_bytes([0u8; 32]);
    let recovery_key = XWingPrivateKey::from_root_seed(&zero_root);
    let pin = KeepTrustPin::new(
        REPOSITORY,
        vault(),
        &recovery_key.public_key(),
        &principal.did_key(),
    )
    .expect("pin");
    let head = keytog_core::keep::KeepHead::genesis(&pin, &principal, vec![device(3, 3, 103, 1)])
        .expect("head");
    let verified = head.verified(&pin).expect("verified");
    let epoch = EpochKey::generate(1).expect("epoch");
    let recovery_envelope =
        keytog_core::keep::Kenvelope::seal_recovery(&pin, &verified, &principal, &epoch)
            .expect("recovery envelope");
    let shares = shamir::split(&zero_root, 3, 5).expect("shares");

    assert!(matches!(
        recover_latest_epoch(&shares[..3], &pin, &recovery_envelope, &verified),
        Err(KeepError::InsecureKeyMaterial)
    ));
    assert!(matches!(
        recover_all_epochs(&shares[..3], &pin, &recovery_envelope, &[], &verified),
        Err(KeepError::InsecureKeyMaterial)
    ));
}

/// Recomputes the share CRC after flipping one secret byte.
fn forged_share(encoded: &[u8]) -> Share {
    let mut bytes = encoded.to_vec();
    bytes[8] ^= 0x01;
    let body = &bytes[..bytes.len() - 4];
    let checksum = crc32fast::hash(body);
    let len = bytes.len();
    bytes[len - 4..].copy_from_slice(&checksum.to_be_bytes());
    Share::decode(&bytes).expect("CRC-valid forged share")
}

/// Asserts that no serialized spelling of any secret appears in `record`.
///
/// Secrets in the wire shape are base64 `$bytes` fields, not hex text, so this
/// decodes every `$bytes` value and checks the raw bytes, and also keeps the
/// hex needle check for accidental plaintext or debug output.
fn assert_record_hides(record: &serde_json::Value, secrets: &[&[u8]]) {
    let text = serde_json::to_string(record).expect("json");
    for secret in secrets {
        assert!(
            !text.contains(&hex::encode(secret)),
            "record leaks a {}-byte secret as hex text",
            secret.len()
        );
    }
    let mut decoded = Vec::new();
    collect_bytes(record, &mut decoded);
    for (index, bytes) in decoded.iter().enumerate() {
        for secret in secrets {
            assert!(
                !contains(bytes, secret),
                "$bytes field {index} contains a {}-byte secret",
                secret.len()
            );
        }
    }
}

/// Collects every decoded `$bytes` value reachable from `value`.
fn collect_bytes(value: &serde_json::Value, out: &mut Vec<Vec<u8>>) {
    match value {
        serde_json::Value::Object(map) => {
            if let Some(serde_json::Value::String(encoded)) = map.get("$bytes")
                && let Ok(bytes) = data_encoding::BASE64.decode(encoded.as_bytes())
            {
                out.push(bytes);
            }
            for nested in map.values() {
                collect_bytes(nested, out);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_bytes(item, out);
            }
        }
        _ => {}
    }
}

/// Returns whether `needle` appears as a contiguous slice of `haystack`.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[test]
fn share_getters_pin_the_v1_encoding_and_combine_bounds() {
    let root = RootSeed::from_bytes([0x77; 32]);
    let public = shamir::recovery_public_key(&root);
    let shares = shamir::split(&root, 3, 5).expect("split");

    // Getter metadata: one split shares a set ID; ids run 1..=count.
    for (index, share) in shares.iter().enumerate() {
        assert_eq!(share.id(), u8::try_from(index + 1).expect("share id"));
        assert_eq!(share.threshold(), 3);
        assert_eq!(share.count(), 5);
        assert_eq!(share.set_id(), shares[0].set_id());
    }

    // The v1 encoding is exactly 44 bytes and round-trips.
    let encoded = shares[0].encode();
    assert_eq!(encoded.len(), shamir::SHARE_ENCODED_LEN);
    assert_eq!(encoded.as_slice()[0], 1, "format version 1");
    let decoded = Share::decode(encoded.as_slice()).expect("decode");
    assert_eq!(decoded.id(), shares[0].id());
    assert_eq!(decoded.set_id(), shares[0].set_id());
    assert_eq!(decoded.threshold(), 3);
    assert_eq!(decoded.count(), 5);
    assert_eq!(decoded.encode().as_slice(), encoded.as_slice());

    // A wrong-k share set is rejected with the recorded requirement.
    assert!(matches!(
        shamir::combine(&shares[..2], &public),
        Err(shamir::ShamirError::WrongShareCount {
            required: 3,
            supplied: 2
        })
    ));
    assert!(matches!(
        shamir::combine(&shares[..4], &public),
        Err(shamir::ShamirError::WrongShareCount {
            required: 3,
            supplied: 4
        })
    ));

    // Shares from a split with a different threshold name that threshold.
    let other_root = RootSeed::from_bytes([0x88; 32]);
    let other = shamir::split(&other_root, 4, 6).expect("split");
    assert!(matches!(
        shamir::combine(
            &[shares[0].clone(), shares[1].clone(), other[2].clone()],
            &public
        ),
        Err(shamir::ShamirError::ShareSetMismatch)
    ));
}

#[test]
fn fewer_than_k_shares_are_consistent_with_every_candidate_seed() {
    // Criterion 6 ("0 bits"): fewer than k shares leak nothing about the root
    // seed. For every candidate first byte, some third share makes that
    // candidate consistent with the two held shares. This ports the src-level
    // witness in `shamir.rs` to the public API.
    let root = RootSeed::from_bytes([0x5A; 32]);
    let shares = shamir::split(&root, 3, 5).expect("split");
    let first = Share::decode(shares[0].encode().as_slice()).expect("decode");
    let second = Share::decode(shares[1].encode().as_slice()).expect("decode");
    let first_encoded = first.encode();
    let second_encoded = second.encode();
    let third_id = 3u8;

    for candidate_byte in 0u8..=u8::MAX {
        let mut candidate = [0u8; 32];
        candidate[0] = candidate_byte;
        let third = interpolated_share(
            first_encoded.as_slice(),
            second_encoded.as_slice(),
            third_id,
            &candidate,
        );
        let recovered = shamir::combine(
            &[first.clone(), second.clone(), third],
            &shamir::recovery_public_key(&RootSeed::from_bytes(candidate)),
        )
        .expect("every candidate is consistent with the held shares");
        assert_eq!(recovered.expose_secret(), &candidate);
    }
}

/// Builds the share a `third_id` participant would hold if `candidate` were
/// the secret, using only the public 44-byte share encoding:
/// `version || k || n || set ID || id || value || CRC32`.
fn interpolated_share(first: &[u8], second: &[u8], third_id: u8, candidate: &[u8; 32]) -> Share {
    use vsss_rs::Gf256;

    let first_id = first[7];
    let second_id = second[7];
    let mut encoded: [u8; shamir::SHARE_ENCODED_LEN] =
        first.try_into().expect("v1 shares encode to 44 bytes");
    assert_eq!(second.len(), shamir::SHARE_ENCODED_LEN);
    encoded[7] = third_id;

    let x0 = Gf256(0);
    let x1 = Gf256(first_id);
    let x2 = Gf256(second_id);
    let x3 = Gf256(third_id);

    let l0 = ((x3 - x1) * (x3 - x2)) / ((x0 - x1) * (x0 - x2));
    let l1 = ((x3 - x0) * (x3 - x2)) / ((x1 - x0) * (x1 - x2));
    let l2 = ((x3 - x0) * (x3 - x1)) / ((x2 - x0) * (x2 - x1));

    for index in 0..32 {
        let value = l0 * Gf256(candidate[index])
            + l1 * Gf256(first[8 + index])
            + l2 * Gf256(second[8 + index]);
        encoded[8 + index] = value.0;
    }
    let checksum = crc32fast::hash(&encoded[..40]);
    encoded[40..].copy_from_slice(&checksum.to_be_bytes());
    Share::decode(&encoded).expect("interpolated share is a valid encoded share")
}
