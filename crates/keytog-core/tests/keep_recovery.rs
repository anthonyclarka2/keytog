//! Keep genesis and Shamir disaster recovery.

mod keep_support;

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
