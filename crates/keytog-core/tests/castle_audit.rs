//! Integration tests for the Castle auditor and checkpoint comparison.

use keytog_core::castle::{
    CastleAuditError, CastleAuditor, CastleCheckpointStatus, CastleDevice, CastleError, CastleHead,
    CastleId, CastleMember, CastleRotationParams, Cenvelope, DeviceEnvelope, DeviceSigningKey,
    DeviceWrapKey, Puk, PukRotationParams, compare_checkpoint,
};
use keytog_core::container::VaultId;
use keytog_core::keys::EpochKey;
use keytog_core::town::{TakSigningKey, TownTrustPin};

const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";

fn vault() -> VaultId {
    VaultId::new([0x11; 16])
}

fn pin_for(tak: &TakSigningKey) -> TownTrustPin {
    TownTrustPin::new(REPOSITORY, vault(), &tak.did_key()).expect("pin")
}

struct Device {
    device: CastleDevice,
    signing: DeviceSigningKey,
}

struct Member {
    member: CastleMember,
    puk: Puk,
    device: Device,
}

fn make_member(member_seed: u8, puk_seed: u8, device_seed: u8, seq: u64) -> Member {
    let puk = Puk::from_seed(&[puk_seed; 32]);
    let member = CastleMember::new(
        CastleId::from_bytes([member_seed; 16]),
        CastleId::from_bytes([puk_seed; 16]),
        &puk.public_key(),
        1,
        seq,
    );
    let signing = DeviceSigningKey::from_seed(&[device_seed; 32]).expect("signing");
    let device = CastleDevice::new(
        CastleId::from_bytes([device_seed; 16]),
        member.member_id(),
        &signing.public_key(),
        &DeviceWrapKey::from_seed(&[device_seed.wrapping_add(100); 32]).public_key(),
        seq,
    );
    Member {
        member,
        puk,
        device: Device { device, signing },
    }
}

fn two_member_castle() -> (TownTrustPin, TakSigningKey, Member, Member, CastleHead) {
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
    let pin = pin_for(&tak);
    let principal = make_member(1, 2, 3, 1);
    let mut head = CastleHead::genesis(
        &pin,
        &tak,
        principal.member.clone(),
        vec![principal.device.device.clone()],
    )
    .expect("genesis");
    let second = make_member(4, 5, 6, 2);
    head = head
        .add_member(
            &pin,
            &tak,
            second.member.clone(),
            vec![second.device.device.clone()],
        )
        .expect("add member");
    (pin, tak, principal, second, head)
}

fn records(
    pin: &TownTrustPin,
    head: &CastleHead,
    members: &[&Member],
) -> (Vec<Cenvelope>, Vec<DeviceEnvelope>) {
    let verified = head.verified(pin).expect("head");
    let epoch_key = EpochKey::from_bytes(1, [0x30; 32]);
    let mut cenvelopes = Vec::new();
    let mut device_envelopes = Vec::new();
    for member in members {
        cenvelopes.push(
            Cenvelope::seal(
                pin,
                &verified,
                &members[0].device.signing,
                member.member.member_id(),
                &epoch_key,
            )
            .expect("cenvelope"),
        );
        device_envelopes.push(
            DeviceEnvelope::seal(
                pin,
                &verified,
                &member.device.signing,
                member.device.device.device_id(),
                &member.puk,
            )
            .expect("device envelope"),
        );
    }
    (cenvelopes, device_envelopes)
}

#[test]
fn clean_state_is_unchecked_without_a_checkpoint() {
    let (pin, _, principal, second, head) = two_member_castle();
    let (cenvelopes, device_envelopes) = records(&pin, &head, &[&principal, &second]);
    let verified = head.verified(&pin).expect("head");
    let report = CastleAuditor::audit(
        &pin,
        &verified,
        None,
        &cenvelopes,
        &device_envelopes,
        &[],
        &[],
    )
    .expect("audit");
    assert!(report.is_clean());
    assert!(!report.rollback_checked());
    assert_eq!(report.checkpoint(), CastleCheckpointStatus::NoCheckpoint);
    assert_eq!(report.members().len(), 2);
    for member in report.members() {
        assert!(member.is_active());
        assert_eq!(member.active_devices(), 1);
        assert_eq!(member.current_cenvelopes(), 1);
        assert_eq!(member.current_device_envelopes(), 1);
    }
    report.require_clean().expect("clean");
}

#[test]
fn missing_current_envelopes_are_reported() {
    let (pin, _, _, _, head) = two_member_castle();
    let verified = head.verified(&pin).expect("head");
    let report = CastleAuditor::audit(&pin, &verified, None, &[], &[], &[], &[]).expect("audit");
    assert!(!report.is_clean());
    assert_eq!(report.missing(), 4);
    assert!(matches!(
        report.require_clean(),
        Err(CastleError::Audit(CastleAuditError::Unclean {
            stale: 0,
            missing: 4
        }))
    ));
}

#[test]
fn epoch_rotation_links_are_required_and_unique() {
    let (pin, tak, principal, second, head) = two_member_castle();
    let verified = head.verified(&pin).expect("head");
    let current = EpochKey::from_bytes(1, [0x30; 32]);
    let next = EpochKey::from_bytes(2, [0x31; 32]);
    let plan = verified
        .rotate_epoch(CastleRotationParams {
            trust_pin: &pin,
            tak: &tak,
            principal_signer: &principal.device.signing,
            current_epoch_key: &current,
            next_epoch_key: &next,
        })
        .expect("rotate");
    let new_head = plan.head().verified(&pin).expect("new head");
    let (_, device_envelopes) = records(&pin, &head, &[&principal, &second]);

    let report = CastleAuditor::audit(
        &pin,
        &new_head,
        Some(&verified),
        plan.cenvelopes(),
        &device_envelopes,
        &[],
        std::slice::from_ref(plan.epoch_link()),
    )
    .expect("audit");
    assert!(report.is_clean());
    assert!(report.rollback_checked());
    assert_eq!(report.checkpoint(), CastleCheckpointStatus::DirectSuccessor);
    assert_eq!(report.epoch_links(), 1);

    assert!(matches!(
        CastleAuditor::audit(
            &pin,
            &new_head,
            Some(&verified),
            plan.cenvelopes(),
            &device_envelopes,
            &[],
            &[],
        ),
        Err(CastleError::ChainBroken)
    ));
    assert!(matches!(
        CastleAuditor::audit(
            &pin,
            &new_head,
            Some(&verified),
            plan.cenvelopes(),
            &device_envelopes,
            &[],
            &[plan.epoch_link().clone(), plan.epoch_link().clone()],
        ),
        Err(CastleError::ChainBranch)
    ));
}

#[test]
fn puk_rotation_chain_covers_old_current_epoch_envelopes() {
    let (pin, tak, principal, second, head) = two_member_castle();
    let verified = head.verified(&pin).expect("head");
    let (cenvelopes, device_envelopes) = records(&pin, &head, &[&principal, &second]);
    let new_puk = Puk::from_seed(&[0x40; 32]);
    let plan = verified
        .rotate_puk(
            PukRotationParams {
                trust_pin: &pin,
                tak: &tak,
                member_signer: &principal.device.signing,
                from_puk_id: principal.member.puk_id(),
                current_puk: &principal.puk,
                next_puk: &new_puk,
            },
            principal.member.member_id(),
        )
        .expect("rotate puk");
    let new_head = plan.head().verified(&pin).expect("new head");

    let mut all_device_envelopes = device_envelopes;
    all_device_envelopes.extend_from_slice(plan.device_envelopes());
    let report = CastleAuditor::audit(
        &pin,
        &new_head,
        Some(&verified),
        &cenvelopes,
        &all_device_envelopes,
        std::slice::from_ref(plan.puk_rotation()),
        &[],
    )
    .expect("audit");
    assert!(report.is_clean());
    assert_eq!(report.puk_rotations(), 1);
    let member = report
        .members()
        .iter()
        .find(|member| member.member_id() == principal.member.member_id())
        .expect("member");
    assert_eq!(member.current_cenvelopes(), 1);
    assert_eq!(member.current_device_envelopes(), 1);

    assert!(matches!(
        CastleAuditor::audit(
            &pin,
            &new_head,
            Some(&verified),
            &cenvelopes,
            &all_device_envelopes,
            &[],
            &[],
        ),
        Err(CastleError::PukChainBroken)
    ));
}

#[test]
fn duplicate_puk_and_device_keys_are_rejected() {
    let tak = TakSigningKey::from_seed(&[1u8; 32]).expect("TAK");
    let pin = pin_for(&tak);
    let principal = make_member(1, 2, 3, 1);
    let head = CastleHead::genesis(
        &pin,
        &tak,
        principal.member.clone(),
        vec![principal.device.device.clone()],
    )
    .expect("genesis");
    let verified = head.verified(&pin).expect("head");

    // A second device with the same signing key but a different device ID.
    let duplicate_device = CastleDevice::new(
        CastleId::from_bytes([0x21; 16]),
        principal.member.member_id(),
        &principal.device.signing.public_key(),
        &DeviceWrapKey::from_seed(&[0x22; 32]).public_key(),
        2,
    );
    let with_duplicate = head
        .add_device(&pin, &tak, duplicate_device)
        .expect("add duplicate device");
    let duplicate_head = with_duplicate.verified(&pin).expect("head");
    assert!(matches!(
        CastleAuditor::audit(&pin, &duplicate_head, None, &[], &[], &[], &[]),
        Err(CastleError::Audit(CastleAuditError::DuplicateDeviceKey))
    ));

    // A second member that reuses the principal PUK public key.
    let duplicate_member = CastleMember::new(
        CastleId::from_bytes([0x31; 16]),
        CastleId::from_bytes([0x32; 16]),
        &principal.puk.public_key(),
        1,
        2,
    );
    let duplicate_member_device = CastleDevice::new(
        CastleId::from_bytes([0x33; 16]),
        duplicate_member.member_id(),
        &DeviceSigningKey::from_seed(&[0x34; 32])
            .expect("signing")
            .public_key(),
        &DeviceWrapKey::from_seed(&[0x35; 32]).public_key(),
        2,
    );
    let with_duplicate_member = head
        .add_member(&pin, &tak, duplicate_member, vec![duplicate_member_device])
        .expect("add duplicate member");
    let duplicate_head = with_duplicate_member.verified(&pin).expect("head");
    assert!(matches!(
        CastleAuditor::audit(&pin, &duplicate_head, None, &[], &[], &[], &[]),
        Err(CastleError::Audit(CastleAuditError::DuplicatePukKey))
    ));
    let _ = verified;
}

#[test]
fn checkpoint_continuity_rejects_rollback_equivocation_and_broken_links() {
    let (pin, tak, principal, second, head1) = two_member_castle();
    let head1_v = head1.verified(&pin).expect("head1");

    let member_a = make_member(7, 8, 9, 3);
    let member_b = make_member(10, 11, 12, 3);
    let head2a = head1
        .add_member(&pin, &tak, member_a.member, vec![member_a.device.device])
        .expect("head2a");
    let head2b = head1
        .add_member(&pin, &tak, member_b.member, vec![member_b.device.device])
        .expect("head2b");
    let head2a_v = head2a.verified(&pin).expect("head2a");
    let head2b_v = head2b.verified(&pin).expect("head2b");
    let member_c = make_member(13, 14, 15, 4);
    let head3 = head2a
        .add_member(&pin, &tak, member_c.member, vec![member_c.device.device])
        .expect("head3");
    let head3_v = head3.verified(&pin).expect("head3");

    assert_eq!(
        compare_checkpoint(&head2a_v, Some(&head1_v)).expect("direct"),
        CastleCheckpointStatus::DirectSuccessor
    );
    assert!(matches!(
        compare_checkpoint(&head2a_v, Some(&head2b_v)),
        Err(CastleError::HeadEquivocation)
    ));
    assert!(matches!(
        compare_checkpoint(&head1_v, Some(&head2a_v)),
        Err(CastleError::HeadRollback)
    ));
    assert_eq!(
        compare_checkpoint(&head3_v, Some(&head1_v)).expect("gap"),
        CastleCheckpointStatus::Gap
    );
    assert!(
        !compare_checkpoint(&head3_v, Some(&head1_v))
            .expect("gap")
            .is_checked()
    );

    // A head built on a different genesis has the right sequence but the wrong
    // prev CID for this checkpoint.
    let other_principal = make_member(1, 2, 0x44, 1);
    let other_genesis = CastleHead::genesis(
        &pin,
        &tak,
        other_principal.member,
        vec![other_principal.device.device],
    )
    .expect("other genesis");
    let fork_member = make_member(16, 17, 18, 2);
    let fork2 = other_genesis
        .add_member(
            &pin,
            &tak,
            fork_member.member,
            vec![fork_member.device.device],
        )
        .expect("fork2");
    let fork2_v = fork2.verified(&pin).expect("fork2");
    let main_genesis = make_member(1, 2, 0x55, 1);
    let main_genesis = CastleHead::genesis(
        &pin,
        &tak,
        main_genesis.member,
        vec![main_genesis.device.device],
    )
    .expect("main genesis");
    let main_genesis_v = main_genesis.verified(&pin).expect("main genesis");
    assert!(matches!(
        compare_checkpoint(&fork2_v, Some(&main_genesis_v)),
        Err(CastleError::PrevMismatch)
    ));
    let _ = (principal, second);
}
