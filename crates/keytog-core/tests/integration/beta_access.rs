//! Beta authorization policy through the public core interface.

use keytog_core::beta_access::{AccessError, AccessState, Admission, Permission, Revocation, Zone};

const OWNER: &str = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";
const RIVER: &str = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
const ASH: &str = "did:plc:cccccccccccccccccccccccc";

#[test]
fn approval_and_issuance_are_separate_and_castle_includes_town() {
    let mut state = AccessState::new(OWNER, "owner-device");
    state
        .approve_device(OWNER, "owner-device", RIVER, "river-device")
        .unwrap();
    state
        .appoint_delegate(OWNER, "owner-device", RIVER)
        .unwrap();

    assert_eq!(
        state.issue_admission(RIVER, "river-device", ASH, Admission::Castle),
        Err(AccessError::UnverifiedAccount)
    );
    state
        .approve_device(RIVER, "river-device", ASH, "ash-device")
        .unwrap();
    assert!(!state.allows(ASH, "ash-device", Permission::Read(Zone::Castle)));

    state
        .issue_admission(RIVER, "river-device", ASH, Admission::Town)
        .unwrap();
    assert!(state.allows(ASH, "ash-device", Permission::Read(Zone::RestrictedTown)));
    assert!(!state.allows(ASH, "ash-device", Permission::Read(Zone::Castle)));

    state
        .issue_admission(RIVER, "river-device", ASH, Admission::Castle)
        .unwrap();
    assert!(state.allows(ASH, "ash-device", Permission::Read(Zone::RestrictedTown)));
    assert!(state.allows(ASH, "ash-device", Permission::Read(Zone::Castle)));
    assert!(!state.allows(ASH, "river-device", Permission::Read(Zone::Castle)));
    assert!(!state.allows(ASH, "ash-device", Permission::Read(Zone::Keep)));
}

#[test]
fn publisher_requires_a_distinct_grant_and_town_admission_for_restricted_writes() {
    let mut state = AccessState::new(OWNER, "owner-device");
    let public = Permission::Write(Zone::PublicTown);
    let restricted = Permission::Write(Zone::RestrictedTown);
    assert!(!state.allows(OWNER, "owner-device", public));

    state
        .approve_device(OWNER, "owner-device", RIVER, "river-device")
        .unwrap();
    state
        .appoint_publisher(OWNER, "owner-device", RIVER)
        .unwrap();
    assert!(state.allows(RIVER, "river-device", public));
    assert!(!state.allows(RIVER, "river-device", restricted));

    state
        .issue_admission(OWNER, "owner-device", RIVER, Admission::Town)
        .unwrap();
    assert!(state.allows(RIVER, "river-device", restricted));
}

#[test]
fn town_revocation_fences_both_zones_until_ciphertext_cutover() {
    let mut state = AccessState::new(OWNER, "owner-device");
    state
        .approve_device(OWNER, "owner-device", ASH, "ash-device")
        .unwrap();
    state
        .issue_admission(OWNER, "owner-device", ASH, Admission::Castle)
        .unwrap();

    state
        .begin_revocation(OWNER, "owner-device", ASH, Revocation::Account)
        .unwrap();
    for (account, device) in [(OWNER, "owner-device"), (ASH, "ash-device")] {
        assert!(!state.allows(account, device, Permission::Read(Zone::RestrictedTown)));
        assert!(!state.allows(account, device, Permission::Read(Zone::Castle)));
    }
    assert!(state.allows(OWNER, "owner-device", Permission::Read(Zone::Keep)));
    assert!(state.allows("", "", Permission::Read(Zone::PublicTown)));
    assert_eq!(
        state.after_revocation(OWNER, "owner-device", ASH, Revocation::Castle),
        Err(AccessError::StaleRevocation)
    );

    let current = state
        .after_revocation(OWNER, "owner-device", ASH, Revocation::Account)
        .unwrap();
    assert!(state.pending_revocation().is_some());
    assert!(current.allows(OWNER, "owner-device", Permission::Read(Zone::Castle)));
    assert!(!current.allows(ASH, "ash-device", Permission::Read(Zone::Castle)));
    assert!(!current.allows(ASH, "ash-device", Permission::Read(Zone::RestrictedTown)));
}

#[test]
fn handover_preserves_both_principals_until_successor_revokes_previous_owner() {
    let mut state = AccessState::new(OWNER, "owner-device");
    assert_eq!(
        state.begin_revocation(OWNER, "owner-device", OWNER, Revocation::Account),
        Err(AccessError::SuccessorRequired)
    );
    state
        .approve_device(OWNER, "owner-device", RIVER, "river-device")
        .unwrap();
    state
        .appoint_successor(OWNER, "owner-device", RIVER)
        .unwrap();
    assert!(state.allows(OWNER, "owner-device", Permission::Administer));
    assert!(state.allows(RIVER, "river-device", Permission::Administer));

    state
        .begin_revocation(RIVER, "river-device", OWNER, Revocation::Account)
        .unwrap();
    assert!(!state.allows(OWNER, "owner-device", Permission::Administer));
    assert!(!state.allows(RIVER, "river-device", Permission::Read(Zone::Keep)));
    let current = state
        .after_revocation(RIVER, "river-device", OWNER, Revocation::Account)
        .unwrap();
    assert!(!current.allows(
        OWNER,
        "owner-device",
        Permission::Read(Zone::RestrictedTown)
    ));
    assert!(current.allows(RIVER, "river-device", Permission::Read(Zone::Keep)));
}

#[test]
fn narrow_castle_grants_allow_the_recipient_and_full_principal() {
    let mut state = AccessState::new(OWNER, "owner-device");
    for (did, device) in [(ASH, "ash-device"), (RIVER, "river-device")] {
        state
            .approve_device(OWNER, "owner-device", did, device)
            .unwrap();
        state
            .issue_admission(OWNER, "owner-device", did, Admission::Castle)
            .unwrap();
    }
    let recipients = [ASH.to_owned()].into();
    assert!(state.allows_castle_item(ASH, "ash-device", &recipients));
    assert!(state.allows_castle_item(OWNER, "owner-device", &recipients));
    assert!(!state.allows_castle_item(RIVER, "river-device", &recipients));
}

#[test]
fn a_delegate_cannot_enroll_a_device_that_inherits_owner_authority() {
    let mut state = AccessState::new(OWNER, "owner-device");
    state
        .approve_device(OWNER, "owner-device", RIVER, "river-device")
        .unwrap();
    state
        .appoint_delegate(OWNER, "owner-device", RIVER)
        .unwrap();

    assert_eq!(
        state.approve_device(RIVER, "river-device", OWNER, "untrusted-device"),
        Err(AccessError::Denied)
    );
    assert!(!state.allows(OWNER, "untrusted-device", Permission::Administer));
}

#[test]
fn castle_revocation_keeps_town_open_for_the_affected_reader() {
    let mut state = AccessState::new(OWNER, "owner-device");
    state
        .approve_device(OWNER, "owner-device", ASH, "ash-device")
        .unwrap();
    state
        .issue_admission(OWNER, "owner-device", ASH, Admission::Castle)
        .unwrap();

    state
        .begin_revocation(OWNER, "owner-device", ASH, Revocation::Castle)
        .unwrap();
    assert!(state.allows(ASH, "ash-device", Permission::Read(Zone::RestrictedTown)));
    assert!(!state.allows(ASH, "ash-device", Permission::Read(Zone::Castle)));
}

#[test]
fn persisted_policy_rejects_unknown_account_fields() {
    let state = AccessState::new(OWNER, "owner-device");
    let mut stored = serde_json::to_value(state).unwrap();
    stored["accounts"][OWNER]["unrecognizedRole"] = serde_json::Value::Bool(true);
    assert!(serde_json::from_value::<AccessState>(stored).is_err());
}
