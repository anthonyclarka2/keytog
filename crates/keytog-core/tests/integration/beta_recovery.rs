//! Recovery replacement rules using actual issued shares.

use keytog_core::beta_recovery::{RecoveryError, RecoveryGeneration, RecoveryReplacement};
use keytog_core::keys::RootSeed;
use keytog_core::shamir;

#[test]
fn successful_drill_and_five_distinct_confirmations_are_required() {
    let old_seed = RootSeed::from_bytes([1; 32]);
    let new_seed = RootSeed::from_bytes([2; 32]);
    let old = shamir::split(&old_seed, 3, 5).unwrap();
    let issued = shamir::split(&new_seed, 3, 5).unwrap();
    let current = RecoveryGeneration::from_issued(1, &old_seed, &old).unwrap();
    let next = RecoveryGeneration::from_issued(2, &new_seed, &issued).unwrap();
    let mut replacement = RecoveryReplacement::start(&current, next).unwrap();

    assert!(matches!(
        replacement.drill(&issued[..2]),
        Err(RecoveryError::InvalidShares)
    ));
    assert!(matches!(
        replacement.confirm(&old[0]),
        Err(RecoveryError::InvalidShares)
    ));
    for share in &issued[..4] {
        replacement.confirm(share).unwrap();
    }
    assert!(matches!(
        replacement.confirm(&issued[0]),
        Err(RecoveryError::DuplicateConfirmation)
    ));
    replacement.drill(&issued[..3]).unwrap();
    assert!(matches!(
        replacement.ready(&current),
        Err(RecoveryError::NotReady)
    ));
    assert!(current.reconstruct(&old[..3]).is_ok());

    replacement.confirm(&issued[4]).unwrap();
    let active = replacement.ready(&current).unwrap();
    assert_eq!(active.number(), 2);
    assert!(active.reconstruct(&issued[2..]).is_ok());
    assert!(matches!(
        active.reconstruct(&old[..3]),
        Err(RecoveryError::InvalidShares)
    ));
}

#[test]
fn malformed_issued_set_cannot_be_registered() {
    let seed = RootSeed::from_bytes([1; 32]);
    let mut shares = shamir::split(&seed, 3, 5).unwrap();
    shares[4] = shares[0].clone();
    assert!(matches!(
        RecoveryGeneration::from_issued(1, &seed, &shares),
        Err(RecoveryError::InvalidShares)
    ));
}
