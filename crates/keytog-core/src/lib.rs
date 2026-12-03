//! Pure cryptographic and gate module for `keytog`.
//!
//! This crate maps bytes to bytes. It performs no I/O, network access, or
//! terminal interaction. All secret material is wrapped in zeroizing types.

#[cfg(any(test, feature = "test-support"))]
pub mod adversary;
pub mod attest;
pub mod backup;
pub mod beta_access;
pub mod beta_enrollment;
pub mod beta_item;
pub mod beta_recovery;
pub mod beta_transport;
pub mod car;
pub mod castle;
pub mod container;
pub mod datamodel;
pub mod enrollment;
mod entropy;
pub mod keep;
pub mod keys;
mod nonce;
mod p256;
pub mod publication;
pub mod shamir;
pub mod star;
pub mod town;
pub mod wire;
pub mod wrap;
