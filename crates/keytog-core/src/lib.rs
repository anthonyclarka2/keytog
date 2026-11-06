//! Pure cryptographic and gate module for `keytog`.
//!
//! This crate maps bytes to bytes. It performs no I/O, network access, or
//! terminal interaction. All secret material is wrapped in zeroizing types.

pub mod adversary;
pub mod attest;
pub mod container;
pub mod datamodel;
mod entropy;
pub mod keys;
mod nonce;
pub mod shamir;
pub mod town;
pub mod wrap;
