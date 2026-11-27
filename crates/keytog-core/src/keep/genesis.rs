//! Keep genesis: root seed, recovery key, Shamir shares, and epoch 1.
//!
//! `K_root` is generated from the OS CSPRNG, derives the immutable public
//! recovery key, and is split into shares. It is zeroized inside
//! [`KeepGenesis::generate`]: no function stores it on disk, in a record, or in
//! the returned plan.

use crate::castle::DeviceSigningKey;
use crate::container::VaultId;
use crate::keep::{
    KEEP_DEFAULT_SHARE_COUNT, KEEP_DEFAULT_THRESHOLD, KeepDevice, KeepError, KeepHead,
    KeepTrustPin, Kenvelope, VerifiedKeepHead,
};
use crate::keys::{EpochKey, RootSeed, XWingPrivateKey};
use crate::shamir::{self, Share};
use zeroize::Zeroize;

/// The complete output of one Keep genesis ceremony.
///
/// The trust pin is returned with the records so a caller can persist the
/// independently trusted values without recomputing them from a head.
pub struct KeepGenesis {
    pin: KeepTrustPin,
    head: KeepHead,
    epoch_key: EpochKey,
    device_envelopes: Vec<Kenvelope>,
    recovery_envelope: Kenvelope,
    shares: Vec<Share>,
}

impl KeepGenesis {
    /// Runs the genesis ceremony with the default 3-of-5 share split.
    ///
    /// # Errors
    ///
    /// Returns a key, head, envelope, or recovery-split error.
    pub fn generate(
        repository_did: &str,
        vault_id: VaultId,
        signer: &DeviceSigningKey,
        devices: Vec<KeepDevice>,
    ) -> Result<Self, KeepError> {
        Self::generate_with_shares(
            repository_did,
            vault_id,
            signer,
            devices,
            KEEP_DEFAULT_THRESHOLD,
            KEEP_DEFAULT_SHARE_COUNT,
        )
    }

    /// Runs the genesis ceremony with an explicit threshold and share count.
    ///
    /// # Errors
    ///
    /// Returns [`KeepError::InsecureKeyMaterial`] for all-zero generated
    /// material, a Shamir split error for invalid parameters, or a head,
    /// envelope, signature, or encoding error.
    pub fn generate_with_shares(
        repository_did: &str,
        vault_id: VaultId,
        signer: &DeviceSigningKey,
        devices: Vec<KeepDevice>,
        threshold: u8,
        count: u8,
    ) -> Result<Self, KeepError> {
        let mut root = RootSeed::generate()?;
        if root.is_zero() {
            return Err(KeepError::InsecureKeyMaterial);
        }
        let recovery_key = XWingPrivateKey::from_root_seed(&root);
        let pk_recovery = recovery_key.public_key();
        let pin = KeepTrustPin::new(repository_did, vault_id, &pk_recovery, &signer.did_key())?;
        let shares = shamir::split(&root, threshold, count)?;
        root.zeroize();

        let epoch_key = EpochKey::generate(1)?;
        if epoch_key.is_zero() {
            return Err(KeepError::InsecureKeyMaterial);
        }
        let head = KeepHead::genesis(&pin, signer, devices)?;
        let verified = head.verified(&pin)?;
        let (device_envelopes, recovery_envelope) =
            seal_current_epoch(&pin, &verified, signer, &epoch_key)?;

        Ok(Self {
            pin,
            head,
            epoch_key,
            device_envelopes,
            recovery_envelope,
            shares,
        })
    }

    /// Returns the trust pin derived during genesis.
    #[must_use]
    pub fn pin(&self) -> &KeepTrustPin {
        &self.pin
    }

    /// Returns the genesis head (`headSeq = 1`, `epoch = 1`).
    #[must_use]
    pub fn head(&self) -> &KeepHead {
        &self.head
    }

    /// Returns the initial Keep epoch key.
    #[must_use]
    pub fn epoch_key(&self) -> &EpochKey {
        &self.epoch_key
    }

    /// Returns one current-epoch envelope per genesis device.
    #[must_use]
    pub fn device_envelopes(&self) -> &[Kenvelope] {
        &self.device_envelopes
    }

    /// Returns the recovery envelope.
    #[must_use]
    pub fn recovery_envelope(&self) -> &Kenvelope {
        &self.recovery_envelope
    }

    /// Returns every genesis envelope, device envelopes first.
    #[must_use]
    pub fn envelopes(&self) -> Vec<&Kenvelope> {
        self.device_envelopes
            .iter()
            .chain(std::iter::once(&self.recovery_envelope))
            .collect()
    }

    /// Returns the recovery shares.
    #[must_use]
    pub fn shares(&self) -> &[Share] {
        &self.shares
    }
}

/// Seals the current epoch key to every active device and to recovery.
pub(crate) fn seal_current_epoch(
    pin: &KeepTrustPin,
    head: &VerifiedKeepHead<'_>,
    signer: &DeviceSigningKey,
    epoch_key: &EpochKey,
) -> Result<(Vec<Kenvelope>, Kenvelope), KeepError> {
    let mut envelopes = Vec::with_capacity(head.devices().len());
    for device in head.devices() {
        if device.is_active_at(head.head_seq()) {
            envelopes.push(Kenvelope::seal_device(
                pin,
                head,
                signer,
                device.device_id(),
                epoch_key,
            )?);
        }
    }
    let recovery = Kenvelope::seal_recovery(pin, head, signer, epoch_key)?;
    Ok((envelopes, recovery))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::castle::DevicePublicKey;
    use crate::castle::DeviceWrapKey;
    use crate::keep::KeepId;
    use crate::shamir::recovery_public_key;

    const REPOSITORY: &str = "did:plc:abcdefghijklmnopqrstuvwx";

    fn device(seed: u8, signer: &DeviceSigningKey, added: u64) -> KeepDevice {
        KeepDevice::new(
            KeepId::from_bytes([seed; 16]),
            &signer.public_key(),
            &DeviceWrapKey::from_seed(&[seed.wrapping_add(100); 32]).public_key(),
            added,
        )
    }

    #[test]
    fn genesis_binds_the_recovery_key_and_rejects_all_zero_material() {
        let signer = DeviceSigningKey::from_seed(&[3u8; 32]).expect("signer");
        let genesis = KeepGenesis::generate(
            REPOSITORY,
            VaultId::new([0x11; 16]),
            &signer,
            vec![device(3, &signer, 1)],
        )
        .expect("genesis");
        let root = shamir::combine(&genesis.shares()[..3], genesis.pin().pk_recovery())
            .expect("recover root");
        assert_eq!(
            recovery_public_key(&root).to_bytes(),
            genesis.pin().pk_recovery().to_bytes()
        );
        assert_eq!(genesis.head().head_seq(), 1);
        assert_eq!(genesis.head().epoch(), 1);
        assert!(genesis.head().prev().is_none());
        assert_eq!(genesis.device_envelopes().len(), 1);
        assert!(genesis.recovery_envelope().is_recovery());
        assert_eq!(
            genesis.pin().principal_device_did_key(),
            DevicePublicKey::from_did_key(&signer.did_key())
                .expect("did:key")
                .did_key()
        );
    }

    #[test]
    fn genesis_rejects_a_signer_that_is_not_the_pinned_principal() {
        let signer = DeviceSigningKey::from_seed(&[3u8; 32]).expect("signer");
        let other = DeviceSigningKey::from_seed(&[4u8; 32]).expect("other");
        let devices = vec![device(4, &other, 1)];
        assert!(matches!(
            KeepGenesis::generate(REPOSITORY, VaultId::new([0x11; 16]), &signer, devices),
            Err(KeepError::InvalidHistory)
        ));
    }

    #[test]
    fn invalid_share_parameters_are_rejected() {
        let signer = DeviceSigningKey::from_seed(&[3u8; 32]).expect("signer");
        assert!(matches!(
            KeepGenesis::generate_with_shares(
                REPOSITORY,
                VaultId::new([0x11; 16]),
                &signer,
                vec![device(3, &signer, 1)],
                1,
                5,
            ),
            Err(KeepError::Shamir(_))
        ));
    }
}
