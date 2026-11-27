//! Shared vault session: pinned config, signer keys, local adapter, and
//! checkpoint stores. Keys are unwrapped only from verified envelopes.

use std::path::Path;

use keytog_atproto::{
    CastleLoadLimits, CastleState, FileAnchorPublisher, FileCastleHeadStore, FileKeepHeadStore,
    FileKeepIndexStore, KeepLoadLimits, KeepState, LocalReplicaAdapter,
};
use keytog_core::castle::{
    CastleId, Cenvelope, DeviceEnvelope, DeviceSigningKey, DeviceWrapKey, Puk,
};
use keytog_core::keep::{KeepTrustPin, Kenvelope};
use keytog_core::keys::{EpochKey, XWingPublicKey};
use keytog_core::town::{PublisherSigningKey, TakSigningKey, TownTrustPin, TownWriter};

use crate::error::CliError;
use crate::signer::SignerFile;
use crate::vault::{VaultConfig, decode_pk_recovery};

/// An opened local vault with all checkpoint locks held.
pub struct VaultSession {
    /// Pinned configuration.
    pub config: VaultConfig,
    /// Protected signer keys.
    pub signer: SignerFile,
    /// Local replica adapter.
    pub adapter: LocalReplicaAdapter,
    /// Town anchor log.
    pub anchors: FileAnchorPublisher,
    /// Castle head checkpoint.
    pub castle_store: FileCastleHeadStore,
    /// Keep head checkpoint.
    pub keep_head_store: FileKeepHeadStore,
    /// Keep index checkpoint.
    pub keep_index_store: FileKeepIndexStore,
    /// Pinned Town identity.
    pub town_pin: TownTrustPin,
    /// Pinned Keep identity.
    pub keep_pin: KeepTrustPin,
    /// TAK signing key.
    pub tak: TakSigningKey,
    /// Publisher signing key.
    pub publisher: PublisherSigningKey,
    /// Principal device signing key.
    pub device: DeviceSigningKey,
    /// Principal device wrap key.
    pub wrap: DeviceWrapKey,
}

/// An opened local vault without the signer or genesis device keys.
///
/// This is the disaster-recovery entry point. It loads and verifies the pinned
/// vault identity, local replica, and Keep head/index checkpoints but never
/// reads the signer file or unwraps a device envelope. It is read-only for Keep
/// state: there is deliberately no mutation method.
pub struct RecoverySession {
    /// Pinned configuration.
    pub config: VaultConfig,
    /// Local replica adapter.
    pub adapter: LocalReplicaAdapter,
    /// Keep head checkpoint.
    pub keep_head_store: FileKeepHeadStore,
    /// Keep index checkpoint.
    pub keep_index_store: FileKeepIndexStore,
    /// Pinned Keep identity.
    pub keep_pin: KeepTrustPin,
}

impl RecoverySession {
    /// Opens recovery state without a signer file or device seeds.
    ///
    /// The namespace read gate and all trust pins still apply. No placeholder
    /// write warning is printed because this session cannot write vault records.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] with exit code `conflict` for a held lock, `config`
    /// for an invalid vault pin, or a storage error.
    pub async fn open(config: VaultConfig, production: bool) -> Result<Self, CliError> {
        config.require_readable_namespace(production)?;
        let (_, keep_pin) = pins(&config)?;
        let adapter = LocalReplicaAdapter::open(
            &config.replica_path,
            &config.repository_did,
            &config.vault_id,
        )
        .await?;
        let keep_head_store =
            FileKeepHeadStore::open(&config.keep_checkpoint_path, &keep_pin).await?;
        let keep_index_store = FileKeepIndexStore::open(&config.keep_index_path, &keep_pin).await?;
        Ok(Self {
            config,
            adapter,
            keep_head_store,
            keep_index_store,
            keep_pin,
        })
    }

    /// Loads and fully verifies the Keep head chain, index, envelopes, and
    /// epoch links.
    ///
    /// # Errors
    ///
    /// Returns the repository verification errors.
    pub async fn keep_state(&self) -> Result<KeepState, CliError> {
        load_keep_state(
            &self.adapter,
            &self.keep_pin,
            &self.keep_head_store,
            &self.keep_index_store,
        )
        .await
    }
}

struct StoreSet {
    adapter: LocalReplicaAdapter,
    anchors: FileAnchorPublisher,
    castle_store: FileCastleHeadStore,
    keep_head_store: FileKeepHeadStore,
    keep_index_store: FileKeepIndexStore,
}

fn pins(config: &VaultConfig) -> Result<(TownTrustPin, KeepTrustPin), CliError> {
    let vault_id = config.vault_id_parsed()?;
    let town_pin = TownTrustPin::new(&config.repository_did, vault_id, &config.tak_did_key)
        .map_err(|error| CliError::config(error.to_string()))?;
    let recovery_bytes = decode_pk_recovery(&config.pk_recovery)?;
    let recovery = XWingPublicKey::try_from(recovery_bytes.as_slice())
        .map_err(|_| CliError::config("invalid pkRecovery"))?;
    let keep_pin = KeepTrustPin::new(
        &config.repository_did,
        vault_id,
        &recovery,
        &config.principal_device_did_key,
    )
    .map_err(|error| CliError::config(error.to_string()))?;
    Ok((town_pin, keep_pin))
}

async fn open_stores(
    config: &VaultConfig,
    town_pin: &TownTrustPin,
    keep_pin: &KeepTrustPin,
) -> Result<StoreSet, CliError> {
    let adapter = LocalReplicaAdapter::open(
        &config.replica_path,
        &config.repository_did,
        &config.vault_id,
    )
    .await?;
    let anchors = FileAnchorPublisher::open(&config.anchor_path).await?;
    let castle_store = FileCastleHeadStore::open(&config.castle_checkpoint_path, town_pin).await?;
    let keep_head_store = FileKeepHeadStore::open(&config.keep_checkpoint_path, keep_pin).await?;
    let keep_index_store = FileKeepIndexStore::open(&config.keep_index_path, keep_pin).await?;
    Ok(StoreSet {
        adapter,
        anchors,
        castle_store,
        keep_head_store,
        keep_index_store,
    })
}

async fn load_keep_state(
    adapter: &LocalReplicaAdapter,
    keep_pin: &KeepTrustPin,
    head_store: &FileKeepHeadStore,
    index_store: &FileKeepIndexStore,
) -> Result<KeepState, CliError> {
    Ok(keytog_atproto::KeepRepository::load_state(
        adapter,
        keep_pin,
        head_store,
        index_store,
        &KeepLoadLimits::default(),
    )
    .await?)
}

impl VaultSession {
    /// Opens every local store and verifies the signer matches the vault pin.
    ///
    /// This is the mutating path: it enforces the placeholder write gate and
    /// prints the placeholder warning. Read-only commands use
    /// [`VaultSession::open_read_only`].
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] with exit code `conflict` for a held lock,
    /// `config` for a mismatched signer, or a storage error.
    pub async fn open(
        config: VaultConfig,
        signer_path: &Path,
        production: bool,
    ) -> Result<Self, CliError> {
        Self::open_with_mode(config, signer_path, production, true).await
    }

    /// Opens every local store for a read-only command.
    ///
    /// A placeholder vault that was not initialized for placeholder writes can
    /// still be inspected and read. The write gate and warning are deliberately
    /// skipped, but `--production` still fails closed.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] with exit code `conflict` for a held lock,
    /// `config` for a mismatched signer, or a storage error.
    pub async fn open_read_only(
        config: VaultConfig,
        signer_path: &Path,
        production: bool,
    ) -> Result<Self, CliError> {
        Self::open_with_mode(config, signer_path, production, false).await
    }

    async fn open_with_mode(
        config: VaultConfig,
        signer_path: &Path,
        production: bool,
        mutating: bool,
    ) -> Result<Self, CliError> {
        if mutating {
            config.require_writable_namespace(production)?;
            config.warn_placeholder_namespace();
        } else {
            config.require_readable_namespace(production)?;
        }
        let signer = SignerFile::read(signer_path)?;
        let device = signer.device_signing()?;
        if device.did_key() != config.principal_device_did_key {
            return Err(CliError::config(
                "signer device key does not match the vault pin",
            ));
        }
        let (town_pin, keep_pin) = pins(&config)?;
        let stores = open_stores(&config, &town_pin, &keep_pin).await?;
        let tak = signer.tak()?;
        let publisher = signer.publisher()?;
        let wrap = signer.device_wrap()?;
        Ok(Self {
            config,
            signer,
            adapter: stores.adapter,
            anchors: stores.anchors,
            castle_store: stores.castle_store,
            keep_head_store: stores.keep_head_store,
            keep_index_store: stores.keep_index_store,
            town_pin,
            keep_pin,
            tak,
            publisher,
            device,
            wrap,
        })
    }

    /// Creates a Town writer bound to the current verified manifest.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] for a malformed or unverifiable Town.
    pub async fn town_writer(
        &self,
    ) -> Result<(TownWriter<'_>, keytog_core::town::TownHead), CliError> {
        let (manifest, head) =
            keytog_atproto::TownRepository::read_state(&self.adapter, &self.town_pin, None).await?;
        let writer = TownWriter::with_publisher(manifest, self.town_pin.clone(), &self.publisher)?;
        Ok((writer, head))
    }

    /// Loads and verifies the Castle state.
    ///
    /// # Errors
    ///
    /// Returns the repository verification errors.
    pub async fn castle_state(&self) -> Result<CastleState, CliError> {
        Ok(keytog_atproto::CastleRepository::load_state(
            &self.adapter,
            &self.town_pin,
            &self.castle_store,
            &CastleLoadLimits::default(),
        )
        .await?)
    }

    /// Loads and verifies the Keep state.
    ///
    /// # Errors
    ///
    /// Returns the repository verification errors.
    pub async fn keep_state(&self) -> Result<KeepState, CliError> {
        load_keep_state(
            &self.adapter,
            &self.keep_pin,
            &self.keep_head_store,
            &self.keep_index_store,
        )
        .await
    }

    /// Unwraps the caller's current member PUK and Castle epoch key.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] with exit code `verification` when no envelope
    /// covers this device or member.
    pub fn castle_keys(&self, state: &CastleState) -> Result<(Puk, EpochKey), CliError> {
        let head = state.head().verified(&self.town_pin)?;
        let member_id = self.signer.castle_member()?;
        let device_id = self.signer.castle_device()?;
        let member = head
            .member(member_id)
            .ok_or_else(|| CliError::verification("Castle principal member is missing"))?;
        if !member.is_active_at(head.head_seq()) {
            return Err(CliError::verification("Castle principal member is revoked"));
        }
        let device = head
            .device(device_id)
            .ok_or_else(|| CliError::verification("Castle principal device is missing"))?;
        if !device.is_active_at(head.head_seq()) {
            return Err(CliError::verification("Castle principal device is revoked"));
        }
        let envelope: &DeviceEnvelope = state
            .device_envelopes()
            .iter()
            .find(|envelope| {
                envelope.device_id() == device_id
                    && envelope.puk_id() == member.puk_id()
                    && envelope.puk_generation() == member.puk_generation()
            })
            .ok_or_else(|| CliError::verification("no device envelope for this PUK"))?;
        let puk = envelope.open_verified(&self.town_pin, &head, &self.wrap)?;
        let cenvelope: &Cenvelope = state
            .cenvelopes()
            .iter()
            .find(|envelope| envelope.member_id() == member_id && envelope.epoch() == head.epoch())
            .ok_or_else(|| CliError::verification("no epoch envelope for this member"))?;
        let epoch_key = cenvelope.open_verified(&self.town_pin, &head, &puk)?;
        Ok((puk, epoch_key))
    }

    /// Unwraps the caller's current Keep epoch key.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] with exit code `verification` when no envelope
    /// covers this device at the current epoch.
    pub fn keep_epoch_key(&self, state: &KeepState) -> Result<EpochKey, CliError> {
        let head = state.head().verified(&self.keep_pin)?;
        let device_id = self.signer.keep_device()?;
        let envelope: &Kenvelope = state
            .envelopes()
            .iter()
            .find(|envelope| {
                envelope.device_id() == Some(device_id) && envelope.epoch() == head.epoch()
            })
            .ok_or_else(|| CliError::verification("no Keep envelope for this device"))?;
        Ok(envelope.open_device_verified(&self.keep_pin, &head, &self.wrap)?)
    }

    /// Returns the current Castle member identifier.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] for a malformed signer identifier.
    pub fn castle_member_id(&self) -> Result<CastleId, CliError> {
        self.signer.castle_member()
    }
}
