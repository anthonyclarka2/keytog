use std::collections::BTreeSet;

use data_encoding::BASE64;
use keytog_atproto::beta_access_store::AccessStoreError;
use keytog_atproto::beta_access_store::content::{ContentError, LocalDevice, ProtectedContent};
use keytog_core::beta_access::{Permission, Zone};
use keytog_core::shamir::{SHARE_ENCODED_LEN, Share};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{AuthorizedCommand, CommandAuth, FreshnessPolicy, RedactedShare, sealed};
use crate::{AppError, AppEvent, AppSession, DenialReason};

const CLEAN_DEVICE_RECOVERY_WARNING: &str =
    "Recovering on a compromised device exposes the reconstructed root seed.";

/// Metadata-only status of the 3-of-5 recovery & 5-confirmation replacement ceremony.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryCeremonyView {
    /// Vault ID (`USER-MISTAKES.md` E17).
    pub vault_id: String,
    /// Currently active recovery generation, if any.
    pub active_generation: Option<u64>,
    /// Staged replacement generation awaiting 5 confirmations + 3-of-5 drill, if any.
    pub pending_generation: Option<u64>,
    /// Share IDs (1..=5) confirmed for the pending generation.
    pub confirmed_share_ids: Vec<u8>,
    /// Total confirmations required before activation (5).
    pub required_confirmations: u8,
    /// Whether the 3-of-5 drill passed for the pending generation.
    pub drilled: bool,
    /// Whether all 5 confirmations AND the 3-of-5 drill are complete.
    pub can_activate: bool,
    /// Whether the active session holds principal authority for ceremony actions.
    pub can_administer: bool,
    /// Distribution and trust-domain warnings (`USER-MISTAKES.md` D7, E2/E3, E17).
    pub distribution_warnings: Vec<String>,
}

/// Newly issued 5-share replacement set (shares wrapped in [`RedactedShare`]).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuedRecoveryView {
    /// Staged replacement generation number.
    pub generation: u64,
    /// Authority revision after staging.
    pub revision: u64,
    /// Five base64-encoded shares in [`RedactedShare`].
    pub shares: Vec<RedactedShare>,
    /// Distribution warnings (`USER-MISTAKES.md`).
    pub distribution_warnings: Vec<String>,
    /// Updated ceremony status.
    pub status: RecoveryCeremonyView,
}

/// Result of unlocking principal authority via a 3-of-5 recovery quorum.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryUnlockView {
    /// Vault ID.
    pub vault_id: String,
    /// Current authority revision.
    pub revision: u64,
    /// Account-independent recovered principal identity (`did:key`).
    pub recovered_identity: String,
    /// `USER-MISTAKES.md` E10 clean-device warning.
    pub warning: String,
}

/// Mutating command: stage a fresh 5-share replacement recovery generation.
#[derive(Clone, Copy, Debug, Default)]
pub struct IssueRecoveryCommand;

impl sealed::SealedCommand for IssueRecoveryCommand {
    type Output = IssuedRecoveryView;
    fn into_dispatch(self) -> sealed::DispatchCommand {
        sealed::DispatchCommand::IssueRecovery
    }

    fn from_dispatch(out: sealed::DispatchOutput) -> Result<Self::Output, AppError> {
        match out {
            sealed::DispatchOutput::IssueRecovery(v) => Ok(v),
            _ => Err(AppError::Precondition("unexpected dispatch output")),
        }
    }
}
impl AuthorizedCommand for IssueRecoveryCommand {
    const FRESHNESS: FreshnessPolicy = FreshnessPolicy::RequireLiveAuthorityUnfenced;

    fn required_auth(&self) -> CommandAuth {
        CommandAuth::Permission(Permission::Administer)
    }

    fn target_zone(&self) -> Option<Zone> {
        None
    }
}

/// Mutating command: confirm one issued share against the pending generation.
#[derive(Clone, Debug)]
pub struct ConfirmRecoveryShareCommand {
    /// Encoded recovery share.
    pub share: RedactedShare,
}

impl sealed::SealedCommand for ConfirmRecoveryShareCommand {
    type Output = RecoveryCeremonyView;
    fn into_dispatch(self) -> sealed::DispatchCommand {
        sealed::DispatchCommand::ConfirmRecovery(self)
    }

    fn from_dispatch(out: sealed::DispatchOutput) -> Result<Self::Output, AppError> {
        match out {
            sealed::DispatchOutput::RecoveryStatus(v) => Ok(v),
            _ => Err(AppError::Precondition("unexpected dispatch output")),
        }
    }
}
impl AuthorizedCommand for ConfirmRecoveryShareCommand {
    const FRESHNESS: FreshnessPolicy = FreshnessPolicy::RequireLiveAuthorityUnfenced;

    fn required_auth(&self) -> CommandAuth {
        CommandAuth::Permission(Permission::Administer)
    }

    fn target_zone(&self) -> Option<Zone> {
        None
    }
}

/// Mutating command: drill recovery of the pending generation with 3 issued shares.
#[derive(Clone, Debug)]
pub struct DrillRecoveryCommand {
    /// Three distinct recovery shares.
    pub shares: Vec<RedactedShare>,
}

impl sealed::SealedCommand for DrillRecoveryCommand {
    type Output = RecoveryCeremonyView;
    fn into_dispatch(self) -> sealed::DispatchCommand {
        sealed::DispatchCommand::DrillRecovery(self)
    }

    fn from_dispatch(out: sealed::DispatchOutput) -> Result<Self::Output, AppError> {
        match out {
            sealed::DispatchOutput::RecoveryStatus(v) => Ok(v),
            _ => Err(AppError::Precondition("unexpected dispatch output")),
        }
    }
}
impl AuthorizedCommand for DrillRecoveryCommand {
    const FRESHNESS: FreshnessPolicy = FreshnessPolicy::RequireRecoveryQuorum;

    fn required_auth(&self) -> CommandAuth {
        CommandAuth::RecoveryQuorum
    }

    fn target_zone(&self) -> Option<Zone> {
        None
    }
}

/// Mutating command: atomically activate a drilled and 5-confirmed recovery set.
#[derive(Clone, Copy, Debug, Default)]
pub struct ActivateRecoveryCommand;

impl sealed::SealedCommand for ActivateRecoveryCommand {
    type Output = RecoveryCeremonyView;
    fn into_dispatch(self) -> sealed::DispatchCommand {
        sealed::DispatchCommand::ActivateRecovery
    }

    fn from_dispatch(out: sealed::DispatchOutput) -> Result<Self::Output, AppError> {
        match out {
            sealed::DispatchOutput::RecoveryStatus(v) => Ok(v),
            _ => Err(AppError::Precondition("unexpected dispatch output")),
        }
    }
}
impl AuthorizedCommand for ActivateRecoveryCommand {
    const FRESHNESS: FreshnessPolicy = FreshnessPolicy::RequireLiveAuthorityUnfenced;

    fn required_auth(&self) -> CommandAuth {
        CommandAuth::Permission(Permission::Administer)
    }

    fn target_zone(&self) -> Option<Zone> {
        None
    }
}

/// Mutating command: cancel a pending recovery issuance while keeping the active set.
#[derive(Clone, Copy, Debug, Default)]
pub struct CancelRecoveryCommand;

impl sealed::SealedCommand for CancelRecoveryCommand {
    type Output = RecoveryCeremonyView;
    fn into_dispatch(self) -> sealed::DispatchCommand {
        sealed::DispatchCommand::CancelRecovery
    }

    fn from_dispatch(out: sealed::DispatchOutput) -> Result<Self::Output, AppError> {
        match out {
            sealed::DispatchOutput::RecoveryStatus(v) => Ok(v),
            _ => Err(AppError::Precondition("unexpected dispatch output")),
        }
    }
}
impl AuthorizedCommand for CancelRecoveryCommand {
    const FRESHNESS: FreshnessPolicy = FreshnessPolicy::RequireLiveAuthorityUnfenced;

    fn required_auth(&self) -> CommandAuth {
        CommandAuth::Permission(Permission::Administer)
    }

    fn target_zone(&self) -> Option<Zone> {
        None
    }
}

/// Account-free 3-of-5 recovery verification command.
#[derive(Clone, Debug)]
pub struct RecoverQuorumCommand {
    /// Three distinct shares from the active recovery generation.
    pub shares: Vec<RedactedShare>,
}

impl sealed::SealedCommand for RecoverQuorumCommand {
    type Output = RecoveryUnlockView;
    fn into_dispatch(self) -> sealed::DispatchCommand {
        sealed::DispatchCommand::RecoverQuorum(self)
    }

    fn from_dispatch(out: sealed::DispatchOutput) -> Result<Self::Output, AppError> {
        match out {
            sealed::DispatchOutput::RecoveryUnlock(v) => Ok(v),
            _ => Err(AppError::Precondition("unexpected dispatch output")),
        }
    }
}
impl AuthorizedCommand for RecoverQuorumCommand {
    const FRESHNESS: FreshnessPolicy = FreshnessPolicy::RequireRecoveryQuorum;

    fn required_auth(&self) -> CommandAuth {
        CommandAuth::RecoveryQuorum
    }

    fn target_zone(&self) -> Option<Zone> {
        None
    }
}

impl AppSession {
    /// replacement ceremony.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::Denied`] if authority is unreachable.
    pub async fn recovery_status(&self) -> Result<RecoveryCeremonyView, AppError> {
        let Some(authority) = &self.authority else {
            return Err(AppError::Denied(DenialReason::AuthorityUnreachable));
        };
        let snapshot = authority.current().await?;
        let can_administer = self.require_principal(snapshot.policy()).is_ok();
        let content = ProtectedContent::new(authority, self.protected_replica.as_ref())?;
        let status = content.recovery_status().await?;
        Ok(build_ceremony_view(&self.vault_id, status, can_administer))
    }

    pub(super) async fn run_issue_recovery(
        &mut self,
        revision: u64,
    ) -> Result<sealed::DispatchOutput, AppError> {
        let Some(authority) = &self.authority else {
            return Err(AppError::Denied(DenialReason::AuthorityUnreachable));
        };
        let active = self
            .active
            .as_ref()
            .ok_or(AppError::Denied(DenialReason::UnverifiedAccount))?;
        let local = LocalDevice {
            account: &active.account,
            signer: &active.signer,
            wrapping: &active.wrapping,
        };
        let content = ProtectedContent::new(authority, self.protected_replica.as_ref())?;
        let (next_rev, shares) = content.issue_recovery(revision, &local).await?;
        let status_raw = content.recovery_status().await?;
        let generation = status_raw.pending_generation.unwrap_or(1);
        let status = build_ceremony_view(&self.vault_id, status_raw, true);
        let encoded_shares = shares
            .into_iter()
            .map(|share| RedactedShare::new(BASE64.encode(share.encode().as_slice())))
            .collect();
        let _ = self
            .events
            .send(AppEvent::RevisionChanged { revision: next_rev });
        Ok(sealed::DispatchOutput::IssueRecovery(IssuedRecoveryView {
            generation,
            revision: next_rev,
            shares: encoded_shares,
            distribution_warnings: recovery_distribution_warnings(&self.vault_id),
            status,
        }))
    }

    pub(super) async fn run_confirm_recovery(
        &mut self,
        revision: u64,
        cmd: ConfirmRecoveryShareCommand,
    ) -> Result<sealed::DispatchOutput, AppError> {
        let Some(authority) = &self.authority else {
            return Err(AppError::Denied(DenialReason::AuthorityUnreachable));
        };
        let active = self
            .active
            .as_ref()
            .ok_or(AppError::Denied(DenialReason::UnverifiedAccount))?;
        let local = LocalDevice {
            account: &active.account,
            signer: &active.signer,
            wrapping: &active.wrapping,
        };
        let share = decode_redacted_share(&cmd.share)?;
        let content = ProtectedContent::new(authority, self.protected_replica.as_ref())?;
        let next_rev = content.confirm_recovery(revision, &local, &share).await?;
        let status = content.recovery_status().await?;
        let _ = self
            .events
            .send(AppEvent::RevisionChanged { revision: next_rev });
        Ok(sealed::DispatchOutput::RecoveryStatus(build_ceremony_view(
            &self.vault_id,
            status,
            true,
        )))
    }

    pub(super) async fn run_drill_recovery(
        &mut self,
        revision: u64,
        cmd: DrillRecoveryCommand,
    ) -> Result<sealed::DispatchOutput, AppError> {
        let Some(authority) = &self.authority else {
            return Err(AppError::Denied(DenialReason::AuthorityUnreachable));
        };
        let shares = decode_quorum_shares(&cmd.shares)?;
        let content = ProtectedContent::new(authority, self.protected_replica.as_ref())?;
        let next_rev = content
            .drill_recovery(revision, &shares)
            .await
            .map_err(map_recovery_error)?;
        let status = content.recovery_status().await?;
        let can_administer = self
            .require_principal(authority.current().await?.policy())
            .is_ok();
        let _ = self
            .events
            .send(AppEvent::RevisionChanged { revision: next_rev });
        Ok(sealed::DispatchOutput::RecoveryStatus(build_ceremony_view(
            &self.vault_id,
            status,
            can_administer,
        )))
    }

    pub(super) async fn run_activate_recovery(
        &mut self,
        revision: u64,
    ) -> Result<sealed::DispatchOutput, AppError> {
        let Some(authority) = &self.authority else {
            return Err(AppError::Denied(DenialReason::AuthorityUnreachable));
        };
        let active = self
            .active
            .as_ref()
            .ok_or(AppError::Denied(DenialReason::UnverifiedAccount))?;
        let local = LocalDevice {
            account: &active.account,
            signer: &active.signer,
            wrapping: &active.wrapping,
        };
        let content = ProtectedContent::new(authority, self.protected_replica.as_ref())?;
        let next_rev = content.activate_recovery(revision, &local).await?;
        let status = content.recovery_status().await?;
        let _ = self
            .events
            .send(AppEvent::RevisionChanged { revision: next_rev });
        Ok(sealed::DispatchOutput::RecoveryStatus(build_ceremony_view(
            &self.vault_id,
            status,
            true,
        )))
    }

    pub(super) async fn run_cancel_recovery(
        &mut self,
        revision: u64,
    ) -> Result<sealed::DispatchOutput, AppError> {
        let Some(authority) = &self.authority else {
            return Err(AppError::Denied(DenialReason::AuthorityUnreachable));
        };
        let active = self
            .active
            .as_ref()
            .ok_or(AppError::Denied(DenialReason::UnverifiedAccount))?;
        let local = LocalDevice {
            account: &active.account,
            signer: &active.signer,
            wrapping: &active.wrapping,
        };
        let content = ProtectedContent::new(authority, self.protected_replica.as_ref())?;
        let next_rev = content.cancel_recovery(revision, &local).await?;
        let status = content.recovery_status().await?;
        let _ = self
            .events
            .send(AppEvent::RevisionChanged { revision: next_rev });
        Ok(sealed::DispatchOutput::RecoveryStatus(build_ceremony_view(
            &self.vault_id,
            status,
            true,
        )))
    }

    pub(super) async fn run_recover_quorum(
        &mut self,
        revision: u64,
        cmd: RecoverQuorumCommand,
    ) -> Result<sealed::DispatchOutput, AppError> {
        let Some(authority) = &self.authority else {
            return Err(AppError::Denied(DenialReason::AuthorityUnreachable));
        };
        let shares = decode_quorum_shares(&cmd.shares)?;
        let content = ProtectedContent::new(authority, self.protected_replica.as_ref())?;
        let recovered = content.recover(&shares).await.map_err(map_recovery_error)?;
        let identity = recovered.device().account.to_owned();
        Ok(sealed::DispatchOutput::RecoveryUnlock(RecoveryUnlockView {
            vault_id: self.vault_id.clone(),
            revision,
            recovered_identity: identity,
            warning: CLEAN_DEVICE_RECOVERY_WARNING.to_owned(),
        }))
    }
}

fn decode_redacted_share(encoded: &RedactedShare) -> Result<Share, AppError> {
    let raw = Zeroizing::new(
        BASE64
            .decode(encoded.as_str().trim().as_bytes())
            .map_err(|_| AppError::Precondition("invalid base64 recovery share"))?,
    );
    if raw.len() != SHARE_ENCODED_LEN {
        return Err(AppError::Precondition("invalid recovery share length"));
    }
    Share::decode(&raw).map_err(|_| AppError::Precondition("malformed recovery share"))
}

fn decode_quorum_shares(encoded: &[RedactedShare]) -> Result<Vec<Share>, AppError> {
    if encoded.len() < 3 {
        return Err(AppError::Denied(DenialReason::InsufficientRecoveryShares));
    }
    let mut decoded = Vec::with_capacity(encoded.len());
    let mut seen_ids = BTreeSet::new();
    for item in encoded {
        let share = decode_redacted_share(item)?;
        if seen_ids.insert(share.id()) {
            decoded.push(share);
        }
    }
    if decoded.len() < 3 {
        return Err(AppError::Denied(DenialReason::InsufficientRecoveryShares));
    }
    Ok(decoded)
}

fn map_recovery_error(err: ContentError) -> AppError {
    match err {
        ContentError::Recovery(_) => AppError::Denied(DenialReason::InsufficientRecoveryShares),
        ContentError::Authority(AccessStoreError::Policy(_)) => {
            AppError::Denied(DenialReason::UnverifiedAccount)
        }
        other => AppError::Content(other),
    }
}

fn recovery_distribution_warnings(vault_id: &str) -> Vec<String> {
    vec![
        format!("Vault {vault_id}: keep shares bound to this vault only (USER-MISTAKES E17)."),
        "Do not give recovery shares to Castle members (USER-MISTAKES D7).".to_owned(),
        "Store shares offline in separate physical locations; never cloud-sync or screenshot all together (USER-MISTAKES E2/E3).".to_owned(),
    ]
}

fn build_ceremony_view(
    vault_id: &str,
    status: keytog_atproto::beta_access_store::content::RecoveryStatus,
    can_administer: bool,
) -> RecoveryCeremonyView {
    let can_activate = status.pending_generation.is_some()
        && status.confirmed_share_ids.len() >= 5
        && status.drilled
        && can_administer;
    RecoveryCeremonyView {
        vault_id: vault_id.to_owned(),
        active_generation: status.active_generation,
        pending_generation: status.pending_generation,
        confirmed_share_ids: status.confirmed_share_ids,
        required_confirmations: 5,
        drilled: status.drilled,
        can_activate,
        can_administer,
        distribution_warnings: recovery_distribution_warnings(vault_id),
    }
}
