//! Compile-time authorized mutation commands, audience previews, and
//! ceremony view models for `keytog-app`.
//!
//! Every mutating command implements [`AuthorizedCommand`], whose sealed trait
//! bound requires an explicit [`CommandAuth`] permission and
//! [`FreshnessPolicy`] at compile time.

use std::fmt;
use std::future::Future;
use std::ops::Deref;
use std::pin::Pin;

use keytog_core::beta_access::{Permission, Zone};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{AppError, AppSession, DenialReason, ZoneAccessLevel, zone_level_for};

mod publish;
mod recovery;
mod revoke;

pub use publish::{PublishAudience, PublishItemCommand, PublishPreviewView, PublishResultView};
pub use recovery::{
    ActivateRecoveryCommand, CancelRecoveryCommand, ConfirmRecoveryShareCommand,
    DrillRecoveryCommand, IssueRecoveryCommand, IssuedRecoveryView, RecoverQuorumCommand,
    RecoveryCeremonyView, RecoveryUnlockView,
};
pub use revoke::{RevocationPreviewView, RevocationScope, RevokeAccessCommand, RevokeResultView};

mod sealed {
    use super::{
        AppError, IssuedRecoveryView, PublishResultView, RecoveryCeremonyView, RecoveryUnlockView,
        RevokeResultView,
    };

    pub trait SealedCommand: Sized {
        /// Output returned when the command succeeds.
        type Output: Send;
        fn into_dispatch(self) -> DispatchCommand;
        fn from_dispatch(out: DispatchOutput) -> Result<Self::Output, AppError>;
    }

    pub enum DispatchCommand {
        Publish(super::PublishItemCommand),
        Revoke(super::RevokeAccessCommand),
        IssueRecovery,
        ConfirmRecovery(super::ConfirmRecoveryShareCommand),
        DrillRecovery(super::DrillRecoveryCommand),
        ActivateRecovery,
        CancelRecovery,
        RecoverQuorum(super::RecoverQuorumCommand),
    }

    pub enum DispatchOutput {
        Publish(PublishResultView),
        Revoke(RevokeResultView),
        IssueRecovery(IssuedRecoveryView),
        RecoveryStatus(RecoveryCeremonyView),
        RecoveryUnlock(RecoveryUnlockView),
    }
}

/// Authority freshness policy required to execute a mutating command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreshnessPolicy {
    /// Requires a reachable authority with no active revocation fence on the target zone.
    RequireLiveAuthorityUnfenced,
    /// Requires a reachable authority and permits an existing matching revocation fence.
    RequireLiveAuthorityAllowFence,
    /// Requires a valid 3-of-5 recovery quorum instead of an active account session.
    RequireRecoveryQuorum,
}

/// Compile-time authorization requirement declared by every mutating command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandAuth {
    /// Requires an active device session holding this [`Permission`].
    Permission(Permission),
    /// Requires a 3-of-5 recovery share quorum.
    RecoveryQuorum,
}

/// Sealed compile-time authorization contract for mutating [`AppSession`] commands.
pub trait AuthorizedCommand: sealed::SealedCommand + Send + Sync {
    /// Freshness policy enforced before executing the command.
    const FRESHNESS: FreshnessPolicy;

    /// Permission or quorum required to authorize this command.
    fn required_auth(&self) -> CommandAuth;

    /// Optional target zone checked for active revocation fences.
    fn target_zone(&self) -> Option<Zone>;
}

/// Zeroizing, redacted-`Debug` wrapper for a base64-encoded recovery share.
#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct RedactedShare(Zeroizing<String>);

impl RedactedShare {
    /// Wraps a base64-encoded recovery share in a zeroizing, redacted wrapper.
    #[must_use]
    pub fn new(encoded: String) -> Self {
        Self(Zeroizing::new(encoded))
    }

    /// Returns the encoded share string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RedactedShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RedactedShare([redacted])")
    }
}

impl Deref for RedactedShare {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl From<String> for RedactedShare {
    fn from(encoded: String) -> Self {
        Self::new(encoded)
    }
}

/// Zeroizing, redacted-`Debug` wrapper for plaintext payloads passed to commands.
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedBytes(Zeroizing<Vec<u8>>);

impl RedactedBytes {
    /// Wraps raw plaintext bytes in a zeroizing, redacted wrapper.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Borrows the underlying bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for RedactedBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RedactedBytes([redacted])")
    }
}

impl From<Vec<u8>> for RedactedBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self::new(bytes)
    }
}

/// Authority and session binding captured during a preview and verified at commit time.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewBinding {
    /// Vault ID bound at preview time.
    pub vault_id: String,
    /// Acting account DID bound at preview time.
    pub acting_account: String,
    /// Acting device signing `did:key` bound at preview time.
    pub acting_device: String,
    /// Authority revision observed at preview time.
    pub authority_revision: u64,
}

impl AppSession {
    /// Executes a compile-time authorized mutating command ([`AuthorizedCommand`]).
    ///
    /// # Errors
    ///
    /// Enforces [`AuthorizedCommand::FRESHNESS`], [`AuthorizedCommand::required_auth`],
    /// and any required preview/consequence acknowledgements before mutating state.
    pub async fn execute<C>(&mut self, cmd: C) -> Result<C::Output, AppError>
    where
        C: AuthorizedCommand,
    {
        let auth = cmd.required_auth();
        let target_zone = cmd.target_zone();
        let freshness = C::FRESHNESS;
        let dispatch = sealed::SealedCommand::into_dispatch(cmd);
        let out = self
            .execute_boxed(auth, freshness, target_zone, dispatch)
            .await?;
        C::from_dispatch(out)
    }

    fn execute_boxed<'a>(
        &'a mut self,
        auth: CommandAuth,
        freshness: FreshnessPolicy,
        target_zone: Option<Zone>,
        cmd: sealed::DispatchCommand,
    ) -> Pin<Box<dyn Future<Output = Result<sealed::DispatchOutput, AppError>> + Send + 'a>> {
        Box::pin(async move {
            let Some(authority) = &self.authority else {
                return Err(AppError::Denied(DenialReason::AuthorityUnreachable));
            };
            let snapshot = authority.current().await?;
            match &cmd {
                sealed::DispatchCommand::Publish(c) => {
                    let active = self
                        .active
                        .as_ref()
                        .ok_or(AppError::Denied(DenialReason::UnverifiedAccount))?;
                    validate_preview_binding(
                        &self.vault_id,
                        &active.account,
                        &active.signer.did_key(),
                        snapshot.revision(),
                        &c.expected_binding,
                    )?;
                }
                sealed::DispatchCommand::Revoke(c) => {
                    let active = self
                        .active
                        .as_ref()
                        .ok_or(AppError::Denied(DenialReason::UnverifiedAccount))?;
                    validate_preview_binding(
                        &self.vault_id,
                        &active.account,
                        &active.signer.did_key(),
                        snapshot.revision(),
                        &c.expected_binding,
                    )?;
                }
                _ => {}
            }
            match (auth, freshness) {
                (CommandAuth::Permission(perm), FreshnessPolicy::RequireLiveAuthorityUnfenced) => {
                    let active = self
                        .active
                        .as_ref()
                        .ok_or(AppError::Denied(DenialReason::UnverifiedAccount))?;
                    let device_id = active.signer.did_key();
                    if let Some(zone) = target_zone
                        && snapshot
                            .policy()
                            .pending_revocation()
                            .is_some_and(|pending| pending.fences(zone))
                    {
                        return Err(AppError::Denied(DenialReason::RevocationFenceActive));
                    }
                    if !snapshot.policy().allows(&active.account, &device_id, perm) {
                        return Err(AppError::Denied(match target_zone {
                            Some(zone) => {
                                deny_for_zone(snapshot.policy(), &active.account, &device_id, zone)
                            }
                            None => DenialReason::UnverifiedAccount,
                        }));
                    }
                }
                (
                    CommandAuth::Permission(perm),
                    FreshnessPolicy::RequireLiveAuthorityAllowFence,
                ) => {
                    let active = self
                        .active
                        .as_ref()
                        .ok_or(AppError::Denied(DenialReason::UnverifiedAccount))?;
                    let device_id = active.signer.did_key();
                    if !snapshot.policy().allows(&active.account, &device_id, perm) {
                        return Err(AppError::Denied(DenialReason::UnverifiedAccount));
                    }
                }
                (CommandAuth::RecoveryQuorum, FreshnessPolicy::RequireRecoveryQuorum) => {}
                _ => return Err(AppError::Precondition("invalid command auth policy")),
            }

            let revision = snapshot.revision();
            match cmd {
                sealed::DispatchCommand::Publish(cmd) => {
                    self.run_publish(revision, &snapshot, cmd).await
                }
                sealed::DispatchCommand::Revoke(cmd) => {
                    self.run_revoke(revision, &snapshot, cmd).await
                }
                sealed::DispatchCommand::IssueRecovery => self.run_issue_recovery(revision).await,
                sealed::DispatchCommand::ConfirmRecovery(cmd) => {
                    self.run_confirm_recovery(revision, cmd).await
                }
                sealed::DispatchCommand::DrillRecovery(cmd) => {
                    self.run_drill_recovery(revision, cmd).await
                }
                sealed::DispatchCommand::ActivateRecovery => {
                    self.run_activate_recovery(revision).await
                }
                sealed::DispatchCommand::CancelRecovery => self.run_cancel_recovery(revision).await,
                sealed::DispatchCommand::RecoverQuorum(cmd) => {
                    self.run_recover_quorum(revision, cmd).await
                }
            }
        })
    }

    pub(super) fn require_principal(
        &self,
        policy: &keytog_core::beta_access::AccessState,
    ) -> Result<(), AppError> {
        let active = self
            .active
            .as_ref()
            .ok_or(AppError::Denied(DenialReason::UnverifiedAccount))?;
        let device_id = active.signer.did_key();
        if policy.allows(&active.account, &device_id, Permission::Administer) {
            Ok(())
        } else {
            Err(AppError::Denied(DenialReason::UnverifiedAccount))
        }
    }
}

fn deny_for_zone(
    policy: &keytog_core::beta_access::AccessState,
    account: &str,
    device: &str,
    zone: Zone,
) -> DenialReason {
    match zone_level_for(policy, account, device, zone) {
        ZoneAccessLevel::Denied { reason } => reason,
        _ => DenialReason::UnverifiedAccount,
    }
}

fn validate_preview_binding(
    vault_id: &str,
    acting_account: &str,
    acting_device: &str,
    authority_revision: u64,
    expected: &PreviewBinding,
) -> Result<(), AppError> {
    if expected.vault_id != vault_id {
        return Err(AppError::StalePreview(
            "vault binding changed since preview".to_owned(),
        ));
    }
    if expected.acting_account != acting_account {
        return Err(AppError::StalePreview(
            "acting account changed since preview".to_owned(),
        ));
    }
    if expected.acting_device != acting_device {
        return Err(AppError::StalePreview(
            "acting device changed since preview".to_owned(),
        ));
    }
    if expected.authority_revision != authority_revision {
        return Err(AppError::StalePreview(
            "authority revision advanced since preview".to_owned(),
        ));
    }
    Ok(())
}
