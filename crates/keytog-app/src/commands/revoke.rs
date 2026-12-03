use keytog_atproto::beta_access_store::PolicyChange;
use keytog_atproto::beta_access_store::content::{LocalDevice, ProtectedContent};
use keytog_core::beta_access::{Permission, Revocation, Zone};
use serde::{Deserialize, Serialize};

use super::{AuthorizedCommand, CommandAuth, FreshnessPolicy, PreviewBinding, sealed};
use crate::{AppError, AppEvent, AppSession, DenialReason};

const REVOCATION_D3_HEADLINE: &str = "Stops future access — does not erase historical copies";

/// Scope of an access revocation.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum RevocationScope {
    /// Revoke all authority and protected zone access for the account.
    Account,
    /// Revoke Castle access only while retaining Restricted Town admission.
    CastleOnly,
}

impl RevocationScope {
    const fn to_core(self) -> Revocation {
        match self {
            Self::Account => Revocation::Account,
            Self::CastleOnly => Revocation::Castle,
        }
    }
}

/// Explicit D3 revocation consequence preview (`USER-MISTAKES.md`).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RevocationPreviewView {
    /// Target account DID.
    pub target_account: String,
    /// Selected revocation scope.
    pub scope: RevocationScope,
    /// Canonical D3 headline ("Stops future access — does not erase historical copies").
    pub headline: String,
    /// Specific consequences shown before confirming.
    pub consequences: Vec<String>,
    /// Protected zones impacted by the revocation fence and rekey.
    pub affected_zones: Vec<String>,
    /// Whether protected zones are fenced during cutover.
    pub fenced_during_cutover: bool,
    /// Always `false`: revocation never erases already-decrypted historical copies.
    pub revokes_historical_copies: bool,
    /// Revision-bound session context to echo back in [`RevokeAccessCommand`].
    pub binding: PreviewBinding,
}

/// Result of completing a fenced revocation and live inventory rekey.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokeResultView {
    /// Revoked account DID.
    pub target_account: String,
    /// Applied revocation scope.
    pub scope: RevocationScope,
    /// New durable authority revision.
    pub revision: u64,
}

/// Mutating command: revoke an account's access after reviewing D3 consequences.
#[derive(Clone, Debug)]
pub struct RevokeAccessCommand {
    /// Target account DID.
    pub target_account: String,
    /// Revocation scope (`Account` or `CastleOnly`).
    pub scope: RevocationScope,
    /// Explicit acknowledgement of D3 consequences.
    pub acknowledged_consequences: bool,
    /// Revision-bound session context captured from [`AppSession::preview_revocation`].
    pub expected_binding: PreviewBinding,
}

impl sealed::SealedCommand for RevokeAccessCommand {
    type Output = RevokeResultView;
    fn into_dispatch(self) -> sealed::DispatchCommand {
        sealed::DispatchCommand::Revoke(self)
    }

    fn from_dispatch(out: sealed::DispatchOutput) -> Result<Self::Output, AppError> {
        match out {
            sealed::DispatchOutput::Revoke(v) => Ok(v),
            _ => Err(AppError::Precondition("unexpected dispatch output")),
        }
    }
}
impl AuthorizedCommand for RevokeAccessCommand {
    const FRESHNESS: FreshnessPolicy = FreshnessPolicy::RequireLiveAuthorityAllowFence;

    fn required_auth(&self) -> CommandAuth {
        CommandAuth::Permission(Permission::Administer)
    }

    fn target_zone(&self) -> Option<Zone> {
        None
    }
}

impl AppSession {
    /// Previews explicit D3 revocation consequences (`USER-MISTAKES.md`) before
    /// executing a fenced revocation and live inventory rekey.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::Denied`] if authority is unreachable or the active
    /// session is not a principal.
    pub async fn preview_revocation(
        &self,
        target_account: &str,
        scope: RevocationScope,
    ) -> Result<RevocationPreviewView, AppError> {
        let Some(authority) = &self.authority else {
            return Err(AppError::Denied(DenialReason::AuthorityUnreachable));
        };
        let snapshot = authority.current().await?;
        let active = self
            .active
            .as_ref()
            .ok_or(AppError::Denied(DenialReason::UnverifiedAccount))?;
        self.require_principal(snapshot.policy())?;
        let binding = PreviewBinding {
            vault_id: self.vault_id.clone(),
            acting_account: active.account.clone(),
            acting_device: active.signer.did_key(),
            authority_revision: snapshot.revision(),
        };
        let (affected_zones, mut consequences) = match scope {
            RevocationScope::Account => (
                vec![
                    "restrictedTown".to_owned(),
                    "castle".to_owned(),
                    "keep".to_owned(),
                ],
                vec![
                    "Revoking Town admission also invalidates any retained Castle keys for future reads.".to_owned(),
                    "Protected zones are fenced while live ciphertext is rekeyed to remaining recipients.".to_owned(),
                    "Already-decrypted plaintext or retained historical ciphertext/keys remain readable offline by the removed member.".to_owned(),
                    "Public Town entries remain anonymously readable by anyone.".to_owned(),
                ],
            ),
            RevocationScope::CastleOnly => (
                vec!["castle".to_owned()],
                vec![
                    "Withdraws Castle access while preserving Restricted Town admission.".to_owned(),
                    "Castle is fenced while live Castle ciphertext is rekeyed without this account.".to_owned(),
                    "Already-decrypted plaintext or retained historical ciphertext/keys remain readable offline by the removed member.".to_owned(),
                ],
            ),
        };
        consequences.push(format!("Target account: {target_account}"));
        Ok(RevocationPreviewView {
            target_account: target_account.to_owned(),
            scope,
            headline: REVOCATION_D3_HEADLINE.to_owned(),
            consequences,
            affected_zones,
            fenced_during_cutover: true,
            revokes_historical_copies: false,
            binding,
        })
    }

    pub(super) async fn run_revoke(
        &mut self,
        revision: u64,
        snapshot: &keytog_atproto::beta_access_store::AccessSnapshot,
        cmd: RevokeAccessCommand,
    ) -> Result<sealed::DispatchOutput, AppError> {
        if !cmd.acknowledged_consequences {
            return Err(AppError::Precondition(
                "acknowledge revocation consequences before revoking access",
            ));
        }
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
        let kind = cmd.scope.to_core();
        let fenced_rev = if let Some(pending) = snapshot.policy().pending_revocation() {
            if pending.account() != cmd.target_account || pending.kind() != kind {
                return Err(AppError::Denied(DenialReason::RevocationFenceActive));
            }
            revision
        } else {
            content
                .edit_policy(
                    revision,
                    &local,
                    PolicyChange::BeginRevocation {
                        account: &cmd.target_account,
                        kind,
                    },
                )
                .await?
        };
        let next_rev = content
            .finish_revocation(fenced_rev, &local, &cmd.target_account, kind)
            .await?;
        let _ = self
            .events
            .send(AppEvent::RevisionChanged { revision: next_rev });
        if self
            .active
            .as_ref()
            .is_some_and(|s| s.account == cmd.target_account)
        {
            self.wipe_open_item(DenialReason::RevocationFenceActive);
        }
        Ok(sealed::DispatchOutput::Revoke(RevokeResultView {
            target_account: cmd.target_account,
            scope: cmd.scope,
            revision: next_rev,
        }))
    }
}
