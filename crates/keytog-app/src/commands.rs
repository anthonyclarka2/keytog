//! Compile-time authorized mutation commands, audience previews, and
//! ceremony view models for `keytog-app`.
//!
//! Every mutating command implements [`AuthorizedCommand`], whose sealed trait
//! bound requires an explicit [`CommandAuth`] permission and
//! [`FreshnessPolicy`] at compile time.

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::ops::Deref;
use std::pin::Pin;

use data_encoding::{BASE64, HEXLOWER};
use keytog_atproto::beta_access_store::content::{ContentError, LocalDevice, ProtectedContent};
use keytog_atproto::beta_access_store::{AccessStoreError, PolicyChange};
use keytog_core::beta_access::{Permission, Revocation, Zone};
use keytog_core::beta_item::{ItemAudience, ItemContext, ProtectedItem};
use keytog_core::container::{MAX_PLAINTEXT_LEN, ObjectId};
use keytog_core::shamir::{SHARE_ENCODED_LEN, Share};
use keytog_core::town::vault_id_from_string;
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroizing;

use crate::{
    AppError, AppEvent, AppSession, DenialReason, PUBLIC_TOWN_ENTRIES, StorageLocationView,
    ZoneAccessLevel, audience_label, item_zone, zone_level_for, zone_name,
};

const REVOCATION_D3_HEADLINE: &str = "Stops future access — does not erase historical copies";
const PUBLIC_TOWN_WARNING: &str =
    "Public Town items are readable anonymously by anyone, including former members and the PDS.";
const CLEAN_DEVICE_RECOVERY_WARNING: &str =
    "Recovering on a compromised device exposes the reconstructed root seed.";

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

/// Target audience for publishing a new item.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum PublishAudience {
    /// Anonymously readable Public Town entry.
    PublicTown,
    /// Restricted Town item readable by Town-admitted accounts.
    RestrictedTown,
    /// Castle item readable by all Castle-admitted accounts.
    Castle,
    /// Narrow Castle grant restricted to specific Castle-admitted account DIDs.
    CastleAccounts {
        /// Account DIDs included in the narrow grant.
        accounts: Vec<String>,
    },
    /// Private Keep item readable only by active principals.
    Keep,
}

impl PublishAudience {
    /// Returns the target [`Zone`] for this audience.
    #[must_use]
    pub const fn zone(&self) -> Zone {
        match self {
            Self::PublicTown => Zone::PublicTown,
            Self::RestrictedTown => Zone::RestrictedTown,
            Self::Castle | Self::CastleAccounts { .. } => Zone::Castle,
            Self::Keep => Zone::Keep,
        }
    }

    fn to_item_audience(&self) -> Option<ItemAudience> {
        match self {
            Self::PublicTown => None,
            Self::RestrictedTown => Some(ItemAudience::RestrictedTown),
            Self::Castle => Some(ItemAudience::Castle),
            Self::CastleAccounts { accounts } => {
                let mut sorted = accounts.clone();
                sorted.sort_unstable();
                sorted.dedup();
                Some(ItemAudience::CastleAccounts(sorted))
            }
            Self::Keep => Some(ItemAudience::Keep),
        }
    }
}

/// Pre-commit audience and storage preview for publishing an item.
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

/// Preview of the exact audience and storage boundary before publishing (`USER-MISTAKES.md`).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishPreviewView {
    /// Vault ID (`USER-MISTAKES.md` B5 context check).
    pub vault_id: String,
    /// Repository DID.
    pub repository_did: String,
    /// Target zone name.
    pub zone: String,
    /// Human-readable audience label.
    pub audience_label: String,
    /// Actual storage location.
    pub storage_location: StorageLocationView,
    /// Authorized recipient account DIDs (`None` for anonymous Public Town).
    pub recipients: Option<Vec<String>>,
    /// Whether this item is stored as public plaintext (`USER-MISTAKES.md` I13).
    pub is_public_plaintext: bool,
    /// Context-specific warnings from `USER-MISTAKES.md`.
    pub warnings: Vec<String>,
    /// Revision-bound session context to echo back in [`PublishItemCommand`].
    pub binding: PreviewBinding,
}

/// Result of publishing an item.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishResultView {
    /// Newly created object ID (hex) or Public Town CID.
    pub object_id: String,
    /// Target zone name.
    pub zone: String,
    /// Resulting authority or Town sequence revision.
    pub revision: u64,
    /// Human-readable audience label.
    pub audience_label: String,
}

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

/// Mutating command: publish a Town, Castle, or Keep item after reviewing preview.
#[derive(Clone, Debug)]
pub struct PublishItemCommand {
    /// Target audience.
    pub audience: PublishAudience,
    /// Plaintext bytes wrapped in zeroizing, redacted memory.
    pub plaintext: RedactedBytes,
    /// Explicit acknowledgement that the user reviewed the audience preview.
    pub acknowledged_preview: bool,
    /// Revision-bound session context captured from [`AppSession::preview_publish`].
    pub expected_binding: PreviewBinding,
}

impl sealed::SealedCommand for PublishItemCommand {
    type Output = PublishResultView;
    fn into_dispatch(self) -> sealed::DispatchCommand {
        sealed::DispatchCommand::Publish(self)
    }

    fn from_dispatch(out: sealed::DispatchOutput) -> Result<Self::Output, AppError> {
        match out {
            sealed::DispatchOutput::Publish(v) => Ok(v),
            _ => Err(AppError::Precondition("unexpected dispatch output")),
        }
    }
}
impl AuthorizedCommand for PublishItemCommand {
    const FRESHNESS: FreshnessPolicy = FreshnessPolicy::RequireLiveAuthorityUnfenced;

    fn required_auth(&self) -> CommandAuth {
        CommandAuth::Permission(Permission::Write(self.audience.zone()))
    }

    fn target_zone(&self) -> Option<Zone> {
        Some(self.audience.zone())
    }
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
    /// Previews audience, storage location, recipients, and warnings before
    /// publishing an item (`USER-MISTAKES.md` B5, I13).
    ///
    /// # Errors
    ///
    /// Returns [`AppError::Denied`] if authority is unreachable or the active
    /// session lacks write permission for the target zone.
    pub async fn preview_publish(
        &self,
        audience: &PublishAudience,
    ) -> Result<PublishPreviewView, AppError> {
        let target = audience.zone();
        let Some(authority) = &self.authority else {
            return Err(AppError::Denied(DenialReason::AuthorityUnreachable));
        };
        let snapshot = authority.current().await?;
        let active = self
            .active
            .as_ref()
            .ok_or(AppError::Denied(DenialReason::UnverifiedAccount))?;
        let device_id = active.signer.did_key();
        if !snapshot
            .policy()
            .allows(&active.account, &device_id, Permission::Write(target))
        {
            return Err(AppError::Denied(deny_for_zone(
                snapshot.policy(),
                &active.account,
                &device_id,
                target,
            )));
        }
        let mut warnings = vec![format!(
            "Vault {} ({}) — verify context before writing.",
            self.vault_id, self.repository_did
        )];
        let binding = PreviewBinding {
            vault_id: self.vault_id.clone(),
            acting_account: active.account.clone(),
            acting_device: device_id,
            authority_revision: snapshot.revision(),
        };
        if let Some(item_audience) = audience.to_item_audience() {
            let recipients = compute_recipients(snapshot.policy(), &item_audience);
            if matches!(audience, PublishAudience::Castle) {
                warnings.push(
                    "Broad Castle share: all verified Castle members will receive this item."
                        .to_owned(),
                );
            }
            Ok(PublishPreviewView {
                vault_id: self.vault_id.clone(),
                repository_did: self.repository_did.clone(),
                zone: zone_name(target).to_owned(),
                audience_label: audience_label(&item_audience),
                storage_location: self.storage_location.clone(),
                recipients: Some(recipients),
                is_public_plaintext: false,
                warnings,
                binding,
            })
        } else {
            warnings.push(PUBLIC_TOWN_WARNING.to_owned());
            Ok(PublishPreviewView {
                vault_id: self.vault_id.clone(),
                repository_did: self.repository_did.clone(),
                zone: zone_name(Zone::PublicTown).to_owned(),
                audience_label: "Public (anyone)".to_owned(),
                storage_location: self.storage_location.clone(),
                recipients: None,
                is_public_plaintext: true,
                warnings,
                binding,
            })
        }
    }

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

    /// Reads metadata-only status for the 3-of-5 recovery and 5-confirmation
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

    async fn run_publish(
        &mut self,
        revision: u64,
        snapshot: &keytog_atproto::beta_access_store::AccessSnapshot,
        cmd: PublishItemCommand,
    ) -> Result<sealed::DispatchOutput, AppError> {
        if !cmd.acknowledged_preview {
            return Err(AppError::Precondition(
                "review and acknowledge the audience preview before publishing",
            ));
        }
        if cmd.plaintext.as_slice().len() > MAX_PLAINTEXT_LEN as usize {
            return Err(AppError::Precondition(
                "plaintext exceeds maximum item size",
            ));
        }
        if matches!(cmd.audience, PublishAudience::PublicTown) {
            let Some(town) = &self.public_town_replica else {
                return Err(AppError::Precondition(
                    "public Town replica is not configured",
                ));
            };
            let page = town.list_records(PUBLIC_TOWN_ENTRIES, None, 100).await?;
            let max_seq = page
                .records
                .iter()
                .filter_map(|r| r.value.get("seq").and_then(serde_json::Value::as_u64))
                .max()
                .unwrap_or(0);
            let next_seq = max_seq.saturating_add(1);
            let rkey = format!("{next_seq:012}");
            let body = match std::str::from_utf8(cmd.plaintext.as_slice()) {
                Ok(text) => serde_json::Value::String(text.to_owned()),
                Err(_) => serde_json::Value::String(BASE64.encode(cmd.plaintext.as_slice())),
            };
            let record = json!({
                "$type": PUBLIC_TOWN_ENTRIES,
                "seq": next_seq,
                "body": body,
            });
            let created = town
                .create_record(PUBLIC_TOWN_ENTRIES, &rkey, &record)
                .await?;
            let _ = self
                .events
                .send(AppEvent::RevisionChanged { revision: next_seq });
            return Ok(sealed::DispatchOutput::Publish(PublishResultView {
                object_id: created.cid,
                zone: zone_name(Zone::PublicTown).to_owned(),
                revision: next_seq,
                audience_label: "Public (anyone)".to_owned(),
            }));
        }

        let Some(item_audience) = cmd.audience.to_item_audience() else {
            return Err(AppError::Precondition("missing protected audience"));
        };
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
        let vault = vault_id_from_string(&self.vault_id)
            .map_err(|_| AppError::Precondition("invalid beta vault ID"))?;
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).map_err(|_| AppError::Precondition("entropy unavailable"))?;
        let obj_id = ObjectId::new(id);
        let ctx = ItemContext::new(vault, obj_id, 1, item_audience.clone())
            .map_err(|err| AppError::Content(ContentError::Crypto(err)))?;
        let recipients = snapshot.protected_device_recipients(&item_audience)?;
        let (manifest, sealed) =
            ProtectedItem::seal(&ctx, cmd.plaintext.as_slice(), local.signer, &recipients)
                .map_err(|err| AppError::Content(ContentError::Crypto(err)))?;
        let content = ProtectedContent::new(authority, self.protected_replica.as_ref())?;
        let next_rev = content
            .publish(revision, &local, &manifest, sealed.chunks())
            .await?;
        let _ = self
            .events
            .send(AppEvent::RevisionChanged { revision: next_rev });
        Ok(sealed::DispatchOutput::Publish(PublishResultView {
            object_id: HEXLOWER.encode(obj_id.as_bytes()),
            zone: zone_name(cmd.audience.zone()).to_owned(),
            revision: next_rev,
            audience_label: audience_label(&item_audience),
        }))
    }

    async fn run_revoke(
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

    async fn run_issue_recovery(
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

    async fn run_confirm_recovery(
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

    async fn run_drill_recovery(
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

    async fn run_activate_recovery(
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

    async fn run_cancel_recovery(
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

    async fn run_recover_quorum(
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

    fn require_principal(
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

fn compute_recipients(
    policy: &keytog_core::beta_access::AccessState,
    audience: &ItemAudience,
) -> Vec<String> {
    let target = item_zone(audience);
    let narrow: Option<BTreeSet<String>> = match audience {
        ItemAudience::CastleAccounts(accounts) => Some(accounts.iter().cloned().collect()),
        _ => None,
    };
    let mut readers = BTreeSet::new();
    for (acct, dev) in policy.device_bindings() {
        let allowed = match &narrow {
            Some(accounts) => policy.allows_castle_item(acct, dev, accounts),
            None => policy.allows(acct, dev, Permission::Read(target)),
        };
        if allowed {
            readers.insert(acct.to_owned());
        }
    }
    readers.into_iter().collect()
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
