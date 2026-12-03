use std::collections::BTreeSet;

use data_encoding::{BASE64, HEXLOWER};
use keytog_atproto::beta_access_store::content::{ContentError, LocalDevice, ProtectedContent};
use keytog_core::beta_access::{Permission, Zone};
use keytog_core::beta_item::{ItemAudience, ItemContext, ProtectedItem};
use keytog_core::container::{MAX_PLAINTEXT_LEN, ObjectId};
use keytog_core::town::vault_id_from_string;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{
    AuthorizedCommand, CommandAuth, FreshnessPolicy, PreviewBinding, RedactedBytes, deny_for_zone,
    sealed,
};
use crate::{
    AppError, AppEvent, AppSession, DenialReason, PUBLIC_TOWN_ENTRIES, StorageLocationView,
    audience_label, item_zone, zone_name,
};

const PUBLIC_TOWN_WARNING: &str =
    "Public Town items are readable anonymously by anyone, including former members and the PDS.";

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

    pub(super) async fn run_publish(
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
