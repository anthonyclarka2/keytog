//! Beta permission policy for a single vault.
//!
//! The authority supplies authenticated account and device identifiers. This
//! module makes policy decisions only. Its callers own credential verification,
//! key issuance and durable, revision-guarded publication.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// An audience controlled by the vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Zone {
    /// The anonymously readable Town feed.
    PublicTown,
    /// Town items available to admitted readers.
    RestrictedTown,
    /// Castle items, also subject to item-specific audiences.
    Castle,
    /// The private owner zone.
    Keep,
}

/// Issued zone access. Castle admission explicitly includes Town admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub enum Admission {
    /// Restricted Town access.
    Town,
    /// Restricted Town and Castle access.
    Castle,
}

/// A zone-level action. A narrow item grant imposes a further read check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permission {
    /// Read an item or list visible items.
    Read(Zone),
    /// Write a new item.
    Write(Zone),
    /// Approve a device or issue a Town or Castle admission.
    Admit,
    /// Change privileged roles and manage protected access.
    Administer,
}

/// A rejected policy transition.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum AccessError {
    /// The actor lacks the required active permission.
    #[error("permission denied")]
    Denied,
    /// The recipient has no approved device.
    #[error("recipient has no approved device")]
    UnverifiedAccount,
    /// The request would reuse a device identifier bound to another account.
    #[error("device is already bound to another account")]
    DeviceConflict,
    /// The account already has full principal authority.
    #[error("the account is already a principal")]
    AlreadyPrincipal,
    /// The requested change conflicts with a pending revocation.
    #[error("an access revocation is pending")]
    RevocationPending,
    /// The vault needs an active successor before revoking a full principal.
    #[error("revoking the principal requires an active successor")]
    SuccessorRequired,
    /// No current revocation matches the requested completion.
    #[error("the revocation is no longer pending")]
    StaleRevocation,
}

/// The access that a full principal is withdrawing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub enum Revocation {
    /// Withdraw Castle access and retain Town if the account had Castle.
    Castle,
    /// Withdraw all authority and protected access for an account.
    Account,
}

/// The policy fence that must be committed before replacing ciphertext.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PendingRevocation {
    account: String,
    kind: Revocation,
    town: bool,
    castle: bool,
    keep: bool,
}

impl PendingRevocation {
    /// Returns the account subject to the pending loss of access.
    #[must_use]
    pub fn account(&self) -> &str {
        &self.account
    }

    /// Returns the scope of the pending revocation.
    #[must_use]
    pub const fn kind(&self) -> Revocation {
        self.kind
    }

    /// Tests whether an ordinary operation in a zone must wait.
    #[must_use]
    pub fn fences(&self, zone: Zone) -> bool {
        match zone {
            Zone::PublicTown => false,
            Zone::RestrictedTown => self.town,
            Zone::Castle => self.castle,
            Zone::Keep => self.keep,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Account {
    devices: BTreeSet<String>,
    admission: Option<Admission>,
    delegate: bool,
    publisher: bool,
    principal: bool,
}

/// Approval, issued permissions and a pending revocation for one beta vault.
///
/// This is a policy value, not a credential. Publish transitions only under the
/// authority's expected durable revision. Never use a restored copy to prove
/// whether an account or device is current.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AccessState {
    accounts: BTreeMap<String, Account>,
    pending: Option<PendingRevocation>,
    #[serde(default)]
    recovery_principal: Option<String>,
}

impl AccessState {
    /// Creates policy for a new vault after verifying the initial owner device.
    #[must_use]
    pub fn new(owner: &str, device: &str) -> Self {
        let account = Account {
            devices: BTreeSet::from([device.to_owned()]),
            admission: Some(Admission::Castle),
            principal: true,
            ..Account::default()
        };
        Self {
            accounts: BTreeMap::from([(owner.to_owned(), account)]),
            pending: None,
            recovery_principal: None,
        }
    }

    /// Lists recorded account and device bindings for authority-side policy checks.
    ///
    /// An entry in this inventory does not grant access. Check the requested
    /// operation against the current policy before using the binding.
    pub fn device_bindings(&self) -> impl Iterator<Item = (&str, &str)> {
        self.accounts.iter().flat_map(|(account, entry)| {
            entry
                .devices
                .iter()
                .map(|device| (account.as_str(), device.as_str()))
        })
    }

    /// Checks whether a device binding is currently approved for an account.
    #[must_use]
    pub fn has_approved_device(&self, account: &str, device: &str) -> bool {
        self.account_for_device(account, device).is_some()
    }

    fn account_for_device(&self, account: &str, device: &str) -> Option<&Account> {
        if self.pending.as_ref().is_some_and(|pending| {
            pending.account == account && pending.kind == Revocation::Account
        }) {
            return None;
        }
        self.accounts
            .get(account)
            .filter(|entry| entry.devices.contains(device))
    }

    /// Evaluates zone or administrative access for the authenticated device.
    ///
    /// Public Town reading is available independently of these identifiers.
    /// Protected item access additionally requires a current group or item grant.
    #[must_use]
    pub fn allows(&self, account: &str, device: &str, permission: Permission) -> bool {
        if permission == Permission::Read(Zone::PublicTown) {
            return true;
        }
        if let Some(pending) = &self.pending
            && let Permission::Read(zone) | Permission::Write(zone) = permission
            && pending.fences(zone)
        {
            return false;
        }
        self.allows_ignoring_fence(account, device, permission)
    }

    /// Returns whether `device` for `account` holds `permission`, ignoring any
    /// active revocation fence. Callers must still enforce revocation fences
    /// separately after authorization.
    #[must_use]
    pub fn allows_ignoring_fence(
        &self,
        account: &str,
        device: &str,
        permission: Permission,
    ) -> bool {
        if permission == Permission::Read(Zone::PublicTown) {
            return true;
        }
        let Some(entry) = self.account_for_device(account, device) else {
            return false;
        };
        let town = entry.admission.is_some();
        let castle = entry.admission == Some(Admission::Castle);
        match permission {
            Permission::Read(Zone::PublicTown) => true,
            Permission::Read(Zone::RestrictedTown) => town,
            Permission::Read(Zone::Castle) | Permission::Write(Zone::Castle) => castle,
            Permission::Read(Zone::Keep) | Permission::Write(Zone::Keep) => {
                castle && entry.principal
            }
            Permission::Write(Zone::PublicTown) => entry.publisher,
            Permission::Write(Zone::RestrictedTown) => town && entry.publisher,
            Permission::Admit => entry.delegate || entry.principal,
            Permission::Administer => entry.principal,
        }
    }

    /// Checks an item-specific audience after the zone and device checks.
    ///
    /// Full principals can read narrow Castle items to manage revocation.
    #[must_use]
    pub fn allows_castle_item(
        &self,
        account: &str,
        device: &str,
        recipients: &BTreeSet<String>,
    ) -> bool {
        self.allows(account, device, Permission::Read(Zone::Castle))
            && (recipients.contains(account)
                || self.allows(account, device, Permission::Administer))
    }

    /// Checks an item-specific audience ignoring any active revocation fence.
    #[must_use]
    pub fn allows_castle_item_ignoring_fence(
        &self,
        account: &str,
        device: &str,
        recipients: &BTreeSet<String>,
    ) -> bool {
        self.allows_ignoring_fence(account, device, Permission::Read(Zone::Castle))
            && (recipients.contains(account)
                || self.allows_ignoring_fence(account, device, Permission::Administer))
    }

    /// Records approval after the authority verifies the recipient and device.
    ///
    /// # Errors
    ///
    /// Rejects unauthorized actors, pending revocations and cross-account
    /// device reuse. Only a full principal can approve another device for a
    /// privileged account.
    pub fn approve_device(
        &mut self,
        actor: &str,
        device: &str,
        recipient: &str,
        recipient_device: &str,
    ) -> Result<(), AccessError> {
        self.require_change(actor, device, Permission::Admit)?;
        if self.recovery_principal.as_deref() == Some(recipient) {
            return Err(AccessError::Denied);
        }
        let recipient_is_privileged = self
            .accounts
            .get(recipient)
            .is_some_and(|entry| entry.principal || entry.delegate || entry.publisher);
        if recipient_is_privileged && !self.allows(actor, device, Permission::Administer) {
            return Err(AccessError::Denied);
        }
        if self
            .accounts
            .iter()
            .any(|(did, account)| did != recipient && account.devices.contains(recipient_device))
        {
            return Err(AccessError::DeviceConflict);
        }
        self.accounts
            .entry(recipient.to_owned())
            .or_default()
            .devices
            .insert(recipient_device.to_owned());
        Ok(())
    }

    /// Issues or extends zone admission after proof of the approved device.
    ///
    /// # Errors
    ///
    /// Rejects unauthorized actors, unapproved recipients and changes during a
    /// revocation.
    pub fn issue_admission(
        &mut self,
        actor: &str,
        device: &str,
        recipient: &str,
        admission: Admission,
    ) -> Result<(), AccessError> {
        self.require_change(actor, device, Permission::Admit)?;
        let entry = self.approved_account(recipient)?;
        if entry.admission != Some(Admission::Castle) {
            entry.admission = Some(admission);
        }
        Ok(())
    }

    /// Gives an approved account the combined verification and issuance role.
    ///
    /// # Errors
    ///
    /// Rejects non-principals, unapproved recipients and pending revocations.
    pub fn appoint_delegate(
        &mut self,
        actor: &str,
        device: &str,
        recipient: &str,
    ) -> Result<(), AccessError> {
        self.require_change(actor, device, Permission::Administer)?;
        self.approved_account(recipient)?.delegate = true;
        Ok(())
    }

    /// Records a verified public Town publisher delegation in the vault policy.
    ///
    /// # Errors
    ///
    /// Rejects non-principals, unapproved recipients and pending revocations.
    pub fn appoint_publisher(
        &mut self,
        actor: &str,
        device: &str,
        recipient: &str,
    ) -> Result<(), AccessError> {
        self.require_change(actor, device, Permission::Administer)?;
        self.approved_account(recipient)?.publisher = true;
        Ok(())
    }

    /// Adds a successor after verifying their already-approved device.
    ///
    /// # Errors
    ///
    /// Rejects non-principals, unapproved successors, duplicate appointments
    /// and pending revocations.
    pub fn appoint_successor(
        &mut self,
        actor: &str,
        device: &str,
        recipient: &str,
    ) -> Result<(), AccessError> {
        self.require_change(actor, device, Permission::Administer)?;
        let entry = self.approved_account(recipient)?;
        if entry.principal {
            return Err(AccessError::AlreadyPrincipal);
        }
        entry.admission = Some(Admission::Castle);
        entry.principal = true;
        Ok(())
    }

    /// Prepares the policy for atomic activation of a new recovery principal.
    ///
    /// The replacement identifier names a capability and its signing key,
    /// not an AT Protocol account. Commit this with the new recovery generation
    /// and protected inventory.
    ///
    /// # Errors
    ///
    /// Rejects an unauthorized actor, a stale generation, or a busy policy.
    pub fn replace_recovery_principal(
        &mut self,
        actor: &str,
        device: &str,
        previous: Option<&str>,
        replacement: &str,
    ) -> Result<(), AccessError> {
        self.require_change(actor, device, Permission::Administer)?;
        if self.recovery_principal.as_deref() != previous
            || !replacement.starts_with("did:key:")
            || self.accounts.contains_key(replacement)
        {
            return Err(AccessError::Denied);
        }
        if let Some(previous) = previous {
            self.accounts.remove(previous);
        }
        self.accounts.insert(
            replacement.to_owned(),
            Account {
                devices: BTreeSet::from([replacement.to_owned()]),
                admission: Some(Admission::Castle),
                principal: true,
                ..Account::default()
            },
        );
        self.recovery_principal = Some(replacement.to_owned());
        Ok(())
    }

    /// Starts a fence for an account or its Castle permission.
    ///
    /// # Errors
    ///
    /// Rejects non-principals, an absent target, concurrent changes and a
    /// principal removal without a surviving full principal.
    pub fn begin_revocation(
        &mut self,
        actor: &str,
        device: &str,
        account: &str,
        kind: Revocation,
    ) -> Result<(), AccessError> {
        self.require_change(actor, device, Permission::Administer)?;
        if self.recovery_principal.as_deref() == Some(account) {
            return Err(AccessError::Denied);
        }
        let entry = self
            .accounts
            .get(account)
            .ok_or(AccessError::UnverifiedAccount)?;
        if entry.principal
            && (kind == Revocation::Castle
                || actor == account
                || !self.accounts.iter().any(|(did, candidate)| {
                    did != account
                        && self.recovery_principal.as_ref() != Some(did)
                        && candidate.principal
                        && !candidate.devices.is_empty()
                }))
        {
            return Err(AccessError::SuccessorRequired);
        }
        self.pending = Some(PendingRevocation {
            account: account.to_owned(),
            kind,
            town: kind == Revocation::Account && entry.admission.is_some(),
            castle: entry.admission == Some(Admission::Castle),
            keep: entry.principal,
        });
        Ok(())
    }

    /// Returns the current policy fence, if any.
    #[must_use]
    pub fn pending_revocation(&self) -> Option<&PendingRevocation> {
        self.pending.as_ref()
    }

    /// Produces the policy for the atomically published ciphertext cutover.
    ///
    /// The authority must verify the rekeyed inventory and publish it together
    /// with the returned policy. Keep the old policy, with its fence, until then.
    ///
    /// # Errors
    ///
    /// Rejects non-principals and a target that differs from the pending fence.
    pub fn after_revocation(
        &self,
        actor: &str,
        device: &str,
        account: &str,
        kind: Revocation,
    ) -> Result<Self, AccessError> {
        if !self.allows(actor, device, Permission::Administer) {
            return Err(AccessError::Denied);
        }
        let pending = self.pending.as_ref().ok_or(AccessError::StaleRevocation)?;
        if pending.account != account || pending.kind != kind {
            return Err(AccessError::StaleRevocation);
        }
        let mut next = self.clone();
        match kind {
            Revocation::Account => {
                next.accounts.remove(account);
            }
            Revocation::Castle => {
                let entry = next.approved_account(account)?;
                if entry.admission == Some(Admission::Castle) {
                    entry.admission = Some(Admission::Town);
                }
            }
        }
        next.pending = None;
        Ok(next)
    }

    fn require_change(
        &self,
        actor: &str,
        device: &str,
        permission: Permission,
    ) -> Result<(), AccessError> {
        if !self.allows(actor, device, permission) {
            return Err(AccessError::Denied);
        }
        if self.pending.is_some() {
            return Err(AccessError::RevocationPending);
        }
        Ok(())
    }

    fn approved_account(&mut self, account: &str) -> Result<&mut Account, AccessError> {
        self.accounts
            .get_mut(account)
            .filter(|entry| !entry.devices.is_empty())
            .ok_or(AccessError::UnverifiedAccount)
    }
}
