// SPDX-License-Identifier: Apache-2.0
//! D-181 single-attempt transition reference. Real authentication, current-authority lookup,
//! durable state, admission and transaction-coupled audit are consumer checks.

use uuid::Uuid;

use super::{
    HostedTeamBindingAttempt, HostedTeamBindingContext, HostedTeamBindingReceipt,
    HostedTeamBindingStart, HostedTeamBindingStatus,
};
use crate::audit::format_audit_timestamp;

const MAX_PASSWORD_AGE_MILLIS: i64 = 300_000;

/// Current native Owner identity after resolving the selected Organization, family and policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReferenceHostedTeamOwner {
    /// Organization selected by the native Owner.
    pub organization_id: Uuid,
    /// Current native Owner Membership.
    pub membership_id: Uuid,
    /// Current native Account of the original confirmer.
    pub account_id: Uuid,
    /// Current browser family of the original confirmer.
    pub family_id: Uuid,
    /// Original native password credential generation bound to that family.
    pub credential_generation: u64,
    /// Original native browser proof-key thumbprint bound to that family.
    pub dpop_key_thumbprint: [u8; 32],
    /// Original verified native password authentication, in Unix milliseconds.
    pub password_verified_at: i64,
}

/// Result before approval or the original committed receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReferenceHostedTeamRedemption {
    /// No Owner has approved this attempt yet.
    Pending,
    /// The exact native association, with no newer attempt or authority substituted.
    Receipt(HostedTeamBindingReceipt),
}

/// Single attempt under one authenticated hosted allocation.
#[derive(Debug)]
pub struct ReferenceHostedTeamBinding {
    attempt: HostedTeamBindingAttempt,
    expires_at: i64,
    generation: u64,
    owner: Option<ReferenceHostedTeamOwner>,
    receipt: Option<HostedTeamBindingReceipt>,
}

impl ReferenceHostedTeamBinding {
    /// Create a new attempt at an admitted credential generation and time.
    #[must_use]
    pub fn start(context: HostedTeamBindingContext, generation: u64, now: i64) -> Option<Self> {
        let expires_at = HostedTeamBindingStart {
            id: context.id,
            hosting_tenant_id: context.hosting_tenant_id.clone(),
        }
        .expires_at_start(now)
        .ok()?;
        let attempt = HostedTeamBindingAttempt {
            context,
            status: HostedTeamBindingStatus::Pending,
            expires_at: format_audit_timestamp(expires_at).ok()?,
        };
        attempt.to_json().ok()?;
        Some(Self { attempt, expires_at, generation, owner: None, receipt: None })
    }

    /// Recover the same start response while credential generation and context still match.
    #[must_use]
    pub fn repeat_start(
        &self,
        context: &HostedTeamBindingContext,
        generation: u64,
        now: i64,
    ) -> Option<&HostedTeamBindingAttempt> {
        self.service_current(context, generation, now).then_some(&self.attempt)
    }

    /// Read pending review or the approving family's original attempt. A disabled hosted
    /// credential has no current generation.
    #[must_use]
    pub fn review(
        &self,
        current_owner: Option<ReferenceHostedTeamOwner>,
        current_generation: Option<u64>,
        now: i64,
    ) -> Option<&HostedTeamBindingAttempt> {
        let owner = current_owner?;
        (current_generation == Some(self.generation)
            && now < self.expires_at
            && self.owner.is_none_or(|original| original == owner))
        .then_some(&self.attempt)
    }

    /// Commit native confirmation once under the current matching family and recent password.
    pub fn approve(
        &mut self,
        current_owner: Option<ReferenceHostedTeamOwner>,
        current_generation: Option<u64>,
        now: i64,
    ) -> Option<&HostedTeamBindingAttempt> {
        let owner = current_owner?;
        self.review(Some(owner), current_generation, now)?;
        if self.owner.is_none() {
            if !(0..=MAX_PASSWORD_AGE_MILLIS)
                .contains(&now.saturating_sub(owner.password_verified_at))
            {
                return None;
            }
            self.owner = Some(owner);
            self.attempt.status = HostedTeamBindingStatus::Approved;
        }
        Some(&self.attempt)
    }

    /// Revalidate the original approving identity and return its first committed receipt.
    pub fn redeem(
        &mut self,
        context: &HostedTeamBindingContext,
        generation: u64,
        current_owner: Option<ReferenceHostedTeamOwner>,
        now: i64,
    ) -> Option<ReferenceHostedTeamRedemption> {
        if !self.service_current(context, generation, now) {
            return None;
        }
        let Some(owner) = self.owner else {
            return Some(ReferenceHostedTeamRedemption::Pending);
        };
        if current_owner != Some(owner) {
            return None;
        }
        if let Some(receipt) = &self.receipt {
            return Some(ReferenceHostedTeamRedemption::Receipt(receipt.clone()));
        }
        let receipt = HostedTeamBindingReceipt {
            context: self.attempt.context.clone(),
            organization_id: owner.organization_id,
            redeemed_at: format_audit_timestamp(now).ok()?,
        };
        receipt.to_json().ok()?;
        self.receipt = Some(receipt.clone());
        self.attempt.status = HostedTeamBindingStatus::Redeemed;
        Some(ReferenceHostedTeamRedemption::Receipt(receipt))
    }

    fn service_current(
        &self,
        context: &HostedTeamBindingContext,
        generation: u64,
        now: i64,
    ) -> bool {
        &self.attempt.context == context && self.generation == generation && now < self.expires_at
    }
}
