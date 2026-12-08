// SPDX-License-Identifier: Apache-2.0
//! In-memory D-182 grant transitions. The caller supplies verified service authority and
//! verified native proof facts. Production transactions, persistence and audit are consumer work.

use std::collections::BTreeMap;

use scoplen_crypto::SecretBytes;
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use super::{
    HostedPersonalGrant, HostedPersonalGrantContext, HostedPersonalGrantStart,
    HostedPersonalReceipt, HostedRegistrationChallengeRequest, MAX_HOSTED_PERSONAL_PENDING_GRANTS,
    validate_origin,
};
use crate::account_admission::AccountRequestChallengeRequest;

/// Outcome of a service read at the trusted current state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReferenceHostedPersonalRead {
    /// The credential can still use the pending grant.
    Pending(HostedPersonalGrant),
    /// The immutable committed receipt, recoverable even after grant expiry.
    Receipt(HostedPersonalReceipt),
}

/// Reference result classes for D-182 transitions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReferenceHostedPersonalError {
    /// A bounded request or supplied identifier is invalid.
    InvalidRequest,
    /// The service generation or native grant cannot authorize the operation.
    AuthenticationRequired,
    /// A service read or cancellation cannot access the specified grant.
    NotFound,
    /// An occupied allocation, inconsistent grant retry or stale configuration prevents the change.
    Conflict,
    /// The deployment has reached its pending grant ceiling.
    Capacity,
}

use ReferenceHostedPersonalError as Error;

/// Opaque association obtained before the native runtime inserts an ordinary request challenge.
/// The caller must use the association retained for the exact freshly verified native challenge.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReferenceHostedPersonalChallenge {
    context: HostedPersonalGrantContext,
    generation: u64,
    request: AccountRequestChallengeRequest,
}

#[derive(Clone, Eq, PartialEq)]
struct Service {
    generation: u64,
    credential_digest: Option<[u8; 32]>,
}

enum Phase {
    Pending,
    Canceled,
    Registered { account_id: Uuid, registered_at: i64 },
}

struct Entry {
    grant: HostedPersonalGrant,
    generation: u64,
    digest: [u8; 32],
    phase: Phase,
}

/// Reference authority and grant state for one native deployment.
pub struct ReferenceHostedPersonalRegistration {
    deployment_origin: String,
    services: BTreeMap<String, Service>,
    grants: BTreeMap<Uuid, Entry>,
}

impl ReferenceHostedPersonalRegistration {
    /// Create empty state at the deployment's canonical HTTPS origin.
    ///
    /// # Errors
    /// Rejects a noncanonical deployment origin.
    pub fn new(deployment_origin: String) -> Result<Self, Error> {
        validate_origin(&deployment_origin, "deployment_origin")
            .map_err(|_| Error::InvalidRequest)?;
        Ok(Self { deployment_origin, services: BTreeMap::new(), grants: BTreeMap::new() })
    }

    /// Apply one registered service configuration. `None` marks a disabled generation.
    ///
    /// # Errors
    /// Rejects an invalid origin or generation, a stale update, or different same-generation data.
    pub fn configure_service(
        &mut self,
        hosting_origin: &str,
        generation: u64,
        credential_digest: Option<[u8; 32]>,
    ) -> Result<(), Error> {
        validate_origin(hosting_origin, "hosting_origin").map_err(|_| Error::InvalidRequest)?;
        if generation == 0 {
            return Err(Error::InvalidRequest);
        }
        let replacement = Service { generation, credential_digest };
        if let Some(current) = self.services.get(hosting_origin)
            && generation <= current.generation
        {
            return if current == &replacement { Ok(()) } else { Err(Error::Conflict) };
        }
        self.services.insert(hosting_origin.to_owned(), replacement);
        Ok(())
    }

    /// Issue a grant or recover the same live pending grant under verified service authority.
    ///
    /// # Errors
    /// Rejects invalid authority or issue data, a conflicting ID, allocation, digest or quota.
    pub fn issue(
        &mut self,
        hosting_origin: &str,
        generation: u64,
        start: &HostedPersonalGrantStart,
        now: i64,
    ) -> Result<HostedPersonalGrant, Error> {
        self.verify_service(hosting_origin, generation)?;
        start.validate().map_err(|_| Error::InvalidRequest)?;
        let expires_at = start.expires_at_start(now).map_err(|_| Error::InvalidRequest)?;
        let context = HostedPersonalGrantContext {
            id: start.id,
            hosting_origin: hosting_origin.to_owned(),
            deployment_origin: self.deployment_origin.clone(),
            hosting_tenant_id: start.hosting_tenant_id.clone(),
            allocation_id: start.allocation_id.clone(),
        };
        if let Some(entry) = self.grants.get(&start.id) {
            return if self.live(entry, now)
                && entry.grant.context == context
                && matching_digest(entry.digest, start.grant_digest)
            {
                Ok(entry.grant.clone())
            } else {
                Err(Error::Conflict)
            };
        }
        let mut pending = 0;
        for entry in self.grants.values() {
            let current = &entry.grant.context;
            let same_allocation = current.hosting_origin == hosting_origin
                && current.allocation_id == start.allocation_id;
            if same_allocation && matches!(entry.phase, Phase::Registered { .. }) {
                return Err(Error::Conflict);
            }
            if self.live(entry, now) {
                if same_allocation || matching_digest(entry.digest, start.grant_digest) {
                    return Err(Error::Conflict);
                }
                pending += 1;
            }
        }
        if pending >= MAX_HOSTED_PERSONAL_PENDING_GRANTS {
            return Err(Error::Capacity);
        }
        let grant = HostedPersonalGrant { context, expires_at };
        grant.to_json().map_err(|_| Error::InvalidRequest)?;
        self.grants.insert(
            start.id,
            Entry {
                grant: grant.clone(),
                generation,
                digest: start.grant_digest,
                phase: Phase::Pending,
            },
        );
        Ok(grant)
    }

    /// Read a pending grant or recover the committed receipt as the same registered service.
    ///
    /// # Errors
    /// Rejects an inactive generation or an inaccessible grant.
    pub fn read(
        &self,
        hosting_origin: &str,
        generation: u64,
        id: Uuid,
        now: i64,
    ) -> Result<ReferenceHostedPersonalRead, Error> {
        self.verify_service(hosting_origin, generation)?;
        let entry = self.scoped_entry(hosting_origin, id)?;
        match entry.phase {
            Phase::Registered { account_id, registered_at } => {
                Ok(ReferenceHostedPersonalRead::Receipt(HostedPersonalReceipt {
                    grant: entry.grant.clone(),
                    account_id,
                    registered_at,
                }))
            }
            Phase::Pending if self.live(entry, now) => {
                Ok(ReferenceHostedPersonalRead::Pending(entry.grant.clone()))
            }
            _ => Err(Error::NotFound),
        }
    }

    /// Cancel a live pending grant, retaining the original canceled attempt through expiry.
    ///
    /// # Errors
    /// Rejects invalid authority, a foreign or expired pending grant, or a committed grant.
    pub fn cancel(
        &mut self,
        hosting_origin: &str,
        generation: u64,
        id: Uuid,
        now: i64,
    ) -> Result<(), Error> {
        self.verify_service(hosting_origin, generation)?;
        let entry = self.grants.get_mut(&id).ok_or(Error::NotFound)?;
        if entry.grant.context.hosting_origin != hosting_origin {
            return Err(Error::NotFound);
        }
        if matches!(entry.phase, Phase::Registered { .. }) {
            return Err(Error::Conflict);
        }
        if entry.generation != generation || now >= entry.grant.expires_at {
            return Err(Error::NotFound);
        }
        entry.phase = Phase::Canceled;
        Ok(())
    }

    /// Verify a live exact grant and compute the association for the native challenge insertion.
    ///
    /// # Errors
    /// Rejects a malformed request or an unavailable grant/secret without disclosing its state.
    pub fn authorize_challenge(
        &self,
        request: &HostedRegistrationChallengeRequest,
        now: i64,
    ) -> Result<ReferenceHostedPersonalChallenge, Error> {
        super::valid_uuid(request.grant_id, "grant_id").map_err(|_| Error::InvalidRequest)?;
        let native = request.native_request();
        native.to_json().map_err(|_| Error::InvalidRequest)?;
        if request.grant_secret.len() != 32 {
            return Err(Error::InvalidRequest);
        }
        let entry = self.grants.get(&request.grant_id).ok_or(Error::AuthenticationRequired)?;
        let digest = Sha256::digest(request.grant_secret.as_bytes()).into();
        if !self.live(entry, now) || !matching_digest(entry.digest, digest) {
            return Err(Error::AuthenticationRequired);
        }
        Ok(ReferenceHostedPersonalChallenge {
            context: entry.grant.context.clone(),
            generation: entry.generation,
            request: native,
        })
    }

    /// Commit the hosted effect of a verified, linked native register/submit operation.
    /// A native confirmation uses the original D-128 receipt and does not call this operation.
    ///
    /// # Errors
    /// Rejects stale association, foreign original native bindings or an invalid new Account ID.
    pub fn consume(
        &mut self,
        challenge: &ReferenceHostedPersonalChallenge,
        native: &AccountRequestChallengeRequest,
        account_id: Uuid,
        now: i64,
    ) -> Result<HostedPersonalReceipt, Error> {
        let id = challenge.context.id;
        self.verify_service(&challenge.context.hosting_origin, challenge.generation)?;
        let entry = self.grants.get_mut(&id).ok_or(Error::AuthenticationRequired)?;
        if !matches!(entry.phase, Phase::Pending)
            || entry.grant.context != challenge.context
            || entry.generation != challenge.generation
            || &challenge.request != native
            || now >= entry.grant.expires_at
        {
            return Err(Error::AuthenticationRequired);
        }
        let receipt =
            HostedPersonalReceipt { grant: entry.grant.clone(), account_id, registered_at: now };
        receipt.to_json().map_err(|_| Error::InvalidRequest)?;
        entry.phase = Phase::Registered { account_id, registered_at: now };
        Ok(receipt)
    }

    /// Retire at most `limit` expired attempts, preserving immutable committed receipts.
    pub fn retire_expired(&mut self, now: i64, limit: usize) -> usize {
        let expired: Vec<_> = self
            .grants
            .iter()
            .filter(|(_, entry)| {
                !matches!(entry.phase, Phase::Registered { .. }) && now >= entry.grant.expires_at
            })
            .map(|(id, _)| *id)
            .take(limit)
            .collect();
        for id in &expired {
            self.grants.remove(id);
        }
        expired.len()
    }

    fn verify_service(&self, origin: &str, generation: u64) -> Result<(), Error> {
        if self.services.get(origin).is_some_and(|service| {
            service.generation == generation && service.credential_digest.is_some()
        }) {
            Ok(())
        } else {
            Err(Error::AuthenticationRequired)
        }
    }

    fn scoped_entry(&self, origin: &str, id: Uuid) -> Result<&Entry, Error> {
        self.grants
            .get(&id)
            .filter(|entry| entry.grant.context.hosting_origin == origin)
            .ok_or(Error::NotFound)
    }

    fn live(&self, entry: &Entry, now: i64) -> bool {
        matches!(entry.phase, Phase::Pending)
            && now < entry.grant.expires_at
            && self.verify_service(&entry.grant.context.hosting_origin, entry.generation).is_ok()
    }
}

fn matching_digest(left: [u8; 32], right: [u8; 32]) -> bool {
    SecretBytes::new(left) == SecretBytes::new(right)
}
