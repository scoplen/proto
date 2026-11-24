// SPDX-License-Identifier: Apache-2.0
//! In-memory reference transitions for the original family's linked Device ceremony.

use std::collections::BTreeMap;

use uuid::Uuid;

use super::{LinkMembership, proof_expiry};

/// Authenticated, current bindings supplied by the reference harness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    /// Organization and its current Membership.
    pub membership: LinkMembership,
    /// Current Account owning the Device and Membership.
    pub account: Uuid,
    /// Original live native browser family.
    pub family: Uuid,
    /// Selected eligible Device.
    pub device: Uuid,
    /// Current confirmed link.
    pub link: Uuid,
    /// Current link generation.
    pub generation: u64,
    /// Current active issuer revision under admitted trust.
    pub revision: Uuid,
}

impl Binding {
    fn device_key(self) -> (Uuid, Uuid, Uuid) {
        (self.membership.organization_id, self.membership.membership_id, self.device)
    }

    fn same_proof_context(self, current: Self) -> bool {
        self.device_key() == current.device_key()
            && self.account == current.account
            && self.link == current.link
            && self.generation == current.generation
            && self.revision == current.revision
    }
}

/// Public attempt outcomes and the private single-claim state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// Awaiting callback.
    Pending,
    /// Callback claimed. Observe as pending on the wire.
    Claimed,
    /// Verified result with its original exclusive expiration.
    Verified(i64),
    /// Terminal failed result.
    Failed,
}

/// Reference operation error with no protected state disclosed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReferenceError {
    /// Missing, expired or superseded context, or an invalid callback binding.
    NotFound,
    /// Current native password proof is too old, or another live attempt occupies the slot.
    Conflict,
    /// The audit transaction could not commit.
    AuditUnavailable,
}

#[derive(Clone, Copy)]
struct Attempt {
    binding: Binding,
    expires_at: i64,
    phase: Phase,
}

/// Reference attempt slots and Device proofs for reviewed contexts.
#[derive(Default)]
pub struct DeviceProofPeer {
    attempts: BTreeMap<Uuid, Attempt>,
    proofs: BTreeMap<(Uuid, Uuid, Uuid), (Binding, i64, i64)>,
}

impl DeviceProofPeer {
    /// Begin an eligible family's explicit sign-in and commit its audit.
    ///
    /// # Errors
    /// Rejects stale password proof, an occupied slot or unavailable audit.
    pub fn start(
        &mut self,
        binding: Binding,
        id: Uuid,
        password_at: i64,
        now: i64,
        audit: bool,
    ) -> Result<(), ReferenceError> {
        let deadline = password_at
            .checked_add(300)
            .filter(|deadline| password_at <= now && now < *deadline)
            .ok_or(ReferenceError::Conflict)?;
        if self.attempts.contains_key(&id)
            || self.attempts.values().any(|attempt| {
                attempt.binding.family == binding.family
                    && attempt.expires_at > now
                    && matches!(attempt.phase, Phase::Pending | Phase::Claimed)
            })
        {
            return Err(ReferenceError::Conflict);
        }
        if !audit {
            return Err(ReferenceError::AuditUnavailable);
        }
        self.attempts.insert(id, Attempt { binding, expires_at: deadline, phase: Phase::Pending });
        Ok(())
    }

    fn current(
        &mut self,
        binding: Option<Binding>,
        id: Uuid,
        now: i64,
    ) -> Result<&mut Attempt, ReferenceError> {
        self.attempts
            .get_mut(&id)
            .filter(|attempt| Some(attempt.binding) == binding && now < attempt.expires_at)
            .ok_or(ReferenceError::NotFound)
    }

    /// Accept one callback from the original bound browser and issuer.
    ///
    /// # Errors
    /// Rejects a foreign callback, changed local facts or repeated consumption.
    pub fn claim(
        &mut self,
        binding: Option<Binding>,
        id: Uuid,
        now: i64,
        verified_callback: bool,
    ) -> Result<(), ReferenceError> {
        let attempt = self.current(binding, id, now)?;
        if !verified_callback || attempt.phase != Phase::Pending {
            return Err(ReferenceError::NotFound);
        }
        attempt.phase = Phase::Claimed;
        Ok(())
    }

    /// Commit a verified matching subject and its signed claim times, or a terminal failure.
    ///
    /// # Errors
    /// Rejects changed bindings, another phase and unavailable audit.
    pub fn finish(
        &mut self,
        binding: Option<Binding>,
        id: Uuid,
        now: i64,
        matching_claims: Option<(i64, i64)>,
        audit: bool,
    ) -> Result<Phase, ReferenceError> {
        let current = *self.current(binding, id, now)?;
        let binding = current.binding;
        if current.phase != Phase::Claimed {
            return Err(ReferenceError::NotFound);
        }
        if !audit {
            return Err(ReferenceError::AuditUnavailable);
        }
        let verified = matching_claims.and_then(|(authenticated, issued)| {
            let expires = proof_expiry(authenticated, issued, now)?;
            if self.proofs.get(&binding.device_key()).is_some_and(|(previous, earlier, expires)| {
                previous.same_proof_context(binding) && now < *expires && *earlier > authenticated
            }) {
                return None;
            }
            Some((binding, authenticated, expires))
        });
        let phase = verified.map_or(Phase::Failed, |(_, _, expiry)| Phase::Verified(expiry));
        self.attempts.insert(id, Attempt { phase, ..current });
        if let Some(verified) = verified {
            self.proofs.insert(binding.device_key(), verified);
        }
        Ok(phase)
    }

    /// Read the original eligible family's attempt.
    ///
    /// # Errors
    /// Refuses expired, foreign or superseded attempts.
    pub fn read(
        &mut self,
        binding: Option<Binding>,
        id: Uuid,
        now: i64,
    ) -> Result<Phase, ReferenceError> {
        let phase = self.current(binding, id, now)?.phase;
        Ok(if phase == Phase::Claimed { Phase::Pending } else { phase })
    }

    /// Abandon a current pending or claimed attempt and leave previous evidence alone.
    ///
    /// # Errors
    /// Rejects a terminal attempt, changed bindings or unavailable audit.
    pub fn abandon(
        &mut self,
        binding: Option<Binding>,
        id: Uuid,
        now: i64,
        audit: bool,
    ) -> Result<(), ReferenceError> {
        let attempt = self.current(binding, id, now)?;
        if !matches!(attempt.phase, Phase::Pending | Phase::Claimed) {
            return Err(ReferenceError::Conflict);
        }
        if !audit {
            return Err(ReferenceError::AuditUnavailable);
        }
        self.attempts.remove(&id);
        Ok(())
    }

    /// Read a committed proof only for the same still-current authority and Device.
    #[must_use]
    pub fn current_expiry(&self, current: Binding, now: i64) -> Option<i64> {
        self.proofs
            .get(&current.device_key())
            .filter(|(binding, _, expires)| binding.same_proof_context(current) && now < *expires)
            .map(|(_, _, expires)| *expires)
    }
}
