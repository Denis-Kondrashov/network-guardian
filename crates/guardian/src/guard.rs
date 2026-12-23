//! A path barrier is weaker than transport teardown. These operations never
//! grant Direct, clear a route's flow debt or attest a working VPN.
use crate::domain::{Error, Group, Operation};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub group: Group,
    /// Generation of the group's path, independent of a route's Instance.
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardState {
    Requested,
    Installing,
    Inspecting,
    Revoking,
    Confirmed,
    Unknown,
    Partial,
    Violation,
    CleanupIncomplete,
}

/// Only the observed enforcement policy. None of the four effects below
/// follows from a successful command or even a matching policy readback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardEvidence {
    pub binding: Binding,
    pub state: GuardState,
    pub effects: RevocationResult,
}

/// Each observation is independent: None is unmeasured, Some(false) is a
/// negative finding. Never combine snapshots from different operations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RevocationResult {
    pub new_connections_blocked: Option<bool>,
    pub old_path_blocked: Option<bool>,
    pub transport_closed: Option<bool>,
    pub resource_destroyed: Option<bool>,
}

impl RevocationResult {
    pub fn complete(self) -> bool {
        self.new_connections_blocked == Some(true)
            && self.old_path_blocked == Some(true)
            && self.transport_closed == Some(true)
            && self.resource_destroyed == Some(true)
    }
}

impl GuardEvidence {
    pub fn policy(binding: Binding, state: GuardState) -> Self {
        Self {
            binding,
            state,
            effects: RevocationResult::default(),
        }
    }

    /// A readback may confirm policy alone. Clearing cleanup debt requires
    /// one complete positive observation, including the old path.
    pub(crate) fn observed(mut self, cleanup: bool) -> Result<Self, Error> {
        use GuardState::*;
        let effects = self.effects;
        self.state = match self.state {
            Requested | Installing | Inspecting | Revoking => return Err(Error::Observation),
            _ if effects.new_connections_blocked == Some(false)
                || effects.old_path_blocked == Some(false) =>
            {
                Violation
            }
            Violation => Violation,
            _ if effects.transport_closed == Some(false)
                || effects.resource_destroyed == Some(false) =>
            {
                CleanupIncomplete
            }
            Confirmed
                if !effects.complete() && (cleanup || effects != RevocationResult::default()) =>
            {
                Partial
            }
            observed => observed,
        };
        Ok(self)
    }

    pub(crate) fn supports(operation: Operation) -> bool {
        matches!(
            operation,
            Operation::Guard | Operation::Inspect | Operation::Revoke
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding = Binding {
        group: Group::Docker,
        generation: 1,
    };

    #[test]
    fn cleanup_requires_all_four_independent_observations() {
        use GuardState::*;
        let values = [None, Some(false), Some(true)];
        for mut bits in 0..81 {
            let mut observation = || {
                let value = values[bits % 3];
                bits /= 3;
                value
            };
            let effects = RevocationResult {
                new_connections_blocked: observation(),
                old_path_blocked: observation(),
                transport_closed: observation(),
                resource_destroyed: observation(),
            };
            let report = GuardEvidence {
                effects,
                ..GuardEvidence::policy(BINDING, Confirmed)
            };
            let expected = match (
                effects.new_connections_blocked,
                effects.old_path_blocked,
                effects.transport_closed,
                effects.resource_destroyed,
            ) {
                (Some(false), _, _, _) | (_, Some(false), _, _) => Violation,
                (_, _, Some(false), _) | (_, _, _, Some(false)) => CleanupIncomplete,
                (Some(true), Some(true), Some(true), Some(true)) => Confirmed,
                _ => Partial,
            };
            assert_eq!(effects.complete(), expected == Confirmed);
            assert_eq!(
                report.observed(true).unwrap(),
                GuardEvidence {
                    state: expected,
                    ..report
                }
            );
        }
    }

    #[test]
    fn progress_is_not_evidence_and_policy_alone_is_not_revocation() {
        use GuardState::*;
        for phase in [Requested, Installing, Inspecting, Revoking] {
            assert_eq!(
                GuardEvidence::policy(BINDING, phase).observed(false),
                Err(Error::Observation)
            );
        }
        let policy = GuardEvidence::policy(BINDING, Confirmed);
        assert_eq!(policy.observed(false), Ok(policy));
        assert_eq!(policy.observed(true).unwrap().state, Partial);
        for state in [Unknown, Partial, Violation, CleanupIncomplete] {
            assert_eq!(
                GuardEvidence::policy(BINDING, state)
                    .observed(false)
                    .unwrap()
                    .state,
                state
            );
        }
    }
}
