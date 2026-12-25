use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use crate::{Ownership, Presence, ResourceId, ResourceKind, ResourceOwner, Source};
use guardian::{
    adapters::{Kind, Resource, Work},
    domain::{Group, Instance, Operation, RouteId},
    guard::{Binding, GuardEvidence, GuardState},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistryError {
    Exhausted,
    UnknownResource,
    IdentityConflict,
    OwnerConflict,
    InvalidScope,
    Stale,
    Expired,
    Unfinished,
    InUse,
    Unconfirmed,
    Unsupported,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Lifecycle {
    Registered,
    Pending,
    Present,
    Unknown,
    Partial,
    CleanupIncomplete,
    Absent,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Confirmation {
    pub work: Work,
    pub presence: Presence,
    pub source: Source,
}

/// Only the last confirmed read and the latest attempt are retained.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceRecord {
    pub id: ResourceId,
    pub kind: ResourceKind,
    pub owner: ResourceOwner,
    pub expected: Presence,
    pub lifecycle: Lifecycle,
    pub confirmed: Option<Confirmation>,
    pub work: Option<Work>,
    pub source: Option<Source>,
    pub guard: Option<GuardEvidence>,
    pub debt: bool,
    // Shared with exactly one ManagedEngine. Equality of PIDs alone is insufficient.
    pub(crate) launch: Option<Arc<u32>>,
    pub(crate) users: BTreeMap<Group, Binding>,
}

impl ResourceRecord {
    pub fn users(&self) -> impl Iterator<Item = Binding> + '_ {
        self.users.values().copied()
    }

    pub fn policy_confirmed(&self) -> bool {
        self.guard.is_some_and(|g| g.state == GuardState::Confirmed)
    }

    pub fn cleanup_confirmed(&self) -> bool {
        self.expected == Presence::Absent
            && self.lifecycle == Lifecycle::Absent
            && !self.debt
            && self.users.is_empty()
    }

    fn expectation(&self, work: Work) -> Result<Presence, RegistryError> {
        use Operation::*;
        if work.lease.is_some() || work.sequence == 0 {
            return Err(RegistryError::InvalidScope);
        }
        if work.operation == Inspect && work.target.is_none() {
            return Ok(self.expected);
        }
        match self.kind {
            ResourceKind::Route(kind) => {
                let target = work.target.ok_or(RegistryError::InvalidScope)?;
                if target.instance != self.owner.instance || target.kind != kind {
                    return Err(RegistryError::IdentityConflict);
                }
                match (kind, work.operation) {
                    (Kind::Engine, Stop) | (Kind::Tun | Kind::Dns, Release) => Ok(Presence::Absent),
                    (Kind::Engine, Start) | (Kind::Tun, CreateTun) | (Kind::Dns, CreateDns) => {
                        Ok(Presence::Present)
                    }
                    _ => Err(RegistryError::Unsupported),
                }
            }
            _ if work.target.is_some() => Err(RegistryError::InvalidScope),
            _ => match work.operation {
                Guard => Ok(Presence::Present),
                Revoke => Ok(Presence::Absent),
                _ => Err(RegistryError::Unsupported),
            },
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot(BTreeMap<ResourceId, ResourceRecord>);

impl Snapshot {
    pub fn get(&self, id: ResourceId) -> Option<&ResourceRecord> {
        self.0.get(&id)
    }
    pub fn records(&self) -> impl ExactSizeIterator<Item = &ResourceRecord> {
        self.0.values()
    }
}

struct Membership {
    sequence: u64,
    owner: ResourceOwner,
    ids: BTreeSet<ResourceId>,
}

#[derive(Default)]
pub struct ResourceInventory {
    last_id: u64,
    session: Option<Instance>,
    pub(crate) records: BTreeMap<ResourceId, ResourceRecord>,
    routes: BTreeMap<RouteId, BTreeSet<ResourceId>>,
    transport: BTreeMap<Resource, ResourceId>,
    latest: BTreeMap<RouteId, Work>,
    groups: BTreeMap<Group, Membership>,
}

impl ResourceInventory {
    /// Peek at the next ID. Only a successful registration consumes it.
    pub fn next_id(&self) -> Result<ResourceId, RegistryError> {
        self.last_id
            .checked_add(1)
            .map(ResourceId)
            .ok_or(RegistryError::Exhausted)
    }

    pub fn get(&self, id: ResourceId) -> Option<&ResourceRecord> {
        self.records.get(&id)
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot(self.records.clone())
    }

    pub fn for_route(&self, route: RouteId) -> impl Iterator<Item = &ResourceRecord> {
        self.routes
            .get(&route)
            .into_iter()
            .flatten()
            .map(|id| &self.records[id])
    }

    /// Includes both exclusive resources and references to route resources.
    pub fn for_group(&self, group: Group) -> impl Iterator<Item = &ResourceRecord> {
        self.groups
            .get(&group)
            .into_iter()
            .flat_map(|entry| &entry.ids)
            .map(|id| &self.records[id])
    }

    pub fn ownership(&self, id: ResourceId, requested: ResourceOwner) -> Ownership {
        self.get(id)
            .map_or(Ownership::Unknown, |r| r.ownership(requested))
    }

    fn check_group(&self, owner: ResourceOwner) -> Result<(), RegistryError> {
        let Some(binding) = owner.binding else {
            return Ok(());
        };
        if binding.generation == 0 || matches!(binding.group, Group::Tree(root) if !root.is_valid())
        {
            return Err(RegistryError::InvalidScope);
        }
        if let Some(previous) = self.groups.get(&binding.group) {
            if previous.owner != owner {
                if previous
                    .owner
                    .binding
                    .is_some_and(|b| b.generation >= binding.generation)
                {
                    return Err(RegistryError::Stale);
                }
                if !previous.ids.is_empty() {
                    return Err(RegistryError::InUse);
                }
            }
        }
        Ok(())
    }

    fn index_group(&mut self, id: ResourceId, owner: ResourceOwner) {
        if let Some(binding) = owner.binding {
            let entry = self
                .groups
                .entry(binding.group)
                .or_insert_with(|| Membership {
                    sequence: 0,
                    owner,
                    ids: BTreeSet::new(),
                });
            if entry.owner != owner {
                entry.owner = owner;
                entry.sequence = 0;
            }
            entry.ids.insert(id);
        }
    }

    pub fn register(
        &mut self,
        id: ResourceId,
        kind: ResourceKind,
        owner: ResourceOwner,
    ) -> Result<(), RegistryError> {
        if let Some(old) = self.get(id) {
            if old.owner != owner {
                return Err(RegistryError::OwnerConflict);
            }
            if old.kind != kind {
                return Err(RegistryError::IdentityConflict);
            }
            return Ok(());
        }
        if id != self.next_id()? {
            return Err(RegistryError::Stale);
        }
        if !owner.valid_for(kind) {
            return Err(RegistryError::InvalidScope);
        }
        if self
            .session
            .is_some_and(|s| !s.same_session(owner.instance))
        {
            return Err(RegistryError::OwnerConflict);
        }
        self.check_group(owner)?;
        if let ResourceKind::Route(kind) = kind {
            // The core addresses this transport by its creation instance and
            // kind. A second local ID would bypass the first ID's references.
            let key = Resource {
                instance: owner.instance,
                kind,
            };
            if self.transport.contains_key(&key) {
                return Err(RegistryError::IdentityConflict);
            }
            self.transport.insert(key, id);
        }
        self.session.get_or_insert(owner.instance);
        self.last_id = id.0;
        self.routes
            .entry(owner.instance.route)
            .or_default()
            .insert(id);
        self.index_group(id, owner);
        self.records.insert(
            id,
            ResourceRecord {
                id,
                kind,
                owner,
                expected: Presence::Present,
                lifecycle: Lifecycle::Registered,
                confirmed: None,
                work: None,
                source: None,
                guard: None,
                debt: false,
                launch: None,
                users: BTreeMap::new(),
            },
        );
        Ok(())
    }

    /// An attachment is a logical reference. It grants no network access.
    pub fn attach(&mut self, id: ResourceId, user: ResourceOwner) -> Result<(), RegistryError> {
        let binding = user.binding.ok_or(RegistryError::InvalidScope)?;
        self.check_group(user)?;
        let r = self
            .records
            .get_mut(&id)
            .ok_or(RegistryError::UnknownResource)?;
        if r.owner != ResourceOwner::route(user.instance) {
            return Err(RegistryError::OwnerConflict);
        }
        if r.lifecycle != Lifecycle::Present || r.debt {
            return Err(RegistryError::Unconfirmed);
        }
        r.users.insert(binding.group, binding);
        self.index_group(id, user);
        Ok(())
    }

    pub fn detach(&mut self, id: ResourceId, user: ResourceOwner) -> Result<(), RegistryError> {
        let binding = user.binding.ok_or(RegistryError::InvalidScope)?;
        let r = self
            .records
            .get_mut(&id)
            .ok_or(RegistryError::UnknownResource)?;
        if r.owner != ResourceOwner::route(user.instance)
            || r.users.get(&binding.group) != Some(&binding)
        {
            return Err(RegistryError::OwnerConflict);
        }
        r.users.remove(&binding.group);
        self.unindex_group(id, binding);
        Ok(())
    }

    fn unindex_group(&mut self, id: ResourceId, binding: Binding) {
        // Keep one generation fence for this group, never a history per attempt.
        if let Some(entry) = self.groups.get_mut(&binding.group) {
            entry.ids.remove(&id);
        }
    }

    pub fn begin(&mut self, id: ResourceId, work: Work, now: u64) -> Result<(), RegistryError> {
        let r = self
            .records
            .get_mut(&id)
            .ok_or(RegistryError::UnknownResource)?;
        if u128::from(now) >= work.deadline {
            return Err(RegistryError::Expired);
        }
        // Stop can be issued by a newer instance for the exact resource
        // created by its predecessor. expectation() verifies the target.
        let issuer = ResourceOwner::from(work);
        let previous = matches!(r.kind, ResourceKind::Route(_))
            && matches!(
                work.operation,
                Operation::Stop | Operation::Release | Operation::Inspect
            )
            && r.owner.compare(issuer) == Ownership::PreviousGeneration;
        if !previous && r.owner != issuer {
            return Err(RegistryError::OwnerConflict);
        }
        // One Work may inspect multiple resources. A different command
        // needs a fresh serial, even when its resource was just registered.
        if self.latest.get(&work.instance.route).is_some_and(|last| {
            *last != work
                && (work.sequence <= last.sequence
                    || work.revision < last.revision
                    || work.instance.generation < last.instance.generation)
        }) {
            return Err(RegistryError::Stale);
        }
        if let Some(old) = r.work {
            if old == work && r.lifecycle == Lifecycle::Pending {
                return Ok(());
            }
            if work.sequence <= old.sequence || work.revision < old.revision {
                return Err(RegistryError::Stale);
            }
            if r.lifecycle == Lifecycle::Pending {
                return Err(RegistryError::Unfinished);
            }
        }
        let expected = r.expectation(work)?;
        if expected == Presence::Absent && !r.users.is_empty() {
            return Err(RegistryError::InUse);
        }
        if expected == Presence::Present
            && work.operation != Operation::Inspect
            && (r.debt || r.expected == Presence::Absent)
        {
            return Err(RegistryError::Unfinished);
        }
        if let Some(binding) = work.binding {
            let membership = self
                .groups
                .get_mut(&binding.group)
                .ok_or(RegistryError::OwnerConflict)?;
            membership.sequence = work.sequence;
        }
        self.latest.insert(work.instance.route, work);
        r.lifecycle = Lifecycle::Pending;
        r.work = Some(work);
        r.expected = expected;
        r.debt |= expected == Presence::Absent;
        r.source = None;
        r.guard = None;
        Ok(())
    }

    // One binding may have many resources. A new group operation
    // supersedes unprocessed readbacks for all of them, but not its peers.
    pub(crate) fn superseded(&self, kind: ResourceKind, work: Work) -> bool {
        // A delayed exit can arrive while the previous Stop is still pending.
        // Cleanup then needs fresh work issued by the current generation.
        if kind == ResourceKind::Route(Kind::Engine) {
            return self
                .latest
                .get(&work.instance.route)
                .is_some_and(|latest| latest.instance.generation > work.instance.generation);
        }
        work.binding.is_some_and(|binding| {
            self.groups
                .get(&binding.group)
                .is_none_or(|entry| entry.sequence != work.sequence)
        })
    }

    pub fn mark_lost(&mut self, id: ResourceId, work: Work) -> Result<(), RegistryError> {
        let r = self
            .records
            .get_mut(&id)
            .ok_or(RegistryError::UnknownResource)?;
        if r.work != Some(work) || r.lifecycle != Lifecycle::Pending {
            return Err(RegistryError::Stale);
        }
        r.lifecycle = Lifecycle::Unknown;
        r.debt = true;
        Ok(())
    }

    /// Dropping a broker socket ends our ability to use it. It cannot
    /// prove absence of all kernel references or discharge Guard debt.
    pub(crate) fn abandon_flow(&mut self, id: ResourceId, work: Work) -> Result<(), RegistryError> {
        let record = self
            .records
            .get_mut(&id)
            .ok_or(RegistryError::UnknownResource)?;
        if record.kind != ResourceKind::Flow
            || record.work != Some(work)
            || record.owner != ResourceOwner::from(work)
        {
            return Err(RegistryError::Stale);
        }
        record.lifecycle = Lifecycle::CleanupIncomplete;
        record.expected = Presence::Absent;
        record.debt = true;
        Ok(())
    }

    /// Drop accounting only after a verified end to this exact lifetime.
    pub fn retire(&mut self, id: ResourceId, owner: ResourceOwner) -> Result<(), RegistryError> {
        let r = self.get(id).ok_or(RegistryError::UnknownResource)?;
        if owner != r.owner {
            return Err(RegistryError::OwnerConflict);
        }
        if !r.users.is_empty() {
            return Err(RegistryError::InUse);
        }
        if !r.cleanup_confirmed() {
            return Err(RegistryError::Unconfirmed);
        }
        self.remove_record(id, owner)
    }

    // Only the local executor can roll back a reservation when no Child
    // was returned. A lost reply for an existing launch must use mark_lost.
    pub(crate) fn abort_spawn(&mut self, id: ResourceId, work: Work) -> Result<(), RegistryError> {
        let r = self.get(id).ok_or(RegistryError::UnknownResource)?;
        if r.launch.is_some()
            || r.work != Some(work)
            || work.operation != Operation::Start
            || r.lifecycle != Lifecycle::Pending
            || r.confirmed.is_some()
            || !r.users.is_empty()
        {
            return Err(RegistryError::Unfinished);
        }
        self.remove_record(id, r.owner)
    }

    fn remove_record(&mut self, id: ResourceId, owner: ResourceOwner) -> Result<(), RegistryError> {
        let r = self.get(id).ok_or(RegistryError::UnknownResource)?;
        if let ResourceKind::Route(kind) = r.kind {
            self.transport.remove(&Resource {
                instance: owner.instance,
                kind,
            });
        }
        self.records.remove(&id);
        if let Some(binding) = owner.binding {
            self.unindex_group(id, binding)
        }
        if let Some(ids) = self.routes.get_mut(&owner.instance.route) {
            ids.remove(&id);
            if ids.is_empty() {
                self.routes.remove(&owner.instance.route);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifier_counter_cannot_wrap() {
        let inv = ResourceInventory {
            last_id: u64::MAX,
            ..Default::default()
        };
        assert_eq!(inv.next_id(), Err(RegistryError::Exhausted));
    }
}
