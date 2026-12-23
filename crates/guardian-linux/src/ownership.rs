use crate::{Lifecycle, ResourceOwner, ResourceRecord};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ownership {
    Owned,
    PreviousGeneration,
    Foreign,
    Unknown,
    Shared,
    Unfinished,
}

impl ResourceOwner {
    /// Classify a resource relative to a requested owner. A group sharing
    /// the route does not become the owner of its transport.
    pub(crate) fn compare(self, requested: Self) -> Ownership {
        if self == requested {
            return Ownership::Owned;
        }
        if !self.instance.same_session(requested.instance)
            || self.instance.route != requested.instance.route
            || self.binding.map(|b| b.group) != requested.binding.map(|b| b.group)
        {
            return Ownership::Foreign;
        }
        if self.instance.generation <= requested.instance.generation
            && self.binding.map(|b| b.generation) <= requested.binding.map(|b| b.generation)
        {
            Ownership::PreviousGeneration
        } else {
            Ownership::Foreign
        }
    }
}

impl ResourceRecord {
    pub(crate) fn ownership(&self, requested: ResourceOwner) -> Ownership {
        let relation = self.owner.compare(requested);
        if relation != Ownership::Owned {
            return relation;
        }
        match self.lifecycle {
            Lifecycle::Pending => Ownership::Unfinished,
            Lifecycle::Present if self.users.is_empty() => Ownership::Owned,
            Lifecycle::Present => Ownership::Shared,
            _ => Ownership::Unknown,
        }
    }
}
