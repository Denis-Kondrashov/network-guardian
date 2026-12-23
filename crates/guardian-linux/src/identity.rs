use guardian::{
    adapters::{Kind, Work},
    domain::Instance,
    guard::Binding,
};

/// Local inventory serial. Only meaningful together with its owner and kind.
/// Retiring an entry never makes its serial available for reuse.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ResourceId(pub(crate) u64);

impl ResourceId {
    /// Local serial for diagnostics. It cannot identify a process on its own.
    pub fn get(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceKind {
    Route(Kind),
    GuardPolicy,
    Flow,
    GroupDns,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceOwner {
    pub instance: Instance,
    pub binding: Option<Binding>,
}

impl ResourceOwner {
    pub fn route(instance: Instance) -> Self {
        Self {
            instance,
            binding: None,
        }
    }

    pub fn group(instance: Instance, binding: Binding) -> Self {
        Self {
            instance,
            binding: Some(binding),
        }
    }

    pub(crate) fn valid_for(self, kind: ResourceKind) -> bool {
        self.instance.generation != 0
            && self.binding.is_none() == matches!(kind, ResourceKind::Route(_))
    }
}

impl From<Work> for ResourceOwner {
    fn from(work: Work) -> Self {
        Self {
            instance: work.instance,
            binding: work.binding,
        }
    }
}
