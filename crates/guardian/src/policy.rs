//! Only a positively identified, unbound process can fall through to Direct.
use crate::domain::*;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    pub servers: Vec<Server>,
    pub routes: Vec<RouteSpec>,
    pub apps: Vec<(App, RouteId)>,
    pub docker: RouteId,
    pub sites: Vec<(String, RouteId)>,
}

impl Profile {
    pub(crate) fn same_rules_for(&self, other: &Self, id: RouteId) -> bool {
        let on_route = |route: RouteId| route == id;
        on_route(self.docker) == on_route(other.docker)
            && self
                .apps
                .iter()
                .filter(|(_, r)| on_route(*r))
                .eq(other.apps.iter().filter(|(_, r)| on_route(*r)))
            && self
                .sites
                .iter()
                .filter(|(_, r)| on_route(*r))
                .eq(other.sites.iter().filter(|(_, r)| on_route(*r)))
    }

    pub fn validate(&self) -> Result<(), Error> {
        let mut servers = BTreeSet::new();
        let mut routes = BTreeSet::new();
        if self.servers.is_empty() || self.routes.is_empty() {
            return Err(Error::EmptyProfile);
        }
        for server in &self.servers {
            if !servers.insert(server.id) {
                return Err(Error::Duplicate);
            }
        }
        for spec in &self.routes {
            if !routes.insert(spec.id) {
                return Err(Error::Duplicate);
            }
            match &spec.hops[..] {
                [] => return Err(Error::EmptyProfile),
                [id] if !servers.contains(id) => return Err(Error::UnknownServer),
                [_] => (),
                _ => return Err(Error::UnsupportedChain),
            }
        }
        let mut apps = BTreeSet::new();
        let mut sites = BTreeSet::new();
        for (app, id) in &self.apps {
            if !routes.contains(id) {
                return Err(Error::UnknownRoute);
            }
            if !apps.insert(app) {
                return Err(Error::Duplicate);
            }
        }
        if !routes.contains(&self.docker) {
            return Err(Error::UnknownRoute);
        }
        for (site, id) in &self.sites {
            if !routes.contains(id) {
                return Err(Error::UnknownRoute);
            }
            if !sites.insert(domain(site).ok_or(Error::InvalidDomain)?) {
                return Err(Error::Duplicate);
            }
        }
        Ok(())
    }
}

fn domain(name: &str) -> Option<String> {
    let name = name.strip_suffix('.').unwrap_or(name);
    // An address, including a shortened numeric form, is not domain evidence.
    if name.rsplit('.').next()?.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let valid = name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    valid.then(|| name.to_ascii_lowercase())
}

#[derive(Clone)]
struct Lineage {
    root: ProcessId,
    controlled: bool,
    // Keep ancestry even when the parent exits. Never reconstruct it from a PID.
    apps: Vec<App>,
}

#[derive(Default)]
pub struct Processes {
    live: BTreeMap<ProcessId, Lineage>,
    seen: BTreeSet<ProcessId>,
}

impl Processes {
    pub fn register(&mut self, id: ProcessId, app: App, origin: Origin) -> Result<(), Error> {
        if id.pid == 0 || id.launch == 0 || id.generation == 0 {
            return Err(Error::InvalidProcess);
        }
        if self.seen.contains(&id) || self.live.keys().any(|p| p.pid == id.pid) {
            return Err(Error::Duplicate);
        }
        let mut lineage = match origin {
            Origin::Child(parent) => self.live.get(&parent).ok_or(Error::InvalidProcess)?.clone(),
            _ => Lineage {
                root: id,
                controlled: origin == Origin::Controlled,
                apps: vec![],
            },
        };
        lineage.apps.push(app);
        self.seen.insert(id);
        self.live.insert(id, lineage);
        Ok(())
    }

    pub fn exit(&mut self, id: ProcessId) -> Result<(), Error> {
        self.live
            .remove(&id)
            .map(|_| ())
            .ok_or(Error::InvalidProcess)
    }

    pub(crate) fn supports(&self, profile: &Profile, group: Group, route: RouteId) -> bool {
        match group {
            Group::Docker => profile.docker == route,
            Group::Tree(root) => self
                .live
                .get(&root)
                .is_some_and(|tree| tree.root == root && binding(profile, tree) == Ok(Some(route))),
        }
    }
}

fn binding(profile: &Profile, tree: &Lineage) -> Result<Option<RouteId>, Block> {
    let mut selected = None;
    for (app, route) in &profile.apps {
        if tree.apps.contains(app) {
            if !tree.controlled {
                return Err(Block::Uncontrolled);
            }
            if selected.is_some_and(|id| id != *route) {
                return Err(Block::Conflict);
            }
            selected = Some(*route);
        }
    }
    Ok(selected)
}

fn site_route(profile: &Profile, target: Destination<'_>) -> Result<Option<RouteId>, Block> {
    let name = match target {
        Destination::OutsideRules => return Ok(None),
        Destination::Ambiguous => return Err(Block::UncertainDestination),
        Destination::Confirmed(value) => domain(value).ok_or(Block::UncertainDestination)?,
    };
    let mut selected = None;
    for (site, id) in &profile.sites {
        let suffix = domain(site).ok_or(Block::UncertainDestination)?;
        if name
            .strip_suffix(&suffix)
            .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
        {
            if selected.is_some_and(|route| route != *id) {
                return Err(Block::Conflict);
            }
            selected = Some(*id);
        }
    }
    Ok(selected)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Access {
    Ready,
    Deny(Block),
    Exception(Group),
}

fn resolve(
    profile: &Profile,
    processes: &Processes,
    flow: Flow<'_>,
) -> Result<Option<(RouteId, Path, Option<Group>)>, Block> {
    if flow.denied {
        return Err(Block::Denied);
    }
    let id = match flow.owner {
        Owner::Unknown => return Err(Block::UnknownOwner),
        Owner::Docker => return Ok(Some((profile.docker, Path::Docker, Some(Group::Docker)))),
        Owner::Process(id) | Owner::Reuse(id, _) => id,
    };
    let tree = processes.live.get(&id).ok_or(Block::UnknownOwner)?;
    if let Owner::Reuse(_, app) = flow.owner {
        if tree.apps.last() != Some(&app) {
            return Err(Block::UnknownOwner);
        }
    }
    if let Some(route) = binding(profile, tree)? {
        return Ok(Some((route, Path::Tree, Some(Group::Tree(tree.root)))));
    }
    Ok(site_route(profile, flow.destination)?.map(|id| (id, Path::Site, None)))
}

// The controller supplies a validated profile and a read-only snapshot lookup.
pub(crate) fn decide(
    profile: &Profile,
    processes: &Processes,
    flow: Flow<'_>,
    access: impl Fn(RouteId) -> Option<Access>,
) -> Decision {
    let (id, path, group) = match resolve(profile, processes, flow) {
        Err(reason) => return Decision::Block(reason),
        Ok(None) => return Decision::Direct(Direct::Unbound),
        Ok(Some(selected)) => selected,
    };
    match access(id) {
        None => Decision::Block(Block::UnknownRoute),
        Some(Access::Ready) => Decision::Via(id, path),
        Some(Access::Deny(reason)) => Decision::Block(reason),
        Some(Access::Exception(granted)) if Some(granted) == group => {
            Decision::Direct(Direct::Temporary)
        }
        Some(Access::Exception(_)) => Decision::Block(Block::Stopped),
    }
}
