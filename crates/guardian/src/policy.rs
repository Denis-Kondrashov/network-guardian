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

pub(crate) struct Rules {
    apps: BTreeMap<App, RouteId>,
    sites: BTreeMap<String, RouteId>,
    docker: RouteId,
}

impl Rules {
    pub(crate) fn same_rules_for(&self, other: &Self, id: RouteId) -> bool {
        (self.docker == id) == (other.docker == id)
            && self
                .apps
                .iter()
                .filter(|(_, r)| **r == id)
                .eq(other.apps.iter().filter(|(_, r)| **r == id))
            && self
                .sites
                .iter()
                .filter(|(_, r)| **r == id)
                .eq(other.sites.iter().filter(|(_, r)| **r == id))
    }
}

impl Profile {
    pub fn validate(&self) -> Result<(), Error> {
        self.compile().map(|_| ())
    }

    pub(crate) fn compile(&self) -> Result<Rules, Error> {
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
        let mut apps = BTreeMap::new();
        let mut sites = BTreeMap::new();
        for (app, id) in &self.apps {
            if !routes.contains(id) {
                return Err(Error::UnknownRoute);
            }
            if apps.insert(*app, *id).is_some() {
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
            if sites
                .insert(domain(site).ok_or(Error::InvalidDomain)?, *id)
                .is_some()
            {
                return Err(Error::Duplicate);
            }
        }
        Ok(Rules {
            apps,
            sites,
            docker: self.docker,
        })
    }
}

fn domain(name: &str) -> Option<String> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.len() > 253 || !name.is_ascii() {
        return None;
    }
    // Reject numeric and hexadecimal address forms. IDNA is outside this model.
    let last = name.rsplit('.').next()?;
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    let valid = name.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && !label
                .get(..4)
                .is_some_and(|s| s.eq_ignore_ascii_case("xn--"))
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
    app: App,
    // Only distinct ancestor applications matter for mandatory bindings.
    apps: Vec<App>,
}

#[derive(Default)]
pub struct Processes {
    live: BTreeMap<ProcessId, Lineage>,
    latest: BTreeMap<u32, ProcessId>,
}

impl Processes {
    pub fn register(&mut self, id: ProcessId, app: App, origin: Origin) -> Result<(), Error> {
        if id.pid == 0 || id.launch == 0 || id.generation == 0 {
            return Err(Error::InvalidProcess);
        }
        // A PID generation must increase even if the launch identifier changes.
        if self
            .latest
            .get(&id.pid)
            .is_some_and(|old| self.live.contains_key(old) || id.generation <= old.generation)
        {
            return Err(Error::Duplicate);
        }
        let mut lineage = match origin {
            Origin::Child(parent) => self.live.get(&parent).ok_or(Error::InvalidProcess)?.clone(),
            _ => Lineage {
                root: id,
                controlled: origin == Origin::Controlled,
                app,
                apps: vec![],
            },
        };
        lineage.app = app;
        if !lineage.apps.contains(&app) {
            lineage.apps.push(app);
        }
        self.latest.insert(id.pid, id);
        self.live.insert(id, lineage);
        Ok(())
    }

    pub fn exit(&mut self, id: ProcessId) -> Result<(), Error> {
        self.live
            .remove(&id)
            .map(|_| ())
            .ok_or(Error::InvalidProcess)
    }

    pub(crate) fn supports(&self, profile: &Rules, group: Group, route: RouteId) -> bool {
        match group {
            Group::Docker => profile.docker == route,
            Group::Tree(root) => self
                .live
                .get(&root)
                .is_some_and(|tree| tree.root == root && binding(profile, tree) == Ok(Some(route))),
        }
    }
}

fn binding(profile: &Rules, tree: &Lineage) -> Result<Option<RouteId>, Block> {
    let mut selected = None;
    for app in &tree.apps {
        if let Some(route) = profile.apps.get(app) {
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

fn site_route(profile: &Rules, target: Destination<'_>) -> Result<Option<RouteId>, Block> {
    let name = match target {
        Destination::OutsideRules => return Ok(None),
        Destination::Ambiguous => return Err(Block::UncertainDestination),
        Destination::Confirmed(value) => domain(value).ok_or(Block::UncertainDestination)?,
    };
    let mut selected = None;
    let mut suffix = name.as_str();
    loop {
        if let Some(&id) = profile.sites.get(suffix) {
            if selected.is_some_and(|route| route != id) {
                return Err(Block::Conflict);
            }
            selected = Some(id);
        }
        let Some((_, rest)) = suffix.split_once('.') else {
            break;
        };
        suffix = rest;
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
    profile: &Rules,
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
        if tree.app != app {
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
    profile: &Rules,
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
