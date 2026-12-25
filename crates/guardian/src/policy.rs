//! Only a positively identified, unbound process can fall through to Direct.
use crate::domain::*;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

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
    pub(crate) fn assigned(&self, app: App, route: RouteId) -> bool {
        self.apps.get(&app) == Some(&route)
    }

    // Private EngineRuntime never resolves flows or installs routing rules.
    pub(crate) fn engine_only() -> Self {
        Self {
            apps: BTreeMap::new(),
            sites: BTreeMap::new(),
            docker: RouteId('\0'),
        }
    }

    pub(crate) fn tree_rules(apps: BTreeMap<App, RouteId>) -> Self {
        Self {
            apps,
            ..Self::engine_only()
        }
    }

    pub(crate) fn changes(&self, other: &Self) -> BTreeSet<RouteId> {
        let mut changed = BTreeSet::new();
        if self.docker != other.docker {
            changed.extend([self.docker, other.docker]);
        }
        differences(&self.apps, &other.apps, &mut changed);
        differences(&self.sites, &other.sites, &mut changed);
        changed
    }
}

// Merge sorted keys once. A moved binding invalidates both routes.
fn differences<K: Ord>(
    old: &BTreeMap<K, RouteId>,
    new: &BTreeMap<K, RouteId>,
    changed: &mut BTreeSet<RouteId>,
) {
    use std::cmp::Ordering;
    let mut right = new.iter().peekable();
    for (key, &id) in old {
        loop {
            let Some(&(next, &to)) = right.peek() else {
                changed.insert(id);
                break;
            };
            match next.cmp(key) {
                Ordering::Less => {
                    changed.insert(to);
                    right.next();
                }
                Ordering::Equal => {
                    if id != to {
                        changed.extend([id, to]);
                    }
                    right.next();
                    break;
                }
                Ordering::Greater => {
                    changed.insert(id);
                    break;
                }
            }
        }
    }
    changed.extend(right.map(|(_, id)| *id));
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

/// A persistent binary trie for Custom IDs. A branch at depth d fixes d
/// low bits. Equal keys are shared and destruction is at most 33 nodes deep.
#[derive(Clone)]
struct Names {
    key: u32,
    child: [Option<Arc<Names>>; 2],
}
impl Names {
    fn insert(slot: &mut Option<Arc<Self>>, key: u32, bits: u32) {
        match slot {
            None => {
                *slot = Some(Arc::new(Self {
                    key,
                    child: [None, None],
                }))
            }
            Some(node) if node.key == key => (),
            Some(node) => Self::insert(
                &mut Arc::make_mut(node).child[(bits & 1) as usize],
                key,
                bits >> 1,
            ),
        }
    }
    fn contains(&self, key: u32, bits: u32) -> bool {
        self.key == key
            || self.child[(bits & 1) as usize]
                .as_ref()
                .is_some_and(|n| n.contains(key, bits >> 1))
    }
}

pub const HISTORY_LIMIT: usize = 65_536;

#[derive(Clone)]
struct Lineage {
    root: ProcessId,
    root_app: App,
    controlled: bool,
    app: App,
    origin: Origin,
    has_tree_rule: bool,
    // Only a verified admission in the guard-only service pins user intent.
    // Children clone this selection. Mandatory rules are still evaluated.
    pinned: Option<RouteId>,
    // Only distinct ancestor applications matter for mandatory bindings.
    apps: Vec<App>,
    custom: Option<Arc<Names>>,
}

#[derive(Default)]
pub struct Processes {
    live: BTreeMap<ProcessId, Lineage>,
    history: BTreeMap<u32, History>,
}

#[derive(Default)]
struct History {
    live: Option<ProcessId>,
    closed: u64,
    observed: Option<ProcessId>,
}

impl Processes {
    fn slot(&mut self, pid: u32) -> Result<&mut History, Error> {
        if self.history.len() >= HISTORY_LIMIT && !self.history.contains_key(&pid) {
            return Err(Error::HistoryFull);
        }
        Ok(self.history.entry(pid).or_default())
    }

    fn known(&self, id: ProcessId) -> Option<&Lineage> {
        let h = self.history.get(&id.pid)?;
        (h.observed == Some(id) && h.closed < id.generation).then(|| self.live.get(&id))?
    }

    pub fn register(&mut self, id: ProcessId, app: App, origin: Origin) -> Result<(), Error> {
        if !id.is_valid() {
            return Err(Error::InvalidProcess);
        }
        let changed = self
            .live
            .get(&id)
            .is_some_and(|p| p.app != app || p.origin != origin);
        let h = self.slot(id.pid)?;
        if id.generation <= h.closed || h.observed.is_some_and(|old| id.generation < old.generation)
        {
            return Err(Error::Duplicate);
        }
        // Contradictory observations cannot identify this generation. Keep
        // the live handle for exit, but never use it to authorize a flow.
        if changed
            || h.observed
                .is_some_and(|old| old.generation == id.generation && id != old)
        {
            h.closed = id.generation;
            return Err(Error::Duplicate);
        }
        // New evidence disqualifies the old PID even if its exit has not arrived.
        h.observed = Some(id);
        if h.live.is_some() {
            return Err(Error::Duplicate);
        }
        let mut lineage = match origin {
            Origin::Child(parent) => self.known(parent).ok_or(Error::InvalidProcess)?.clone(),
            _ => Lineage {
                root: id,
                root_app: app,
                controlled: origin == Origin::Controlled,
                app,
                origin,
                has_tree_rule: false,
                pinned: None,
                apps: vec![],
                custom: None,
            },
        };
        lineage.app = app;
        lineage.origin = origin;
        if matches!(app, App::TreeRoot(_)) {
            lineage.has_tree_rule = true;
        } else if let App::Custom(key) = app {
            Names::insert(&mut lineage.custom, key, key);
        } else if !lineage.apps.contains(&app) {
            lineage.apps.push(app);
        }
        self.history.entry(id.pid).or_default().live = Some(id);
        self.live.insert(id, lineage);
        Ok(())
    }

    pub(crate) fn register_pinned(
        &mut self,
        id: ProcessId,
        app: App,
        route: RouteId,
    ) -> Result<(), Error> {
        self.register(id, app, Origin::Controlled)?;
        self.live.get_mut(&id).ok_or(Error::UnknownOwner)?.pinned = Some(route);
        Ok(())
    }

    /// A verified exec changes the current user selector, never the root
    /// or the set of mandatory ancestor constraints.
    pub(crate) fn exec_tree_child(&mut self, id: ProcessId, app: App) -> Result<(), Error> {
        let tree = self.known(id).ok_or(Error::UnknownOwner)?;
        if tree.pinned.is_none()
            || tree.root == id
            || !matches!(tree.app, App::TreeRoot(_))
            || !matches!(app, App::TreeRoot(n) if n != 0)
        {
            return Err(Error::InvalidProcess);
        }
        self.live.get_mut(&id).ok_or(Error::UnknownOwner)?.app = app;
        Ok(())
    }

    pub fn exit(&mut self, id: ProcessId) -> Result<(), Error> {
        if !id.is_valid() {
            return Err(Error::InvalidProcess);
        }
        let h = self.slot(id.pid)?;
        h.closed = h.closed.max(id.generation);
        if h.observed
            .is_some_and(|old| old.generation == id.generation && old.launch != id.launch)
        {
            return Err(Error::InvalidProcess);
        }
        if h.live != Some(id) {
            return Err(Error::InvalidProcess);
        }
        h.live = None;
        self.live.remove(&id);
        Ok(())
    }

    pub(crate) fn tree_member(
        &self,
        rules: &Rules,
        id: ProcessId,
    ) -> Result<(App, Group, RouteId), Error> {
        let tree = self.known(id).ok_or(Error::UnknownOwner)?;
        let route = binding(rules, tree)
            .ok()
            .flatten()
            .ok_or(Error::UnknownOwner)?;
        Ok((tree.app, Group::Tree(tree.root), route))
    }

    // A barrier may still be needed after the root exits. A child's own
    // mandatory rule must never turn an unbound ancestor into a bound root.
    pub(crate) fn supports_guard(&self, rules: &Rules, group: Group, route: RouteId) -> bool {
        if self.supports(rules, group, route) {
            return true;
        }
        let Group::Tree(root) = group else {
            return false;
        };
        self.live.iter().any(|(&id, tree)| {
            tree.root == root
                && tree.controlled
                && self.known(id).is_some()
                && tree
                    .pinned
                    .as_ref()
                    .or_else(|| rules.apps.get(&tree.root_app))
                    == Some(&route)
        })
    }

    pub(crate) fn supports(&self, profile: &Rules, group: Group, route: RouteId) -> bool {
        match group {
            Group::Docker => profile.docker == route,
            Group::Tree(root) => self
                .known(root)
                .is_some_and(|tree| tree.root == root && binding(profile, tree) == Ok(Some(route))),
        }
    }
}

fn binding(profile: &Rules, tree: &Lineage) -> Result<Option<RouteId>, Block> {
    let mut selected = None;
    let mut add = |route: &RouteId| -> Result<(), Block> {
        if !tree.controlled {
            return Err(Block::Uncontrolled);
        }
        if selected.is_some_and(|id| id != *route) {
            return Err(Block::Conflict);
        }
        selected = Some(*route);
        Ok(())
    };
    // A user selector describes a standalone launch. Nested selectors
    // inherit the root. Mandatory bindings below still have veto power.
    if tree.has_tree_rule {
        if !matches!(tree.root_app, App::TreeRoot(_)) {
            return Err(Block::UnknownOwner);
        }
        add(tree
            .pinned
            .as_ref()
            .or_else(|| profile.apps.get(&tree.root_app))
            .ok_or(Block::UnknownOwner)?)?;
    }
    for app in &tree.apps {
        if let Some(route) = profile.apps.get(app) {
            add(route)?;
        }
    }
    if let Some(names) = &tree.custom {
        for (&app, id) in profile.apps.range(App::Custom(0)..=App::Custom(u32::MAX)) {
            if let App::Custom(key) = app {
                if names.contains(key, key) {
                    add(id)?;
                }
            }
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
    let tree = processes.known(id).ok_or(Block::UnknownOwner)?;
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
