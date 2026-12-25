//! The mutex covers short state transitions only. No command queue, no adapter
//! I/O under the lock. One work slot and one persistent executor per route.
use super::*;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Condvar, Mutex, MutexGuard,
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const POLL: Duration = Duration::from_millis(1);

#[derive(Clone)]
pub enum Clock {
    Live(Instant),
    Manual(Arc<AtomicU64>),
}

impl Clock {
    pub fn now(&self) -> u64 {
        match self {
            Self::Live(epoch) => epoch.elapsed().as_secs(),
            Self::Manual(value) => value.load(Ordering::Acquire),
        }
    }
}

struct Shared {
    clock: Clock,
    model: Mutex<Coordinator>,
    closing: AtomicBool,
    changed: Condvar,
    trees_only: bool,
    wakeups: AtomicU64,
}

impl Shared {
    fn tick(c: &mut Coordinator, now: u64) {
        // Per-route errors are sticky in State. They must not silence other timers.
        let _ = c.advance(now);
        for s in c.routes.values_mut() {
            if let Recovery::Scheduled(timer) = s.recovery {
                if timer.due <= now {
                    if let Err(e) = s.repair(timer, now) {
                        s.error = Some(e);
                    }
                }
            }
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, Coordinator>, Error> {
        if self.closing.load(Ordering::Acquire) {
            return Err(Error::Executor);
        }
        let mut c = self.model.lock().map_err(|_| Error::Executor)?;
        if self.closing.load(Ordering::Acquire) {
            return Err(Error::Executor);
        }
        let now = self.clock.now();
        if now > c.now {
            Self::tick(&mut c, now);
            self.changed.notify_all();
        }
        Ok(c)
    }

    fn update<T>(&self, f: impl FnOnce(&mut Coordinator) -> Result<T, Error>) -> Result<T, Error> {
        let mut c = self.lock()?;
        let result = f(&mut c);
        // An error can still cancel work or leave cleanup pending.
        self.changed.notify_all();
        result
    }

    fn wait_for_work(&self, id: RouteId, last: Option<Work>) -> Option<Work> {
        loop {
            let c = self.lock().ok()?;
            if let Some(work) = c.state(id).ok()?.work.filter(|w| Some(*w) != last) {
                return Some(work);
            }
            drop(self.changed.wait(c).ok()?);
            self.wakeups.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn timers(&self) {
        while let Ok(c) = self.lock() {
            let next = c.routes.values().filter_map(State::next_deadline).min();
            let Some(due) = next else {
                if self.changed.wait(c).is_err() {
                    break;
                }
                self.wakeups.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            let wait = match &self.clock {
                Clock::Live(epoch) => Duration::from_secs(due).saturating_sub(epoch.elapsed()),
                // An externally advanced atomic clock has no notification channel.
                Clock::Manual(_) => POLL,
            };
            if self.changed.wait_timeout(c, wait).is_err() {
                break;
            }
            self.wakeups.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// A cooperative adapter can poll while doing bounded work.
pub struct Context<'a> {
    shared: &'a Shared,
    work: Work,
}
impl Context<'_> {
    pub fn now(&self) -> u64 {
        self.shared.clock.now()
    }
    pub fn cancelled(&self) -> bool {
        self.shared.closing.load(Ordering::Acquire)
            || self
                .shared
                .lock()
                .ok()
                .and_then(|c| c.state(self.work.instance.route).ok()?.work)
                != Some(self.work)
    }
}

pub trait Adapter: Send + 'static {
    fn execute(&mut self, work: Work, ctx: &Context<'_>) -> Result<Inventory, Error>;

    /// Runs on the same route executor, outside the model lock. None means
    /// the guard reply was superseded or rejected, never a successful effect.
    fn guard_completed(&mut self, _work: Work, _status: Option<GuardStatus>, _now: u64) {}
}
impl Adapter for Inventory {
    fn execute(&mut self, w: Work, ctx: &Context<'_>) -> Result<Self, Error> {
        if ctx.cancelled() {
            return Err(Error::Cancelled);
        }
        self.apply(w, ctx.now())
    }
}

/// A non-owning command endpoint. Shutdown of the owner invalidates all clones.
#[derive(Clone)]
pub struct ServiceClient {
    shared: Arc<Shared>,
}

pub struct Service {
    client: ServiceClient,
    threads: Vec<JoinHandle<()>>,
}

impl std::ops::Deref for Service {
    type Target = ServiceClient;
    fn deref(&self) -> &Self::Target {
        &self.client
    }
}

impl Service {
    /// Attaching executors cannot attest to a previous adapter's inventory.
    /// Reconcile before allowing a new probe. Never carry over direct consent.
    pub fn start(
        mut c: Coordinator,
        clock: Clock,
        mut factory: impl FnMut(RouteId) -> Box<dyn Adapter>,
    ) -> Result<Self, Error> {
        let now = clock.now();
        if c.model.is_some() || now < c.now {
            return Err(Error::WrongState);
        }
        Shared::tick(&mut c, now);
        for state in c.routes.values_mut() {
            let result = if let Some(guards) = c.guards.get_mut(&state.instance.route) {
                guards.recheck(state);
                guards.dispatch(state, &mut c.version, now)
            } else if state.grant_pending_or_active() {
                Coordinator::invalidate_commands(&mut c.version, state);
                state.stop(None, now)
            } else if state.work.is_none()
                && matches!(
                    state.transport,
                    Transport::Starting | Transport::Checking | Transport::Available
                )
            {
                Coordinator::invalidate_commands(&mut c.version, state);
                state.recheck(now)
            } else {
                continue;
            };
            if let Err(error) = result {
                state.error = Some(error);
            }
        }
        let routes: Vec<_> = c.routes.keys().copied().collect();
        let trees_only = c.specs.is_empty();
        let mut service = Self {
            client: ServiceClient {
                shared: Arc::new(Shared {
                    clock,
                    model: Mutex::new(c),
                    closing: AtomicBool::new(false),
                    changed: Condvar::new(),
                    trees_only,
                    wakeups: AtomicU64::new(0),
                }),
            },
            threads: Vec::new(),
        };
        let shared = service.shared.clone();
        service.threads.push(
            thread::Builder::new()
                .spawn(move || shared.timers())
                .map_err(|_| Error::Executor)?,
        );
        for id in routes {
            service.executor(id, factory(id))?;
        }
        Ok(service)
    }

    fn executor(&mut self, id: RouteId, mut adapter: Box<dyn Adapter>) -> Result<(), Error> {
        let shared = self.shared.clone();
        self.threads.push(
            thread::Builder::new()
                .spawn(move || {
                    // An unrelated response leaves the current work pending
                    // until timeout. Never repeat its effect after a wake.
                    let mut last = None;
                    while let Some(work) = shared.wait_for_work(id, last) {
                        last = Some(work);
                        let ctx = Context {
                            shared: &shared,
                            work,
                        };
                        let report = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            adapter.execute(work, &ctx)
                        }))
                        .unwrap_or(Err(Error::Executor));
                        let Ok(mut c) = shared.lock() else {
                            break;
                        };
                        // If a newer command won, its Inspect runs on this same
                        // executor after the old effect, before any new admission.
                        let accepted = c.complete(work, report).is_ok();
                        shared.changed.notify_all();
                        if let Some(binding) = work.binding {
                            let now = c.now;
                            let status = c
                                .guard(id, binding.group)
                                .ok()
                                .flatten()
                                .filter(|s| accepted && s.work == Some(work));
                            drop(c);
                            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                adapter.guard_completed(work, status, now);
                            }));
                        }
                    }
                })
                .map_err(|_| Error::Executor)?,
        );
        Ok(())
    }

    /// Empty deferred coordinator. No server, transport, grant or synthetic Docker rule.
    pub fn trees() -> Result<Self, Error> {
        let source = std::fs::File::open("/dev/urandom").map_err(|_| Error::SessionExhausted)?;
        let core = Coordinator::from_parts(policy::Rules::engine_only(), vec![], vec![], source)?;
        Self::start(core, Clock::Live(Instant::now()), |_| unreachable!())
    }

    /// Publish admissions for future roots only. Existing slots and guard debt
    /// survive removal. On spawn failure extra empty slots are safe to reuse.
    pub fn configure_trees(
        &mut self,
        routes: BTreeSet<RouteId>,
        apps: BTreeMap<App, RouteId>,
        mut factory: impl FnMut(RouteId) -> Box<dyn Adapter>,
    ) -> Result<(), Error> {
        if !self.shared.trees_only
            || routes.contains(&RouteId('\0'))
            || apps
                .iter()
                .any(|(a, r)| !matches!(a, App::TreeRoot(n) if *n != 0) || !routes.contains(r))
        {
            return Err(Error::Unsupported);
        }
        let rules = Arc::new(policy::Rules::tree_rules(apps));
        for route in routes {
            let mut c = self.shared.lock()?;
            if c.routes.contains_key(&route) {
                continue;
            }
            let state = State::new(c.version.session, route, std::net::Ipv4Addr::UNSPECIFIED);
            c.routes.insert(route, state);
            c.guards.insert(route, Guards::default());
            drop(c);
            if let Err(e) = self.executor(route, factory(route)) {
                let mut c = self.shared.lock()?;
                c.routes.remove(&route);
                c.guards.remove(&route);
                return Err(e);
            }
        }
        let mut c = self.shared.lock()?;
        c.rules = rules;
        Ok(())
    }

    pub fn client(&self) -> ServiceClient {
        self.client.clone()
    }

    /// Returns from executor and timer waits, including spurious wakes.
    pub fn wakeups(&self) -> u64 {
        self.shared.wakeups.load(Ordering::Relaxed)
    }

    pub fn executors(&self) -> usize {
        self.threads
            .iter()
            .skip(1)
            .filter(|t| !t.is_finished())
            .count()
    }
}

impl ServiceClient {
    /// Fence a local observation against a completed Inspect. Its original
    /// deadline is an upper bound, never a new transport permission.
    pub fn inspection_time(&self, work: Work) -> Result<u64, Error> {
        let c = self.shared.lock()?;
        let binding = work.binding.ok_or(Error::StaleEvent)?;
        let route = work.instance.route;
        let status = c.guard(route, binding.group)?.ok_or(Error::StaleEvent)?;
        if work.operation != Operation::Inspect
            || c.state(route)?.instance != work.instance
            || status.work != Some(work)
            || status.operation != work.operation
            || status.evidence.binding != binding
            || status.evidence.state != crate::guard::GuardState::Confirmed
            || status.error.is_some()
            || status.debt
        {
            return Err(Error::StaleEvent);
        }
        if u128::from(c.now) >= work.deadline {
            return Err(Error::Timeout);
        }
        Ok(c.now)
    }

    pub fn command(&self, id: u64, expected: Version, action: Action) -> Result<(), Error> {
        if let Action::Replace(candidate) = action {
            let (old, servers, specs) = {
                let c = self.shared.lock()?;
                (c.rules.clone(), c.servers.clone(), c.specs.clone())
            };
            let rules = Arc::new(candidate.compile()?);
            if candidate.servers != *servers || candidate.routes != *specs {
                return Err(Error::TopologyChange);
            }
            let changed = old.changes(&rules);
            let mut c = self.shared.lock()?;
            if !Arc::ptr_eq(&old, &c.rules) {
                return Err(Error::StaleVersion);
            }
            c.accept(id, expected, None)?;
            let result = c.swap(rules, changed);
            self.shared.changed.notify_all();
            return result;
        }
        self.shared.update(|c| c.command(id, expected, action))
    }

    pub fn version(&self) -> Result<Version, Error> {
        Ok(self.shared.lock()?.version())
    }
    pub fn register(&self, id: ProcessId, app: App, origin: Origin) -> Result<(), Error> {
        if self.shared.trees_only && !matches!(origin, Origin::Child(_)) {
            return Err(Error::Unsupported);
        }
        self.shared.lock()?.register(id, app, origin)
    }
    /// Register only a currently assigned root. A waiting, unbound gate
    /// must never become a known unbound process eligible for Direct.
    pub fn register_tree_root(&self, id: ProcessId, app: App, route: RouteId) -> Result<(), Error> {
        let mut c = self.shared.lock()?;
        if !c.rules.assigned(app, route) {
            return Err(Error::UnknownOwner);
        }
        if self.shared.trees_only {
            return c.processes.register_pinned(id, app, route);
        }
        c.register(id, app, Origin::Controlled)
    }

    pub fn exec_tree_child(&self, id: ProcessId, app: App) -> Result<(), Error> {
        self.shared.lock()?.processes.exec_tree_child(id, app)
    }

    /// Current policy and lineage only, independent of transport availability.
    pub fn tree_assignment(&self, id: ProcessId) -> Result<(Group, RouteId), Error> {
        self.tree_member(id).map(|(_, group, route)| (group, route))
    }

    pub fn tree_member(&self, id: ProcessId) -> Result<(App, Group, RouteId), Error> {
        let c = self.shared.lock()?;
        c.processes.tree_member(&c.rules, id)
    }

    pub fn exit(&self, id: ProcessId) -> Result<(), Error> {
        self.shared.lock()?.exit(id)
    }
    pub fn guard(&self, id: RouteId, group: Group) -> Result<Option<GuardStatus>, Error> {
        self.shared.lock()?.guard(id, group)
    }
    pub fn request_guard(
        &self,
        id: RouteId,
        binding: Binding,
        operation: Operation,
    ) -> Result<(), Error> {
        self.shared
            .update(|c| c.request_guard(id, binding, operation))
    }
    pub fn revoke(&self, id: RouteId) -> Result<(), Error> {
        self.shared.update(|c| c.revoke(id))
    }
    pub fn state(&self, id: RouteId) -> Result<State, Error> {
        self.shared.lock()?.state(id).copied()
    }
    pub fn decide(&self, flow: Flow<'_>) -> Result<Decision, Error> {
        Ok(self.shared.lock()?.decide(flow))
    }
    pub fn begin_probe(&self, id: RouteId) -> Result<Token, Error> {
        self.shared.update(|c| c.begin_probe(id))
    }
    pub fn finish_probe(&self, t: Token, p: Probe) -> Result<(), Error> {
        self.shared.update(|c| c.finish_probe(t, p))
    }
    pub fn fault(&self, i: Instance, f: Fault) -> Result<(), Error> {
        self.shared.update(|c| c.fault(i, f))
    }
    pub fn resource_lost(&self, i: Instance, f: Fault) -> Result<(), Error> {
        self.shared.update(|c| c.resource_lost(i, f))
    }
}
impl Service {
    /// Caller-owned shutdown, outside control. Rust cannot kill arbitrary threads.
    pub fn shutdown(&mut self, limit: Duration) -> Result<(), Error> {
        {
            let _lock = self.shared.model.lock().unwrap_or_else(|e| e.into_inner());
            self.shared.closing.store(true, Ordering::Release);
            self.shared.changed.notify_all();
        }
        let start = Instant::now();
        while self.threads.iter().any(|t| !t.is_finished()) {
            if start.elapsed() >= limit {
                return Err(Error::Timeout);
            }
            thread::park_timeout(POLL);
        }
        for t in self.threads.drain(..) {
            t.join().map_err(|_| Error::Executor)?;
        }
        Ok(())
    }
}
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.shutdown(Duration::from_secs(3));
    }
}
