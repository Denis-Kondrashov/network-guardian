//! The mutex covers short state transitions only. No command queue, no adapter
//! I/O under the lock. One work slot and one persistent executor per route.
use super::*;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Mutex, MutexGuard,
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
        let now = self.clock.now();
        if now > c.now {
            Self::tick(&mut c, now);
        }
        Ok(c)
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

pub struct Service {
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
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
        let mut service = Self {
            shared: Arc::new(Shared {
                clock,
                model: Mutex::new(c),
                closing: AtomicBool::new(false),
            }),
            threads: Vec::new(),
        };
        for id in routes {
            let shared = service.shared.clone();
            let mut adapter = factory(id);
            service.threads.push(
                thread::Builder::new()
                    .spawn(move || {
                        // An unrelated response leaves the current work pending
                        // until timeout. Never repeat its effect on every poll.
                        let mut last = None;
                        while !shared.closing.load(Ordering::Acquire) {
                            let work = match shared.lock() {
                                Ok(c) => c.state(id).ok().and_then(|s| s.work),
                                Err(_) => break,
                            };
                            let Some(work) = work.filter(|w| Some(*w) != last) else {
                                thread::park_timeout(POLL);
                                continue;
                            };
                            last = Some(work);
                            let ctx = Context {
                                shared: &shared,
                                work,
                            };
                            let report =
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    adapter.execute(work, &ctx)
                                }))
                                .unwrap_or(Err(Error::Executor));
                            let Ok(mut c) = shared.lock() else {
                                break;
                            };
                            // If a newer command won, its Inspect runs on this same
                            // executor after the old effect, before any new admission.
                            let accepted = c.complete(work, report).is_ok();
                            if let Some(binding) = work.binding {
                                let now = c.now;
                                let status = c
                                    .guard(id, binding.group)
                                    .ok()
                                    .flatten()
                                    .filter(|s| accepted && s.work == Some(work));
                                drop(c);
                                let _ =
                                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                        adapter.guard_completed(work, status, now);
                                    }));
                            }
                        }
                    })
                    .map_err(|_| Error::Executor)?,
            );
        }
        let shared = service.shared.clone();
        service.threads.push(
            thread::Builder::new()
                .spawn(move || {
                    while !shared.closing.load(Ordering::Acquire) {
                        if shared.lock().is_err() {
                            break;
                        }
                        thread::park_timeout(POLL);
                    }
                })
                .map_err(|_| Error::Executor)?,
        );
        Ok(service)
    }

    pub fn executors(&self) -> usize {
        self.threads
            .iter()
            .take(self.threads.len().saturating_sub(1))
            .filter(|t| !t.is_finished())
            .count()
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
            return c.swap(rules, changed);
        }
        self.shared.lock()?.command(id, expected, action)
    }

    pub fn version(&self) -> Result<Version, Error> {
        Ok(self.shared.lock()?.version())
    }
    pub fn register(&self, id: ProcessId, app: App, origin: Origin) -> Result<(), Error> {
        self.shared.lock()?.register(id, app, origin)
    }
    /// Register only a currently assigned root. A waiting, unbound gate
    /// must never become a known unbound process eligible for Direct.
    pub fn register_tree_root(&self, id: ProcessId, app: App, route: RouteId) -> Result<(), Error> {
        let mut c = self.shared.lock()?;
        if !c.rules.assigned(app, route) {
            return Err(Error::UnknownOwner);
        }
        c.register(id, app, Origin::Controlled)
    }

    /// Current policy and lineage only, independent of transport availability.
    pub fn tree_assignment(&self, id: ProcessId) -> Result<(Group, RouteId), Error> {
        let c = self.shared.lock()?;
        c.processes.tree_assignment(&c.rules, id)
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
        self.shared.lock()?.request_guard(id, binding, operation)
    }
    pub fn revoke(&self, id: RouteId) -> Result<(), Error> {
        self.shared.lock()?.revoke(id)
    }
    pub fn state(&self, id: RouteId) -> Result<State, Error> {
        self.shared.lock()?.state(id).copied()
    }
    pub fn decide(&self, flow: Flow<'_>) -> Result<Decision, Error> {
        Ok(self.shared.lock()?.decide(flow))
    }
    pub fn begin_probe(&self, id: RouteId) -> Result<Token, Error> {
        self.shared.lock()?.begin_probe(id)
    }
    pub fn finish_probe(&self, t: Token, p: Probe) -> Result<(), Error> {
        self.shared.lock()?.finish_probe(t, p)
    }
    pub fn fault(&self, i: Instance, f: Fault) -> Result<(), Error> {
        self.shared.lock()?.fault(i, f)
    }
    pub fn resource_lost(&self, i: Instance, f: Fault) -> Result<(), Error> {
        self.shared.lock()?.resource_lost(i, f)
    }

    /// Caller-owned shutdown, outside control. Rust cannot kill arbitrary threads.
    pub fn shutdown(&mut self, limit: Duration) -> Result<(), Error> {
        self.shared.closing.store(true, Ordering::Release);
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
