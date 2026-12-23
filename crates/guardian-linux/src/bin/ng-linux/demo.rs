//! Fixed offline exercise. Work identifiers and bindings are demo inputs.
//! No transport inventory or proof of route readiness is returned to Runtime.
use super::output::{self, Row, Timing};
use guardian::{
    adapters::{Kind, Resource, Work},
    domain::*,
    guard::Binding,
    runtime::{Coordinator, OP_TIMEOUT_SECS},
    scenario::{self, A, B, C},
};
use guardian_linux::*;
use std::{
    fmt::Debug,
    io::{self, Write},
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

fn checked<T, E: Debug>(result: Result<T, E>) -> io::Result<T> {
    result.map_err(|e| io::Error::other(format!("ошибка операции Engine: {e:?}")))
}
fn require(ok: bool, message: &str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(message.to_owned()))
    }
}

struct Demo<'a> {
    executable: &'a Path,
    inventory: ResourceInventory,
    timing: Timing,
}

impl Demo<'_> {
    fn begin(&mut self, id: ResourceId, operation: Operation, sequence: u64) -> io::Result<Work> {
        let instance = self
            .inventory
            .get(id)
            .ok_or_else(|| io::Error::other("нет регистрации"))?
            .owner
            .instance;
        let now = self.timing.now();
        let work = Work {
            instance,
            operation,
            sequence,
            revision: sequence.into(),
            binding: None,
            lease: None,
            deadline: u128::from(now) + u128::from(OP_TIMEOUT_SECS),
            target: (operation != Operation::Inspect).then_some(Resource {
                instance,
                kind: Kind::Engine,
            }),
        };
        checked(self.inventory.begin(id, work, now))?;
        Ok(work)
    }

    fn read(&mut self, engine: &mut ManagedEngine, work: Work) -> io::Result<ProcessSample> {
        let start = Instant::now();
        let sample = checked(engine.observe(&self.inventory, work, self.timing.now()))?;
        self.timing.observe_ns += start.elapsed().as_nanos();
        self.timing.reads += 1;
        let start = Instant::now();
        let plan = self
            .inventory
            .reconcile(&sample.observation, self.timing.now());
        let result = self.inventory.apply(&sample.observation, self.timing.now());
        self.timing.reconcile_ns += start.elapsed().as_nanos();
        if plan != result || result.outcome != Outcome::Matches {
            return Err(io::Error::other(format!(
                "маршрут {}: {:?}, сверка {:?}",
                work.instance.route.0, sample.state, result.outcome
            )));
        }
        Ok(sample)
    }

    fn start(
        &mut self,
        instance: Instance,
        sequence: u64,
        roots: &[u32],
    ) -> io::Result<ManagedEngine> {
        let start = Instant::now();
        let id = checked(self.inventory.next_id())?;
        checked(self.inventory.register(
            id,
            ResourceKind::Route(Kind::Engine),
            ResourceOwner::route(instance),
        ))?;
        self.timing.register_ns += start.elapsed().as_nanos();
        self.timing.starts += 1;
        let work = self.begin(id, Operation::Start, sequence)?;
        let mut child = checked(ManagedEngine::spawn(
            &mut self.inventory,
            id,
            work,
            self.timing.now(),
            Command::new(self.executable).arg("__engine"),
        ))?;
        self.read(&mut child, work)?;
        for &root in roots {
            let binding = Binding {
                group: Group::Tree(scenario::pid(root)),
                generation: sequence,
            };
            checked(
                self.inventory
                    .attach(id, ResourceOwner::group(instance, binding)),
            )?;
        }
        Ok(child)
    }

    fn stop(&mut self, child: &mut ManagedEngine, sequence: u64) -> io::Result<ProcessSample> {
        let id = child.id();
        let bindings: Vec<_> = self
            .inventory
            .get(id)
            .ok_or_else(|| io::Error::other("нет Engine"))?
            .users()
            .collect();
        for binding in bindings {
            checked(
                self.inventory
                    .detach(id, ResourceOwner::group(child.owner().instance, binding)),
            )?;
        }
        let stop = self.begin(id, Operation::Stop, sequence)?;
        checked(child.request_exit(&self.inventory, stop, self.timing.now()))?;
        let status = child.wait_for_exit(Duration::from_secs(2))?;
        let sample = self.read(child, stop)?;
        require(
            status.success() && sample.state == ProcessState::Exited(status),
            "нештатное завершение Engine",
        )?;
        self.timing.reaped += 1;
        Ok(sample)
    }

    fn retire(&mut self, child: &ManagedEngine) -> io::Result<()> {
        checked(self.inventory.retire(child.id(), child.owner()))
    }

    fn row(&self, child: &mut ManagedEngine) -> io::Result<Row> {
        let r = self
            .inventory
            .get(child.id())
            .ok_or_else(|| io::Error::other("нет записи Engine"))?;
        let state = child.poll();
        let running = match (state, r.lifecycle) {
            (ProcessState::Running, Lifecycle::Present) => true,
            (ProcessState::Exited(s), Lifecycle::Absent) if s.success() => false,
            _ => {
                return Err(io::Error::other(format!(
                    "расхождение состояния Engine: {state:?}"
                )))
            }
        };
        Ok(Row {
            route: r.owner.instance.route.0,
            id: r.id.get(),
            pid: child.pid(),
            generation: r.owner.instance.generation,
            running,
            groups: r.users().count(),
        })
    }
}

pub fn run(executable: &Path, out: &mut impl Write, json: bool) -> io::Result<()> {
    // Obtain the same opaque session and route identities as the core, but
    // keep the demo's local work sequence separate from its executors.
    let coordinator = checked(Coordinator::deferred(scenario::profile()))?;
    let instance = |id| -> io::Result<Instance> {
        let mut i = checked(coordinator.state(id))?.instance;
        i.generation = 1;
        Ok(i)
    };
    let mut demo = Demo {
        executable,
        inventory: ResourceInventory::default(),
        timing: Timing::default(),
    };
    let mut a = demo.start(instance(A)?, 1, &[1, 2, 3])?;
    let mut b = demo.start(instance(B)?, 1, &[4, 5])?;
    let mut c = demo.start(instance(C)?, 1, &[6])?;
    let initial = [demo.row(&mut a)?, demo.row(&mut b)?, demo.row(&mut c)?];
    require(
        initial.map(|row| row.groups) == [3, 2, 1],
        "ошибка привязки групп",
    )?;
    if !json {
        output::initial(out, &initial)?;
    }

    let before = demo.inventory.snapshot();
    let one = Binding {
        group: Group::Tree(scenario::pid(1)),
        generation: 1,
    };
    checked(
        demo.inventory
            .detach(a.id(), ResourceOwner::group(a.owner().instance, one)),
    )?;
    let shared = demo.row(&mut a)?;
    require(
        shared.running && shared.groups == 2,
        "отключение группы повлияло на Engine",
    )?;
    let exit = demo.stop(&mut a, 2)?;
    let stopped = [demo.row(&mut a)?, demo.row(&mut b)?, demo.row(&mut c)?];
    require(
        stopped[1..] == initial[1..]
            && [b.id(), c.id()]
                .iter()
                .all(|id| demo.inventory.get(*id) == before.get(*id)),
        "изменились соседние ресурсы",
    )?;
    if !json {
        output::stopped(out, &stopped)?;
    }

    let mut next = a.owner().instance;
    next.generation = next
        .generation
        .checked_add(1)
        .ok_or_else(|| io::Error::other("исчерпано поколение"))?;
    let mut replacement = demo.start(next, 3, &[1, 2, 3])?;
    let current = demo.inventory.snapshot();
    let replay = demo.inventory.apply(&exit.observation, demo.timing.now());
    require(
        replay.outcome == Outcome::Stale && current == demo.inventory.snapshot(),
        "принят старый результат",
    )?;
    demo.retire(&a)?;
    let restarted = [
        demo.row(&mut replacement)?,
        demo.row(&mut b)?,
        demo.row(&mut c)?,
    ];
    require(
        restarted[1..] == initial[1..] && replacement.id() != a.id(),
        "ошибка перезапуска",
    )?;
    if !json {
        output::restarted(out, &restarted)?;
    }
    for (child, sequence) in [(&mut replacement, 4), (&mut b, 2), (&mut c, 2)] {
        demo.stop(child, sequence)?;
        demo.retire(child)?;
    }
    require(
        demo.inventory.snapshot().records().len() == 0 && demo.timing.starts == demo.timing.reaped,
        "не завершена очистка",
    )?;
    if json {
        output::json(out, &[initial, stopped, restarted], &demo.timing)
    } else {
        output::summary(out, &demo.timing)
    }
}
