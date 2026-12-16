//! Shared synthetic fixture. All addresses are data, never connection targets.
use crate::{adapters::*, domain::*, policy::Profile, runtime::*};
use std::net::Ipv4Addr;

pub type Controller = Coordinator<ModelEngine, ModelNetwork>;
pub const A: RouteId = RouteId('A');
pub const B: RouteId = RouteId('B');
pub const C: RouteId = RouteId('C');

pub const fn pid(n: u32) -> ProcessId {
    ProcessId {
        pid: n,
        launch: n as u64,
        generation: 1,
    }
}
pub const CHROME: ProcessId = pid(1);
pub const FIREFOX: ProcessId = pid(2);
pub const IDE: ProcessId = pid(3);
pub const TERMINAL: ProcessId = pid(4);
pub const IDE_GIT: ProcessId = pid(5);
pub const GIT: ProcessId = pid(6);

pub fn profile() -> Profile {
    Profile {
        servers: (1..=3)
            .map(|n| Server {
                id: ServerId(n),
                exit: Ipv4Addr::new(192, 0, 2, n as u8),
            })
            .collect(),
        routes: [A, B, C]
            .into_iter()
            .zip(1..)
            .map(|(id, n)| RouteSpec {
                id,
                hops: vec![ServerId(n)],
            })
            .collect(),
        apps: vec![(App::Chrome, A), (App::Firefox, B), (App::Ide, A)],
        docker: C,
        sites: vec![("example.test".into(), B)],
    }
}

pub fn setup() -> Result<Controller, Error> {
    let mut c = Controller::new(profile(), ModelEngine::default(), ModelNetwork::default())?;
    register_apps(&mut c)?;
    Ok(c)
}

pub fn register_apps<E: Engine, N: NetworkIsolation>(
    c: &mut Coordinator<E, N>,
) -> Result<(), Error> {
    for (id, app, origin) in [
        (CHROME, App::Chrome, Origin::Controlled),
        (FIREFOX, App::Firefox, Origin::Controlled),
        (IDE, App::Ide, Origin::Controlled),
        (TERMINAL, App::Terminal, Origin::Child(IDE)),
        (IDE_GIT, App::Git, Origin::Child(TERMINAL)),
        (GIT, App::Git, Origin::External),
    ] {
        c.register(id, app, origin)?;
    }
    Ok(())
}

pub fn process(id: ProcessId) -> Flow<'static> {
    request(Owner::Process(id))
}
pub fn request(owner: Owner) -> Flow<'static> {
    Flow {
        owner,
        destination: Destination::OutsideRules,
        denied: false,
    }
}
pub fn flow(id: ProcessId, destination: Destination<'_>) -> Flow<'_> {
    Flow {
        destination,
        ..process(id)
    }
}

pub fn issue<E: Engine, N: NetworkIsolation>(
    c: &mut Coordinator<E, N>,
    action: Action,
) -> Result<(), Error> {
    c.command(
        c.last_command().checked_add(1).ok_or(Error::Replay)?,
        c.version(),
        action,
    )
}

pub fn healthy(id: RouteId) -> Probe {
    Probe {
        protection: Protection::Confirmed,
        engine: true,
        tun: true,
        dns: true,
        exit: match id {
            A => Some(Ipv4Addr::new(192, 0, 2, 1)),
            B => Some(Ipv4Addr::new(192, 0, 2, 2)),
            C => Some(Ipv4Addr::new(192, 0, 2, 3)),
            _ => None,
        },
    }
}

pub fn confirm<E: Engine, N: NetworkIsolation>(
    c: &mut Coordinator<E, N>,
    id: RouteId,
) -> Result<(), Error> {
    let token = c.begin_probe(id)?;
    c.finish_probe(token, healthy(id))
}

pub fn start_ready<E: Engine, N: NetworkIsolation>(
    c: &mut Coordinator<E, N>,
    id: RouteId,
) -> Result<(), Error> {
    issue(c, Action::Connect(id))?;
    confirm(c, id)
}

pub fn retry_due<E: Engine, N: NetworkIsolation>(
    c: &mut Coordinator<E, N>,
    id: RouteId,
) -> Result<(), Error> {
    let timer = c.timer(id)?;
    c.advance(timer.due.max(c.now()))?;
    c.retry(timer)
}

pub fn delivery(decision: Decision, silent: Option<RouteId>) -> bool {
    match decision {
        Decision::Via(route, _) => Some(route) != silent,
        Decision::Direct(_) => true,
        Decision::Block(_) => false,
    }
}
