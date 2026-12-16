use super::*;
use std::net::Ipv4Addr;

pub const FRESHNESS: u64 = 120;
const DELAYS: [u64; 6] = [1, 2, 5, 10, 30, 60];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Intent {
    Connected,
    Stopped,
    Temporary { group: Group, until: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Off,
    Starting,
    Checking,
    Available,
    Degraded,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recovery {
    Idle,
    Scheduled(Timer),
    Running,
    Rechecking,
    NeedsConfig,
    ClockExhausted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    Engine,
    Tun,
    Dns,
    Protection,
    Path,
    Offline,
    WrongExit,
    Expired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Probe {
    pub protection: Protection,
    pub engine: bool,
    pub tun: bool,
    pub dns: bool,
    pub exit: Option<Ipv4Addr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Token {
    pub(super) instance: Instance,
    sequence: u64,
    expires: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timer {
    pub(super) instance: Instance,
    pub due: u64,
    sequence: u64,
}

// Each simulated resource is identified by (owner, kind, successful creation count).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resources {
    pub owner: RouteId,
    pub starts: u64,
    pub tuns: u64,
    pub dns: u64,
    pub direct_closures: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub instance: Instance,
    pub intent: Intent,
    pub protection: Protection,
    pub transport: Transport,
    pub recovery: Recovery,
    pub resources: Resources,
    pub recoveries: u64,
    pub last_fault: Option<Fault>,
    pub valid_until: Option<u64>,
    expected_exit: Ipv4Addr,
    sequence: u64,
    pending: Option<Token>,
    dispatch_by: Option<u64>,
    backoff: usize,
    // Route generation at creation of each still-owned resource.
    engine: Option<u64>,
    tun: Option<u64>,
    dns: Option<u64>,
    replace_engine: bool,
    direct_open: bool,
}

impl State {
    pub(super) fn new(session: u64, route: RouteId, expected_exit: Ipv4Addr) -> Self {
        Self {
            instance: Instance {
                session,
                route,
                generation: 0,
            },
            intent: Intent::Stopped,
            protection: Protection::Unknown,
            transport: Transport::Off,
            recovery: Recovery::Idle,
            resources: Resources {
                owner: route,
                starts: 0,
                tuns: 0,
                dns: 0,
                direct_closures: 0,
            },
            recoveries: 0,
            last_fault: None,
            valid_until: None,
            expected_exit,
            sequence: 0,
            pending: None,
            dispatch_by: None,
            backoff: 0,
            engine: None,
            tun: None,
            dns: None,
            replace_engine: false,
            direct_open: false,
        }
    }

    pub(super) fn access(&self, now: u64) -> Access {
        match self.intent {
            Intent::Temporary { group, until } if now < until && self.direct_open => {
                Access::Exception(group)
            }
            Intent::Temporary { .. } | Intent::Stopped => Access::Deny(Block::Stopped),
            Intent::Connected if self.protection != Protection::Confirmed => {
                Access::Deny(Block::Protection)
            }
            Intent::Connected
                if self.transport == Transport::Available
                    && self.valid_until.is_some_and(|until| now < until)
                    && self.engine.is_some()
                    && self.tun.is_some()
                    && self.dns.is_some()
                    && !self.direct_open =>
            {
                Access::Ready
            }
            Intent::Connected => Access::Deny(Block::NotReady),
        }
    }

    pub(super) fn needs_cleanup(&self) -> bool {
        self.direct_open || (self.intent == Intent::Stopped && self.engine.is_some())
    }

    pub(super) fn resource_lost(
        &mut self,
        source: Instance,
        reason: Fault,
        now: u64,
    ) -> Result<(), Error> {
        let owner = match reason {
            Fault::Engine => self.engine,
            Fault::Tun => self.tun,
            Fault::Dns => self.dns,
            _ => None,
        };
        if source.session != self.instance.session || owner != Some(source.generation) {
            return Err(Error::StaleEvent);
        }
        if self.intent == Intent::Connected {
            self.fail(reason, now);
        } else {
            // Forget lost cached resources without reconnecting a stopped route.
            match reason {
                Fault::Tun => self.tun = None,
                Fault::Dns => self.dns = None,
                _ => return Err(Error::WrongState),
            }
        }
        Ok(())
    }

    fn invalidate(&mut self) {
        self.dispatch_by = None;
        self.pending = None;
        self.valid_until = None;
    }

    fn schedule(&mut self, now: u64) {
        if matches!(
            self.recovery,
            Recovery::Scheduled(_) | Recovery::NeedsConfig
        ) {
            return;
        }
        let Some(due) = now.checked_add(DELAYS[self.backoff]) else {
            self.recovery = Recovery::ClockExhausted;
            return;
        };
        self.sequence += 1;
        self.recovery = Recovery::Scheduled(Timer {
            instance: self.instance,
            due,
            sequence: self.sequence,
        });
        self.backoff = (self.backoff + 1).min(DELAYS.len() - 1);
    }

    pub(super) fn fail(&mut self, reason: Fault, now: u64) {
        self.invalidate();
        self.last_fault = Some(reason);
        self.transport = match reason {
            Fault::Path | Fault::Expired => Transport::Degraded,
            _ => Transport::Unavailable,
        };
        match reason {
            Fault::Engine => self.replace_engine = true,
            Fault::Tun => self.tun = None,
            Fault::Dns => self.dns = None,
            Fault::Protection => self.protection = Protection::Broken,
            Fault::WrongExit => self.recovery = Recovery::NeedsConfig,
            _ => (),
        }
        self.schedule(now);
    }

    pub(super) fn expire(&mut self, now: u64) {
        if self.pending.is_some_and(|p| now >= p.expires)
            || self.dispatch_by.is_some_and(|by| now >= by)
        {
            self.fail(Fault::Expired, now);
        } else if self.valid_until.is_some_and(|until| now >= until) {
            if self.pending.is_some() {
                // Only the previous evidence expired. Deny until the newer probe finishes.
                self.valid_until = None;
                self.transport = Transport::Checking;
            } else {
                self.fail(Fault::Expired, now);
            }
        }
    }

    fn await_probe(&mut self, now: u64) {
        self.dispatch_by = now.checked_add(FRESHNESS);
        if self.dispatch_by.is_some() {
            self.transport = Transport::Starting;
            self.recovery = Recovery::Rechecking;
        } else {
            self.transport = Transport::Unavailable;
            self.recovery = Recovery::ClockExhausted;
        }
    }

    pub(super) fn begin(&mut self, now: u64) -> Result<Token, Error> {
        if self.pending.is_some()
            || !matches!(self.transport, Transport::Starting | Transport::Available)
        {
            return Err(Error::WrongState);
        }
        let expires = now.checked_add(FRESHNESS).ok_or(Error::Clock)?;
        self.sequence += 1;
        let token = Token {
            instance: self.instance,
            sequence: self.sequence,
            expires,
        };
        self.dispatch_by = None;
        self.pending = Some(token);
        if self.transport == Transport::Starting {
            self.transport = Transport::Checking;
        }
        self.recovery = Recovery::Rechecking;
        Ok(token)
    }

    pub(super) fn finish(&mut self, token: Token, proof: Probe, now: u64) -> Result<(), Error> {
        if self.pending != Some(token) || now >= token.expires {
            return Err(Error::StaleEvent);
        }
        self.pending = None;
        // Preserve all local losses, even if the same observation failed several checks.
        self.replace_engine |= !proof.engine;
        if !proof.tun {
            self.tun = None;
        }
        if !proof.dns {
            self.dns = None;
        }
        let fault = if proof.exit.is_some_and(|exit| exit != self.expected_exit) {
            Some(Fault::WrongExit)
        } else if proof.protection != Protection::Confirmed {
            Some(Fault::Protection)
        } else if !proof.engine {
            Some(Fault::Engine)
        } else if !proof.tun {
            Some(Fault::Tun)
        } else if !proof.dns {
            Some(Fault::Dns)
        } else if proof.exit.is_none() {
            Some(Fault::Path)
        } else {
            None
        };
        if let Some(reason) = fault {
            self.fail(reason, now);
        } else {
            self.valid_until = Some(token.expires);
            self.recovery = Recovery::Idle;
            self.transport = Transport::Available;
            self.last_fault = None;
            self.backoff = 0;
        }
        self.protection = proof.protection;
        Ok(())
    }

    pub(super) fn stop(
        &mut self,
        engine: &mut impl Engine,
        network: &mut impl NetworkIsolation,
    ) -> Result<(), Error> {
        self.invalidate();
        self.instance.generation += 1;
        self.intent = Intent::Stopped;
        self.protection = Protection::Unknown;
        self.transport = Transport::Off;
        self.recovery = Recovery::Idle;
        self.backoff = 0;
        self.replace_engine = false;
        self.last_fault = None;
        if self.direct_open {
            network.close_direct(self.instance.route)?;
            self.resources.direct_closures += 1;
            self.direct_open = false;
        }
        if self.engine.is_some() {
            engine.stop(self.instance.route)?;
            self.engine = None;
        }
        Ok(())
    }

    pub(super) fn grant(&mut self, group: Group, until: u64) {
        self.intent = Intent::Temporary { group, until };
        self.direct_open = true;
    }

    pub(super) fn connect(
        &mut self,
        engine: &mut impl Engine,
        network: &mut impl NetworkIsolation,
        now: u64,
    ) -> Result<(), Error> {
        if self.needs_cleanup() {
            self.stop(engine, network)?;
        }
        self.intent = Intent::Connected;
        self.prepare(engine, network, now)
    }

    pub(super) fn repair(
        &mut self,
        timer: Timer,
        engine: &mut impl Engine,
        network: &mut impl NetworkIsolation,
        now: u64,
    ) -> Result<(), Error> {
        if self.recovery != Recovery::Scheduled(timer) {
            return Err(Error::StaleEvent);
        }
        if now < timer.due {
            return Err(Error::WrongState);
        }
        self.recoveries += 1;
        self.prepare(engine, network, now)
    }

    fn prepare(
        &mut self,
        engine: &mut impl Engine,
        network: &mut impl NetworkIsolation,
        now: u64,
    ) -> Result<(), Error> {
        self.invalidate();
        if now.checked_add(FRESHNESS).is_none() {
            self.recovery = Recovery::ClockExhausted;
            self.transport = Transport::Unavailable;
            return Err(Error::Clock);
        }
        self.recovery = Recovery::Running;
        if self.engine.is_none() || self.replace_engine || self.tun.is_none() || self.dns.is_none()
        {
            self.instance.generation += 1;
            self.protection = Protection::Unknown;
        }
        if let Err(err) = self.provision(engine, network) {
            self.transport = Transport::Unavailable;
            self.schedule(now);
            return Err(err);
        }
        self.await_probe(now);
        Ok(())
    }

    fn provision(
        &mut self,
        engine: &mut impl Engine,
        network: &mut impl NetworkIsolation,
    ) -> Result<(), Error> {
        if self.replace_engine {
            engine.stop(self.instance.route)?;
            self.engine = None;
            self.replace_engine = false;
        }
        if self.tun.is_none() {
            network.create_tun(self.instance)?;
            self.resources.tuns += 1;
            self.tun = Some(self.instance.generation);
        }
        if self.dns.is_none() {
            network.create_dns(self.instance)?;
            self.resources.dns += 1;
            self.dns = Some(self.instance.generation);
        }
        if self.engine.is_none() {
            engine.start(self.instance)?;
            self.resources.starts += 1;
            self.engine = Some(self.instance.generation);
        }
        Ok(())
    }

    pub(super) fn supersede_events(&mut self, now: u64) {
        if let Recovery::Scheduled(timer) = &mut self.recovery {
            self.sequence += 1;
            timer.sequence = self.sequence;
        }
        if self.pending.take().is_some() {
            self.valid_until = None;
            self.await_probe(now);
        }
    }

    pub(super) fn recheck(&mut self, now: u64) {
        self.supersede_events(now);
        self.invalidate();
        self.protection = Protection::Unknown;
        if matches!(
            self.transport,
            Transport::Available | Transport::Checking | Transport::Starting
        ) {
            self.await_probe(now);
        }
    }
}
