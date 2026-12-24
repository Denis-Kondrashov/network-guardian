//! Exercise the Service boundary without granting the test process network privileges.
use guardian::{
    adapters::{Inventory, Work},
    domain::{Error, Group, Operation},
    guard::{Binding, GuardEvidence, GuardState},
    runtime::{Adapter, Clock, Context, Coordinator, GuardStatus, Service},
    scenario::*,
};
use guardian_linux::guard_backend::{DisposableGuest, Failure};
use std::{
    sync::mpsc::{sync_channel, Receiver, SyncSender},
    time::{Duration, Instant},
};

const TIME: Duration = Duration::from_secs(3);
const GROUP: Binding = Binding {
    group: Group::Tree(IDE),
    generation: 3,
};

struct Completion {
    reply: SyncSender<(Work, Option<GuardStatus>)>,
    pause: Receiver<()>,
    delay_effect: bool,
}
impl Adapter for Completion {
    fn execute(&mut self, w: Work, _: &Context<'_>) -> Result<Inventory, Error> {
        if self.delay_effect && w.operation == Operation::Guard {
            self.reply.send((w, None)).unwrap();
            self.pause.recv_timeout(TIME).unwrap();
        }
        Inventory::guard_report(w, GuardEvidence::policy(GROUP, GuardState::Partial))
    }
    fn guard_completed(&mut self, w: Work, status: Option<GuardStatus>, _: u64) {
        self.reply.send((w, status)).unwrap();
        if !self.delay_effect {
            self.pause.recv_timeout(TIME).unwrap();
        }
    }
}

fn service(adapter: Completion) -> Service {
    let mut c = Coordinator::deferred(profile()).unwrap();
    register_apps(&mut c).unwrap();
    let mut slot = Some(adapter);
    Service::start(c, Clock::Live(Instant::now()), |route| {
        if route == A {
            Box::new(slot.take().unwrap())
        } else {
            Box::<Inventory>::default()
        }
    })
    .unwrap()
}

#[test]
fn completion_uses_accepted_status_and_does_not_hold_the_coordinator_lock() {
    let (reply, records) = sync_channel(1);
    let (resume, pause) = sync_channel(1);
    let mut service = service(Completion {
        reply,
        pause,
        delay_effect: false,
    });
    service.request_guard(A, GROUP, Operation::Guard).unwrap();
    let (w, status) = records.recv_timeout(TIME).unwrap();
    let before = Instant::now();
    assert_eq!(service.guard(A, GROUP.group).unwrap(), status);
    assert_eq!(status.unwrap().work, Some(w));
    assert!(status.unwrap().debt);
    assert!(service.state(B).unwrap().work.is_none());
    assert!(before.elapsed() < TIME / 2);
    resume.send(()).unwrap();
    service.shutdown(TIME).unwrap();
}

#[test]
fn cancelled_effect_has_no_accepted_status_and_cannot_consume_revoke() {
    let (reply, records) = sync_channel(1);
    let (resume, pause) = sync_channel(1);
    let mut service = service(Completion {
        reply,
        pause,
        delay_effect: true,
    });
    service.request_guard(A, GROUP, Operation::Guard).unwrap();
    let (old, _) = records.recv_timeout(TIME).unwrap();
    service.request_guard(A, GROUP, Operation::Revoke).unwrap();
    resume.send(()).unwrap();
    assert_eq!(records.recv_timeout(TIME).unwrap(), (old, None));
    let (new, status) = records.recv_timeout(TIME).unwrap();
    assert_eq!(new.operation, Operation::Revoke);
    assert_eq!(status.unwrap().work, Some(new));
    assert!(status.unwrap().debt);
    service.shutdown(TIME).unwrap();
}

#[test]
fn malformed_identity_cannot_authorize_the_system_adapter() {
    assert!(matches!(
        DisposableGuest::verify(&"1".repeat(36), &"/".repeat(32)),
        Err(Failure::Guest)
    ));
}
