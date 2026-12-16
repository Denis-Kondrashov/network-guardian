use guardian::{domain::*, runtime::*, scenario::*};
use std::fmt::Write as _;
use std::io::Write as _;
use std::process::ExitCode;

const BANNER: &str = "СИМУЛЯЦИЯ · Сетевая защита ОС не активирована";

pub fn run() -> ExitCode {
    let mut report = Report::default();
    let _ = writeln!(report.output, "{BANNER}");
    if let Err(error) = report.scenario() {
        let _ = writeln!(std::io::stderr(), "Ошибка контроллера — {error:?}");
        report.violations += 1;
    }
    let _ = writeln!(report.output, "Нарушений — {}", report.violations);
    let _ = writeln!(
        report.output,
        "Проверена локальная модель. Xray, TUN, DNS и внешний трафик ОС не испытывались."
    );
    let _ = writeln!(report.output, "{BANNER}");
    let mut out = std::io::stdout().lock();
    if out
        .write_all(report.output.as_bytes())
        .and_then(|_| out.flush())
        .is_err()
    {
        return ExitCode::FAILURE;
    }
    if report.violations == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[derive(Default)]
struct Report {
    violations: usize,
    output: String,
}

impl Report {
    fn check(&mut self, pass: bool, description: &str) {
        if !pass {
            self.violations += 1;
            let _ = writeln!(std::io::stderr(), "Нарушение — {description}");
        }
    }

    fn route(&mut self, c: &Controller, label: &str, flow: Flow<'_>, expected: Decision) {
        let decision = c.decide(flow);
        let _ = writeln!(self.output, "{label} → {}", describe(decision));
        self.check(decision == expected, label);
    }

    fn blocked(&mut self, c: &Controller, label: &str, flow: Flow<'_>) {
        let decision = c.decide(flow);
        let _ = writeln!(self.output, "{label} → {}", describe(decision));
        self.check(matches!(decision, Decision::Block(_)), label);
    }

    fn scenario(&mut self) -> Result<(), Error> {
        let mut c = setup()?;
        let docker = request(Owner::Docker);
        let _ = writeln!(self.output, "1. Запуск и подтверждение готовности");
        for (id, flow) in [(A, process(CHROME)), (B, process(FIREFOX)), (C, docker)] {
            issue(&mut c, Action::Connect(id))?;
            show(&mut self.output, c.state(id)?);
            self.blocked(&c, "До подтверждения", flow);
            confirm(&mut c, id)?;
            show(&mut self.output, c.state(id)?);
            self.check(c.state(id)?.transport == Transport::Available, "готовность");
        }
        let b = *c.state(B)?;
        let docker_state = *c.state(C)?;
        let _ = writeln!(self.output, "2. Правила приложений, деревьев и сайтов");
        let site = Destination::Confirmed("example.test");
        for (name, flow, expected) in [
            ("Chrome", process(CHROME), Decision::Via(A, Path::Tree)),
            ("Firefox", process(FIREFOX), Decision::Via(B, Path::Tree)),
            ("VS Code", process(IDE), Decision::Via(A, Path::Tree)),
            (
                "Git из VS Code",
                process(IDE_GIT),
                Decision::Via(A, Path::Tree),
            ),
            ("Docker", docker, Decision::Via(C, Path::Docker)),
            (
                "Обычный Git",
                process(GIT),
                Decision::Direct(Direct::Unbound),
            ),
            (
                "Git → example.test",
                flow(GIT, site),
                Decision::Via(B, Path::Site),
            ),
            (
                "Chrome → example.test",
                flow(CHROME, site),
                Decision::Via(A, Path::Tree),
            ),
        ] {
            self.route(&c, name, flow, expected);
        }

        let _ = writeln!(self.output, "3. Молчаливый отказ VPS A");
        let before = *c.state(A)?;
        let token = c.begin_probe(A)?;
        let path = c.decide(process(CHROME));
        let delivered = delivery(path, Some(A));
        let _ = writeln!(
            self.output,
            "До распознавания — {}, доставка — {}, запусков A — {}",
            describe(path),
            yes_no(delivered),
            before.resources.starts
        );
        self.check(
            path == Decision::Via(A, Path::Tree) && !delivered,
            "потеря доставки на A",
        );
        c.finish_probe(
            token,
            Probe {
                exit: None,
                ..healthy(A)
            },
        )?;
        self.blocked(&c, "После распознавания, Chrome", process(CHROME));
        self.blocked(&c, "Git из VS Code", process(IDE_GIT));
        self.route(
            &c,
            "Firefox",
            process(FIREFOX),
            Decision::Via(B, Path::Tree),
        );
        self.route(&c, "Docker", docker, Decision::Via(C, Path::Docker));
        retry_due(&mut c, A)?;
        confirm(&mut c, A)?;
        show(&mut self.output, c.state(A)?);
        self.check(
            c.state(A)?.resources == before.resources,
            "перезапуск при отказе VPS",
        );

        let _ = writeln!(self.output, "4. Раздельное восстановление движка и TUN");
        for fault in [Fault::Engine, Fault::Tun] {
            let previous = *c.state(A)?;
            let late = c.begin_probe(A)?;
            c.fault(previous.instance, fault)?;
            show(&mut self.output, c.state(A)?);
            self.blocked(&c, "На время отказа", process(CHROME));
            retry_due(&mut c, A)?;
            let stale = c.finish_probe(late, healthy(A));
            let _ = writeln!(self.output, "Запоздалая проверка → {stale:?}");
            self.check(stale == Err(Error::StaleEvent), "старая проверка");
            self.blocked(&c, "До новой проверки", process(CHROME));
            confirm(&mut c, A)?;
            let current = c.state(A)?;
            show(&mut self.output, current);
            let mut expected = previous.resources;
            if fault == Fault::Engine {
                expected.starts += 1;
            } else {
                expected.tuns += 1;
            }
            self.check(
                current.resources == expected
                    && current.instance.generation > previous.instance.generation,
                "ресурсы A",
            );
            self.route(
                &c,
                "Связь восстановлена",
                process(CHROME),
                Decision::Via(A, Path::Tree),
            );
            self.neighbors(&c, b, docker_state)?;
        }

        let _ = writeln!(
            self.output,
            "5. Ручная остановка и временный выбор для Chrome"
        );
        issue(&mut c, Action::Stop(A))?;
        self.blocked(&c, "Остановка с блокировкой", process(CHROME));
        let until = c.now() + 5;
        issue(&mut c, Action::AllowDirect(A, Group::Tree(CHROME), until))?;
        self.route(
            &c,
            "Явное исключение Chrome на 5 с",
            process(CHROME),
            Decision::Direct(Direct::Temporary),
        );
        self.blocked(&c, "VS Code", process(IDE));
        c.advance(until)?;
        self.blocked(&c, "Срок истёк, Chrome", process(CHROME));
        self.check(
            c.state(A)?.resources.direct_closures == 1,
            "закрытие прямых соединений",
        );
        self.neighbors(&c, b, docker_state)
    }

    fn neighbors(&mut self, c: &Controller, b: State, docker: State) -> Result<(), Error> {
        for saved in [b, docker] {
            let id = saved.instance.route;
            let same = *c.state(id)? == saved;
            let _ = writeln!(
                self.output,
                "{} — состояние и ресурсы сохранены — {}",
                id.0,
                yes_no(same)
            );
            self.check(same, "независимость маршрутов");
        }
        Ok(())
    }
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "да"
    } else {
        "нет"
    }
}

fn describe(decision: Decision) -> String {
    match decision {
        Decision::Via(id, path) => {
            let reason = match path {
                Path::Tree => "дерево приложения",
                Path::Site => "правило сайта",
                Path::Docker => "общая политика Docker",
            };
            format!("Via({}) · {reason}", id.0)
        }
        Decision::Direct(Direct::Unbound) => "Direct · нет применимого правила".into(),
        Decision::Direct(Direct::Temporary) => "Direct · временное разрешение пользователя".into(),
        Decision::Block(reason) => format!("Block({reason:?})"),
    }
}

fn show(output: &mut String, s: &State) {
    let r = s.resources;
    let recovery = match s.recovery {
        Recovery::Scheduled(timer) => format!("повтор в {} с", timer.due),
        Recovery::Idle => "восстановление не требуется".into(),
        Recovery::Running => "восстановление".into(),
        Recovery::Rechecking => "ожидание проверки".into(),
        Recovery::ClockExhausted => "исчерпан диапазон виртуальных часов".into(),
        Recovery::NeedsConfig => "требуется исправить профиль".into(),
    };
    let _ = writeln!(
        output,
        "{} · поколение {} · защита {:?} · транспорт {:?} · {recovery}",
        s.instance.route.0, s.instance.generation, s.protection, s.transport
    );
    if let Some(fault) = s.last_fault {
        let _ = writeln!(output, "  Отказ — {fault:?}");
    }
    let _ = writeln!(
        output,
        "  Запусков движка {} · созданий TUN {} · созданий DNS {}",
        r.starts, r.tuns, r.dns
    );
}
