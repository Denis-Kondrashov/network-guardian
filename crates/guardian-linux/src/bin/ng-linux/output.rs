use std::{
    io::{self, Write},
    time::Instant,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Row {
    pub route: char,
    pub id: u64,
    pub pid: u32,
    pub generation: u64,
    pub running: bool,
    pub groups: usize,
}
impl Row {
    fn state(self) -> &'static str {
        if self.running {
            "Running"
        } else {
            "Exited(0)"
        }
    }
}

pub struct Timing {
    epoch: Instant,
    pub starts: u32,
    pub reaped: u32,
    pub reads: u32,
    pub register_ns: u128,
    pub observe_ns: u128,
    pub reconcile_ns: u128,
}
impl Default for Timing {
    fn default() -> Self {
        Self {
            epoch: Instant::now(),
            starts: 0,
            reaped: 0,
            reads: 0,
            register_ns: 0,
            observe_ns: 0,
            reconcile_ns: 0,
        }
    }
}
impl Timing {
    pub fn now(&self) -> u64 {
        self.epoch.elapsed().as_secs()
    }
}

const NOTICE: &str =
    "Проверяется жизненный цикл собственных процессов. Сетевая защита не активирована.";
fn table(out: &mut impl Write, rows: &[Row]) -> io::Result<()> {
    writeln!(
        out,
        "Route  Resource ID       PID  Generation  State       Groups"
    )?;
    for row in rows {
        writeln!(
            out,
            "  {}    {:>11}  {:>8}  {:>10}  {:<10}  {:>6}",
            row.route,
            row.id,
            row.pid,
            row.generation,
            row.state(),
            row.groups
        )?;
    }
    out.flush()
}
pub fn initial(out: &mut impl Write, rows: &[Row]) -> io::Result<()> {
    writeln!(
        out,
        "{NOTICE}\n\n1. Зарегистрированы три Engine. Запуск подтверждён, группы назначены."
    )?;
    table(out, rows)
}
pub fn stopped(out: &mut impl Write, rows: &[Row]) -> io::Result<()> {
    writeln!(out,"\n2. После отвязки одной группы A продолжал работать для двух групп.\n   Сняты остальные ссылки A. Процесс A завершился штатно. B и C не изменились.")?;
    table(out, rows)
}
pub fn restarted(out: &mut impl Write, rows: &[Row]) -> io::Result<()> {
    writeln!(
        out,
        "\n3. Запущено новое поколение A. Повтор прежнего результата отклонён (Stale)."
    )?;
    table(out, rows)
}
pub fn summary(out: &mut impl Write, t: &Timing) -> io::Result<()> {
    writeln!(
        out,
        "\nЗапущено: {}. Собрано статусов: {}. Осталось ресурсов: 0.",
        t.starts, t.reaped
    )?;
    writeln!(
        out,
        "Среднее время, нс · регистрация {} · наблюдение {} · сверка с применением {}",
        t.register_ns / u128::from(t.starts),
        t.observe_ns / u128::from(t.reads),
        t.reconcile_ns / u128::from(t.reads)
    )?;
    writeln!(out, "{NOTICE}")
}

// Only fixed keys, closed state names, A/B/C and numeric measurements.
pub fn json(out: &mut impl Write, steps: &[[Row; 3]; 3], t: &Timing) -> io::Result<()> {
    write!(out, "{{\"network_protection\":false,")?;
    for (name, rows) in ["initial", "stopped", "restarted"].iter().zip(steps) {
        write!(out, "\"{name}\":[")?;
        for (i, r) in rows.iter().enumerate() {
            if i > 0 {
                write!(out, ",")?;
            }
            write!(
                out,
                r#"{{"route":"{}","resource_id":{},"pid":{},"generation":{},"state":"{}","groups":{}}}"#,
                r.route,
                r.id,
                r.pid,
                r.generation,
                r.state(),
                r.groups
            )?;
        }
        write!(out, "],")?;
    }
    writeln!(
        out,
        r#""stale_rejected":true,"started":{},"reaped":{},"remaining":0,"reads":{},"register_ns":{},"observe_ns":{},"reconcile_ns":{}}}"#,
        t.starts, t.reaped, t.reads, t.register_ns, t.observe_ns, t.reconcile_ns
    )
}
