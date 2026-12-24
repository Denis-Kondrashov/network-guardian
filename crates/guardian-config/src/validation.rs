use crate::{Config, Error, History, Result, VERSION};
use guardian::runtime::RECOVERY_DELAYS;
use std::collections::BTreeSet;

pub(crate) fn version(v: u32) -> Result<()> {
    if v != VERSION {
        return Err(Error::Version(v));
    }
    Ok(())
}

impl Config {
    pub fn validate(&self) -> Result<()> {
        version(self.version)?;
        if self.revision == 0
            || self.revision > i64::MAX as u64
            || !(1..=crate::model::LAST_ID + 1).contains(&self.next_id)
        {
            return Err(Error::Invalid("Некорректный счётчик ID или ревизия"));
        }
        let mut servers = BTreeSet::new();
        for s in &self.servers {
            if s.id == 0 || !servers.insert(s.id) {
                return Err(Error::Invalid("Недопустимый или повторный ID сервера"));
            }
        }
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        for r in &self.routes {
            r.core_id()?;
            if r.id >= self.next_id || !ids.insert(r.id) {
                return Err(Error::Invalid("Конфликт ID маршрута или next_id"));
            }
            let name = &r.name;
            if name.is_empty()
                || name.trim() != name
                || name.chars().count() > 128
                || name.chars().any(invalid_character)
            {
                return Err(Error::Invalid(
                    "Имя должно содержать 1–128 символов без управляющих знаков и краевых пробелов",
                ));
            }
            if !names.insert(name.to_lowercase()) {
                return Err(Error::Invalid("Имя маршрута уже используется"));
            }
            if r.server_id.is_some_and(|id| !servers.contains(&id)) {
                return Err(Error::Invalid("Нет указанного сервера"));
            }
            let p = r.recovery;
            if p.initial_delay_secs < RECOVERY_DELAYS[0]
                || p.initial_delay_secs > p.max_delay_secs
                || p.max_delay_secs > RECOVERY_DELAYS[RECOVERY_DELAYS.len() - 1]
                || !(1..=86400).contains(&p.stable_secs)
            {
                return Err(Error::Invalid("Требуется 1 ≤ начальная задержка ≤ максимальная ≤ 60 с и стабильность 1–86400 с"));
            }
        }
        if self
            .settings
            .default_route
            .is_some_and(|id| !ids.contains(&id))
        {
            return Err(Error::Invalid("Нет основного маршрута"));
        }
        Ok(())
    }
}

impl History {
    pub(crate) fn validate(&self) -> Result<()> {
        version(self.version)?;
        let mut ids = BTreeSet::new();
        if self.config_revision == 0
            || self
                .routes
                .iter()
                .any(|r| r.id == 0 || r.generation == 0 || !ids.insert(r.id))
        {
            return Err(Error::Invalid("Некорректная история маршрутов"));
        }
        Ok(())
    }
}

fn invalid_character(c: char) -> bool {
    c.is_control()
        || matches!(c,
        '\u{061c}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        | '\u{200b}'..='\u{200f}' | '\u{feff}')
}
