use crate::{Config, Error, History, Result, VERSION};
use guardian::runtime::EnginePolicy;
use std::collections::BTreeSet;

pub(crate) fn version(v: u32) -> Result<()> {
    if v != VERSION {
        return Err(Error::Version(v.into()));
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
            validate_name(name)?;
            if !names.insert(name.to_lowercase()) {
                return Err(Error::Invalid("Имя маршрута уже используется"));
            }
            if r.server_id.is_some_and(|id| !servers.contains(&id)) {
                return Err(Error::Invalid("Нет указанного сервера"));
            }
            r.engine_policy()?;
        }
        if self
            .settings
            .default_route
            .is_some_and(|id| !ids.contains(&id))
        {
            return Err(Error::Invalid("Нет основного маршрута"));
        }
        self.validate_applications(&ids)
    }
}

pub(crate) fn validate_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.trim() != name
        || name.chars().count() > 128
        || name.chars().any(invalid_character)
    {
        return Err(Error::Invalid(
            "Имя должно содержать 1–128 символов без управляющих знаков и краевых пробелов",
        ));
    }
    Ok(())
}

impl History {
    pub(crate) fn validate(&self) -> Result<()> {
        if self.version != crate::HISTORY_VERSION {
            return Err(Error::Version(self.version.into()));
        }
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

pub(crate) fn invalid_character(c: char) -> bool {
    c.is_control()
        || matches!(c,
        '\u{061c}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        | '\u{200b}'..='\u{200f}' | '\u{feff}')
}

impl crate::Route {
    pub fn engine_policy(&self) -> Result<EnginePolicy> {
        let p = self.recovery;
        EnginePolicy::new(
            self.enabled,
            p.auto_restart,
            p.initial_delay_secs,
            p.max_delay_secs,
            p.stable_secs,
        )
        .map_err(|_| {
            Error::Invalid(
                "Требуется 1 ≤ начальная задержка ≤ максимальная ≤ 60 с и стабильность 1–86400 с",
            )
        })
    }
}
