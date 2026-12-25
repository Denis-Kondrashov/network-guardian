use crate::{codec, files, Change, Config, Error, History, Result, MAX_BYTES, VERSION};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct Store {
    config_dir: PathBuf,
    state_dir: PathBuf,
}

// Keep the previous logical settings plus allocation fences even when the
// latest primary cannot be read. A rollback must never recycle a published ID.
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Backup {
    version: u32,
    next_id: u32,
    revision: u64,
    next_app_id: u32,
    previous: Config,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyBackup {
    version: u32,
    next_id: u32,
    revision: u64,
    previous: codec::LegacyConfig,
}
const BACKUP_LIMIT: usize = MAX_BYTES * 2;

impl Store {
    pub fn new(config_dir: impl Into<PathBuf>, state_dir: impl Into<PathBuf>) -> Self {
        Self {
            config_dir: config_dir.into(),
            state_dir: state_dir.into(),
        }
    }
    /// Keep this handle for the lifetime of the profile's foreground owner.
    pub fn supervisor_lock(&self) -> Result<std::fs::File> {
        files::supervisor_lock(&self.config_dir)
    }

    pub fn config_path(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }
    pub fn backup_path(&self) -> PathBuf {
        self.config_dir.join("backup.toml")
    }
    pub fn state_path(&self) -> PathBuf {
        self.state_dir.join("state.toml")
    }

    pub fn init(&self) -> Result<(Config, bool)> {
        let _lock = files::lock(&self.config_dir)?;
        let created = !files::exists(&self.config_path())?;
        let config = if created {
            if files::exists(&self.backup_path())? || files::exists(&self.state_path())? {
                return Err(Error::Invalid(
                    "Основной файл отсутствует, найдены прежние данные. Проверьте config restore --confirm"
                ));
            }
            files::directory(&self.state_dir)?;
            let config = Config::default();
            files::replace(&self.config_path(), config.to_toml()?.as_bytes())?;
            config
        } else {
            self.load()?
        };
        // The two files may live on different volumes. Resume an interrupted
        // initialization without replacing an existing diagnostic snapshot.
        if !files::exists(&self.state_path())? {
            files::directory(&self.state_dir)?;
            let history = History {
                version: crate::HISTORY_VERSION,
                config_revision: config.revision,
                routes: vec![],
            };
            files::replace(&self.state_path(), &codec::encode(&history, MAX_BYTES)?)?;
        }
        Ok((config, created))
    }

    /// A reader sees a single published version. It never repairs corrupt input.
    pub fn load(&self) -> Result<Config> {
        let bytes = files::read(&self.config_path(), MAX_BYTES)?.ok_or(Error::Missing)?;
        Config::from_toml(&bytes)
    }

    pub fn change(&self, change: Change<'_>) -> Result<Config> {
        self.update(None, change)
    }

    /// GUI callers can additionally reject edits based on a stale snapshot.
    pub fn update(&self, revision: Option<u64>, change: Change<'_>) -> Result<Config> {
        let _lock = files::lock(&self.config_dir)?;
        let old = self.load()?;
        if revision.is_some_and(|r| r != old.revision) {
            return Err(Error::Conflict);
        }
        let mut new = old.changed(change.clone())?;
        if new == old {
            return Ok(old);
        }
        if let Some(backup) = self.backup()? {
            // A failed replacement can leave the backup one revision ahead.
            if old.revision < backup.revision {
                if old != backup.previous {
                    return Err(Error::Conflict);
                }
                // An interrupted publication and a returned old primary are
                // indistinguishable. Never reuse either reserved ID or revision.
                let mut reserved = old.clone();
                reserved.next_id = backup.next_id;
                reserved.next_app_id = backup.next_app_id;
                reserved.revision = backup.revision;
                new = reserved.changed(change)?;
            } else if old.next_id < backup.next_id || old.next_app_id < backup.next_app_id {
                return Err(Error::Invalid("Счётчик ID уменьшен"));
            }
        }
        let bytes = new.to_toml()?;
        self.rotate(old, &new)?;
        files::replace(&self.config_path(), bytes.as_bytes())?;
        Ok(new)
    }

    fn backup(&self) -> Result<Option<Backup>> {
        let Some(bytes) = files::read(&self.backup_path(), BACKUP_LIMIT)? else {
            return Ok(None);
        };
        let b: Backup = match codec::version(&bytes)? {
            1 => {
                let old: LegacyBackup = codec::decode(&bytes)?;
                debug_assert_eq!(old.version, 1);
                Backup {
                    version: VERSION,
                    next_id: old.next_id,
                    next_app_id: 1,
                    revision: old.revision,
                    previous: old.previous.migrate()?,
                }
            }
            VERSION => codec::decode(&bytes)?,
            v => return Err(Error::Version(v.into())),
        };
        b.previous.validate()?;
        if b.next_id < b.previous.next_id
            || b.next_id > crate::model::LAST_ID + 1
            || b.next_app_id < b.previous.next_app_id
            || b.revision <= b.previous.revision
            || b.revision > i64::MAX as u64
        {
            return Err(Error::Invalid("Повреждена резервная копия"));
        }
        Ok(Some(b))
    }

    fn rotate(&self, previous: Config, new: &Config) -> Result<()> {
        let backup = Backup {
            version: VERSION,
            next_id: new.next_id,
            next_app_id: new.next_app_id,
            revision: new.revision,
            previous,
        };
        files::replace(&self.backup_path(), &codec::encode(&backup, BACKUP_LIMIT)?)
    }

    /// Explicit rollback. Keep a byte-for-byte copy of damaged input and
    /// refuse to downgrade a recognizable unsupported schema.
    pub fn restore(&self) -> Result<(Config, Option<PathBuf>)> {
        let _lock = files::lock(&self.config_dir)?;
        let backup = self
            .backup()?
            .ok_or(Error::Invalid("Нет резервной копии"))?;
        let mut next = backup.previous;
        next.next_id = backup.next_id;
        next.next_app_id = backup.next_app_id;
        next.revision = backup.revision;
        let mut damaged = None;
        let mut previous = next.clone();
        if let Some(bytes) = files::read(&self.config_path(), MAX_BYTES)? {
            match Config::from_toml(&bytes) {
                Ok(current) => {
                    next.next_id = next.next_id.max(current.next_id);
                    next.next_app_id = next.next_app_id.max(current.next_app_id);
                    next.revision = next.revision.max(current.revision);
                    previous = current;
                }
                Err(e @ Error::Version(_)) => return Err(e),
                Err(_) => damaged = Some(files::preserve(&self.config_dir, &bytes)?),
            }
        }
        next.bump()?;
        let text = next.to_toml()?;
        self.rotate(previous, &next)?;
        files::replace(&self.config_path(), text.as_bytes())?;
        Ok((next, damaged))
    }

    pub fn history(&self) -> Result<Option<History>> {
        let Some(bytes) = files::read(&self.state_path(), MAX_BYTES)? else {
            return Ok(None);
        };
        let version = codec::version(&bytes)?;
        if version != crate::HISTORY_VERSION {
            return Err(Error::Version(version.into()));
        }
        let h: History = codec::decode(&bytes)?;
        h.validate()?;
        Ok(Some(h))
    }

    /// Diagnostic only. Compare the expected previous snapshot under lock.
    pub fn save_history(&self, expected: Option<&History>, history: &History) -> Result<()> {
        let _lock = files::lock(&self.config_dir)?;
        let config = self.load()?;
        history.validate()?;
        if config.revision != history.config_revision || self.history()?.as_ref() != expected {
            return Err(Error::Conflict);
        }
        let ids: std::collections::BTreeSet<_> = config.routes.iter().map(|r| r.id).collect();
        if history.routes.iter().any(|r| !ids.contains(&r.id)) {
            return Err(Error::Invalid("Неизвестный ID в снимке"));
        }
        files::directory(&self.state_dir)?;
        files::replace(&self.state_path(), &codec::encode(history, MAX_BYTES)?)
    }
}
