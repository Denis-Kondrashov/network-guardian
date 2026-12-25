//! Schema dispatch happens before deserializing a particular version.
//! Do not include untrusted source lines in CLI diagnostics.
use crate::{Config, Error, Result, Route, ServerRef, Settings, MAX_BYTES, VERSION};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

#[derive(Deserialize)]
struct Header {
    version: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LegacyConfig {
    version: u32,
    revision: u64,
    next_id: u32,
    settings: Settings,
    servers: Vec<ServerRef>,
    routes: Vec<Route>,
}

impl LegacyConfig {
    pub(crate) fn migrate(self) -> Result<Config> {
        if self.version != 1 {
            return Err(Error::Version(self.version.into()));
        }
        Ok(Config {
            revision: self.revision,
            next_id: self.next_id,
            settings: self.settings,
            servers: self.servers,
            routes: self.routes,
            ..Config::default()
        })
    }
}

pub(crate) fn version(bytes: &[u8]) -> Result<u32> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| Error::Invalid("Файл должен быть в UTF-8"))?;
    let header: Header =
        toml::from_str(text).map_err(|_| Error::Invalid("Ошибка TOML или отсутствует версия"))?;
    u32::try_from(header.version).map_err(|_| Error::Version(header.version))
}

pub(crate) fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| Error::Invalid("Файл должен быть в UTF-8"))?;
    toml::from_str(text)
        .map_err(|_| Error::Invalid("Неверная схема TOML, неизвестное или повторное поле"))
}

pub(crate) fn encode<T: Serialize + DeserializeOwned + PartialEq>(
    value: &T,
    limit: usize,
) -> Result<Vec<u8>> {
    let bytes = toml::to_string(value)
        .map_err(|_| Error::Invalid("Ошибка сериализации TOML"))?
        .into_bytes();
    if bytes.len() > limit {
        return Err(Error::Invalid("Файл слишком большой"));
    }
    if decode::<T>(&bytes)? != *value {
        return Err(Error::Invalid("Ошибка контрольного чтения TOML"));
    }
    Ok(bytes)
}

impl Config {
    pub fn from_toml(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(Error::Invalid("Размер конфигурации превышает 1 МиБ"));
        }
        let value: Self = match version(bytes)? {
            1 => decode::<LegacyConfig>(bytes)?.migrate()?,
            VERSION => decode(bytes)?,
            v => return Err(Error::Version(v.into())),
        };
        value.validate()?;
        Ok(value)
    }
    pub fn to_toml(&self) -> Result<String> {
        self.validate()?;
        String::from_utf8(encode(self, MAX_BYTES)?).map_err(|_| Error::Invalid("Неверный UTF-8"))
    }
}
