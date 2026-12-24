//! Schema dispatch happens before deserializing a particular version.
//! Do not include untrusted source lines in CLI diagnostics.
use crate::{validation, Config, Error, Result, MAX_BYTES};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

#[derive(Deserialize)]
struct Header {
    version: u32,
}

pub(crate) fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| Error::Invalid("Файл должен быть в UTF-8"))?;
    let header: Header =
        toml::from_str(text).map_err(|_| Error::Invalid("Ошибка TOML или отсутствует версия"))?;
    validation::version(header.version)?;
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
        let value: Self = decode(bytes)?;
        value.validate()?;
        Ok(value)
    }
    pub fn to_toml(&self) -> Result<String> {
        self.validate()?;
        String::from_utf8(encode(self, MAX_BYTES)?).map_err(|_| Error::Invalid("Неверный UTF-8"))
    }
}
