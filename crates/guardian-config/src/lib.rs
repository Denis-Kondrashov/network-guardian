//! Portable schema, validation, core adapter and transactional local storage.
mod applications;
pub use applications::*;
mod codec;
mod files;
mod model;
mod storage;
mod validation;
pub use model::*;
use std::{fmt, io};
pub use storage::*;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Invalid(&'static str),
    Version(i64),
    Missing,
    Conflict,
    Published(io::Error),
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "Ошибка хранилища: {e}"),
            Self::Invalid(s) => f.write_str(s),
            Self::Version(v) => write!(f, "Версия формата {v} не поддерживается"),
            Self::Missing => f.write_str("Нет config.toml. Для первого запуска выполните config init, при утрате файла проверьте резервную копию"),
            Self::Conflict => f.write_str("Конфигурация изменилась. Обновите снимок"),
            Self::Published(e) => write!(f, "Файл заменён, проверка или синхронизация не удалась: {e}. Проверьте состояние перед повтором"),
        }
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;
