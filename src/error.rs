use std::fmt;

#[derive(Debug, Clone)]
pub struct QuarryError(pub String);

impl fmt::Display for QuarryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for QuarryError {}

impl From<std::io::Error> for QuarryError {
    fn from(value: std::io::Error) -> Self {
        Self(value.to_string())
    }
}

impl From<std::ffi::NulError> for QuarryError {
    fn from(value: std::ffi::NulError) -> Self {
        Self(value.to_string())
    }
}

pub type Result<T> = std::result::Result<T, QuarryError>;

pub fn err<T>(message: impl Into<String>) -> Result<T> {
    Err(QuarryError(message.into()))
}
