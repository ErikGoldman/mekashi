use crate::ErrorKind;

pub type Result<T> = std::result::Result<T, InterfaceError>;

/// The only error a portable interface returns.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{kind}: {message}")]
pub struct InterfaceError {
    pub kind: ErrorKind,
    pub message: String,
}

impl InterfaceError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}
