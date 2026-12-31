use siem_contracts::{ErrorKind, InterfaceError};

pub fn permanent(message: impl Into<String>) -> InterfaceError {
    InterfaceError::new(ErrorKind::Permanent, message)
}

pub fn retryable(message: impl Into<String>) -> InterfaceError {
    InterfaceError::new(ErrorKind::Retryable, message)
}

pub fn conflict(message: impl Into<String>) -> InterfaceError {
    InterfaceError::new(ErrorKind::Conflict, message)
}
