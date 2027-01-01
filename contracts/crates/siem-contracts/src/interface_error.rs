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

/// What is wrong with a message that nobody can read, for an alarm. The error itself can quote the message, and with it a log
/// of a customer, which is not for those who run the system.
pub fn unquoted(error: &serde_json::Error) -> String {
    let (kind, line, column) = (error.classify(), error.line(), error.column());
    format!("{kind:?} error in line {line}, column {column}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unreadable_message_is_not_quoted() {
        let error = serde_json::from_str::<Vec<u8>>(r#"["a password"]"#).unwrap_err();
        assert!(error.to_string().contains("a password"));
        assert_eq!(unquoted(&error), "Data error in line 1, column 13");
    }
}
