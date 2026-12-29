use serde::{Deserialize, Serialize};
use siem_contracts::{Id, Sha256};

use crate::group::GroupId;

/// The number of a case. It starts with the time at which the case was opened, so an older case has a
/// smaller number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct CaseNumber(pub u128);

#[derive(Debug, thiserror::Error)]
#[error("a case has 32 hexadecimal digits")]
pub(crate) struct InvalidCaseNumber;

impl CaseNumber {
    /// Two groups get different numbers, even at the same moment.
    pub fn new(opened_unix_ms: i64, group: &GroupId) -> Self {
        let time = u64::try_from(opened_unix_ms).unwrap_or(0);
        Self(u128::from(time) << 64 | u128::from(first_digits(&group.digest())))
    }

    pub fn id(self) -> Id {
        Id::try_from(String::from(self)).expect("hexadecimal digits")
    }
}

fn first_digits(digest: &Sha256) -> u64 {
    u64::from_str_radix(&digest.as_str()[..16], 16).expect("hexadecimal digits")
}

impl From<CaseNumber> for String {
    fn from(number: CaseNumber) -> Self {
        format!("{:032x}", number.0)
    }
}

impl TryFrom<String> for CaseNumber {
    type Error = InvalidCaseNumber;

    fn try_from(text: String) -> Result<Self, InvalidCaseNumber> {
        match u128::from_str_radix(&text, 16) {
            Ok(number) if text.len() == 32 => Ok(Self(number)),
            _ => Err(InvalidCaseNumber),
        }
    }
}
