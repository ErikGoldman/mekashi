use chrono::{DateTime, SecondsFormat, Utc};

use crate::Timestamp;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("not a time between the years 0000 and 9999")]
pub struct InvalidTime;

impl Timestamp {
    pub fn from_unix_ms(unix_ms: i64) -> Result<Self, InvalidTime> {
        let time = DateTime::<Utc>::from_timestamp_millis(unix_ms).ok_or(InvalidTime)?;
        Self::try_from(time.to_rfc3339_opts(SecondsFormat::Millis, true)).map_err(|_| InvalidTime)
    }

    /// Fails for a day that does not exist, such as February 30, which the schema pattern allows.
    pub fn unix_ms(&self) -> Result<i64, InvalidTime> {
        DateTime::parse_from_rfc3339(self)
            .map(|time| time.timestamp_millis())
            .map_err(|_| InvalidTime)
    }
}
