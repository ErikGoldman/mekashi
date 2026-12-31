use chrono::{DateTime, SecondsFormat, Utc};

use crate::interfaces::Clock;
use crate::{TimeWindow, Timestamp};

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("not a time between the years 0000 and 9999")]
pub struct InvalidTime;

/// The clock of this machine.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_ms(Utc::now().timestamp_millis())
            .expect("a time before the year 10000")
    }
}

impl Timestamp {
    pub fn from_unix_ms(unix_ms: i64) -> Result<Self, InvalidTime> {
        let time = DateTime::<Utc>::from_timestamp_millis(unix_ms).ok_or(InvalidTime)?;
        Self::try_from(time.to_rfc3339_opts(SecondsFormat::Millis, true)).map_err(|_| InvalidTime)
    }

    /// Reads a time that somebody wrote in any form of RFC 3339, also with another offset or without milliseconds.
    pub fn read(text: &str) -> Result<Self, InvalidTime> {
        let time = DateTime::parse_from_rfc3339(text.trim()).map_err(|_| InvalidTime)?;
        Self::from_unix_ms(time.timestamp_millis())
    }

    /// Fails for a day that does not exist, such as February 30, which the schema pattern allows.
    pub fn unix_ms(&self) -> Result<i64, InvalidTime> {
        DateTime::parse_from_rfc3339(self)
            .map(|time| time.timestamp_millis())
            .map_err(|_| InvalidTime)
    }
}

impl TimeWindow {
    /// The shortest one with all of the times. None if there is no time.
    pub fn around<'a>(
        times: impl IntoIterator<Item = &'a Timestamp>,
    ) -> Result<Option<Self>, InvalidTime> {
        // The order of the texts is that of the times.
        let mut ends: Option<(&Timestamp, &Timestamp)> = None;
        for time in times {
            let (first, last) = ends.unwrap_or((time, time));
            ends = Some((first.min(time), last.max(time)));
        }
        let Some((first, last)) = ends else {
            return Ok(None);
        };
        Ok(Some(Self {
            start: first.clone(),
            end: Timestamp::from_unix_ms(last.unix_ms()? + 1)?,
        }))
    }

    /// The shortest one with all of the others. None if there is no other.
    pub fn over<'a>(windows: impl IntoIterator<Item = &'a Self>) -> Option<Self> {
        windows.into_iter().cloned().reduce(|one, other| Self {
            start: one.start.min(other.start),
            end: one.end.max(other.end),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_has_all_of_its_times_and_windows() {
        let time =
            |minute: u32| Timestamp::read(&format!("2026-01-15T10:{minute:02}:00Z")).unwrap();
        let around = |minutes: [u32; 3]| TimeWindow::around(&minutes.map(time)).unwrap().unwrap();
        let early = around([2, 1, 3]);
        assert_eq!(early.start, time(1));
        assert_eq!(early.end.as_str(), "2026-01-15T10:03:00.001Z");
        let late = around([7, 9, 8]);
        for windows in [[&early, &late], [&late, &early]] {
            assert_eq!(TimeWindow::over(windows).unwrap(), around([1, 5, 9]));
        }
        assert_eq!(TimeWindow::around([]).unwrap(), None);
        assert_eq!(TimeWindow::over([]), None);
    }
}
