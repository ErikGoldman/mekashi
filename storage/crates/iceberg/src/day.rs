//! UTC days, the only partitions that this library knows.

use std::ops::RangeInclusive;

use arrow::temporal_conversions::date32_to_datetime;
use serde::{Deserialize, Serialize};
use siem_contracts::{Result, Timestamp};

use crate::errors::permanent;

const MICROSECONDS: i64 = 86_400_000_000;

/// Days since January 1, 1970.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Day(pub i32);

impl Day {
    pub fn of_unix_us(time: i64) -> Self {
        let days = time.div_euclid(MICROSECONDS);
        Self(i32::try_from(days).expect("a day of any 64-bit time fits"))
    }

    pub fn of_unix_ms(time: i64) -> Self {
        Self::of_unix_us(time.saturating_mul(1000))
    }

    pub fn of(time: &Timestamp) -> Result<Self> {
        let unix_ms = time.unix_ms();
        let unix_ms = unix_ms.map_err(|error| permanent(error.to_string()))?;
        Ok(Self::of_unix_ms(unix_ms))
    }

    /// In milliseconds since January 1, 1970.
    pub fn start(self) -> i64 {
        i64::from(self.0) * (MICROSECONDS / 1000)
    }

    pub fn beginning(self) -> Result<Timestamp> {
        Timestamp::from_unix_ms(self.start()).map_err(|error| permanent(error.to_string()))
    }

    /// The other way round than [`Day::name`].
    pub fn named(name: &str) -> Option<Self> {
        let beginning = Timestamp::try_from(format!("{name}T00:00:00.000Z")).ok()?;
        Self::of(&beginning).ok()
    }

    /// As in `2026-01-15`.
    pub fn name(self) -> String {
        let time = date32_to_datetime(self.0).expect("a table has no day that far away");
        time.format("%Y-%m-%d").to_string()
    }
}

/// Which days a reader wants. A file without a day stays, because nothing says that it lacks them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Days {
    All,
    Within(RangeInclusive<Day>),
    /// Only files without a day.
    Missing,
}

impl Days {
    /// None stands for the files without a day.
    pub fn only(day: Option<Day>) -> Self {
        day.map_or(Self::Missing, |day| Self::Within(day..=day))
    }

    /// Whether there can be a wanted day from `first` to `last`.
    pub fn may_be_within(&self, first: Day, last: Day) -> bool {
        match self {
            Self::All => true,
            Self::Missing => false,
            Self::Within(wanted) => first <= *wanted.end() && last >= *wanted.start(),
        }
    }
}
