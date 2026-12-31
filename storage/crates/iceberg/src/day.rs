//! UTC days, the only partitions that this library knows.

use std::ops::RangeInclusive;

use arrow::temporal_conversions::date32_to_datetime;
use serde::{Deserialize, Serialize};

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

    /// In milliseconds since January 1, 1970.
    pub fn start(self) -> i64 {
        i64::from(self.0) * (MICROSECONDS / 1000)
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
}

impl Days {
    /// Whether there can be a wanted day from `first` to `last`.
    pub fn may_be_within(&self, first: Day, last: Day) -> bool {
        match self {
            Self::All => true,
            Self::Within(wanted) => first <= *wanted.end() && last >= *wanted.start(),
        }
    }
}
