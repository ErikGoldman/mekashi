use std::time::Duration;

use siem_contracts::interfaces::Budget;
use siem_contracts::{Result, Stage};

use crate::unrecorded_costs::UnrecordedCosts;

/// After a jump of the clock, nobody knows how long the copies ran.
const LONGEST_TIME: Duration = Duration::from_secs(60);
const HOUR_MS: u64 = 60 * 60 * 1000;

/// Adds up what the copies of one program cost while they run.
pub(crate) struct RunningCosts {
    microusd_per_hour: u64,
    /// The price is for an hour, and the time is in milliseconds.
    unrecorded: UnrecordedCosts,
    last_look_ms: Option<i64>,
}

impl RunningCosts {
    pub fn new(stage: Stage, microusd_per_hour: u64) -> Self {
        Self {
            microusd_per_hour,
            unrecorded: UnrecordedCosts::new(stage, HOUR_MS),
            last_look_ms: None,
        }
    }

    pub async fn note(&mut self, running: u64, now_ms: i64, budget: &dyn Budget) -> Result<()> {
        let since_ms = self.last_look_ms.replace(now_ms).map(|last| now_ms - last);
        let since_ms = since_ms.and_then(|since| u64::try_from(since).ok());
        let longest_ms = u64::try_from(LONGEST_TIME.as_millis()).expect("it is a short time");
        let time_ms = since_ms.unwrap_or(0).min(longest_ms);
        let cost = running * self.microusd_per_hour * time_ms;
        self.unrecorded.add(cost, budget).await
    }
}
