use std::time::Duration;

use siem_contracts::interfaces::Budget;
use siem_contracts::{Id, Microusd, Result, SpendContext, Stage, TraceId};
use uuid::Uuid;

/// Smaller amounts wait. To count a cost takes two programs, and what they cost must not start them again and again.
const LEAST_AMOUNT: Microusd = Microusd(100_000);
/// After a jump of the clock, nobody knows how long the copies ran.
const LONGEST_TIME: Duration = Duration::from_secs(60);
const HOUR_MS: u64 = 60 * 60 * 1000;

/// Adds up what the copies of one program cost while they run. What was not recorded yet is lost with the process.
pub(crate) struct RunningCosts {
    pub stage: Stage,
    pub microusd_per_hour: u64,
    /// In millionths of a dollar, for an hour that is counted in milliseconds.
    unrecorded: u64,
    last_look_ms: Option<i64>,
}

impl RunningCosts {
    pub fn new(stage: Stage, microusd_per_hour: u64) -> Self {
        Self {
            stage,
            microusd_per_hour,
            unrecorded: 0,
            last_look_ms: None,
        }
    }

    pub async fn note(&mut self, running: u64, now_ms: i64, budget: &dyn Budget) -> Result<()> {
        let since_ms = self.last_look_ms.replace(now_ms).map(|last| now_ms - last);
        let since_ms = since_ms.and_then(|since| u64::try_from(since).ok());
        let longest_ms = u64::try_from(LONGEST_TIME.as_millis()).expect("it is a short time");
        let time_ms = since_ms.unwrap_or(0).min(longest_ms);
        self.unrecorded += running * self.microusd_per_hour * time_ms;
        let cost = Microusd(self.unrecorded / HOUR_MS);
        if cost < LEAST_AMOUNT {
            return Ok(());
        }
        budget.record(&self.context(), &cost.into()).await?;
        self.unrecorded %= HOUR_MS;
        Ok(())
    }

    fn context(&self) -> SpendContext {
        let id = Uuid::new_v4();
        SpendContext {
            request_id: Id::try_from(id.to_string()).expect("hex digits and hyphens"),
            source_id: None,
            stage: self.stage,
            trace_id: TraceId::try_from(id.simple().to_string()).expect("hex digits"),
        }
    }
}
