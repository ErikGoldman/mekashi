//! A past that never was, for people who want to see what a check does without waiting for a week.

use std::num::NonZeroU32;

use serde::Deserialize;
use siem_contracts::interfaces::{Clock, Queue};
use siem_contracts::{
    ErrorKind, Id, InterfaceError, Result, SourceId, Stage, StageStat, TimeWindow, Timestamp,
    TraceId,
};
use uuid::Uuid;

const HOUR_MS: i64 = 60 * 60 * 1000;
/// The check compares with seven days, and one more shows that the source existed before.
const HOURS: std::ops::RangeInclusive<i64> = 23..=8 * 24 + 1;

#[derive(Deserialize)]
pub struct UsualVolume {
    source_id: SourceId,
    logs_each_hour: NonZeroU32,
}

impl UsualVolume {
    /// Pretends that so many logs arrived in each hour of the last eight days, except the last day.
    pub async fn send_to(&self, stats: &dyn Queue, clock: &dyn Clock) -> Result<()> {
        let now = clock.now().unix_ms().map_err(wrong_clock)?;
        for hours_ago in HOURS {
            let start = now - hours_ago * HOUR_MS;
            let stat = self.stat(TimeWindow {
                start: Timestamp::from_unix_ms(start).map_err(wrong_clock)?,
                end: Timestamp::from_unix_ms(start + 1).map_err(wrong_clock)?,
            });
            let stat = serde_json::to_string(&stat).expect("a stat is valid JSON");
            stats.send(&stat).await?;
        }
        Ok(())
    }

    fn stat(&self, window: TimeWindow) -> StageStat {
        let logs = u64::from(self.logs_each_hour.get());
        StageStat {
            schema_version: 1.try_into().expect("a known version"),
            trace_id: TraceId::try_from(Uuid::new_v4().simple().to_string()).expect("hex digits"),
            stat_id: Id::try_from(Uuid::new_v4().to_string()).expect("hex digits and hyphens"),
            stage: Stage::Ingest,
            source_id: self.source_id.clone(),
            window,
            records_in: logs,
            records_out: logs,
            failures: 0,
            skipped: 0,
            bytes: 0,
        }
    }
}

fn wrong_clock(error: impl std::fmt::Display) -> InterfaceError {
    InterfaceError::new(ErrorKind::Permanent, format!("the clock is wrong: {error}"))
}
