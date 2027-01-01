//! What must have been said about sources that suddenly send more or fewer logs.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use detect::{LogSpending, SourceVolume, VolumeChangeKind, Volumes, volume_changes};
use siem_contracts::table_parts::TablePart;
use siem_contracts::{Result, Stage, StageStat, TableName, TimeWindow, Timestamp, TraceId};
use storage::testing::MemoryTables;

use crate::{DAY_MS, World};

/// The hours of the test have a few logs at most, and nobody waits for a week. So the usual counts are made up,
/// and each log of one source stands for many.
pub struct VolumesInMemory(pub Arc<MemoryTables>);

const LOGS_THAT_A_LOG_STANDS_FOR: u64 = 1_000;

#[async_trait]
impl Volumes for VolumesInMemory {
    async fn volumes(
        &self,
        window: &TimeWindow,
        days: u32,
        _: &TraceId,
    ) -> Result<Vec<SourceVolume>> {
        let mut arrived = 0;
        for row in self.0.rows(TablePart::first_of(TableName::StageStats)) {
            let stat: StageStat = serde_json::from_value(row).unwrap();
            let start = &stat.window.start;
            let is_inside = *start >= window.start && *start < window.end;
            if stat.stage == Stage::Ingest && *stat.source_id == *"cloudtrail" && is_inside {
                arrived += stat.records_out;
            }
        }
        let volume = |source_id: &str, logs, usual| SourceVolume {
            source_id: source_id.parse().unwrap(),
            logs,
            usual: vec![usual; days as usize],
        };
        Ok(vec![
            volume("cloudtrail", arrived * LOGS_THAT_A_LOG_STANDS_FOR, 1),
            volume("syslog", 0, 1_000),
        ])
    }

    async fn spending(&self, _: &TimeWindow, _: &TraceId) -> Result<LogSpending> {
        Ok(LogSpending {
            cost_microusd: 1,
            logs: 1,
        })
    }
}

/// How many changes nobody heard of yet. The logs of `syslog` stopped before the test began.
pub async fn untold_volume_changes(world: &World) -> usize {
    let changes = volume_changes(&*world.kv).await.unwrap();
    let untold = changes.iter().filter(|change| !change.is_told).count();
    let is_drop_known = changes
        .iter()
        .any(|change| *change.volume.source_id == *"syslog");
    untold + usize::from(!is_drop_known)
}

pub async fn check_volumes(world: &World) {
    let mut told: BTreeMap<String, BTreeSet<Timestamp>> = BTreeMap::new();
    for signal in world.journal.signals.all() {
        let expected_rule = match signal.source_id.as_str() {
            "syslog" => "volume_drop",
            _ => "volume_surge",
        };
        if signal.rule_id.starts_with("volume_") {
            assert_eq!(signal.rule_id.as_str(), expected_rule);
            let source_id = signal.source_id.to_string();
            let times = told.entry(source_id).or_default();
            times.insert(signal.window.end);
        }
    }
    for (source_id, times) in &told {
        let times: Vec<i64> = times.iter().map(|time| time.unix_ms().unwrap()).collect();
        for pair in times.windows(2) {
            assert!(pair[1] - pair[0] >= DAY_MS, "{source_id} is a stream");
        }
    }
    for change in volume_changes(&*world.kv).await.unwrap() {
        let source_id = change.volume.source_id.as_str();
        let is_heard = told[source_id].contains(&change.window.end);
        assert!(change.is_told && is_heard, "nobody heard of {change:?}");
        let is_drop = change.kind == VolumeChangeKind::Drop;
        assert_eq!(is_drop, source_id == "syslog");
    }
    assert_eq!(untold_volume_changes(world).await, 0);
}
