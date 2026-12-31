//! What must have been said about machines that are never up to date.

use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use detect::{ArrivalGaps, HourGap, LateSenders, SenderGaps, late_senders};
use siem_contracts::interfaces::Clock;
use siem_contracts::testing::ManualClock;
use siem_contracts::{AlertKind, Result, Timestamp, TraceId};

use crate::World;

/// The events of the test all have about the same time, so the gaps are made up.
pub struct GapsInMemory(pub Arc<ManualClock>);

const HOUR_MS: u64 = 60 * 60 * 1000;
const LATE: [&str; 2] = ["wrong-time-zone", "sends-at-night"];

#[async_trait]
impl ArrivalGaps for GapsInMemory {
    async fn gaps(&self, _: &Timestamp, _: &Timestamp, _: &TraceId) -> Result<Vec<SenderGaps>> {
        let now = self.0.now().unix_ms().unwrap() as u64;
        let sender = |source_id: &str, machine: &str, hours: [u64; 3]| SenderGaps {
            source_id: source_id.parse().unwrap(),
            machine: machine.parse().ok(),
            hours: (0..)
                .zip(hours)
                .map(|(hour, gap)| HourGap {
                    hour_unix_ms: now - (2 - hour) * HOUR_MS,
                    gap_ms: gap * HOUR_MS,
                })
                .collect(),
        };
        Ok(vec![
            sender("syslog", "", [0, 0, 0]),
            sender("syslog", "up-to-date", [0, 0, 0]),
            sender("syslog", "was-offline", [9, 6, 3]),
            sender("syslog", LATE[0], [2, 2, 2]),
            sender("syslog", LATE[1], [3, 9, 4]),
        ])
    }
}

async fn findings(world: &World) -> Vec<LateSenders> {
    late_senders(&*world.kv).await.unwrap()
}

/// How many sources have a finding that nobody heard of, or should have one.
pub async fn untold_late_senders(world: &World) -> usize {
    let findings = findings(world).await;
    let untold = findings.iter().filter(|it| !it.is_told).count();
    untold + usize::from(findings.is_empty())
}

pub async fn check_late_senders(world: &World) {
    let findings = findings(world).await;
    assert_eq!(findings.len(), 1);
    let found: BTreeSet<_> = findings[0]
        .late
        .iter()
        .map(|it| it.machine.as_ref().unwrap().as_str())
        .collect();
    assert_eq!(found, BTreeSet::from(LATE));

    // One mistake, one alert, however many checkers there are and however often they stop.
    let alerts = world.journal.alerts.of(AlertKind::LateSenders);
    assert_eq!(alerts.len(), 1);
    assert!(findings[0].is_told);
    let told = findings[0].alert.as_ref().unwrap();
    assert_eq!(alerts[told.alert_id.as_str()], *told);
}
