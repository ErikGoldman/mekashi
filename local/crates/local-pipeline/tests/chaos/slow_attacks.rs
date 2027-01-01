//! What must have been said about many weak signals.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use detect::{EnoughSignals, Suspect, WeakSignals, slow_attacks};
use siem_contracts::interfaces::Clock;
use siem_contracts::table_parts::TablePart;
use siem_contracts::{
    Entity, Result, Severity, Signal, SignalEntity, TableName, TimeWindow, Timestamp, TraceId,
};
use storage::testing::MemoryTables;

use crate::{DAY_MS, World};

const ENOUGH: EnoughSignals = EnoughSignals {
    signals: 5,
    rules: 3,
};

pub struct WeakSignalsInMemory(pub Arc<MemoryTables>);

impl WeakSignalsInMemory {
    fn all_in(&self, window: &TimeWindow, enough: EnoughSignals) -> Vec<Suspect> {
        let mut about: BTreeMap<(String, String), Vec<SignalEntity>> = BTreeMap::new();
        for row in self.0.rows(TablePart::first_of(TableName::SignalEntities)) {
            let row: SignalEntity = serde_json::from_value(row).unwrap();
            let is_inside = row.event_time >= window.start && row.event_time < window.end;
            if row.severity == Severity::Low && *row.rule_id != *"slow_attack" && is_inside {
                let entity = (row.entity_type.to_string(), row.entity_value.to_string());
                about.entry(entity).or_default().push(row);
            }
        }
        let suspects = about.into_values().map(|rows| {
            let signals: BTreeSet<&str> = rows.iter().map(|row| row.signal_id.as_str()).collect();
            let rules: BTreeSet<&str> = rows.iter().map(|row| row.rule_id.as_str()).collect();
            let newest = rows.iter().max_by_key(|row| &row.event_time).unwrap();
            Suspect {
                entity: Entity {
                    type_: newest.entity_type.clone(),
                    value: newest.entity_value.clone(),
                },
                signals: signals.len() as u64,
                rules: rules.len() as u64,
                source_id: newest.source_id.clone(),
            }
        });
        let has_enough = |it: &Suspect| it.signals >= enough.signals && it.rules >= enough.rules;
        suspects.filter(has_enough).collect()
    }
}

#[async_trait]
impl WeakSignals for WeakSignalsInMemory {
    async fn suspects(
        &self,
        window: &TimeWindow,
        enough: EnoughSignals,
        _: &TraceId,
    ) -> Result<Vec<Suspect>> {
        Ok(self.all_in(window, enough))
    }
}

/// How many slow attacks nobody heard of yet.
pub async fn untold_slow_attacks(world: &World) -> usize {
    let all_time = TimeWindow {
        start: Timestamp::from_unix_ms(0).unwrap(),
        end: world.clock.now(),
    };
    let findings = slow_attacks(&*world.kv).await.unwrap();
    let is_told = |entity: &Entity| {
        findings
            .iter()
            .any(|finding| finding.is_told && finding.entity == *entity)
    };
    let suspects = WeakSignalsInMemory(world.tables.clone()).all_in(&all_time, ENOUGH);
    suspects.iter().filter(|it| !is_told(&it.entity)).count()
}

pub async fn check_slow_attacks(world: &World) {
    let mut told: BTreeMap<String, BTreeSet<Timestamp>> = BTreeMap::new();
    let signals = world.journal.signals.all().into_iter();
    for signal in signals.filter(|signal: &Signal| *signal.rule_id == *"slow_attack") {
        let about = format!("{:?}", signal.entities);
        told.entry(about).or_default().insert(signal.window.end);
    }
    for (about, times) in told {
        let times: Vec<i64> = times.iter().map(|time| time.unix_ms().unwrap()).collect();
        for pair in times.windows(2) {
            assert!(pair[1] - pair[0] >= 7 * DAY_MS, "{about} is a stream");
        }
    }
    for finding in slow_attacks(&*world.kv).await.unwrap() {
        assert!(finding.is_told, "nobody heard of {finding:?}");
        let is_enough = finding.signals >= ENOUGH.signals && finding.rules >= ENOUGH.rules;
        assert!(is_enough, "{finding:?} is no attack");
    }
    assert_eq!(untold_slow_attacks(world).await, 0);
}
