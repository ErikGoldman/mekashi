//! What Scoring must know once everything has come to an end.

use std::collections::{BTreeMap, BTreeSet};

use score::{INVESTIGATE_AT, ScoreReader};
use serde_json::Value;
use siem_contracts::table_parts::TablePart;
use siem_contracts::{Id, Severity, Signal, TableName};

use crate::World;
use crate::reviewing::is_suspicious;

pub async fn check_scoring(world: &World) {
    let signals = world.journal.signals.all();
    let reader = ScoreReader(&*world.kv);
    let (history, repeatable): (Vec<Value>, Vec<Value>) = world
        .tables
        .rows(TablePart::first_of(TableName::CaseHistory))
        .into_iter()
        .partition(is_made_by_scorer);
    assert_no_copies(&repeatable, &["case_id", "change", "changed_at"]);
    let reviews = world
        .tables
        .rows(TablePart::first_of(TableName::GroupReviews));
    assert_no_copies(
        &history,
        &["case_id", "change", "signal_ids", "merged_into_case_id"],
    );
    assert_no_copies(
        &reviews,
        &[
            "entity_type",
            "entity_value",
            "window_start",
            "trace_id",
            "math_score",
            "model_result",
        ],
    );

    let mut signals_of: BTreeMap<Id, BTreeSet<&str>> = BTreeMap::new();
    for row in &history {
        let case_id: Id = row["case_id"].as_str().unwrap().parse().unwrap();
        let ids = row["signal_ids"].as_array().unwrap().iter();
        let known = signals_of.entry(reader.root(&case_id).await.unwrap());
        known
            .or_default()
            .extend(ids.map(|id| id.as_str().unwrap()));
    }

    let mut cases_of_signal: BTreeMap<&str, BTreeSet<Id>> = BTreeMap::new();
    for ((entity_type, value, day), own) in groups(&signals) {
        let start = format!("{day}T00:00:00.000Z").parse().unwrap();
        let (entity_type, value) = (entity_type.parse().unwrap(), value.parse().unwrap());
        let group = reader.group(&entity_type, &value, &start).await.unwrap();
        let count = |severity| own.iter().filter(|s| s.severity == severity).count() as u64;
        let counts = [Severity::Low, Severity::Medium, Severity::High].map(count);
        let known = [group.counts.low, group.counts.medium, group.counts.high];
        assert_eq!(known, counts, "{value:?} on {day}");
        let [low, medium, high] = counts;
        let score = low.min(4) * 5 + medium.min(3) * 20 + high.min(2) * 50;
        let needs_case = score >= u64::from(INVESTIGATE_AT);
        let has_case = group.case_id.is_some();
        assert!(has_case || !needs_case, "{value:?} on {day} needs a case");
        let may_have_case = needs_case || is_suspicious(&value);
        assert!(!has_case || may_have_case, "{value:?} on {day} has a case");
        match group.case_id {
            Some(case_id) => {
                for signal in own {
                    let id = signal.signal_id.as_str();
                    assert!(signals_of[&case_id].contains(id), "{id} is not in its case");
                    cases_of_signal
                        .entry(id)
                        .or_default()
                        .insert(case_id.clone());
                }
            }
            None => {
                let is_it = |row: &Value| {
                    row["entity_value"] == value.as_str()
                        && row["window_start"].as_str().unwrap().starts_with(day)
                };
                assert!(reviews.iter().any(is_it), "{value:?} is hidden");
            }
        }
    }
    for (signal_id, cases) in cases_of_signal {
        assert_eq!(cases.len(), 1, "{signal_id} is in {cases:?}");
    }
}

fn groups(signals: &[Signal]) -> BTreeMap<(&str, &str, &str), Vec<&Signal>> {
    let mut groups: BTreeMap<(&str, &str, &str), Vec<&Signal>> = BTreeMap::new();
    for signal in signals {
        for entity in &signal.entities {
            let day = &signal.event_time[..10];
            let name = (entity.type_.as_str(), entity.value.as_str(), day);
            groups.entry(name).or_default().push(signal);
        }
    }
    groups
}

/// Such a change happens once. The others can happen to a case many times.
fn is_made_by_scorer(row: &Value) -> bool {
    ["opened", "signals_added", "merged"].contains(&row["change"].as_str().unwrap())
}

fn assert_no_copies(rows: &[Value], fields: &[&str]) {
    let mut seen = BTreeSet::new();
    for row in rows {
        let key: Vec<String> = fields.iter().map(|field| row[field].to_string()).collect();
        assert!(seen.insert(key), "{row} is stored twice");
    }
}
