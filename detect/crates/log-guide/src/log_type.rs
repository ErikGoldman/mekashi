use std::collections::BTreeMap;
use std::sync::LazyLock;

use detect::{RuleField, fields_in, fields_of, logsource_for_sigma, named_fields};
use parsers::sample_logs;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use siem_contracts::{Event, SourceId};

/// Enough to see every field that is not rare, and a page still opens at once.
const MAX_RECENT_EVENTS: usize = 2_000;

static DESCRIPTIONS: LazyLock<BTreeMap<String, Description>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../log-types.json")).expect("a test reads it")
});

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Description {
    title: String,
    about: String,
    /// Hosts of whoever writes the program that makes these logs, some with the start of a path.
    pub official_sites: Vec<String>,
}

/// None for a source that somebody added here.
pub(crate) fn description_of(source_id: &SourceId) -> Option<&'static Description> {
    DESCRIPTIONS.get(source_id.as_str())
}

#[derive(Debug, Serialize)]
pub struct LogType {
    pub source_id: SourceId,
    pub title: String,
    pub about: String,
    /// What a Sigma rule says to be about these logs. None if there are no names for the fields yet.
    pub logsource: Option<String>,
}

impl LogType {
    pub(crate) fn of(source_id: SourceId) -> Self {
        let known = description_of(&source_id);
        Self {
            title: known.map_or(source_id.to_string(), |it| it.title.clone()),
            about: known.map_or(String::new(), |it| it.about.clone()),
            logsource: logsource_for_sigma(&source_id),
            source_id,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct LogTypeFields {
    /// First those that a rule can name.
    pub fields: Vec<ShownField>,
    /// How many events of the last 24 hours were looked at.
    pub recent_events: usize,
}

#[derive(Debug, Serialize)]
pub struct ShownField {
    #[serde(flatten)]
    pub field: RuleField,
    /// An event of the last 24 hours has it.
    pub is_recent: bool,
}

/// The fields of our samples and of recent events, and those that only have a name. An example from a recent event comes first.
pub(crate) fn fields(source_id: &SourceId, recent: &[Event]) -> LogTypeFields {
    let recent = &recent[recent.len().saturating_sub(MAX_RECENT_EVENTS)..];
    let recent_fields = recent.iter().map(fields_of);
    let samples = sample_logs(source_id).unwrap_or_default();
    let sample_fields = samples.into_iter().flat_map(|it| it.events);
    let in_events = |event: Value| fields_in(source_id, &event);

    let recent_ones = recent_fields.flat_map(in_events).map(|it| (it, true));
    let others = sample_fields
        .flat_map(in_events)
        .chain(named_fields(source_id));
    let mut all = BTreeMap::new();
    for (field, is_recent) in recent_ones.chain(others.map(|it| (it, false))) {
        // Those without a name go to the end. A named one can have several places.
        let called = field.name.as_ref().unwrap_or(&field.place).clone();
        let key = (field.name.is_none(), called);
        all.entry(key).or_insert(ShownField { field, is_recent });
    }
    LogTypeFields {
        fields: all.into_values().collect(),
        recent_events: recent.len(),
    }
}
