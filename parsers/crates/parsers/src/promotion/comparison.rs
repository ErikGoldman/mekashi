use std::collections::BTreeMap;

use serde_json::Value;
use siem_contracts::Event;

use super::{CheckReport, EVENT_COUNTS, FIELDS, NO_SILENT_LOSS, RECENT_RECORDS, report};
use crate::parsed_object::ParsedObject;

/// How far the number of events may move, in percent.
const EVENT_COUNT_LIMIT: u64 = 10;
/// How many of 100 events may lose a field.
const FIELD_LIMIT: u64 = 5;

/// What the active parser and a new one make of the same records.
#[derive(Default)]
pub(super) struct Comparison {
    raw_files: u64,
    records: u64,
    parsed: u64,
    newly_parsed: u64,
    newly_failed: u64,
    first_new_failure: Option<String>,
    /// These are about the records that both parsers can read.
    before: Counts,
    after: Counts,
}

#[derive(Default)]
struct Counts {
    events: u64,
    /// How many events have a value there. A group field counts under its type too.
    fields: BTreeMap<String, u64>,
}

impl Comparison {
    pub fn add(&mut self, before: &ParsedObject, after: &ParsedObject) {
        self.raw_files += 1;
        self.parsed += after.parsed.len() as u64;
        self.records += (after.parsed.len() + after.failures.len()) as u64;
        let (before_events, after_events) = (events_by_record(before), events_by_record(after));
        for (record_index, events) in &after_events {
            match before_events.get(record_index) {
                None => self.newly_parsed += 1,
                Some(old_events) => {
                    self.before.add(old_events);
                    self.after.add(events);
                }
            }
        }
        for failure in &after.failures {
            if before_events.contains_key(&failure.record_index) {
                self.newly_failed += 1;
                self.first_new_failure
                    .get_or_insert_with(|| failure.error.to_string());
            }
        }
    }

    /// By the new parser.
    pub fn parsed(&self) -> u64 {
        self.parsed
    }

    pub fn no_silent_loss(&self, is_complete: bool) -> CheckReport {
        let (records, raw_files) = (self.records, self.raw_files);
        let tried = format!("{records} records in {raw_files} raw files");
        let details = match is_complete {
            true => tried,
            false => format!("{tried}, and others could not be tried"),
        };
        report(NO_SILENT_LOSS, is_complete, details)
    }

    pub fn recent_records(&self) -> CheckReport {
        let details = match &self.first_new_failure {
            None => format!("{} more can be read now", self.newly_parsed),
            Some(error) => format!(
                "{} cannot be read any more, for example: {error}",
                self.newly_failed
            ),
        };
        report(RECENT_RECORDS, self.newly_failed == 0, details)
    }

    pub fn event_counts(&self) -> CheckReport {
        let (before, after) = (self.before.events, self.after.events);
        let passed = before.abs_diff(after) * 100 <= before * EVENT_COUNT_LIMIT;
        report(
            EVENT_COUNTS,
            passed,
            format!("{before} before, {after} now"),
        )
    }

    pub fn fields(&self) -> CheckReport {
        let lost: Vec<String> = self
            .before
            .fields
            .iter()
            .filter_map(|(field, count)| {
                let before = percent(*count, self.before.events);
                let now = self.after.fields.get(field).copied().unwrap_or(0);
                let after = percent(now, self.after.events);
                (after + FIELD_LIMIT < before)
                    .then(|| format!("{field} is in {after}% of the events, before in {before}%"))
            })
            .collect();
        let details = if lost.is_empty() {
            format!("{} fields are still there", self.before.fields.len())
        } else {
            lost.join(". ")
        };
        report(FIELDS, lost.is_empty(), details)
    }
}

impl Counts {
    fn add(&mut self, events: &[Event]) {
        self.events += events.len() as u64;
        for event in events {
            let mut fields = BTreeMap::new();
            let ocsf = serde_json::to_value(&event.ocsf).expect("OCSF fields are valid JSON");
            note_fields(&ocsf, "", &mut fields);
            for entity in &event.entities {
                fields.insert(format!("(group field) {}", entity.type_.as_str()), ());
            }
            for field in fields.into_keys() {
                *self.fields.entry(field).or_default() += 1;
            }
        }
    }
}

/// `unmapped` is left out, because a better parser moves fields from there into `ocsf`.
fn note_fields(value: &Value, path: &str, fields: &mut BTreeMap<String, ()>) {
    match value {
        Value::Object(inner) => {
            for (name, value) in inner {
                let separator = if path.is_empty() { "" } else { "." };
                note_fields(value, &format!("{path}{separator}{name}"), fields);
            }
        }
        Value::Array(items) => items
            .iter()
            .for_each(|item| note_fields(item, path, fields)),
        Value::Null => {}
        Value::String(text) if text.is_empty() => {}
        _ => {
            fields.insert(path.to_owned(), ());
        }
    }
}

fn events_by_record(parsed: &ParsedObject) -> BTreeMap<u64, &[Event]> {
    let mut rest = parsed.events.as_slice();
    let of_record = parsed.parsed.iter().map(|record| {
        let (events, others) = rest.split_at(record.events as usize);
        rest = others;
        (record.record_index, events)
    });
    of_record.collect()
}

fn percent(part: u64, all: u64) -> u64 {
    (part * 100).checked_div(all).unwrap_or(0)
}
