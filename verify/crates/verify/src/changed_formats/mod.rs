//! Logs whose format changed, so that the starter parsers cannot read them any more.
//!
//! The right answer needs no person: it is what the starter parser made of the same log before the change.

mod json_logs;
mod syslog;
mod times;

use parsers::{ParsedEvent, Parser, STARTER_PARSERS};
use siem_contracts::raw_object::RawRecord;
use siem_contracts::{EnvelopeHeader, Timestamp};

/// The first two become the samples that a model sees. The last one shows whether the parser learned the format or only
/// the samples.
const LOGS_OF_EACH: usize = 3;

pub struct ChangedFormat {
    /// Such as `cloudtrail: a bare list, nested names, epoch seconds`.
    pub name: String,
    pub source_id: &'static str,
    /// In the old format. The repaired parser still has to read it.
    pub old_log: String,
    pub changed_logs: Vec<ChangedLog>,
    /// A parser that reads both formats, so there is a solution.
    pub solution: String,
}

pub struct ChangedLog {
    pub body: String,
    /// The same log in the old format.
    pub before: String,
    pub keeps_milliseconds: bool,
}

/// All that differ from the old format.
pub fn changed_formats() -> Vec<ChangedFormat> {
    let mut formats = json_logs::changed_cloudtrail();
    formats.extend(json_logs::changed_google_workspace());
    formats.extend(syslog::changed_syslog());
    formats
}

pub fn starter_program(source_id: &str) -> &'static str {
    let starter = STARTER_PARSERS.iter().find(|it| it.source_id == source_id);
    starter.expect("each format is of a starter source").program
}

/// The text of `undo` brings `.body` back to the old format if `is_old` is false.
fn solution(source_id: &str, is_old: &str, undo: &str) -> String {
    let starter = starter_program(source_id);
    format!("{is_old}\nif !is_old {{\n{undo}\n}}\n{starter}")
}

impl ChangedLog {
    pub fn expected_events(&self, source_id: &str) -> Vec<ParsedEvent> {
        let parser = Parser::compile(starter_program(source_id)).expect("starter parsers compile");
        let events = parser.parse(&received(source_id, &self.before));
        let mut events = events.expect("it was a log of this source");
        if !self.keeps_milliseconds {
            for event in &mut events {
                event.event_time = without_milliseconds(&event.event_time);
            }
        }
        events
    }
}

fn without_milliseconds(time: &Timestamp) -> Timestamp {
    let unix_ms = time.unix_ms().expect("it is valid");
    Timestamp::from_unix_ms(unix_ms - unix_ms.rem_euclid(1000)).expect("it is valid")
}

fn received(source_id: &str, body: &str) -> RawRecord {
    let header = serde_json::json!({
        "schema_version": 1,
        "trace_id": "0".repeat(32),
        "record_id": "r1",
        "source_id": source_id,
        "received_at": "2026-01-15T12:00:00.000Z",
        "content_type": "text/plain",
    });
    let header: EnvelopeHeader = serde_json::from_value(header).expect("it is a valid header");
    RawRecord {
        header: serde_json::to_vec(&header).expect("it is valid JSON"),
        body: body.as_bytes().to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use parsers::Parser;

    use super::{changed_formats, received, starter_program};

    #[test]
    fn there_are_at_least_200_different_formats() {
        let formats = changed_formats();
        let names: HashSet<&str> = formats.iter().map(|it| it.name.as_str()).collect();
        assert!(formats.len() >= 200, "{}", formats.len());
        assert_eq!(names.len(), formats.len());
    }

    #[test]
    fn only_the_solution_reads_a_changed_log() {
        for format in changed_formats() {
            let (name, source_id) = (&format.name, format.source_id);
            let starter = Parser::compile(starter_program(source_id)).unwrap();
            let solution =
                Parser::compile(&format.solution).unwrap_or_else(|error| panic!("{name}: {error}"));
            let old = received(source_id, &format.old_log);
            let as_before = starter.parse(&old).unwrap();
            assert_eq!(
                solution.parse(&old).unwrap().len(),
                as_before.len(),
                "{name}"
            );
            for log in &format.changed_logs {
                let record = received(source_id, &log.body);
                assert!(starter.parse(&record).is_err(), "{name}: {}", log.body);
                let read = solution
                    .parse(&record)
                    .unwrap_or_else(|error| panic!("{name}: {error}\n{}", log.body));
                assert_eq!(read.len(), log.expected_events(source_id).len(), "{name}");
            }
        }
    }
}
