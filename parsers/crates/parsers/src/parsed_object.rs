use siem_contracts::decisions::{ParsedRecord, RecordState};
use siem_contracts::identity::event_id;
use siem_contracts::raw_object::RawRecord;
use siem_contracts::{
    EnvelopeHeader, Event, Id, NonEmptyText, ParseFailure, ParseFailureState, RawObjectRef,
    RecordStates, TimeWindow, Timestamp,
};

use crate::entities::entities;
use crate::event_times::{Unreadable, check_times};
use crate::fingerprint::fingerprint;
use crate::index_settings::indexed_values;
use crate::parse_services::version_1;
use crate::repair::Causes;
use crate::runtime::ParsedEvent;
use crate::sandbox::RecordResult;
use crate::worker::ParserVersion;

const MAX_ERROR_CHARACTERS: usize = 1_000;

/// What the parser of a source made of all records of one raw object.
pub(crate) struct ParsedObject {
    pub events: Vec<Event>,
    pub failures: Vec<ParseFailure>,
    pub causes: Causes,
    /// Which records gave how many of the events.
    pub parsed: Vec<ParsedRecord>,
    pub parser_id: Id,
    pub promotion_seq: u64,
    pub window: TimeWindow,
    pub bytes: u64,
}

impl ParsedObject {
    pub fn record_states(&self) -> RecordStates {
        let mut states = vec![RecordState::Pending; self.parsed.len() + self.failures.len()];
        for record in &self.parsed {
            let index = usize::try_from(record.record_index).expect("records fit in memory");
            states[index] = RecordState::Parsed;
        }
        states.into_iter().collect()
    }
}

/// Every record becomes at least one event or a failure. There is at least one record, and a result for each.
pub(crate) fn to_parsed_object(
    records: Vec<(EnvelopeHeader, RawRecord)>,
    results: Vec<RecordResult>,
    reference: &RawObjectRef,
    version: &ParserVersion,
) -> ParsedObject {
    let mut parsed = ParsedObject {
        events: Vec::new(),
        failures: Vec::new(),
        causes: Causes::default(),
        parsed: Vec::new(),
        parser_id: version.parser_id.clone(),
        promotion_seq: version.promotion_seq,
        window: window_with_all(&records),
        bytes: records
            .iter()
            .map(|(_, record)| record.body.len() as u64)
            .sum(),
    };
    assert_eq!(records.len(), results.len(), "a record has no result");
    for (record_index, ((header, record), result)) in (0..).zip(records.into_iter().zip(results)) {
        let checked = result
            .map_err(|problem| Unreadable {
                problem,
                machine: String::new(),
            })
            .and_then(|events| check_times(&version.settings, events, &header.received_at));
        match checked {
            Ok(events) => {
                parsed.parsed.push(ParsedRecord {
                    record_index,
                    events: u32::try_from(events.len()).expect("a record gives few events"),
                });
                let events = (0..).zip(events).map(|(position, event)| {
                    to_event(position, event, &header, &reference.raw_object_id, version)
                });
                parsed.events.extend(events);
            }
            Err(problem) => {
                let failure = to_failure(record_index, &problem, &header, reference, version);
                parsed.causes.add(&failure, &header, &record);
                parsed.failures.push(failure);
            }
        }
    }
    parsed
}

pub(crate) fn to_event(
    position: u64,
    event: ParsedEvent,
    header: &EnvelopeHeader,
    raw_object_id: &Id,
    version: &ParserVersion,
) -> Event {
    let ocsf = serde_json::to_value(&event.ocsf).expect("OCSF fields are valid JSON");
    Event {
        schema_version: version_1(),
        trace_id: header.trace_id.clone(),
        event_id: event_id(&header.record_id, position),
        record_id: header.record_id.clone(),
        position,
        raw_object_id: raw_object_id.clone(),
        source_id: header.source_id.clone(),
        parser_id: version.parser_id.clone(),
        promotion_seq: version.promotion_seq,
        entities: entities(&ocsf, &event.unmapped, &version.settings.group_fields),
        indexed_values: indexed_values(&ocsf, &event.unmapped, &version.settings.indexed_places),
        event_time: event.event_time,
        received_at: header.received_at.clone(),
        ocsf: event.ocsf,
        unmapped: event.unmapped,
    }
}

fn to_failure(
    record_index: u64,
    Unreadable { problem, machine }: &Unreadable,
    header: &EnvelopeHeader,
    reference: &RawObjectRef,
    version: &ParserVersion,
) -> ParseFailure {
    let shown: String = problem.chars().take(MAX_ERROR_CHARACTERS).collect();
    ParseFailure {
        schema_version: version_1(),
        trace_id: header.trace_id.clone(),
        raw_object_id: reference.raw_object_id.clone(),
        record_index,
        record_id: header.record_id.clone(),
        source_id: reference.source_id.clone(),
        parser_id: version.parser_id.clone(),
        fingerprint: fingerprint(&version.parser_id, problem),
        error: NonEmptyText::try_from(shown)
            .unwrap_or_else(|_| "unknown".parse().expect("it is not empty")),
        machine: machine.clone(),
        state: ParseFailureState::Open,
    }
}

fn window_with_all(records: &[(EnvelopeHeader, RawRecord)]) -> TimeWindow {
    let received = || records.iter().map(|(header, _)| &header.received_at);
    TimeWindow {
        start: received().min().expect("an object has records").clone(),
        end: just_after(received().max().expect("an object has records")),
    }
}

/// A window excludes its end.
fn just_after(time: &Timestamp) -> Timestamp {
    let unix_ms = time.unix_ms().expect("the endpoint's clock wrote it");
    Timestamp::from_unix_ms(unix_ms + 1).expect("a four-digit year")
}
