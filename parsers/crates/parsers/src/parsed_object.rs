use siem_contracts::decisions::ParsedRecord;
use siem_contracts::identity::event_id;
use siem_contracts::raw_object::RawRecord;
use siem_contracts::{
    EnvelopeHeader, Event, GroupField, Id, NonEmptyText, ParseFailure, ParseFailureState,
    RawObjectRef, TimeWindow, Timestamp,
};

use crate::entities::entities;
use crate::fingerprint::fingerprint;
use crate::parse_services::version_1;
use crate::runtime::ParsedEvent;
use crate::worker::ParserVersion;

const MAX_ERROR_CHARACTERS: usize = 1_000;

/// What the parser of a source made of all records of one raw object.
pub(crate) struct ParsedObject {
    pub events: Vec<Event>,
    pub failures: Vec<ParseFailure>,
    /// Which records gave how many of the events.
    pub parsed: Vec<ParsedRecord>,
    pub parser_id: Id,
    pub promotion_seq: u64,
    pub window: TimeWindow,
    pub bytes: u64,
}

/// Every record becomes at least one event or a failure. There is at least one record.
pub(crate) fn parse_object(
    records: Vec<(EnvelopeHeader, RawRecord)>,
    reference: &RawObjectRef,
    version: &ParserVersion,
    group_fields: &[GroupField],
) -> ParsedObject {
    let mut parsed = ParsedObject {
        events: Vec::new(),
        failures: Vec::new(),
        parsed: Vec::new(),
        parser_id: version.parser_id.clone(),
        promotion_seq: version.promotion_seq,
        window: window_with_all(&records),
        bytes: records
            .iter()
            .map(|(_, record)| record.body.len() as u64)
            .sum(),
    };
    for (record_index, (header, record)) in (0..).zip(records) {
        let result = match &version.parser {
            Ok(parser) => parser.parse(&record),
            Err(reason) => Err(reason.clone()),
        };
        match result {
            Ok(events) => {
                parsed.parsed.push(ParsedRecord {
                    record_index,
                    events: u32::try_from(events.len()).expect("a record gives few events"),
                });
                let events = (0..).zip(events).map(|(position, event)| {
                    to_event(position, event, &header, reference, version, group_fields)
                });
                parsed.events.extend(events);
            }
            Err(error) => {
                let failure = to_failure(record_index, &error, header, reference, version);
                parsed.failures.push(failure);
            }
        }
    }
    parsed
}

fn to_event(
    position: u64,
    event: ParsedEvent,
    header: &EnvelopeHeader,
    reference: &RawObjectRef,
    version: &ParserVersion,
    group_fields: &[GroupField],
) -> Event {
    Event {
        schema_version: version_1(),
        trace_id: header.trace_id.clone(),
        event_id: event_id(&header.record_id, position),
        record_id: header.record_id.clone(),
        position,
        raw_object_id: reference.raw_object_id.clone(),
        source_id: reference.source_id.clone(),
        parser_id: version.parser_id.clone(),
        promotion_seq: version.promotion_seq,
        entities: entities(&event, group_fields),
        event_time: event.event_time,
        ocsf: event.ocsf,
        unmapped: event.unmapped,
    }
}

fn to_failure(
    record_index: u64,
    error: &str,
    header: EnvelopeHeader,
    reference: &RawObjectRef,
    version: &ParserVersion,
) -> ParseFailure {
    let shown: String = error.chars().take(MAX_ERROR_CHARACTERS).collect();
    ParseFailure {
        schema_version: version_1(),
        trace_id: header.trace_id,
        raw_object_id: reference.raw_object_id.clone(),
        record_index,
        record_id: header.record_id,
        source_id: reference.source_id.clone(),
        parser_id: version.parser_id.clone(),
        fingerprint: fingerprint(&version.parser_id, error),
        error: NonEmptyText::try_from(shown)
            .unwrap_or_else(|_| "unknown".parse().expect("it is not empty")),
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
