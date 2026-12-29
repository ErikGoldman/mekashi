use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value};
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::Kv;
use siem_contracts::raw_object::RawRecord;
use siem_contracts::settings::all_records;
use siem_contracts::{
    EnvelopeHeader, ErrorKind, ExpectedEvent, Id, NonEmptyText, ParserTest, Result, SourceId,
    Timestamp, TraceId, kv_keys,
};

use crate::parse_services::version_1;
use crate::runtime::ParsedEvent;
use crate::sandbox::{RecordResult, Sandbox, SandboxedParser};

/// Expects what the program makes of the record now, so a person should look at the events before the
/// test is kept. The inner error says why the program gives none.
pub async fn test_from_sample(
    sandbox: &Sandbox,
    program: &str,
    source_id: &SourceId,
    content_type: NonEmptyText,
    received_at: Timestamp,
    body: &[u8],
) -> Result<std::result::Result<ParserTest, String>> {
    let sample = sample(source_id, content_type, received_at, body);
    match sandbox.compile(program).await? {
        Ok(parser) => expect_what_it_reads(&parser, sample).await,
        Err(report) => Ok(Err(report)),
    }
}

/// A test that expects nothing yet.
pub(crate) fn sample(
    source_id: &SourceId,
    content_type: NonEmptyText,
    received_at: Timestamp,
    body: &[u8],
) -> ParserTest {
    ParserTest {
        schema_version: version_1(),
        source_id: source_id.clone(),
        content_type,
        received_at,
        base64: STANDARD.encode(body),
        expected_events: Vec::new(),
    }
}

pub(crate) async fn expect_what_it_reads(
    parser: &SandboxedParser,
    sample: ParserTest,
) -> Result<std::result::Result<ParserTest, String>> {
    let read = match record_of(&sample) {
        Ok(record) => parser.parse(&record).await?,
        Err(error) => Err(error),
    };
    Ok(read.map(|events| {
        let expected_events = events.into_iter().map(|event| ExpectedEvent {
            event_time: event.event_time,
            ocsf: event.ocsf,
            unmapped: event.unmapped,
        });
        ParserTest {
            expected_events: expected_events.collect(),
            ..sample
        }
    }))
}

pub async fn parser_tests(kv: &dyn Kv, source_id: &SourceId) -> Result<Vec<ParserTest>> {
    all_records(kv, &kv_keys::parser_tests(source_id)).await
}

/// Leaves an older test of the same record as it is, because nobody may weaken one.
pub(super) async fn add_tests(kv: &dyn Kv, tests: &[ParserTest]) -> Result<()> {
    for test in tests {
        let record = [test.content_type.as_str(), &test.received_at, &test.base64];
        let digest = sha256(record.join("\n").as_bytes());
        let key = kv_keys::parser_test(&test.source_id, &digest);
        let value = serde_json::to_string(test).expect("a test is valid JSON");
        match kv.put_if_absent(&key, &value, None).await {
            Err(error) if error.kind == ErrorKind::Conflict => {}
            added => {
                added?;
            }
        }
    }
    Ok(())
}

/// Says for each failed test what is wrong.
pub(super) async fn failed_tests(
    parser: &SandboxedParser,
    tests: &[ParserTest],
) -> Result<Vec<String>> {
    let mut failed = Vec::new();
    for test in tests {
        let checked = match record_of(test) {
            Ok(record) => check(parser.parse(&record).await?, &test.expected_events),
            Err(error) => Err(format!("a test is damaged: {error}")),
        };
        failed.extend(checked.err());
    }
    Ok(failed)
}

fn check(result: RecordResult, expected: &[ExpectedEvent]) -> std::result::Result<(), String> {
    let events = match result {
        Err(_) if expected.is_empty() => return Ok(()),
        parsed => parsed?,
    };
    if events.len() != expected.len() {
        let (count, wanted) = (events.len(), expected.len());
        return Err(format!("a record gave {count} events instead of {wanted}"));
    }
    events
        .iter()
        .zip(expected)
        .try_for_each(|(event, expected)| check_event(event, expected))
}

/// The event may have more than the test expects, so that a better parser passes.
fn check_event(event: &ParsedEvent, expected: &ExpectedEvent) -> std::result::Result<(), String> {
    if event.event_time != expected.event_time {
        let (time, wanted) = (event.event_time.as_str(), expected.event_time.as_str());
        return Err(format!("event_time is {time} instead of {wanted}"));
    }
    let to_json = |ocsf| serde_json::to_value(ocsf).expect("OCSF fields are valid JSON");
    contains(&to_json(&event.ocsf), &to_json(&expected.ocsf), "ocsf")?;
    fields_contain(&event.unmapped, &expected.unmapped, "unmapped")
}

fn contains(value: &Value, expected: &Value, path: &str) -> std::result::Result<(), String> {
    match (value, expected) {
        (Value::Object(value), Value::Object(expected)) => fields_contain(value, expected, path),
        (Value::Array(items), Value::Array(expected)) if items.len() == expected.len() => items
            .iter()
            .zip(expected)
            .try_for_each(|(item, expected)| contains(item, expected, path)),
        _ if value == expected => Ok(()),
        _ => Err(format!("{path} is {value} instead of {expected}")),
    }
}

fn fields_contain(
    fields: &Map<String, Value>,
    expected: &Map<String, Value>,
    path: &str,
) -> std::result::Result<(), String> {
    expected.iter().try_for_each(|(name, expected)| {
        let path = format!("{path}.{name}");
        let value = fields.get(name);
        let value = value.ok_or_else(|| format!("{path} is missing"))?;
        contains(value, expected, &path)
    })
}

fn record_of(test: &ParserTest) -> std::result::Result<RawRecord, String> {
    let header = EnvelopeHeader {
        schema_version: version_1(),
        trace_id: TraceId::try_from("0".repeat(32)).expect("hex digits"),
        record_id: Id::try_from("test").expect("letters"),
        source_id: test.source_id.clone(),
        received_at: test.received_at.clone(),
        content_type: test.content_type.clone(),
    };
    Ok(RawRecord {
        header: serde_json::to_vec(&header).map_err(|error| error.to_string())?,
        body: STANDARD
            .decode(&test.base64)
            .map_err(|error| error.to_string())?,
    })
}
