use std::ops::ControlFlow;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as Json};
use siem_contracts::raw_object::RawRecord;
use siem_contracts::{OcsfFields, Timestamp};
use vrl::compiler::runtime::{Runtime, Terminate};
use vrl::compiler::{Function, Program, TargetValue, TimeZone, compile};
use vrl::diagnostic::Formatter;
use vrl::owned_value_path;
use vrl::value::{Secrets, Value};

/// For one record. The time is checked between two steps of a program, so one function call can go
/// past it.
pub const TIME_LIMIT: Duration = Duration::from_secs(10);

/// A 16 MiB body with the shortest useful lines stays below this.
pub const MAX_EVENTS_PER_RECORD: usize = 300_000;

/// The `vrl` dependency already leaves out the functions that reach the network, the environment and
/// the file system.
const FORBIDDEN_FUNCTIONS: [&[&str]; 4] = [
    ANSWERS_DIFFER_EACH_TIME,
    CAN_TAKE_EXPONENTIAL_TIME,
    CAN_FILL_THE_MEMORY,
    COPIES_LOGS_INTO_OUR_OWN,
];
/// A replay would give other events.
const ANSWERS_DIFFER_EACH_TIME: &[&str] = &[
    "now",
    "random_bool",
    "random_bytes",
    "random_float",
    "random_int",
    "uuid_v4",
    "uuid_v7",
];
const CAN_TAKE_EXPONENTIAL_TIME: &[&str] = &["match_datadog_query", "parse_grok", "parse_groks"];
/// A few bytes in a log can expand to gigabytes.
const CAN_FILL_THE_MEMORY: &[&str] = &[
    "decode_gzip",
    "decode_lz4",
    "decode_snappy",
    "decode_zlib",
    "decode_zstd",
    "range",
];
const COPIES_LOGS_INTO_OUR_OWN: &[&str] = &["log"];

/// A compiled parser program.
pub struct Parser {
    program: Program,
    time_limit: Duration,
}

/// What a program returns for one event.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ParsedEvent {
    pub event_time: Timestamp,
    pub ocsf: OcsfFields,
    pub unmapped: Map<String, Json>,
}

impl Parser {
    /// The error is the compiler's report.
    pub fn compile(source: &str) -> Result<Self, String> {
        compile(source, &allowed_functions())
            .map(|compiled| Self {
                program: compiled.program,
                time_limit: TIME_LIMIT,
            })
            .map_err(|problems| Formatter::new(source, problems).to_string())
    }

    pub fn with_time_limit(self, time_limit: Duration) -> Self {
        Self { time_limit, ..self }
    }

    /// Returns at least one event, or the reason why there is none. The text can hold log content.
    pub fn parse(&self, record: &RawRecord) -> Result<Vec<ParsedEvent>, String> {
        // The libraries behind VRL read untrusted text, and a bug there must cost only this record.
        let returned = catch_unwind(AssertUnwindSafe(|| self.run(record)))
            .map_err(|_| "the program crashed".to_owned())??;
        let Value::Array(events) = returned else {
            return Err("the program did not return a list of events".to_owned());
        };
        if events.is_empty() {
            return Err("the program returned no events".to_owned());
        }
        if events.len() > MAX_EVENTS_PER_RECORD {
            return Err(format!("more than {MAX_EVENTS_PER_RECORD} events"));
        }
        events.into_iter().map(to_event).collect()
    }

    fn run(&self, record: &RawRecord) -> Result<Value, String> {
        let header = record
            .envelope_header()
            .map_err(|error| error.to_string())?;
        let input = [
            ("body", Value::from(record.body.as_slice())),
            ("content_type", Value::from(header.content_type.as_str())),
            ("received_at", Value::from(header.received_at.as_str())),
        ];
        let mut target = TargetValue {
            value: Value::Object(
                input
                    .into_iter()
                    .map(|(name, value)| (name.into(), value))
                    .collect(),
            ),
            metadata: Value::Object(Default::default()),
            secrets: Secrets::default(),
        };
        let deadline = Instant::now() + self.time_limit;
        let mut stop_at_deadline = || match Instant::now() < deadline {
            true => ControlFlow::Continue(()),
            false => ControlFlow::Break(()),
        };
        Runtime::default()
            .resolve_with_control(&mut target, &self.program, &utc(), &mut stop_at_deadline)
            .map_err(|end| match end {
                Terminate::Interrupted => "the program took too long".to_owned(),
                Terminate::Abort(error) | Terminate::Error(error) => error.to_string(),
            })
    }
}

/// VRL's default is the time zone of the machine, which would give each machine other events.
fn utc() -> TimeZone {
    TimeZone::parse("UTC").expect("UTC exists")
}

pub(crate) fn forbidden_functions() -> Vec<&'static str> {
    FORBIDDEN_FUNCTIONS.concat()
}

fn allowed_functions() -> Vec<Box<dyn Function>> {
    let forbidden = forbidden_functions();
    vrl::stdlib::all()
        .into_iter()
        .filter(|function| !forbidden.contains(&function.identifier()))
        .collect()
}

fn to_event(mut returned: Value) -> Result<ParsedEvent, String> {
    let time_path = &owned_value_path!("event_time");
    let Some(Value::Timestamp(exact)) = returned.get(time_path) else {
        return Err("event_time is missing or is not a timestamp".to_owned());
    };
    let event_time = Timestamp::from_unix_ms(exact.timestamp_millis())
        .map_err(|error| format!("event_time: {error}"))?;
    returned.insert(time_path, event_time.as_str());
    let json: Json = returned
        .try_into()
        .map_err(|error| format!("an event is not JSON: {error}"))?;
    let event: ParsedEvent = serde_json::from_value(json)
        .map_err(|error| format!("an event does not have the right form: {error}"))?;
    let type_uid = event
        .ocsf
        .class_uid
        .checked_mul(100)
        .and_then(|class| class.checked_add(event.ocsf.activity_id));
    if type_uid != Some(event.ocsf.type_uid) {
        return Err("type_uid is not class_uid * 100 + activity_id".to_owned());
    }
    Ok(event)
}
