use siem_contracts::interfaces::Kv;
use siem_contracts::raw_object::RawRecord;
use siem_contracts::settings::find_record;
use siem_contracts::{
    ActiveParser, EnvelopeHeader, Event, Id, Result, SourceId, Timestamp, TraceId, kv_keys,
};

use crate::parse_services::version_1;
use crate::parsed_object::to_event;
use crate::sandbox::Sandbox;
use crate::worker::ParserVersion;

/// Shows what the active parser of a source makes of logs that nobody sent, such as examples for a rule. It stores nothing.
pub struct LogReader {
    source_id: SourceId,
    version: ParserVersion,
    pub program: String,
}

impl LogReader {
    /// None if the source has no parser.
    pub async fn open(
        kv: &dyn Kv,
        sandbox: &Sandbox,
        source_id: &SourceId,
    ) -> Result<Option<Self>> {
        let key = kv_keys::active_parser(source_id);
        let Some(active) = find_record::<ActiveParser>(kv, &key).await? else {
            return Ok(None);
        };
        Ok(Some(Self {
            source_id: source_id.clone(),
            version: ParserVersion::compile(sandbox, &active).await?,
            program: active.program.to_string(),
        }))
    }

    /// Each log is one that arrives now, even if it says that it is older. The inner error says which one the parser cannot read.
    pub async fn read(
        &self,
        logs: &[&str],
        now: &Timestamp,
    ) -> Result<std::result::Result<Vec<Event>, String>> {
        let headers: Vec<EnvelopeHeader> = (0..logs.len())
            .map(|number| self.header(number, now))
            .collect();
        let records = headers.iter().zip(logs).map(|(header, log)| RawRecord {
            header: serde_json::to_vec(header).expect("a header is valid JSON"),
            body: log.as_bytes().to_vec(),
        });
        let results = self.version.read_all(&records.collect::<Vec<_>>()).await?;
        let nowhere = Id::try_from("nowhere").expect("letters");
        let mut all = Vec::new();
        for (number, (header, result)) in headers.iter().zip(results).enumerate() {
            let events = match result {
                Ok(events) => events,
                Err(problem) => return Ok(Err(format!("log {number}: {problem}"))),
            };
            let events = (0..).zip(events);
            all.extend(events.map(|(position, event)| {
                to_event(position, event, header, &nowhere, &self.version)
            }));
        }
        Ok(Ok(all))
    }

    fn header(&self, number: usize, now: &Timestamp) -> EnvelopeHeader {
        EnvelopeHeader {
            schema_version: version_1(),
            trace_id: TraceId::try_from("0".repeat(32)).expect("hex digits"),
            record_id: Id::try_from(format!("example-{number}")).expect("letters and digits"),
            source_id: self.source_id.clone(),
            received_at: now.clone(),
            content_type: "text/plain".parse().expect("it is not empty"),
        }
    }
}
