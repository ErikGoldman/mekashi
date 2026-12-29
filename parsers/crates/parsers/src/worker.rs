use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use siem_contracts::batch::BatchLog;
use siem_contracts::decisions::{
    Accounting, BatchDisposition, DecisionProgram, FramingAnswer, FramingQuestion, ParseAccounting,
    ParseOutput, ParsedRecord, ProgramFailure, RecordFraming, SavedItem,
};
use siem_contracts::identity::{event_id, sha256};
use siem_contracts::interfaces::{BlobStore, Disposition, Handler, Kv, Message, Queue};
use siem_contracts::raw_object::{RawObjectError, RawRecord, decompress};
use siem_contracts::settings::{find_record, setting_for_source};
use siem_contracts::{
    ActiveParser, BlobPath, EnvelopeHeader, ErrorKind, Event, GroupField, GroupFieldsSetting, Id,
    InterfaceError, NonEmptyText, ParseFailure, ParseFailureState, ParsedBatch, RawObjectRef,
    SchemaVersion, SourceId, Stage, StageStat, StagedFile, TableName, TimeWindow, Timestamp,
    kv_keys,
};

use crate::entities::entities;
use crate::fingerprint::fingerprint;
use crate::runtime::{ParsedEvent, Parser};
use crate::staged_files::{StagedFileError, write_events, write_failures};

const MAX_ATTEMPTS: u32 = 20;
const MAX_ERROR_CHARACTERS: usize = 1_000;

/// Parses each announced raw object and stages the result for Storage.
///
/// Every record becomes at least one event or a [`ParseFailure`]. A source without a usable parser
/// gets failures too, so that its data is kept and can be parsed later.
pub struct ParseWorker {
    pub kv: Arc<dyn Kv>,
    pub blobs: Arc<dyn BlobStore>,
    /// Receives a [`ParsedBatch`] for every raw object. Read by Storage.
    pub parsed: Arc<dyn Queue>,
    /// Receives a [`StagedFile`] for failures. Read by Storage.
    pub staged_files: Arc<dyn Queue>,
    /// Receives a [`StageStat`] for every raw object. Read by Storage.
    pub stats: Arc<dyn Queue>,
    pub framing: Arc<dyn DecisionProgram<RecordFraming>>,
    pub accounting: Arc<dyn DecisionProgram<ParseAccounting>>,
    pub disposition: Arc<dyn DecisionProgram<BatchDisposition>>,
    pub compiled: CompiledParsers,
}

/// Keeps the newest parser of each source, because compiling takes longer than most records do.
#[derive(Default)]
pub struct CompiledParsers(Mutex<HashMap<SourceId, Arc<ParserVersion>>>);

struct ParserVersion {
    parser_id: Id,
    promotion_seq: u64,
    /// The error says why no record can be parsed.
    parser: Result<Parser, String>,
}

struct LoadedObject {
    reference: RawObjectRef,
    records: Vec<(EnvelopeHeader, RawRecord)>,
}

struct ParsedObject {
    reference: RawObjectRef,
    events: Vec<Event>,
    /// Which records gave how many of the events.
    parsed: Vec<ParsedRecord>,
    failures: Vec<ParseFailure>,
    window: TimeWindow,
    bytes: u64,
}

#[derive(Debug, thiserror::Error)]
enum WorkerError {
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error(transparent)]
    RawObject(#[from] RawObjectError),
    #[error("a decision program failed: {0}")]
    Program(#[from] ProgramFailure),
    #[error("the raw object does not have the announced records")]
    WrongRecords,
    #[error("the parser's output does not account for every record")]
    Unaccounted,
    #[error(transparent)]
    StagedFile(#[from] StagedFileError),
    #[error("parsing stopped: {0}")]
    Stopped(#[from] tokio::task::JoinError),
}

#[async_trait]
impl Handler for ParseWorker {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let mut log = BatchLog::new(messages);
        for (index, message) in messages.iter().enumerate() {
            let reference: RawObjectRef = match serde_json::from_str(&message.body) {
                Ok(reference) => reference,
                Err(error) => {
                    tracing::warn!(%error, message_id = message.message_id, "not a raw object reference");
                    log.unusable(index);
                    continue;
                }
            };
            log.tried(index, reference.raw_object_id.as_bytes());
            match self.process(reference).await {
                Ok(saved) => log.saved([saved]),
                Err(error) => {
                    tracing::warn!(%error, message_id = message.message_id, "a raw object was not parsed");
                }
            }
        }
        log.dispose(&*self.disposition, MAX_ATTEMPTS).await
    }
}

impl ParseWorker {
    /// Returns which raw object was parsed, with the digest of the staged events as the receipt.
    async fn process(&self, reference: RawObjectRef) -> Result<SavedItem, WorkerError> {
        let version = self.active_version(&reference.source_id).await?;
        let group_fields: Option<GroupFieldsSetting> =
            setting_for_source(&*self.kv, kv_keys::group_fields, &reference.source_id).await?;
        let group_fields = group_fields.map_or(Vec::new(), |setting| setting.group_fields);
        let object = self.load(reference).await?;
        let used_version = version.clone();
        // Parsing takes only computing time, so it must not hold up other work on this thread.
        let parsed =
            tokio::task::spawn_blocking(move || parse_object(object, &used_version, &group_fields))
                .await?;
        self.check_accounting(&parsed).await?;
        self.hand_off(parsed, &version).await
    }

    /// V19. No record may disappear between the raw object and its events and failures.
    async fn check_accounting(&self, parsed: &ParsedObject) -> Result<(), WorkerError> {
        let output = ParseOutput {
            record_count: parsed.reference.record_count,
            event_count: parsed.events.len() as u64,
            parsed: parsed.parsed.clone(),
            failed: parsed
                .failures
                .iter()
                .map(|failure| failure.record_index)
                .collect(),
        };
        match self.accounting.ask(&output).await? {
            Accounting::Complete => Ok(()),
            Accounting::Incomplete => Err(WorkerError::Unaccounted),
        }
    }

    async fn active_version(
        &self,
        source_id: &SourceId,
    ) -> Result<Arc<ParserVersion>, WorkerError> {
        let key = kv_keys::active_parser(source_id);
        let Some(active) = find_record::<ActiveParser>(&*self.kv, &key).await? else {
            return Ok(Arc::new(ParserVersion {
                parser_id: Id::try_from("none").expect("a valid ID"),
                promotion_seq: 0,
                parser: Err("the source has no parser".to_owned()),
            }));
        };
        let promotion_seq = active.promotion_seq.get();
        let known = self.compiled.0.lock().unwrap().get(source_id).cloned();
        if let Some(known) = known
            && known.promotion_seq == promotion_seq
        {
            return Ok(known);
        }
        let version = Arc::new(ParserVersion {
            parser_id: active.parser_id,
            promotion_seq,
            parser: Parser::compile(&active.program)
                .map_err(|report| format!("the parser does not compile: {report}")),
        });
        self.compiled
            .0
            .lock()
            .unwrap()
            .insert(source_id.clone(), version.clone());
        Ok(version)
    }

    async fn load(&self, reference: RawObjectRef) -> Result<LoadedObject, WorkerError> {
        let stored = self.blobs.get(&reference.path).await?;
        let framed = decompress(&stored, &reference.sha256)?;
        let FramingAnswer::Decoded(records) =
            self.framing.ask(&FramingQuestion::Decode(framed)).await?
        else {
            return Err(WorkerError::WrongRecords);
        };
        if records.is_empty() || records.len() as u64 != reference.record_count {
            return Err(WorkerError::WrongRecords);
        }
        let records = records
            .into_iter()
            .map(|record| Ok((record.envelope_header()?, record)))
            .collect::<Result<_, RawObjectError>>()?;
        Ok(LoadedObject { reference, records })
    }

    /// The [`ParsedBatch`] goes after the failures, so Storage never sees a batch whose failures are
    /// missing.
    async fn hand_off(
        &self,
        parsed: ParsedObject,
        version: &ParserVersion,
    ) -> Result<SavedItem, WorkerError> {
        let reference = &parsed.reference;
        let raw_object_id = &reference.raw_object_id;
        if !parsed.failures.is_empty() {
            let file = write_failures(&parsed.failures)?;
            let (batch_id, staged_path) =
                self.stage("parse_failures", raw_object_id, &file).await?;
            let staged = StagedFile {
                schema_version: version_1(),
                trace_id: reference.trace_id.clone(),
                batch_id,
                table: TableName::ParseFailures,
                staged_path,
                row_count: parsed.failures.len() as u64,
            };
            self.staged_files.send(&to_json(&staged)).await?;
        }
        let file = write_events(&parsed.events)?;
        let (digest, staged_path) = self.stage("events", raw_object_id, &file).await?;
        let batch = ParsedBatch {
            schema_version: version_1(),
            trace_id: reference.trace_id.clone(),
            raw_object_id: raw_object_id.clone(),
            parser_id: version.parser_id.clone(),
            promotion_seq: version.promotion_seq,
            staged_path,
            event_count: parsed.events.len() as u64,
            failure_count: parsed.failures.len() as u64,
            is_replay: None,
        };
        self.parsed.send(&to_json(&batch)).await?;
        let failures = parsed.failures.len() as u64;
        let stat = StageStat {
            schema_version: version_1(),
            trace_id: reference.trace_id.clone(),
            stat_id: Id::try_from(format!(
                "{}-{}",
                raw_object_id.as_str(),
                version.promotion_seq
            ))
            .expect("an ID, a hyphen and a number"),
            stage: Stage::Parse,
            source_id: reference.source_id.clone(),
            window: parsed.window,
            records_in: reference.record_count,
            records_out: reference.record_count - failures,
            failures,
            skipped: 0,
            bytes: parsed.bytes,
        };
        self.stats.send(&to_json(&stat)).await?;
        Ok(SavedItem {
            item: batch.raw_object_id.as_bytes().to_vec(),
            receipt: digest.as_bytes().to_vec(),
        })
    }

    /// The name has the digest of the content, so a file that exists already is this very file.
    async fn stage(
        &self,
        table: &str,
        raw_object_id: &Id,
        file: &[u8],
    ) -> Result<(Id, BlobPath), WorkerError> {
        let digest = Id::try_from(sha256(file).to_string()).expect("hex digits");
        let path = format!(
            "staged/{table}/{}/{}.parquet",
            raw_object_id.as_str(),
            digest.as_str()
        );
        let path = BlobPath::try_from(path).expect("IDs are safe in a path");
        match self.blobs.put_new(&path, file).await {
            Err(error) if error.kind == ErrorKind::Conflict => {}
            written => written?,
        }
        Ok((digest, path))
    }
}

fn parse_object(
    object: LoadedObject,
    version: &ParserVersion,
    group_fields: &[GroupField],
) -> ParsedObject {
    let received = || object.records.iter().map(|(header, _)| &header.received_at);
    let window = TimeWindow {
        start: received().min().expect("an object has records").clone(),
        end: just_after(received().max().expect("an object has records")),
    };
    let mut parsed = ParsedObject {
        window,
        bytes: object
            .records
            .iter()
            .map(|(_, record)| record.body.len() as u64)
            .sum(),
        reference: object.reference,
        events: Vec::new(),
        parsed: Vec::new(),
        failures: Vec::new(),
    };
    for (record_index, (header, record)) in (0..).zip(object.records) {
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
                parsed
                    .events
                    .extend((0..).zip(events).map(|(position, event)| {
                        to_event(
                            position,
                            event,
                            &header,
                            &parsed.reference,
                            version,
                            group_fields,
                        )
                    }));
            }
            Err(error) => {
                let failure = to_failure(record_index, &error, header, &parsed.reference, version);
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

/// A window excludes its end.
fn just_after(time: &Timestamp) -> Timestamp {
    let unix_ms = time.unix_ms().expect("the endpoint's clock wrote it");
    Timestamp::from_unix_ms(unix_ms + 1).expect("a four-digit year")
}

fn version_1() -> SchemaVersion {
    SchemaVersion::try_from(1).expect("version 1 exists")
}

fn to_json(record: &impl serde::Serialize) -> String {
    serde_json::to_string(record).expect("contract records are valid JSON")
}
