use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use local_adapters::{QueueCounts, StoredMessage};
use parsers::{StagedFileError, read_events, read_failures};
use serde::Serialize;
use serde_json::{Value, json};
use siem_contracts::decisions::{DecisionProgram, FramingAnswer, FramingQuestion, RecordState};
use siem_contracts::interfaces::{BlobStore, Kv};
use siem_contracts::raw_object::{RawRecord, decompress};
use siem_contracts::testing::UnverifiedFraming;
use siem_contracts::{
    BlobPath, Envelope, EnvelopeBody, ErrorKind, Event, Id, InterfaceError, ParseFailure,
    ParsedBatch, RawObjectRef, RawObjectStatus, Result, Stage, StageStat, kv_keys,
};

use crate::LocalPipeline;

const ROWS_SHOWN: u32 = 50;
/// Totals cover about this many raw files, because the queue keeps its messages only for a while.
const FILES_COUNTED: u32 = 5_000;
/// For each record.
const EVENTS_SHOWN: usize = 20;
const MAX_SHOWN_CHARACTERS: usize = 20_000;

/// Reads the state of the pipeline without changing it.
pub struct Inspector {
    pipeline: Arc<LocalPipeline>,
    /// Which records are in a raw file. A raw file never changes, so this never gets old.
    record_ids: Mutex<HashMap<BlobPath, Vec<String>>>,
}

pub struct RawFile {
    pub stored_bytes: usize,
    pub framed_bytes: usize,
    pub records: Vec<RawRecord>,
}

impl Inspector {
    pub fn new(pipeline: Arc<LocalPipeline>) -> Self {
        Self {
            pipeline,
            record_ids: Mutex::default(),
        }
    }

    /// Everything the page shows at once.
    pub async fn overview(&self) -> Result<Value> {
        let pipeline = &self.pipeline;
        let raw_files = self.recent_raw_files().await?;
        let file_of_record = self.file_of_record(&raw_files).await;
        let requests = pipeline.queues.accepted.recent(ROWS_SHOWN).await?;
        let requests: Vec<Value> = requests
            .iter()
            .map(|message| request_row(message, &file_of_record))
            .collect();
        let parsed = self.parsed_batches().await?;
        let event_count: u64 = parsed.values().map(|batch| batch.event_count).sum();
        let raw_files: Vec<Value> = raw_files
            .iter()
            .map(|(message, reference)| {
                raw_file_row(message, reference, parsed.get(&reference.raw_object_id))
            })
            .collect();
        Ok(json!({
            "is_paused": pipeline.is_paused(),
            "queues": {
                "accepted": counts_json(pipeline.queues.accepted.counts().await?),
                "parse": counts_json(pipeline.queues.announced.counts().await?),
                "parsed": counts_json(pipeline.queues.parsed.counts().await?),
                "staged_files": counts_json(pipeline.queues.staged_files.counts().await?),
                "committed": counts_json(pipeline.queues.committed.counts().await?),
                "stats": counts_json(pipeline.queues.stats.counts().await?),
            },
            "requests": requests,
            "raw_files": raw_files,
            "event_count": event_count,
            "totals": self.totals().await?,
        }))
    }

    pub async fn request(&self, message_id: &str) -> Result<Value> {
        let message = self.pipeline.queues.accepted.find(message_id).await?;
        let mut details = json!({
            "message_id": message.message_id,
            "state": message.state.as_str(),
            "attempt": message.attempt,
            "sent_at": message.sent_at,
            "finished_at": message.finished_at,
        });
        let Ok(envelope) = serde_json::from_str::<Envelope>(&message.body) else {
            details["body"] = shown_text(message.body.as_bytes());
            return Ok(details);
        };
        let body = match &envelope.body {
            EnvelopeBody::Inline { base64 } => STANDARD.decode(base64).unwrap_or_default(),
            EnvelopeBody::Stored { path } => {
                details["waits_in"] = json!(path);
                match ingest::load_inbox_body(&*self.pipeline.blobs, path).await {
                    Err(error) if error.kind == ErrorKind::NotFound => {
                        b"(the temporary copy was deleted)".to_vec()
                    }
                    loaded => loaded?,
                }
            }
        };
        details["record_id"] = json!(envelope.record_id);
        details["trace_id"] = json!(envelope.trace_id);
        details["source_id"] = json!(envelope.source_id);
        details["content_type"] = json!(envelope.content_type);
        details["body_bytes"] = json!(body.len());
        details["body"] = shown_text(&body);
        Ok(details)
    }

    pub async fn raw_file(&self, path: &BlobPath) -> Result<Value> {
        let status = self.status_at(path).await?;
        let file = self.read(&status.raw_object).await?;
        let (events, failures) = self.parse_results(&status.raw_object).await?;
        let states = status.states();
        let records: Vec<Value> = file
            .records
            .iter()
            .enumerate()
            .map(|(index, record)| {
                let record_id = record.envelope_header().ok().map(|header| header.record_id);
                let events: Vec<&Event> = events
                    .iter()
                    .filter(|event| Some(&event.record_id) == record_id.as_ref())
                    .collect();
                let failure = failures
                    .iter()
                    .find(|failure| failure.record_index == index as u64);
                json!({
                    "event_count": events.len(),
                    "events": events.iter().take(EVENTS_SHOWN).collect::<Vec<_>>(),
                    "failure": failure.map(|failure| &failure.error),
                    "header": serde_json::from_slice::<Value>(&record.header).unwrap_or_default(),
                    "state": states.get(index).map(state_name),
                    "body_bytes": record.body.len(),
                    "body": shown_text(&record.body),
                })
            })
            .collect();
        Ok(json!({
            "reference": status.raw_object,
            "stored_bytes": file.stored_bytes,
            "framed_bytes": file.framed_bytes,
            "records": records,
        }))
    }

    /// Checks the digest, decompresses the file and takes it apart.
    pub async fn read(&self, reference: &RawObjectRef) -> Result<RawFile> {
        let damaged = |error: &dyn ToString| {
            let message = format!("{}: {}", reference.path.as_str(), error.to_string());
            InterfaceError::new(ErrorKind::Permanent, message)
        };
        let stored = self.pipeline.blobs.get(&reference.path).await?;
        let framed = decompress(&stored, &reference.sha256).map_err(|error| damaged(&error))?;
        let framed_bytes = framed.len();
        match UnverifiedFraming
            .ask(&FramingQuestion::Decode(framed))
            .await
        {
            Ok(FramingAnswer::Decoded(records)) => Ok(RawFile {
                stored_bytes: stored.len(),
                framed_bytes,
                records,
            }),
            answer => Err(damaged(&format!("{answer:?}"))),
        }
    }

    /// What the parse worker staged for one raw file. Both lists are empty until it has done so.
    pub async fn parse_results(
        &self,
        reference: &RawObjectRef,
    ) -> Result<(Vec<Event>, Vec<ParseFailure>)> {
        let events = self.staged("events", reference, read_events).await?;
        let failures = self
            .staged("parse_failures", reference, read_failures)
            .await?;
        Ok((events, failures))
    }

    /// There is one file at most, because nothing here parses a raw file with a second parser.
    async fn staged<T>(
        &self,
        table: &str,
        reference: &RawObjectRef,
        read: fn(Vec<u8>) -> std::result::Result<Vec<T>, StagedFileError>,
    ) -> Result<Vec<T>> {
        let blobs = &self.pipeline.blobs;
        let folder = format!("staged/{table}/{}/", reference.raw_object_id.as_str());
        let Some(path) = blobs.list(&folder, None, 1).await?.paths.pop() else {
            return Ok(Vec::new());
        };
        read(blobs.get(&path).await?)
            .map_err(|error| InterfaceError::new(ErrorKind::Permanent, error.to_string()))
    }

    async fn parsed_batches(&self) -> Result<HashMap<Id, ParsedBatch>> {
        let messages = self.pipeline.queues.parsed.recent(FILES_COUNTED).await?;
        Ok(messages
            .iter()
            .filter_map(|message| serde_json::from_str::<ParsedBatch>(&message.body).ok())
            .map(|batch| (batch.raw_object_id.clone(), batch))
            .collect())
    }

    /// Newest first. A file that was announced twice is here once.
    async fn recent_raw_files(&self) -> Result<Vec<(StoredMessage, RawObjectRef)>> {
        let mut seen = HashSet::new();
        Ok(self
            .pipeline
            .queues
            .announced
            .recent(ROWS_SHOWN)
            .await?
            .into_iter()
            .filter_map(|message| {
                let reference: RawObjectRef = serde_json::from_str(&message.body).ok()?;
                Some((message, reference))
            })
            .filter(|(_, reference)| seen.insert(reference.path.clone()))
            .collect())
    }

    async fn file_of_record(
        &self,
        raw_files: &[(StoredMessage, RawObjectRef)],
    ) -> HashMap<String, BlobPath> {
        let mut file_of_record = HashMap::new();
        for (_, reference) in raw_files {
            for record_id in self.record_ids(reference).await {
                file_of_record.insert(record_id, reference.path.clone());
            }
        }
        file_of_record
    }

    /// Empty if the file cannot be read, for example because it was deleted.
    async fn record_ids(&self, reference: &RawObjectRef) -> Vec<String> {
        let known = self
            .record_ids
            .lock()
            .unwrap()
            .get(&reference.path)
            .cloned();
        if let Some(record_ids) = known {
            return record_ids;
        }
        let Ok(file) = self.read(reference).await else {
            return Vec::new();
        };
        let record_ids: Vec<String> = file
            .records
            .iter()
            .filter_map(|record| Some(record.envelope_header().ok()?.record_id.to_string()))
            .collect();
        self.record_ids
            .lock()
            .unwrap()
            .insert(reference.path.clone(), record_ids.clone());
        record_ids
    }

    async fn status_at(&self, path: &BlobPath) -> Result<RawObjectStatus> {
        let not_found = || InterfaceError::new(ErrorKind::NotFound, path.as_str());
        let source_id = path.split('/').nth(1).ok_or_else(not_found)?;
        let source_id = source_id.parse().map_err(|_| not_found())?;
        let key = kv_keys::raw_object_status(&source_id, path);
        let record = self.pipeline.kv.get(&key).await?;
        serde_json::from_str(&record.value)
            .map_err(|error| InterfaceError::new(ErrorKind::Permanent, error.to_string()))
    }

    async fn totals(&self) -> Result<Vec<SourceTotals>> {
        let mut counted = HashSet::new();
        let mut totals: BTreeMap<String, SourceTotals> = BTreeMap::new();
        for message in self.pipeline.queues.stats.recent(2 * FILES_COUNTED).await? {
            let Ok(stat) = serde_json::from_str::<StageStat>(&message.body) else {
                continue;
            };
            if !counted.insert((stat.stage, stat.source_id.clone(), stat.stat_id)) {
                continue;
            }
            let source = totals.entry(stat.source_id.to_string()).or_default();
            source.source_id = stat.source_id.to_string();
            match stat.stage {
                Stage::Parse => source.parse_failures += stat.failures,
                _ => {
                    source.files += 1;
                    source.records += stat.records_out;
                    source.bytes += stat.bytes;
                }
            }
        }
        Ok(totals.into_values().collect())
    }
}

#[derive(Default, Serialize)]
struct SourceTotals {
    source_id: String,
    files: u64,
    records: u64,
    bytes: u64,
    parse_failures: u64,
}

fn raw_file_row(
    message: &StoredMessage,
    reference: &RawObjectRef,
    parsed: Option<&ParsedBatch>,
) -> Value {
    json!({
        "path": reference.path,
        "source_id": reference.source_id,
        "record_count": reference.record_count,
        "announced_at": message.sent_at,
        "event_count": parsed.map(|batch| batch.event_count),
        "failure_count": parsed.map(|batch| batch.failure_count),
    })
}

fn request_row(message: &StoredMessage, file_of_record: &HashMap<String, BlobPath>) -> Value {
    let envelope = serde_json::from_str::<Envelope>(&message.body).ok();
    let record_id = envelope
        .as_ref()
        .map(|envelope| envelope.record_id.as_str());
    json!({
        "message_id": message.message_id,
        "sent_at": message.sent_at,
        "state": message.state.as_str(),
        "attempt": message.attempt,
        "source_id": envelope.as_ref().map(|envelope| &envelope.source_id),
        "record_id": record_id,
        "is_large": envelope
            .as_ref()
            .is_some_and(|envelope| matches!(envelope.body, EnvelopeBody::Stored { .. })),
        "raw_file": record_id.and_then(|record_id| file_of_record.get(record_id)),
    })
}

fn counts_json(counts: QueueCounts) -> Value {
    json!({
        "waiting": counts.waiting,
        "in_progress": counts.in_progress,
        "succeeded": counts.succeeded,
        "dead_letter": counts.dead_letter,
    })
}

fn state_name(state: &RecordState) -> &'static str {
    match state {
        RecordState::Pending => "waiting",
        RecordState::Parsed => "parsed",
        RecordState::Discarded => "discarded",
    }
}

fn shown_text(bytes: &[u8]) -> Value {
    let text = String::from_utf8_lossy(bytes);
    let shown: String = text.chars().take(MAX_SHOWN_CHARACTERS).collect();
    let is_cut = shown.len() < text.len();
    json!({ "text": shown, "is_cut": is_cut })
}
