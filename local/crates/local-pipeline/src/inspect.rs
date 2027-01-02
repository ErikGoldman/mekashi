use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use budget::{LimitStatus, budgets};
use console::{channels, who_has};
use detect::{KnownLogs, slow_attacks, volume_changes, watched_senders};
use local_adapters::{LocalQueue, QueueCounts, StoredMessage};
use model_gateway::{assignments, models};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use siem_contracts::decisions::RecordState;
use siem_contracts::interfaces::{BlobStore, Clock, Kv, KvKey, KvRecord};
use siem_contracts::raw_object::{RawRecord, decompress};
use siem_contracts::settings::all_records;
use siem_contracts::test_log::test_source;
use siem_contracts::testing::unpack;
use siem_contracts::{
    Alert, AlertChannel, BlobPath, Envelope, EnvelopeBody, ErrorKind, Event, FinishedFile,
    GroupModelResult, Id, InterfaceError, ParseFailure, ParsedBatch, RawObjectRef, RawObjectStatus,
    Result, Signal, Source, SourceId, Stage, StageStat, SystemClock, Timestamp, kv_keys,
};
use table_rows::{RowsError, read_events, read_failures};

use crate::LocalPipeline;
use crate::cases::{CaseView, cases, groups_without_case};
use crate::models::use_of_models;
use crate::search::events_of;
use investigate::{QueryResult, SavedReport, newest_report, waiting_case_ids};
use score::{CaseStatus, ScoreReader, case_status};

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
            .filter(|message| !is_test_log(message))
            .map(|message| request_row(message, &file_of_record))
            .collect();
        let parsed = self.parsed_batches().await?;
        let event_count: u64 = parsed.values().map(|batch| batch.event_count).sum();
        let statuses = self.statuses(&raw_files).await?;
        let raw_files: Vec<Value> = raw_files
            .iter()
            .zip(&statuses)
            .map(|((message, reference), status)| {
                let parsed = parsed.get(&reference.raw_object_id);
                raw_file_row(message, reference, parsed, status.as_ref())
            })
            .collect();
        let signals = self.signals().await?;
        let alerts = self.alerts().await?;
        let channels = channels(&*pipeline.kv).await?;
        let cases = self.cases().await?;
        let reviews = all_in(&pipeline.queues.group_reviews).await?;
        let costs = all_in(&pipeline.queues.cost_rows).await?;
        let groups = groups_without_case(&*pipeline.kv, reviews).await?;
        let unreviewed = groups
            .iter()
            .filter(|review| review.model_result == GroupModelResult::NotRun);
        Ok(json!({
            "is_paused": pipeline.is_paused(),
            "queues": self.queue_counts().await?,
            "requests": requests,
            "raw_files": raw_files,
            "event_count": event_count,
            "signal_count": signals.len(),
            "alert_count": alerts.len(),
            "alerts": self.alert_rows(&alerts, &channels).await?,
            "channels": channels,
            "signals": signals.iter().take(ROWS_SHOWN as usize).collect::<Vec<_>>(),
            "case_count": cases.len(),
            "cases": self.case_rows(&cases).await?,
            "uninvestigated_count": self.cases_to_investigate().await?.len(),
            "unreviewed_count": unreviewed.count(),
            "groups": groups.iter().take(ROWS_SHOWN as usize).collect::<Vec<_>>(),
            "watched": watched_senders(&*pipeline.kv).await?,
            "known_until": self.known_until().await?,
            "slow_attacks": slow_attacks(&*pipeline.kv).await?,
            "volume_changes": volume_changes(&*pipeline.kv).await?,
            "spending_limit": self.spending_limit().await?,
            "budgets": budgets(&*pipeline.kv).await?,
            "models": models(&*pipeline.kv).await?,
            "use_of_models": use_of_models(&costs),
            "assignments": assignments(&*pipeline.kv).await?,
            "totals": self.totals(&parsed).await?,
        }))
    }

    /// For each source, until when nobody has to wait for more of its logs.
    async fn known_until(&self) -> Result<BTreeMap<SourceId, Timestamp>> {
        let kv = &*self.pipeline.kv;
        let sources: Vec<Source> = all_records(kv, kv_keys::SOURCES).await?;
        let sources = sources.into_iter().map(|source| source.source_id);
        let sources: BTreeSet<SourceId> = sources.filter(|it| *it != test_source()).collect();
        let known = KnownLogs::read(kv, sources.clone(), SystemClock.now()).await?;
        let until = |source_id: SourceId| {
            let until = known.of_machines_until(&source_id)?;
            Ok((source_id, until))
        };
        sources.into_iter().map(until).collect()
    }

    async fn spending_limit(&self) -> Result<LimitStatus> {
        let status = self.pipeline.spending_limit.status().await;
        status.map_err(|error| InterfaceError::new(ErrorKind::Retryable, error.to_string()))
    }

    async fn queue_counts(&self) -> Result<Map<String, Value>> {
        let queues = &self.pipeline.queues;
        let named = queues.map(|name, queue| (name.to_owned(), queue.clone()));
        let mut counts = Map::new();
        for (name, queue) in named.all() {
            counts.insert(name.clone(), counts_json(queue.counts().await?));
        }
        Ok(counts)
    }

    /// Newest first. One that was sent twice is here once.
    async fn alerts(&self) -> Result<Vec<Alert>> {
        let mut seen = HashSet::new();
        let alerts = all_in(&self.pipeline.queues.alerts).await?;
        Ok(alerts
            .into_iter()
            .filter(|alert: &Alert| seen.insert(alert.alert_id.clone()))
            .collect())
    }

    /// With the names of the channels that have the alert.
    async fn alert_rows(&self, alerts: &[Alert], channels: &[AlertChannel]) -> Result<Vec<Value>> {
        let mut rows = Vec::new();
        for alert in alerts.iter().take(ROWS_SHOWN as usize) {
            let has_alert = who_has(&*self.pipeline.kv, &alert.alert_id, channels).await?;
            let told = channels.iter().zip(has_alert);
            let told = told.filter_map(|(channel, has_alert)| has_alert.then_some(&channel.name));
            rows.push(json!({ "alert": alert, "told": told.collect::<Vec<_>>() }));
        }
        Ok(rows)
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
            EnvelopeBody::Stored { path, .. } => {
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

    /// With the events that it names, once they can be queried.
    pub async fn signal(&self, signal_id: &str) -> Result<Value> {
        let signals = self.signals().await?;
        let signal = signals
            .iter()
            .find(|signal| *signal.signal_id == *signal_id);
        let signal = signal.ok_or_else(|| InterfaceError::new(ErrorKind::NotFound, signal_id))?;
        let events = events_of(&*self.pipeline.query_engine, signal).await?;
        let cases = self.cases().await?;
        let case = cases
            .iter()
            .find(|case| case.signal_ids.contains(&signal.signal_id));
        let case_id = case.map(|case| &case.case_id);
        Ok(json!({ "signal": signal, "events": events, "case_id": case_id }))
    }

    /// Finds a case also by the ID of one that was merged into it.
    pub async fn case(&self, case_id: &str) -> Result<Value> {
        let kv = &*self.pipeline.kv;
        let not_found = || InterfaceError::new(ErrorKind::NotFound, case_id);
        let root: Id = case_id.parse().map_err(|_| not_found())?;
        let root = ScoreReader(kv).root(&root).await?;
        // First of all, so that a person never judges signals that are not shown.
        let status = case_status(kv, &root).await?;
        let cases = self.cases().await?;
        let case = cases.iter().find(|case| case.case_id == root);
        let case = case.ok_or_else(not_found)?;
        let signals = self.signals().await?;
        let signals = signals
            .iter()
            .filter(|signal| case.signal_ids.contains(&signal.signal_id));
        let report = self.report_of(case).await?;
        Ok(json!({
            "case": case,
            "signals": signals.collect::<Vec<_>>(),
            "report": report,
            "status": status.as_ref().map(status_json),
        }))
    }

    /// With how far the investigation of each case is.
    async fn case_rows(&self, cases: &[CaseView]) -> Result<Vec<Value>> {
        let waiting = self.cases_to_investigate().await?;
        let mut rows = Vec::new();
        for case in cases.iter().take(ROWS_SHOWN as usize) {
            let report = self.report_of(case).await?;
            let status = case_status(&*self.pipeline.kv, &case.case_id).await?;
            rows.push(json!({
                "case": case,
                "status": status.as_ref().map(status_json),
                "is_waiting": waiting.contains(&case.case_id),
                "report_status": report.map(|saved| saved.report.status),
            }));
        }
        Ok(rows)
    }

    /// The list also has cases that were closed while they waited. The investigator skips those.
    async fn cases_to_investigate(&self) -> Result<Vec<Id>> {
        let kv = &*self.pipeline.kv;
        let mut open = Vec::new();
        for case_id in waiting_case_ids(kv).await? {
            let status = case_status(kv, &case_id).await?;
            if !status.is_some_and(|status| status.is_closed) {
                open.push(case_id);
            }
        }
        Ok(open)
    }

    async fn report_of(&self, case: &CaseView) -> Result<Option<SavedReport>> {
        let pipeline = &self.pipeline;
        newest_report(&*pipeline.kv, &*pipeline.blobs, &case.case_id).await
    }

    /// The saved result of a query that a report names.
    pub async fn query_result(&self, path: &str) -> Result<Value> {
        let not_found = || InterfaceError::new(ErrorKind::NotFound, path);
        let path: BlobPath = path.parse().map_err(|_| not_found())?;
        let result = self.pipeline.blobs.get(&path).await?;
        let result: QueryResult = serde_json::from_slice(&result).map_err(|_| not_found())?;
        Ok(json!(result))
    }

    async fn cases(&self) -> Result<Vec<CaseView>> {
        let queues = &self.pipeline.queues;
        let requests = all_in(&queues.case_requests).await?;
        let history = all_in(&queues.case_history).await?;
        cases(&*self.pipeline.kv, requests, history).await
    }

    /// Newest first. A signal that was sent twice is here once.
    async fn signals(&self) -> Result<Vec<Signal>> {
        let mut seen = HashSet::new();
        let signals = all_in(&self.pipeline.queues.signals).await?;
        Ok(signals
            .into_iter()
            .filter(|signal: &Signal| seen.insert(signal.signal_id.clone()))
            .collect())
    }

    pub async fn raw_file(&self, path: &BlobPath) -> Result<Value> {
        let status = self.status_at(path).await?;
        let file = self.read(&status.raw_object).await?;
        let ParseResults {
            events,
            are_only_in_the_table,
            failures,
            made_by,
        } = self.parse_results(&status.raw_object).await?;
        // Otherwise a newer parser has the file, and may understand the log.
        let is_last_word = made_by == Some(status.promotion_seq) && !status.deletion_started;
        let states = status.record_states.states();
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
                    "event_count": (!are_only_in_the_table).then_some(events.len()),
                    "events": events.iter().take(EVENTS_SHOWN).collect::<Vec<_>>(),
                    "failure": failure.map(|failure| &failure.error),
                    "can_be_given_up": is_last_word
                        && failure.is_some()
                        && states.get(index) == Some(&RecordState::Pending),
                    "header": serde_json::from_slice::<Value>(&record.header).unwrap_or_default(),
                    "state": states.get(index).map(state_name),
                    "body_bytes": record.body.len(),
                    "body": shown_text(&record.body),
                })
            })
            .collect();
        Ok(json!({
            "reference": status.raw_object,
            "promotion_seq": status.promotion_seq,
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
        let records = unpack(&framed).ok_or_else(|| damaged(&"it cannot be unpacked"))?;
        Ok(RawFile {
            stored_bytes: stored.len(),
            framed_bytes,
            records,
        })
    }

    async fn parse_results(&self, reference: &RawObjectRef) -> Result<ParseResults> {
        let batches = self.parsed_batches().await?;
        let batch = batches.get(&reference.raw_object_id);
        let events = batch.map_or(&[][..], |it| &it.event_files);
        let failures = batch.map_or(&[][..], |it| &it.failure_files);
        let (events, are_only_in_the_table) = match self.finished(events, read_events).await {
            Err(error) if error.kind == ErrorKind::NotFound => (Vec::new(), true),
            events => (events?, false),
        };
        Ok(ParseResults {
            events,
            are_only_in_the_table,
            failures: self.finished(failures, read_failures).await?,
            made_by: batch.map(|it| it.promotion_seq),
        })
    }

    async fn finished<T>(
        &self,
        files: &[FinishedFile],
        read: fn(Vec<u8>) -> std::result::Result<Vec<T>, RowsError>,
    ) -> Result<Vec<T>> {
        let mut rows = Vec::new();
        for file in files {
            let file = self.pipeline.rows.files.blobs.get(&file.path).await?;
            let of_file = read(file)
                .map_err(|error| InterfaceError::new(ErrorKind::Permanent, error.to_string()))?;
            rows.extend(of_file);
        }
        Ok(rows)
    }

    async fn parsed_batches(&self) -> Result<HashMap<Id, ParsedBatch>> {
        let mut batches = Vec::new();
        for (_, queue) in self.pipeline.queues.parsed.iter() {
            batches.extend(all_in(queue).await?);
        }
        batches.retain(|batch: &ParsedBatch| batch.source_id != test_source());
        Ok(newest_by_raw_object(batches))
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
                (reference.source_id != test_source()).then_some((message, reference))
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

    /// None for a file that is deleted.
    async fn statuses(
        &self,
        raw_files: &[(StoredMessage, RawObjectRef)],
    ) -> Result<Vec<Option<RawObjectStatus>>> {
        let key = |(_, it): &(_, RawObjectRef)| kv_keys::raw_object_status(&it.source_id, &it.path);
        let keys: Vec<KvKey> = raw_files.iter().map(key).collect();
        let found = self.pipeline.kv.batch_get(&keys).await?.into_iter();
        let read = |record: KvRecord| serde_json::from_str(&record.value).ok();
        Ok(found.map(|record| record.and_then(read)).collect())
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

    async fn totals(&self, parsed: &HashMap<Id, ParsedBatch>) -> Result<Vec<SourceTotals>> {
        let mut counted = HashSet::new();
        let mut totals: BTreeMap<String, SourceTotals> = BTreeMap::new();
        for message in self.pipeline.queues.stats.recent(3 * FILES_COUNTED).await? {
            let Ok(stat) = serde_json::from_str::<StageStat>(&message.body) else {
                continue;
            };
            let is_of_others = stat.stage == Stage::Ingest && stat.source_id != test_source();
            if !is_of_others || !counted.insert(stat.stat_id.clone()) {
                continue;
            }
            let source = totals.entry(stat.source_id.to_string()).or_default();
            source.source_id = stat.source_id.to_string();
            source.files += 1;
            source.records += stat.records_out;
            source.bytes += stat.bytes;
            // Not from the parser's stats, which count a file again after a replay.
            let batch = parsed.get(&stat.stat_id);
            source.parse_failures += batch.map_or(0, |batch| batch.failure_count);
        }
        Ok(totals.into_values().collect())
    }
}

/// Of the newest parser, as in the tables.
fn newest_by_raw_object(batches: Vec<ParsedBatch>) -> HashMap<Id, ParsedBatch> {
    let mut newest: HashMap<Id, ParsedBatch> = HashMap::new();
    for batch in batches {
        let known = newest.get(&batch.raw_object_id);
        if known.is_none_or(|known| known.promotion_seq < batch.promotion_seq) {
            newest.insert(batch.raw_object_id.clone(), batch);
        }
    }
    newest
}

/// Newest first. It leaves out what nobody can read.
async fn all_in<T: DeserializeOwned>(queue: &LocalQueue) -> Result<Vec<T>> {
    let messages = queue.recent(FILES_COUNTED).await?;
    let read = |message: &StoredMessage| serde_json::from_str(&message.body).ok();
    Ok(messages.iter().filter_map(read).collect())
}

/// What the newest parser made of one raw file. Everything is empty until it has done so.
struct ParseResults {
    events: Vec<Event>,
    /// A merge replaced the file with the events some days ago, so they are not here.
    are_only_in_the_table: bool,
    failures: Vec<ParseFailure>,
    /// The promotion of that parser.
    made_by: Option<u64>,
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
    status: Option<&RawObjectStatus>,
) -> Value {
    let unfinished = status.map(|status| {
        let states = status.record_states.states().into_iter();
        states.filter(|it| *it == RecordState::Pending).count()
    });
    json!({
        "path": reference.path,
        "source_id": reference.source_id,
        "record_count": reference.record_count,
        "announced_at": message.sent_at,
        "event_count": parsed.map(|batch| batch.event_count),
        "failure_count": parsed.map(|batch| batch.failure_count),
        "is_deleted": status.is_none_or(|status| status.deletion_started),
        "unfinished_count": unfinished,
    })
}

fn is_test_log(message: &StoredMessage) -> bool {
    let envelope = serde_json::from_str::<Envelope>(&message.body);
    envelope.is_ok_and(|envelope| envelope.source_id == test_source())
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

/// Without the list of signals, because the history has them.
fn status_json(status: &CaseStatus) -> Value {
    json!({
        "is_closed": status.is_closed,
        "changes": status.changes,
        "verdict": status.verdict,
    })
}
