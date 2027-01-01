//! A parse worker on in-memory stores.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use decision_programs::{ProgramClient, built_programs};
use iceberg_tables::TableFiles;
use parsers::{CompiledParsers, ParseWorker, RecordMarker};
use serde::de::DeserializeOwned;
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{BlobStore, Disposition, Handler, Kv, KvKey, Message, Queue};
use siem_contracts::raw_object::{RawRecord, compress};
use siem_contracts::table_parts::PerPart;
use siem_contracts::testing::{ManualClock, MemoryBlobStore, MemoryKv, MemoryQueue, pack};
use siem_contracts::{
    ActiveParser, EnvelopeHeader, Event, FinishedFile, IndexTypesSetting, ParseFailure,
    ParsedBatch, RawObjectRef, RawObjectStatus, StageStat, Timestamp, kv_keys,
};
use storage::RowWriter;
use table_rows::{RowsError, read_events, read_failures};

use crate::sandbox::sandbox;

pub const TIME_LIMIT: Duration = Duration::from_secs(20);

pub struct Stores {
    /// That of the KV store.
    pub clock: Arc<ManualClock>,
    pub kv: Arc<MemoryKv>,
    pub blobs: Arc<MemoryBlobStore>,
    pub announced: Arc<MemoryQueue>,
    pub parsed: Arc<MemoryQueue>,
    pub stats: Arc<MemoryQueue>,
    pub worker: ParseWorker,
}

/// Everything that the worker handed to Storage. Repeated messages are here once.
pub struct Output {
    pub batches: Vec<ParsedBatch>,
    pub events: Vec<Event>,
    pub failures: Vec<ParseFailure>,
    pub stats: Vec<StageStat>,
}

pub fn golden(path: &str) -> Vec<u8> {
    let folder = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../contracts/fixtures/golden")
        .join(path);
    std::fs::read(&folder).unwrap_or_else(|error| panic!("{}: {error}", folder.display()))
}

pub fn golden_json<T: DeserializeOwned>(path: &str) -> T {
    serde_json::from_slice(&golden(path)).unwrap()
}

pub fn record(source_id: &str, record_id: &str, body: &[u8]) -> RawRecord {
    let header: EnvelopeHeader = serde_json::from_value(serde_json::json!({
        "schema_version": 1,
        "trace_id": "0".repeat(32),
        "record_id": record_id,
        "source_id": source_id,
        "received_at": "2026-01-15T12:00:00.000Z",
        "content_type": "text/plain",
    }))
    .unwrap();
    RawRecord {
        header: serde_json::to_vec(&header).unwrap(),
        body: body.to_vec(),
    }
}

/// Those that every source has as long as nobody changes the golden ones.
fn golden_settings() -> serde_json::Value {
    let group_fields: serde_json::Value = golden_json("group_fields.json");
    let types: IndexTypesSetting = golden_json("index_types.json");
    let mut index_fields: serde_json::Value = golden_json("index_fields.json");
    for place in index_fields["index_fields"].as_array_mut().unwrap() {
        let mut named = types.index_types.iter();
        let type_ = named.find(|it| place["index_type"] == it.name.as_str());
        place["comparison"] = serde_json::json!(type_.unwrap().comparison);
    }
    serde_json::json!({
        "group_fields": group_fields["group_fields"], "indexed_places": index_fields["index_fields"],
        "max_hours_late": 168, "max_minutes_ahead": 10, "otherwise": "fail",
    })
}

impl Stores {
    /// Has the golden settings and no parser.
    pub async fn new() -> Self {
        let start = Timestamp::try_from("2026-01-15T00:00:00.000Z").unwrap();
        let clock = Arc::new(ManualClock::starting_at(&start));
        let kv = Arc::new(MemoryKv::new(clock.clone()));
        let blobs = Arc::new(MemoryBlobStore::default());
        let (parsed, stats) = (
            Arc::new(MemoryQueue::default()),
            Arc::new(MemoryQueue::default()),
        );
        let stores = Self {
            clock: clock.clone(),
            worker: ParseWorker {
                kv: kv.clone(),
                blobs: blobs.clone(),
                rows: RowWriter {
                    files: TableFiles {
                        blobs: blobs.clone(),
                        root: "memory://".to_owned(),
                    },
                    clock,
                },
                parsed: PerPart::new(|_| -> Arc<dyn Queue> { parsed.clone() }),
                stats: stats.clone(),
                marker: RecordMarker {
                    kv: kv.clone(),
                    program: Arc::new(ProgramClient::of_decision(&built_programs(), TIME_LIMIT)),
                },
                program: Arc::new(ProgramClient::of_stage(&built_programs(), TIME_LIMIT)),
                compiled: CompiledParsers::default(),
                sandbox: sandbox(),
            },
            kv,
            blobs,
            announced: Arc::new(MemoryQueue::default()),
            parsed,
            stats,
        };
        let global = siem_contracts::SourceScope::Global;
        for (key, file) in [
            (kv_keys::group_fields(&global), "group_fields.json"),
            (kv_keys::index_types(), "index_types.json"),
            (kv_keys::index_fields(&global), "index_fields.json"),
        ] {
            stores
                .write(&key, &String::from_utf8(golden(file)).unwrap())
                .await;
        }
        stores
    }

    pub async fn write(&self, key: &KvKey, value: &str) {
        let current = self.kv.batch_get(std::slice::from_ref(key)).await.unwrap();
        match &current[0] {
            Some(record) => self
                .kv
                .compare_and_set(key, &record.version, value, None)
                .await
                .unwrap(),
            None => self.kv.put_if_absent(key, value, None).await.unwrap(),
        };
    }

    pub async fn set_parser(&self, source_id: &str, promotion_seq: u64, program: &str) {
        let parser: ActiveParser = serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "source_id": source_id,
            "parser_id": format!("{source_id}-parser"),
            "promotion_seq": promotion_seq,
            "program": program,
            "settings": golden_settings(),
        }))
        .unwrap();
        let key = kv_keys::active_parser(&parser.source_id);
        self.write(&key, &serde_json::to_string(&parser).unwrap())
            .await;
    }

    pub async fn announce(&self, source_id: &str, records: Vec<RawRecord>) -> RawObjectRef {
        let record_count = records.len();
        self.announce_as(source_id, records, record_count).await
    }

    pub async fn announce_as(
        &self,
        source_id: &str,
        records: Vec<RawRecord>,
        record_count: usize,
    ) -> RawObjectRef {
        let framed = pack(&records);
        let stored = compress(&framed).unwrap();
        let raw_object_id = sha256(&framed).to_string();
        let reference: RawObjectRef = serde_json::from_value(serde_json::json!({
            "schema_version": 1,
            "trace_id": "0".repeat(32),
            "path": format!("raw/{source_id}/2026-01-15/{raw_object_id}.zst"),
            "raw_object_id": raw_object_id,
            "source_id": source_id,
            "record_count": record_count,
            "sha256": stored.sha256,
            "table_part": 0,
        }))
        .unwrap();
        self.announce_stored(&reference, &stored.bytes).await;
        reference
    }

    pub async fn announce_stored(&self, reference: &RawObjectRef, stored: &[u8]) {
        self.blobs.put_new(&reference.path, stored).await.unwrap();
        let received_at = Timestamp::try_from("2026-01-15T12:00:00.000Z").unwrap();
        let status = RawObjectStatus::all_waiting(reference.clone(), received_at);
        let key = kv_keys::raw_object_status(&reference.source_id, &reference.path);
        self.write(&key, &serde_json::to_string(&status).unwrap())
            .await;
        self.announced
            .send(&serde_json::to_string(reference).unwrap())
            .await
            .unwrap();
    }

    pub async fn run_worker(&self) {
        for _ in 0..50 {
            if self.announced.waiting() == 0 {
                return;
            }
            self.announced.deliver(&self.worker, 1).await.unwrap();
        }
        panic!("the queue never became empty");
    }

    pub async fn output(&self) -> Output {
        let batches: Vec<ParsedBatch> = take_all(&self.parsed).await;
        let mut events = Vec::new();
        let mut failures = Vec::new();
        for batch in &batches {
            let of_batch = self.read(&batch.event_files, read_events).await;
            assert_eq!(of_batch.len() as u64, batch.event_count);
            events.extend(of_batch);
            let of_batch = self.read(&batch.failure_files, read_failures).await;
            assert_eq!(of_batch.len() as u64, batch.failure_count);
            failures.extend(of_batch);
        }
        Output {
            batches,
            events,
            failures,
            stats: take_all(&self.stats).await,
        }
    }

    async fn read<T>(
        &self,
        files: &[FinishedFile],
        read: fn(Vec<u8>) -> Result<Vec<T>, RowsError>,
    ) -> Vec<T> {
        let mut rows = Vec::new();
        for file in files {
            let data = loop {
                if let Ok(data) = self.blobs.get(&file.path).await {
                    break data;
                }
            };
            assert_eq!(data.len() as u64, file.bytes);
            rows.extend(read(data).unwrap());
        }
        rows
    }
}

pub async fn take_all<T: DeserializeOwned + PartialEq + Send>(queue: &MemoryQueue) -> Vec<T> {
    let collector = Collector(Mutex::new(Vec::new()));
    while queue.waiting() > 0 {
        queue.deliver(&collector, 10).await.unwrap();
    }
    let mut unique = Vec::new();
    for item in collector.0.into_inner().unwrap() {
        if !unique.contains(&item) {
            unique.push(item);
        }
    }
    unique
}

struct Collector<T>(Mutex<Vec<T>>);

#[async_trait]
impl<T: DeserializeOwned + Send> Handler for Collector<T> {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let mut disposition = Disposition::default();
        for message in messages {
            let item = serde_json::from_str(&message.body).unwrap();
            self.0.lock().unwrap().push(item);
            disposition.succeeded.push(message.message_id.clone());
        }
        disposition
    }
}
