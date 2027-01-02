//! An endpoint and a batcher that share in-memory stores.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use decision_programs::{ProgramClient, built_programs};
use ingest::{Batcher, Endpoint, PartChoice, Submission, UploadMemory};
use serde::de::DeserializeOwned;
use siem_contracts::decisions::{Batching, RecordState};
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{BlobStore, Disposition, Handler, Kv, Message};
use siem_contracts::last_arrivals::LastArrivals;
use siem_contracts::progress::Progress;
use siem_contracts::raw_object::decompress;
use siem_contracts::testing::{ManualClock, MemoryBlobStore, MemoryKv, MemoryQueue, unpack};
use siem_contracts::{
    BlobPath, ErrorKind, NonEmptyText, RawObjectRef, RawObjectStatus, SchemaVersion, Source,
    SourceId, StageStat, Timestamp, kv_keys,
};

/// A little more than one of the largest bodies needs.
pub const UPLOAD_MEMORY: usize = 17 * 1024 * 1024;
pub const CREDENTIAL: &str = "a-test-credential";

pub struct Pipeline {
    pub clock: Arc<ManualClock>,
    pub kv: Arc<MemoryKv>,
    pub blobs: Arc<MemoryBlobStore>,
    pub accepted: Arc<MemoryQueue>,
    pub announced: Arc<MemoryQueue>,
    pub counted: Arc<MemoryQueue>,
    pub endpoint: Arc<Endpoint>,
    pub batcher: Batcher,
}

/// A record as a reader of raw objects sees it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FoundRecord {
    pub source_id: String,
    pub record_id: String,
    pub body: Vec<u8>,
}

impl Pipeline {
    /// Has the enabled sources `syslog` and `cloudtrail`, and the disabled source `retired`.
    pub async fn new() -> Self {
        let clock = Arc::new(ManualClock::starting_at(
            &Timestamp::try_from("2026-01-15T00:00:00.000Z").unwrap(),
        ));
        let kv = Arc::new(MemoryKv::new(clock.clone()));
        let blobs = Arc::new(MemoryBlobStore::default());
        let accepted = Arc::new(MemoryQueue::default());
        let announced = Arc::new(MemoryQueue::default());
        let counted = Arc::new(MemoryQueue::default());
        for (source_id, enabled) in [("syslog", true), ("cloudtrail", true), ("retired", false)] {
            let source = Source {
                schema_version: SchemaVersion::try_from(1).unwrap(),
                source_id: SourceId::try_from(source_id).unwrap(),
                name: NonEmptyText::try_from(source_id).unwrap(),
                enabled,
                credential_digests: vec![sha256(CREDENTIAL.as_bytes())],
            };
            let value = serde_json::to_string(&source).unwrap();
            let key = kv_keys::source(&source.source_id);
            kv.put_if_absent(&key, &value, None).await.unwrap();
        }
        Self {
            endpoint: Arc::new(Endpoint {
                kv: kv.clone(),
                blobs: blobs.clone(),
                queue: accepted.clone(),
                clock: clock.clone(),
                progress: Progress::new(kv.clone(), clock.clone()),
                memory: UploadMemory::new(UPLOAD_MEMORY),
            }),
            batcher: batcher(&clock, &kv, &blobs, &announced, &counted),
            clock,
            kv,
            blobs,
            accepted,
            announced,
            counted,
        }
    }

    /// Repeats the request until it is acknowledged, as a sender does. Returns the record ID.
    pub async fn send_until_accepted(&self, source_id: &str, key: &str, body: &[u8]) -> String {
        for _ in 0..10 {
            if let Ok(source_id) = self.endpoint.authenticate(source_id, CREDENTIAL).await
                && let Ok(id) = self.endpoint.accept(source_id, submission(key, body)).await
            {
                return id.to_string();
            }
        }
        panic!("the request was never accepted");
    }

    pub async fn run_batcher(&self, max_batch: usize) {
        for _ in 0..100 {
            if self.accepted.waiting() == 0 {
                return;
            }
            self.accepted
                .deliver(&self.batcher, max_batch)
                .await
                .unwrap();
        }
        panic!("the queue never became empty");
    }

    /// Reads every announced raw object, as Parsers will.
    pub async fn announced_records(&self) -> Vec<FoundRecord> {
        let mut found = Vec::new();
        for reference in self.announcements().await {
            let stored = self.read_with_retries(&reference.path).await;
            let framed = decompress(&stored, &reference.sha256).unwrap();
            let records = unpack(&framed).expect("a raw file is never damaged");
            assert_eq!(records.len() as u64, reference.record_count);
            let status = self
                .status(&reference)
                .await
                .expect("every object has a status");
            assert_eq!(
                status.record_states.states(),
                vec![RecordState::Pending; records.len()]
            );
            for record in records {
                let header = record.envelope_header().unwrap();
                assert_eq!(header.source_id, reference.source_id);
                found.push(FoundRecord {
                    source_id: header.source_id.to_string(),
                    record_id: header.record_id.to_string(),
                    body: record.body,
                });
            }
        }
        found.sort();
        found
    }

    async fn read_with_retries(&self, path: &BlobPath) -> Vec<u8> {
        loop {
            match self.blobs.get(path).await {
                Err(error) if error.kind == ErrorKind::Retryable => {}
                read => return read.unwrap(),
            }
        }
    }

    pub async fn announcements(&self) -> Vec<RawObjectRef> {
        take_all(&self.announced).await
    }

    pub async fn stats(&self) -> Vec<StageStat> {
        take_all(&self.counted).await
    }

    pub async fn status(&self, reference: &RawObjectRef) -> Option<RawObjectStatus> {
        let key = kv_keys::raw_object_status(&reference.source_id, &reference.path);
        let record = self.kv.batch_get(&[key]).await.unwrap().remove(0);
        record.map(|record| serde_json::from_str(&record.value).unwrap())
    }

    /// The same batcher as in `batcher`. A test can replace its program.
    pub fn new_batcher(&self) -> Batcher {
        batcher(
            &self.clock,
            &self.kv,
            &self.blobs,
            &self.announced,
            &self.counted,
        )
    }
}

fn batcher(
    clock: &Arc<ManualClock>,
    kv: &Arc<MemoryKv>,
    blobs: &Arc<MemoryBlobStore>,
    announced: &Arc<MemoryQueue>,
    counted: &Arc<MemoryQueue>,
) -> Batcher {
    Batcher {
        kv: kv.clone(),
        blobs: blobs.clone(),
        announcements: announced.clone(),
        stats: counted.clone(),
        arrivals: LastArrivals::new(kv.clone()),
        progress: Progress::new(kv.clone(), clock.clone()),
        parts: PartChoice::new(kv.clone(), clock.clone()),
        program: Arc::new(ProgramClient::<Batching>::of_stage(
            &built_programs(),
            Duration::from_secs(10),
        )),
    }
}

async fn take_all<T: DeserializeOwned + Send>(queue: &MemoryQueue) -> Vec<T> {
    let collector = Collector {
        received: Mutex::new(Vec::new()),
    };
    while queue.waiting() > 0 {
        queue.deliver(&collector, 10).await.unwrap();
    }
    collector.received.into_inner().unwrap()
}

pub fn submission(key: &str, body: &[u8]) -> Submission {
    Submission {
        content_type: NonEmptyText::try_from("text/plain").unwrap(),
        idempotency_key: Some(key.to_owned()),
        body: body.to_vec(),
    }
}

struct Collector<T> {
    received: Mutex<Vec<T>>,
}

#[async_trait]
impl<T: DeserializeOwned + Send> Handler for Collector<T> {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let mut disposition = Disposition::default();
        for message in messages {
            let received = serde_json::from_str(&message.body).unwrap();
            self.received.lock().unwrap().push(received);
            disposition.succeeded.push(message.message_id.clone());
        }
        disposition
    }
}
