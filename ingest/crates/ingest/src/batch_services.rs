use std::collections::HashMap;

use async_trait::async_trait;
use siem_contracts::decisions::{Batching, BatchingCall, BatchingReply, Services};
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::Message;
use siem_contracts::progress::Step;
use siem_contracts::raw_object::{
    self, RawObjectError, RawRecord, StoredObject, compress, decompress,
};
use siem_contracts::settings::find_record;
use siem_contracts::{
    BlobPath, Envelope, EnvelopeBody, ErrorKind, Id, InterfaceError, RawObjectRef, RawObjectStatus,
    SchemaVersion, SourceId, Stage, StageStat, TimeWindow, Timestamp, TraceId, kv_keys,
};

use crate::{Batcher, inbox};

/// Carries out what the program asks for while it handles one batch. Every step can be repeated.
pub(crate) struct BatchServices<'a> {
    batcher: &'a Batcher,
    messages: &'a [Message],
    /// By the place of the message.
    loaded: HashMap<u32, LoadedLog>,
    /// The raw object that was saved last.
    saved: Option<SavedObject>,
}

/// What is left to know of a log after the program has its bytes.
#[derive(Clone)]
struct LoadedLog {
    source_id: SourceId,
    trace_id: TraceId,
    received_at: Timestamp,
    body_bytes: u64,
    /// Where the body waited, if it was too large for the message.
    inbox_path: Option<BlobPath>,
}

struct SavedObject {
    reference: RawObjectRef,
    /// In the order of the object. There is at least one.
    logs: Vec<LoadedLog>,
    /// Then its logs are in the table, and the sweeper also removes what this batcher has written.
    is_deleted: bool,
}

#[derive(Debug, thiserror::Error)]
enum ServiceError {
    #[error("the message is not an envelope: {0}")]
    NotAnEnvelope(String),
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error(transparent)]
    RawObject(#[from] RawObjectError),
    #[error("{} holds other data", .0.as_str())]
    PathTaken(BlobPath),
    #[error("the program asked for a message or an object that does not exist")]
    Unknown,
}

#[async_trait]
impl Services<Batching> for BatchServices<'_> {
    async fn answer(&mut self, call: BatchingCall) -> BatchingReply {
        let result = match call {
            BatchingCall::Load { message } => return self.load(message).await,
            BatchingCall::SaveFile { members, framed } => self.save_file(&members, &framed).await,
            BatchingCall::CreateStatus => self.create_status().await,
            BatchingCall::AnnounceFile => self.announce_file().await,
            BatchingCall::CountRecords => self.count_records().await,
            BatchingCall::MarkBodies => self.mark_bodies().await,
        };
        if let Err(error) = &result {
            tracing::warn!(%error, "a raw object was not stored");
        }
        BatchingReply::done_if(result.is_ok())
    }
}

impl<'a> BatchServices<'a> {
    pub(crate) fn new(batcher: &'a Batcher, messages: &'a [Message]) -> Self {
        Self {
            batcher,
            messages,
            loaded: HashMap::new(),
            saved: None,
        }
    }

    async fn load(&mut self, index: u32) -> BatchingReply {
        match self.read_log(index).await {
            Ok((log, record)) => {
                let source = log.source_id.as_bytes().to_vec();
                self.loaded.insert(index, log);
                BatchingReply::Log { source, record }
            }
            Err(error) => {
                tracing::warn!(%error, "a log was not loaded");
                match error {
                    ServiceError::NotAnEnvelope(_) => BatchingReply::Unusable,
                    _ => BatchingReply::NotDone,
                }
            }
        }
    }

    async fn read_log(&self, index: u32) -> Result<(LoadedLog, RawRecord), ServiceError> {
        let message = self.messages.get(index as usize);
        let message = message.ok_or(ServiceError::Unknown)?;
        let envelope: Envelope = serde_json::from_str(&message.body).map_err(not_an_envelope)?;
        let mut log = LoadedLog {
            source_id: envelope.source_id.clone(),
            trace_id: envelope.trace_id.clone(),
            received_at: envelope.received_at.clone(),
            body_bytes: 0,
            inbox_path: None,
        };
        let record = match &envelope.body {
            EnvelopeBody::Stored { path, .. } => {
                log.inbox_path = Some(path.clone());
                let body = inbox::load(&*self.batcher.blobs, path).await?;
                RawRecord::with_body(envelope, body)
            }
            EnvelopeBody::Inline { .. } => RawRecord::from_envelope(envelope),
        };
        let record = record.map_err(not_an_envelope)?;
        log.body_bytes = record.body.len() as u64;
        Ok((log, record))
    }

    async fn save_file(&mut self, members: &[u32], framed: &[u8]) -> Result<(), ServiceError> {
        self.saved = None;
        let logs = members.iter().map(|member| self.loaded.get(member));
        let logs: Option<Vec<LoadedLog>> = logs.map(Option::<&LoadedLog>::cloned).collect();
        let logs = logs.ok_or(ServiceError::Unknown)?;
        let first = logs.first().ok_or(ServiceError::Unknown)?;

        // The ID comes from the content, so a repeated group finds its own object.
        let digest = sha256(framed);
        let parts = &self.batcher.parts;
        let table_part = parts.part_for(&digest, newest(&logs)).await?;
        let raw_object_id = Id::try_from(digest.to_string()).expect("hex digits");
        let path = raw_object::path(&first.source_id, newest(&logs), &raw_object_id);
        let stored = self.write_once(&path, framed).await?;
        let reference = RawObjectRef {
            schema_version: version_1(),
            trace_id: first.trace_id.clone(),
            raw_object_id,
            path,
            source_id: first.source_id.clone(),
            newest_received_at: newest(&logs).clone(),
            record_count: logs.len() as u64,
            sha256: stored.sha256,
            table_part,
            is_replay: None,
        };
        self.saved = Some(SavedObject {
            reference,
            logs,
            is_deleted: false,
        });
        Ok(())
    }

    /// Returns the object that is at `path` afterwards. An earlier try can have compressed the same
    /// data to other bytes, for example before an upgrade of the compression library.
    async fn write_once(
        &self,
        path: &BlobPath,
        framed: &[u8],
    ) -> Result<StoredObject, ServiceError> {
        let blobs = &self.batcher.blobs;
        let new = compress(framed)?;
        match blobs.put_new(path, &new.bytes).await {
            Ok(()) => Ok(new),
            Err(error) if error.kind == ErrorKind::Conflict => {
                let bytes = blobs.get(path).await?;
                let sha256 = sha256(&bytes);
                if decompress(&bytes, &sha256)? != framed {
                    return Err(ServiceError::PathTaken(path.clone()));
                }
                Ok(StoredObject { bytes, sha256 })
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Leaves an existing status alone, because parsers may have updated it already.
    async fn create_status(&mut self) -> Result<(), ServiceError> {
        let SavedObject { reference, .. } = self.saved()?;
        let key = kv_keys::raw_object_status(&reference.source_id, &reference.path);
        let status = RawObjectStatus::all_waiting(reference.clone());
        let created = self
            .batcher
            .kv
            .put_if_absent(&key, &to_json(&status), None)
            .await;
        match created {
            Err(error) if error.kind == ErrorKind::Conflict => {
                let known: Option<RawObjectStatus> = find_record(&*self.batcher.kv, &key).await?;
                let saved = self.saved.as_mut().ok_or(ServiceError::Unknown)?;
                saved.is_deleted = known.is_some_and(|it| it.deletion_started);
                Ok(())
            }
            created => Ok(created.map(|_| ())?),
        }
    }

    /// Parsers were told of a deleted object before, because only then it can be deleted.
    async fn announce_file(&self) -> Result<(), ServiceError> {
        if self.saved()?.is_deleted {
            return Ok(());
        }
        let message = to_json(&self.saved()?.reference);
        Ok(self.batcher.announcements.send(&message).await?)
    }

    async fn count_records(&self) -> Result<(), ServiceError> {
        let RawObjectRef {
            source_id,
            newest_received_at: newest,
            table_part,
            ..
        } = &self.saved()?.reference;
        self.batcher.arrivals.note(source_id, None, newest).await?;
        // Afterwards, because whoever finds this note relies on the other one.
        let step = Step::Bundled(*table_part);
        self.batcher.progress.note(source_id, step, newest).await?;
        let message = to_json(&self.saved()?.stat());
        Ok(self.batcher.stats.send(&message).await?)
    }

    async fn mark_bodies(&self) -> Result<(), ServiceError> {
        for log in &self.saved()?.logs {
            if let Some(path) = &log.inbox_path {
                inbox::mark_finished(&*self.batcher.kv, path).await?;
            }
        }
        Ok(())
    }

    fn saved(&self) -> Result<&SavedObject, ServiceError> {
        self.saved.as_ref().ok_or(ServiceError::Unknown)
    }
}

impl SavedObject {
    fn stat(&self) -> StageStat {
        let RawObjectRef {
            trace_id,
            raw_object_id,
            source_id,
            record_count,
            ..
        } = self.reference.clone();
        StageStat {
            schema_version: version_1(),
            trace_id,
            stat_id: raw_object_id,
            stage: Stage::Ingest,
            source_id,
            window: window_with_all(&self.logs),
            records_in: record_count,
            records_out: record_count,
            failures: 0,
            skipped: 0,
            bytes: self.logs.iter().map(|log| log.body_bytes).sum(),
        }
    }
}

fn newest(logs: &[LoadedLog]) -> &Timestamp {
    let received = logs.iter().map(|log| &log.received_at);
    received.max().expect("an object is never empty")
}

/// A window excludes its end, so it ends one millisecond after the newest log.
fn window_with_all(logs: &[LoadedLog]) -> TimeWindow {
    let oldest = logs.iter().map(|log| &log.received_at).min();
    let newest = newest(logs)
        .unix_ms()
        .expect("the endpoint's clock wrote it");
    TimeWindow {
        start: oldest.expect("an object is never empty").clone(),
        end: Timestamp::from_unix_ms(newest + 1).expect("a four-digit year"),
    }
}

fn not_an_envelope(error: impl ToString) -> ServiceError {
    ServiceError::NotAnEnvelope(error.to_string())
}

fn version_1() -> SchemaVersion {
    SchemaVersion::try_from(1).expect("version 1 exists")
}

fn to_json(record: &impl serde::Serialize) -> String {
    serde_json::to_string(record).expect("contract records are valid JSON")
}
