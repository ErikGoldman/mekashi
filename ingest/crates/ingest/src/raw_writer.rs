use std::sync::Arc;

use siem_contracts::decisions::{
    DecisionProgram, FramingAnswer, FramingQuestion, ProgramFailure, RecordFraming, SavedItem,
};
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{BlobStore, Kv, Queue};
use siem_contracts::raw_object::{
    self, RawObjectError, RawRecord, StoredObject, compress, decompress,
};
use siem_contracts::{
    BlobPath, ErrorKind, Id, InterfaceError, RawObjectRef, RawObjectStatus, SchemaVersion, Sha256,
    SourceId, Stage, StageStat, TimeWindow, Timestamp, TraceId, kv_keys,
};

/// Writes raw objects. Every step can be repeated, so after a failure the whole group is written
/// again.
pub struct RawWriter {
    pub kv: Arc<dyn Kv>,
    pub blobs: Arc<dyn BlobStore>,
    /// Receives a [`RawObjectRef`] for every raw object. Read by Parsers.
    pub announcements: Arc<dyn Queue>,
    /// Receives a [`StageStat`] for every raw object. Read by Storage.
    pub stats: Arc<dyn Queue>,
    pub framing: Arc<dyn DecisionProgram<RecordFraming>>,
}

/// Records of one source that go into one raw object. There is at least one.
pub(crate) struct RecordGroup {
    pub source_id: SourceId,
    pub trace_id: TraceId,
    pub oldest_received_at: Timestamp,
    pub newest_received_at: Timestamp,
    pub records: Vec<RawRecord>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum WriteError {
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error(transparent)]
    RawObject(#[from] RawObjectError),
    #[error("record framing failed: {0}")]
    Framing(#[from] ProgramFailure),
    #[error("record framing gave the wrong kind of answer")]
    UnexpectedAnswer,
    #[error("{} holds other data", .0.as_str())]
    PathTaken(BlobPath),
}

impl RawWriter {
    /// Returns what was saved: the digest of each record, with the digest of the object as receipt.
    pub(crate) async fn write(&self, group: RecordGroup) -> Result<Vec<SavedItem>, WriteError> {
        let record_count = group.records.len() as u64;
        let bytes = group.records.iter().map(|record| record.body.len() as u64);
        let bytes = bytes.sum();
        let digests: Vec<Sha256> = group.records.iter().map(RawRecord::digest).collect();
        let framed = self.frame(group.records).await?;

        // The ID comes from the content, so a repeated group finds its own object.
        let raw_object_id = Id::try_from(sha256(&framed).to_string()).expect("hex digits");
        let path = raw_object::path(&group.source_id, &group.newest_received_at, &raw_object_id);
        let stored = self.write_once(&path, &framed).await?;
        let reference = RawObjectRef {
            schema_version: version_1(),
            trace_id: group.trace_id.clone(),
            raw_object_id: raw_object_id.clone(),
            path,
            source_id: group.source_id.clone(),
            record_count,
            sha256: stored.sha256.clone(),
        };
        let stat = StageStat {
            schema_version: version_1(),
            trace_id: group.trace_id,
            stat_id: raw_object_id,
            stage: Stage::Ingest,
            source_id: group.source_id,
            window: window_with_both(group.oldest_received_at, &group.newest_received_at),
            records_in: record_count,
            records_out: record_count,
            failures: 0,
            skipped: 0,
            bytes,
        };
        self.create_status(&reference, group.newest_received_at)
            .await?;
        self.announcements.send(&to_json(&reference)).await?;
        self.stats.send(&to_json(&stat)).await?;
        let saved = digests.into_iter().map(|digest| SavedItem {
            item: digest.as_bytes().to_vec(),
            receipt: stored.sha256.as_bytes().to_vec(),
        });
        Ok(saved.collect())
    }

    async fn frame(&self, records: Vec<RawRecord>) -> Result<Vec<u8>, WriteError> {
        match self.framing.ask(&FramingQuestion::Encode(records)).await? {
            FramingAnswer::Encoded(framed) => Ok(framed),
            _ => Err(WriteError::UnexpectedAnswer),
        }
    }

    /// Returns the object that is at `path` afterwards. An earlier try can have compressed the same
    /// data to other bytes, for example before an upgrade of the compression library.
    async fn write_once(&self, path: &BlobPath, framed: &[u8]) -> Result<StoredObject, WriteError> {
        let new = compress(framed)?;
        match self.blobs.put_new(path, &new.bytes).await {
            Ok(()) => Ok(new),
            Err(error) if error.kind == ErrorKind::Conflict => {
                let bytes = self.blobs.get(path).await?;
                let sha256 = sha256(&bytes);
                if decompress(&bytes, &sha256)? != framed {
                    return Err(WriteError::PathTaken(path.clone()));
                }
                Ok(StoredObject { bytes, sha256 })
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Leaves an existing status alone, because parsers may have updated it already.
    async fn create_status(
        &self,
        reference: &RawObjectRef,
        newest_received_at: Timestamp,
    ) -> Result<(), WriteError> {
        let key = kv_keys::raw_object_status(&reference.source_id, &reference.path);
        let status = RawObjectStatus::all_waiting(reference.clone(), newest_received_at);
        match self.kv.put_if_absent(&key, &to_json(&status), None).await {
            Err(error) if error.kind == ErrorKind::Conflict => Ok(()),
            created => Ok(created.map(|_| ())?),
        }
    }
}

/// A window excludes its end, so it ends one millisecond after the newest record.
fn window_with_both(oldest: Timestamp, newest: &Timestamp) -> TimeWindow {
    let newest = newest.unix_ms().expect("the endpoint's clock wrote it");
    TimeWindow {
        start: oldest,
        end: Timestamp::from_unix_ms(newest + 1).expect("a four-digit year"),
    }
}

fn version_1() -> SchemaVersion {
    SchemaVersion::try_from(1).expect("version 1 exists")
}

fn to_json(record: &impl serde::Serialize) -> String {
    serde_json::to_string(record).expect("contract records are valid JSON")
}
