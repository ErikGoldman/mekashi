use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use siem_contracts::batch::BatchLog;
use siem_contracts::decisions::{
    BatchDisposition, BatchSplit, DecisionProgram, ProgramFailure, SavedItem, SplitFacts,
};
use siem_contracts::interfaces::{Disposition, Handler, Message};
use siem_contracts::raw_object::{MAX_FRAMED_BYTES, RawObjectError, RawRecord};
use siem_contracts::{
    BlobPath, Envelope, EnvelopeBody, InterfaceError, SourceId, Timestamp, TraceId,
};

use crate::inbox;
use crate::raw_writer::{RawWriter, RecordGroup, WriteError};

/// The data was acknowledged, so it gets many tries before a person must look at it.
const MAX_ATTEMPTS: u32 = 20;

/// Bytes that the framing adds to an object, and to each record in it.
const OBJECT_OVERHEAD: usize = 12;
const RECORD_OVERHEAD: usize = 8;

/// Reads envelopes from the endpoint's queue and writes them as raw objects, one source at a time.
pub struct Batcher {
    pub writer: RawWriter,
    pub split: Arc<dyn DecisionProgram<BatchSplit>>,
    pub disposition: Arc<dyn DecisionProgram<BatchDisposition>>,
}

/// A record whose body is in memory.
struct LoadedRecord {
    received_at: Timestamp,
    trace_id: TraceId,
    /// Where the body waited, if it was too large for the message.
    inbox_path: Option<BlobPath>,
    record: RawRecord,
}

#[derive(Debug, thiserror::Error)]
enum LoadError {
    #[error("the message is not an envelope: {0}")]
    NotAnEnvelope(String),
    #[error(transparent)]
    Interface(#[from] InterfaceError),
}

impl From<serde_json::Error> for LoadError {
    fn from(error: serde_json::Error) -> Self {
        Self::NotAnEnvelope(error.to_string())
    }
}

impl From<RawObjectError> for LoadError {
    fn from(error: RawObjectError) -> Self {
        Self::NotAnEnvelope(error.to_string())
    }
}

#[async_trait]
impl Handler for Batcher {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let mut log = BatchLog::new(messages);
        let mut by_source: BTreeMap<SourceId, Vec<LoadedRecord>> = BTreeMap::new();
        for (index, message) in messages.iter().enumerate() {
            match self.load(message).await {
                Ok((source_id, loaded)) => {
                    log.tried(index, loaded.record.digest().as_bytes());
                    by_source.entry(source_id).or_default().push(loaded);
                }
                Err(error) => {
                    tracing::warn!(%error, message_id = message.message_id, "a record was not loaded");
                    match error {
                        LoadError::NotAnEnvelope(_) => log.unusable(index),
                        LoadError::Interface(_) => log.not_loaded(index),
                    }
                }
            }
        }
        for (source_id, records) in by_source {
            let groups = match self.split(records).await {
                Ok(groups) => groups,
                Err(error) => {
                    tracing::error!(%error, source_id = source_id.as_str(), "alarm: records were not split");
                    continue;
                }
            };
            for group in groups {
                match self.store(&source_id, group).await {
                    Ok(saved) => log.saved(saved),
                    Err(error) => {
                        tracing::warn!(%error, source_id = source_id.as_str(), "a raw object was not stored");
                    }
                }
            }
        }
        log.dispose(&*self.disposition, MAX_ATTEMPTS).await
    }
}

impl Batcher {
    async fn load(&self, message: &Message) -> Result<(SourceId, LoadedRecord), LoadError> {
        let envelope: Envelope = serde_json::from_str(&message.body)?;
        let source_id = envelope.source_id.clone();
        let received_at = envelope.received_at.clone();
        let trace_id = envelope.trace_id.clone();
        let inbox_path = match &envelope.body {
            EnvelopeBody::Stored { path } => Some(path.clone()),
            EnvelopeBody::Inline { .. } => None,
        };
        let record = match &inbox_path {
            Some(path) => {
                let body = inbox::load(&*self.writer.blobs, path).await?;
                RawRecord::with_body(envelope, body)?
            }
            None => RawRecord::from_envelope(envelope)?,
        };
        let loaded = LoadedRecord {
            received_at,
            trace_id,
            inbox_path,
            record,
        };
        Ok((source_id, loaded))
    }

    /// Each group fits into one raw object, unless it is one record that is too large by itself.
    async fn split(
        &self,
        records: Vec<LoadedRecord>,
    ) -> Result<Vec<Vec<LoadedRecord>>, ProgramFailure> {
        let framed_bytes = |loaded: &LoadedRecord| {
            (RECORD_OVERHEAD + loaded.record.header.len() + loaded.record.body.len()) as u64
        };
        let facts = SplitFacts {
            max_bytes: MAX_FRAMED_BYTES as u64,
            group_overhead: OBJECT_OVERHEAD as u64,
            record_bytes: records.iter().map(framed_bytes).collect(),
        };
        let plan = self.split.ask(&facts).await?;
        take_groups(records, &plan.group_lengths).ok_or(ProgramFailure::BadReply)
    }

    async fn store(
        &self,
        source_id: &SourceId,
        loaded: Vec<LoadedRecord>,
    ) -> Result<Vec<SavedItem>, WriteError> {
        let received = || loaded.iter().map(|loaded| loaded.received_at.clone());
        let oldest_received_at = received().min().expect("a group is never empty");
        let newest_received_at = received().max().expect("a group is never empty");
        let trace_id = loaded[0].trace_id.clone();
        let (inbox_paths, records): (Vec<_>, Vec<_>) = loaded
            .into_iter()
            .map(|loaded| (loaded.inbox_path, loaded.record))
            .unzip();
        let group = RecordGroup {
            source_id: source_id.clone(),
            trace_id,
            oldest_received_at,
            newest_received_at,
            records,
        };
        let saved = self.writer.write(group).await?;
        for path in inbox_paths.iter().flatten() {
            inbox::mark_finished(&*self.writer.kv, path).await?;
        }
        Ok(saved)
    }
}

/// Records of consecutive groups. None if the lengths do not add up to the number of records.
fn take_groups(records: Vec<LoadedRecord>, lengths: &[u32]) -> Option<Vec<Vec<LoadedRecord>>> {
    let mut records = records.into_iter();
    let groups: Vec<Vec<LoadedRecord>> = lengths
        .iter()
        .map(|length| records.by_ref().take(*length as usize).collect())
        .collect();
    let is_exact = records.next().is_none()
        && groups
            .iter()
            .zip(lengths)
            .all(|(group, length)| !group.is_empty() && group.len() == *length as usize);
    is_exact.then_some(groups)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn records(body_sizes: &[usize]) -> Vec<LoadedRecord> {
        body_sizes
            .iter()
            .map(|size| LoadedRecord {
                received_at: Timestamp::try_from("2026-01-15T00:00:00.000Z").unwrap(),
                trace_id: TraceId::try_from("0".repeat(32)).unwrap(),
                inbox_path: None,
                record: RawRecord {
                    header: vec![],
                    body: vec![0; *size],
                },
            })
            .collect()
    }

    #[test]
    fn groups_must_have_every_record() {
        let taken = |lengths: &[u32]| {
            let groups = take_groups(records(&[1, 2, 3]), lengths)?;
            let sizes = groups.iter().map(|group| group.len());
            Some(sizes.collect::<Vec<usize>>())
        };
        assert_eq!(taken(&[2, 1]), Some(vec![2, 1]));
        for wrong in [&[2][..], &[2, 2], &[0, 3], &[3, 0], &[]] {
            assert_eq!(taken(wrong), None, "{wrong:?}");
        }
    }

    #[tokio::test]
    async fn the_overhead_matches_the_real_framing() {
        use siem_contracts::decisions::{FramingAnswer, FramingQuestion};
        use siem_contracts::testing::UnverifiedFraming;
        let framed = |sizes: &'static [usize]| async {
            let records = records(sizes).into_iter().map(|loaded| loaded.record);
            let question = FramingQuestion::Encode(records.collect());
            match UnverifiedFraming.ask(&question).await {
                Ok(FramingAnswer::Encoded(bytes)) => bytes.len(),
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(framed(&[]).await, OBJECT_OVERHEAD);
        assert_eq!(framed(&[5]).await, OBJECT_OVERHEAD + RECORD_OVERHEAD + 5);
    }
}
