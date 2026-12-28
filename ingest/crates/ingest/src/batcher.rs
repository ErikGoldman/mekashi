use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use siem_contracts::decisions::{
    BatchDisposition, BatchFacts, DecisionProgram, Destination, MessageFacts, MessageResult,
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
    pub disposition: Arc<dyn DecisionProgram<BatchDisposition>>,
}

/// A record whose body is in memory.
struct LoadedRecord {
    message_index: usize,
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

impl LoadError {
    /// Only a message that nobody can ever read is given up at once.
    fn result(&self) -> MessageResult {
        match self {
            Self::NotAnEnvelope(_) => MessageResult::PermanentFailure,
            Self::Interface(_) => MessageResult::RetryableFailure,
        }
    }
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
        let mut results = vec![MessageResult::NotReached; messages.len()];
        let mut by_source: BTreeMap<SourceId, Vec<LoadedRecord>> = BTreeMap::new();
        for (index, message) in messages.iter().enumerate() {
            match self.load(index, message).await {
                Ok((source_id, record)) => by_source.entry(source_id).or_default().push(record),
                Err(error) => {
                    tracing::warn!(%error, message_id = message.message_id, "a record was not loaded");
                    results[index] = error.result();
                }
            }
        }
        for (source_id, records) in by_source {
            for group in split_by_size(records, MAX_FRAMED_BYTES) {
                let indexes: Vec<usize> = group.iter().map(|loaded| loaded.message_index).collect();
                let result = match self.store(&source_id, group).await {
                    Ok(receipt) => MessageResult::Written { receipt },
                    Err(error) => {
                        tracing::warn!(%error, source_id = source_id.as_str(), "a raw object was not stored");
                        MessageResult::RetryableFailure
                    }
                };
                for index in indexes {
                    results[index] = result.clone();
                }
            }
        }
        self.dispose(messages, results).await
    }
}

impl Batcher {
    async fn load(
        &self,
        message_index: usize,
        message: &Message,
    ) -> Result<(SourceId, LoadedRecord), LoadError> {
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
            message_index,
            received_at,
            trace_id,
            inbox_path,
            record,
        };
        Ok((source_id, loaded))
    }

    /// Returns the receipt of the write.
    async fn store(
        &self,
        source_id: &SourceId,
        loaded: Vec<LoadedRecord>,
    ) -> Result<Vec<u8>, WriteError> {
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
        let digest = self.writer.write(group).await?;
        for path in inbox_paths.iter().flatten() {
            inbox::mark_finished(&*self.writer.kv, path).await?;
        }
        Ok(digest.as_bytes().to_vec())
    }

    async fn dispose(&self, messages: &[Message], results: Vec<MessageResult>) -> Disposition {
        let facts = BatchFacts {
            max_attempts: MAX_ATTEMPTS,
            messages: messages
                .iter()
                .zip(results)
                .map(|(message, result)| MessageFacts {
                    attempt: message.attempt,
                    result,
                })
                .collect(),
        };
        let destinations = match self.disposition.ask(&facts).await {
            Ok(plan) if plan.destinations.len() == messages.len() => plan.destinations,
            answer => {
                tracing::error!(
                    ?answer,
                    "alarm: batch disposition failed, so the batch is retried"
                );
                vec![Destination::Retry; messages.len()]
            }
        };
        let mut disposition = Disposition::default();
        for (message, destination) in messages.iter().zip(destinations) {
            let list = match destination {
                Destination::Succeeded => &mut disposition.succeeded,
                Destination::Retry => &mut disposition.retry,
                Destination::DeadLetter => &mut disposition.dead_letter,
            };
            list.push(message.message_id.clone());
        }
        disposition
    }
}

/// Splits records into groups whose framed size is at most `max_bytes`. A record that is larger on
/// its own gets a group of its own.
fn split_by_size(records: Vec<LoadedRecord>, max_bytes: usize) -> Vec<Vec<LoadedRecord>> {
    let mut groups: Vec<Vec<LoadedRecord>> = Vec::new();
    let mut size = 0;
    for loaded in records {
        let record_size = RECORD_OVERHEAD + loaded.record.header.len() + loaded.record.body.len();
        match groups.last_mut() {
            Some(group) if size + record_size <= max_bytes => {
                group.push(loaded);
                size += record_size;
            }
            _ => {
                groups.push(vec![loaded]);
                size = OBJECT_OVERHEAD + record_size;
            }
        }
    }
    groups
}

#[cfg(test)]
mod tests {
    use super::*;

    fn records(body_sizes: &[usize]) -> Vec<LoadedRecord> {
        body_sizes
            .iter()
            .enumerate()
            .map(|(message_index, size)| LoadedRecord {
                message_index,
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

    fn group_sizes(body_sizes: &[usize], max_bytes: usize) -> Vec<usize> {
        split_by_size(records(body_sizes), max_bytes)
            .iter()
            .map(Vec::len)
            .collect()
    }

    #[test]
    fn groups_are_filled_up_to_the_limit() {
        let two_records = OBJECT_OVERHEAD + 2 * (RECORD_OVERHEAD + 10);
        assert_eq!(group_sizes(&[10, 10, 10], two_records), [2, 1]);
        assert_eq!(group_sizes(&[10, 10, 10], two_records - 1), [1, 1, 1]);
        assert_eq!(group_sizes(&[10, 500, 10], two_records), [1, 1, 1]);
        assert_eq!(group_sizes(&[], two_records), Vec::<usize>::new());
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
