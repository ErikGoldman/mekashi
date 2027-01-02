use std::sync::Arc;

use async_trait::async_trait;
use siem_contracts::batch::run_stage;
use siem_contracts::decisions::{Batching, StageProgram};
use siem_contracts::interfaces::{BlobStore, Disposition, Handler, Kv, Message, Queue};
use siem_contracts::last_arrivals::LastArrivals;
use siem_contracts::progress::Progress;
use siem_contracts::raw_object::MAX_FRAMED_BYTES;
use siem_contracts::{Envelope, EnvelopeBody, SourceId};

use crate::PartChoice;
use crate::batch_services::BatchServices;

/// Moves logs from the endpoint's queue into raw objects.
///
/// The proved program `core/batcher` runs the stage. It decides what goes into which object, takes the
/// steps in order, and says what became of each message. [`BatchServices`] carries the steps out.
pub struct Batcher {
    pub kv: Arc<dyn Kv>,
    pub blobs: Arc<dyn BlobStore>,
    /// Receives a [`RawObjectRef`](siem_contracts::RawObjectRef) for every raw object. Read by
    /// Parsers.
    pub announcements: Arc<dyn Queue>,
    /// Receives a [`StageStat`](siem_contracts::StageStat) for every raw object. Read by Storage.
    pub stats: Arc<dyn Queue>,
    pub arrivals: LastArrivals,
    pub progress: Progress,
    pub parts: PartChoice,
    pub program: Arc<dyn StageProgram<Batching>>,
}

#[async_trait]
impl Handler for Batcher {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let mut disposition = Disposition::default();
        for part in parts(messages) {
            let mut services = BatchServices::new(self, &part);
            disposition.append(run_stage(&*self.program, &mut services, &part).await);
        }
        disposition
    }
}

/// The program holds all bodies of a part in memory. So a part has as much as one raw object can have, or one message. The
/// logs of a source are together, so that they fill few raw objects.
fn parts(messages: &[Message]) -> Vec<Vec<Message>> {
    let mut messages: Vec<(Option<SourceId>, u64, &Message)> = messages
        .iter()
        .map(|message| {
            let (source_id, bytes) = source_and_size(message);
            (source_id, bytes, message)
        })
        .collect();
    messages.sort_by(|(one, ..), (other, ..)| one.cmp(other));
    let mut parts: Vec<Vec<Message>> = Vec::new();
    let mut free = 0;
    for (_, bytes, message) in messages {
        match parts.last_mut() {
            Some(part) if bytes <= free => part.push(message.clone()),
            _ => {
                parts.push(vec![message.clone()]);
                free = MAX_FRAMED_BYTES as u64;
            }
        }
        free = free.saturating_sub(bytes);
    }
    parts
}

fn source_and_size(message: &Message) -> (Option<SourceId>, u64) {
    let size = message.body.len() as u64;
    let Ok(envelope) = serde_json::from_str::<Envelope>(&message.body) else {
        return (None, size);
    };
    match envelope.body {
        EnvelopeBody::Stored { bytes, .. } => (Some(envelope.source_id), bytes),
        EnvelopeBody::Inline { .. } => (Some(envelope.source_id), size),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;

    fn message(source_id: &str, bytes: u64) -> Message {
        let envelope = serde_json::json!({
            "schema_version": 1,
            "trace_id": "fcfe4fbebf6398c9e6e7fa05d8a74f08",
            "record_id": "record",
            "source_id": source_id,
            "received_at": "2026-01-15T12:00:31.000Z",
            "content_type": "text/plain",
            "body": { "kind": "stored", "path": "inbox/2026-01-15/abc.zst", "bytes": bytes },
        });
        Message {
            message_id: source_id.to_owned(),
            body: envelope.to_string(),
            attempt: 1,
        }
    }

    fn sizes(bodies: &[u64]) -> Vec<usize> {
        let messages: Vec<Message> = bodies.iter().map(|size| message("a", *size)).collect();
        let parts = parts(&messages);
        assert_eq!(parts.concat(), messages);
        parts.iter().map(Vec::len).collect()
    }

    #[test]
    fn a_part_has_no_more_than_fits_into_a_raw_object() {
        assert_eq!(sizes(&[16 * MIB; 10]), [4, 4, 2]);
        assert_eq!(sizes(&[100; 1_000]), [1_000]);
        assert_eq!(sizes(&[MIB, 80 * MIB, MIB, MIB]), [1, 1, 2]);
        assert!(sizes(&[]).is_empty());
    }

    #[test]
    fn the_logs_of_a_source_are_together() {
        let from = ["a", "b", "a", "b"].map(|source_id| message(source_id, 32 * MIB));
        let parts = parts(&from);
        let sources = parts
            .iter()
            .map(|part| part.iter().map(|it| &*it.message_id));
        let sources: Vec<Vec<&str>> = sources.map(Iterator::collect).collect();
        assert_eq!(sources, [["a", "a"], ["b", "b"]]);
    }
}
