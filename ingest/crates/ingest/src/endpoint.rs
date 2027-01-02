use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{BlobStore, Clock, Kv, MAX_MESSAGE_BYTES, Queue};
use siem_contracts::progress::{Progress, Step};
use siem_contracts::settings::find_record;
use siem_contracts::{
    Envelope, EnvelopeBody, EnvelopeHeader, Id, InterfaceError, NonEmptyText, SchemaVersion,
    Source, SourceId, TraceId, kv_keys,
};
use uuid::Uuid;

use crate::inbox;
use crate::upload_memory::UploadMemory;

/// Largest request body. Several of them still fit in one raw object.
pub const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

pub struct Endpoint {
    pub kv: Arc<dyn Kv>,
    pub blobs: Arc<dyn BlobStore>,
    /// Read by the [`Batcher`](crate::Batcher).
    pub queue: Arc<dyn Queue>,
    pub clock: Arc<dyn Clock>,
    pub progress: Progress,
    /// For the bodies that arrive at the same time.
    pub memory: UploadMemory,
}

pub struct Submission {
    pub content_type: NonEmptyText,
    /// A sender that repeats a request with the same key and body gets the same record ID.
    pub idempotency_key: Option<String>,
    pub body: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum Rejection {
    /// Says the same for an unknown source, so a caller cannot find out which sources exist.
    #[error("unknown source or wrong credential")]
    Unauthorized,
    #[error("the source is disabled")]
    Disabled,
    #[error("the body is empty")]
    EmptyBody,
    #[error("the body is larger than {MAX_BODY_BYTES} bytes, counted after decompression")]
    BodyTooLarge,
    /// Nobody is there any more to read this.
    #[error("the connection ended before the body did")]
    Interrupted,
    #[error("only gzip is supported as a content encoding")]
    UnsupportedEncoding,
    #[error("the body is not valid gzip")]
    DamagedEncoding,
    #[error("too many requests arrive at once")]
    Busy,
    /// The data may or may not be stored. The sender keeps it and tries again.
    #[error("the request could not be stored")]
    NotStored(#[from] InterfaceError),
}

impl Endpoint {
    /// Call this before reading the body, so that a stranger cannot make the service buffer data.
    pub async fn authenticate(
        &self,
        source_id: &str,
        credential: &str,
    ) -> Result<SourceId, Rejection> {
        let source_id = SourceId::try_from(source_id).map_err(|_| Rejection::Unauthorized)?;
        let source = self.find_source(&source_id).await?;
        if !source
            .credential_digests
            .contains(&sha256(credential.as_bytes()))
        {
            return Err(Rejection::Unauthorized);
        }
        if !source.enabled {
            return Err(Rejection::Disabled);
        }
        Ok(source_id)
    }

    /// Returns only after a durable write (invariant I1).
    pub async fn accept(
        &self,
        source_id: SourceId,
        submission: Submission,
    ) -> Result<Id, Rejection> {
        if submission.body.is_empty() {
            return Err(Rejection::EmptyBody);
        }
        if submission.body.len() > MAX_BODY_BYTES {
            return Err(Rejection::BodyTooLarge);
        }
        let record_id = record_id(&source_id, &submission);
        let envelope = EnvelopeHeader {
            schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
            trace_id: new_trace_id(),
            record_id: record_id.clone(),
            source_id,
            received_at: self.clock.now(),
            content_type: submission.content_type,
        };
        // The log counts even if nobody can note that it is on its way.
        let (source_id, received_at) = (envelope.source_id.clone(), envelope.received_at.clone());
        let (stored, noted) = tokio::join!(
            hand_over(&*self.queue, &*self.blobs, envelope, &submission.body),
            self.progress.note(&source_id, Step::Received, &received_at),
        );
        if let Err(error) = noted {
            tracing::warn!(%error, "nobody noted that a log is on its way");
        }
        stored?;
        Ok(record_id)
    }

    async fn find_source(&self, source_id: &SourceId) -> Result<Source, Rejection> {
        find_record(&*self.kv, &kv_keys::source(source_id))
            .await?
            .ok_or(Rejection::Unauthorized)
    }
}

/// Gives a log to the [`Batcher`](crate::Batcher). Returns only after a durable write.
pub(crate) async fn hand_over(
    queue: &dyn Queue,
    blobs: &dyn BlobStore,
    header: EnvelopeHeader,
    body: &[u8],
) -> Result<(), InterfaceError> {
    let mut envelope = Envelope {
        schema_version: header.schema_version,
        trace_id: header.trace_id,
        record_id: header.record_id,
        source_id: header.source_id,
        received_at: header.received_at,
        content_type: header.content_type,
        body: EnvelopeBody::Inline {
            base64: STANDARD.encode(body),
        },
    };
    let mut message = to_json(&envelope);
    if message.len() >= MAX_MESSAGE_BYTES {
        let path = inbox::path(&envelope.received_at, &envelope.record_id);
        inbox::store(blobs, &path, body).await?;
        envelope.body = EnvelopeBody::Stored {
            path,
            bytes: body.len() as u64,
        };
        message = to_json(&envelope);
    }
    queue.send(&message).await
}

/// The ID covers the body too. A sender that reuses a key for other data would otherwise get two
/// records with one ID, and Storage would hide one of them as a duplicate.
fn record_id(source_id: &SourceId, submission: &Submission) -> Id {
    let id = match &submission.idempotency_key {
        Some(key) => {
            let key = sha256(key.as_bytes());
            let body = sha256(&submission.body);
            let parts = ["record", source_id, &key, &body].join("\n");
            sha256(parts.as_bytes()).to_string()
        }
        None => Uuid::new_v4().to_string(),
    };
    Id::try_from(id).expect("hex digits and hyphens")
}

pub(crate) fn new_trace_id() -> TraceId {
    TraceId::try_from(Uuid::new_v4().simple().to_string()).expect("32 hex digits")
}

fn to_json(envelope: &Envelope) -> String {
    serde_json::to_string(envelope).expect("an envelope is always valid JSON")
}
