use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{BlobStore, Clock, Kv, MAX_MESSAGE_BYTES, Queue};
use siem_contracts::{
    BlobPath, Envelope, EnvelopeBody, ErrorKind, Id, InterfaceError, NonEmptyText, SchemaVersion,
    Source, SourceId, TraceId, kv_keys,
};
use uuid::Uuid;

/// Largest request body. Several of them still fit in one raw object.
pub const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

pub struct Endpoint {
    pub kv: Arc<dyn Kv>,
    pub blobs: Arc<dyn BlobStore>,
    /// Read by the [`Batcher`](crate::Batcher).
    pub queue: Arc<dyn Queue>,
    pub clock: Arc<dyn Clock>,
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
    #[error("the body is larger than {MAX_BODY_BYTES} bytes")]
    BodyTooLarge,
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
        let mut envelope = Envelope {
            schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
            trace_id: new_trace_id(),
            record_id: record_id.clone(),
            source_id,
            received_at: self.clock.now(),
            content_type: submission.content_type,
            body: EnvelopeBody::Inline {
                base64: STANDARD.encode(&submission.body),
            },
        };
        let mut message = to_json(&envelope);
        if message.len() >= MAX_MESSAGE_BYTES {
            let path = self.store_in_inbox(&envelope, &submission.body).await?;
            envelope.body = EnvelopeBody::Stored { path };
            message = to_json(&envelope);
        }
        self.queue.send(&message).await?;
        Ok(record_id)
    }

    async fn find_source(&self, source_id: &SourceId) -> Result<Source, Rejection> {
        let record = match self.kv.get(&kv_keys::source(source_id)).await {
            Err(error) if error.kind == ErrorKind::NotFound => return Err(Rejection::Unauthorized),
            found => found?,
        };
        serde_json::from_str(&record.value).map_err(|error| {
            let message = format!("the record of source {} is damaged: {error}", **source_id);
            Rejection::NotStored(InterfaceError::new(ErrorKind::Permanent, message))
        })
    }

    async fn store_in_inbox(
        &self,
        envelope: &Envelope,
        body: &[u8],
    ) -> Result<BlobPath, InterfaceError> {
        let date = &envelope.received_at[..10];
        let path = BlobPath::try_from(format!("inbox/{date}/{}", *envelope.record_id))
            .expect("a date and an ID have only characters that a blob path allows");
        match self.blobs.put_new(&path, body).await {
            // Only an earlier try with this very body can have the same record ID.
            Err(error) if error.kind == ErrorKind::Conflict => Ok(path),
            written => written.map(|()| path),
        }
    }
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

fn new_trace_id() -> TraceId {
    TraceId::try_from(Uuid::new_v4().simple().to_string()).expect("32 hex digits")
}

fn to_json(envelope: &Envelope) -> String {
    serde_json::to_string(envelope).expect("an envelope is always valid JSON")
}
