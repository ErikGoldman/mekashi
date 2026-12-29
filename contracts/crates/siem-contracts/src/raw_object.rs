//! The byte format of a raw object. `contracts/RAW_OBJECTS.md` describes it.
//!
//! The verified core frames records (V3). This module does what the core cannot: it compresses the
//! framed bytes, and checks their digest before anything reads them.

use std::io::Read;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use borsh::{BorshDeserialize, BorshSerialize};

use crate::identity::sha256;
use crate::{BlobPath, Envelope, EnvelopeBody, EnvelopeHeader, Id, Sha256, SourceId, Timestamp};

/// First bytes of a framed object. The digit is the format version.
pub const MAGIC: [u8; 8] = *b"SIEMRAW1";

/// Largest framed object, before compression. Ingest starts a new object before it gets here.
pub const MAX_FRAMED_BYTES: usize = 64 * 1024 * 1024;

const COMPRESSION_LEVEL: i32 = 3;

/// One request body with its details, as the framing sees it.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct RawRecord {
    /// An [`EnvelopeHeader`] as JSON.
    pub header: Vec<u8>,
    /// Exactly the bytes that the sender posted.
    pub body: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub enum RawObjectError {
    #[error("the framed object is larger than {MAX_FRAMED_BYTES} bytes")]
    TooLarge,
    #[error("the stored bytes do not match the digest")]
    WrongDigest,
    #[error("the object could not be compressed or decompressed")]
    Compression(#[from] std::io::Error),
    #[error("the body is stored under {}, so its bytes must be read first", .0.as_str())]
    BodyNotLoaded(BlobPath),
    #[error("the inline body is not base64")]
    InvalidBody(#[from] base64::DecodeError),
    #[error("the header is not an envelope header")]
    InvalidHeader(#[from] serde_json::Error),
}

/// Compressed bytes, ready to write under `raw/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredObject {
    pub bytes: Vec<u8>,
    pub sha256: Sha256,
}

pub fn compress(framed: &[u8]) -> Result<StoredObject, RawObjectError> {
    if framed.len() > MAX_FRAMED_BYTES {
        return Err(RawObjectError::TooLarge);
    }
    let bytes = zstd::encode_all(framed, COMPRESSION_LEVEL)?;
    let sha256 = sha256(&bytes);
    Ok(StoredObject { bytes, sha256 })
}

/// Returns the framed bytes. `expected` comes from the `RawObjectRef`.
pub fn decompress(stored: &[u8], expected: &Sha256) -> Result<Vec<u8>, RawObjectError> {
    if sha256(stored) != *expected {
        return Err(RawObjectError::WrongDigest);
    }
    let mut framed = Vec::new();
    zstd::Decoder::new(stored)?
        .take(MAX_FRAMED_BYTES as u64 + 1)
        .read_to_end(&mut framed)?;
    if framed.len() > MAX_FRAMED_BYTES {
        return Err(RawObjectError::TooLarge);
    }
    Ok(framed)
}

/// Where Ingest writes an object. The date comes from the newest record and not from the clock, so
/// a retry after midnight finds the object that the first try wrote.
pub fn path(source_id: &SourceId, newest_received_at: &Timestamp, raw_object_id: &Id) -> BlobPath {
    let date = &newest_received_at[..10];
    BlobPath::try_from(format!(
        "raw/{}/{date}/{}.zst",
        source_id.as_str(),
        raw_object_id.as_str()
    ))
    .expect("the parts have only characters that a blob path allows")
}

impl RawRecord {
    /// Fails if the body is under `inbox/`. Use [`RawRecord::with_body`] after reading it.
    pub fn from_envelope(envelope: Envelope) -> Result<Self, RawObjectError> {
        let body = match &envelope.body {
            EnvelopeBody::Inline { base64 } => STANDARD.decode(base64)?,
            EnvelopeBody::Stored { path } => {
                return Err(RawObjectError::BodyNotLoaded(path.clone()));
            }
        };
        Self::with_body(envelope, body)
    }

    pub fn with_body(envelope: Envelope, body: Vec<u8>) -> Result<Self, RawObjectError> {
        let header = serde_json::to_vec(&EnvelopeHeader {
            schema_version: envelope.schema_version,
            trace_id: envelope.trace_id,
            record_id: envelope.record_id,
            source_id: envelope.source_id,
            received_at: envelope.received_at,
            content_type: envelope.content_type,
        })?;
        Ok(Self { header, body })
    }

    /// Identifies the record. The length keeps the header and the body apart.
    pub fn digest(&self) -> Sha256 {
        let header_length = (self.header.len() as u64).to_le_bytes();
        sha256(&[&header_length, &self.header[..], &self.body].concat())
    }

    pub fn envelope_header(&self) -> Result<EnvelopeHeader, RawObjectError> {
        Ok(serde_json::from_slice(&self.header)?)
    }
}
