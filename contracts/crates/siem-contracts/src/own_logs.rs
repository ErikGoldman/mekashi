//! What this system writes about itself: what people changed and who signed in, and what went wrong. These logs take the way
//! of all others, so people can search them and rules can look at them.
//!
//! Whoever has something to write only leaves it in the KV store. Ingest sends it from there. So nobody else needs the right
//! to send logs, and a log is there for certain once [`OwnLog::leave`] returns.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::interfaces::{Kv, KvKey, KvRecord};
use crate::{Result, SourceId, Timestamp};

/// Holds every [`OwnLog`] that nobody has sent yet, each as JSON, from the oldest to the newest.
pub const UNSENT_LOGS: &str = "unsent_own_log";
/// No sender outside may have a source that starts like this. Otherwise it could make up what people did here.
const OWN: &str = "mekashi_";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnSource {
    /// What people did here.
    Audit,
    /// What went wrong, so that somebody has to look at it.
    System,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OwnLog {
    pub source_id: SourceId,
    pub time: Timestamp,
    /// The parser of the source reads them, and `time` beside them.
    pub fields: Map<String, Value>,
}

impl OwnSource {
    pub const ALL: [Self; 2] = [Self::Audit, Self::System];

    pub fn id(self) -> SourceId {
        let name = match self {
            Self::Audit => "audit",
            Self::System => "system",
        };
        format!("{OWN}{name}").parse().expect("a valid source ID")
    }
}

pub fn is_own_source(source_id: &SourceId) -> bool {
    source_id.starts_with(OWN)
}

impl OwnLog {
    pub fn new(source: OwnSource, time: Timestamp, fields: Map<String, Value>) -> Self {
        Self {
            source_id: source.id(),
            time,
            fields,
        }
    }

    /// Leaves it for Ingest, which waits a few seconds. Until then, the record that this returns can be taken back. `id` tells
    /// it from others of the same moment.
    pub async fn leave(&self, kv: &dyn Kv, id: &str) -> Result<KvRecord> {
        let key = KvKey {
            partition: UNSENT_LOGS.to_owned(),
            sort: format!("{}/{id}", self.time.as_str()),
        };
        let value = serde_json::to_string(self).expect("a log is valid JSON");
        let version = kv.put_if_absent(&key, &value, None).await?;
        Ok(KvRecord {
            key,
            value,
            version,
        })
    }

    /// What a sender outside would send.
    pub fn body(&self) -> Vec<u8> {
        let mut body = self.fields.clone();
        body.insert("time".to_owned(), self.time.as_str().into());
        Value::Object(body).to_string().into_bytes()
    }
}
