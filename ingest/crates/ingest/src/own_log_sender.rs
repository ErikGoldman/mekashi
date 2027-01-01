use std::sync::Arc;

use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{BlobStore, Clock, Kv, KvRecord, Queue};
use siem_contracts::own_logs::{OwnLog, UNSENT_LOGS};
use siem_contracts::settings::{expire_record, read_record};
use siem_contracts::{
    EnvelopeHeader, ErrorKind, Id, InterfaceError, Result, SchemaVersion, Timestamp,
};

use crate::endpoint::{hand_over, new_trace_id};

/// Until then, whoever left a log can still take it back, because a change did not happen after all.
const WAIT_MS: i64 = 5_000;
const PAGE: usize = 100;

/// Sends what this system writes about itself the way of all other logs. Something must call it again and again.
///
/// A log is sent before it is crossed off, so a stop in between sends it twice. Both have the same record ID then, and count
/// as one.
pub struct OwnLogSender {
    pub kv: Arc<dyn Kv>,
    pub blobs: Arc<dyn BlobStore>,
    /// Read by the [`Batcher`](crate::Batcher).
    pub queue: Arc<dyn Queue>,
    pub clock: Arc<dyn Clock>,
}

impl OwnLogSender {
    /// Returns how many it sent.
    pub async fn send_waiting(&self) -> Result<u64> {
        let now = self.clock.now();
        let mut sent = 0;
        let mut page = None;
        loop {
            let page_name = page.as_deref();
            let found = self.kv.query(UNSENT_LOGS, "", page_name, PAGE).await?;
            for record in &found.records {
                let log: OwnLog = read_record(record)?;
                if unix_ms(&now)? - unix_ms(&log.time)? < WAIT_MS {
                    continue;
                }
                self.send(record, &log, &now).await?;
                sent += 1;
            }
            page = found.next_page;
            if page.is_none() {
                return Ok(sent);
            }
        }
    }

    async fn send(&self, record: &KvRecord, log: &OwnLog, now: &Timestamp) -> Result<()> {
        let record_id = sha256(record.key.sort.as_bytes());
        let header = EnvelopeHeader {
            schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
            trace_id: new_trace_id(),
            record_id: Id::try_from(record_id.as_str()).expect("hex digits"),
            source_id: log.source_id.clone(),
            received_at: now.clone(),
            content_type: "application/json".parse().expect("it is not empty"),
        };
        hand_over(&*self.queue, &*self.blobs, header, &log.body()).await?;
        match expire_record(&*self.kv, record, now).await {
            // Another sender was faster.
            Err(error) if error.kind == ErrorKind::Conflict => Ok(()),
            crossed_off => crossed_off.map(|_| ()),
        }
    }
}

fn unix_ms(time: &Timestamp) -> Result<i64> {
    time.unix_ms()
        .map_err(|error| InterfaceError::new(ErrorKind::Permanent, error.to_string()))
}
