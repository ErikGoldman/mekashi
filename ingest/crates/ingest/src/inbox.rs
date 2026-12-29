//! Request bodies that are too large for a queue message wait under `inbox/`, compressed with
//! Zstandard.
//!
//! A body is marked once it is in a raw object. It is deleted long after that, because the queue can
//! deliver its message again. A body without a mark stays, so a message that keeps failing, or that
//! became a dead letter, never loses its data.

use std::sync::Arc;

use siem_contracts::decisions::{
    DecisionProgram, InboxCleanup, InboxDecision, InboxFacts, ProgramFailure,
};
use siem_contracts::interfaces::{BlobStore, Clock, Kv, KvKey, KvRecord};
use siem_contracts::{BlobPath, ErrorKind, Id, InterfaceError, Timestamp};

use crate::{DAY_MS, SweepReport};

/// Longer than any supported queue keeps a message. The longest is Pub/Sub, with 31 days.
pub const KEEP_INBOX_DAYS: u32 = 35;

const FINISHED: &str = "ingest_inbox_finished";
const PAGE_SIZE: usize = 500;
const COMPRESSION_LEVEL: i32 = 3;

pub(crate) fn path(received_at: &Timestamp, record_id: &Id) -> BlobPath {
    let date = &received_at[..10];
    BlobPath::try_from(format!("inbox/{date}/{}.zst", record_id.as_str()))
        .expect("a date and an ID have only characters that a blob path allows")
}

pub(crate) async fn store(
    blobs: &dyn BlobStore,
    path: &BlobPath,
    body: &[u8],
) -> Result<(), InterfaceError> {
    let compressed = zstd::encode_all(body, COMPRESSION_LEVEL)
        .map_err(|error| InterfaceError::new(ErrorKind::Permanent, error.to_string()))?;
    match blobs.put_new(path, &compressed).await {
        // Only an earlier try with this very body can have the same record ID.
        Err(error) if error.kind == ErrorKind::Conflict => Ok(()),
        written => written,
    }
}

/// Reads and decompresses a body that waits under `inbox/`.
pub async fn load(blobs: &dyn BlobStore, path: &BlobPath) -> Result<Vec<u8>, InterfaceError> {
    let compressed = blobs.get(path).await?;
    zstd::decode_all(&compressed[..]).map_err(|error| {
        let message = format!("{} is damaged: {error}", path.as_str());
        InterfaceError::new(ErrorKind::Permanent, message)
    })
}

/// Call this only when the body is in a raw object.
pub(crate) async fn mark_finished(kv: &dyn Kv, path: &BlobPath) -> Result<(), InterfaceError> {
    let key = KvKey {
        partition: FINISHED.into(),
        sort: path.to_string(),
    };
    match kv.put_if_absent(&key, path, None).await {
        Err(error) if error.kind == ErrorKind::Conflict => Ok(()),
        marked => marked.map(|_| ()),
    }
}

/// Deletes bodies that waited long enough, if V17 allows it. A program that fails keeps the body.
pub struct InboxSweeper {
    pub kv: Arc<dyn Kv>,
    pub blobs: Arc<dyn BlobStore>,
    pub clock: Arc<dyn Clock>,
    pub cleanup: Arc<dyn DecisionProgram<InboxCleanup>>,
}

#[derive(Debug, thiserror::Error)]
enum SweepError {
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error("the path has no date")]
    NoDate,
    #[error("the path is not allowed: {0}")]
    InvalidPath(String),
    #[error("inbox cleanup failed: {0}")]
    Cleanup(#[from] ProgramFailure),
    #[error("it is old, but inbox cleanup keeps it, so its mark is probably damaged")]
    Kept,
}

impl InboxSweeper {
    pub async fn sweep(&self) -> Result<SweepReport, InterfaceError> {
        let now = self.clock.now();
        let first_recent = first_recent_path(&now);
        let mut report = SweepReport::default();
        let mut page = None;
        loop {
            let found = self
                .kv
                .query(FINISHED, "", page.as_deref(), PAGE_SIZE)
                .await?;
            for mark in found.records {
                if mark.key.sort >= first_recent {
                    return Ok(report);
                }
                match self.sweep_body(&mark, &now).await {
                    Ok(()) => report.deleted += 1,
                    Err(error) => {
                        tracing::warn!(%error, path = mark.key.sort, "an inbox body was not deleted");
                        report.failed += 1;
                    }
                }
            }
            page = found.next_page;
            if page.is_none() {
                return Ok(report);
            }
        }
    }

    async fn sweep_body(&self, mark: &KvRecord, now: &Timestamp) -> Result<(), SweepError> {
        let facts = InboxFacts {
            now: u64::try_from(unix_ms(now)).expect("after 1970"),
            written_day: written_day(&mark.key.sort).ok_or(SweepError::NoDate)?,
            keep_days: KEEP_INBOX_DAYS,
            path: mark.key.sort.as_bytes().to_vec(),
            finished_path: mark.value.as_bytes().to_vec(),
        };
        match self.cleanup.ask(&facts).await? {
            InboxDecision::Delete => self.delete(mark, now).await,
            InboxDecision::Keep => Err(SweepError::Kept),
        }
    }

    /// Removes the mark last, so that a failure in between is tried again.
    async fn delete(&self, mark: &KvRecord, now: &Timestamp) -> Result<(), SweepError> {
        let path = BlobPath::try_from(mark.key.sort.as_str())
            .map_err(|error| SweepError::InvalidPath(error.to_string()))?;
        self.blobs.delete(&path).await?;
        self.kv
            .compare_and_set(&mark.key, &mark.version, &mark.value, Some(now))
            .await?;
        Ok(())
    }
}

/// Days from 1970-01-01 to the date in the path of a body.
fn written_day(path: &str) -> Option<u64> {
    let date = path.strip_prefix("inbox/")?.get(..10)?;
    let start = Timestamp::try_from(format!("{date}T00:00:00.000Z")).ok()?;
    u64::try_from(start.unix_ms().ok()? / DAY_MS).ok()
}

/// Paths start with their date, so this saves asking V17 about every body that is too recent.
fn first_recent_path(now: &Timestamp) -> String {
    let cutoff = unix_ms(now) - i64::from(KEEP_INBOX_DAYS) * DAY_MS;
    let cutoff = Timestamp::from_unix_ms(cutoff).expect("a recent year");
    format!("inbox/{}", &cutoff[..10])
}

fn unix_ms(now: &Timestamp) -> i64 {
    now.unix_ms().expect("the clock gives real days")
}
