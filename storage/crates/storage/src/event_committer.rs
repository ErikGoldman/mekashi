use std::sync::Arc;

use async_trait::async_trait;
use siem_contracts::decisions::{Committing, StageProgram};
use siem_contracts::interfaces::{Disposition, Handler, Message, Queue};
use siem_contracts::{BatchCommitted, ParsedBatch, Result, SchemaVersion, SnapshotId, TableName};

use crate::commit_log::{Changes, CommitLog, NewestState};
use crate::committer::{Committer, handle};
use crate::parser_output::{ActiveVersion, replace_older};
use crate::{CommittedFile, Tables};

/// Commits the events of each parsed raw object. They replace those of an older parser, and never those
/// of a newer one.
pub struct EventCommitter {
    log: CommitLog<ActiveVersion>,
    program: Arc<dyn StageProgram<Committing>>,
    /// Receives a [`BatchCommitted`] once the events of a raw object are visible.
    committed: Arc<dyn Queue>,
    /// Receives the same [`ParsedBatch`] then. Read by Parsers, which mark the records.
    stored: Arc<dyn Queue>,
    /// Receives it as well. Read by the [`FailureCommitter`](crate::FailureCommitter). Because the failures follow the
    /// events, both tables end with what the same parser made of a raw object.
    failures: Arc<dyn Queue>,
}

impl EventCommitter {
    pub fn new(
        tables: Arc<dyn Tables>,
        program: Arc<dyn StageProgram<Committing>>,
        committed: Arc<dyn Queue>,
        stored: Arc<dyn Queue>,
        failures: Arc<dyn Queue>,
    ) -> Self {
        Self {
            log: CommitLog::new(tables, TableName::Events),
            program,
            committed,
            stored,
            failures,
        }
    }
}

#[async_trait]
impl Committer for EventCommitter {
    type Request = ParsedBatch;
    type Item = ActiveVersion;

    fn log(&self) -> &CommitLog<ActiveVersion> {
        &self.log
    }

    fn item(batch: &ParsedBatch) -> ActiveVersion {
        batch.into()
    }

    fn changes(
        batches: &[&ParsedBatch],
        table: &NewestState<'_, ActiveVersion>,
    ) -> Changes<ActiveVersion> {
        let files = batches.iter().map(|batch| CommittedFile {
            path: batch.staged_path.clone(),
            row_count: batch.event_count,
        });
        let items = batches.iter().map(|batch| ActiveVersion::from(*batch));
        replace_older(files.collect(), items.collect(), table)
    }

    async fn announce(&self, batch: &ParsedBatch, snapshot_id: &SnapshotId) -> Result<()> {
        let announcement = BatchCommitted {
            schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
            trace_id: batch.trace_id.clone(),
            table: TableName::Events,
            raw_object_id: batch.raw_object_id.clone(),
            snapshot_id: snapshot_id.clone(),
            event_times: batch.event_times.clone(),
            is_replay: batch.is_replay.unwrap_or(false),
        };
        let message = serde_json::to_string(&announcement).expect("it is valid JSON");
        self.committed.send(&message).await?;
        let batch = serde_json::to_string(batch).expect("it is valid JSON");
        self.stored.send(&batch).await?;
        self.failures.send(&batch).await
    }
}

#[async_trait]
impl Handler for EventCommitter {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        handle(self, &*self.program, messages).await
    }
}
