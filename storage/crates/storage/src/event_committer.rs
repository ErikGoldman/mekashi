use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use siem_contracts::decisions::{Committing, ParserVersion, StageProgram};
use siem_contracts::interfaces::{Disposition, Handler, Message, Queue};
use siem_contracts::{
    BatchCommitted, Id, ParsedBatch, Result, SchemaVersion, SnapshotId, TableName,
};

use crate::commit_log::{Changes, CommitLog, Item, NewestState};
use crate::committer::{Committer, handle};
use crate::{CommittedFile, Tables};

/// Commits the events of each parsed raw object. They replace those of an older parser, and never those
/// of a newer one.
pub struct EventCommitter {
    log: CommitLog<ActiveVersion>,
    program: Arc<dyn StageProgram<Committing>>,
    /// Receives a [`BatchCommitted`] once the events of a raw object are visible.
    committed: Arc<dyn Queue>,
}

/// Which parser made the events of a raw object that are in the table.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct ActiveVersion {
    raw_object_id: Id,
    parser_id: Id,
    promotion_seq: u64,
}

impl Item for ActiveVersion {
    fn key(&self) -> &str {
        &self.raw_object_id
    }

    fn version(&self) -> ParserVersion {
        ParserVersion {
            parser_id: self.parser_id.to_string(),
            promotion_seq: self.promotion_seq,
        }
    }
}

impl EventCommitter {
    pub fn new(
        tables: Arc<dyn Tables>,
        program: Arc<dyn StageProgram<Committing>>,
        committed: Arc<dyn Queue>,
    ) -> Self {
        Self {
            log: CommitLog::new(tables, TableName::Events),
            program,
            committed,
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

    fn table_of(_: &ParsedBatch) -> TableName {
        TableName::Events
    }

    fn item(batch: &ParsedBatch) -> ActiveVersion {
        ActiveVersion {
            raw_object_id: batch.raw_object_id.clone(),
            parser_id: batch.parser_id.clone(),
            promotion_seq: batch.promotion_seq,
        }
    }

    fn changes(
        batches: &[&ParsedBatch],
        table: &NewestState<'_, ActiveVersion>,
    ) -> Changes<ActiveVersion> {
        let has_events = |raw_object_id: &&Id| table.find(raw_object_id).is_some();
        let raw_object_ids = batches.iter().map(|batch| &batch.raw_object_id);
        Changes {
            files: batches
                .iter()
                .map(|batch| CommittedFile {
                    path: batch.staged_path.clone(),
                    row_count: batch.event_count,
                })
                .collect(),
            rows: Vec::new(),
            replaced_raw_objects: raw_object_ids.filter(has_events).cloned().collect(),
            items: batches.iter().map(|batch| Self::item(batch)).collect(),
        }
    }

    async fn announce(&self, batch: &ParsedBatch, snapshot_id: &SnapshotId) -> Result<()> {
        let announcement = BatchCommitted {
            schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
            trace_id: batch.trace_id.clone(),
            table: TableName::Events,
            raw_object_id: batch.raw_object_id.clone(),
            snapshot_id: snapshot_id.clone(),
            is_replay: batch.is_replay.unwrap_or(false),
        };
        let message = serde_json::to_string(&announcement).expect("it is valid JSON");
        self.committed.send(&message).await
    }
}

#[async_trait]
impl Handler for EventCommitter {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        handle(self, &*self.program, messages).await
    }
}
