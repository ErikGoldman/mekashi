use std::sync::Arc;

use async_trait::async_trait;
use futures::future::try_join_all;
use siem_contracts::decisions::{Committing, StageProgram};
use siem_contracts::interfaces::{Disposition, Handler, Message, Queue};
use siem_contracts::table_parts::{PartNumber, TablePart};
use siem_contracts::{BatchCommitted, ParsedBatch, Result, SnapshotId, TableName};

use crate::commit_log::{Changes, CommitLog, NewestState};
use crate::committer::{Committer, handle};
use crate::parser_output::{ActiveVersion, replace_older};
use crate::{CommittedFiles, Stores, version_1};

/// Commits the events of each parsed raw object to one part of the table. They replace those of an older parser, and never those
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
        stores: Stores,
        part: PartNumber,
        program: Arc<dyn StageProgram<Committing>>,
        committed: Arc<dyn Queue>,
        stored: Arc<dyn Queue>,
        failures: Arc<dyn Queue>,
    ) -> Self {
        Self {
            log: CommitLog::new(
                stores,
                TablePart {
                    table: TableName::Events,
                    part,
                },
            ),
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
        ActiveVersion::new(batch, &batch.event_files)
    }

    fn changes(
        batches: &[&ParsedBatch],
        table: &NewestState<'_, ActiveVersion>,
    ) -> Changes<ActiveVersion> {
        let files = batches.iter().map(|batch| CommittedFiles {
            files: batch.event_files.clone(),
            row_count: batch.event_count,
        });
        let items = batches.iter().map(|batch| Self::item(batch));
        replace_older(files.collect(), items.collect(), table)
    }

    async fn announce(&self, stored: &[(&ParsedBatch, &SnapshotId)]) -> Result<Vec<bool>> {
        let announcements = stored.iter().map(|(batch, snapshot_id)| {
            to_json(&BatchCommitted {
                schema_version: version_1(),
                trace_id: batch.trace_id.clone(),
                table: TableName::Events,
                table_part: batch.table_part,
                source_id: batch.source_id.clone(),
                newest_received_at: batch.newest_received_at.clone(),
                raw_object_id: batch.raw_object_id.clone(),
                snapshot_id: (*snapshot_id).clone(),
                event_files: batch.event_files.clone(),
                is_replay: batch.is_replay.unwrap_or(false),
            })
        });
        let announcements: Vec<String> = announcements.collect();
        let batches: Vec<String> = stored.iter().map(|(batch, _)| to_json(batch)).collect();
        let failed = try_join_all([
            self.committed.send_batch(&announcements),
            self.stored.send_batch(&batches),
            self.failures.send_batch(&batches),
        ]);
        let mut heard = vec![true; stored.len()];
        for failure in failed.await?.iter().flatten() {
            tracing::warn!(error = %failure.error, "an announcement was not sent");
            heard[failure.index] = false;
        }
        Ok(heard)
    }
}

fn to_json(message: &impl serde::Serialize) -> String {
    serde_json::to_string(message).expect("contract records are valid JSON")
}

#[async_trait]
impl Handler for EventCommitter {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        handle(self, &*self.program, messages).await
    }
}
