use std::sync::Arc;

use async_trait::async_trait;
use siem_contracts::decisions::{Committing, StageProgram};
use siem_contracts::interfaces::{Disposition, Handler, Message};
use siem_contracts::{ParsedBatch, Result, SnapshotId, TableName};

use crate::commit_log::{Changes, CommitLog, NewestState};
use crate::committer::{Committer, handle};
use crate::parser_output::{ActiveVersion, replace_older};
use crate::{CommittedFiles, Stores};

/// Commits the failures of each parsed raw object. They replace those of an older parser, and never those
/// of a newer one. So a repaired parser takes away the failures that it repaired.
pub struct FailureCommitter {
    log: CommitLog<ActiveVersion>,
    program: Arc<dyn StageProgram<Committing>>,
}

impl FailureCommitter {
    pub fn new(stores: Stores, program: Arc<dyn StageProgram<Committing>>) -> Self {
        Self {
            log: CommitLog::new(stores, TableName::ParseFailures),
            program,
        }
    }
}

#[async_trait]
impl Committer for FailureCommitter {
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
        let files = batches.iter().map(|batch| CommittedFiles {
            files: batch.failure_files.clone(),
            row_count: batch.failure_count,
        });
        let items = batches.iter().map(|batch| ActiveVersion::from(*batch));
        replace_older(files.collect(), items.collect(), table)
    }

    /// No stage waits for these rows.
    async fn announce(&self, stored: &[(&ParsedBatch, &SnapshotId)]) -> Result<Vec<bool>> {
        Ok(vec![true; stored.len()])
    }
}

#[async_trait]
impl Handler for FailureCommitter {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        handle(self, &*self.program, messages).await
    }
}
