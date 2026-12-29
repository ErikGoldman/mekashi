use std::marker::PhantomData;
use std::sync::Arc;

use async_trait::async_trait;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use siem_contracts::decisions::{Committing, ParserVersion, StageProgram};
use siem_contracts::interfaces::{Disposition, Handler, Message};
use siem_contracts::{Result, SnapshotId, StageStat, StagedFile, TableName};

use crate::commit_log::{Changes, CommitLog, Item, NewestState};
use crate::committer::{Committer, handle};
use crate::{CommittedFile, Tables};

/// Adds rows that nothing replaces later. Each key is added once, however often its message
/// arrives.
pub struct AppendCommitter<A> {
    log: CommitLog<AppendedKey>,
    program: Arc<dyn StageProgram<Committing>>,
    request: PhantomData<A>,
}

/// A message that asks for rows to be added.
pub trait Append: DeserializeOwned + Send + Sync + 'static {
    fn table(&self) -> TableName;
    /// The same for a retry of the same rows.
    fn key(&self) -> String;
    fn rows(&self) -> AppendedRows;
}

pub enum AppendedRows {
    File(CommittedFile),
    Row(serde_json::Value),
}

impl Append for StagedFile {
    fn table(&self) -> TableName {
        self.table
    }

    fn key(&self) -> String {
        self.batch_id.to_string()
    }

    fn rows(&self) -> AppendedRows {
        AppendedRows::File(CommittedFile {
            path: self.staged_path.clone(),
            row_count: self.row_count,
        })
    }
}

impl Append for StageStat {
    fn table(&self) -> TableName {
        TableName::StageStats
    }

    fn key(&self) -> String {
        let source_id = self.source_id.as_str();
        format!("{}/{source_id}/{}", self.stage, self.stat_id.as_str())
    }

    fn rows(&self) -> AppendedRows {
        AppendedRows::Row(serde_json::to_value(self).expect("a stat is valid JSON"))
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct AppendedKey(String);

impl Item for AppendedKey {
    fn key(&self) -> &str {
        &self.0
    }

    /// Nothing replaces the rows, so there is only one version of them.
    fn version(&self) -> ParserVersion {
        ParserVersion {
            parser_id: String::new(),
            promotion_seq: 0,
        }
    }
}

impl<A: Append> AppendCommitter<A> {
    /// Messages for another table are not committed.
    pub fn new(
        tables: Arc<dyn Tables>,
        table: TableName,
        program: Arc<dyn StageProgram<Committing>>,
    ) -> Self {
        Self {
            log: CommitLog::new(tables, table),
            program,
            request: PhantomData,
        }
    }
}

#[async_trait]
impl<A: Append> Committer for AppendCommitter<A> {
    type Request = A;
    type Item = AppendedKey;

    fn log(&self) -> &CommitLog<AppendedKey> {
        &self.log
    }

    fn table_of(request: &A) -> TableName {
        request.table()
    }

    fn item(request: &A) -> AppendedKey {
        AppendedKey(request.key())
    }

    fn changes(requests: &[&A], _: &NewestState<'_, AppendedKey>) -> Changes<AppendedKey> {
        let mut changes = Changes {
            files: Vec::new(),
            rows: Vec::new(),
            replaced_raw_objects: Vec::new(),
            items: requests.iter().map(|request| Self::item(request)).collect(),
        };
        for request in requests {
            match request.rows() {
                AppendedRows::File(file) => changes.files.push(file),
                AppendedRows::Row(row) => changes.rows.push(row),
            }
        }
        changes
    }

    /// No stage waits for these rows.
    async fn announce(&self, _: &A, _: &SnapshotId) -> Result<()> {
        Ok(())
    }
}

#[async_trait]
impl<A: Append> Handler for AppendCommitter<A> {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        handle(self, &*self.program, messages).await
    }
}
