use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::sync::Arc;

use async_trait::async_trait;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use siem_contracts::decisions::{BatchDisposition, DecisionProgram, SavedItem};
use siem_contracts::interfaces::{Disposition, Handler, Message};
use siem_contracts::{ErrorKind, InterfaceError, Result, StageStat, StagedFile, TableName};

use crate::commit_log::{Changes, CommitLog, Item};
use crate::committer::{Committer, handle};
use crate::{CommittedFile, Tables};

/// Adds rows that nothing replaces later. Each key is added once, however often its message
/// arrives.
pub struct AppendCommitter<A> {
    log: CommitLog<AppendedKey>,
    disposition: Arc<dyn DecisionProgram<BatchDisposition>>,
    announcement: PhantomData<A>,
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
struct AppendedKey(String);

impl Item for AppendedKey {
    fn key(&self) -> &str {
        &self.0
    }
}

impl<A: Append> AppendCommitter<A> {
    /// Messages for another table are not committed.
    pub fn new(
        tables: Arc<dyn Tables>,
        table: TableName,
        disposition: Arc<dyn DecisionProgram<BatchDisposition>>,
    ) -> Self {
        Self {
            log: CommitLog::new(tables, table),
            disposition,
            announcement: PhantomData,
        }
    }

    fn check_table(&self, announcement: &A) -> Result<()> {
        let (expected, table) = (self.log.table(), announcement.table());
        if table != expected {
            let message = format!("rows for {table} came to the committer of {expected}");
            return Err(InterfaceError::new(ErrorKind::Permanent, message));
        }
        Ok(())
    }
}

#[async_trait]
impl<A: Append> Committer for AppendCommitter<A> {
    type Announcement = A;

    fn item(announcement: &A) -> String {
        announcement.key()
    }

    async fn commit(&self, announcements: &[A]) -> Result<Vec<SavedItem>> {
        let mut table = self.log.newest().await?;
        let mut added = BTreeMap::new();
        for announcement in announcements {
            self.check_table(announcement)?;
            let key = announcement.key();
            if table.find(&key).is_none() {
                added.insert(key, announcement.rows());
            }
        }
        if !added.is_empty() {
            let mut changes = Changes {
                files: Vec::new(),
                rows: Vec::new(),
                replaced_raw_objects: Vec::new(),
                items: added.keys().cloned().map(AppendedKey).collect(),
            };
            for rows in added.into_values() {
                match rows {
                    AppendedRows::File(file) => changes.files.push(file),
                    AppendedRows::Row(row) => changes.rows.push(row),
                }
            }
            table.commit(changes).await?;
        }
        Ok(announcements
            .iter()
            .filter_map(|announcement| {
                let key = announcement.key();
                let landed = table.find(&key)?;
                Some(SavedItem {
                    receipt: landed.snapshot_id.as_bytes().to_vec(),
                    item: key.into(),
                })
            })
            .collect())
    }
}

#[async_trait]
impl<A: Append> Handler for AppendCommitter<A> {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        handle(self, &*self.disposition, messages).await
    }
}
