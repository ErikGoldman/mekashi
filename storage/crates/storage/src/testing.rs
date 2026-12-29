//! Tables in memory, for tests that need many of them.

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use serde_json::Value;
use siem_contracts::testing::Faulty;
use siem_contracts::{ErrorKind, InterfaceError, Result, SnapshotId, TableName};

use crate::{Commit, CommittedFile, PastCommit, PastCommits, Tables};

#[derive(Default)]
pub struct MemoryTables {
    tables: Mutex<HashMap<TableName, MemoryTable>>,
}

#[derive(Default)]
struct MemoryTable {
    history: Vec<PastCommit>,
    files: Vec<CommittedFile>,
    rows: Vec<Value>,
}

impl MemoryTables {
    /// The staged files whose rows are visible.
    pub fn files(&self, table: TableName) -> Vec<CommittedFile> {
        self.read(table, |table| table.files.clone())
    }

    /// The visible rows that came without a file.
    pub fn rows(&self, table: TableName) -> Vec<Value> {
        self.read(table, |table| table.rows.clone())
    }

    pub fn snapshots(&self, table: TableName) -> Vec<SnapshotId> {
        self.read(table, |table| {
            let ids = table
                .history
                .iter()
                .map(|commit| commit.snapshot_id.clone());
            ids.collect()
        })
    }

    fn read<T>(&self, table: TableName, read: impl FnOnce(&MemoryTable) -> T) -> T {
        read(self.tables.lock().unwrap().entry(table).or_default())
    }
}

impl MemoryTable {
    fn head(&self) -> Option<SnapshotId> {
        self.history.last().map(|commit| commit.snapshot_id.clone())
    }
}

#[async_trait]
impl Tables for MemoryTables {
    async fn commits_after(
        &self,
        table: TableName,
        snapshot_id: Option<&SnapshotId>,
    ) -> Result<PastCommits> {
        self.read(table, |table| {
            let known = match snapshot_id {
                None => 0,
                Some(id) => {
                    let position = table.history.iter().position(|c| c.snapshot_id == *id);
                    let gone = || InterfaceError::new(ErrorKind::Permanent, "no such snapshot");
                    position.ok_or_else(gone)? + 1
                }
            };
            Ok(PastCommits {
                head: table.head(),
                commits: table.history[known..].to_vec(),
            })
        })
    }

    async fn commit(&self, commit: &Commit) -> Result<SnapshotId> {
        let mut tables = self.tables.lock().unwrap();
        let table = tables.entry(commit.table).or_default();
        if table.head() != commit.base {
            return Err(InterfaceError::new(
                ErrorKind::Conflict,
                "the table changed",
            ));
        }
        table.files.retain(|file| {
            let raw_object_id = file.path.split('/').nth(2);
            !commit
                .replaced_raw_objects
                .iter()
                .any(|replaced| Some(replaced.as_str()) == raw_object_id)
        });
        table.files.extend(commit.files.iter().cloned());
        table.rows.extend(commit.rows.iter().cloned());
        let number = (table.history.len() + 1).to_string();
        let snapshot_id = SnapshotId::try_from(number).expect("a number");
        table.history.push(PastCommit {
            snapshot_id: snapshot_id.clone(),
            items: commit.items.clone(),
        });
        Ok(snapshot_id)
    }
}

#[async_trait]
impl<T: Tables> Tables for Faulty<T> {
    async fn commits_after(
        &self,
        table: TableName,
        snapshot_id: Option<&SnapshotId>,
    ) -> Result<PastCommits> {
        let work = self.inner().commits_after(table, snapshot_id);
        self.faults.around("tables.commits_after", work).await
    }

    async fn commit(&self, commit: &Commit) -> Result<SnapshotId> {
        let work = self.inner().commit(commit);
        self.faults.around("tables.commit", work).await
    }
}
