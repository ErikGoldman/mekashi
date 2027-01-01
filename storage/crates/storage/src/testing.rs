//! Tables in memory, for tests that need many of them.

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use serde_json::Value;
use siem_contracts::testing::Faulty;
use siem_contracts::{
    ErrorKind, FinishedFile, InterfaceError, Result, SnapshotId, TableName, TidiedFiles,
};

use crate::{Commit, ListedCommits, PastCommit, Tables};

#[derive(Default)]
pub struct MemoryTables {
    tables: Mutex<HashMap<TableName, MemoryTable>>,
}

#[derive(Default)]
struct MemoryTable {
    history: Vec<PastCommit>,
    /// How many of the oldest commits the table does not list any more.
    forgotten: usize,
    files: Vec<OwnedFile>,
    rows: Vec<Value>,
}

struct OwnedFile {
    file: FinishedFile,
    /// None if nobody can replace it.
    raw_object_id: Option<String>,
}

impl MemoryTables {
    /// The finished files whose rows are visible.
    pub fn files(&self, table: TableName) -> Vec<FinishedFile> {
        self.read(table, |table| {
            table.files.iter().map(|it| it.file.clone()).collect()
        })
    }

    /// The visible rows that came without a file.
    pub fn rows(&self, table: TableName) -> Vec<Value> {
        self.read(table, |table| table.rows.clone())
    }

    /// Every commit, also those that the table does not list any more. The oldest first.
    pub fn history(&self, table: TableName) -> Vec<PastCommit> {
        self.read(table, |table| table.history.clone())
    }

    fn read<T>(&self, table: TableName, read: impl FnOnce(&MemoryTable) -> T) -> T {
        read(self.tables.lock().unwrap().entry(table).or_default())
    }
}

impl MemoryTable {
    fn head(&self) -> Option<SnapshotId> {
        self.history.last().map(|commit| commit.snapshot_id.clone())
    }

    fn add_commit(&mut self, items: Vec<Value>) -> SnapshotId {
        let number = (self.history.len() + 1).to_string();
        let snapshot_id = SnapshotId::try_from(number).expect("a number");
        self.history.push(PastCommit {
            snapshot_id: snapshot_id.clone(),
            items,
        });
        snapshot_id
    }

    fn forget_until(&mut self, last: &SnapshotId) {
        let position = self.history.iter().position(|it| it.snapshot_id == *last);
        let forgotten = position.expect("the table had it") + 1;
        self.forgotten = self.forgotten.max(forgotten);
    }
}

/// A finished file is called after its raw object, and then has something that makes it unique.
fn raw_object_of(file: &FinishedFile) -> Option<&str> {
    let name = file.path.rsplit('/').next()?;
    name.rsplit_once('-')
        .map(|(raw_object_id, _)| raw_object_id)
}

#[async_trait]
impl Tables for MemoryTables {
    async fn listed_commits(&self, table: TableName) -> Result<ListedCommits> {
        self.read(table, |table| {
            Ok(ListedCommits {
                head: table.head(),
                commits: table.history[table.forgotten..].to_vec(),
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
            let raw_object_id = file.raw_object_id.as_deref();
            let mut replaced = commit.replaced_raw_objects.iter();
            !replaced.any(|replaced| Some(replaced.as_str()) == raw_object_id)
        });
        let added = commit.files.iter().flat_map(|files| &files.files);
        table.files.extend(added.map(|file| OwnedFile {
            raw_object_id: raw_object_of(file).map(str::to_owned),
            file: file.clone(),
        }));
        table.rows.extend(commit.rows.iter().cloned());
        if let Some(last) = &commit.forgotten {
            table.forget_until(last);
        }
        Ok(table.add_commit(commit.items.clone()))
    }

    /// Only files of one raw object can become one file here.
    async fn swap_files(&self, table: TableName, files: &[TidiedFiles]) -> Result<()> {
        let mut tables = self.tables.lock().unwrap();
        let table = tables.entry(table).or_default();
        let mut is_changed = false;
        for swap in files {
            let is_there = |file: &FinishedFile| table.files.iter().any(|it| it.file == *file);
            if swap.added.iter().any(is_there) || !swap.replaced.iter().all(is_there) {
                continue;
            }
            is_changed = true;
            let (old, others) = std::mem::take(&mut table.files)
                .into_iter()
                .partition(|it: &OwnedFile| swap.replaced.contains(&it.file));
            table.files = others;
            let mut owners: Vec<_> = old.into_iter().map(|it| it.raw_object_id).collect();
            owners.dedup();
            assert!(owners.len() <= 1, "these files have different owners");
            let raw_object_id = owners.pop().flatten();
            table.files.extend(swap.added.iter().map(|file| OwnedFile {
                file: file.clone(),
                raw_object_id: raw_object_id.clone(),
            }));
        }
        if is_changed {
            table.add_commit(Vec::new());
        }
        Ok(())
    }
}

#[async_trait]
impl<T: Tables> Tables for Faulty<T> {
    async fn listed_commits(&self, table: TableName) -> Result<ListedCommits> {
        let work = self.inner().listed_commits(table);
        self.faults.around("tables.listed_commits", work).await
    }

    async fn commit(&self, commit: &Commit) -> Result<SnapshotId> {
        let work = self.inner().commit(commit);
        self.faults.around("tables.commit", work).await
    }

    async fn swap_files(&self, table: TableName, files: &[TidiedFiles]) -> Result<()> {
        let work = self.inner().swap_files(table, files);
        self.faults.around("tables.swap_files", work).await
    }
}
