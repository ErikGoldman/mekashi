use std::collections::HashMap;
use std::sync::Arc;

use serde::Serialize;
use serde::de::DeserializeOwned;
use siem_contracts::decisions::ParserVersion;
use siem_contracts::{ErrorKind, InterfaceError, Result, SnapshotId, TableName};
use tokio::sync::{Mutex, MutexGuard};

use crate::{Commit, Tables};

/// Something that one commit adds to a table, as the snapshot remembers it.
pub(crate) trait Item: Clone + Serialize + DeserializeOwned + Send + Sync {
    /// A later item with the same key takes the place of an earlier one.
    fn key(&self) -> &str;
    /// V25 puts an item into the table only if it has a higher version than the one with the same key.
    fn version(&self) -> ParserVersion;
}

/// Knows what is in one table. It reads that from the table's snapshots and keeps it in memory, so
/// a crash cannot make the two differ.
pub(crate) struct CommitLog<I> {
    tables: Arc<dyn Tables>,
    table: TableName,
    known: Mutex<Known<I>>,
}

struct Known<I> {
    head: Option<SnapshotId>,
    items: HashMap<String, Landed<I>>,
}

#[derive(Clone)]
pub(crate) struct Landed<I> {
    pub item: I,
    pub snapshot_id: SnapshotId,
}

/// The table as it is now. No other commit through the same log can come in between. One through
/// another log makes [`NewestState::commit`] fail with a conflict.
pub(crate) struct NewestState<'a, I> {
    tables: &'a dyn Tables,
    table: TableName,
    known: MutexGuard<'a, Known<I>>,
}

/// The part of a [`Commit`] that a committer decides.
pub(crate) struct Changes<I> {
    pub files: Vec<crate::CommittedFile>,
    pub rows: Vec<serde_json::Value>,
    pub replaced_raw_objects: Vec<siem_contracts::Id>,
    pub items: Vec<I>,
}

impl<I> CommitLog<I> {
    pub fn new(tables: Arc<dyn Tables>, table: TableName) -> Self {
        Self {
            tables,
            table,
            known: Mutex::new(Known {
                head: None,
                items: HashMap::new(),
            }),
        }
    }

    pub(crate) fn table(&self) -> TableName {
        self.table
    }
}

impl<I: Item> CommitLog<I> {
    pub(crate) async fn newest(&self) -> Result<NewestState<'_, I>> {
        let mut known = self.known.lock().await;
        let past = self
            .tables
            .commits_after(self.table, known.head.as_ref())
            .await?;
        for commit in past.commits {
            let items = commit
                .items
                .into_iter()
                .map(serde_json::from_value)
                .collect::<serde_json::Result<Vec<I>>>()
                .map_err(|error| {
                    let message = format!("{} has a damaged snapshot: {error}", self.table);
                    InterfaceError::new(ErrorKind::Permanent, message)
                })?;
            known.remember(items, &commit.snapshot_id);
        }
        known.head = past.head;
        Ok(NewestState {
            tables: &*self.tables,
            table: self.table,
            known,
        })
    }
}

impl<I: Item> NewestState<'_, I> {
    pub fn find(&self, key: &str) -> Option<&Landed<I>> {
        self.known.items.get(key)
    }

    /// Whatever comes of it, the next [`CommitLog::newest`] finds out what happened.
    pub async fn commit(self, changes: Changes<I>) -> Result<()> {
        let to_json = |item| serde_json::to_value(item).expect("an item is valid JSON");
        let commit = Commit {
            table: self.table,
            base: self.known.head.clone(),
            files: changes.files,
            rows: changes.rows,
            replaced_raw_objects: changes.replaced_raw_objects,
            items: changes.items.iter().map(to_json).collect(),
        };
        self.tables.commit(&commit).await?;
        Ok(())
    }
}

impl<I: Item> Known<I> {
    fn remember(&mut self, items: Vec<I>, snapshot_id: &SnapshotId) {
        for item in items {
            let landed = Landed {
                item,
                snapshot_id: snapshot_id.clone(),
            };
            self.items.insert(landed.item.key().to_owned(), landed);
        }
    }
}
