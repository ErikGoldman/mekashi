use std::collections::HashMap;
use std::marker::PhantomData;
use std::sync::Arc;

use futures::future::try_join_all;
use serde::Serialize;
use serde::de::DeserializeOwned;
use siem_contracts::decisions::ParserVersion;
use siem_contracts::interfaces::Kv;
use siem_contracts::table_parts::TablePart;
use siem_contracts::{ErrorKind, InterfaceError, Result, SnapshotId};
use tokio::sync::{Mutex, MutexGuard};

use crate::notes::{Landed, Notes};
use crate::{Commit, CommittedFiles, StoredRows, TableTurns, Tables};

/// How many commits a table lists. Every commit writes the whole list again.
const LISTED_COMMITS: usize = 5;
const NOTES_AT_ONCE: usize = 500;

/// Something that one commit adds to a table, as the snapshot remembers it.
pub(crate) trait Item: Clone + Serialize + DeserializeOwned + Send + Sync {
    /// A later item with the same key takes the place of an earlier one.
    fn key(&self) -> &str;
    /// V25 puts an item into the table only if it has a higher version than the one with the same key.
    fn version(&self) -> ParserVersion;
}

/// What says which rows the tables have.
#[derive(Clone)]
pub struct Stores {
    pub tables: Arc<dyn Tables>,
    /// Has the notes about older commits.
    pub kv: Arc<dyn Kv>,
    pub turns: TableTurns,
}

/// Knows what is in one table. The table lists its newest commits, and there are notes about the older ones. V47 proves that
/// the two together are never wrong, whatever others do meanwhile and wherever a process stops.
pub(crate) struct CommitLog<I> {
    tables: Arc<dyn Tables>,
    notes: Notes,
    table: TablePart,
    turn: Arc<Mutex<()>>,
    item: PhantomData<I>,
}

/// The table as it was at a look. No other commit through the same log can come in between. One through
/// another log makes [`NewestState::commit`] fail with a conflict.
pub(crate) struct NewestState<'a, I> {
    log: &'a CommitLog<I>,
    head: Option<SnapshotId>,
    /// The oldest first.
    listed: Vec<Vec<Landed<I>>>,
    /// Of the keys that somebody asked for, and of all that the table lists.
    newest: HashMap<String, Landed<I>>,
    _turn: MutexGuard<'a, ()>,
}

/// The part of a [`Commit`] that a committer decides.
pub(crate) struct Changes<I> {
    pub files: Vec<CommittedFiles>,
    pub rows: Vec<serde_json::Value>,
    pub replaced: Vec<StoredRows>,
    pub items: Vec<I>,
}

impl<I> CommitLog<I> {
    pub fn new(stores: Stores, table: TablePart) -> Self {
        Self {
            tables: stores.tables,
            notes: Notes {
                kv: stores.kv,
                table,
            },
            table,
            turn: stores.turns.of(table),
            item: PhantomData,
        }
    }
}

impl<I: Item> CommitLog<I> {
    /// The list must come before the notes. A commit that leaves the list between the two has its note already.
    pub async fn newest(&self, keys: &[&str]) -> Result<NewestState<'_, I>> {
        let turn = self.turn.lock().await;
        let past = self.tables.listed_commits(self.table).await?;
        let mut newest = HashMap::new();
        let mut listed = Vec::with_capacity(past.commits.len());
        for commit in past.commits {
            let landed = |item| {
                let snapshot_id = commit.snapshot_id.clone();
                serde_json::from_value(item).map(|item| Landed { item, snapshot_id })
            };
            let landed = commit.items.into_iter().map(landed);
            let landed: Vec<Landed<I>> = landed
                .collect::<serde_json::Result<_>>()
                .map_err(|error| self.damaged(&error))?;
            newest.extend(landed.iter().map(by_key));
            listed.push(landed);
        }
        let unlisted: Vec<&str> = keys
            .iter()
            .filter(|key| !newest.contains_key(**key))
            .copied()
            .collect();
        newest.extend(self.notes.find(&unlisted).await?.iter().map(by_key));
        Ok(NewestState {
            log: self,
            head: past.head,
            listed,
            newest,
            _turn: turn,
        })
    }

    fn damaged(&self, error: &serde_json::Error) -> InterfaceError {
        let message = format!("{} has a damaged snapshot: {error}", self.table);
        InterfaceError::new(ErrorKind::Permanent, message)
    }
}

fn by_key<I: Item>(landed: &Landed<I>) -> (String, Landed<I>) {
    (landed.item.key().to_owned(), landed.clone())
}

impl<I: Item> NewestState<'_, I> {
    /// Only a key that somebody asked for is surely here.
    pub fn find(&self, key: &str) -> Option<&Landed<I>> {
        self.newest.get(key)
    }

    /// Whatever comes of it, the next [`CommitLog::newest`] finds out what happened.
    pub async fn commit(self, changes: Changes<I>) -> Result<()> {
        let forgotten = self.note_the_oldest().await?;
        let to_json = |item| serde_json::to_value(item).expect("an item is valid JSON");
        let commit = Commit {
            table: self.log.table,
            base: self.head,
            files: changes.files,
            rows: changes.rows,
            replaced: changes.replaced,
            items: changes.items.iter().map(to_json).collect(),
            forgotten,
        };
        self.log.tables.commit(&commit).await?;
        Ok(())
    }

    /// Returns the newest commit that the table can forget now.
    async fn note_the_oldest(&self) -> Result<Option<SnapshotId>> {
        let with_the_new_one = self.listed.len() + 1;
        let too_many = with_the_new_one.saturating_sub(LISTED_COMMITS);
        let oldest: Vec<&Landed<I>> = self.listed[..too_many].iter().flatten().collect();
        for some in oldest.chunks(NOTES_AT_ONCE) {
            try_join_all(some.iter().map(|landed| self.log.notes.note(landed))).await?;
        }
        Ok(oldest.last().map(|landed| landed.snapshot_id.clone()))
    }
}
