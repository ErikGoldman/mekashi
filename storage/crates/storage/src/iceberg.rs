use std::collections::{BTreeMap, BTreeSet, HashSet};

use arrow::array::{AsArray, RecordBatch};
use async_trait::async_trait;
use futures::future::try_join_all;
use iceberg_tables::{
    Change, Days, DescribedFile, MergeLimits, PlannedFile, Replaced, Snapshot, Table, TableStore,
    rows_from_json,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use siem_contracts::{ErrorKind, InterfaceError, Result, SnapshotId, TableName, Timestamp};

use crate::definitions::{self, definition};
use crate::{Commit, CommittedFiles, ListedCommits, PastCommit, Tables};

/// Under this name a snapshot has the items of its commit.
const ITEMS: &str = "siem.items";

const MERGE_LIMITS: MergeLimits = MergeLimits {
    small_bytes: 32_000_000,
    most_bytes: 64_000_000,
    // Fewer are not worth it. A row is written again each time that its file is merged.
    least_files: 10,
};
const INDEXED_FILES_PER_COMMIT: usize = 100;
/// Of each file only its end is read.
const FILES_DESCRIBED_AT_ONCE: usize = 100;
/// Of a table whose snapshots nobody asks for.
const LISTED_SNAPSHOTS: usize = 20;

/// How many files became fewer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MergeReport {
    pub merged: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TableSize {
    pub table: TableName,
    pub files: u64,
    pub bytes: u64,
}

/// The ID of an event, and those of its copies that are outdated.
pub(crate) type CopiesOfEvent = (String, Vec<Copy>);

#[derive(Debug, Deserialize)]
pub(crate) struct Copy {
    raw_object_id: String,
    promotion_seq: u64,
}

/// How many files came into the value index and left it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexUpdate {
    pub added: u64,
    pub removed: u64,
}

/// The tables as Iceberg tables. Calls can overlap, also those of other processes.
pub struct IcebergTables {
    store: TableStore,
}

impl IcebergTables {
    pub fn new(store: TableStore) -> Self {
        Self { store }
    }

    /// The files with the rows of a table. Empty if nothing was ever written to it.
    pub async fn files(&self, table: TableName, days: &Days) -> Result<Vec<PlannedFile>> {
        match self.store.find(definition(table).name).await? {
            Some(table) => self.store.files(&table, days).await,
            None => Ok(Vec::new()),
        }
    }

    /// Only of the tables that have rows. Files of older snapshots are still there, and do not count.
    pub async fn table_sizes(&self) -> Result<Vec<TableSize>> {
        let sizes = definitions::ALL.map(async |table| {
            let files = self.files(table, &Days::All).await?;
            Ok(TableSize {
                table,
                files: files.len() as u64,
                bytes: files.iter().map(|file| file.bytes).sum(),
            })
        });
        let mut sizes = try_join_all(sizes).await?;
        sizes.retain(|size| size.files > 0);
        Ok(sizes)
    }

    /// Makes one file of many small ones, for one day in each table. Something must call it again and again.
    ///
    /// A merge writes the very rows that it read. `core/file_merging` proves that nobody can notice, and shows why it
    /// must keep even the copies that `events_current` hides: the other copy can go away when its raw file is read again.
    pub async fn merge_small_files(&self) -> Result<MergeReport> {
        let mut merged = 0;
        // One after the other, because all rows of a merge are in memory at once.
        for table in definitions::ALL {
            if let Some(table) = self.store.find(definition(table).name).await? {
                merged += self.store.merge_small_files(&table, MERGE_LIMITS).await? as u64;
            }
        }
        Ok(MergeReport { merged })
    }

    /// Adds some of the files that the value index lacks, and takes out those that the events are no longer in. Something
    /// must call it again and again.
    ///
    /// A file never changes, and a commit that replaces rows writes new files. So what the index says about a file stays
    /// true, and it can lag behind.
    pub async fn update_value_index(&self) -> Result<IndexUpdate> {
        let current = self.files(TableName::Events, &Days::All).await?;
        let index = self
            .store
            .find_or_create(&definition(TableName::ValueIndex))
            .await?;
        let indexed = self.indexed_files(&index).await?;
        let paths: HashSet<&str> = current.iter().map(path_for_duckdb).collect();
        let gone: Vec<String> = indexed
            .iter()
            .filter(|path| !paths.contains(path.as_str()))
            .cloned()
            .collect();
        let missing = current
            .iter()
            .filter(|file| !indexed.contains(path_for_duckdb(file)));
        let missing: Vec<_> = missing.take(INDEXED_FILES_PER_COMMIT).collect();
        let update = IndexUpdate {
            added: missing.len() as u64,
            removed: gone.len() as u64,
        };
        if missing.is_empty() && gone.is_empty() {
            return Ok(update);
        }
        let rows = missing.into_iter().map(|file| self.index_row(file));
        let rows = try_join_all(rows).await?;
        let change = Change {
            added: vec![rows_from_json(index.schema(), &rows)?],
            replaced: Some(Replaced {
                column: "data_file",
                texts: &gone,
            }),
            forgotten: index.snapshot_before_the_newest(LISTED_SNAPSHOTS),
            ..Change::default()
        };
        self.store.commit(&index, index.head(), change).await?;
        Ok(update)
    }

    /// Writes anew which copies of some events are outdated. The list is one table, so a query sees all of a change or
    /// nothing of it.
    pub(crate) async fn list_outdated_copies(&self, changed: &[CopiesOfEvent]) -> Result<()> {
        let list = self
            .store
            .find_or_create(&definition(TableName::OutdatedCopies))
            .await?;
        let rows = changed.iter().flat_map(|(event_id, copies)| {
            copies.iter().map(move |copy| {
                json!({
                    "event_id": event_id,
                    "raw_object_id": copy.raw_object_id,
                    "promotion_seq": copy.promotion_seq,
                })
            })
        });
        let events: Vec<String> = changed
            .iter()
            .map(|(event_id, _)| event_id.clone())
            .collect();
        let change = Change {
            added: vec![rows_from_json(list.schema(), &rows.collect::<Vec<_>>())?],
            replaced: Some(Replaced {
                column: "event_id",
                texts: &events,
            }),
            forgotten: list.snapshot_before_the_newest(LISTED_SNAPSHOTS),
            ..Change::default()
        };
        self.store.commit(&list, list.head(), change).await?;
        Ok(())
    }

    async fn indexed_files(&self, index: &Table) -> Result<HashSet<String>> {
        let files = self.store.files(index, &Days::All).await?;
        let read = files
            .iter()
            .map(|file| self.store.read(file, &["data_file"]));
        let batches = try_join_all(read).await?;
        let paths = batches.iter().flatten().flat_map(|batch| {
            let paths = batch.column(0).as_string::<i32>().iter().flatten();
            paths.map(str::to_owned)
        });
        Ok(paths.collect())
    }

    async fn index_row(&self, file: &PlannedFile) -> Result<Value> {
        let batches = self.store.read(file, &["indexed_values"]).await?;
        let values: BTreeSet<_> = batches.iter().flat_map(values_in).collect();
        let values = values
            .into_iter()
            .map(|(type_, value)| json!({ "type": type_, "value": value }));
        let day = file
            .day
            .ok_or_else(|| permanent(format!("{} has no day", file.address)))?;
        let day =
            Timestamp::from_unix_ms(day.start()).map_err(|error| permanent(error.to_string()))?;
        Ok(json!({
            "data_file": path_for_duckdb(file),
            "day": day,
            "indexed_values": values.collect::<Vec<_>>(),
        }))
    }

    async fn describe_all(
        &self,
        table: &Table,
        files: &[CommittedFiles],
    ) -> Result<Vec<DescribedFile>> {
        let mut described = Vec::new();
        for some in files.chunks(FILES_DESCRIBED_AT_ONCE) {
            let some = some.iter().map(|files| self.describe(table, files));
            described.extend(try_join_all(some).await?.into_iter().flatten());
        }
        Ok(described)
    }

    async fn describe(&self, table: &Table, files: &CommittedFiles) -> Result<Vec<DescribedFile>> {
        let described = files
            .files
            .iter()
            .map(|file| self.store.describe(table, file));
        let described = try_join_all(described).await?;
        let found: u64 = described.iter().map(DescribedFile::rows).sum();
        if found != files.row_count {
            let paths: Vec<&str> = files.files.iter().map(|file| file.path.as_str()).collect();
            let message = format!("{paths:?} have {found} rows, not {}", files.row_count);
            return Err(permanent(message));
        }
        Ok(described)
    }
}

fn values_in(batch: &RecordBatch) -> Vec<(&str, &str)> {
    let values = batch.column(0).as_list::<i32>().values().as_struct();
    let field = |name| {
        let column = values.column_by_name(name);
        column.expect("a value has it").as_string::<i32>()
    };
    let pairs = field("type").iter().zip(field("value").iter());
    pairs
        .filter_map(|(type_, value)| type_.zip(value))
        .collect()
}

/// DuckDB takes a path for a file of this machine, and the value index has it too.
pub(crate) fn path_for_duckdb(file: &PlannedFile) -> &str {
    let address = &file.address;
    address.strip_prefix("file://").unwrap_or(address)
}

#[async_trait]
impl Tables for IcebergTables {
    async fn listed_commits(&self, table: TableName) -> Result<ListedCommits> {
        let Some(table) = self.store.find(definition(table).name).await? else {
            return Ok(ListedCommits {
                head: None,
                commits: Vec::new(),
            });
        };
        // Merges have no items.
        let commits = table
            .snapshots()
            .iter()
            .filter_map(|snapshot| past_commit(snapshot).transpose());
        Ok(ListedCommits {
            head: table.head().map(to_id),
            commits: commits.collect::<Result<_>>()?,
        })
    }

    async fn commit(&self, commit: &Commit) -> Result<SnapshotId> {
        let table = self.store.find_or_create(&definition(commit.table)).await?;
        let schema = table.schema();
        let rows: Vec<Value> = commit.rows.iter().map(with_ends_of_window).collect();
        let replaced: Vec<String> = commit
            .replaced_raw_objects
            .iter()
            .map(ToString::to_string)
            .collect();
        let forgotten = commit.forgotten.as_ref().map(to_number).transpose()?;
        let change = Change {
            added: vec![rows_from_json(schema, &rows)?],
            added_files: self.describe_all(&table, &commit.files).await?,
            replaced: (!replaced.is_empty()).then_some(Replaced {
                column: "raw_object_id",
                texts: &replaced,
            }),
            notes: BTreeMap::from([(ITEMS.to_owned(), json!(commit.items).to_string())]),
            forgotten,
        };
        let base = commit.base.as_ref().map(to_number).transpose()?;
        self.store.commit(&table, base, change).await.map(to_id)
    }
}

fn past_commit(snapshot: &Snapshot) -> Result<Option<PastCommit>> {
    let Some(items) = snapshot.summary.get(ITEMS) else {
        return Ok(None);
    };
    let items: Vec<Value> = serde_json::from_str(items)
        .map_err(|error| permanent(format!("snapshot {}: {error}", snapshot.snapshot_id)))?;
    Ok((!items.is_empty()).then(|| PastCommit {
        snapshot_id: to_id(snapshot.snapshot_id),
        items,
    }))
}

/// A table has the two ends of a window as columns.
fn with_ends_of_window(row: &Value) -> Value {
    let Some(window) = row.get("window") else {
        return row.clone();
    };
    let ends = Map::from_iter([
        ("window_start".to_owned(), window["start"].clone()),
        ("window_end".to_owned(), window["end"].clone()),
    ]);
    let fields = row.as_object().into_iter().flatten();
    let others = fields.filter(|(name, _)| *name != "window");
    let others = others.map(|(name, value)| (name.clone(), value.clone()));
    Value::Object(others.chain(ends).collect())
}

fn to_id(snapshot: i64) -> SnapshotId {
    SnapshotId::try_from(snapshot.to_string()).expect("a number")
}

fn to_number(id: &SnapshotId) -> Result<i64> {
    let number = id.parse();
    number.map_err(|_| permanent(format!("{} is no snapshot of Iceberg", id.as_str())))
}

fn permanent(message: String) -> InterfaceError {
    InterfaceError::new(ErrorKind::Permanent, message)
}
