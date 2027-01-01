use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use futures::future::try_join_all;
use iceberg_tables::{
    Change, Day, Days, DescribedFile, FileSwap, MergeLimits, NamedFiles, OldFile, PlannedFile,
    Replaced, SeenManifests, Snapshot, Swapped, Table, TableFiles, TableStore, rows_from_json,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use siem_contracts::table_parts::TablePart;
use siem_contracts::{
    BlobPath, ErrorKind, FinishedFile, InterfaceError, Result, SnapshotId, TableName, TidiedFiles,
    Timestamp,
};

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
/// Of the value index. Its files are packed about twenty times as tight, and sorting them needs room for more than one copy.
const INDEX_MERGE_LIMITS: MergeLimits = MergeLimits {
    small_bytes: 8_000_000,
    most_bytes: 16_000_000,
    ..MERGE_LIMITS
};
const OUTDATED_COPIES: TablePart = TablePart::first_of(TableName::OutdatedCopies);
/// Of each file only its end is read.
const FILES_DESCRIBED_AT_ONCE: usize = 500;
/// Of a table whose snapshots nobody asks for.
const LISTED_SNAPSHOTS: usize = 20;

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

/// The tables as Iceberg tables. Calls can overlap, also those of other processes.
pub struct IcebergTables {
    store: TableStore,
}

impl IcebergTables {
    pub fn new(store: TableStore) -> Self {
        Self { store }
    }

    /// The files with the rows of a table, from all of its parts. Empty if nothing was ever written to it.
    pub async fn files(&self, table: TableName, days: &Days) -> Result<Vec<PlannedFile>> {
        let parts = TablePart::all_of(table);
        let files = parts.iter().map(|part| self.files_of_part(*part, days));
        Ok(try_join_all(files).await?.concat())
    }

    pub(crate) async fn files_of_part(
        &self,
        table: TablePart,
        days: &Days,
    ) -> Result<Vec<PlannedFile>> {
        match self.store.find(&table.to_string()).await? {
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

    /// Groups of small files that should become one file each.
    pub(crate) async fn choose_merges(
        &self,
        table: TableName,
        files: Vec<PlannedFile>,
    ) -> Result<Vec<Vec<PlannedFile>>> {
        let limits = match table {
            TableName::ValueIndex => INDEX_MERGE_LIMITS,
            _ => MERGE_LIMITS,
        };
        self.store.choose_merges(files, limits).await
    }

    /// As [`TableStore::named_files`]. Also None if there is no such table yet.
    pub(crate) async fn named_files(&self, table: TablePart) -> Result<Option<NamedFiles>> {
        match self.store.find(&table.to_string()).await? {
            Some(table) => self.store.named_files(table).await,
            None => Ok(None),
        }
    }

    /// As [`TableStore::leftovers`].
    pub(crate) async fn leftovers(
        &self,
        named: &NamedFiles,
        files: Vec<BlobPath>,
    ) -> Result<Vec<BlobPath>> {
        self.store.leftovers(named, files).await
    }

    /// As [`TableStore::changed_days`].
    pub(crate) async fn changed_days(
        &self,
        table: TablePart,
        seen: &mut SeenManifests,
    ) -> Result<BTreeSet<Option<Day>>> {
        match self.store.find(&table.to_string()).await? {
            Some(table) => self.store.changed_days(&table, seen).await,
            None => Ok(BTreeSet::new()),
        }
    }

    pub(crate) fn table_files(&self) -> &TableFiles {
        &self.store.files
    }

    /// Writes anew which copies of some events are outdated. The list is one table, so a query sees all of a change or
    /// nothing of it.
    pub(crate) async fn list_outdated_copies(&self, changed: &[CopiesOfEvent]) -> Result<()> {
        let list = self
            .store
            .find_or_create(&definition(OUTDATED_COPIES))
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
                // The list is not split by day.
                days: &BTreeSet::from([None]),
            }),
            forgotten: list.snapshot_before_the_newest(LISTED_SNAPSHOTS),
            ..Change::default()
        };
        self.store.commit(&list, list.head(), change).await?;
        Ok(())
    }

    /// None if the table cannot have the new files. Then the old ones stay.
    async fn swap(&self, table: &Table, files: &TidiedFiles) -> Result<Option<FileSwap>> {
        let described = files.added.iter().map(|it| self.store.describe(table, it));
        let added = match try_join_all(described).await {
            Ok(added) => added,
            Err(error) if matches!(error.kind, ErrorKind::Permanent | ErrorKind::NotFound) => {
                tracing::error!(%error, "alarm: a tidied file does not fit into its table");
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let replaced = files.replaced.iter();
        let old_file = |file: &FinishedFile| {
            Ok(OldFile {
                address: self.store.files.address(&file.path),
                day: day_at(file.day.as_ref())?,
            })
        };
        Ok(Some(FileSwap {
            // The index says something about other rows, so it may lose its own.
            keeps_rows: files.table != TableName::ValueIndex,
            replaced: replaced.map(old_file).collect::<Result<_>>()?,
            added,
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

/// DuckDB takes a path for a file of this machine, and the value index has it too.
pub(crate) fn path_for_duckdb(file: &PlannedFile) -> &str {
    without_file_scheme(&file.address)
}

pub(crate) fn without_file_scheme(address: &str) -> &str {
    address.strip_prefix("file://").unwrap_or(address)
}

#[async_trait]
impl Tables for IcebergTables {
    async fn listed_commits(&self, table: TablePart) -> Result<ListedCommits> {
        let Some(table) = self.store.find(&table.to_string()).await? else {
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
        let replaced = commit.replaced.iter();
        let replaced: Vec<String> = replaced.map(|it| it.raw_object_id.to_string()).collect();
        let days = commit.replaced.iter().flat_map(|it| &it.days);
        let days = days
            .map(|day| day_at(day.as_ref()))
            .collect::<Result<_>>()?;
        let forgotten = commit.forgotten.as_ref().map(to_number).transpose()?;
        let change = Change {
            added: vec![rows_from_json(schema, &rows)?],
            added_files: self.describe_all(&table, &commit.files).await?,
            replaced: (!replaced.is_empty()).then_some(Replaced {
                column: "raw_object_id",
                texts: &replaced,
                days: &days,
            }),
            notes: BTreeMap::from([(ITEMS.to_owned(), json!(commit.items).to_string())]),
            forgotten,
        };
        let base = commit.base.as_ref().map(to_number).transpose()?;
        self.store.commit(&table, base, change).await.map(to_id)
    }

    async fn swap_files(&self, table: TablePart, files: &[TidiedFiles]) -> Result<()> {
        let definition = definition(table);
        let found = self.store.find_or_create(&definition).await?;
        let mut swaps = Vec::new();
        for some in files.chunks(FILES_DESCRIBED_AT_ONCE) {
            let some = some.iter().map(|files| self.swap(&found, files));
            swaps.extend(try_join_all(some).await?.into_iter().flatten());
        }
        // The other tables are trimmed by the committers, which must note what a commit had first.
        let has_no_committer = matches!(
            table.table,
            TableName::ValueIndex | TableName::OutdatedCopies
        );
        let most_snapshots = has_no_committer.then_some(LISTED_SNAPSHOTS);
        let swapped = self
            .store
            .swap_files(&definition.name, &swaps, most_snapshots);
        for (result, swap) in swapped.await?.into_iter().zip(&swaps) {
            if result == Swapped::OtherRows {
                // Not the whole description of the new files, because it has the least and the greatest value of each column.
                let replaced = &swap.replaced;
                let new_rows: u64 = swap.added.iter().map(DescribedFile::rows).sum();
                tracing::error!(%table, ?replaced, new_rows, "alarm: a merge has other rows than its files");
            }
        }
        Ok(())
    }

    async fn files_outside(&self, table: TablePart, files: Vec<BlobPath>) -> Result<Vec<BlobPath>> {
        match self.named_files(table).await? {
            Some(named) => self.leftovers(&named, files).await,
            None => Ok(Vec::new()),
        }
    }
}

fn day_at(time: Option<&Timestamp>) -> Result<Option<Day>> {
    time.map(Day::of).transpose()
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
