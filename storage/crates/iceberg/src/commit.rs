//! Changes a table: writes the files of a new snapshot, and then swaps the pointer of the catalog.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use arrow::array::{AsArray, BooleanArray, RecordBatch};
use arrow::compute::filter_record_batch;
use futures::future::{join_all, try_join_all};
use siem_contracts::decisions::{
    ChangeDecision, ChangeFacts, KeyBounds, ManifestFacts, ManifestFate, SearchDecision,
    SearchFacts, SnapshotPlan,
};
use siem_contracts::{InterfaceError, Result};
use uuid::Uuid;

use crate::data_files::{self, NewFile};
use crate::day::Days;
use crate::errors::{conflict, permanent, retryable};
use crate::finished_files::DescribedFile;
use crate::manifest::{DataFile, ManifestFile, Writing};
use crate::metadata::{MetadataLogEntry, Snapshot};
use crate::snapshot_files::SnapshotFiles;
use crate::store::{PlannedFile, Table, TableStore, no_answer, to_u32};

/// What one commit does to a table. All of it becomes visible at once.
#[derive(Default)]
pub struct Change<'a> {
    pub added: Vec<RecordBatch>,
    /// They are there already, and become part of the table as they are.
    pub added_files: Vec<DescribedFile>,
    pub replaced: Option<Replaced<'a>>,
    /// Kept with the snapshot, so that a later reader finds them.
    pub notes: BTreeMap<String, String>,
    /// The table does not list this snapshot any more, nor those before it. Their files stay. The table keeps a snapshot
    /// until somebody asks for this, and each one makes every later change slower.
    pub forgotten: Option<i64>,
}

/// The rows with one of these texts in the column go away.
#[derive(Clone, Copy, Debug)]
pub struct Replaced<'a> {
    pub column: &'a str,
    pub texts: &'a [String],
}

/// The files that leave the table: for each manifest by its position in the list, the positions of its files.
#[derive(Debug, Default)]
pub(crate) struct Leaving(BTreeMap<usize, BTreeSet<usize>>);

impl Leaving {
    pub fn insert(&mut self, manifest: usize, file: usize) {
        self.0.entry(manifest).or_default().insert(file);
    }

    fn of(&self, manifest: usize) -> impl Fn(usize) -> bool {
        let files = self.0.get(&manifest);
        move |file| files.is_some_and(|files| files.contains(&file))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn count(&self, manifest: usize) -> usize {
        self.0.get(&manifest).map_or(0, BTreeSet::len)
    }
}

/// The files that change with a new snapshot.
pub(crate) struct Edit {
    pub leaving: Leaving,
    pub added: Vec<DataFile>,
    /// What Iceberg calls it.
    pub operation: &'static str,
    pub notes: BTreeMap<String, String>,
    pub forgotten: Option<i64>,
}

impl TableStore {
    /// Returns the new snapshot, or `conflict` and changes nothing if the table is not at `base` any more. After a
    /// `retryable` error the commit may have happened.
    pub async fn commit(
        &self,
        table: &Table,
        base: Option<i64>,
        change: Change<'_>,
    ) -> Result<i64> {
        let mut leaving = Leaving::default();
        let mut added: Vec<_> = change.added_files.into_iter().map(|it| it.0).collect();
        let mut operation = "append";
        // This is not worth its time if the program will refuse the change anyway.
        if table.head() == base {
            let mut rows = change.added;
            if let Some(replaced) = change.replaced {
                for (manifest, file, rest) in self.files_with(table, replaced).await? {
                    leaving.insert(manifest, file);
                    rows.push(rest);
                    operation = "overwrite";
                }
            }
            added.extend(self.save_rows(table, rows).await?);
        }
        let edit = Edit {
            leaving,
            added,
            operation,
            notes: change.notes,
            forgotten: change.forgotten,
        };
        self.apply(table, base, edit).await
    }

    /// Nobody can see them yet.
    pub(crate) async fn save_rows(
        &self,
        table: &Table,
        rows: Vec<RecordBatch>,
    ) -> Result<Vec<DataFile>> {
        let unique_name = |_: &[u8]| Uuid::new_v4().to_string();
        let files = data_files::write(table.metadata.clone(), rows, unique_name).await?;
        let saved = files
            .into_iter()
            .map(async |NewFile { description, data }| {
                self.files.write(&description.file_path, &data).await?;
                Ok(description)
            });
        try_join_all(saved).await
    }

    /// The position of each file with replaced rows, and its other rows. Opens only files that may have such rows, and of
    /// these first only the one column.
    async fn files_with(
        &self,
        table: &Table,
        replaced: Replaced<'_>,
    ) -> Result<Vec<(usize, usize, RecordBatch)>> {
        let missing = || permanent(format!("{} has no column {}", table.name, replaced.column));
        let column = table.schema().field(replaced.column).ok_or_else(missing)?;
        let manifests = self.open_manifests(table, &Days::All).await?;
        let files: Vec<(usize, usize, &DataFile)> = manifests
            .iter()
            .flat_map(|manifest| {
                let entries = manifest.entries.iter().enumerate();
                entries.map(|(file, entry)| (manifest.position, file, &entry.data_file))
            })
            .collect();
        let facts = SearchFacts {
            wanted: replaced
                .texts
                .iter()
                .map(|text| text.as_bytes().to_vec())
                .collect(),
            files: files
                .iter()
                .map(|(.., file)| key_bounds(file, column.id))
                .collect(),
        };
        let SearchDecision { reads } = self.programs.search.ask(&facts).await.map_err(no_answer)?;
        if reads.len() != files.len() {
            return Err(retryable("the search of rows was about other files"));
        }
        let mut found = Vec::new();
        for ((manifest, position, file), is_read) in files.into_iter().zip(reads) {
            if is_read && let Some(rest) = self.rest_of(table, &file.into(), replaced).await? {
                found.push((manifest, position, rest));
            }
        }
        Ok(found)
    }

    /// The rows of a file that stay if others are replaced. None if no row is.
    async fn rest_of(
        &self,
        table: &Table,
        file: &PlannedFile,
        replaced: Replaced<'_>,
    ) -> Result<Option<RecordBatch>> {
        let is_replaced = |text: &str| replaced.texts.iter().any(|it| it == text);
        let keys = self.files.read_rows(file, &[replaced.column]).await?;
        let keys = keys.iter().map(|batch| batch.column(0).as_string::<i32>());
        let stays = keys.flat_map(|keys| keys.iter().map(|key| !key.is_some_and(is_replaced)));
        let stays: BooleanArray = stays.map(Some).collect();
        if stays.true_count() == stays.len() {
            return Ok(None);
        }
        let rows = self.files.all_rows(table.schema(), file).await?;
        let rest = filter_record_batch(&rows, &stays);
        let rest = rest.map_err(|error| permanent(format!("{}: {error}", file.address)))?;
        Ok(Some(rest))
    }

    /// Makes the new snapshot. It is written completely before anybody can see any of it.
    pub(crate) async fn apply(&self, table: &Table, base: Option<i64>, edit: Edit) -> Result<i64> {
        let list = self.list(table).await?;
        let snapshot_id = fastrand::i64(1..);
        let plan = self
            .plan(table, base, &list, &edit.leaving, snapshot_id)
            .await?;
        let writing = Writing {
            snapshot_id,
            sequence_number: to_i64(plan.sequence)?,
        };
        let mut new = SnapshotFiles::new(table, writing);
        new.add_data(edit.added)?;
        let of_fate = |wanted| {
            let fates = list.iter().zip(&plan.manifests).enumerate();
            fates.filter_map(move |(position, (listed, fate))| {
                (*fate == wanted).then_some((position, listed))
            })
        };
        for (_, listed) in of_fate(ManifestFate::Keep) {
            new.keep(listed.clone());
        }
        let rewritten = of_fate(ManifestFate::Rewrite)
            .map(async |(position, listed)| Ok((position, self.entries(table, listed).await?)));
        for (position, entries) in try_join_all(rewritten).await? {
            new.rewrite(&entries, edit.leaving.of(position));
        }
        let (manifest_list, new_list) = new.add_list()?;
        let snapshot = Snapshot {
            snapshot_id,
            parent_snapshot_id: table.head(),
            sequence_number: writing.sequence_number,
            timestamp_ms: to_i64(plan.time)?,
            manifest_list: manifest_list.clone(),
            summary: summary(edit.operation, edit.notes, writing, &new_list),
            schema_id: Some(table.schema().schema_id),
        };
        let left = table.metadata_location.clone();
        let remembered = match edit.forgotten {
            Some(last) => &table.metadata.without_snapshots_until(last),
            None => &*table.metadata,
        };
        let (metadata, outdated) = remembered.with_snapshot(snapshot, left, plan.forgotten);
        let metadata = Arc::new(metadata);
        let metadata_location = new.add_metadata(&metadata)?;

        new.write_to(&self.files).await?;
        self.catalog
            .swap(&table.name, &table.metadata_location, &metadata_location)
            .await?;
        self.remember_metadata(&table.name, &metadata_location, &metadata);
        self.remember_list(&table.name, &manifest_list, &new_list);
        self.delete_outdated(&outdated).await;
        Ok(snapshot_id)
    }

    /// The proved program `table_change` decides whether the table may change.
    async fn plan(
        &self,
        table: &Table,
        base: Option<i64>,
        list: &[ManifestFile],
        leaving: &Leaving,
        new_snapshot: i64,
    ) -> Result<SnapshotPlan> {
        let metadata = &table.metadata;
        let snapshots = metadata.snapshots.iter().map(|it| to_u64(it.snapshot_id));
        let manifests = list
            .iter()
            .enumerate()
            .map(|(position, listed)| ManifestFacts {
                live: listed.live_files(),
                leaving: to_u32(leaving.count(position)),
            });
        let facts = ChangeFacts {
            base: to_u64(base.unwrap_or(0))?,
            head: to_u64(table.head().unwrap_or(0))?,
            new_snapshot: to_u64(new_snapshot)?,
            last_sequence: to_u64(metadata.last_sequence_number)?,
            last_updated: to_u64(metadata.last_updated_ms)?,
            now: to_u64(self.now()?)?,
            known_metadata_files: to_u32(metadata.metadata_log.len() + 1),
            snapshots: snapshots.collect::<Result<_>>()?,
            manifests: manifests.collect(),
        };
        match self.programs.change.ask(&facts).await.map_err(no_answer)? {
            ChangeDecision::Conflict => Err(conflict(format!(
                "{} is at snapshot {:?}, not {base:?}",
                table.name,
                table.head()
            ))),
            ChangeDecision::NumberIsTaken => {
                Err(retryable("the new snapshot needs another number"))
            }
            ChangeDecision::Damaged => {
                Err(permanent(format!("{} is damaged", table.metadata_location)))
            }
            ChangeDecision::Write(plan) if plan.manifests.len() != list.len() => {
                Err(retryable("the plan was about other manifests"))
            }
            ChangeDecision::Write(plan) => Ok(plan),
        }
    }

    /// The commit has happened already, so a file that stays only takes up space.
    async fn delete_outdated(&self, outdated: &[MetadataLogEntry]) {
        let deletions = outdated.iter().map(async |entry| {
            if let Err(error) = self.files.delete(&entry.metadata_file).await {
                tracing::warn!(%error, file = entry.metadata_file, "an outdated file stays");
            }
        });
        join_all(deletions).await;
    }
}

fn summary(
    operation: &str,
    notes: BTreeMap<String, String>,
    writing: Writing,
    list: &[ManifestFile],
) -> BTreeMap<String, String> {
    let new = || {
        list.iter()
            .filter(|it| it.added_snapshot_id == writing.snapshot_id)
    };
    let mut summary = notes;
    let mut put = |name: &str, value: i64| summary.insert(name.to_owned(), value.to_string());
    put(
        "added-data-files",
        new().map(|it| i64::from(it.added_files_count)).sum(),
    );
    put("added-records", new().map(|it| it.added_rows_count).sum());
    put(
        "deleted-data-files",
        new().map(|it| i64::from(it.deleted_files_count)).sum(),
    );
    put(
        "deleted-records",
        new().map(|it| it.deleted_rows_count).sum(),
    );
    put(
        "total-data-files",
        list.iter().map(|it| i64::from(it.live_files())).sum(),
    );
    put(
        "total-records",
        list.iter().map(ManifestFile::live_rows).sum(),
    );
    summary.insert("operation".to_owned(), operation.to_owned());
    summary
}

fn key_bounds(file: &DataFile, column: i32) -> KeyBounds {
    let bounds = file.bounds(column);
    let (lowest, highest) = bounds.unwrap_or_default();
    KeyBounds {
        are_known: bounds.is_some(),
        lowest: lowest.to_vec(),
        highest: highest.to_vec(),
    }
}

fn to_u64(number: i64) -> Result<u64> {
    u64::try_from(number).map_err(|_| damaged(number))
}

fn to_i64(number: u64) -> Result<i64> {
    i64::try_from(number).map_err(|_| damaged(number))
}

fn damaged(number: impl std::fmt::Display) -> InterfaceError {
    permanent(format!("a table cannot have the number {number}"))
}
