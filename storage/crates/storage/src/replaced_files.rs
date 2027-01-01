use std::collections::HashSet;
use std::sync::Arc;

use futures::future::try_join_all;
use iceberg_tables::Day;
use siem_contracts::detected_files::DetectedFiles;
use siem_contracts::interfaces::{BlobStore, Clock};
use siem_contracts::table_parts::TablePart;
use siem_contracts::{BlobPath, Result, TableName, TidiedFiles};
use uuid::Uuid;

use crate::leftover_sweeper::KEEP_LEFTOVER_DAYS;
use crate::tidy_worker::is_merged;
use crate::{Tables, file_lists};

/// After the day on which a file was replaced. A search that began before can still read it. Two days of the calendar are at
/// least 24 hours.
pub const KEEP_REPLACED_DAYS: i32 = 2;
/// Each has the files of one commit.
const LISTS_AT_ONCE: usize = 20;

/// Remembers which files merges replaced.
///
/// Only those of events. Nobody can bring one back into its table, because each version of a raw file gets there only once
/// (V47). A repeated message can add a replaced file of the value index again.
#[derive(Clone)]
pub struct ReplacedFiles {
    pub blobs: Arc<dyn BlobStore>,
    pub clock: Arc<dyn Clock>,
}

impl ReplacedFiles {
    /// Some of them can still be in the table, because their merge came too late. Without a list, the
    /// [`LeftoverSweeper`](crate::LeftoverSweeper) finds the files some weeks later.
    pub(crate) async fn list(&self, table: TablePart, tidied: &[TidiedFiles]) -> Result<()> {
        if table.table != TableName::Events {
            return Ok(());
        }
        let replaced = tidied.iter().flat_map(|files| &files.replaced);
        let replaced: Vec<BlobPath> = replaced.map(|file| file.path.clone()).collect();
        let today = Day::of(&self.clock.now())?;
        add_list(&*self.blobs, table, today, &replaced).await
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReplacedReport {
    pub deleted: u64,
    /// The detector is not finished with them, or the table still lists a snapshot that has them.
    pub waiting: u64,
}

/// Deletes the files of [`ReplacedFiles`] that nobody needs any more. V49 proves that it deletes none that the detector has yet
/// to read, and none that is in the table.
pub struct ReplacedFileSweeper {
    pub tables: Arc<dyn Tables>,
    pub blobs: Arc<dyn BlobStore>,
    pub detected: DetectedFiles,
    pub clock: Arc<dyn Clock>,
}

impl ReplacedFileSweeper {
    pub async fn sweep(&self) -> Result<ReplacedReport> {
        let today = Day::of(&self.clock.now())?;
        let parts = TablePart::all_of(TableName::Events).into_iter();
        let reports = try_join_all(parts.map(|table| self.sweep_table(table, today))).await?;
        Ok(ReplacedReport {
            deleted: reports.iter().map(|report| report.deleted).sum(),
            waiting: reports.iter().map(|report| report.waiting).sum(),
        })
    }

    async fn sweep_table(&self, table: TablePart, today: Day) -> Result<ReplacedReport> {
        let mut report = ReplacedReport::default();
        // All of them first, because this writes new ones for the same days.
        let mut lists = file_lists::all(&*self.blobs, &folder_of(table)).await?;
        lists.retain(|(day, _)| today.0 - day.0 >= KEEP_REPLACED_DAYS);
        for of_day in lists.chunk_by(|(one, _), (other, _)| one == other) {
            let day = of_day[0].0;
            // Later, the LeftoverSweeper takes care of what is left.
            let is_last_time = today.0 - day.0 > KEEP_LEFTOVER_DAYS;
            for some in of_day.chunks(LISTS_AT_ONCE) {
                let lists: Vec<BlobPath> = some.iter().map(|(_, list)| list.clone()).collect();
                let waiting = self.sweep_lists(table, &lists, &mut report).await?;
                if !is_last_time {
                    add_list(&*self.blobs, table, day, &waiting).await?;
                }
                // They go last, so that a failure in between is tried again.
                file_lists::delete_all(&*self.blobs, &lists).await?;
            }
        }
        Ok(report)
    }

    /// Returns the files that have to stay.
    async fn sweep_lists(
        &self,
        table: TablePart,
        lists: &[BlobPath],
        report: &mut ReplacedReport,
    ) -> Result<Vec<BlobPath>> {
        let files = lists
            .iter()
            .map(|list| file_lists::read(&*self.blobs, list));
        let files = try_join_all(files).await?.concat();
        let (unneeded, waiting) = self.sort_out(table, files).await?;
        file_lists::delete_all(&*self.blobs, &unneeded).await?;
        report.deleted += unneeded.len() as u64;
        report.waiting += waiting.len() as u64;
        Ok(waiting)
    }

    /// Returns those that nobody needs, and the others.
    async fn sort_out(
        &self,
        table: TablePart,
        files: Vec<BlobPath>,
    ) -> Result<(Vec<BlobPath>, Vec<BlobPath>)> {
        let outside = self.tables.files_outside(table, files.clone()).await?;
        let (merged, announced): (Vec<_>, Vec<_>) = outside.into_iter().partition(is_merged);
        let are_detected = self.detected.are_noted(&announced).await?;
        let detected = announced.into_iter().zip(are_detected);
        let detected = detected.filter_map(|(file, is_detected)| is_detected.then_some(file));
        let unneeded: HashSet<BlobPath> = merged.into_iter().chain(detected).collect();
        Ok(files.into_iter().partition(|file| unneeded.contains(file)))
    }
}

async fn add_list(
    blobs: &dyn BlobStore,
    table: TablePart,
    day: Day,
    files: &[BlobPath],
) -> Result<()> {
    if files.is_empty() {
        return Ok(());
    }
    let name = Uuid::new_v4().simple().to_string();
    file_lists::write(blobs, &folder_of(table), day, &name, files).await
}

fn folder_of(table: TablePart) -> String {
    format!("tables/replaced/{table}/")
}
