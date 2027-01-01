use std::sync::Arc;

use futures::future::try_join_all;
use iceberg_tables::{Day, NamedFiles};
use siem_contracts::interfaces::{BlobStore, Clock};
use siem_contracts::table_parts::TablePart;
use siem_contracts::{BlobPath, ErrorKind, Result};

use crate::{IcebergTables, definitions, file_lists};

/// From the look that found no table that names a file to its deletion. Until then, a message can still ask to add the file:
/// it waits for at most 14 days in its queue, and as long again among the dead letters.
pub const KEEP_LEFTOVER_DAYS: i32 = 35;
const LISTED_AT_ONCE: usize = 1_000;
/// Of the files that one list names.
const LOOKED_AT_ONCE: usize = 20_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LeftoverReport {
    /// No table names them, and they will be deleted if that stays so.
    pub found: u64,
    pub deleted: u64,
}

/// Deletes the files that merges, replacements and crashes leave behind. First it only lists them. Much later it looks
/// again, and deletes those of the list that still no table names. Only then it makes new lists, because they would have
/// the same files again.
pub struct LeftoverSweeper {
    pub tables: Arc<IcebergTables>,
    pub clock: Arc<dyn Clock>,
}

impl LeftoverSweeper {
    pub async fn sweep(&self) -> Result<LeftoverReport> {
        let today = Day::of(&self.clock.now())?;
        let tables = definitions::ALL.into_iter().flat_map(TablePart::all_of);
        let reports = tables.map(|table| self.sweep_table(table, today));
        let reports = try_join_all(reports).await?;
        Ok(LeftoverReport {
            found: reports.iter().map(|report| report.found).sum(),
            deleted: reports.iter().map(|report| report.deleted).sum(),
        })
    }

    async fn sweep_table(&self, table: TablePart, today: Day) -> Result<LeftoverReport> {
        let mut report = LeftoverReport::default();
        // A table that changes meanwhile can only name more files. Nobody has an old one in hand, and a new one is only listed.
        let Some(named) = self.tables.named_files(table).await? else {
            return Ok(report);
        };
        let folder = folder_of_lists(table);
        while let Some((day, list)) = file_lists::first(self.blobs(), &folder).await? {
            if today.0 - day.0 <= KEEP_LEFTOVER_DAYS {
                return Ok(report);
            }
            report.deleted += self.delete_listed(&named, &list).await?;
            // It goes last, so that a failure in between is tried again.
            self.blobs().delete(&list).await?;
        }
        report.found = self.list_leftovers(table, &named, today).await?;
        Ok(report)
    }

    async fn list_leftovers(
        &self,
        table: TablePart,
        named: &NamedFiles,
        today: Day,
    ) -> Result<u64> {
        let folder = self.tables.table_files().folder(&table.to_string());
        let (mut found, mut number, mut page) = (0, 0, None);
        loop {
            let files;
            (files, page) = self.next_files(&folder, page).await?;
            let leftovers = self.tables.leftovers(named, files).await?;
            if !leftovers.is_empty() {
                found += leftovers.len() as u64;
                let name = format!("{number:08}");
                let folder = folder_of_lists(table);
                match file_lists::write(self.blobs(), &folder, today, &name, &leftovers).await {
                    // From another sweeper today. The next lists have what it lacks.
                    Err(error) if error.kind == ErrorKind::Conflict => {}
                    written => written?,
                }
            }
            number += 1;
            if page.is_none() {
                return Ok(found);
            }
        }
    }

    async fn next_files(
        &self,
        folder: &str,
        mut page: Option<String>,
    ) -> Result<(Vec<BlobPath>, Option<String>)> {
        let mut files = Vec::new();
        loop {
            let found = self.blobs().list(folder, page.as_deref(), LISTED_AT_ONCE);
            let found = found.await?;
            files.extend(found.paths);
            page = found.next_page;
            if page.is_none() || files.len() >= LOOKED_AT_ONCE {
                return Ok((files, page));
            }
        }
    }

    async fn delete_listed(&self, named: &NamedFiles, list: &BlobPath) -> Result<u64> {
        let files = file_lists::read(self.blobs(), list).await?;
        let leftovers = self.tables.leftovers(named, files).await?;
        file_lists::delete_all(self.blobs(), &leftovers).await?;
        Ok(leftovers.len() as u64)
    }

    fn blobs(&self) -> &dyn BlobStore {
        &*self.tables.table_files().blobs
    }
}

fn folder_of_lists(table: TablePart) -> String {
    format!("tables/leftovers/{table}/")
}
