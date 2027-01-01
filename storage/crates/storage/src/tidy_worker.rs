use std::collections::BTreeSet;
use std::sync::Arc;

use arrow::array::{AsArray, RecordBatch};
use async_trait::async_trait;
use futures::future::{join_all, try_join_all};
use iceberg_tables::{PlannedFile, Schema, TableDefinition};
use siem_contracts::decisions::Destination;
use siem_contracts::interfaces::{Disposition, Handler, Message, Queue};
use siem_contracts::table_parts::{PerPart, TablePart};
use siem_contracts::{
    BlobPath, ErrorKind, FinishedFile, InterfaceError, Result, TableName, TidiedFiles, TidyKind,
    TidyTask,
};

use crate::{RowWriter, definition, value_index, version_1};

/// The beginning of the names of merged files. All other files have the ID of a raw file or `index` there.
const MERGED: &str = "merged";
/// Checked before the work, because a task that is too large ends the process each time.
const MOST_TRIES: u32 = 20;

/// Does the long part of the work on the files of the tables. It changes no table, so any number can work at once.
///
/// A merge writes the very rows that it read. `core/file_merging` proves that nobody can notice, and shows why it must keep
/// even the copies that `events_current` hides: the other copy can go away when its raw file is read again.
pub struct TidyWorker {
    pub rows: RowWriter,
    /// Receives [`TidiedFiles`] for this part. Read by the [`TidyCommitter`](crate::TidyCommitter).
    pub tidied: PerPart<Arc<dyn Queue>>,
}

#[async_trait]
impl Handler for TidyWorker {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let handled = join_all(messages.iter().map(|message| self.handle_one(message)));
        Disposition::from_destinations(messages, &handled.await)
    }
}

impl TidyWorker {
    async fn handle_one(&self, message: &Message) -> Destination {
        let task: TidyTask = match serde_json::from_str(&message.body) {
            Ok(task) => task,
            Err(error) => {
                tracing::error!(%error, "a message is no work on the tables");
                return Destination::DeadLetter;
            }
        };
        if message.attempt > MOST_TRIES {
            tracing::error!(?task, "alarm: some work on the tables never succeeds");
            return Destination::DeadLetter;
        }
        match self.work(task).await {
            Ok(()) => Destination::Succeeded,
            // It waited for so long that others did it, and the ReplacedFileSweeper deleted the old files since.
            Err(error) if error.kind == ErrorKind::NotFound => {
                tracing::warn!(%error, "some work on the tables came too late");
                Destination::Succeeded
            }
            Err(error) => {
                tracing::warn!(%error, "some work on the tables failed");
                match error.kind {
                    ErrorKind::Permanent => Destination::DeadLetter,
                    _ => Destination::Retry,
                }
            }
        }
    }

    async fn work(&self, task: TidyTask) -> Result<()> {
        let tidied = match task.kind {
            TidyKind::Merge => self.merge(task).await?,
            TidyKind::IndexValues => self.index(task).await?,
        };
        let body = serde_json::to_string(&tidied).expect("a message is valid JSON");
        self.tidied.of(tidied.table_part).send(&body).await
    }

    async fn merge(&self, task: TidyTask) -> Result<TidiedFiles> {
        let part = TablePart {
            table: task.table,
            part: task.table_part,
        };
        let table = definition(part);
        let schema = Schema::new(&table.columns);
        let files = self.look_at_files(&table, &task.files).await?;
        let rows = files
            .iter()
            .map(|file| self.rows.files.all_rows(&schema, file));
        let rows = try_join_all(rows).await?;
        Ok(TidiedFiles {
            schema_version: version_1(),
            table: task.table,
            table_part: task.table_part,
            added: self.rows.write(part, MERGED, rows).await?,
            replaced: task.files,
        })
    }

    /// A file never changes, and a commit that replaces rows writes new files. So what the index says about a file stays
    /// true, and it can lag behind.
    async fn index(&self, task: TidyTask) -> Result<TidiedFiles> {
        let index = TablePart {
            table: TableName::ValueIndex,
            part: task.table_part,
        };
        let events = definition(TablePart {
            table: task.table,
            part: task.table_part,
        });
        let files = self.look_at_files(&events, &task.files).await?;
        let rows = files.iter().map(|file| self.index_rows(file));
        let rows = try_join_all(rows).await?;
        Ok(TidiedFiles {
            schema_version: version_1(),
            table: TableName::ValueIndex,
            table_part: task.table_part,
            replaced: Vec::new(),
            added: self.rows.write(index, "index", rows).await?,
        })
    }

    async fn look_at_files(
        &self,
        table: &TableDefinition,
        files: &[FinishedFile],
    ) -> Result<Vec<PlannedFile>> {
        try_join_all(
            files
                .iter()
                .map(|file| self.rows.files.look_at(table, file)),
        )
        .await
    }

    async fn index_rows(&self, file: &PlannedFile) -> Result<RecordBatch> {
        let batches = self.rows.files.read_rows(file, &["indexed_values"]).await?;
        let values: BTreeSet<_> = batches.iter().flat_map(values_in).collect();
        let day = file
            .day
            .ok_or_else(|| permanent(format!("{} has no day", file.address)))?;
        value_index::rows_about(file, day, &values)
    }
}

/// No message of a commit names such a file, so the detector never reads it.
pub(crate) fn is_merged(file: &BlobPath) -> bool {
    let name = file.rsplit('/').next();
    name.is_some_and(|name| name.starts_with(&format!("{MERGED}-")))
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

fn permanent(message: String) -> InterfaceError {
    InterfaceError::new(ErrorKind::Permanent, message)
}
