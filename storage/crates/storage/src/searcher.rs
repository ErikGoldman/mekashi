use std::sync::Arc;

use arrow::array::{Array, AsArray, BooleanArray, RecordBatch, StringArray};
use async_trait::async_trait;
use futures::future::join_all;
use futures::{StreamExt, stream};
use iceberg_tables::TableFiles;
use siem_contracts::decisions::Destination;
use siem_contracts::interfaces::{Clock, Disposition, Handler, Message};
use siem_contracts::{Entity, ErrorKind, Result, SearchTask};

use crate::shared_search::{path_of_copies, path_when_done};

/// All matching rows of these files can be in memory at once.
const FILES_AT_ONCE: usize = 4;
/// Found rows are written when they take this much memory.
const WRITE_FROM_BYTES: usize = 256_000_000;

/// Does a part of a large search. Any number can work at once.
pub struct Searcher {
    pub files: TableFiles,
    pub clock: Arc<dyn Clock>,
}

#[async_trait]
impl Handler for Searcher {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let handled = join_all(messages.iter().map(|message| self.handle_one(message)));
        Disposition::from_destinations(messages, &handled.await)
    }
}

impl Searcher {
    async fn handle_one(&self, message: &Message) -> Destination {
        let task: SearchTask = match serde_json::from_str(&message.body) {
            Ok(task) => task,
            Err(error) => {
                tracing::error!(%error, "a message is no part of a search");
                return Destination::DeadLetter;
            }
        };
        // Nobody waits for it any more.
        if self.clock.now() > task.until {
            return Destination::Succeeded;
        }
        match self.search(&task).await {
            Ok(()) => Destination::Succeeded,
            Err(error) => {
                tracing::warn!(%error, "a part of a search failed");
                match error.kind {
                    ErrorKind::Permanent | ErrorKind::NotFound => Destination::DeadLetter,
                    _ => Destination::Retry,
                }
            }
        }
    }

    async fn search(&self, task: &SearchTask) -> Result<()> {
        let found = stream::iter(task.files.clone()).map(|file| async move {
            let having = task.having.clone();
            let has_one = move |values: &RecordBatch| has_one_of(&having, values);
            self.files
                .rows_where(&file, "indexed_values", has_one)
                .await
        });
        // In their order, so that a repetition writes the same files.
        let mut found = found.buffered(FILES_AT_ONCE);
        let mut waiting = Vec::new();
        let mut written = 0;
        while let Some(rows) = found.next().await {
            waiting.extend(rows?);
            let bytes: usize = waiting.iter().map(RecordBatch::get_array_memory_size).sum();
            if bytes >= WRITE_FROM_BYTES {
                self.write(task, written, std::mem::take(&mut waiting))
                    .await?;
                written += 1;
            }
        }
        if !waiting.is_empty() {
            self.write(task, written, waiting).await?;
        }
        self.files.write_once(&path_when_done(task), &[]).await
    }

    async fn write(&self, task: &SearchTask, number: usize, rows: Vec<RecordBatch>) -> Result<()> {
        let path = path_of_copies(task, number);
        self.files.write_copies(&path, rows).await
    }
}

/// For each row, whether it has one of the values. The only column has a list of values in each row.
fn has_one_of(wanted: &[Entity], rows: &RecordBatch) -> BooleanArray {
    let lists = rows.column(0).as_list::<i32>();
    let values = lists.values().as_struct();
    let field = |name| -> &StringArray {
        let column = values.column_by_name(name);
        column.expect("a value has it").as_string()
    };
    let (types, texts) = (field("type"), field("value"));
    let is_wanted = |item: usize| {
        let (type_, text) = (types.value(item), texts.value(item));
        let mut wanted = wanted.iter();
        wanted.any(|it| it.type_.as_str() == type_ && it.value.as_str() == text)
    };
    let rows = lists.offsets().windows(2).enumerate().map(|(row, ends)| {
        let items = ends[0].try_into().expect("offsets count up")
            ..ends[1].try_into().expect("offsets count up");
        Some(lists.is_valid(row) && { items }.any(is_wanted))
    });
    rows.collect()
}
