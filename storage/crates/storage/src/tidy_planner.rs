use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use arrow::array::AsArray;
use futures::future::try_join_all;
use iceberg_tables::{Days, PlannedFile};
use serde::Serialize;
use siem_contracts::interfaces::{Clock, Queue};
use siem_contracts::{
    ErrorKind, FinishedFile, InterfaceError, Result, TableName, TidiedFiles, TidyKind, TidyTask,
};
use tokio::sync::Mutex;

use crate::iceberg::path_for_duckdb;
use crate::{IcebergTables, definitions, version_1};

/// So that a worker can read what they have in little time, and has room for it.
const MOST_INDEXED_FILES: usize = 100;
const MOST_INDEXED_BYTES: u64 = 256_000_000;
const READ_AT_ONCE: usize = 100;

/// A task that is not done after this time was lost. Until then nobody else gets its files, because that would be work for
/// nothing.
const GIVE_UP_AFTER: Duration = Duration::from_secs(60 * 60);

/// How many files will change.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TidyPlan {
    /// Become fewer.
    pub merged: u64,
    /// Come into the value index.
    pub indexed: u64,
    /// Files of the value index that are mostly about files that are gone.
    pub dropped: u64,
}

/// Finds out what is to be done so that queries stay fast, and lets others do it. Two at once only cause work that changes
/// nothing. Something must call it again and again.
pub struct TidyPlanner {
    tables: Arc<IcebergTables>,
    /// Receives each [`TidyTask`]. Read by the [`TidyWorker`](crate::TidyWorker).
    tasks: Arc<dyn Queue>,
    /// Receives each [`TidiedFiles`] that needs no work. Read by the [`TidyCommitter`](crate::TidyCommitter).
    tidied: Arc<dyn Queue>,
    clock: Arc<dyn Clock>,
    memory: Mutex<Memory>,
}

/// Without it, everything would only be read and planned once more.
#[derive(Default)]
struct Memory {
    leaving: SentFiles,
    indexing: SentFiles,
    /// Which files of events each file of the value index is about. No file ever changes.
    subjects: HashMap<String, Vec<String>>,
}

/// The files that somebody works on, by their addresses, and since when.
#[derive(Default)]
struct SentFiles(HashMap<String, i64>);

impl SentFiles {
    fn give_up_old(&mut self, now_ms: i64) {
        let limit = i64::try_from(GIVE_UP_AFTER.as_millis()).expect("an hour is short");
        self.0.retain(|_, since| now_ms - *since < limit);
    }

    fn has(&self, file: &PlannedFile) -> bool {
        self.0.contains_key(&file.address)
    }

    /// Returns how many they are.
    fn add(&mut self, files: Vec<PlannedFile>, now_ms: i64) -> u64 {
        let count = files.len() as u64;
        let files = files.into_iter().map(|file| (file.address, now_ms));
        self.0.extend(files);
        count
    }
}

/// Something to send, and the files that it is about.
struct Planned<M> {
    message: M,
    files: Vec<PlannedFile>,
}

impl TidyPlanner {
    pub fn new(
        tables: Arc<IcebergTables>,
        tasks: Arc<dyn Queue>,
        tidied: Arc<dyn Queue>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            tables,
            tasks,
            tidied,
            clock,
            memory: Mutex::default(),
        }
    }

    /// The order saves work: nobody merges a file of the index that goes away, or indexes a file of events that is merged.
    pub async fn plan(&self) -> Result<TidyPlan> {
        let mut memory = self.memory.lock().await;
        let now = self.clock.now().unix_ms();
        let now =
            now.map_err(|error| InterfaceError::new(ErrorKind::Permanent, error.to_string()))?;
        memory.leaving.give_up_old(now);
        memory.indexing.give_up_old(now);

        let events = self.tables.files(TableName::Events, &Days::All).await?;
        let index = self.tables.files(TableName::ValueIndex, &Days::All).await?;
        self.learn_subjects(&mut memory, &index).await?;
        let outdated = self.outdated_index_files(&memory, &events, index)?;
        let outdated = send(&*self.tidied, outdated).await?;
        let dropped = memory.leaving.add(outdated, now);
        let mut merged = 0;
        for table in definitions::ALL {
            let is_free = |file: &PlannedFile| !memory.leaving.has(file);
            let merges = self.tables.choose_merges(table, is_free).await?;
            let tasks = self.tasks_for(TidyKind::Merge, table, merges)?;
            merged += memory.leaving.add(send(&*self.tasks, tasks).await?, now);
        }
        let missing = not_indexed(&memory, events);
        let tasks = self.tasks_for(TidyKind::IndexValues, TableName::Events, missing)?;
        let indexed = memory.indexing.add(send(&*self.tasks, tasks).await?, now);
        Ok(TidyPlan {
            merged,
            indexed,
            dropped,
        })
    }

    async fn learn_subjects(&self, memory: &mut Memory, index: &[PlannedFile]) -> Result<()> {
        let present: HashSet<&str> = index.iter().map(|it| it.address.as_str()).collect();
        let known = &mut memory.subjects;
        known.retain(|address, _| present.contains(address.as_str()));
        let unknown = index.iter().filter(|it| !known.contains_key(&it.address));
        let unknown: Vec<_> = unknown.collect();
        for some in unknown.chunks(READ_AT_ONCE) {
            let subjects = try_join_all(some.iter().map(|file| self.subjects(file))).await?;
            let addresses = some.iter().map(|file| file.address.clone());
            known.extend(addresses.zip(subjects));
        }
        Ok(())
    }

    async fn subjects(&self, file: &PlannedFile) -> Result<Vec<String>> {
        let files = self.tables.table_files();
        let batches = files.read_rows(file, &["data_file"]).await?;
        let paths = batches.iter().flat_map(|batch| {
            let paths = batch.column(0).as_string::<i32>().iter().flatten();
            paths.map(str::to_owned)
        });
        Ok(paths.collect())
    }

    /// What they say about the other files is lost too, so the next plan has those again.
    fn outdated_index_files(
        &self,
        memory: &Memory,
        events: &[PlannedFile],
        index: Vec<PlannedFile>,
    ) -> Result<Vec<Planned<TidiedFiles>>> {
        let present: HashSet<&str> = events.iter().map(path_for_duckdb).collect();
        let is_outdated = |file: &PlannedFile| {
            let subjects = &memory.subjects[&file.address];
            let found = subjects.iter().filter(|it| present.contains(it.as_str()));
            2 * found.count() < subjects.len()
        };
        let outdated = index.into_iter();
        let outdated = outdated.filter(|file| !memory.leaving.has(file) && is_outdated(file));
        let dropped = outdated.map(|file| {
            Ok(Planned {
                message: TidiedFiles {
                    schema_version: version_1(),
                    table: TableName::ValueIndex,
                    replaced: vec![self.finished(&file)?],
                    added: Vec::new(),
                },
                files: vec![file],
            })
        });
        dropped.collect()
    }

    /// One for each group of files.
    fn tasks_for(
        &self,
        kind: TidyKind,
        table: TableName,
        groups: Vec<Vec<PlannedFile>>,
    ) -> Result<Vec<Planned<TidyTask>>> {
        let tasks = groups.into_iter().map(|files| {
            let finished = files.iter().map(|file| self.finished(file));
            Ok(Planned {
                message: TidyTask {
                    schema_version: version_1(),
                    kind,
                    table,
                    files: finished.collect::<Result<_>>()?,
                },
                files,
            })
        });
        tasks.collect()
    }

    fn finished(&self, file: &PlannedFile) -> Result<FinishedFile> {
        Ok(FinishedFile {
            path: self.tables.table_files().path(&file.address)?,
            bytes: file.bytes,
        })
    }
}

/// Returns the files of what was sent. The next plan has the others again.
async fn send<M: Serialize>(
    queue: &dyn Queue,
    planned: Vec<Planned<M>>,
) -> Result<Vec<PlannedFile>> {
    let bodies = planned.iter().map(|it| serde_json::to_string(&it.message));
    let bodies: Vec<String> = bodies
        .collect::<serde_json::Result<_>>()
        .expect("a message is valid JSON");
    let failures = queue.send_batch(&bodies).await?;
    for failure in &failures {
        tracing::warn!(error = %failure.error, "some work on the tables was not sent");
    }
    let failed: HashSet<usize> = failures.iter().map(|failure| failure.index).collect();
    let sent = planned.into_iter().enumerate();
    let sent = sent.filter(|(index, _)| !failed.contains(index));
    Ok(sent.flat_map(|(_, planned)| planned.files).collect())
}

/// In parts that are each work for one task. The files of one day are together.
fn not_indexed(memory: &Memory, mut events: Vec<PlannedFile>) -> Vec<Vec<PlannedFile>> {
    let indexed: HashSet<&str> = memory
        .subjects
        .values()
        .flatten()
        .map(String::as_str)
        .collect();
    events.retain(|file| {
        let is_planned = memory.leaving.has(file) || memory.indexing.has(file);
        !is_planned && !indexed.contains(path_for_duckdb(file))
    });
    events.sort_by_key(|file| file.day);
    let mut parts: Vec<Vec<PlannedFile>> = Vec::new();
    let mut bytes = 0;
    for file in events {
        let last = parts.last_mut();
        let last = last.filter(|part| {
            part.len() < MOST_INDEXED_FILES && bytes + file.bytes <= MOST_INDEXED_BYTES
        });
        match last {
            Some(part) => {
                bytes += file.bytes;
                part.push(file);
            }
            None => {
                bytes = file.bytes;
                parts.push(vec![file]);
            }
        }
    }
    parts
}
