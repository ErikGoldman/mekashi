use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::ops::AddAssign;
use std::sync::Arc;
use std::time::Duration;

use futures::future::try_join_all;
use iceberg_tables::{Day, Days, PlannedFile, SeenManifests};
use serde::Serialize;
use siem_contracts::interfaces::{Clock, Queue};
use siem_contracts::table_parts::PartNumber;
use siem_contracts::{
    ErrorKind, InterfaceError, Result, TableName, TidiedFiles, TidyKind, TidyTask,
};
use tokio::sync::Mutex;

use crate::iceberg::path_for_duckdb;
use crate::{IcebergTables, definitions, value_index, version_1};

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

impl AddAssign for TidyPlan {
    fn add_assign(&mut self, other: Self) {
        self.merged += other.merged;
        self.indexed += other.indexed;
        self.dropped += other.dropped;
    }
}

/// Finds out what is to be done in one part of the tables so that queries stay fast, and lets others do it. Two at once only cause work that changes
/// nothing. Something must call it again and again.
pub struct TidyPlanner {
    tables: Arc<IcebergTables>,
    part: PartNumber,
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
    seen: HashMap<TableName, SeenManifests>,
    /// Days on which a table changed, until nothing is left to do there. None stands for the files without a day.
    open_days: BTreeSet<Option<Day>>,
    /// What a day had when nothing was left to do. A manifest can be written again without a change to all of its days.
    settled: HashMap<Option<Day>, Fingerprint>,
    subjects: HashMap<Option<Day>, Subjects>,
}

/// Which files of events each file of the value index is about, by its address. No file ever changes.
type Subjects = HashMap<String, Vec<String>>;

/// Of the addresses of files.
type Fingerprint = u64;

/// All files of one day, by their tables.
type FilesOfDay = HashMap<TableName, Vec<PlannedFile>>;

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

impl Memory {
    fn is_sent(&self, file: &PlannedFile) -> bool {
        self.leaving.has(file) || self.indexing.has(file)
    }

    /// Until a table changes there.
    fn close(&mut self, day: Option<Day>, fingerprint: Fingerprint) {
        self.open_days.remove(&day);
        self.subjects.remove(&day);
        self.settled.insert(day, fingerprint);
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
        part: PartNumber,
        tasks: Arc<dyn Queue>,
        tidied: Arc<dyn Queue>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            tables,
            part,
            tasks,
            tidied,
            clock,
            memory: Mutex::default(),
        }
    }

    /// Looks only at the days that changed, because a table has far more files than anybody could look at each time.
    pub async fn plan(&self) -> Result<TidyPlan> {
        let mut memory = self.memory.lock().await;
        let now = self.clock.now().unix_ms();
        let now =
            now.map_err(|error| InterfaceError::new(ErrorKind::Permanent, error.to_string()))?;
        memory.leaving.give_up_old(now);
        memory.indexing.give_up_old(now);
        for table in definitions::tables_in(self.part) {
            let seen = memory.seen.entry(table.table).or_default();
            let changed = self.tables.changed_days(table, seen).await?;
            memory.open_days.extend(changed);
        }
        let mut plan = TidyPlan::default();
        for day in memory.open_days.clone() {
            plan += self.plan_day(&mut memory, day, now).await?;
        }
        Ok(plan)
    }

    /// The order saves work: nobody merges a file of the index that goes away, or indexes a file of events that is merged.
    async fn plan_day(&self, memory: &mut Memory, day: Option<Day>, now: i64) -> Result<TidyPlan> {
        let files = self.files_of(day).await?;
        let fingerprint = fingerprint(&files);
        if memory.settled.get(&day) == Some(&fingerprint) {
            memory.close(day, fingerprint);
            return Ok(TidyPlan::default());
        }
        let (events, index) = (&files[&TableName::Events], &files[&TableName::ValueIndex]);
        let subjects = memory.subjects.entry(day).or_default();
        self.learn_subjects(subjects, index).await?;

        let outdated = self.outdated_index_files(memory, day, events, index)?;
        let mut is_settled = outdated.is_empty();
        let dropped = send(&*self.tidied, outdated).await?;
        let dropped = memory.leaving.add(dropped, now);
        let mut merged = 0;
        for (table, files) in &files {
            let free = files.iter().filter(|file| !memory.leaving.has(file));
            let merges = self
                .tables
                .choose_merges(*table, free.cloned().collect())
                .await?;
            is_settled &= merges.is_empty();
            let tasks = self.tasks_for(TidyKind::Merge, *table, merges)?;
            merged += memory.leaving.add(send(&*self.tasks, tasks).await?, now);
        }
        let missing = not_indexed(memory, day, events);
        is_settled &= missing.is_empty();
        let tasks = self.tasks_for(TidyKind::IndexValues, TableName::Events, missing)?;
        let indexed = memory.indexing.add(send(&*self.tasks, tasks).await?, now);

        // What was sent can get lost.
        if is_settled && !files.values().flatten().any(|file| memory.is_sent(file)) {
            memory.close(day, fingerprint);
        }
        Ok(TidyPlan {
            merged,
            indexed,
            dropped,
        })
    }

    async fn files_of(&self, day: Option<Day>) -> Result<FilesOfDay> {
        let days = Days::only(day);
        let files = definitions::tables_in(self.part).map(async |table| {
            let mut files = self.tables.files_of_part(table, &days).await?;
            files.retain(|file| file.day == day);
            Ok::<_, InterfaceError>((table.table, files))
        });
        Ok(try_join_all(files).await?.into_iter().collect())
    }

    async fn learn_subjects(&self, known: &mut Subjects, index: &[PlannedFile]) -> Result<()> {
        let present: HashSet<&str> = index.iter().map(|it| it.address.as_str()).collect();
        known.retain(|address, _| present.contains(address.as_str()));
        let unknown = index.iter().filter(|it| !known.contains_key(&it.address));
        let unknown: Vec<_> = unknown.collect();
        let files = self.tables.table_files();
        for some in unknown.chunks(READ_AT_ONCE) {
            let subjects = some.iter().map(|file| value_index::subjects(files, file));
            let subjects = try_join_all(subjects).await?;
            let addresses = some.iter().map(|file| file.address.clone());
            known.extend(addresses.zip(subjects));
        }
        Ok(())
    }

    /// What they say about the other files is lost too, so the next plan has those again.
    fn outdated_index_files(
        &self,
        memory: &Memory,
        day: Option<Day>,
        events: &[PlannedFile],
        index: &[PlannedFile],
    ) -> Result<Vec<Planned<TidiedFiles>>> {
        let present: HashSet<&str> = events.iter().map(path_for_duckdb).collect();
        let is_outdated = |file: &PlannedFile| {
            let subjects = &memory.subjects[&day][&file.address];
            let found = subjects.iter().filter(|it| present.contains(it.as_str()));
            2 * found.count() < subjects.len()
        };
        let outdated = index.iter();
        let outdated = outdated.filter(|file| !memory.leaving.has(file) && is_outdated(file));
        let dropped = outdated.map(|file| {
            Ok(Planned {
                message: TidiedFiles {
                    schema_version: version_1(),
                    table: TableName::ValueIndex,
                    table_part: self.part,
                    replaced: vec![file.finished(self.tables.table_files())?],
                    added: Vec::new(),
                },
                files: vec![file.clone()],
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
            let finished = files
                .iter()
                .map(|file| file.finished(self.tables.table_files()));
            Ok(Planned {
                message: TidyTask {
                    schema_version: version_1(),
                    kind,
                    table,
                    table_part: self.part,
                    files: finished.collect::<Result<_>>()?,
                },
                files,
            })
        });
        tasks.collect()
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

/// In groups that are each work for one task.
fn not_indexed(memory: &Memory, day: Option<Day>, events: &[PlannedFile]) -> Vec<Vec<PlannedFile>> {
    let indexed = memory.subjects[&day].values().flatten();
    let indexed: HashSet<&str> = indexed.map(String::as_str).collect();
    let missing = events
        .iter()
        .filter(|file| !memory.is_sent(file) && !indexed.contains(path_for_duckdb(file)));
    let mut groups: Vec<Vec<PlannedFile>> = Vec::new();
    let mut bytes = 0;
    for file in missing {
        let last = groups.last_mut();
        let last = last.filter(|group| {
            group.len() < MOST_INDEXED_FILES && bytes + file.bytes <= MOST_INDEXED_BYTES
        });
        match last {
            Some(group) => {
                bytes += file.bytes;
                group.push(file.clone());
            }
            None => {
                bytes = file.bytes;
                groups.push(vec![file.clone()]);
            }
        }
    }
    groups
}

fn fingerprint(files: &FilesOfDay) -> Fingerprint {
    let files = files.values().flatten();
    let addresses: BTreeSet<&str> = files.map(|file| file.address.as_str()).collect();
    let mut hasher = DefaultHasher::new();
    addresses.hash(&mut hasher);
    hasher.finish()
}
