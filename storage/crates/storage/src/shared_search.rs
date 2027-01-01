//! A search for a value in so many files that one process would take too long for it. Searchers copy the events that have the value into
//! a few files, and the query then reads only those.
//!
//! A query keeps only events with one of its values before it does anything else. So it finds the same in the copies.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use iceberg_tables::TableFiles;
use siem_contracts::interfaces::{Clock, Queue};
use siem_contracts::{
    BlobPath, Entity, ErrorKind, FinishedFile, Id, InterfaceError, Result, SearchTask, Timestamp,
};
use tokio::time::sleep;
use uuid::Uuid;

use crate::version_1;

/// Starting the searchers takes about a minute of it, if none run.
pub const SHARED_SEARCH_TIME_LIMIT: Duration = Duration::from_secs(10 * 60);
/// One process could read about so much within its time limit.
pub const LARGE_SEARCH_BYTES: u64 = 4_000_000_000;
pub const SEARCH_TASK_BYTES: u64 = 500_000_000;

const MOST_TASKS: u64 = 1_000;
/// A message must have room for their names.
const MOST_FILES_OF_TASK: usize = 500;
const LOOK_EVERY: Duration = Duration::from_millis(500);
const PATHS_PER_PAGE: usize = 1_000;

/// Hands out the work of large searches.
#[derive(Clone)]
pub struct SharedSearches {
    /// Receives each [`SearchTask`]. Read by the [`Searcher`](crate::Searcher).
    pub tasks: Arc<dyn Queue>,
    pub clock: Arc<dyn Clock>,
    /// Smaller searches are not shared.
    pub least_bytes: u64,
    /// A task is this large, or larger if there would be too many.
    pub task_bytes: u64,
}

/// The work of one search, which was handed out.
#[derive(Clone, Debug)]
pub struct StartedSearch {
    id: Id,
    tasks: usize,
}

impl SharedSearches {
    pub(crate) fn is_worth_it(&self, files: &[FinishedFile]) -> bool {
        bytes_of(files) >= self.least_bytes
    }

    /// Hands out all of the work. The files have events, and those with one of the values are wanted.
    pub async fn start(&self, files: &[FinishedFile], having: &[Entity]) -> Result<StartedSearch> {
        let id = Id::try_from(Uuid::new_v4().to_string()).expect("hex digits and hyphens");
        let until = self.end();
        let tasks = split(files, self.task_bytes).into_iter().zip(0..);
        let tasks = tasks.map(|(files, number)| SearchTask {
            schema_version: version_1(),
            search: id.clone(),
            number,
            until: until.clone(),
            having: having.to_vec(),
            files: files.to_vec(),
        });
        let bodies = tasks.map(|task| serde_json::to_string(&task));
        let bodies: Vec<String> = bodies
            .map(|body| body.expect("a message is valid JSON"))
            .collect();
        match self.tasks.send_batch(&bodies).await?.len() {
            0 => Ok(StartedSearch {
                id,
                tasks: bodies.len(),
            }),
            failed => Err(unavailable(format!("{failed} tasks could not be sent"))),
        }
    }

    fn end(&self) -> Timestamp {
        let limit = i64::try_from(SHARED_SEARCH_TIME_LIMIT.as_millis()).expect("it is short");
        let end = self.clock.now().unix_ms().map(|now| now + limit);
        let end = end.and_then(Timestamp::from_unix_ms);
        end.expect("a clock shows a time of this era")
    }
}

impl StartedSearch {
    /// Files with copies of all wanted events.
    pub(crate) async fn wait(&self, files: &TableFiles) -> Result<Vec<BlobPath>> {
        let wait = async {
            loop {
                match self.copies(files).await {
                    Ok(Some(copies)) => return Ok(copies),
                    Ok(None) => {}
                    Err(error) if error.kind == ErrorKind::Permanent => return Err(error),
                    Err(error) => tracing::warn!(%error, "a look at a search failed"),
                }
                sleep(LOOK_EVERY).await;
            }
        };
        let waited = tokio::time::timeout(SHARED_SEARCH_TIME_LIMIT, wait).await;
        waited.unwrap_or_else(|_| Err(unavailable("the searchers took too long".to_owned())))
    }

    /// None as long as some of the work is not done.
    pub async fn copies(&self, files: &TableFiles) -> Result<Option<Vec<BlobPath>>> {
        let found = look(files, &self.id).await?;
        let is_done = found.done.len() == self.tasks;
        Ok(is_done.then(|| found.copies.into_iter().collect()))
    }
}

/// Each file is in exactly one of the groups.
fn split(files: &[FinishedFile], usual_bytes: u64) -> Vec<&[FinishedFile]> {
    let task_bytes = usual_bytes.max(bytes_of(files).div_ceil(MOST_TASKS));
    let mut groups = Vec::new();
    let mut rest = files;
    while !rest.is_empty() {
        let mut bytes = 0;
        let fitting = rest.iter().take(MOST_FILES_OF_TASK).take_while(|file| {
            bytes += file.bytes;
            bytes <= task_bytes
        });
        let (group, others) = rest.split_at(fitting.count().max(1));
        groups.push(group);
        rest = others;
    }
    groups
}

fn bytes_of(files: &[FinishedFile]) -> u64 {
    files.iter().map(|file| file.bytes).sum()
}

/// What the searchers have written so far. A task can have any number of files with copies, and gets its mark after them.
#[derive(Default)]
struct Found {
    copies: BTreeSet<BlobPath>,
    done: BTreeSet<BlobPath>,
}

async fn look(files: &TableFiles, search: &Id) -> Result<Found> {
    let folder = folder_of(search);
    let mut found = Found::default();
    let mut page = None;
    loop {
        let listed = files.blobs.list(&folder, page.as_deref(), PATHS_PER_PAGE);
        let listed = listed.await?;
        for path in listed.paths {
            let is_done = path.as_str().ends_with(DONE);
            let kind = if is_done {
                &mut found.done
            } else {
                &mut found.copies
            };
            kind.insert(path);
        }
        match listed.next_page {
            Some(next) => page = Some(next),
            None => return Ok(found),
        }
    }
}

const DONE: &str = ".done";

/// Somebody else deletes everything in `tmp` after a day.
fn folder_of(search: &Id) -> String {
    format!("tmp/searches/{}/", search.as_str())
}

/// If a task is done twice, both write the same files with the same names.
pub(crate) fn path_of_copies(task: &SearchTask, number: usize) -> BlobPath {
    path(format!(
        "{}{}-{number}.parquet",
        folder_of(&task.search),
        task.number
    ))
}

pub(crate) fn path_when_done(task: &SearchTask) -> BlobPath {
    path(format!("{}{}{DONE}", folder_of(&task.search), task.number))
}

fn path(path: String) -> BlobPath {
    BlobPath::try_from(path).expect("an ID and numbers are safe in a path")
}

fn unavailable(message: String) -> InterfaceError {
    InterfaceError::new(ErrorKind::Retryable, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files(sizes: &[u64]) -> Vec<FinishedFile> {
        let files = sizes.iter().zip(0..).map(|(bytes, number)| FinishedFile {
            path: format!("tables/{number}").try_into().unwrap(),
            bytes: *bytes,
            day: None,
        });
        files.collect()
    }

    #[test]
    fn every_file_is_in_exactly_one_task() {
        let many = vec![1; 1_200];
        let huge = vec![64_000_000; 1_000_000];
        for (sizes, tasks) in [
            (&[][..], 0),
            (&[1, 2, 3], 1),
            // One that is too large for a task gets one for itself.
            (&[1, 900_000_000, 1, 1], 3),
            (&[300_000_000, 200_000_000, 1], 2),
            (&many, 3),
            (&huge, 2_000),
        ] {
            let files = files(sizes);
            let groups = split(&files, SEARCH_TASK_BYTES);
            assert_eq!(groups.len(), tasks);
            assert_eq!(groups.concat(), files);
            assert!(groups.iter().all(|group| group.len() <= MOST_FILES_OF_TASK));
        }
    }
}
