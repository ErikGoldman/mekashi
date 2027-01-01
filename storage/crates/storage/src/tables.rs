use std::collections::BTreeSet;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use siem_contracts::table_parts::TablePart;
use siem_contracts::{BlobPath, FinishedFile, Id, Result, SnapshotId, TidiedFiles, Timestamp};

/// The Iceberg tables, each part as one of its own. After a `retryable` error a commit may or may not have happened, and
/// [`Tables::listed_commits`] tells.
#[async_trait]
pub trait Tables: Send + Sync {
    /// The newest commits. A table lists each until a later one forgets it.
    async fn listed_commits(&self, table: TablePart) -> Result<ListedCommits>;

    /// Makes everything in the commit visible at once. Returns `conflict`, and changes nothing, if
    /// the table is not at the commit's base any more.
    async fn commit(&self, commit: &Commit) -> Result<SnapshotId>;

    /// Puts new files in the place of old ones, all of them in one commit. Leaves out those whose old files are not all in
    /// the table any more, and those that it has already.
    async fn swap_files(&self, table: TablePart, files: &[TidiedFiles]) -> Result<()>;

    /// Those of these files that are in no snapshot that the table lists.
    async fn files_outside(&self, table: TablePart, files: Vec<BlobPath>) -> Result<Vec<BlobPath>>;
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Commit {
    pub table: TablePart,
    /// The snapshot that the decision to commit is based on. `None` is a table without snapshots.
    pub base: Option<SnapshotId>,
    pub files: Vec<CommittedFiles>,
    /// Rows that are in no finished file.
    pub rows: Vec<Value>,
    /// They go away in the same step.
    pub replaced: Vec<StoredRows>,
    /// Kept with the snapshot, so that a later reader knows what it contains.
    pub items: Vec<Value>,
    /// The table does not list the commit with this snapshot any more, nor those before it. Whoever asks for this has noted
    /// their items elsewhere.
    pub forgotten: Option<SnapshotId>,
}

/// The rows of a raw object that are in a table.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct StoredRows {
    pub raw_object_id: Id,
    /// The beginnings of the days on which they are. Nobody looks for them on other days. None stands for rows without a day.
    pub days: BTreeSet<Option<Timestamp>>,
}

/// Those that belong together.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CommittedFiles {
    pub files: Vec<FinishedFile>,
    /// Of all of them. Another number is an error.
    pub row_count: u64,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct ListedCommits {
    pub head: Option<SnapshotId>,
    /// Oldest first.
    pub commits: Vec<PastCommit>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct PastCommit {
    pub snapshot_id: SnapshotId,
    pub items: Vec<Value>,
}
