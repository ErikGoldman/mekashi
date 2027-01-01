use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use siem_contracts::{FinishedFile, Id, Result, SnapshotId, TableName, TidiedFiles};

/// The Iceberg tables. After a `retryable` error a commit may or may not have happened, and
/// [`Tables::listed_commits`] tells.
#[async_trait]
pub trait Tables: Send + Sync {
    /// The newest commits. A table lists each until a later one forgets it.
    async fn listed_commits(&self, table: TableName) -> Result<ListedCommits>;

    /// Makes everything in the commit visible at once. Returns `conflict`, and changes nothing, if
    /// the table is not at the commit's base any more.
    async fn commit(&self, commit: &Commit) -> Result<SnapshotId>;

    /// Puts new files in the place of old ones, all of them in one commit. Leaves out those whose old files are not all in
    /// the table any more, and those that it has already.
    async fn swap_files(&self, table: TableName, files: &[TidiedFiles]) -> Result<()>;
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Commit {
    pub table: TableName,
    /// The snapshot that the decision to commit is based on. `None` is a table without snapshots.
    pub base: Option<SnapshotId>,
    pub files: Vec<CommittedFiles>,
    /// Rows that are in no finished file.
    pub rows: Vec<Value>,
    /// Their rows go away in the same step.
    pub replaced_raw_objects: Vec<Id>,
    /// Kept with the snapshot, so that a later reader knows what it contains.
    pub items: Vec<Value>,
    /// The table does not list the commit with this snapshot any more, nor those before it. Whoever asks for this has noted
    /// their items elsewhere.
    pub forgotten: Option<SnapshotId>,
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
