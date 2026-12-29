use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use siem_contracts::{BlobPath, Id, Result, SnapshotId, TableName};

/// The Iceberg tables. After a `retryable` error a commit may or may not have happened, and
/// [`Tables::commits_after`] tells.
#[async_trait]
pub trait Tables: Send + Sync {
    /// What was committed since a snapshot, or since the beginning.
    async fn commits_after(
        &self,
        table: TableName,
        snapshot_id: Option<&SnapshotId>,
    ) -> Result<PastCommits>;

    /// Makes everything in the commit visible at once. Returns `conflict`, and changes nothing, if
    /// the table is not at the commit's base any more.
    async fn commit(&self, commit: &Commit) -> Result<SnapshotId>;
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Commit {
    pub table: TableName,
    /// The snapshot that the decision to commit is based on. `None` is a table without snapshots.
    pub base: Option<SnapshotId>,
    pub files: Vec<CommittedFile>,
    /// Rows that are in no staged file.
    pub rows: Vec<Value>,
    /// Their rows go away in the same step.
    pub replaced_raw_objects: Vec<Id>,
    /// Kept with the snapshot, so that a later reader knows what it contains.
    pub items: Vec<Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CommittedFile {
    pub path: BlobPath,
    /// A file with another number of rows is an error.
    pub row_count: u64,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct PastCommits {
    pub head: Option<SnapshotId>,
    /// Oldest first.
    pub commits: Vec<PastCommit>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct PastCommit {
    pub snapshot_id: SnapshotId,
    pub items: Vec<Value>,
}
