//! Commits finished files to the Iceberg tables, and runs queries on them.
//!
//! The proved program `core/committer` decides what it commits. The crate `iceberg-tables` reads and writes the tables.
//! A Python program runs the queries with DuckDB, and `storage/WORKER.md` has the messages to it.

mod append_committer;
mod commit_log;
mod committer;
mod definitions;
mod event_committer;
mod failure_committer;
mod iceberg;
mod notes;
mod parser_output;
mod query_engine;
mod row_writer;
mod table_turns;
mod tables;
#[cfg(feature = "testing")]
pub mod testing;
mod tidy_committer;
mod tidy_planner;
mod tidy_worker;
mod worker;

pub use append_committer::{Append, AppendCommitter};
pub use commit_log::Stores;
pub use definitions::definition;
pub use event_committer::EventCommitter;
pub use failure_committer::FailureCommitter;
pub use iceberg::{IcebergTables, TableSize};
pub use query_engine::DuckDbEngine;
pub use row_writer::RowWriter;
pub use table_turns::TableTurns;
pub use tables::{Commit, CommittedFiles, ListedCommits, PastCommit, Tables};
pub use tidy_committer::TidyCommitter;
pub use tidy_planner::{TidyPlan, TidyPlanner};
pub use tidy_worker::TidyWorker;
pub use worker::{StoragePlace, WorkerSettings};

/// Of every message that Storage sends.
fn version_1() -> siem_contracts::SchemaVersion {
    siem_contracts::SchemaVersion::try_from(1).expect("version 1 exists")
}
