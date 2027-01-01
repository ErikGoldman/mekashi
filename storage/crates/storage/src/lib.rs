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
mod file_lists;
mod iceberg;
mod leftover_sweeper;
mod notes;
mod parser_output;
mod query_engine;
mod replaced_files;
mod row_writer;
mod searcher;
mod shared_search;
mod table_turns;
mod tables;
#[cfg(feature = "testing")]
pub mod testing;
mod tidy_committer;
mod tidy_planner;
mod tidy_worker;
mod value_index;
mod worker;

pub use append_committer::{Append, AppendCommitter};
pub use commit_log::Stores;
pub use definitions::definition;
pub use event_committer::EventCommitter;
pub use failure_committer::FailureCommitter;
pub use iceberg::{IcebergTables, TableSize};
pub use leftover_sweeper::{KEEP_LEFTOVER_DAYS, LeftoverReport, LeftoverSweeper};
pub use query_engine::DuckDbEngine;
pub use replaced_files::{KEEP_REPLACED_DAYS, ReplacedFileSweeper, ReplacedFiles, ReplacedReport};
pub use row_writer::RowWriter;
pub use searcher::Searcher;
pub use shared_search::{
    LARGE_SEARCH_BYTES, SEARCH_TASK_BYTES, SHARED_SEARCH_TIME_LIMIT, SharedSearches, StartedSearch,
};
pub use table_turns::TableTurns;
pub use tables::{Commit, CommittedFiles, ListedCommits, PastCommit, StoredRows, Tables};
pub use tidy_committer::TidyCommitter;
pub use tidy_planner::{TidyPlan, TidyPlanner};
pub use tidy_worker::TidyWorker;
pub use worker::{StoragePlace, WorkerSettings};

/// Of every message that Storage sends.
fn version_1() -> siem_contracts::SchemaVersion {
    siem_contracts::SchemaVersion::try_from(1).expect("version 1 exists")
}
