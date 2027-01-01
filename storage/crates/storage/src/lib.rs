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
mod tables;
#[cfg(feature = "testing")]
pub mod testing;
mod worker;

pub use append_committer::{Append, AppendCommitter};
pub use commit_log::Stores;
pub use definitions::definition;
pub use event_committer::EventCommitter;
pub use failure_committer::FailureCommitter;
pub use iceberg::{IcebergTables, IndexUpdate, MergeReport, TableSize};
pub use query_engine::DuckDbEngine;
pub use row_writer::RowWriter;
pub use tables::{Commit, CommittedFiles, ListedCommits, PastCommit, Tables};
pub use worker::{StoragePlace, WorkerSettings};
