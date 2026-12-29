//! Commits staged files to the Iceberg tables, and runs queries on them.
//!
//! Python writes and reads the tables, because its Iceberg library can do more than the one for
//! Rust. This crate starts it. The proved program `core/committer` decides what it commits. `storage/WORKER.md` has the messages.

mod append_committer;
mod commit_log;
mod committer;
mod event_committer;
mod failure_committer;
mod parser_output;
mod query_engine;
mod tables;
#[cfg(feature = "testing")]
pub mod testing;
mod worker;

pub use append_committer::{Append, AppendCommitter};
pub use event_committer::EventCommitter;
pub use failure_committer::FailureCommitter;
pub use query_engine::DuckDbEngine;
pub use tables::{Commit, CommittedFile, PastCommit, PastCommits, Tables};
pub use worker::{IndexUpdate, MergeReport, StorageWorker, TableSize, WorkerSettings};
