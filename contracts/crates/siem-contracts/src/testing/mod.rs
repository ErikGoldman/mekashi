//! In-memory fakes of every interface, and the scenario runner that checks them.
//!
//! The runner takes any implementation, so the cloud adapters pass the same scenarios.

mod budget;
mod chaos;
mod decisions;
mod faults;
mod faulty;
mod memory;
mod model;
mod query;
mod queue;
pub mod suite;

pub use budget::FakeBudget;
pub use chaos::{Chaos, Coverage, Trouble};
pub use decisions::{
    FakeDecisionProgram, UnverifiedAccounting, UnverifiedCommitPlanner, UnverifiedCommitTrace,
    UnverifiedDisposition, UnverifiedFraming, UnverifiedInboxCleanup, UnverifiedIngestTrace,
    UnverifiedRetention, UnverifiedSplit,
};
pub use faults::{FaultTiming, Faults};
pub use faulty::Faulty;
pub use memory::{ManualClock, MemoryBlobStore, MemoryKv, MemorySecrets};
pub use model::FakeModelGateway;
pub use query::FakeQueryEngine;
pub use queue::MemoryQueue;
