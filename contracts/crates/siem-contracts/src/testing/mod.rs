//! In-memory fakes of every interface, and the scenario runner that checks them.
//!
//! The runner takes any implementation, so the cloud adapters pass the same scenarios.

mod budget;
mod chaos;
mod decisions;
mod disorder;
mod editor;
mod faults;
mod faulty;
mod memory;
mod model;
mod old_logs;
mod query;
mod queue;
mod raw_files;
pub mod suite;
mod webhooks;

pub use budget::FakeBudget;
pub use chaos::{Aim, Chaos, Coverage, Trouble};
pub use decisions::{
    FakeDecisionProgram, UnverifiedCommitTrace, UnverifiedInboxCleanup, UnverifiedIngestTrace,
    UnverifiedRetention,
};
pub use disorder::{DuplicatingQueue, Order};
pub use editor::test_editor;
pub use faults::{FaultTiming, Faults};
pub use faulty::Faulty;
pub use memory::{ManualClock, MemoryBlobStore, MemoryKv, MemorySecrets};
pub use model::FakeModelGateway;
pub use old_logs::accept_old_logs;
pub use query::FakeQueryEngine;
pub use queue::MemoryQueue;
pub use raw_files::{pack, unpack};
pub use webhooks::{MemoryWebhooks, Posted};
