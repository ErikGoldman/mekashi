//! The portable interfaces on one machine: blobs are files, and everything else is in one SQLite
//! database, except the list of the Iceberg tables. Every write survives a killed process.

mod blobs;
mod catalog;
mod database;
mod kv;
mod queue;
mod secrets;

pub use blobs::LocalBlobStore;
pub use catalog::tables_in;
pub use database::LocalDatabase;
pub use kv::LocalKv;
pub use queue::{LocalQueue, MessageState, QueueCounts, QueueSettings, StoredMessage};
pub use secrets::LocalSecrets;

use siem_contracts::{ErrorKind, InterfaceError, Result};

/// Runs disk work on a thread that may wait.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|error| {
            Err(InterfaceError::new(
                ErrorKind::Retryable,
                format!("the disk work stopped: {error}"),
            ))
        })
}

fn require_positive_limit(limit: usize) -> Result<()> {
    if limit == 0 {
        let message = "limit must be at least 1";
        return Err(InterfaceError::new(ErrorKind::Permanent, message));
    }
    Ok(())
}
