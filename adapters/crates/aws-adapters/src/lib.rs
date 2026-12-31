//! The portable interfaces on AWS: S3, SQS, DynamoDB, Secrets Manager, Glue and ECS.
//!
//! No adapter repeats a write by itself, although the SDK would by default. If the first try had arrived, the
//! second one would return `conflict` or send a message twice, and the caller could not know why.

mod blobs;
mod catalog;
mod errors;
mod fleet;
mod kv;
mod queue;
mod secrets;
#[cfg(feature = "testing")]
pub mod testing;

pub use blobs::S3BlobStore;
pub use catalog::tables_in;
pub use fleet::EcsFleet;
pub use kv::DynamoKv;
pub use queue::{QueueSettings, SqsQueue};
pub use secrets::SecretsManager;

use siem_contracts::{ErrorKind, InterfaceError, Result};

fn permanent(message: impl Into<String>) -> InterfaceError {
    InterfaceError::new(ErrorKind::Permanent, message)
}

/// AWS returns fewer items than asked for if `limit` is above its own maximum.
fn page_size(limit: usize, maximum: i32) -> Result<i32> {
    if limit == 0 {
        return Err(permanent("limit must be at least 1"));
    }
    Ok(i32::try_from(limit).map_or(maximum, |limit| limit.min(maximum)))
}
