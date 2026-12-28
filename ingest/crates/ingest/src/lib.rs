//! Receives logs and stores them as raw objects.
//!
//! [`Endpoint`] acknowledges a request once its body is in the queue or in blob storage. [`Batcher`]
//! then moves queued bodies into raw objects and announces each one to Parsers.

mod batcher;
mod endpoint;
mod http;

pub use batcher::Batcher;
pub use endpoint::{Endpoint, MAX_BODY_BYTES, Rejection, Submission};
pub use http::router;
