//! Receives logs, stores them as raw objects, and deletes them when nobody needs them any more.
//!
//! [`Endpoint`] acknowledges a request once its body is in the queue or in blob storage. [`Batcher`]
//! then moves queued bodies into raw objects and announces each one to Parsers. [`RawSweeper`] and
//! [`InboxSweeper`] run on a schedule and delete what has served its purpose.

mod batch_services;
mod batcher;
mod content_encoding;
mod endpoint;
mod http;
mod inbox;
mod own_log_sender;
mod part_choice;
mod raw_sweeper;
mod upload_memory;

pub use batcher::Batcher;
pub use endpoint::{Endpoint, MAX_BODY_BYTES, Rejection, Submission};
pub use http::{IS_RUNNING, router};
pub use inbox::{InboxSweeper, KEEP_INBOX_DAYS, load as load_inbox_body};
pub use own_log_sender::OwnLogSender;
pub use part_choice::PartChoice;
pub use raw_sweeper::RawSweeper;
pub use upload_memory::UploadMemory;

/// How many objects a sweeper deleted, and how many it could not check or delete. It tries those
/// again on its next run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SweepReport {
    pub deleted: u64,
    pub failed: u64,
}

/// What a change of the time to live would delete.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SweepPreview {
    pub files: u64,
    pub records: u64,
}

const DAY_MS: i64 = 24 * 60 * 60 * 1000;
/// Longer than any supported queue keeps a message. The longest is Pub/Sub, with 31 days.
const LONGER_THAN_ANY_MESSAGE_DAYS: u32 = 35;
