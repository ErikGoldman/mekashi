//! What both sides of the pipe agree on: each message has its length before it.

use std::io;

pub const LENGTH_BYTES: usize = 4;

/// The process sends this once it has given up its rights.
pub const READY: &[u8] = b"parser sandbox 1";

/// Larger than the events of any body that Ingest accepts.
pub const MAX_REPLY_BYTES: usize = 512 << 20;

pub fn prefix(frame: &[u8]) -> [u8; LENGTH_BYTES] {
    let length = u32::try_from(frame.len()).expect("a frame is smaller than 4 GiB");
    length.to_le_bytes()
}

pub fn length_of(prefix: [u8; LENGTH_BYTES], limit: usize) -> io::Result<usize> {
    let length = u32::from_le_bytes(prefix) as usize;
    match length <= limit {
        true => Ok(length),
        false => Err(io::Error::other("a message is too long")),
    }
}
