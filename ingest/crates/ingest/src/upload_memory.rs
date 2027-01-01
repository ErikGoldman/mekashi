use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::endpoint::Rejection;

/// A body can take five times its size for a moment, while it grows and is compressed. So this fits into 1 GB, which
/// `deploy/aws/services.tf` gives to `receive`.
const DEFAULT_BYTES: usize = 160 * 1024 * 1024;

/// The memory for bodies that arrive at the same time. Without a limit, a few hundred large ones would end the process, and
/// with it every request that was nearly done. Who finds no room is asked to come again, and reaches another copy.
#[derive(Clone)]
pub struct UploadMemory {
    /// One permit for each byte.
    free: Arc<Semaphore>,
}

/// What one request holds. All of it is free again when this is dropped.
pub(crate) struct Reserved {
    memory: UploadMemory,
    bytes: Option<OwnedSemaphorePermit>,
}

impl Default for UploadMemory {
    fn default() -> Self {
        Self::new(DEFAULT_BYTES)
    }
}

impl UploadMemory {
    pub fn new(bytes: usize) -> Self {
        Self {
            free: Arc::new(Semaphore::new(bytes)),
        }
    }

    pub(crate) fn reserve_nothing(&self) -> Reserved {
        Reserved {
            memory: self.clone(),
            bytes: None,
        }
    }
}

impl Reserved {
    /// Never waits, because two requests that wait for each other's memory would wait forever.
    pub fn grow(&mut self, bytes: usize) -> Result<(), Rejection> {
        let bytes = u32::try_from(bytes).map_err(|_| Rejection::BodyTooLarge)?;
        let free = self.memory.free.clone();
        let more = free.try_acquire_many_owned(bytes);
        let more = more.map_err(|_| Rejection::Busy)?;
        match &mut self.bytes {
            Some(held) => held.merge(more),
            None => self.bytes = Some(more),
        }
        Ok(())
    }
}
