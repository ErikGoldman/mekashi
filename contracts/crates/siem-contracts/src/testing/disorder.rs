use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;

use crate::Result;
use crate::interfaces::{Disposition, Handler, Message, Queue, SendFailure};

/// Makes a real queue send a message twice or deliver a batch in another order, whenever a scenario asks for it.
pub struct DuplicatingQueue<Q> {
    pub queue: Q,
    duplicate_next: AtomicBool,
    has_duplicate: AtomicBool,
    reverse_next: AtomicBool,
}

impl<Q> DuplicatingQueue<Q> {
    pub fn new(queue: Q) -> Self {
        Self {
            queue,
            duplicate_next: AtomicBool::new(false),
            has_duplicate: AtomicBool::new(false),
            reverse_next: AtomicBool::new(false),
        }
    }

    pub fn duplicate_next(&self) {
        self.duplicate_next.store(true, Ordering::Relaxed);
    }

    pub fn reverse_next(&self) {
        self.reverse_next.store(true, Ordering::Relaxed);
    }

    /// How to deliver the next batch. The two copies of a message come one at a time.
    pub fn next_order<'a>(&self, handler: &'a dyn Handler, max_batch: usize) -> Order<'a> {
        Order {
            handler,
            is_reversed: self.reverse_next.swap(false, Ordering::Relaxed),
            max_batch: match self.has_duplicate.load(Ordering::Relaxed) {
                true => 1,
                false => max_batch,
            },
        }
    }
}

#[async_trait]
impl<Q: Queue> Queue for DuplicatingQueue<Q> {
    async fn send(&self, body: &str) -> Result<()> {
        if self.duplicate_next.swap(false, Ordering::Relaxed) {
            self.has_duplicate.store(true, Ordering::Relaxed);
            self.queue.send(body).await?;
        }
        self.queue.send(body).await
    }

    async fn send_batch(&self, bodies: &[String]) -> Result<Vec<SendFailure>> {
        self.queue.send_batch(bodies).await
    }
}

/// Stands between the queue and the handler.
pub struct Order<'a> {
    pub max_batch: usize,
    handler: &'a dyn Handler,
    is_reversed: bool,
}

#[async_trait]
impl Handler for Order<'_> {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let mut messages = messages.to_vec();
        if self.is_reversed {
            messages.reverse();
        }
        self.handler.handle(&messages).await
    }
}
