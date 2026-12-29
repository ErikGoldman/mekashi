use std::collections::{HashSet, VecDeque};
use std::sync::Mutex;

use async_trait::async_trait;

use super::Faults;
use crate::interfaces::{Disposition, Handler, MAX_MESSAGE_BYTES, Message, Queue, SendFailure};
use crate::{ErrorKind, InterfaceError, Result};

/// A queue that delivers only when asked, so tests control order and timing.
#[derive(Default)]
pub struct MemoryQueue {
    pub faults: Faults,
    state: Mutex<QueueState>,
}

#[derive(Default)]
struct QueueState {
    waiting: VecDeque<Message>,
    dead_letters: Vec<Message>,
    sent: u64,
    duplicate_next: bool,
    reverse_next: bool,
}

impl MemoryQueue {
    /// Makes the queue hold two copies of the next message sent. They arrive in separate batches.
    pub fn duplicate_next(&self) {
        self.state.lock().unwrap().duplicate_next = true;
    }

    /// Makes the next batch arrive in reverse order.
    pub fn reverse_next(&self) {
        self.state.lock().unwrap().reverse_next = true;
    }

    /// Puts the waiting messages in another order.
    pub fn shuffle(&self, random: &mut fastrand::Rng) {
        let mut state = self.state.lock().unwrap();
        random.shuffle(state.waiting.make_contiguous());
    }

    /// Makes one of the waiting messages arrive again.
    pub fn duplicate_one(&self, random: &mut fastrand::Rng) {
        let mut state = self.state.lock().unwrap();
        if let Some(message) = random.choice(state.waiting.iter()).cloned() {
            state.waiting.push_back(message);
        }
    }

    pub fn waiting(&self) -> usize {
        self.state.lock().unwrap().waiting.len()
    }

    /// The bodies of the waiting messages, which stay where they are.
    pub fn waiting_bodies(&self) -> Vec<String> {
        let state = self.state.lock().unwrap();
        state.waiting.iter().map(|it| it.body.clone()).collect()
    }

    pub fn dead_letters(&self) -> Vec<Message> {
        self.state.lock().unwrap().dead_letters.clone()
    }

    /// What a person does once the trouble is over. The messages are new ones to the queue.
    pub fn resend_dead_letters(&self) {
        let mut state = self.state.lock().unwrap();
        for message in std::mem::take(&mut state.dead_letters) {
            state.waiting.push_back(Message {
                attempt: 1,
                ..message
            });
        }
    }

    /// Delivers one batch and applies the handler's disposition.
    ///
    /// Returns `permanent` if the disposition does not list every message exactly once. The whole
    /// batch is then retried, so a faulty handler loses nothing. It is also retried if the caller
    /// drops the delivery before it ends, like a process that stops.
    pub async fn deliver(&self, handler: &dyn Handler, max_batch: usize) -> Result<()> {
        let batch = self.state.lock().unwrap().take_batch(max_batch);
        if batch.is_empty() {
            return Ok(());
        }
        let mut lease = Lease { queue: self, batch };
        let disposition = handler.handle(&lease.batch).await;
        let batch = std::mem::take(&mut lease.batch);
        self.state.lock().unwrap().apply(batch, &disposition)
    }
}

struct Lease<'a> {
    queue: &'a MemoryQueue,
    /// Empty once the handler has finished.
    batch: Vec<Message>,
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        let batch = std::mem::take(&mut self.batch);
        self.queue.state.lock().unwrap().retry(batch);
    }
}

impl QueueState {
    fn retry(&mut self, messages: impl IntoIterator<Item = Message>) {
        self.waiting
            .extend(messages.into_iter().map(|message| Message {
                attempt: message.attempt + 1,
                ..message
            }));
    }

    fn send(&mut self, body: &str) -> Result<()> {
        if body.len() >= MAX_MESSAGE_BYTES {
            return Err(InterfaceError::new(
                ErrorKind::Permanent,
                "message is too large",
            ));
        }
        self.sent += 1;
        let message = Message {
            message_id: format!("message-{}", self.sent),
            body: body.to_owned(),
            attempt: 1,
        };
        if std::mem::take(&mut self.duplicate_next) {
            self.waiting.push_back(message.clone());
        }
        self.waiting.push_back(message);
        Ok(())
    }

    fn take_batch(&mut self, max_batch: usize) -> Vec<Message> {
        let mut batch = Vec::new();
        let mut left_waiting = VecDeque::new();
        let mut batch_ids = HashSet::new();
        for message in self.waiting.drain(..) {
            if batch.len() < max_batch && batch_ids.insert(message.message_id.clone()) {
                batch.push(message);
            } else {
                left_waiting.push_back(message);
            }
        }
        self.waiting = left_waiting;
        if std::mem::take(&mut self.reverse_next) {
            batch.reverse();
        }
        batch
    }

    fn apply(&mut self, batch: Vec<Message>, disposition: &Disposition) -> Result<()> {
        let complete = disposition.lists_each_once(&batch);
        for message in batch {
            let id = &message.message_id;
            if !complete || disposition.retry.contains(id) {
                self.retry([message]);
            } else if disposition.dead_letter.contains(id) {
                self.dead_letters.push(message);
            }
        }
        if complete {
            Ok(())
        } else {
            Err(InterfaceError::new(
                ErrorKind::Permanent,
                "disposition must list every message exactly once",
            ))
        }
    }
}

#[async_trait]
impl Queue for MemoryQueue {
    async fn send(&self, body: &str) -> Result<()> {
        self.faults
            .around("queue.send", async {
                self.state.lock().unwrap().send(body)
            })
            .await
    }

    async fn send_batch(&self, bodies: &[String]) -> Result<Vec<SendFailure>> {
        self.faults
            .around("queue.send_batch", async {
                let mut state = self.state.lock().unwrap();
                Ok(bodies
                    .iter()
                    .enumerate()
                    .filter_map(|(index, body)| {
                        state
                            .send(body)
                            .err()
                            .map(|error| SendFailure { index, error })
                    })
                    .collect())
            })
            .await
    }
}
