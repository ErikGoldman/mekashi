use std::collections::{HashMap, HashSet, VecDeque};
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

    pub fn waiting(&self) -> usize {
        self.state.lock().unwrap().waiting.len()
    }

    pub fn dead_letters(&self) -> Vec<Message> {
        self.state.lock().unwrap().dead_letters.clone()
    }

    /// Delivers one batch and applies the handler's disposition.
    ///
    /// Returns `permanent` if the disposition does not list every message exactly once. The whole
    /// batch is then retried, so a faulty handler loses nothing.
    pub async fn deliver(&self, handler: &dyn Handler, max_batch: usize) -> Result<()> {
        let batch = self.state.lock().unwrap().take_batch(max_batch);
        if batch.is_empty() {
            return Ok(());
        }
        let disposition = handler.handle(&batch).await;
        self.state.lock().unwrap().apply(batch, &disposition)
    }
}

impl QueueState {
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
        let complete = lists_each_message_once(&batch, disposition);
        for mut message in batch {
            let id = &message.message_id;
            if !complete || disposition.retry.contains(id) {
                message.attempt += 1;
                self.waiting.push_back(message);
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

fn lists_each_message_once(batch: &[Message], disposition: &Disposition) -> bool {
    let mut listed: HashMap<&str, u32> = HashMap::new();
    for id in disposition
        .succeeded
        .iter()
        .chain(&disposition.retry)
        .chain(&disposition.dead_letter)
    {
        *listed.entry(id).or_default() += 1;
    }
    listed.len() == batch.len()
        && batch
            .iter()
            .all(|message| listed.get(message.message_id.as_str()) == Some(&1))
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
