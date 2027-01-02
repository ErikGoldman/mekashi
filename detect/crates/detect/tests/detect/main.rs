//! What the crate does, with everything outside in memory.

mod inventory;
mod lateness;
mod queries;
mod rule_tests;
mod rules;
mod sigma;
mod signals;
mod silence;
mod slow_attacks;
mod starter_rules;
mod volumes;

use std::sync::Mutex;

use async_trait::async_trait;
use serde::de::DeserializeOwned;
use siem_contracts::interfaces::{Disposition, Handler, Message};
use siem_contracts::testing::MemoryQueue;

/// Takes everything out of a queue.
async fn sent<T: DeserializeOwned>(queue: &MemoryQueue) -> Vec<T> {
    let heard = Heard::default();
    while queue.waiting() > 0 {
        queue.deliver(&heard, 100).await.unwrap();
    }
    let bodies = heard.0.into_inner().unwrap();
    bodies
        .iter()
        .map(|body| serde_json::from_str(body).unwrap())
        .collect()
}

#[derive(Default)]
struct Heard(Mutex<Vec<String>>);

#[async_trait]
impl Handler for Heard {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let bodies = messages.iter().map(|message| message.body.clone());
        self.0.lock().unwrap().extend(bodies);
        Disposition {
            succeeded: messages
                .iter()
                .map(|message| message.message_id.clone())
                .collect(),
            ..Disposition::default()
        }
    }
}
