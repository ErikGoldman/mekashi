//! An example of a stage built on the contracts. It checks that each raw object is intact.

use std::sync::Arc;

use async_trait::async_trait;
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{BlobStore, Disposition, Handler, Message};
use siem_contracts::{ErrorKind, RawObjectRef};

pub struct RawObjectChecker {
    pub blobs: Arc<dyn BlobStore>,
}

enum Outcome {
    Intact,
    TryAgain,
    Unusable,
}

impl RawObjectChecker {
    async fn check(&self, message: &Message) -> Outcome {
        let Ok(raw_object) = serde_json::from_str::<RawObjectRef>(&message.body) else {
            return Outcome::Unusable;
        };
        match self.blobs.get(&raw_object.path).await {
            Ok(data) if sha256(&data) == raw_object.sha256 => Outcome::Intact,
            Err(error) if error.kind == ErrorKind::Retryable => Outcome::TryAgain,
            _ => Outcome::Unusable,
        }
    }
}

#[async_trait]
impl Handler for RawObjectChecker {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let mut disposition = Disposition::default();
        for message in messages {
            let list = match self.check(message).await {
                Outcome::Intact => &mut disposition.succeeded,
                Outcome::TryAgain => &mut disposition.retry,
                Outcome::Unusable => &mut disposition.dead_letter,
            };
            list.push(message.message_id.clone());
        }
        disposition
    }
}
