use async_trait::async_trait;
use siem_contracts::interfaces::{Disposition, Handler, Message};
use siem_contracts::{Verdict, unquoted};

use crate::CaseStatuses;

/// Applies what people decide about cases. Each message is a [`Verdict`].
pub struct VerdictRecorder(pub CaseStatuses);

#[async_trait]
impl Handler for VerdictRecorder {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let mut disposition = Disposition::default();
        for message in messages {
            let list = match serde_json::from_str::<Verdict>(&message.body) {
                Ok(verdict) => match self.0.judge(&verdict).await {
                    Ok(()) => &mut disposition.succeeded,
                    Err(error) => {
                        tracing::warn!(%error, "a verdict is not recorded yet");
                        &mut disposition.retry
                    }
                },
                Err(error) => {
                    let (message_id, error) = (&message.message_id, unquoted(&error));
                    tracing::error!(message_id, error, "alarm: a verdict cannot be read");
                    &mut disposition.dead_letter
                }
            };
            list.push(message.message_id.clone());
        }
        disposition
    }
}
