use crate::decisions::{
    BatchDisposition, BatchFacts, DecisionProgram, Destination, MessageFacts, MessageResult,
};
use crate::interfaces::{Disposition, Message};

/// Turns the result of each message into a disposition, as V7 decides. `results` has one entry per
/// message, in order. If V7 fails, the whole batch is retried.
pub async fn dispose(
    program: &dyn DecisionProgram<BatchDisposition>,
    max_attempts: u32,
    messages: &[Message],
    results: Vec<MessageResult>,
) -> Disposition {
    let facts = BatchFacts {
        max_attempts,
        messages: messages
            .iter()
            .zip(results)
            .map(|(message, result)| MessageFacts {
                attempt: message.attempt,
                result,
            })
            .collect(),
    };
    let destinations = match program.ask(&facts).await {
        Ok(plan) if plan.destinations.len() == messages.len() => plan.destinations,
        answer => {
            tracing::error!(
                ?answer,
                "alarm: batch disposition failed, so the batch is retried"
            );
            vec![Destination::Retry; messages.len()]
        }
    };
    let mut disposition = Disposition::default();
    for (message, destination) in messages.iter().zip(destinations) {
        let list = match destination {
            Destination::Succeeded => &mut disposition.succeeded,
            Destination::Retry => &mut disposition.retry,
            Destination::DeadLetter => &mut disposition.dead_letter,
        };
        list.push(message.message_id.clone());
    }
    disposition
}
