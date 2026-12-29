use crate::decisions::{
    BatchStart, Destination, ProgramFailure, Services, StageLogic, StageProgram,
};
use crate::interfaces::{Disposition, Message};

/// Lets the program of a stage handle a batch. If the program fails, the whole batch is retried.
pub async fn run_stage<S: StageLogic>(
    program: &dyn StageProgram<S>,
    services: &mut dyn Services<S>,
    messages: &[Message],
) -> Disposition {
    let start = BatchStart {
        attempts: messages.iter().map(|message| message.attempt).collect(),
    };
    let destinations = match program.run(&start, services).await {
        Ok(plan) if plan.destinations.len() == messages.len() => Ok(plan.destinations),
        Ok(_) => Err(ProgramFailure::BadReply),
        Err(error) => Err(error),
    };
    let destinations = destinations.unwrap_or_else(|error| {
        let program = S::PROGRAM;
        tracing::error!(%error, program, "alarm: a stage failed, so the batch is retried");
        vec![Destination::Retry; messages.len()]
    });
    Disposition::from_destinations(messages, &destinations)
}

impl Disposition {
    /// `destinations` has one for each message, in the same order.
    pub fn from_destinations(messages: &[Message], destinations: &[Destination]) -> Self {
        let mut disposition = Self::default();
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
}
