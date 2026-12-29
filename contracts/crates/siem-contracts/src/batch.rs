use crate::decisions::{
    BatchDisposition, BatchFacts, BatchStart, DecisionProgram, Destination, MessageFacts,
    ProgramFailure, Progress, SavedItem, Services, StageLogic, StageProgram,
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

/// Records what happens to a batch of messages, for V7 to decide on.
///
/// The writer reports what it saved, and does not say which messages those were. V7 matches the two,
/// so a mix-up in the stage makes it retry a message and cannot lose one.
pub struct BatchLog<'a> {
    messages: &'a [Message],
    facts: Vec<MessageFacts>,
    saved: Vec<SavedItem>,
}

impl<'a> BatchLog<'a> {
    pub fn new(messages: &'a [Message]) -> Self {
        let not_tried = |message: &Message| MessageFacts {
            attempt: message.attempt,
            item: Vec::new(),
            progress: Progress::NotTried,
        };
        Self {
            messages,
            facts: messages.iter().map(not_tried).collect(),
            saved: Vec::new(),
        }
    }

    /// `item` identifies what the message carries.
    pub fn tried(&mut self, index: usize, item: impl Into<Vec<u8>>) {
        self.facts[index].item = item.into();
        self.facts[index].progress = Progress::Tried;
    }

    /// Nobody can ever process the message.
    pub fn unusable(&mut self, index: usize) {
        self.facts[index].progress = Progress::Unusable;
    }

    pub fn saved(&mut self, items: impl IntoIterator<Item = SavedItem>) {
        self.saved.extend(items);
    }

    /// If V7 fails, the whole batch is retried.
    pub async fn dispose(
        self,
        program: &dyn DecisionProgram<BatchDisposition>,
        max_attempts: u32,
    ) -> Disposition {
        let facts = BatchFacts {
            max_attempts,
            saved: self.saved,
            messages: self.facts,
        };
        let destinations = match program.ask(&facts).await {
            Ok(plan) if plan.destinations.len() == self.messages.len() => plan.destinations,
            answer => {
                tracing::error!(
                    ?answer,
                    "alarm: batch disposition failed, so the batch is retried"
                );
                vec![Destination::Retry; self.messages.len()]
            }
        };
        Disposition::from_destinations(self.messages, &destinations)
    }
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

#[cfg(all(test, feature = "testing"))]
mod tests {
    use super::*;
    use crate::testing::UnverifiedDisposition;

    #[tokio::test]
    async fn a_write_for_another_item_does_not_finish_a_message() {
        let messages: Vec<Message> = ["first", "second"]
            .map(|id| Message {
                message_id: id.to_owned(),
                body: String::new(),
                attempt: 1,
            })
            .into();
        let mut log = BatchLog::new(&messages);
        log.tried(0, "a");
        log.tried(1, "b");
        log.saved(["b", "c"].map(|item| SavedItem {
            item: item.into(),
            receipt: "v1".into(),
        }));

        let disposition = log.dispose(&UnverifiedDisposition, 5).await;

        assert_eq!(disposition.succeeded, ["second"]);
        assert_eq!(disposition.retry, ["first"]);
    }
}
