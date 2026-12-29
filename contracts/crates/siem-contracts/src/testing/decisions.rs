use std::collections::{HashSet, VecDeque};
use std::sync::Mutex;

use async_trait::async_trait;
use borsh::{BorshDeserialize, BorshSerialize};

use crate::decisions::{
    BatchDisposition, BatchFacts, BatchPlan, Decision, DecisionProgram, Destination, FramingAnswer,
    FramingQuestion, ProgramFailure, Progress, RawRetention, RecordFraming, RecordState,
    RetentionDecision, RetentionFacts,
};
use crate::raw_object::{MAGIC, RawRecord};

/// Gives planned answers and remembers the questions. Without a planned answer it fails, so a test
/// also shows what its service does when the program is down.
pub struct FakeDecisionProgram<D: Decision> {
    answers: Mutex<VecDeque<D::Answer>>,
    questions: Mutex<Vec<D::Question>>,
}

impl<D: Decision> Default for FakeDecisionProgram<D> {
    fn default() -> Self {
        Self {
            answers: Mutex::default(),
            questions: Mutex::default(),
        }
    }
}

impl<D: Decision> FakeDecisionProgram<D> {
    pub fn answer_next(&self, answer: D::Answer) {
        self.answers.lock().unwrap().push_back(answer);
    }

    pub fn questions(&self) -> Vec<D::Question> {
        self.questions.lock().unwrap().clone()
    }
}

#[async_trait]
impl<D: Decision> DecisionProgram<D> for FakeDecisionProgram<D> {
    async fn ask(&self, question: &D::Question) -> Result<D::Answer, ProgramFailure> {
        self.questions.lock().unwrap().push(question.clone());
        let answer = self.answers.lock().unwrap().pop_front();
        answer.ok_or(ProgramFailure::Stopped)
    }
}

/// Really frames records, so Ingest and Parsers can exchange raw objects before V3 exists.
pub struct UnverifiedFraming;

#[derive(BorshSerialize, BorshDeserialize)]
struct FramedObject {
    magic: [u8; 8],
    records: Vec<RawRecord>,
}

#[async_trait]
impl DecisionProgram<RecordFraming> for UnverifiedFraming {
    async fn ask(&self, question: &FramingQuestion) -> Result<FramingAnswer, ProgramFailure> {
        Ok(match question {
            FramingQuestion::Encode(records) => {
                let object = FramedObject {
                    magic: MAGIC,
                    records: records.clone(),
                };
                let framed =
                    borsh::to_vec(&object).map_err(|_| ProgramFailure::QuestionTooLarge)?;
                FramingAnswer::Encoded(framed)
            }
            FramingQuestion::Decode(framed) => match borsh::from_slice::<FramedObject>(framed) {
                Ok(object) if object.magic == MAGIC => FramingAnswer::Decoded(object.records),
                _ => FramingAnswer::Damaged,
            },
        })
    }
}

/// Really disposes of batches, so queue handlers can be tested before V7 exists.
#[derive(Clone, Copy)]
pub struct UnverifiedDisposition;

#[async_trait]
impl DecisionProgram<BatchDisposition> for UnverifiedDisposition {
    async fn ask(&self, batch: &BatchFacts) -> Result<BatchPlan, ProgramFailure> {
        let evidence: HashSet<&[u8]> = batch
            .saved
            .iter()
            .filter(|saved| !saved.item.is_empty() && !saved.receipt.is_empty())
            .map(|saved| &saved.item[..])
            .collect();
        let destinations = batch.messages.iter().map(|message| {
            let is_last_attempt = message.attempt >= batch.max_attempts;
            match message.progress {
                _ if evidence.contains(&message.item[..]) => Destination::Succeeded,
                Progress::Unusable => Destination::DeadLetter,
                Progress::Tried if is_last_attempt => Destination::DeadLetter,
                Progress::Tried | Progress::NotTried => Destination::Retry,
            }
        });
        Ok(BatchPlan {
            destinations: destinations.collect(),
        })
    }
}

/// Really decides what to delete, so the retention sweeper can be tested before V2 exists.
#[derive(Clone, Copy)]
pub struct UnverifiedRetention;

#[async_trait]
impl DecisionProgram<RawRetention> for UnverifiedRetention {
    async fn ask(&self, facts: &RetentionFacts) -> Result<RetentionDecision, ProgramFailure> {
        const DAY_MS: u64 = 24 * 60 * 60 * 1000;
        let age = facts.now.checked_sub(facts.written_at);
        let expired = matches!(
            (age, facts.ttl_days),
            (Some(age), Some(days)) if age >= u64::from(days) * DAY_MS
        );
        let complete = facts.records.len() as u64 == facts.record_count
            && !facts.records.contains(&RecordState::Pending);
        Ok(if expired && complete {
            RetentionDecision::Delete
        } else {
            RetentionDecision::Keep
        })
    }
}
