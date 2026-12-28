use std::collections::VecDeque;
use std::sync::Mutex;

use async_trait::async_trait;
use borsh::{BorshDeserialize, BorshSerialize};

use crate::decisions::{
    Decision, DecisionProgram, FramingAnswer, FramingQuestion, ProgramFailure, RecordFraming,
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
