use std::collections::{HashSet, VecDeque};
use std::sync::Mutex;

use async_trait::async_trait;
use borsh::{BorshDeserialize, BorshSerialize};

use crate::decisions::{
    Accounting, BatchDisposition, BatchFacts, BatchPlan, BatchSplit, CommitFacts, CommitPlan,
    CommitPlanner, CommitTrace, Decision, DecisionProgram, Destination, FramingAnswer,
    FramingQuestion, InboxCleanup, InboxDecision, InboxFacts, IngestStepKind, IngestTrace,
    IngestTraceFacts, ParseAccounting, ParseOutput, ParserVersion, ProgramFailure, Progress,
    RawRetention, RecordFraming, RecordState, RetentionDecision, RetentionFacts, SplitFacts,
    SplitPlan, StepKind, TraceFacts, TraceVerdict,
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

/// Really frames records, so Ingest and Parsers can exchange raw objects without V3.
#[derive(Clone, Copy)]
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

/// Really disposes of batches, so queue handlers can be tested without V7.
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

/// Really decides what to delete, so the retention sweeper can be tested without V2.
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

/// Really decides about waiting copies, so the inbox sweeper can be tested without V17.
#[derive(Clone, Copy)]
pub struct UnverifiedInboxCleanup;

#[async_trait]
impl DecisionProgram<InboxCleanup> for UnverifiedInboxCleanup {
    async fn ask(&self, facts: &InboxFacts) -> Result<InboxDecision, ProgramFailure> {
        const DAY_MS: u128 = 24 * 60 * 60 * 1000;
        let first_day_to_delete = u128::from(facts.written_day) + 1 + u128::from(facts.keep_days);
        let is_old = u128::from(facts.now) >= first_day_to_delete * DAY_MS;
        Ok(if is_old && facts.path == facts.finished_path {
            InboxDecision::Delete
        } else {
            InboxDecision::Keep
        })
    }
}

/// Really splits batches, so the batcher can be tested without V18.
#[derive(Clone, Copy)]
pub struct UnverifiedSplit;

#[async_trait]
impl DecisionProgram<BatchSplit> for UnverifiedSplit {
    async fn ask(&self, facts: &SplitFacts) -> Result<SplitPlan, ProgramFailure> {
        let mut group_lengths = Vec::new();
        let mut group_bytes = 0;
        for &record_bytes in &facts.record_bytes {
            let record_bytes = u128::from(record_bytes);
            match group_lengths.last_mut() {
                Some(length) if group_bytes + record_bytes <= u128::from(facts.max_bytes) => {
                    *length += 1;
                    group_bytes += record_bytes;
                }
                _ => {
                    group_lengths.push(1);
                    group_bytes = u128::from(facts.group_overhead) + record_bytes;
                }
            }
        }
        Ok(SplitPlan { group_lengths })
    }
}

/// Really checks a parser's output, so the parse worker can be tested without V19.
#[derive(Clone, Copy)]
pub struct UnverifiedAccounting;

#[async_trait]
impl DecisionProgram<ParseAccounting> for UnverifiedAccounting {
    async fn ask(&self, output: &ParseOutput) -> Result<Accounting, ProgramFailure> {
        let is_ascending = output.parsed.is_sorted_by_key(|parsed| parsed.record_index)
            && output.failed.is_sorted();
        let parsed = output.parsed.iter().map(|parsed| parsed.record_index);
        let mut accounted: Vec<u64> = parsed.chain(output.failed.iter().copied()).collect();
        accounted.sort_unstable();
        let has_each_record_once = accounted.len() as u64 == output.record_count
            && (0..).zip(&accounted).all(|(index, found)| index == *found);
        let gave_events = output.parsed.iter().all(|parsed| parsed.events > 0);
        let events: u128 = output
            .parsed
            .iter()
            .map(|parsed| u128::from(parsed.events))
            .sum();
        let is_complete = is_ascending
            && has_each_record_once
            && gave_events
            && events == u128::from(output.event_count);
        Ok(if is_complete {
            Accounting::Complete
        } else {
            Accounting::Incomplete
        })
    }
}

/// Really plans commits, so Storage can be tested without V4.
#[derive(Clone, Copy)]
pub struct UnverifiedCommitPlanner;

#[async_trait]
impl DecisionProgram<CommitPlanner> for UnverifiedCommitPlanner {
    async fn ask(&self, facts: &CommitFacts) -> Result<CommitPlan, ProgramFailure> {
        let incoming = &facts.incoming;
        Ok(match &facts.active {
            None => CommitPlan::Append,
            Some(active) if incoming.promotion_seq > active.promotion_seq => CommitPlan::Replace,
            Some(active) if incoming.promotion_seq < active.promotion_seq => CommitPlan::Skip,
            Some(active) if incoming.parser_id == active.parser_id => CommitPlan::Skip,
            Some(_) => CommitPlan::Inconsistent,
        })
    }
}

/// Really checks records of what Storage did, so the chaos test can run without V20.
#[derive(Clone, Copy)]
pub struct UnverifiedCommitTrace;

#[async_trait]
impl DecisionProgram<CommitTrace> for UnverifiedCommitTrace {
    async fn ask(&self, trace: &TraceFacts) -> Result<TraceVerdict, ProgramFailure> {
        let mut sent = Vec::new();
        let mut announced = Vec::new();
        let mut past: Vec<Option<&ParserVersion>> = vec![None];
        for step in &trace.steps {
            let version = &step.version;
            let seen = usize::try_from(step.snapshot)
                .ok()
                .and_then(|snapshot| past.get(snapshot));
            let active = seen.copied().flatten();
            let is_allowed = match step.kind {
                StepKind::Sent | StepKind::OthersCommitted => true,
                StepKind::CommitTried => {
                    let is_newer = active.is_none_or(|a| a.promotion_seq < version.promotion_seq);
                    sent.contains(&version) && seen.is_some() && is_newer
                }
                StepKind::Announced => active == Some(version),
                StepKind::Finished => {
                    let is_older = active.is_some_and(|a| version.promotion_seq < a.promotion_seq);
                    let is_heard_of = active == Some(version) && announced.contains(&version);
                    sent.contains(&version) && (is_older || is_heard_of)
                }
            };
            if !is_allowed {
                return Ok(TraceVerdict::Breaks);
            }
            match step.kind {
                StepKind::Sent => sent.push(version),
                StepKind::Announced => announced.push(version),
                StepKind::OthersCommitted => past.push(past[past.len() - 1]),
                StepKind::CommitTried if step.snapshot == past.len() as u64 - 1 => {
                    past.push(Some(version));
                }
                StepKind::CommitTried | StepKind::Finished => {}
            }
        }
        Ok(TraceVerdict::Follows)
    }
}

/// Really checks records of what Ingest did, so the chaos test can run without V21.
#[derive(Clone, Copy)]
pub struct UnverifiedIngestTrace;

#[async_trait]
impl DecisionProgram<IngestTrace> for UnverifiedIngestTrace {
    async fn ask(&self, trace: &IngestTraceFacts) -> Result<TraceVerdict, ProgramFailure> {
        use IngestStepKind::*;
        let mut done = HashSet::new();
        let mut kinds_done = HashSet::new();
        for step in &trace.steps {
            let did = |kind| done.contains(&(kind as u8, step.place));
            let did_any = |kind| kinds_done.contains(&(kind as u8));
            let is_allowed = match step.kind {
                SentWhole => true,
                BodySaved => !did(BodyDeleted),
                SentWithBody => did(BodySaved) && !did(BodyDeleted),
                Acknowledged | FileSaved => did_any(SentWhole) || did_any(SentWithBody),
                StatusCreated => did(FileSaved),
                FileAnnounced => did(StatusCreated),
                Finished | BodyMarked => did_any(FileAnnounced),
                BodyDeleted => did(BodyMarked),
            };
            if !is_allowed {
                return Ok(TraceVerdict::Breaks);
            }
            done.insert((step.kind as u8, step.place));
            kinds_done.insert(step.kind as u8);
        }
        Ok(TraceVerdict::Follows)
    }
}
