use std::collections::HashSet;

use async_trait::async_trait;
use siem_contracts::decisions::{Detecting, DetectingCall, DetectingReply, Services};
use siem_contracts::interfaces::{Message, Queue};
use siem_contracts::{
    BatchCommitted, Event, Id, InterfaceError, Sha256, Signal, Stage, StageStat, TimeWindow,
    Timestamp,
};

use crate::Detector;
use crate::candidates::{Candidate, find_candidates};
use crate::signals::{alert, entity_rows, signal, version_1};

/// Carries out what the program asks for while it handles one batch. Every step can be repeated.
pub(crate) struct DetectServices<'a> {
    detector: &'a Detector,
    messages: &'a [Message],
    current: Option<Current>,
}

/// What is there because of the message that was loaded last.
struct Current {
    committed: BatchCommitted,
    /// Of the raw object that the message names.
    events: Vec<Event>,
    candidates: Vec<Candidate>,
    /// The signals that Scoring knows of.
    found: HashSet<Sha256>,
}

#[derive(Debug, thiserror::Error)]
enum ServiceError {
    #[error("the message does not name committed events: {0}")]
    NotCommitted(#[source] serde_json::Error),
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error("the program asked for a message, a candidate or an event that does not exist")]
    Unknown,
}

#[async_trait]
impl Services<Detecting> for DetectServices<'_> {
    async fn answer(&mut self, call: DetectingCall) -> DetectingReply {
        let result = match call {
            DetectingCall::Load { message } => self.load(message).await,
            DetectingCall::Alert { candidate, last } => self.alert(candidate, last).await.map(done),
            DetectingCall::Score { candidate, last } => self.score(candidate, last).await.map(done),
            DetectingCall::Store { candidate, last } => self.store(candidate, last).await.map(done),
            DetectingCall::Count => self.count().await.map(done),
        };
        result.unwrap_or_else(|error| {
            tracing::warn!(%error, "a step of detection failed");
            match error {
                ServiceError::NotCommitted(_) => DetectingReply::Unusable,
                _ => DetectingReply::NotDone,
            }
        })
    }
}

fn done((): ()) -> DetectingReply {
    DetectingReply::Done
}

impl<'a> DetectServices<'a> {
    pub fn new(detector: &'a Detector, messages: &'a [Message]) -> Self {
        Self {
            detector,
            messages,
            current: None,
        }
    }

    async fn load(&mut self, index: u32) -> Result<DetectingReply, ServiceError> {
        self.current = None;
        let message = self.messages.get(index as usize);
        let message = message.ok_or(ServiceError::Unknown)?;
        let committed: BatchCommitted =
            serde_json::from_str(&message.body).map_err(ServiceError::NotCommitted)?;
        let Detector { events, rules, .. } = self.detector;
        let trace_id = &committed.trace_id;
        let new = events
            .of_raw_object(&committed.raw_object_id, trace_id)
            .await?;
        // The proof in `core/detection_seam` needs the rules to be read after the first query.
        let rules = rules.active().await?;
        let candidates = find_candidates(&rules, &new, &**events, trace_id).await?;
        let questions = candidates.iter().map(Candidate::question).collect();
        self.current = Some(Current {
            committed,
            events: new,
            candidates,
            found: HashSet::new(),
        });
        Ok(DetectingReply::Candidates(questions))
    }

    async fn alert(&self, candidate: u32, last: u64) -> Result<(), ServiceError> {
        let (candidate, signal) = self.current()?.signal(candidate, last)?;
        let alert = alert(&candidate.rule.title, &signal, self.detector.clock.now());
        send(&*self.detector.alerts, &alert).await
    }

    async fn score(&mut self, candidate: u32, last: u64) -> Result<(), ServiceError> {
        let (_, signal) = self.current()?.signal(candidate, last)?;
        send(&*self.detector.signals, &signal).await?;
        let current = self.current.as_mut().ok_or(ServiceError::Unknown)?;
        current.found.insert(signal.signal_id);
        Ok(())
    }

    async fn store(&self, candidate: u32, last: u64) -> Result<(), ServiceError> {
        let (_, signal) = self.current()?.signal(candidate, last)?;
        // First, so that no entity names a signal that is not there.
        send(&*self.detector.signal_rows, &signal).await?;
        for row in entity_rows(&signal) {
            send(&*self.detector.entity_rows, &row).await?;
        }
        Ok(())
    }

    async fn count(&self) -> Result<(), ServiceError> {
        match self.current()?.stat() {
            Some(stat) => send(&*self.detector.stats, &stat).await,
            None => Ok(()),
        }
    }

    fn current(&self) -> Result<&Current, ServiceError> {
        self.current.as_ref().ok_or(ServiceError::Unknown)
    }
}

impl Current {
    fn signal(&self, candidate: u32, last: u64) -> Result<(&Candidate, Signal), ServiceError> {
        let candidate = self.candidates.get(candidate as usize);
        let candidate = candidate.ok_or(ServiceError::Unknown)?;
        let last = usize::try_from(last).map_err(|_| ServiceError::Unknown)?;
        let signal = signal(candidate, last, self.committed.is_replay);
        Ok((candidate, signal.ok_or(ServiceError::Unknown)?))
    }

    /// None if the raw object has no events, so that nothing says which source it is from.
    fn stat(&self) -> Option<StageStat> {
        let BatchCommitted {
            raw_object_id,
            snapshot_id,
            trace_id,
            ..
        } = &self.committed;
        let id = format!("{}-{}", raw_object_id.as_str(), snapshot_id.as_str());
        Some(StageStat {
            schema_version: version_1(),
            trace_id: trace_id.clone(),
            stat_id: Id::try_from(id).expect("an ID, a hyphen and a number"),
            stage: Stage::Detect,
            source_id: self.events.first()?.source_id.clone(),
            window: window_with_all(&self.events)?,
            records_in: self.events.len() as u64,
            records_out: self.found.len() as u64,
            failures: 0,
            skipped: 0,
            bytes: 0,
        })
    }
}

fn window_with_all(events: &[Event]) -> Option<TimeWindow> {
    let times = || events.iter().map(|event| &event.event_time);
    let last = times().max()?.unix_ms().ok()?;
    Some(TimeWindow {
        start: times().min()?.clone(),
        end: Timestamp::from_unix_ms(last + 1).ok()?,
    })
}

async fn send(queue: &dyn Queue, record: &impl serde::Serialize) -> Result<(), ServiceError> {
    let message = serde_json::to_string(record).expect("contract records are valid JSON");
    Ok(queue.send(&message).await?)
}
