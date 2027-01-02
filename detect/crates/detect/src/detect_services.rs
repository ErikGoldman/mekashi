use std::collections::{BTreeSet, HashSet};

use async_trait::async_trait;
use siem_contracts::decisions::{Detecting, DetectingCall, DetectingReply, Services};
use siem_contracts::interfaces::{KvKey, Message, Queue};
use siem_contracts::progress::Step;
use siem_contracts::{
    BatchCommitted, Id, InterfaceError, Sha256, Signal, Stage, StageStat, TimeWindow,
};

use crate::Detector;
use crate::candidates::{Candidate, find_candidates};
use crate::group_counter::GroupCounter;
use crate::look::{Look, LookError, Named};
use crate::signals::{alert, entity_rows, signal, version_1};

/// Carries out what the program asks for while it handles one batch. Every step can be repeated.
pub(crate) struct DetectServices<'a> {
    detector: &'a Detector,
    look: Look<'a>,
    current: Option<Current>,
}

/// What is there because of the message that was loaded last.
struct Current {
    named: Named,
    candidates: Vec<Candidate>,
    /// The signals that Scoring knows of.
    found: HashSet<Sha256>,
    /// The candidates that these signals are about.
    matching: BTreeSet<usize>,
}

#[derive(Debug, thiserror::Error)]
enum ServiceError {
    #[error(transparent)]
    Look(#[from] LookError),
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error("the program asked for a candidate or an event that does not exist")]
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
                ServiceError::Look(LookError::NotCommitted(_)) => DetectingReply::Unusable,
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
            look: Look::new(detector, messages),
            current: None,
        }
    }

    async fn load(&mut self, index: u32) -> Result<DetectingReply, ServiceError> {
        self.current = None;
        let named = self.look.named(index as usize).await?;
        let candidates = find_candidates(self.look.groups().await?, &named.events);
        let questions = candidates.iter().map(Candidate::question).collect();
        self.current = Some(Current {
            named,
            candidates,
            found: HashSet::new(),
            matching: BTreeSet::new(),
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
        current.matching.insert(candidate as usize);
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

    /// The program asks for it only when everybody knows of all matches.
    async fn count(&self) -> Result<(), ServiceError> {
        let current = self.current()?;
        let counter = GroupCounter(self.detector);
        counter.note_that_all_know(current.known_groups()).await?;
        self.detector.arrivals.note(&current.named.events).await?;
        // Afterwards, because whoever finds this note relies on the arrivals.
        self.note_progress(&current.named.committed).await?;
        self.detector.gaps.note(&current.named.events).await?;
        match current.stat() {
            Some(stat) => send(&*self.detector.stats, &stat).await,
            None => Ok(()),
        }
    }

    async fn note_progress(&self, committed: &BatchCommitted) -> Result<(), ServiceError> {
        let BatchCommitted {
            source_id,
            newest_received_at,
            table_part,
            ..
        } = committed;
        let step = Step::Detected(*table_part);
        let progress = &self.detector.progress;
        Ok(progress.note(source_id, step, newest_received_at).await?)
    }

    fn current(&self) -> Result<&Current, ServiceError> {
        self.current.as_ref().ok_or(ServiceError::Unknown)
    }
}

impl Current {
    fn known_groups(&self) -> Vec<(&KvKey, &TimeWindow)> {
        let matching = self.matching.iter().map(|place| &self.candidates[*place]);
        let groups = matching.filter_map(|it| Some((it.counts.as_ref()?, &it.window)));
        groups.collect()
    }

    fn signal(&self, candidate: u32, last: u64) -> Result<(&Candidate, Signal), ServiceError> {
        let candidate = self.candidates.get(candidate as usize);
        let candidate = candidate.ok_or(ServiceError::Unknown)?;
        let last = usize::try_from(last).map_err(|_| ServiceError::Unknown)?;
        let signal = signal(candidate, last, self.named.committed.is_replay);
        Ok((candidate, signal.ok_or(ServiceError::Unknown)?))
    }

    /// None if the raw object has no events, so that nothing says which source it is from.
    fn stat(&self) -> Option<StageStat> {
        let BatchCommitted {
            raw_object_id,
            snapshot_id,
            trace_id,
            ..
        } = &self.named.committed;
        let events = &self.named.events;
        let id = format!("{}-{}", raw_object_id.as_str(), snapshot_id.as_str());
        Some(StageStat {
            schema_version: version_1(),
            trace_id: trace_id.clone(),
            stat_id: Id::try_from(id).expect("an ID, a hyphen and a number"),
            stage: Stage::Detect,
            source_id: events.first()?.source_id.clone(),
            window: TimeWindow::around(events.iter().map(|event| &event.event_time)).ok()??,
            records_in: events.len() as u64,
            records_out: self.found.len() as u64,
            failures: 0,
            skipped: 0,
            bytes: 0,
        })
    }
}

async fn send(queue: &dyn Queue, record: &impl serde::Serialize) -> Result<(), ServiceError> {
    let message = serde_json::to_string(record).expect("contract records are valid JSON");
    Ok(queue.send(&message).await?)
}
