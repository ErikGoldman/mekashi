use std::collections::HashSet;
use std::sync::Arc;

use async_trait::async_trait;
use serde::Serialize;
use siem_contracts::decisions::{
    BatchStart, Destination, Detecting, DetectingCall, DetectingReply, ProgramFailure, Services,
    StageProgram,
};
use siem_contracts::interfaces::Clock;
use siem_contracts::{Event, InterfaceError, Sha256, SourceId, TimeWindow};

use crate::candidates::{Candidate, candidates_among};
use crate::findings::{earlier, new_trace_id};
use crate::sigma::{NotImported, read_sigma_rule};
use crate::{Rule, StoredEvents};

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const MAX_EXAMPLES: usize = 5;

/// Tries rules on the events of the last 24 hours, and tells nobody what they find.
///
/// The detector's own program says what a match is, so that a trial cannot differ from what happens later.
pub struct RuleTrials {
    pub events: Arc<dyn StoredEvents>,
    pub clock: Arc<dyn Clock>,
    /// Not the one that the detector uses, which would have to wait during a trial.
    pub program: Arc<dyn StageProgram<Detecting>>,
}

/// What a rule would have found in the last 24 hours.
#[derive(Debug, Serialize)]
pub struct Trial {
    pub rule: Rule,
    /// What the person entered.
    #[serde(skip)]
    pub(crate) sigma: String,
    pub events: usize,
    /// Each would have been a signal.
    pub matches: usize,
    /// The events that complete the newest matches.
    pub examples: Vec<Event>,
}

#[derive(Debug, thiserror::Error)]
pub enum TrialError {
    #[error(transparent)]
    NotImported(#[from] NotImported),
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error("alarm: the rule was not tried: {0}")]
    Program(#[from] ProgramFailure),
}

impl RuleTrials {
    pub async fn run(&self, sigma: &str) -> Result<Trial, TrialError> {
        let source_id = read_sigma_rule(sigma)?.source_id;
        let events = self.events_of_the_last_day(&source_id).await?;
        self.run_on(sigma, &events).await
    }

    pub async fn events_of_the_last_day(
        &self,
        source_id: &SourceId,
    ) -> Result<Vec<Event>, InterfaceError> {
        let now = self.clock.now();
        let window = TimeWindow {
            start: earlier(&now, DAY_MS)?,
            end: now,
        };
        let trace_id = new_trace_id();
        self.events.in_window(source_id, &window, &trace_id).await
    }

    /// As if these were all events of the last 24 hours.
    pub async fn run_on(&self, sigma: &str, events: &[Event]) -> Result<Trial, TrialError> {
        let rule = read_sigma_rule(sigma)?;
        let mut examples = self.matches_among(&rule, events).await?;
        let matches = examples.len();
        examples.sort_by(|a, b| b.event_time.cmp(&a.event_time));
        examples.truncate(MAX_EXAMPLES);
        Ok(Trial {
            rule,
            sigma: sigma.to_owned(),
            events: events.len(),
            matches,
            examples,
        })
    }

    /// The events that complete a match. They need not be stored.
    pub async fn matches_among(
        &self,
        rule: &Rule,
        events: &[Event],
    ) -> Result<Vec<Event>, ProgramFailure> {
        let mut services = TrialServices {
            candidates: candidates_among(rule, events),
            completing: HashSet::new(),
        };
        let one_message = BatchStart { attempts: vec![1] };
        let plan = self.program.run(&one_message, &mut services).await?;
        match plan.destinations[..] {
            [Destination::Succeeded] => {
                let is_completing = |event: &&Event| services.completing.contains(&event.event_id);
                Ok(events.iter().filter(is_completing).cloned().collect())
            }
            _ => Err(ProgramFailure::BadReply),
        }
    }
}

struct TrialServices {
    candidates: Vec<Candidate>,
    completing: HashSet<Sha256>,
}

#[async_trait]
impl Services<Detecting> for TrialServices {
    async fn answer(&mut self, call: DetectingCall) -> DetectingReply {
        match call {
            DetectingCall::Load { .. } => {
                let questions = self.candidates.iter().map(Candidate::question);
                DetectingReply::Candidates(questions.collect())
            }
            DetectingCall::Store { candidate, last } => {
                let candidate = &self.candidates[candidate as usize];
                let event = &candidate.events[last as usize];
                self.completing.insert(event.event_id.clone());
                DetectingReply::Done
            }
            DetectingCall::Alert { .. } | DetectingCall::Score { .. } | DetectingCall::Count => {
                DetectingReply::Done
            }
        }
    }
}
