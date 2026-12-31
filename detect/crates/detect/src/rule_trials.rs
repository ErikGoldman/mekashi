use std::sync::Arc;

use async_trait::async_trait;
use serde::Serialize;
use siem_contracts::decisions::{
    BatchStart, Destination, Detecting, DetectingCall, DetectingReply, ProgramFailure, Services,
    StageProgram,
};
use siem_contracts::interfaces::Clock;
use siem_contracts::{Event, InterfaceError, TimeWindow};

use crate::candidates::{Candidate, candidates_among};
use crate::findings::{earlier, new_trace_id};
use crate::sigma::{NotImported, read_sigma_rule};
use crate::{EventFilter, Rule, StoredEvents};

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
        let rule = read_sigma_rule(sigma)?;
        let now = self.clock.now();
        let window = TimeWindow {
            start: earlier(&now, DAY_MS)?,
            end: now,
        };
        let events = self
            .events
            .in_window(
                &rule.source_id,
                &window,
                &EventFilter::everything(),
                &new_trace_id(),
            )
            .await?;
        let mut examples = self.completing_events(&rule, &events).await?;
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

    async fn completing_events(
        &self,
        rule: &Rule,
        events: &[Event],
    ) -> Result<Vec<Event>, ProgramFailure> {
        let mut services = TrialServices {
            candidates: candidates_among(rule, events),
            completing: Vec::new(),
        };
        let one_message = BatchStart { attempts: vec![1] };
        let plan = self.program.run(&one_message, &mut services).await?;
        match plan.destinations[..] {
            [Destination::Succeeded] => Ok(services.completing),
            _ => Err(ProgramFailure::BadReply),
        }
    }
}

struct TrialServices {
    candidates: Vec<Candidate>,
    completing: Vec<Event>,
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
                let (_, event) = &candidate.events[last as usize];
                self.completing.push(event.clone());
                DetectingReply::Done
            }
            DetectingCall::Alert { .. } | DetectingCall::Score { .. } | DetectingCall::Count => {
                DetectingReply::Done
            }
        }
    }
}
