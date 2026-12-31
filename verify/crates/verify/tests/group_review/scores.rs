use serde_json::json;
use siem_contracts::SystemClock;
use siem_contracts::interfaces::Clock;
use verify::evaluation::{Evaluation, append_scores};

use crate::trial::{Outcome, Trial};

/// Of the spec, in percent.
const TARGET: usize = 90;

pub struct Scores {
    pub incidents: usize,
    /// Incidents that were escalated.
    pub found: usize,
    pub harmless: usize,
    /// Harmless groups that were escalated.
    pub false_alarms: usize,
    pub not_reviewed: usize,
}

impl Scores {
    pub fn new(trials: &[Trial]) -> Self {
        let count = |is: fn(&Trial) -> bool| trials.iter().filter(|trial| is(trial)).count();
        Self {
            incidents: count(|it| it.group.is_incident),
            found: count(|it| it.group.is_incident && it.is_escalated()),
            harmless: count(|it| !it.group.is_incident),
            false_alarms: count(|it| !it.group.is_incident && it.is_escalated()),
            not_reviewed: count(|it| it.outcome == Outcome::NotReviewed),
        }
    }

    pub fn show(&self, trials: &[Trial]) {
        for trial in trials.iter().filter(|it| !it.is_right()) {
            let Trial { group, outcome } = trial;
            println!(
                "{}\n    label: {}\n    model: {outcome:?}",
                group.name, group.why
            );
        }
        println!(
            "escalated {} of {} incidents (target {TARGET}%) and {} of {} harmless groups, not reviewed: {}",
            self.found, self.incidents, self.false_alarms, self.harmless, self.not_reviewed
        );
    }

    pub fn append(&self, evaluation: &Evaluation) {
        let line = json!({
            "at": SystemClock.now(),
            "model": evaluation.model.id,
            "incidents": self.incidents,
            "found": self.found,
            "harmless": self.harmless,
            "false_alarms": self.false_alarms,
            "not_reviewed": self.not_reviewed,
            "spent_microusd": evaluation.budget.spent_microusd(),
            "problem": evaluation.budget.first_problem(),
        });
        append_scores("group_review.jsonl", &line);
    }
}

impl Trial {
    fn is_escalated(&self) -> bool {
        matches!(self.outcome, Outcome::Escalated(_))
    }

    fn is_right(&self) -> bool {
        match self.outcome {
            Outcome::Escalated(_) => self.group.is_incident,
            Outcome::Dismissed(_) => !self.group.is_incident,
            Outcome::NotReviewed => false,
        }
    }
}
