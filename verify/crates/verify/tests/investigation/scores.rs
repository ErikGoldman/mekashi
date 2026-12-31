use serde_json::json;
use siem_contracts::SystemClock;
use siem_contracts::interfaces::Clock;
use verify::evaluation::{Evaluation, append_scores};

use crate::trial::{Grade, Trial};

/// Of the spec, in percent.
const TARGET: usize = 70;

pub struct Scores {
    tried: usize,
    found: usize,
    only_in_evidence: usize,
    missed: usize,
    no_root_cause: usize,
}

impl Scores {
    pub fn new(trials: &[Trial]) -> Self {
        let count = |is: fn(&Grade) -> bool| trials.iter().filter(|it| is(&it.grade)).count();
        Self {
            tried: trials.len(),
            found: count(|it| matches!(it, Grade::Found(_))),
            only_in_evidence: count(|it| matches!(it, Grade::OnlyInEvidence(_))),
            missed: count(|it| matches!(it, Grade::Missed(_))),
            no_root_cause: count(|it| matches!(it, Grade::NoRootCause)),
        }
    }

    /// Shows the found ones too, because a report can name the right thing and still be wrong.
    pub fn show(&self, trials: &[Trial]) {
        for Trial { incident, grade } in trials {
            println!(
                "{}\n    known: {}\n    model: {grade:?}",
                incident.name, incident.root_cause
            );
        }
        println!(
            "found {} of {} root causes (target {TARGET}%), only in the evidence: {}, missed: {}, no root cause: {}",
            self.found, self.tried, self.only_in_evidence, self.missed, self.no_root_cause
        );
    }

    pub fn append(&self, evaluation: &Evaluation) {
        let line = json!({
            "at": SystemClock.now(),
            "model": evaluation.model.id,
            "tried": self.tried,
            "found": self.found,
            "only_in_evidence": self.only_in_evidence,
            "missed": self.missed,
            "no_root_cause": self.no_root_cause,
            "spent_microusd": evaluation.budget.spent_microusd(),
            "problem": evaluation.budget.first_problem(),
        });
        append_scores("investigation.jsonl", &line);
    }
}
