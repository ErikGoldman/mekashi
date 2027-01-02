use serde_json::json;
use siem_contracts::SystemClock;
use siem_contracts::interfaces::Clock;
use verify::evaluation::{Evaluation, append_scores};

use crate::trial::{Outcome, Trial};

pub struct Scores {
    pub wishes: usize,
    pub right: usize,
    /// Rules that miss something. Nobody would notice, so these are the worst.
    pub with_gaps: usize,
    pub with_false_alarms: usize,
    pub no_rule: usize,
}

impl Scores {
    pub fn new(trials: &[Trial]) -> Self {
        let count =
            |is: fn(&Outcome) -> bool| trials.iter().filter(|trial| is(&trial.outcome)).count();
        Self {
            wishes: trials.len(),
            right: count(|it| *it == Outcome::Right),
            with_gaps: count(|it| matches!(it, Outcome::Wrong(it) if !it.missed.is_empty())),
            with_false_alarms: count(
                |it| matches!(it, Outcome::Wrong(it) if !it.false_alarms.is_empty()),
            ),
            no_rule: count(|it| matches!(it, Outcome::NoRule(_))),
        }
    }

    pub fn show(&self, trials: &[Trial]) {
        for Trial { wish, outcome } in trials {
            match outcome {
                Outcome::Right => {}
                Outcome::NoRule(reason) => println!("{}: no rule, {reason}", wish.rule_id),
                Outcome::Wrong(it) => println!(
                    "{}: {}\n    misses: {:?}\n    false alarms: {:?}\n{}",
                    wish.rule_id, wish.text, it.missed, it.false_alarms, it.sigma
                ),
            }
        }
        println!(
            "{} of {} rules are right, {} miss something, {} give false alarms, no rule: {}",
            self.right, self.wishes, self.with_gaps, self.with_false_alarms, self.no_rule
        );
    }

    pub fn append(&self, evaluation: &Evaluation) {
        let line = json!({
            "at": SystemClock.now(),
            "model": evaluation.model.id,
            "wishes": self.wishes,
            "right": self.right,
            "with_gaps": self.with_gaps,
            "with_false_alarms": self.with_false_alarms,
            "no_rule": self.no_rule,
            "spent_microusd": evaluation.budget.spent_microusd(),
            "problem": evaluation.budget.first_problem(),
        });
        append_scores("rule_writing.jsonl", &line);
    }
}
