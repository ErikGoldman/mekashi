use serde_json::json;
use siem_contracts::SystemClock;
use siem_contracts::interfaces::Clock;
use verify::evaluation::{Evaluation, Model, append_scores};

use crate::grade::Grade;
use crate::trial::{Opinion, Trial};

/// Of the spec, in percent.
const TARGET: usize = 80;

const OPINIONS: [Opinion; 5] = [
    Opinion::High,
    Opinion::Medium,
    Opinion::Low,
    Opinion::StillObjects,
    Opinion::None,
];

/// Parsers about which the reviewer said the same in the end.
struct SameOpinion {
    opinion: Opinion,
    right: usize,
    /// They would lose or change something.
    wrong: usize,
}

pub struct Scores {
    model: String,
    reviewer: String,
    /// Says which confidence is enough to let a parser go live without a person.
    by_opinion: Vec<SameOpinion>,
    tried: usize,
    repaired: usize,
    not_repaired: usize,
    wrong: usize,
    pub lost: usize,
    spent_microusd: u64,
    /// Why they say nothing about the model.
    pub problem: Option<String>,
}

impl Scores {
    pub fn new(evaluation: &Evaluation, reviewer: &Model, trials: &[(String, Trial)]) -> Self {
        let count = |is: fn(&Grade) -> bool| trials.iter().filter(|(_, it)| is(&it.grade)).count();
        Self {
            reviewer: reviewer.id.clone(),
            by_opinion: OPINIONS
                .map(|opinion| SameOpinion::among(trials, opinion))
                .into(),
            model: evaluation.model.id.clone(),
            tried: trials.len(),
            repaired: count(|it| matches!(it, Grade::Repaired)),
            not_repaired: count(|it| matches!(it, Grade::NotRepaired(_))),
            wrong: count(|it| matches!(it, Grade::Wrong(_))),
            lost: count(|it| matches!(it, Grade::Lost(_))),
            spent_microusd: evaluation.budget.spent_microusd(),
            problem: evaluation.budget.first_problem().map(str::to_owned),
        }
    }

    pub fn show(&self, trials: &[(String, Trial)]) {
        let not_repaired = trials.iter().filter(|(_, it)| it.grade != Grade::Repaired);
        for (name, Trial { grade, opinion }) in not_repaired {
            println!("{name}\n    {grade:?}, reviewer: {opinion:?}");
        }
        let share = self.repaired * 100 / self.tried;
        let usd = self.spent_microusd as f64 / 1e6;
        println!(
            "{} repaired {} of {} formats, {share}% (target {TARGET}%), for at most ${usd:.2}",
            self.model, self.repaired, self.tried
        );
        println!(
            "not repaired: {}, wrong: {}, events lost: {}",
            self.not_repaired, self.wrong, self.lost
        );
        for SameOpinion {
            opinion,
            right,
            wrong,
        } in &self.by_opinion
        {
            println!(
                "{} said {opinion:?}: {right} right, {wrong} wrong",
                self.reviewer
            );
        }
    }

    pub fn append(&self) {
        let by_opinion = self.by_opinion.iter().map(|it| {
            json!({ "opinion": format!("{:?}", it.opinion), "right": it.right, "wrong": it.wrong })
        });
        let line = json!({
            "at": SystemClock.now(),
            "model": self.model,
            "reviewer": self.reviewer,
            "by_opinion": by_opinion.collect::<Vec<_>>(),
            "tried": self.tried,
            "repaired": self.repaired,
            "not_repaired": self.not_repaired,
            "wrong": self.wrong,
            "lost": self.lost,
            "spent_microusd": self.spent_microusd,
            "problem": self.problem,
        });
        append_scores("parser_repair.jsonl", &line);
    }
}

impl SameOpinion {
    fn among(trials: &[(String, Trial)], opinion: Opinion) -> Self {
        let same = trials.iter().filter(|(_, it)| it.opinion == opinion);
        let grades: Vec<&Grade> = same.map(|(_, it)| &it.grade).collect();
        let is_wrong = |grade: &&&Grade| matches!(grade, Grade::Wrong(_) | Grade::Lost(_));
        Self {
            opinion,
            right: grades.iter().filter(|it| ***it == Grade::Repaired).count(),
            wrong: grades.iter().filter(is_wrong).count(),
        }
    }
}
