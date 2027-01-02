use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use model_gateway::{ModelProvider, ProviderAnswer, Question, Usage};
use serde_json::Map;
use siem_contracts::RegisteredModel;

/// The gateway never lets one question cost more.
const MAX_COST_OF_A_QUESTION: u64 = 1_000_000;

/// One for all questions of an evaluation.
pub struct Budget {
    limit_microusd: u64,
    /// Also what the questions that are being answered now can cost at most.
    taken: AtomicU64,
    first_problem: OnceLock<String>,
}

impl Budget {
    pub fn new(limit_microusd: u64) -> Self {
        Self {
            limit_microusd,
            taken: AtomicU64::new(0),
            first_problem: OnceLock::new(),
        }
    }

    pub fn spent_microusd(&self) -> u64 {
        self.taken.load(Ordering::SeqCst)
    }

    /// Why some question has no answer. Then the scores say nothing about the model.
    pub fn first_problem(&self) -> Option<&str> {
        self.first_problem.get().map(String::as_str)
    }

    fn note(&self, problem: &str) {
        self.first_problem.get_or_init(|| problem.to_owned());
    }

    /// Before a question, because several are asked at the same time.
    fn reserve(&self) -> bool {
        let taken = self
            .taken
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |taken| {
                let after = taken + MAX_COST_OF_A_QUESTION;
                (after <= self.limit_microusd).then_some(after)
            });
        taken.is_ok()
    }

    fn give_back_all_but(&self, cost: u64) {
        let rest = MAX_COST_OF_A_QUESTION.saturating_sub(cost);
        self.taken.fetch_sub(rest, Ordering::SeqCst);
    }
}

/// The gateway asks it before a person can assign a model. Each task has its own pipeline, so it would be paid each time.
pub fn answer_to_test_question(question: &Question) -> Option<ProviderAnswer> {
    question.output_schema["properties"].get("ready")?;
    Some(ProviderAnswer::Output {
        pages: Vec::new(),
        output: Map::from_iter([("ready".to_owned(), true.into())]),
        usage: Usage {
            input_tokens: 0,
            output_tokens: 0,
            searches: 0,
        },
    })
}

/// Asks nothing once the budget is used up.
pub struct Metered {
    pub provider: Arc<dyn ModelProvider>,
    pub budget: Arc<Budget>,
}

#[async_trait]
impl ModelProvider for Metered {
    async fn ask(
        &self,
        model: &RegisteredModel,
        credential: &str,
        question: &Question,
    ) -> ProviderAnswer {
        if let Some(ready) = answer_to_test_question(question) {
            return ready;
        }
        if !self.budget.reserve() {
            let reason = "the budget of the evaluation is used up".to_owned();
            self.budget.note(&reason);
            return ProviderAnswer::Down { reason };
        }
        let answer = self.provider.ask(model, credential, question).await;
        match &answer {
            ProviderAnswer::Output { usage, .. } | ProviderAnswer::NoOutput { usage, .. } => {
                let input = usage.input_tokens * *model.input_microusd_per_million_tokens;
                let output = usage.output_tokens * *model.output_microusd_per_million_tokens;
                let cost = (input + output).div_ceil(1_000_000);
                self.budget.give_back_all_but(cost);
            }
            ProviderAnswer::Down { reason } => {
                self.budget.note(reason);
                self.budget.give_back_all_but(0);
            }
            // Nobody knows whether it was paid, so all of it counts.
            ProviderAnswer::Lost { reason } => self.budget.note(reason),
        }
        answer
    }
}

#[cfg(test)]
mod tests {
    use super::{Budget, MAX_COST_OF_A_QUESTION};

    #[test]
    fn questions_at_the_same_time_cannot_pass_the_limit() {
        let budget = Budget::new(2 * MAX_COST_OF_A_QUESTION + 1);
        assert!(budget.reserve() && budget.reserve());
        assert!(!budget.reserve());
        budget.give_back_all_but(1);
        assert_eq!(budget.spent_microusd(), MAX_COST_OF_A_QUESTION + 1);
        assert!(budget.reserve());
    }
}
