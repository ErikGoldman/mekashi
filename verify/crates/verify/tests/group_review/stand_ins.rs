use async_trait::async_trait;
use model_gateway::{ModelProvider, ProviderAnswer, Question, Usage};
use serde_json::json;
use siem_contracts::RegisteredModel;
use verify::evaluation::answer_to_test_question;

/// A model for free, to test the evaluation itself.
pub struct StandIn {
    /// None if it never answers.
    verdict: Option<&'static str>,
}

impl StandIn {
    pub fn says(is_incident: bool) -> Self {
        let verdict = if is_incident {
            "escalate"
        } else {
            "do_not_escalate"
        };
        Self {
            verdict: Some(verdict),
        }
    }

    pub fn is_down() -> Self {
        Self { verdict: None }
    }
}

#[async_trait]
impl ModelProvider for StandIn {
    async fn ask(&self, _: &RegisteredModel, _: &str, question: &Question) -> ProviderAnswer {
        if let Some(ready) = answer_to_test_question(question) {
            return ready;
        }
        let Some(verdict) = self.verdict else {
            let reason = "it never answers".to_owned();
            return ProviderAnswer::Down { reason };
        };
        let answer = json!({ "verdict": verdict, "reason": "The stand-in says so" });
        ProviderAnswer::Output {
            pages: Vec::new(),
            output: serde_json::from_value(answer).unwrap(),
            usage: Usage {
                input_tokens: 0,
                output_tokens: 0,
                searches: 0,
            },
        }
    }
}
