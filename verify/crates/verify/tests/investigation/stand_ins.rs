use async_trait::async_trait;
use model_gateway::{ModelProvider, ProviderAnswer, Question, Usage};
use serde_json::{Value, json};
use siem_contracts::{RegisteredModel, UntrustedContent};
use verify::evaluation::answer_to_test_question;

/// Models for free, to test the evaluation itself.
pub enum StandIn {
    /// Asks this query, and calls its result the root cause.
    Asks(String),
    /// Calls the signals the root cause.
    RepeatsSignals,
    IsDown,
}

#[async_trait]
impl ModelProvider for StandIn {
    async fn ask(&self, _: &RegisteredModel, _: &str, question: &Question) -> ProviderAnswer {
        if let Some(ready) = answer_to_test_question(question) {
            return ready;
        }
        let next = match self {
            Self::Asks(sql) => match result(question, 1) {
                Some(found) => blame(&found, 1),
                None => json!({
                    "action": "query", "purpose": "Find the root cause", "sql": sql,
                    "value": null, "period": { "start": "2020-01-01T00:00:00Z", "end": "2100-01-01T00:00:00Z" },
                }),
            },
            Self::RepeatsSignals => {
                blame(&result(question, 0).expect("it starts with the signals"), 0)
            }
            Self::IsDown => {
                let reason = "it never answers".to_owned();
                return ProviderAnswer::Down { reason };
            }
        };
        ProviderAnswer::Output {
            pages: Vec::new(),
            output: serde_json::from_value(json!({ "next": next })).unwrap(),
            usage: Usage {
                input_tokens: 0,
                output_tokens: 0,
                searches: 0,
            },
        }
    }
}

fn result(question: &Question, number: usize) -> Option<String> {
    let data: Vec<UntrustedContent> = serde_json::from_str(&question.data).unwrap();
    let label = format!("result {number}");
    let result = data.into_iter().find(|entry| *entry.label == label)?;
    Some(result.content)
}

fn blame(text: &str, number: usize) -> Value {
    json!({
        "action": "report",
        "root_cause": { "claim": text, "results": [number] },
        "evidence": [],
        "confidence": "high",
        "next_step": "Compare it with the known root cause",
    })
}
