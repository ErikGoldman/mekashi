use async_trait::async_trait;
use model_gateway::{ModelProvider, ProviderAnswer, Question, Usage};
use serde_json::{Value, json};
use siem_contracts::RegisteredModel;
use verify::evaluation::answer_to_test_question;

/// A model for free, to test the evaluation itself. It always gives the same answer.
pub struct StandIn(Value);

impl StandIn {
    pub fn gives_up() -> Self {
        Self(json!({ "action": "give_up", "reason": "the stand-in says so" }))
    }

    /// A rule for these actions of CloudTrail. Its own examples fit it, so only the hidden logs can show what is wrong.
    pub fn finds(actions: &str) -> Self {
        let sigma = format!(
            "title: A stand-in\nid: stand-in\nlevel: low\nlogsource: {{ product: aws, service: cloudtrail }}\n\
             detection:\n  s: {{ eventSource: cloudtrail.amazonaws.com, eventName: {actions} }}\n  \
             refused: {{ errorCode|exists: true }}\n  condition: s and not refused\n"
        );
        let example = |source: &str, gives_signal: bool| {
            let log = json!({ "Records": [{
                "eventTime": "2026-01-15T10:00:00Z", "eventVersion": "1.11", "awsRegion": "us-east-1",
                "eventSource": source, "eventName": "StopLogging",
                "userIdentity": { "type": "IAMUser", "userName": "alice" },
            }] });
            json!({
                "what": source,
                "logs": [{ "log": log.to_string(), "times": 1 }],
                "gives_signal": gives_signal,
            })
        };
        Self(json!({
            "action": "propose", "sigma": sigma, "explanation": "", "misses": "",
            "examples": [example("cloudtrail.amazonaws.com", true), example("s3.amazonaws.com", false)],
        }))
    }
}

#[async_trait]
impl ModelProvider for StandIn {
    async fn ask(&self, _: &RegisteredModel, _: &str, question: &Question) -> ProviderAnswer {
        if let Some(ready) = answer_to_test_question(question) {
            return ready;
        }
        ProviderAnswer::Output {
            pages: Vec::new(),
            output: serde_json::from_value(json!({ "rule": self.0 })).unwrap(),
            usage: Usage {
                input_tokens: 0,
                output_tokens: 0,
                searches: 0,
            },
        }
    }
}
