use async_trait::async_trait;
use model_gateway::{ModelProvider, ProviderAnswer, Question, Usage};
use serde_json::{Value, json};
use siem_contracts::{RegisteredModel, UntrustedContent};

use verify::evaluation::answer_to_test_question;

/// Models for free, to test the evaluation itself.
#[derive(Clone, Copy, Debug)]
pub enum Skill {
    /// Knows the solution.
    Expert,
    GivesUp,
    /// Reads the format, but keeps only the first event of each log and says that there is no other.
    ForgetsEvents,
    /// Like that, but hides the rest of the log in the first event, so that each word is still there.
    LumpsEvents,
    /// Reads the format, but forgets what has no OCSF attribute.
    ForgetsDetails,
    /// Reads the format, but gives each event the time of the first one.
    MixesUpTimes,
}

pub struct StandIn {
    pub skill: Skill,
    pub solution: String,
    pub events_of_each_log: usize,
}

#[async_trait]
impl ModelProvider for StandIn {
    async fn ask(&self, _: &RegisteredModel, _: &str, question: &Question) -> ProviderAnswer {
        if let Some(ready) = answer_to_test_question(question) {
            return ready;
        }
        let asks_for_review = question.output_schema["properties"].get("review").is_some();
        let answer = match asks_for_review {
            true => json!({ "review": self.review() }),
            false => json!({ "answer": self.repair(question) }),
        };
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

impl StandIn {
    /// Knows the solution too, and never moves.
    fn review(&self) -> Value {
        match self.skill {
            Skill::Expert => json!({ "action": "agree", "confidence": "high", "remarks": "" }),
            _ => json!({ "action": "object", "objections": ["it is wrong"] }),
        }
    }

    fn repair(&self, question: &Question) -> Value {
        let change = match self.skill {
            Skill::GivesUp => return json!({ "action": "give_up", "reason": "I see no way" }),
            Skill::Expert => "events",
            Skill::ForgetsEvents => "if is_old { events } else { [events[0]] }",
            Skill::LumpsEvents => {
                "if is_old { events } else { first = object(events[0]) ?? {}; first.unmapped.rest = .body; [first] }"
            }
            Skill::ForgetsDetails => {
                "if is_old { events } else { map_values(events) -> |event| { event.unmapped = {}; event } }"
            }
            Skill::MixesUpTimes => {
                "if is_old { events } else { map_values(events) -> |event| { event.event_time = events[0].event_time; event } }"
            }
        };
        let events = match self.skill {
            Skill::ForgetsEvents | Skill::LumpsEvents => 1,
            _ => self.events_of_each_log,
        };
        // Each solution sets `is_old` and ends with its events. VRL forgets variables that are new in a block.
        let program = format!(
            "is_old = true\nevents = {{\n{}\n}}\n{change}",
            self.solution
        );
        let field = json!({ "event": 0, "path": "ocsf.metadata.version", "value": "1.3.0" });
        let expectations = (0..samples(question))
            .map(|sample| json!({ "sample": sample, "events": events, "fields": [field] }));
        json!({
            "action": "propose",
            "program": program,
            "expectations": expectations.collect::<Vec<_>>(),
            "answer_to_reviewer": "",
        })
    }
}

fn samples(question: &Question) -> usize {
    let data: Vec<UntrustedContent> = serde_json::from_str(&question.data).unwrap();
    let labels = data.iter().map(|entry| entry.label.as_str());
    labels.filter(|label| label.starts_with("sample ")).count()
}
