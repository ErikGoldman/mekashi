use serde::Deserialize;
use serde_json::{Map, Value, json};
use siem_contracts::{EventSettings, ExpectedEvent, NonEmptyText, ParserTest, Result};

use super::unread::Cause;
use crate::event_times::check_proposed_times;
use crate::promotion::expect_what_it_reads;
use crate::sandbox::Sandbox;

/// What a model answers, as it wrote it.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub(crate) enum Answer {
    Propose(Proposal),
    GiveUp { reason: String },
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct Proposal {
    pub program: NonEmptyText,
    pub expectations: Vec<Expectation>,
    /// Empty if there was no objection.
    pub answer_to_reviewer: String,
}

/// What the program should make of one sample.
#[derive(Clone, Debug, Deserialize)]
pub(crate) struct Expectation {
    /// Starts at 0.
    sample: usize,
    events: usize,
    fields: Vec<ExpectedField>,
}

#[derive(Clone, Debug, Deserialize)]
struct ExpectedField {
    /// Starts at 0.
    event: usize,
    /// Such as `ocsf.actor.user.name`.
    path: String,
    /// Text as it is, and everything else as JSON.
    value: String,
}

/// None if nobody can read the answer.
pub(crate) fn read_answer(mut output: Map<String, Value>) -> Option<Answer> {
    serde_json::from_value(output.remove("answer")?).ok()
}

impl Proposal {
    /// Tests for the samples. The inner error says why the program does not do what the model expects of it, and it
    /// can hold log content.
    pub async fn tests(
        &self,
        sandbox: &Sandbox,
        Cause { error, samples, .. }: &Cause,
        settings: &EventSettings,
    ) -> Result<std::result::Result<Vec<ParserTest>, String>> {
        let parser = match sandbox.compile(&self.program).await? {
            Ok(parser) => parser,
            Err(report) => return Ok(Err(format!("the program does not compile: {report}"))),
        };
        let mut tests = Vec::new();
        for (number, sample) in samples.iter().enumerate() {
            let read = expect_what_it_reads(&parser, sample.clone()).await?;
            let checked = read.and_then(|test| {
                self.check(number, &test.expected_events)?;
                check_proposed_times(settings, error, &test)?;
                Ok(test)
            });
            match checked {
                Ok(test) => tests.push(test),
                Err(problem) => return Ok(Err(format!("sample {number}: {problem}"))),
            }
        }
        Ok(Ok(tests))
    }

    fn check(&self, number: usize, events: &[ExpectedEvent]) -> std::result::Result<(), String> {
        let expectation = self.expectations.iter().find(|it| it.sample == number);
        let expectation = expectation.ok_or("there is no expectation for it")?;
        if expectation.fields.is_empty() {
            return Err("the expectation names no field".to_owned());
        }
        if events.len() != expectation.events {
            let (count, wanted) = (events.len(), expectation.events);
            return Err(format!(
                "it gives {count} events, and the expectation is {wanted}"
            ));
        }
        expectation.fields.iter().try_for_each(|field| {
            let ExpectedField { event, path, value } = field;
            let read = events.get(*event).and_then(|event| text_at(event, path));
            match read {
                Some(read) if read == *value => Ok(()),
                read => {
                    let read = read.unwrap_or_else(|| "missing".to_owned());
                    Err(format!(
                        "{path} of event {event} is {read}, and the expectation is {value}"
                    ))
                }
            }
        })
    }
}

fn text_at(event: &ExpectedEvent, path: &str) -> Option<String> {
    let event = serde_json::to_value(event).expect("events are valid JSON");
    let value = path
        .split('.')
        .try_fold(&event, |value, name| match value {
            Value::Array(items) => items.get(name.parse::<usize>().ok()?),
            value => value.get(name),
        })?;
    Some(match value {
        Value::String(text) => text.clone(),
        value => value.to_string(),
    })
}

pub(crate) fn schema() -> Map<String, Value> {
    let (text, number) = (json!({ "type": "string" }), json!({ "type": "integer" }));
    let field = object(json!({ "event": number, "path": text, "value": text }));
    let expectation = object(json!({
        "sample": number,
        "events": number,
        "fields": { "type": "array", "items": field },
    }));
    let propose = object(json!({
        "action": { "type": "string", "enum": ["propose"] },
        "program": text,
        "expectations": { "type": "array", "items": expectation },
        "answer_to_reviewer": text,
    }));
    let give_up = object(json!({
        "action": { "type": "string", "enum": ["give_up"] },
        "reason": text,
    }));
    let schema = object(json!({ "answer": { "anyOf": [propose, give_up] } }));
    serde_json::from_value(schema).expect("it is an object")
}

/// Every property is required, and there are no others. Some providers accept nothing else.
pub(crate) fn object(properties: Value) -> Value {
    let properties = properties.as_object().expect("it is an object");
    let names: Vec<&String> = properties.keys().collect();
    json!({
        "type": "object",
        "required": names,
        "additionalProperties": false,
        "properties": properties,
    })
}
