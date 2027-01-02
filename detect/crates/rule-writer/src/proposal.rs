use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::examples::Example;

/// What a model answers, as it wrote it.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub(crate) enum ModelAnswer {
    Propose(Proposal),
    GiveUp { reason: String },
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct Proposal {
    pub sigma: String,
    pub explanation: String,
    pub misses: String,
    pub examples: Vec<Example>,
}

/// None if nobody can read the answer.
pub(crate) fn read_answer(mut output: Map<String, Value>) -> Option<ModelAnswer> {
    serde_json::from_value(output.remove("rule")?).ok()
}

pub(crate) fn schema() -> Map<String, Value> {
    let text = json!({ "type": "string" });
    let log = object(json!({ "log": text, "times": { "type": "integer" } }));
    let example = object(json!({
        "what": text,
        "logs": { "type": "array", "items": log },
        "gives_signal": { "type": "boolean" },
    }));
    let propose = object(json!({
        "action": { "type": "string", "enum": ["propose"] },
        "sigma": text,
        "explanation": text,
        "misses": text,
        "examples": { "type": "array", "items": example },
    }));
    let give_up = object(json!({
        "action": { "type": "string", "enum": ["give_up"] },
        "reason": text,
    }));
    let schema = object(json!({ "rule": { "anyOf": [propose, give_up] } }));
    serde_json::from_value(schema).expect("it is an object")
}

/// Every property is required, and there are no others. Some providers accept nothing else.
fn object(properties: Value) -> Value {
    let properties = properties.as_object().expect("it is an object");
    let names: Vec<&String> = properties.keys().collect();
    json!({
        "type": "object",
        "required": names,
        "additionalProperties": false,
        "properties": properties,
    })
}
