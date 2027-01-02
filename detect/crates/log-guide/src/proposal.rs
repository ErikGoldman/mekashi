use serde::Deserialize;
use serde_json::{Map, Value, json};

/// What a model answers, as it wrote it.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub(crate) enum ModelAnswer {
    Show(FoundLog),
    GiveUp { reason: String },
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct FoundLog {
    pub log: String,
    /// The texts in the log that say what happened.
    pub telling_values: Vec<String>,
    pub references: Vec<NamedPage>,
    pub doubts: String,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct NamedPage {
    pub url: String,
    pub quote: String,
}

/// None if nobody can read the answer.
pub(crate) fn read_answer(mut output: Map<String, Value>) -> Option<ModelAnswer> {
    serde_json::from_value(output.remove("example")?).ok()
}

pub(crate) fn schema() -> Map<String, Value> {
    let text = json!({ "type": "string" });
    let show = object(json!({
        "action": { "type": "string", "enum": ["show"] },
        "log": text,
        "telling_values": { "type": "array", "items": text },
        "references": { "type": "array", "items": object(json!({ "url": text, "quote": text })) },
        "doubts": text,
    }));
    let give_up = object(json!({
        "action": { "type": "string", "enum": ["give_up"] },
        "reason": text,
    }));
    let all = object(json!({ "example": { "anyOf": [show, give_up] } }));
    serde_json::from_value(all).expect("it is an object")
}

fn object(properties: Value) -> Value {
    let names: Vec<&String> = properties
        .as_object()
        .expect("properties are an object")
        .keys()
        .collect();
    json!({
        "type": "object",
        "required": names,
        "properties": properties,
        "additionalProperties": false,
    })
}
