use serde::Deserialize;
use serde_json::{Map, Value, json};
use siem_contracts::decisions::DraftReport;
use siem_contracts::{Confidence, NonEmptyText};

/// What a model wants, as it wrote it.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub(crate) enum NextStep {
    Query(WantedQuery),
    GoDeeper { reason: String },
    Report(WrittenReport),
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct WantedQuery {
    pub purpose: String,
    pub sql: NonEmptyText,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct WrittenReport {
    pub root_cause: Option<WrittenClaim>,
    pub evidence: Vec<WrittenClaim>,
    pub confidence: Confidence,
    pub next_step: NonEmptyText,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct WrittenClaim {
    pub claim: NonEmptyText,
    /// The numbers of the results that support it.
    pub results: Vec<u32>,
}

impl WrittenReport {
    pub fn draft(&self) -> DraftReport {
        let claims = self.root_cause.iter().chain(&self.evidence);
        DraftReport {
            names_root_cause: self.root_cause.is_some(),
            claims: claims.map(|claim| claim.results.clone()).collect(),
        }
    }
}

/// None if nobody can read the answer.
pub(crate) fn read_next_step(mut output: Map<String, Value>) -> Option<NextStep> {
    serde_json::from_value(output.remove("next")?).ok()
}

/// The last answer is of no use unless it is a report.
pub(crate) fn schema(can_go_deeper: bool, is_last: bool) -> Map<String, Value> {
    let query = step(
        "query",
        json!({ "purpose": { "type": "string" }, "sql": { "type": "string" } }),
    );
    let go_deeper = step("go_deeper", json!({ "reason": { "type": "string" } }));
    let claim = object(json!({
        "claim": { "type": "string" },
        "results": { "type": "array", "items": { "type": "integer" } },
    }));
    let report = step(
        "report",
        json!({
            "root_cause": { "anyOf": [claim, { "type": "null" }] },
            "evidence": { "type": "array", "items": claim },
            "confidence": { "type": "string", "enum": ["low", "medium", "high"] },
            "next_step": { "type": "string" },
        }),
    );
    let mut steps = vec![report];
    if !is_last {
        steps.push(query);
        steps.extend(can_go_deeper.then_some(go_deeper));
    }
    let schema = object(json!({ "next": { "anyOf": steps } }));
    serde_json::from_value(schema).expect("it is an object")
}

fn step(action: &str, mut properties: Value) -> Value {
    properties["action"] = json!({ "type": "string", "enum": [action] });
    object(properties)
}

/// Every property is required, and there are no others. Some providers accept nothing else.
fn object(properties: Value) -> Value {
    let names: Vec<&String> = properties
        .as_object()
        .expect("it is an object")
        .keys()
        .collect();
    json!({
        "type": "object",
        "required": names,
        "additionalProperties": false,
        "properties": properties,
    })
}
