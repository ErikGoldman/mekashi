use std::collections::BTreeSet;

use async_trait::async_trait;
use local_adapters::LocalSecrets;
use model_gateway::{ModelProvider, ProviderAnswer, Question, Usage, save_model};
use serde_json::{Map, Value, json};
use siem_contracts::interfaces::Kv;
use siem_contracts::query::quoted;
use siem_contracts::settings::find_record;
use siem_contracts::{
    Microusd, ModelFeature, RegisteredModel, Result, SchemaVersion, UntrustedContent, kv_keys,
};

pub const PROVIDER: &str = "pretend";

const NAME: &str = "pretend-model";
const PRETEND_START_CHARACTERS: usize = 10;
const CREDENTIAL: &str = "model-pretend-model-key";

/// Answers from a fixed rule, so that a person can follow a review, an investigation and a parser repair without an
/// account and without paying. No task has it until a person assigns it, because it knows nothing about attacks.
pub struct PretendModel;

#[async_trait]
impl ModelProvider for PretendModel {
    async fn ask(&self, _: &RegisteredModel, _: &str, question: &Question) -> ProviderAnswer {
        let usage = Usage {
            input_tokens: 0,
            output_tokens: 0,
        };
        match answer(question) {
            Some(output) => ProviderAnswer::Output { output, usage },
            None => ProviderAnswer::NoOutput {
                reason: "the pretend model does not know this task".to_owned(),
                usage,
            },
        }
    }
}

fn answer(question: &Question) -> Option<Map<String, Value>> {
    let asks_for = |field: &str| question.output_schema["properties"].get(field).is_some();
    let answer = if asks_for("ready") {
        json!({ "ready": true })
    } else if asks_for("verdict") {
        verdict(&read(question)?)?
    } else if asks_for("next") {
        json!({ "next": next_step(&read(question)?) })
    } else if asks_for("answer") {
        json!({ "answer": repair(&read(question)?)? })
    } else {
        return None;
    };
    serde_json::from_value(answer).ok()
}

fn read(question: &Question) -> Option<Vec<UntrustedContent>> {
    serde_json::from_str(&question.data).ok()
}

/// Two different rules about one entity are suspicious.
fn verdict(data: &[UntrustedContent]) -> Option<Value> {
    let signals = data.iter().filter(|entry| *entry.label == *"signal");
    let rules: BTreeSet<String> = signals
        .filter_map(|signal| {
            let signal: Value = serde_json::from_str(&signal.content).ok()?;
            Some(signal["rule"].as_str()?.to_owned())
        })
        .collect();
    let names = rules.iter().cloned().collect::<Vec<_>>().join(", ");
    Some(match rules.len() {
        0 | 1 => json!({
            "verdict": "do_not_escalate",
            "reason": format!("Pretend answer: only one rule matched ({names})"),
        }),
        _ => json!({
            "verdict": "escalate",
            "reason": format!("Pretend answer: different rules matched ({names})"),
        }),
    })
}

/// Looks at some events of the signals, and then blames the first rule.
fn next_step(data: &[UntrustedContent]) -> Value {
    let signals = rows_of(data, "result 0");
    let Some(first) = signals.first() else {
        return report(None, "No signal of the case is stored yet", &[]);
    };
    let events = rows_of(data, "result 1");
    if events.is_empty() && data.iter().all(|entry| *entry.label != *"result 1") {
        let ids = signals
            .iter()
            .filter_map(|signal| signal["first_event_ids"].as_array());
        let ids: Vec<String> = ids
            .flatten()
            .filter_map(Value::as_str)
            .map(quoted)
            .collect();
        let sql = format!(
            "SELECT event_time, source_id, entities, ocsf FROM events_current WHERE event_id IN ({}) \
             ORDER BY event_time LIMIT 20",
            ids.join(", ")
        );
        return json!({ "action": "query", "purpose": "See the first events of each signal", "sql": sql });
    }
    let rule = first["rule_id"].as_str().unwrap_or("an unknown rule");
    let cause = format!("Pretend answer: whatever made the rule {rule} match started this case");
    let evidence = format!(
        "The case has {} signals, and {} of their events are stored",
        signals.len(),
        events.len()
    );
    report(Some(&cause), &evidence, &[0, 1])
}

fn report(cause: Option<&str>, evidence: &str, results: &[u32]) -> Value {
    let evidence = match results {
        [] => json!([]),
        results => json!([{ "claim": evidence, "results": results }]),
    };
    json!({
        "action": "report",
        "root_cause": cause.map(|cause| json!({ "claim": cause, "results": [0] })),
        "evidence": evidence,
        "confidence": "low",
        "next_step": "Read the events yourself, because a pretend model understands nothing",
    })
}

/// Puts the text of each log that starts like the first sample into an event that says nothing more about it.
fn repair(data: &[UntrustedContent]) -> Option<Value> {
    let shown = |label: &str| data.iter().find(|entry| *entry.label == *label);
    let old_program = &shown("the parser")?.content;
    let text = body_of(shown("sample 0")?)?;
    let start: String = text.chars().take(PRETEND_START_CHARACTERS).collect();
    let start = serde_json::to_string(&start).expect("text is valid JSON");
    let program = format!(
        r#"# Pretend repair
if starts_with(string!(.body), {start}) {{
  [{{
    "event_time": parse_timestamp!(.received_at, "%+"),
    "ocsf": {{
      "category_uid": 0, "class_uid": 0, "activity_id": 0, "type_uid": 0, "severity_id": 1,
      "metadata": {{"version": "1.3.0", "product": {{"name": "unknown", "vendor_name": "unknown"}}}},
      "message": string!(.body)
    }},
    "unmapped": {{}}
  }}]
}} else {{
{old_program}
}}"#
    );
    let samples = data
        .iter()
        .filter(|entry| entry.label.starts_with("sample "));
    let expectations = samples.enumerate().filter_map(|(number, sample)| {
        let field = json!({ "event": 0, "path": "ocsf.message", "value": body_of(sample)? });
        Some(json!({ "sample": number, "events": 1, "fields": [field] }))
    });
    Some(json!({
        "action": "propose",
        "program": program,
        "expectations": expectations.collect::<Vec<_>>(),
    }))
}

fn body_of(sample: &UntrustedContent) -> Option<&str> {
    Some(sample.content.split_once("\nbody:\n")?.1)
}

/// The rows of a result, each by the names of its columns.
fn rows_of(data: &[UntrustedContent], label: &str) -> Vec<Value> {
    let Some(result) = data.iter().find(|entry| *entry.label == *label) else {
        return Vec::new();
    };
    let mut lines = result.content.lines();
    let columns = lines.find_map(|line| line.strip_prefix("columns: "));
    let columns: Vec<String> = columns
        .and_then(|columns| serde_json::from_str(columns).ok())
        .unwrap_or_default();
    let rows = lines.filter_map(|line| serde_json::from_str::<Vec<Value>>(line).ok());
    rows.map(|row| columns.iter().cloned().zip(row).collect())
        .collect()
}

/// Leaves it alone if it exists, because a person may have disabled it.
pub async fn install_pretend_model(kv: &dyn Kv, secrets: &LocalSecrets) -> Result<()> {
    let name = NAME.parse().expect("it is not empty");
    if find_record::<RegisteredModel>(kv, &kv_keys::model(&name))
        .await?
        .is_some()
    {
        return Ok(());
    }
    secrets.put(CREDENTIAL, "none").await?;
    let model = RegisteredModel {
        schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
        name,
        provider: PROVIDER.parse().expect("it is not empty"),
        model_id: "fixed-rule".parse().expect("it is not empty"),
        endpoint: "http://localhost".parse().expect("it is not empty"),
        credential_ref: CREDENTIAL.parse().expect("it is not empty"),
        input_microusd_per_million_tokens: Microusd(0),
        output_microusd_per_million_tokens: Microusd(0),
        context_limit_tokens: 1_000_000.try_into().expect("it is not zero"),
        features: vec![ModelFeature::StructuredOutput, ModelFeature::ToolUse],
        enabled: true,
        // It runs in this process, so nothing leaves the machine.
        may_receive_log_content: true,
    };
    save_model(kv, &model).await
}
