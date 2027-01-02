use serde::Deserialize;
use serde_json::{Map, Value, json};
use siem_contracts::decisions::ModelVerdict;
use siem_contracts::{
    Id, Microusd, ModelInput, ModelRequest, ModelTask, SpendContext, Stage, TraceId,
    UntrustedContent,
};
use uuid::Uuid;

use crate::group::{GroupId, KnownSignal, LiveGroup};

const INSTRUCTIONS: &str = "\
You review security signals for a security team. Detection rules found the signals, and each says that a rule \
matched some logs. All of them are about the same entity in the same window of time. Their score is too low for \
an investigation, so decide whether a person or an agent should investigate the group anyway.

Escalate if the signals together look like a step of an attack, such as a login after many failures, a new \
permission or disabled logging. Escalate if you are not sure. Do not escalate if normal work explains all of them.

Give the reason in one or two short sentences that name the signals which decided it.";

/// Enough to see what the group is about. A group can remember hundreds.
pub(crate) const SIGNALS_SHOWN: usize = 50;
/// An attacker chooses some of the text, so it must not make the question long.
const CHARACTERS_SHOWN: usize = 500;
/// Most of it is room for the reasoning.
const MAX_OUTPUT_TOKENS: u64 = 4_000;
const ONE_DOLLAR: Microusd = Microusd(1_000_000);

/// `signals` are those that the group remembers, with the most severe first.
pub(crate) fn question(
    group: &GroupId,
    live: &LiveGroup,
    signals: &[KnownSignal],
    trace_id: &TraceId,
) -> ModelRequest {
    let about_group = json!({
        "entity_type": group.entity_type,
        "entity_value": group.entity_value,
        "window_start": group.window_start,
        "signal_counts": live.counts,
    });
    let mut untrusted = vec![untrusted_text("group", &about_group)];
    for signal in signals.iter().take(SIGNALS_SHOWN) {
        untrusted.push(untrusted_text("signal", &about(signal)));
    }
    ModelRequest {
        context: SpendContext {
            request_id: Id::try_from(Uuid::new_v4().to_string()).expect("hex digits and hyphens"),
            trace_id: trace_id.clone(),
            stage: Stage::Score,
            source_id: None,
        },
        purpose: ModelTask::GroupReview,
        input: ModelInput {
            instructions: INSTRUCTIONS.parse().expect("it is not empty"),
            untrusted,
        },
        output_schema: answer_schema(),
        max_output_tokens: MAX_OUTPUT_TOKENS.try_into().expect("it is not zero"),
        max_cost_microusd: ONE_DOLLAR,
        web: None,
        not_by: None,
    }
}

/// The entities show how the groups of a signal belong together.
fn about(signal: &KnownSignal) -> Value {
    let entities = signal
        .groups
        .iter()
        .map(|group| json!([group.entity_type, group.entity_value]));
    json!({
        "rule": signal.rule_id,
        "severity": signal.severity,
        "source": signal.source_id,
        "time": signal.event_time,
        "matched_events": signal.event_count,
        "entities": entities.collect::<Vec<_>>(),
    })
}

fn untrusted_text(label: &str, content: &Value) -> UntrustedContent {
    let content: String = content.to_string().chars().take(CHARACTERS_SHOWN).collect();
    UntrustedContent {
        label: label.parse().expect("it is not empty"),
        content,
    }
}

fn answer_schema() -> Map<String, Value> {
    let schema = json!({
        "type": "object",
        "properties": {
            "verdict": { "type": "string", "enum": ["escalate", "do_not_escalate"] },
            "reason": { "type": "string" },
        },
        "required": ["verdict", "reason"],
        "additionalProperties": false,
    });
    serde_json::from_value(schema).expect("it is an object")
}

#[derive(Deserialize)]
struct ModelAnswer {
    verdict: AnsweredVerdict,
    reason: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum AnsweredVerdict {
    Escalate,
    DoNotEscalate,
}

/// The verdict, and the reason for people. An answer that nobody can read is none.
pub(crate) fn read_answer(output: Map<String, Value>) -> (ModelVerdict, String) {
    match serde_json::from_value::<ModelAnswer>(Value::Object(output)) {
        Ok(answer) => {
            let verdict = match answer.verdict {
                AnsweredVerdict::Escalate => ModelVerdict::Escalate,
                AnsweredVerdict::DoNotEscalate => ModelVerdict::Dismiss,
            };
            (verdict, answer.reason)
        }
        Err(_) => (
            ModelVerdict::Nothing,
            "The answer of the model could not be read".to_owned(),
        ),
    }
}
