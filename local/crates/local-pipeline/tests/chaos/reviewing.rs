//! The models in the lab, how they review weak groups, and what must be known about them in the end.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use model_gateway::{ModelProvider, ProviderAnswer, Question, Usage, save_model};
use score::ScoreReader;
use serde_json::{Value, json};
use siem_contracts::interfaces::{Clock, Kv};
use siem_contracts::settings::save_record;
use siem_contracts::table_parts::TablePart;
use siem_contracts::testing::{Chaos, ManualClock};
use siem_contracts::{RegisteredModel, TableName, TaskAssignment, UntrustedContent, kv_keys};

use crate::investigating::{COST_OF_A_STEP, investigation_step, next_step};
use crate::journal::{AskedQuestion, Journal};
use crate::repairing::{is_a_parser_review, is_about_a_parser, opinion, proposed_parser};
use crate::{MINUTE_MS, World};

const PROVIDER: &str = "lab";
const REVIEWER: &str = "lab-reviewer";
const INVESTIGATOR: &str = "lab-investigator";
const MICROUSD_PER_OUTPUT_TOKEN: u64 = 100;
/// The question shows no more signals.
const SIGNALS_SHOWN: usize = 50;

/// The model wants a case for these, whatever their score is.
pub fn is_suspicious(entity: &str) -> bool {
    entity == "carol"
}

struct ModelInTheLab {
    chaos: Arc<Chaos>,
    clock: Arc<ManualClock>,
    journal: Arc<Journal>,
}

pub fn models_in_the_lab(
    world: &World,
    chaos: &Arc<Chaos>,
) -> BTreeMap<String, Arc<dyn ModelProvider>> {
    let model = ModelInTheLab {
        chaos: chaos.clone(),
        clock: world.clock.clone(),
        journal: world.journal.clone(),
    };
    BTreeMap::from([(
        PROVIDER.to_owned(),
        Arc::new(model) as Arc<dyn ModelProvider>,
    )])
}

#[async_trait]
impl ModelProvider for ModelInTheLab {
    async fn ask(&self, _: &RegisteredModel, _: &str, question: &Question) -> ProviderAnswer {
        let has_arrived = AtomicBool::new(false);
        let work = async {
            has_arrived.store(true, Ordering::Relaxed);
            Ok(self.answer(question))
        };
        let answered = self.chaos.around("a model: ask", work).await;
        answered.unwrap_or_else(|error| {
            let reason = error.to_string();
            match has_arrived.into_inner() {
                true => ProviderAnswer::Lost { reason },
                false => ProviderAnswer::Down { reason },
            }
        })
    }
}

impl ModelInTheLab {
    fn answer(&self, question: &Question) -> ProviderAnswer {
        let now = self.clock.now().unix_ms().unwrap();
        let (output, output_tokens) = match investigation_step(question, now) {
            Some(step) => {
                self.journal.investigations.asked(step);
                let tokens = COST_OF_A_STEP / MICROUSD_PER_OUTPUT_TOKEN;
                (next_step(question), tokens)
            }
            None if is_about_a_parser(question) => {
                self.journal.repairs.asked(now);
                (proposed_parser(question), 1)
            }
            None if is_a_parser_review(question) => (opinion(question), 1),
            None => (self.review(question, now), 1),
        };
        ProviderAnswer::Output {
            pages: Vec::new(),
            output: serde_json::from_value(output).unwrap(),
            usage: Usage {
                input_tokens: 0,
                output_tokens,
                searches: 0,
            },
        }
    }

    fn review(&self, question: &Question, at_unix_ms: i64) -> Value {
        let shown: Vec<UntrustedContent> = serde_json::from_str(&question.data).unwrap();
        let group: Value = serde_json::from_str(&shown[0].content).unwrap();
        let entity = group["entity_value"].as_str().unwrap();
        self.journal.questions.asked(AskedQuestion {
            entity: entity.to_owned(),
            window_start: group["window_start"].as_str().unwrap().to_owned(),
            signal_count: shown.len() - 1,
            at_unix_ms,
        });
        let verdict = match is_suspicious(entity) {
            true => "escalate",
            false => "do_not_escalate",
        };
        json!({ "verdict": verdict, "reason": "the lab says so" })
    }
}

/// The one for investigations costs so much that a case reaches its limit.
pub async fn assign_models(world: &World) {
    world.secrets.insert("lab-key", "secret");
    for (name, microusd_per_output_token) in
        [(REVIEWER, 1), (INVESTIGATOR, MICROUSD_PER_OUTPUT_TOKEN)]
    {
        let model = json!({
            "schema_version": 1, "name": name, "provider": PROVIDER, "model_id": name,
            "endpoint": "https://lab.example", "credential_ref": "lab-key",
            "input_microusd_per_million_tokens": 1_000_000,
            "output_microusd_per_million_tokens": microusd_per_output_token * 1_000_000,
            "context_limit_tokens": 1_000_000, "features": ["structured_output", "tool_use"],
            "enabled": true, "may_receive_log_content": true,
        });
        let model: RegisteredModel = serde_json::from_value(model).unwrap();
        save_model(&world.editor(), &model).await.unwrap();
    }
    for (task, model) in [
        ("group_review", REVIEWER),
        ("parser_repair", REVIEWER),
        ("parser_review", INVESTIGATOR),
        ("investigate_simple", INVESTIGATOR),
        ("investigate_complex", INVESTIGATOR),
    ] {
        let assignment = json!({ "schema_version": 1, "task": task, "primary": model });
        let assignment: TaskAssignment = serde_json::from_value(assignment).unwrap();
        let key = kv_keys::task_assignment(assignment.task);
        save_record(&*world.kv, &key, &assignment).await.unwrap();
    }
}

/// How many groups have changed since a review looked at them.
pub async fn waiting_reviews(world: &World) -> usize {
    let requests = world.kv.query("review_request", "", None, usize::MAX);
    let requests = requests.await.unwrap().records;
    let is_waiting = |value: &str| {
        let request: Value = serde_json::from_str(value).unwrap();
        request["is_waiting"] == true
    };
    requests
        .iter()
        .filter(|record| is_waiting(&record.value))
        .count()
}

pub async fn check_reviews(world: &World) {
    let questions = world.journal.questions.all();
    let mut asked: BTreeMap<(&str, &str), Vec<&AskedQuestion>> = BTreeMap::new();
    for question in &questions {
        let group = (&*question.entity, &*question.window_start);
        asked.entry(group).or_default().push(question);
    }
    for (group, questions) in &asked {
        for pair in questions.windows(2) {
            let pause = pair[1].at_unix_ms - pair[0].at_unix_ms;
            assert!(pause >= 5 * MINUTE_MS, "{group:?} was reviewed too often");
        }
    }
    let rows = world
        .tables
        .rows(TablePart::first_of(TableName::GroupReviews));
    let mut weak: BTreeSet<[&str; 3]> = BTreeSet::new();
    for row in &rows {
        let group = ["entity_type", "entity_value", "window_start"];
        weak.insert(group.map(|field| row[field].as_str().unwrap()));
    }
    for [entity_type, entity, start] in weak {
        let (type_, value) = (entity_type.parse().unwrap(), entity.parse().unwrap());
        let window_start = start.parse().unwrap();
        let reader = ScoreReader(&*world.kv);
        let group = reader.group(&type_, &value, &window_start).await.unwrap();
        if group.case_id.is_some() {
            continue;
        }
        let counts = group.counts;
        let all = usize::try_from(counts.low + counts.medium + counts.high).unwrap();
        let shown = asked[&(entity, start)]
            .iter()
            .map(|it| it.signal_count)
            .max();
        let expected = all.min(SIGNALS_SHOWN);
        assert_eq!(
            shown,
            Some(expected),
            "no model saw all of {entity} on {start}"
        );
    }
}
