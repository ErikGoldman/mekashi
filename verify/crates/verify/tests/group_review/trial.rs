//! One group of weak signals goes through the pipeline, from the scorer on, with one model for the review.

use std::sync::Arc;

use model_gateway::ModelProvider;
use siem_contracts::interfaces::Queue;
use verify::evaluation::{Model, world_with_model};
use verify::weak_groups::WeakGroup;

pub struct Trial {
    pub group: WeakGroup,
    pub outcome: Outcome,
}

/// The other entities of the signals have groups too, and the model reviews each. A case about any of them brings
/// all their signals to people.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// With what the model wrote about it.
    Escalated(String),
    Dismissed(String),
    /// Some group has no verdict, and people see that.
    NotReviewed,
}

pub async fn review(group: &WeakGroup, model: &Model, provider: Arc<dyn ModelProvider>) -> Outcome {
    let sandbox = env!("CARGO_BIN_EXE_parser-sandbox");
    let world = world_with_model(sandbox, &["group_review"], model, provider).await;
    for signal in &group.signals {
        let body = serde_json::to_string(signal).unwrap();
        world.pipeline.queues.signals.send(&body).await.unwrap();
    }
    world.finish().await;
    let reviews = world
        .query(
            "SELECT max(math_score), arg_max(model_result, reviewed_at), arg_max(reason, reviewed_at)
             FROM group_reviews GROUP BY entity_type, entity_value, window_start",
        )
        .await;
    let with_result = |result: &str| {
        let reasons = reviews.iter().filter(|review| review[1] == result);
        let reasons = reasons.map(|review| review[2].as_str().unwrap().to_owned());
        reasons.collect::<Vec<_>>()
    };
    let name = &group.name;
    let is_weak = |score: &serde_json::Value| score.as_u64().unwrap() < 50;
    assert!(
        reviews.iter().all(|review| is_weak(&review[0])),
        "{name}: a group gets a case without a model"
    );
    let has_case = world.get("/api/overview").await["case_count"] != 0;
    let (escalated, dismissed) = (with_result("escalate"), with_result("do_not_escalate"));
    assert_eq!(has_case, !escalated.is_empty(), "{name}");
    if has_case {
        Outcome::Escalated(escalated.join(" / "))
    } else if !reviews.is_empty() && dismissed.len() == reviews.len() {
        Outcome::Dismissed(dismissed.join(" / "))
    } else {
        Outcome::NotReviewed
    }
}
