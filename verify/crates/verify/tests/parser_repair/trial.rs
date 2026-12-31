//! One changed format goes through the whole pipeline: one model repairs the parser, and another one reviews it.

use std::sync::Arc;

use model_gateway::ModelProvider;
use serde_json::{Value, json};
use verify::changed_formats::ChangedFormat;
use verify::evaluation::{Model, assign_model, world_with_model};
use verify::world::World;

use crate::grade::{Grade, grade};

#[derive(Clone, Debug)]
pub struct Trial {
    pub grade: Grade,
    pub opinion: Opinion,
}

/// Of the reviewer, in the end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opinion {
    High,
    Medium,
    Low,
    StillObjects,
    /// Either no parser passed the checks, or the reviewer did not answer.
    None,
}

/// A person accepts whatever passed the checks. So the grade shows what the author can do, and whether the reviewer is right.
pub async fn repair_and_grade(
    format: &ChangedFormat,
    [author, reviewer]: &[Model; 2],
    provider: Arc<dyn ModelProvider>,
) -> Trial {
    let sandbox = env!("CARGO_BIN_EXE_parser-sandbox");
    let world = world_with_model(sandbox, &["parser_repair"], author, provider).await;
    assign_model(&world, "reviewer", reviewer, &["parser_review"]).await;
    let old = world.send(format.source_id, format.old_log.clone()).await;
    world.finish().await;
    let mut changed = Vec::new();
    for log in &format.changed_logs {
        changed.push(world.send(format.source_id, log.body.clone()).await);
    }
    // The repair comes at the end.
    world.finish().await;
    let opinion = accept_everything(&world, format.source_id).await;
    world.finish().await;
    Trial {
        grade: grade(&world, format, &old, &changed).await,
        opinion,
    }
}

async fn accept_everything(world: &World, source_id: &str) -> Opinion {
    let path = format!("/api/parsers/{source_id}");
    let parsers = world.get(&path).await;
    let Some(proposal) = parsers["proposals"].get(0) else {
        return Opinion::None;
    };
    let fingerprint = proposal["fingerprint"].as_str().expect("it is text");
    let accept = format!("{path}/proposals/{fingerprint}/accept");
    world.post(&accept, Value::Null).await;
    // Otherwise the logs wait for the next look at the source, half an hour after the last one.
    let replay = format!("{path}/replay");
    world.post(&replay, json!({ "days": 1 })).await;
    let review = &proposal["review"];
    match (review["agrees"].as_bool(), review["confidence"].as_str()) {
        (None, _) => Opinion::None,
        (Some(false), _) => Opinion::StillObjects,
        (_, Some("high")) => Opinion::High,
        (_, Some("medium")) => Opinion::Medium,
        _ => Opinion::Low,
    }
}
