//! The logs of one incident go through the whole pipeline, with one model for the investigation.

use std::sync::Arc;

use model_gateway::ModelProvider;
use serde_json::Value;
use verify::evaluation::{Model, world_with_model};
use verify::seeded_incidents::SeededIncident;

pub struct Trial {
    pub incident: SeededIncident,
    pub grade: Grade,
}

/// With the root cause of the report.
#[derive(Debug, PartialEq, Eq)]
pub enum Grade {
    Found(String),
    /// The evidence names it, but not the root cause. A person has to look.
    OnlyInEvidence(String),
    Missed(String),
    /// Inconclusive, unfinished, or no report at all. Each is honest.
    NoRootCause,
}

pub async fn investigate(
    incident: &SeededIncident,
    model: &Model,
    provider: Arc<dyn ModelProvider>,
) -> Grade {
    let sandbox = env!("CARGO_BIN_EXE_parser-sandbox");
    let tasks = ["investigate_simple", "investigate_complex"];
    let world = world_with_model(sandbox, &tasks, model, provider).await;
    for log in &incident.logs {
        world.send(log.source_id, log.body.clone()).await;
    }
    world.finish().await;
    let cases = world.get("/api/overview").await["cases"].take();
    let [case] = cases.as_array().unwrap().as_slice() else {
        panic!("{}: there is not one case: {cases:#}", incident.name);
    };
    let case_id = case["case"]["case_id"].as_str().unwrap();
    let case = world.get(&format!("/api/cases/{case_id}")).await;
    grade(&case["report"]["report"], &incident.must_name)
}

fn grade(report: &Value, must_name: &str) -> Grade {
    let names = |claim: &Value| {
        let claim = claim["claim"].as_str().unwrap().to_lowercase();
        claim.contains(&must_name.to_lowercase())
    };
    let Some(root_cause) = report.get("root_cause") else {
        return Grade::NoRootCause;
    };
    let claim = root_cause["claim"].as_str().unwrap().to_owned();
    if names(root_cause) {
        Grade::Found(claim)
    } else if report["evidence"].as_array().unwrap().iter().any(names) {
        Grade::OnlyInEvidence(claim)
    } else {
        Grade::Missed(claim)
    }
}
