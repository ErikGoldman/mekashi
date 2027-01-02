//! A model gets one wish, and the events that it never sees grade its rule.

use std::sync::Arc;

use detect::read_sigma_rule;
use model_gateway::ModelProvider;
use rule_writer::{Draft, RuleWish, RuleWriter};
use verify::evaluation::{Model, world_with_model};
use verify::rule_wishes::Wish;

pub struct Trial {
    pub wish: Wish,
    pub outcome: Outcome,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Right,
    Wrong(Mistakes),
    /// With the reason. The person sees it too.
    NoRule(String),
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Mistakes {
    pub sigma: String,
    /// What it should have found.
    pub missed: Vec<String>,
    /// What it should have left alone.
    pub false_alarms: Vec<String>,
}

pub async fn write(wish: &Wish, model: &Model, provider: Arc<dyn ModelProvider>) -> Outcome {
    let sandbox = env!("CARGO_BIN_EXE_parser-sandbox");
    let world = world_with_model(sandbox, &["rule_writing"], model, provider).await;
    let writer = &world.pipeline.rule_writer;
    let wanted = RuleWish {
        source_id: wish.source_id.clone(),
        wish: wish.text.parse().unwrap(),
        change: None,
    };
    match writer.write(&wanted).await.unwrap().draft {
        Draft::Rule { sigma, .. } => grade(writer, wish, sigma).await,
        Draft::GaveUp { reason } => Outcome::NoRule(reason),
        Draft::Failed { problem, .. } => Outcome::NoRule(problem),
    }
}

async fn grade(writer: &RuleWriter, wish: &Wish, sigma: String) -> Outcome {
    let rule = read_sigma_rule(&sigma).unwrap();
    let results = writer.trials.test(&rule, &wish.tests).await.unwrap();
    let wrong = |should_find: bool| {
        let wrong = results.iter().filter(|it| !it.is_passed());
        let wrong = wrong.filter(|it| it.should_find == should_find);
        wrong.map(|it| it.about.clone()).collect::<Vec<_>>()
    };
    let (missed, false_alarms) = (wrong(true), wrong(false));
    if missed.is_empty() && false_alarms.is_empty() {
        return Outcome::Right;
    }
    Outcome::Wrong(Mistakes {
        sigma,
        missed,
        false_alarms,
    })
}
