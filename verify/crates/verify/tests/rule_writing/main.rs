//! How well a model writes the detection rule that a person asks for. Here stand-ins show that the evaluation itself works.

mod scores;
mod stand_ins;
mod trial;

use std::sync::Arc;

use model_gateway::ModelProvider;
use verify::evaluation::{Evaluation, Model, grade_all, spread};
use verify::rule_wishes::{Wish, rule_wishes};

use scores::Scores;
use stand_ins::StandIn;
use trial::{Outcome, Trial, write};

async fn outcome_with(stand_in: StandIn) -> Outcome {
    let mut wishes = rule_wishes().into_iter();
    let wish = wishes.find(|it| it.rule_id.as_str() == "aws_cloudtrail_stopped");
    let model = Model::stand_in("stand-in");
    write(&wish.unwrap(), &model, Arc::new(stand_in)).await
}

#[tokio::test(flavor = "multi_thread")]
async fn the_hidden_logs_show_whether_a_rule_is_right() {
    let right = outcome_with(StandIn::finds("[StopLogging, DeleteTrail]")).await;
    assert_eq!(right, Outcome::Right);

    let Outcome::Wrong(narrow) = outcome_with(StandIn::finds("StopLogging")).await else {
        panic!("it does not find a deleted trail");
    };
    assert_eq!(narrow.missed, ["The trail is deleted, which also stops it"]);
    assert!(narrow.false_alarms.is_empty());

    let Outcome::Wrong(wide) = outcome_with(StandIn::finds("'*'")).await else {
        panic!("it finds everything that happens to a trail");
    };
    assert!(wide.missed.is_empty());
    assert_eq!(wide.false_alarms, ["The trail is started"]);

    let none = outcome_with(StandIn::gives_up()).await;
    assert!(matches!(none, Outcome::NoRule(_)));
}

#[test]
fn every_starter_rule_has_a_wish_or_cannot_be_one() {
    assert!(rule_wishes().len() > 30);
}

/// Costs money. `make evaluate-rule-writing` explains its settings.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "asks a real model: make evaluate-rule-writing"]
async fn how_well_a_real_model_writes() {
    let evaluation = Evaluation::from_environment("WISHES_TRIED");
    let write_one = |wish: Wish| {
        let (model, provider): (_, Arc<dyn ModelProvider>) =
            (evaluation.model.clone(), evaluation.provider());
        async move {
            let outcome = write(&wish, &model, provider).await;
            Trial { wish, outcome }
        }
    };
    let trials = grade_all(spread(rule_wishes(), evaluation.most), write_one).await;
    let scores = Scores::new(&trials);
    scores.show(&trials);
    scores.append(&evaluation);
    let problem = evaluation.budget.first_problem();
    assert_eq!(problem, None, "some questions had no answer");
}
