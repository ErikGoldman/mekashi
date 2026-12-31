//! How well a model reviews groups of weak signals. Here stand-ins show that the evaluation itself works.

mod scores;
mod stand_ins;
mod trial;

use std::sync::Arc;

use model_gateway::ModelProvider;
use verify::evaluation::{Evaluation, Model, grade_all, spread};
use verify::weak_groups::{WeakGroup, weak_groups};

use scores::Scores;
use stand_ins::StandIn;
use trial::{Outcome, Trial, review};

async fn try_all(
    groups: Vec<WeakGroup>,
    model: Model,
    provider: impl Fn(&WeakGroup) -> Arc<dyn ModelProvider>,
) -> Vec<Trial> {
    let review_one = |group: WeakGroup| {
        let (model, provider) = (model.clone(), provider(&group));
        async move {
            let outcome = review(&group, &model, provider).await;
            Trial { group, outcome }
        }
    };
    grade_all(groups, review_one).await
}

/// All of them, because each has to be too weak for a case without a model.
#[tokio::test(flavor = "multi_thread")]
async fn a_model_that_knows_the_labels_has_full_marks() {
    let expert = |group: &WeakGroup| -> Arc<dyn ModelProvider> {
        Arc::new(StandIn::says(group.is_incident))
    };
    let trials = try_all(weak_groups(), Model::stand_in("stand-in"), expert).await;
    let scores = Scores::new(&trials);
    assert_eq!((scores.found, scores.incidents), (150, 150));
    assert_eq!((scores.false_alarms, scores.harmless), (0, 150));
    assert_eq!(scores.not_reviewed, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_model_that_is_always_wrong_has_none() {
    let wrong = |group: &WeakGroup| -> Arc<dyn ModelProvider> {
        Arc::new(StandIn::says(!group.is_incident))
    };
    let trials = try_all(spread(weak_groups(), 8), Model::stand_in("stand-in"), wrong).await;
    let scores = Scores::new(&trials);
    assert_eq!((scores.found, scores.false_alarms), (0, scores.harmless));
    assert!(scores.incidents > 0 && scores.harmless > 0);
}

/// The first requirement of the spec: no group is dismissed without a review.
#[tokio::test(flavor = "multi_thread")]
async fn a_group_without_an_answer_is_not_dismissed() {
    let silent = |_: &WeakGroup| -> Arc<dyn ModelProvider> { Arc::new(StandIn::is_down()) };
    let trials = try_all(
        spread(weak_groups(), 8),
        Model::stand_in("stand-in"),
        silent,
    )
    .await;
    assert!(trials.iter().all(|it| it.outcome == Outcome::NotReviewed));
}

/// Costs money. `make evaluate-group-review` explains its settings.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "asks a real model: make evaluate-group-review"]
async fn how_well_a_real_model_reviews() {
    let evaluation = Evaluation::from_environment("GROUPS_TRIED");
    let provider = |_: &WeakGroup| evaluation.provider();
    let groups = spread(weak_groups(), evaluation.most);
    let trials = try_all(groups, evaluation.model.clone(), provider).await;
    let scores = Scores::new(&trials);
    scores.show(&trials);
    scores.append(&evaluation);
    let problem = evaluation.budget.first_problem();
    assert_eq!(problem, None, "some questions had no answer");
}
