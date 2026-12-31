//! How well a model finds the root cause of a case. Here stand-ins show that the evaluation itself works.

mod scores;
mod stand_ins;
mod trial;

use std::sync::Arc;

use model_gateway::ModelProvider;
use verify::evaluation::{Evaluation, Model, grade_all, spread};
use verify::seeded_incidents::{SeededIncident, seeded_incidents};

use scores::Scores;
use stand_ins::StandIn;
use trial::{Grade, Trial, investigate};

async fn try_all(
    incidents: Vec<SeededIncident>,
    model: Model,
    provider: impl Fn(&SeededIncident) -> Arc<dyn ModelProvider>,
) -> Vec<Trial> {
    let investigate_one = |incident: SeededIncident| {
        let (model, provider) = (model.clone(), provider(&incident));
        async move {
            let grade = investigate(&incident, &model, provider).await;
            Trial { incident, grade }
        }
    };
    grade_all(incidents, investigate_one).await
}

/// All of them, so the logs have each answer, and the investigator can find it.
#[tokio::test(flavor = "multi_thread")]
async fn a_model_that_asks_the_right_question_finds_every_root_cause() {
    let expert = |incident: &SeededIncident| -> Arc<dyn ModelProvider> {
        Arc::new(StandIn::Asks(incident.solution.clone()))
    };
    for trial in try_all(seeded_incidents(), Model::stand_in("stand-in"), expert).await {
        let Trial { incident, grade } = trial;
        assert!(
            matches!(grade, Grade::Found(_)),
            "{}: {grade:?}",
            incident.name
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn whoever_only_repeats_the_signals_finds_none() {
    let lazy = |_: &SeededIncident| -> Arc<dyn ModelProvider> { Arc::new(StandIn::RepeatsSignals) };
    for trial in try_all(seeded_incidents(), Model::stand_in("stand-in"), lazy).await {
        let Trial { incident, grade } = trial;
        assert!(
            matches!(grade, Grade::Missed(_)),
            "{}: {grade:?}",
            incident.name
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_case_without_an_answer_has_no_root_cause() {
    let silent = |_: &SeededIncident| -> Arc<dyn ModelProvider> { Arc::new(StandIn::IsDown) };
    let few = spread(seeded_incidents(), 5);
    let trials = try_all(few, Model::stand_in("stand-in"), silent).await;
    assert!(trials.iter().all(|it| it.grade == Grade::NoRootCause));
}

/// Costs money. `make evaluate-investigation` explains its settings.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "asks a real model: make evaluate-investigation"]
async fn how_well_a_real_model_investigates() {
    let evaluation = Evaluation::from_environment("INCIDENTS_TRIED");
    let provider = |_: &SeededIncident| evaluation.provider();
    let incidents = spread(seeded_incidents(), evaluation.most);
    let trials = try_all(incidents, evaluation.model.clone(), provider).await;
    let scores = Scores::new(&trials);
    scores.show(&trials);
    scores.append(&evaluation);
    let problem = evaluation.budget.first_problem();
    assert_eq!(problem, None, "some questions had no answer");
}
