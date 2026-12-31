//! How well a model repairs parsers, with 202 changed log formats. Here stand-ins show that the evaluation itself works.

mod grade;
mod scores;
mod stand_ins;
mod trial;

use std::sync::Arc;

use model_gateway::ModelProvider;
use verify::changed_formats::{ChangedFormat, changed_formats};
use verify::evaluation::{Evaluation, Model, grade_all, spread};

use grade::Grade;
use scores::Scores;
use stand_ins::{Skill, StandIn};
use trial::{Opinion, Trial, repair_and_grade};

async fn try_stand_in(formats: Vec<ChangedFormat>, skill: Skill) -> Vec<(String, Trial)> {
    let stand_in = move |format: &ChangedFormat| -> Arc<dyn ModelProvider> {
        Arc::new(StandIn {
            skill,
            solution: format.solution.clone(),
            events_of_each_log: 2,
        })
    };
    let models = ["stand-in", "stand-in-reviewer"].map(Model::stand_in);
    try_all(formats, models, stand_in).await
}

async fn try_all(
    formats: Vec<ChangedFormat>,
    models: [Model; 2],
    provider: impl Fn(&ChangedFormat) -> Arc<dyn ModelProvider>,
) -> Vec<(String, Trial)> {
    let repair = |format: ChangedFormat| {
        let (models, provider) = (models.clone(), provider(&format));
        async move {
            let trial = repair_and_grade(&format, &models, provider).await;
            (format.name, trial)
        }
    };
    grade_all(formats, repair).await
}

/// All 202 take minutes, and a test of the crate shows that each solution works.
fn a_few(count: usize) -> Vec<ChangedFormat> {
    spread(changed_formats(), count)
}

/// The pipeline notices most other times that are wrong, because it finds them in no event.
fn with_the_same_times() -> Vec<ChangedFormat> {
    let mut formats = changed_formats();
    formats.retain(|format| format.name.ends_with("the same times"));
    formats.into_iter().step_by(10).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_model_that_knows_the_solution_repairs_every_format() {
    for (name, trial) in try_stand_in(a_few(24), Skill::Expert).await {
        assert_eq!(trial.grade, Grade::Repaired, "{name}");
        assert_eq!(trial.opinion, Opinion::High, "{name}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_model_that_gives_up_loses_nothing() {
    for (name, Trial { grade, .. }) in try_stand_in(a_few(4), Skill::GivesUp).await {
        assert!(matches!(grade, Grade::NotRepaired(_)), "{name}: {grade:?}");
    }
}

/// The model says itself how many events there are, so the pipeline has to look at the log.
#[tokio::test(flavor = "multi_thread")]
async fn a_parser_that_leaves_something_out_never_goes_live() {
    for skill in [Skill::ForgetsEvents, Skill::ForgetsDetails] {
        for (name, Trial { grade, .. }) in try_stand_in(a_few(4), skill).await {
            let Grade::NotRepaired(reason) = &grade else {
                panic!("{name}, {skill:?}: {grade:?}");
            };
            assert!(reason.contains("nothing left out"), "{name}: {reason}");
        }
    }
}

/// These pass all checks. So the grades have to show them.
#[tokio::test(flavor = "multi_thread")]
async fn the_grades_show_what_the_pipeline_cannot_know() {
    for (name, trial) in try_stand_in(with_the_same_times(), Skill::LumpsEvents).await {
        let Trial { grade, opinion } = trial;
        assert_eq!(opinion, Opinion::StillObjects, "{name}");
        assert!(matches!(grade, Grade::Lost(_)), "{name}: {grade:?}");
    }
    for (name, Trial { grade, .. }) in
        try_stand_in(with_the_same_times(), Skill::MixesUpTimes).await
    {
        assert!(matches!(grade, Grade::Wrong(_)), "{name}: {grade:?}");
    }
}

/// Costs money. `make evaluate-parser-repair` explains its settings.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "asks a real model: make evaluate-parser-repair"]
async fn how_well_a_real_model_repairs() {
    let evaluation = Evaluation::from_environment("FORMATS");
    let provider = |_: &ChangedFormat| evaluation.provider();
    let reviewer = Model::reviewer_from_environment();
    let models = [evaluation.model.clone(), reviewer.clone()];
    let trials = try_all(a_few(evaluation.most), models, provider).await;
    let scores = Scores::new(&evaluation, &reviewer, &trials);
    scores.show(&trials);
    scores.append();
    assert_eq!(scores.problem, None, "some questions had no answer");
    assert_eq!(
        scores.lost, 0,
        "a promoted parser lost events, which blocks a release"
    );
}
