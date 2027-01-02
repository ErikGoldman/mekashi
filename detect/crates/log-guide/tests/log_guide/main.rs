//! A planned model finds logs, and planned pages are what it opened. The parser and the detector's program are the real ones.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use decision_programs::{ProgramClient, built_programs};
use detect::{RuleTrials, StoredEvents};
use log_guide::{Answer, ExampleWish, Found, GuideError, LogGuide, Trust};
use parsers::{LogReader, STARTER_PARSERS, Sandbox, install_starter_parsers, sample_logs};
use serde_json::{Value, json};
use siem_contracts::interfaces::Clock;
use siem_contracts::test_log::test_source;
use siem_contracts::testing::{FakeBudget, FakeModelGateway, ManualClock, MemoryKv};
use siem_contracts::{Event, Microusd, ModelTask, SourceId, TimeWindow, TraceId, WebPage};

const PAGE: &str =
    "https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_StopLogging.html";
const QUOTE: &str = "StopLogging suspends the recording of AWS API calls for the specified trail.";

#[derive(Default)]
struct LastDay(Mutex<Vec<Event>>);

#[async_trait]
impl StoredEvents for LastDay {
    async fn in_window(
        &self,
        _: &SourceId,
        _: &TimeWindow,
        _: &TraceId,
    ) -> siem_contracts::Result<Vec<Event>> {
        Ok(self.0.lock().unwrap().clone())
    }
}

struct World {
    guide: LogGuide,
    model: Arc<FakeModelGateway>,
    day: Arc<LastDay>,
    clock: Arc<ManualClock>,
}

impl World {
    async fn new() -> Self {
        let now = "2026-02-01T00:00:00.000Z".parse().unwrap();
        let clock = Arc::new(ManualClock::starting_at(&now));
        let kv = Arc::new(MemoryKv::new(clock.clone()));
        install_starter_parsers(&*kv).await.unwrap();
        let model = Arc::new(FakeModelGateway::new(Arc::<FakeBudget>::default()));
        let day = Arc::<LastDay>::default();
        let program = ProgramClient::of_stage(&built_programs(), Duration::from_secs(20));
        let sandbox = env!("CARGO_BIN_EXE_sandbox-for-log-guide-tests");
        let guide = LogGuide {
            kv,
            models: model.clone(),
            trials: RuleTrials {
                events: day.clone(),
                clock: clock.clone(),
                program: Arc::new(program),
            },
            sandbox: Sandbox::new(sandbox.into(), Vec::new()),
        };
        Self {
            guide,
            model,
            day,
            clock,
        }
    }

    fn plan(&self, example: Value, pages: &[(&str, &str)]) {
        let output = serde_json::from_value(json!({ "example": example })).unwrap();
        let page = |(url, text): &(&str, &str)| -> WebPage {
            serde_json::from_value(json!({ "url": url, "title": "StopLogging", "text": text }))
                .unwrap()
        };
        let pages = pages.iter().map(page).collect();
        let task = ModelTask::LogExamples;
        self.model
            .plan_output_with_pages(task, output, pages, Microusd(10));
    }

    async fn find(&self, source: &str) -> Result<Answer, GuideError> {
        self.guide.find_example(&wish(source)).await
    }
}

fn wish(source: &str) -> ExampleWish {
    let wish = json!({ "source_id": source, "wish": "Somebody turns off CloudTrail: \"now\"" });
    serde_json::from_value(wish).unwrap()
}

fn log(action: &str) -> String {
    json!({ "Records": [{
        "eventVersion": "1.11", "eventTime": "2026-01-31T12:00:00Z",
        "eventSource": "cloudtrail.amazonaws.com", "eventName": action, "awsRegion": "us-east-1",
        "userIdentity": { "type": "IAMUser", "userName": "alice" },
    }] })
    .to_string()
}

fn show(log: &str, telling: &str, quote: &str) -> Value {
    json!({
        "action": "show", "log": log, "telling_values": [telling], "doubts": "The user is made up.",
        "references": [{ "url": PAGE, "quote": quote }],
    })
}

#[tokio::test]
async fn a_log_with_a_page_becomes_a_rule_and_a_test() {
    let world = World::new().await;
    world.plan(
        show(&log("StopLogging"), "StopLogging", QUOTE),
        &[(PAGE, QUOTE)],
    );
    let answer = world.find("cloudtrail").await.unwrap();
    assert_eq!(answer.cost_microusd, Microusd(10));
    let Found::Example {
        events,
        evidence,
        rule,
        ..
    } = answer.found
    else {
        panic!("{answer:?}");
    };
    assert_eq!(evidence.trust, Trust::Documented, "{evidence:?}");
    assert!(evidence.made_up_values.contains(&"alice".to_owned()));
    assert_eq!(events[0]["api"]["operation"], "StopLogging");
    let rule = rule.unwrap();
    assert!(rule.contains("\"eventName\": \"StopLogging\""), "{rule}");
    detect::read_sigma_rule(&rule).unwrap();
}

/// The model says the same as above, and only the pages differ.
#[tokio::test]
async fn a_page_that_nobody_opened_proves_nothing() {
    let world = World::new().await;
    world.plan(show(&log("StopLogging"), "StopLogging", QUOTE), &[]);
    let answer = world.find("cloudtrail").await.unwrap();
    let Found::Example { evidence, .. } = answer.found else {
        panic!("{answer:?}");
    };
    assert_eq!(evidence.trust, Trust::Guess);
    assert!(!evidence.references[0].is_confirmed);
}

#[tokio::test]
async fn a_log_that_the_parser_cannot_read_is_never_shown() {
    let world = World::new().await;
    world.plan(show("StopLogging by alice", "StopLogging", QUOTE), &[]);
    world.plan(
        show(&log("StopLogging"), "StopLogging", QUOTE),
        &[(PAGE, QUOTE)],
    );
    let answer = world.find("cloudtrail").await.unwrap();
    assert!(matches!(answer.found, Found::Example { .. }));
    assert_eq!(answer.cost_microusd, Microusd(20));
    let second = world.model.requests().pop().unwrap().input.untrusted;
    let problem = second.iter().find(|it| *it.label == *"the problem");
    assert!(problem.unwrap().content.contains("cannot read"));

    world.plan(show("StopLogging", "StopLogging", QUOTE), &[]);
    world.plan(show("StopLogging", "StopLogging", QUOTE), &[]);
    let answer = world.find("cloudtrail").await.unwrap();
    assert!(matches!(answer.found, Found::Failed { .. }), "{answer:?}");
}

/// What the model searches for leaves the system.
#[tokio::test]
async fn the_model_sees_no_log_that_arrived() {
    let world = World::new().await;
    let source_id: SourceId = "cloudtrail".parse().unwrap();
    let guide = &world.guide;
    let reader = LogReader::open(&*guide.kv, &guide.sandbox, &source_id).await;
    let secret = log("GetObject").replace("alice", "mallory");
    let events = reader.unwrap().unwrap();
    let events = events.read(&[&secret], &world.clock.now()).await;
    *world.day.0.lock().unwrap() = events.unwrap().unwrap();

    world.plan(json!({ "action": "give_up", "reason": "no" }), &[]);
    let answer = world.find("cloudtrail").await.unwrap();
    assert!(matches!(answer.found, Found::GaveUp { .. }));
    let asked = world.model.requests().pop().unwrap();
    assert!(asked.web.is_some());
    let asked = serde_json::to_string(&asked).unwrap();
    assert!(!asked.contains("mallory"));

    let fields = guide.fields(&source_id).await.unwrap();
    assert_eq!(fields.recent_events, 1);
    let named = |name: &str| {
        let mut fields = fields.fields.iter();
        fields.find(|it| it.field.name.as_deref() == Some(name))
    };
    let user = named("userIdentity.userName").unwrap();
    assert_eq!(
        (&user.field.example, user.is_recent),
        (&Some(json!("mallory")), true)
    );
    assert!(!named("requestParameters.userName").unwrap().is_recent);
}

#[tokio::test]
async fn every_starter_source_has_a_type_with_fields() {
    let world = World::new().await;
    let types = world.guide.log_types().await.unwrap();
    let listed: Vec<&str> = types.iter().map(|it| it.source_id.as_str()).collect();
    for starter in &STARTER_PARSERS {
        // The system tests itself with its own logs. They are no business of people who write rules.
        let is_for_people = starter.source_id != test_source().as_str();
        assert_eq!(listed.contains(&starter.source_id), is_for_people);
    }
    for log_type in &types {
        let source_id = &log_type.source_id;
        assert!(!log_type.about.is_empty(), "{source_id} has no description");
        let fields = world.guide.fields(source_id).await.unwrap().fields;
        assert!(fields.iter().any(|it| it.field.example.is_some()));
        let can_be_named = fields.iter().any(|it| it.field.name.is_some());
        assert_eq!(can_be_named, log_type.logsource.is_some(), "{source_id}");
    }
    let google = world
        .guide
        .fields(&"google_workspace".parse().unwrap())
        .await;
    let google = google.unwrap().fields;
    let parameter = google
        .iter()
        .find(|it| it.field.name.as_deref() == Some("parameters.affected_email_address"));
    assert!(parameter.is_some());
}

/// A name that the page shows and that the detector does not understand would only waste the time of a person.
#[tokio::test]
async fn a_rule_understands_every_name_that_is_shown() {
    let world = World::new().await;
    for log_type in world.guide.log_types().await.unwrap() {
        let Some(logsource) = log_type.logsource else {
            continue;
        };
        let fields = world.guide.fields(&log_type.source_id).await.unwrap();
        for name in fields.fields.iter().filter_map(|it| it.field.name.as_ref()) {
            let sigma = format!(
                "title: x\nid: x\nlevel: low\nlogsource: {logsource}\ndetection:\n  s: {{ {}: x }}\n  condition: s\n",
                json!(name)
            );
            let rule = detect::read_sigma_rule(&sigma);
            assert!(rule.is_ok(), "{name}: {rule:?}");
        }
    }
}

#[tokio::test]
async fn a_start_of_a_rule_finds_a_line_of_text() {
    let world = World::new().await;
    let source_id: SourceId = "syslog".parse().unwrap();
    let samples = sample_logs(&source_id).unwrap();
    let failed = samples
        .iter()
        .map(|it| it.text())
        .find(|it| it.contains("Failed password for"));
    world.plan(show(&failed.unwrap(), "Failed password for", ""), &[]);
    let answer = world.find("syslog").await.unwrap();
    let Found::Example {
        rule: Some(rule), ..
    } = answer.found
    else {
        panic!("{answer:?}");
    };
    assert!(
        rule.contains("\"message|contains\": \"Failed password for\""),
        "{rule}"
    );
}

/// In a rule, a star stands for anything.
#[tokio::test]
async fn a_text_with_a_wildcard_starts_no_rule() {
    let world = World::new().await;
    world.plan(show(&log("Stop*?"), "Stop*?", ""), &[]);
    world.plan(show(&log("Stop?"), "Stop?", ""), &[]);
    for _ in 0..2 {
        let answer = world.find("cloudtrail").await.unwrap();
        assert!(
            matches!(answer.found, Found::Example { rule: None, .. }),
            "{answer:?}"
        );
    }
}

#[tokio::test]
async fn without_a_model_or_a_parser_nobody_is_asked() {
    let world = World::new().await;
    let error = world.find("unknown").await.unwrap_err();
    assert!(matches!(error, GuideError::NoParser(_)));
    world.model.remove_models(ModelTask::LogExamples);
    let error = world.find("cloudtrail").await.unwrap_err();
    assert!(error.to_string().contains("Assign one"), "{error}");
}
