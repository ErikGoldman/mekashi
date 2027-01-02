use std::sync::Arc;

use async_trait::async_trait;
use detect::{
    Rule, RuleTests, RuleTrials, StoredEvents, TestOutcome, TestResult, read_sigma_rule,
    starter_tests,
};
use serde_json::{Value, json};
use siem_contracts::testing::ManualClock;
use siem_contracts::{Event, SourceId, TimeWindow, TraceId};

use crate::signals::detecting_program;

/// A test must not depend on what has happened.
struct NothingHappened;

#[async_trait]
impl StoredEvents for NothingHappened {
    async fn in_window(
        &self,
        _: &SourceId,
        _: &TimeWindow,
        _: &TraceId,
    ) -> siem_contracts::Result<Vec<Event>> {
        panic!("nobody asks for stored events");
    }
}

async fn results(rule: &Rule, tests: &RuleTests) -> Vec<TestResult> {
    let now = "2026-02-01T00:00:00.000Z".parse().unwrap();
    let trials = RuleTrials {
        events: Arc::new(NothingHappened),
        clock: Arc::new(ManualClock::starting_at(&now)),
        program: detecting_program(),
    };
    trials.test(rule, tests).await.unwrap()
}

pub async fn failures(rule: &Rule, tests: &RuleTests) -> Vec<TestResult> {
    let results = results(rule, tests).await.into_iter();
    results.filter(|it| !it.is_passed()).collect()
}

fn trail_rule(actions: &str) -> Rule {
    read_sigma_rule(&format!(
        "title: x\nid: x\nlevel: low\nlogsource: {{ product: aws, service: cloudtrail }}\ndetection:\n  \
         s: {{ eventName: {actions} }}\n  refused: {{ errorCode|exists: true }}\n  condition: s and not refused\n"
    ))
    .unwrap()
}

fn trail_tests() -> RuleTests {
    starter_tests()
        .remove(&"aws_cloudtrail_stopped".parse().unwrap())
        .unwrap()
}

#[tokio::test]
async fn a_rule_that_is_too_narrow_or_too_wide_fails() {
    let tests = trail_tests();
    let failed = async |actions: &str| failures(&trail_rule(actions), &tests).await;
    assert_eq!(failed("[StopLogging, DeleteTrail]").await, []);

    let [narrow] = failed("StopLogging").await.try_into().unwrap();
    assert!(narrow.should_find);
    assert_eq!(narrow.outcome, TestOutcome::Wrong { signals: 0 });

    let [wide] = failed("'*'").await.try_into().unwrap();
    assert!(!wide.should_find);
    assert_eq!(wide.outcome, TestOutcome::Wrong { signals: 1 });
}

#[tokio::test]
async fn what_is_no_event_passes_no_test() {
    let good = trail_tests().finds[0].events[0].fields.clone();
    let mut incomplete = good.clone();
    incomplete.as_object_mut().unwrap().remove("class_uid");
    let once = |fields: Value| json!([{ "fields": fields }]);
    for (events, problem) in [
        (once(json!("a raw log")), "no JSON object"),
        (once(incomplete), "class_uid"),
        (json!([]), "0 events"),
        (json!([{ "fields": good, "times": 2_001 }]), "2001 events"),
    ] {
        let test = json!({ "about": "x", "events": events });
        let tests = json!({ "finds": [test], "ignores": [test] });
        let tests = serde_json::from_value(tests).unwrap();
        let results = results(&trail_rule("StopLogging"), &tests).await;
        assert_eq!(results.len(), 2);
        for result in &results {
            let is_invalid = matches!(&result.outcome, TestOutcome::Invalid { problem: it } if it.contains(problem));
            assert!(is_invalid, "{result:?}");
        }
    }
}
