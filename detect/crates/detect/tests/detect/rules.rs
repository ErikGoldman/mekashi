use std::sync::Arc;

use detect::{
    RuleBook, RuleError, RuleTest, RuleTests, RuleTrials, TestEvent, Trial, starter_rules,
};
use serde_json::json;
use siem_contracts::identity::sha256;
use siem_contracts::testing::{FaultTiming, ManualClock, test_editor};
use siem_contracts::{ErrorKind, Event, Id, SettingEditor, Signal, Timestamp};

use crate::sent;
use crate::signals::{Detection, detecting_program, golden_cloudtrail};

const SIGMA: &str = "
title: Somebody lists machines
id: list-machines
level: high
logsource: { product: aws, service: cloudtrail }
detection:
  selection:
    eventName: DescribeInstances
  condition: selection
";

struct Book {
    detection: Detection,
    clock: Arc<ManualClock>,
    trials: RuleTrials,
}

impl Book {
    /// Two hours after an event of its own rule and one of a starter rule.
    async fn new() -> Self {
        let detection = Detection::new();
        detection.commit(golden_cloudtrail()[..2].to_vec()).await;
        let noon = "2026-01-15T12:00:00.000Z".parse().unwrap();
        let clock = Arc::new(ManualClock::starting_at(&noon));
        Self {
            trials: RuleTrials {
                events: detection.events.clone(),
                clock: clock.clone(),
                program: detecting_program(),
            },
            detection,
            clock,
        }
    }

    fn editor(&self) -> SettingEditor<'_> {
        test_editor(&*self.rules().kv, &*self.clock)
    }

    fn rules(&self) -> &RuleBook {
        &self.detection.detector.rules
    }

    async fn save(&self, sigma: &str) -> Result<u64, RuleError> {
        let trial = self.try_out(sigma).await;
        Ok(self
            .rules()
            .save(&self.editor(), trial, RuleTests::default())
            .await?
            .rule_version
            .get())
    }

    async fn try_out(&self, sigma: &str) -> Trial {
        self.trials.run(sigma).await.unwrap()
    }

    /// The rules and versions of the signals about the first golden raw file.
    async fn found(&self) -> Vec<(String, u64)> {
        let first: &Event = &golden_cloudtrail()[0];
        let disposition = self.detection.detect(&first.raw_object_id).await;
        assert_eq!(disposition.succeeded, ["m"]);
        let signals: Vec<Signal> = sent(&self.detection.signals).await;
        let mut found: Vec<_> = signals
            .iter()
            .map(|signal| (signal.rule_id.to_string(), signal.rule_version.get()))
            .collect();
        found.sort();
        found
    }
}

fn own(version: u64) -> (String, u64) {
    ("sigma_list-machines".to_owned(), version)
}

fn starter() -> (String, u64) {
    ("aws_cloudtrail_stopped".to_owned(), 2)
}

fn id(text: &str) -> Id {
    text.parse().unwrap()
}

#[tokio::test]
async fn a_saved_rule_is_used_for_the_next_message() {
    let book = Book::new().await;
    assert_eq!(book.found().await, [starter()]);
    assert_eq!(book.save(SIGMA).await.unwrap(), 1);
    assert_eq!(book.found().await, [starter(), own(1)]);
    let known = book.rules().rules().await.unwrap();
    assert_eq!(known.len(), starter_rules().len() + 1);
    assert_eq!(known.last().unwrap().sigma.as_deref(), Some(SIGMA));
}

#[tokio::test]
async fn only_a_change_gives_a_new_version() {
    let book = Book::new().await;
    book.save(SIGMA).await.unwrap();
    assert_eq!(book.save(SIGMA).await.unwrap(), 1);
    // A comment does not change what the rule finds.
    assert_eq!(book.save(&format!("{SIGMA}# Why?\n")).await.unwrap(), 1);
    let severe = SIGMA.replace("level: high", "level: critical");
    assert_eq!(book.save(&severe).await.unwrap(), 2);
    // The first form again is a third version, because signals of the first one can still be on their way.
    assert_eq!(book.save(SIGMA).await.unwrap(), 3);
    assert_eq!(book.found().await, [starter(), own(3)]);
}

#[tokio::test]
async fn a_rule_that_is_off_finds_nothing_and_keeps_its_version() {
    let book = Book::new().await;
    book.save(SIGMA).await.unwrap();
    for rule_id in ["sigma_list-machines", "aws_cloudtrail_stopped"] {
        book.rules()
            .switch(&book.editor(), &id(rule_id), false)
            .await
            .unwrap();
    }
    assert_eq!(book.found().await, []);
    // A change does not switch it on.
    let severe = SIGMA.replace("level: high", "level: critical");
    assert_eq!(book.save(&severe).await.unwrap(), 2);
    assert_eq!(book.found().await, []);
    book.rules()
        .switch(&book.editor(), &id("sigma_list-machines"), true)
        .await
        .unwrap();
    assert_eq!(book.found().await, [own(2)]);
    let unknown = book
        .rules()
        .switch(&book.editor(), &id("nobody"), false)
        .await;
    assert!(matches!(unknown, Err(RuleError::Unknown)));
}

#[tokio::test]
async fn a_trial_shows_what_the_last_day_had() {
    let book = Book::new().await;
    let trial = book.try_out(SIGMA).await;
    assert_eq!(
        (trial.events, trial.matches, trial.examples.len()),
        (2, 1, 1)
    );
    assert_eq!(
        book.rules().rules().await.unwrap().len(),
        starter_rules().len()
    );
    book.clock.advance_ms(24 * 60 * 60 * 1000);
    assert_eq!(book.try_out(SIGMA).await.events, 0);
}

#[tokio::test]
async fn a_rule_with_too_many_matches_is_not_saved() {
    let book = Book::new().await;
    let event = &golden_cloudtrail()[0];
    book.detection.commit(vec![event.clone(); 99]).await;
    assert_eq!(book.save(SIGMA).await.unwrap(), 1);
    book.detection.commit(vec![event.clone()]).await;
    let severe = SIGMA.replace("level: high", "level: critical");
    let refused = book.save(&severe).await;
    assert!(matches!(refused, Err(RuleError::TooManyMatches(101))));
    assert_eq!(book.try_out(SIGMA).await.examples.len(), 5);
    assert_eq!(
        book.rules()
            .rules()
            .await
            .unwrap()
            .last()
            .unwrap()
            .rule
            .rule_version
            .get(),
        1
    );
}

#[tokio::test]
async fn a_message_waits_while_the_rules_cannot_be_read() {
    let book = Book::new().await;
    book.save(SIGMA).await.unwrap();
    let kv = &book.detection.kv;
    kv.faults
        .fail_next("kv.query", ErrorKind::Retryable, FaultTiming::Before);
    let raw_object_id = &golden_cloudtrail()[0].raw_object_id;
    let disposition = book.detection.detect(raw_object_id).await;
    assert_eq!(disposition.succeeded.len(), 0);
    assert_eq!(book.detection.signals.waiting(), 0);
    assert_eq!(book.found().await, [starter(), own(1)]);
}

const MANY: &str = "
title: One address lists machines again and again
id: many-lists
level: medium
correlation:
  type: event_count
  rules: [lists]
  group-by: [sourceIPAddress]
  timespan: 10m
  condition: { gte: 3 }
---
title: Somebody lists machines
name: lists
logsource: { product: aws, service: cloudtrail }
detection:
  selection:
    eventName: DescribeInstances
  condition: selection
";

/// Lists machines from an address, so many seconds after 11 o'clock.
fn listing(second: i64, address: &str) -> Event {
    let events = golden_cloudtrail();
    let is_listing = |event: &&Event| event.ocsf.extra["api"]["operation"] == "DescribeInstances";
    let mut event = events.iter().find(is_listing).unwrap().clone();
    let id = format!("{address}-{second}");
    event.event_id = sha256(id.as_bytes());
    event.raw_object_id = id.replace('.', "-").parse().unwrap();
    let eleven = Timestamp::try_from("2026-01-15T11:00:00.000Z").unwrap();
    let time = eleven.unix_ms().unwrap() + second * 1000;
    event.event_time = Timestamp::from_unix_ms(time).unwrap();
    let place = json!({ "ip": address });
    event.ocsf.extra.insert("src_endpoint".into(), place);
    event
}

#[tokio::test]
async fn a_trial_of_a_rule_that_counts_finds_what_the_detector_finds() {
    let book = Book::new().await;
    let mut events = Vec::new();
    // Four from one address, and three from another one that are not all in the same ten minutes.
    events.extend([0, 1, 2, 3].map(|second| listing(second, "192.0.2.1")));
    events.extend([5, 6, 600].map(|second| listing(second, "192.0.2.2")));
    book.detection.commit(events.clone()).await;

    let trial = book.try_out(MANY).await;
    assert_eq!((trial.events, trial.matches), (9, 1));
    assert_eq!(trial.examples[0].event_id, events[2].event_id);

    assert_eq!(book.save(MANY).await.unwrap(), 1);
    for event in &events {
        book.detection.detect(&event.raw_object_id).await;
    }
    let signals: Vec<Signal> = sent(&book.detection.signals).await;
    let of_rule = signals
        .iter()
        .filter(|signal| signal.rule_id.as_str() == "sigma_many-lists");
    let mut named: Vec<_> = of_rule.map(|signal| signal.event_ids.clone()).collect();
    named.dedup();
    let mut expected: Vec<_> = events[..3].iter().map(|e| e.event_id.clone()).collect();
    expected.sort();
    assert_eq!(named, [expected]);
}

#[tokio::test]
async fn a_rule_that_counts_nothing_unusual_gives_no_signal() {
    let book = Book::new().await;
    let trial = book.try_out(MANY).await;
    assert_eq!((trial.matches, trial.examples.len()), (0, 0));
}

/// For a login, the parser puts the user into another place.
#[tokio::test]
async fn a_group_can_be_about_a_field_with_several_places() {
    let book = Book::new().await;
    let mut events = [0, 1, 2].map(|second| listing(second, "192.0.2.1"));
    assert!(events[0].ocsf.extra.get("user").is_none());
    let by_user = MANY.replace("[sourceIPAddress]", "[userIdentity.arn]");
    book.detection.commit(events.to_vec()).await;
    assert_eq!(book.try_out(&by_user).await.matches, 1);

    let user = events[2].ocsf.extra["actor"]["user"].clone();
    events[2].ocsf.extra.remove("actor");
    events[2].ocsf.extra.insert("user".into(), user);
    let book = Book::new().await;
    book.detection.commit(events.to_vec()).await;
    assert_eq!(book.try_out(&by_user).await.matches, 1);
}

fn tests_with(action: &str) -> RuleTests {
    let test = RuleTest {
        about: "Somebody lists machines".to_owned(),
        events: vec![TestEvent {
            fields: json!({ "api": { "operation": action } }),
            times: 1,
        }],
    };
    RuleTests {
        finds: vec![test],
        ignores: Vec::new(),
    }
}

#[tokio::test]
async fn a_rule_keeps_its_tests() {
    let book = Book::new().await;
    let rule_id: Id = "sigma_list-machines".parse().unwrap();
    let save = async |tests: RuleTests| {
        let trial = book.try_out(SIGMA).await;
        book.rules().save(&book.editor(), trial, tests).await
    };
    let kept = async || {
        let mut tests = book.rules().tests().await.unwrap();
        tests.remove(&rule_id)
    };
    assert_eq!(kept().await, None);
    save(tests_with("one")).await.unwrap();
    assert_eq!(kept().await, Some(tests_with("one")));
    save(tests_with("two")).await.unwrap();
    assert_eq!(kept().await, Some(tests_with("two")));
    save(RuleTests::default()).await.unwrap();
    assert_eq!(kept().await, Some(RuleTests::default()));

    let refused = save(tests_with(&"x".repeat(100_000))).await;
    assert!(matches!(refused, Err(RuleError::TestsTooLarge(_))));
    assert_eq!(kept().await, Some(RuleTests::default()));
}
