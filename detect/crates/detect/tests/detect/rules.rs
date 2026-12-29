use detect::{RuleBook, RuleError, Trial, starter_rules};
use siem_contracts::testing::{FaultTiming, ManualClock};
use siem_contracts::{ErrorKind, Event, Id, Signal};

use crate::sent;
use crate::signals::{Detection, Events, golden_cloudtrail};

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
    clock: ManualClock,
}

impl Book {
    /// Two hours after an event of its own rule and one of a starter rule.
    fn new() -> Self {
        let detection = Detection::new();
        detection.commit(golden_cloudtrail()[..2].to_vec());
        Self {
            detection,
            clock: ManualClock::starting_at(&"2026-01-15T12:00:00.000Z".parse().unwrap()),
        }
    }

    fn rules(&self) -> &RuleBook {
        &self.detection.detector.rules
    }

    fn stored(&self) -> &Events {
        self.detection.events.inner()
    }

    async fn save(&self, sigma: &str) -> Result<u64, RuleError> {
        let saved = self.rules().save(sigma, self.stored(), &self.clock).await?;
        Ok(saved.rule_version.get())
    }

    async fn try_out(&self, sigma: &str) -> Trial {
        let trial = self
            .rules()
            .try_out(sigma, self.stored(), &self.clock)
            .await;
        trial.unwrap()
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
    ("aws_cloudtrail_stopped".to_owned(), 1)
}

fn id(text: &str) -> Id {
    text.parse().unwrap()
}

#[tokio::test]
async fn a_saved_rule_is_used_for_the_next_message() {
    let book = Book::new();
    assert_eq!(book.found().await, [starter()]);
    assert_eq!(book.save(SIGMA).await.unwrap(), 1);
    assert_eq!(book.found().await, [starter(), own(1)]);
    let known = book.rules().rules().await.unwrap();
    assert_eq!(known.len(), starter_rules().len() + 1);
    assert_eq!(known.last().unwrap().sigma.as_deref(), Some(SIGMA));
}

#[tokio::test]
async fn only_a_change_gives_a_new_version() {
    let book = Book::new();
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
    let book = Book::new();
    book.save(SIGMA).await.unwrap();
    for rule_id in ["sigma_list-machines", "aws_cloudtrail_stopped"] {
        book.rules().switch(&id(rule_id), false).await.unwrap();
    }
    assert_eq!(book.found().await, []);
    // A change does not switch it on.
    let severe = SIGMA.replace("level: high", "level: critical");
    assert_eq!(book.save(&severe).await.unwrap(), 2);
    assert_eq!(book.found().await, []);
    book.rules()
        .switch(&id("sigma_list-machines"), true)
        .await
        .unwrap();
    assert_eq!(book.found().await, [own(2)]);
    let unknown = book.rules().switch(&id("nobody"), false).await;
    assert!(matches!(unknown, Err(RuleError::Unknown)));
}

#[tokio::test]
async fn a_trial_shows_what_the_last_day_had() {
    let book = Book::new();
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
    let book = Book::new();
    let event = &golden_cloudtrail()[0];
    book.detection.commit(vec![event.clone(); 99]);
    assert_eq!(book.save(SIGMA).await.unwrap(), 1);
    book.detection.commit(vec![event.clone()]);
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
    let book = Book::new();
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
