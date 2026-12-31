use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use decision_programs::{ProgramClient, built_programs};
use detect::{Detector, EventFilter, Rule, RuleBook, StoredEvents, StoredObject, starter_rules};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use siem_contracts::decisions::{
    DecisionProgram, Detecting, LookCheck, LookDecision, LookFacts, ProgramFailure,
};
use siem_contracts::interfaces::{
    Disposition, GroupCounts, Handler, KvKey, Message, RunningCounts,
};
use siem_contracts::testing::{
    FaultTiming, Faulty, ManualClock, MemoryKv, MemoryQueue, test_editor,
};
use siem_contracts::{
    Alert, ErrorKind, Event, Id, InterfaceError, Result, Signal, SignalEntity, SourceId, StageStat,
    TimeWindow, Timestamp, TraceId,
};

use crate::sent;

const NOW: &str = "2026-02-01T00:00:00.000Z";
/// Before the events of `login`.
const THAT_MORNING: &str = "2026-01-15T10:00:00.000Z";

macro_rules! golden {
    ($file:literal) => {
        include_str!(concat!("../../../../../contracts/fixtures/golden/", $file))
    };
}

fn read<T: DeserializeOwned>(text: &str) -> Vec<T> {
    serde_json::from_str(text).unwrap()
}

pub fn golden_cloudtrail() -> Vec<Event> {
    read(golden!("cloudtrail/events.json"))
}

pub fn detecting_program() -> Arc<ProgramClient<Detecting>> {
    Arc::new(ProgramClient::of_stage(
        &built_programs(),
        Duration::from_secs(20),
    ))
}

/// The table as a list.
#[derive(Default)]
pub struct Events {
    stored: Mutex<Vec<Event>>,
    /// What was read, in this order.
    reads: Mutex<Vec<String>>,
}

fn in_one_line(ids: &[Id]) -> String {
    let ids: Vec<&str> = ids.iter().map(|id| id.as_str()).collect();
    ids.join(" ")
}

#[async_trait]
impl StoredEvents for Events {
    async fn of_raw_objects(
        &self,
        raw_objects: &[StoredObject],
        _: &TraceId,
    ) -> Result<HashMap<Id, Vec<Event>>> {
        let raw_object_ids = raw_objects.iter().map(|it| it.raw_object_id.clone());
        let raw_object_ids: Vec<Id> = raw_object_ids.collect();
        self.reads
            .lock()
            .unwrap()
            .push(in_one_line(&raw_object_ids));
        let mut by_raw_object = HashMap::<Id, Vec<Event>>::new();
        for event in self.stored.lock().unwrap().iter() {
            if raw_object_ids.contains(&event.raw_object_id) {
                let own = by_raw_object.entry(event.raw_object_id.clone());
                own.or_default().push(event.clone());
            }
        }
        Ok(by_raw_object)
    }

    async fn in_window(
        &self,
        source_id: &SourceId,
        window: &TimeWindow,
        _: &EventFilter,
        _: &TraceId,
    ) -> Result<Vec<Event>> {
        self.reads.lock().unwrap().push(window.start.to_string());
        let events = self.stored.lock().unwrap();
        let inside = events.iter().filter(|event| {
            event.source_id == *source_id
                && (&window.start..&window.end).contains(&&event.event_time)
        });
        Ok(inside.cloned().collect())
    }

    async fn newest_since(
        &self,
        source_id: &SourceId,
        since: &Timestamp,
        _: &TraceId,
    ) -> Result<Option<Timestamp>> {
        let events = self.stored.lock().unwrap();
        let own = events.iter().filter(|it| it.source_id == *source_id);
        let times = own.map(|event| event.event_time.clone());
        Ok(times.filter(|time| time >= since).max())
    }
}

pub struct Detection {
    pub events: Arc<Faulty<Events>>,
    alerts: Arc<MemoryQueue>,
    pub signals: Arc<MemoryQueue>,
    signal_rows: Arc<MemoryQueue>,
    entity_rows: Arc<MemoryQueue>,
    stats: Arc<MemoryQueue>,
    pub kv: Arc<MemoryKv>,
    clock: Arc<ManualClock>,
    pub detector: Detector,
}

impl Detection {
    fn with_rules(starter: Vec<Rule>) -> Self {
        Self::starting_at(NOW, starter)
    }

    /// Has counted all events of `login`, so it reads only groups with enough of them.
    async fn that_counts() -> Self {
        let detection = Self::starting_at(THAT_MORNING, starter_rules());
        for user in ["somebody", "else"] {
            let mut early = login(0, user, false);
            early.event_time = THAT_MORNING.parse().unwrap();
            detection.commit(vec![early.clone()]);
            detection.detect(&early.raw_object_id).await;
        }
        detection.events.inner().reads.lock().unwrap().clear();
        detection
    }

    fn reads_of_windows(&self) -> usize {
        let reads = self.events.inner().reads.lock().unwrap();
        reads.iter().filter(|read| read.ends_with('Z')).count()
    }

    fn starting_at(now: &str, starter: Vec<Rule>) -> Self {
        let events = Arc::new(Faulty::new(Arc::<Events>::default()));
        let queue = Arc::<MemoryQueue>::default;
        let (alerts, signals, signal_rows, entity_rows, stats) =
            (queue(), queue(), queue(), queue(), queue());
        let clock = Arc::new(ManualClock::starting_at(&now.parse().unwrap()));
        let kv = Arc::new(MemoryKv::new(clock.clone()));
        let detector = Detector {
            events: events.clone(),
            rules: RuleBook {
                kv: kv.clone(),
                starter,
            },
            alerts: alerts.clone(),
            counts: kv.clone(),
            signals: signals.clone(),
            signal_rows: signal_rows.clone(),
            entity_rows: entity_rows.clone(),
            stats: stats.clone(),
            clock: clock.clone(),
            program: detecting_program(),
            look_check: Arc::new(ProgramClient::of_decision(
                &built_programs(),
                Duration::from_secs(20),
            )),
        };
        Self {
            events,
            alerts,
            signals,
            signal_rows,
            entity_rows,
            stats,
            kv,
            clock,
            detector,
        }
    }

    pub fn new() -> Self {
        Self::with_rules(starter_rules())
    }

    pub fn commit(&self, events: Vec<Event>) {
        self.events.inner().stored.lock().unwrap().extend(events);
    }

    pub async fn detect(&self, raw_object_id: &str) -> Disposition {
        self.handle(Self::committed(raw_object_id)).await
    }

    fn committed(raw_object_id: &str) -> Value {
        json!({
            "schema_version": 1,
            "trace_id": "0123456789abcdef0123456789abcdef",
            "table": "events",
            "raw_object_id": raw_object_id,
            "snapshot_id": "7",
            "event_times": { "start": "2026-01-15T00:00:00.000Z", "end": "2026-01-16T00:00:00.000Z" },
            "is_replay": false,
        })
    }

    async fn handle(&self, body: Value) -> Disposition {
        let message = Message {
            message_id: "m".to_owned(),
            body: body.to_string(),
            attempt: 1,
        };
        self.detector.handle(&[message]).await
    }
}

/// Takes everything out of a queue.
fn ids(signals: &[Signal]) -> HashSet<&str> {
    signals
        .iter()
        .map(|signal| signal.signal_id.as_str())
        .collect()
}

/// An SSH login at a second after noon, in a raw object of its own.
fn login(second: u32, user: &str, is_success: bool) -> Event {
    let id = format!("{user}-{second}-{is_success}");
    let digest = siem_contracts::identity::sha256(id.as_bytes());
    let mut event = read::<Event>(golden!("syslog/events.json")).swap_remove(1);
    event.event_id = digest;
    event.raw_object_id = id.parse().unwrap();
    let noon = Timestamp::try_from("2026-01-15T12:00:00.000Z")
        .unwrap()
        .unix_ms()
        .unwrap();
    event.event_time = Timestamp::from_unix_ms(noon + i64::from(second) * 1000).unwrap();
    event
        .ocsf
        .extra
        .insert("status_id".into(), json!(if is_success { 1 } else { 2 }));
    event
        .ocsf
        .extra
        .insert("user".into(), json!({ "name": user }));
    event
}

fn failures(seconds: std::ops::Range<u32>, user: &str) -> Vec<Event> {
    seconds.map(|second| login(second, user, false)).collect()
}

#[tokio::test]
async fn the_golden_events_give_exactly_the_golden_signals() {
    for (events, signals, entities) in [
        (
            golden!("cloudtrail/events.json"),
            golden!("cloudtrail/signals.json"),
            golden!("cloudtrail/signal_entities.json"),
        ),
        (
            golden!("google_workspace/events.json"),
            golden!("google_workspace/signals.json"),
            golden!("google_workspace/signal_entities.json"),
        ),
        (
            golden!("syslog/events.json"),
            golden!("syslog/signals.json"),
            golden!("syslog/signal_entities.json"),
        ),
    ] {
        let detection = Detection::new();
        let events: Vec<Event> = read(events);
        let raw_object_id = events[0].raw_object_id.clone();
        detection.commit(events);
        let disposition = detection.detect(&raw_object_id).await;
        assert_eq!(disposition.succeeded, ["m"]);
        let expected: Vec<Signal> = read(signals);
        let expected = json!(expected);
        let found: Vec<Signal> = sent(&detection.signals).await;
        assert_eq!(json!(found), expected);
        assert_eq!(
            json!(sent::<Signal>(&detection.signal_rows).await),
            expected
        );
        let rows: Vec<SignalEntity> = sent(&detection.entity_rows).await;
        assert_eq!(json!(rows), json!(read::<SignalEntity>(entities)));

        let alerts: Vec<Alert> = sent(&detection.alerts).await;
        let alerted: Vec<&str> = alerts.iter().map(|alert| alert.alert_id.as_str()).collect();
        let mandatory = found.iter().filter(|signal| signal.mandatory_alert);
        let mandatory: Vec<&str> = mandatory.map(|signal| signal.signal_id.as_str()).collect();
        assert_eq!(alerted, mandatory);
    }
}

#[test]
fn the_golden_rules_are_starter_rules() {
    let golden: Vec<Value> = read(golden!("rules.json"));
    let rules = starter_rules();
    for golden in golden {
        let rule = rules
            .iter()
            .find(|rule| golden["rule_id"] == rule.rule_id.as_str());
        let rule = rule.expect("a golden rule");
        assert_eq!(json!(rule.rule_version), golden["rule_version"]);
        assert_eq!(json!(rule.source_id), golden["source_id"]);
        assert_eq!(json!(rule.severity), golden["severity"]);
        assert_eq!(json!(rule.mandatory_alert), golden["mandatory_alert"]);
        assert_eq!(json!(rule.window_seconds), golden["window_seconds"]);
    }
}

#[tokio::test]
async fn a_match_across_raw_objects_is_found_by_whichever_comes_last() {
    let mut events = failures(0..5, "alice");
    events.push(login(9, "alice", true));
    let detections = (0..events.len()).flat_map(|last| [(last, true), (last, false)]);
    for (last, counts) in detections {
        let detection = match counts {
            true => Detection::that_counts().await,
            false => Detection::new(),
        };
        let mut order = events.clone();
        let late = order.remove(last);
        for event in order.into_iter().chain([late]) {
            let raw_object_id = event.raw_object_id.clone();
            detection.commit(vec![event]);
            detection.detect(&raw_object_id).await;
        }
        let signals: Vec<Signal> = sent(&detection.signals).await;
        assert_eq!(ids(&signals).len(), 1, "with {last} as the last one");
        assert_eq!(signals[0].event_ids.len(), 6);
    }
}

/// Other rules can need the same events, and would hide that one gets too few.
#[tokio::test]
async fn a_rule_finds_the_same_when_it_is_the_only_one() {
    let mut rules = starter_rules();
    rules.retain(|rule| rule.rule_id.as_str() == "ssh_login_after_failures");
    let detection = Detection::with_rules(rules);
    let mut events = failures(0..5, "alice");
    events.push(login(9, "alice", true));
    detection.commit(events.clone());
    detection.detect(&events[5].raw_object_id).await;
    let signals: Vec<Signal> = sent(&detection.signals).await;
    assert_eq!(signals.len(), 1);
    assert_eq!(signals[0].event_ids.len(), 6);
}

#[tokio::test]
async fn too_few_failures_or_those_of_others_are_no_match() {
    let detection = Detection::new();
    let mut events = failures(0..4, "alice");
    events.extend(failures(0..5, "bob"));
    // In the next window, and after the login.
    events.push(login(600, "alice", false));
    events.push(login(8, "alice", false));
    let success = login(7, "alice", true);
    let raw_object_id = success.raw_object_id.clone();
    events.push(success);
    detection.commit(events);
    assert_eq!(detection.detect(&raw_object_id).await.succeeded, ["m"]);
    assert_eq!(sent::<Signal>(&detection.signals).await.len(), 0);
}

/// However many more there are, and whichever raw object comes last.
#[tokio::test]
async fn many_events_of_one_kind_are_one_signal() {
    let users = ["alice", "bob", "carol"];
    let failures: Vec<Event> = (0..13)
        .map(|second| login(second, users[second as usize % users.len()], false))
        .collect();
    for (count, expected) in [(9, 0), (10, 1), (13, 1)] {
        let detection = Detection::new();
        detection.commit(failures[..count].to_vec());
        for event in &failures[..count] {
            detection.detect(&event.raw_object_id).await;
        }
        let signals: Vec<Signal> = sent(&detection.signals).await;
        assert_eq!(ids(&signals).len(), expected, "after {count} failures");
        for signal in signals {
            assert_eq!(signal.rule_id.as_str(), "ssh_many_failed_logins");
            assert_eq!(signal.event_ids.len(), 10);
        }
    }
}

async fn detect_one_by_one(detection: &Detection, events: &[Event]) {
    for event in events {
        detection.commit(vec![event.clone()]);
        let disposition = detection.detect(&event.raw_object_id).await;
        assert_eq!(disposition.succeeded, ["m"]);
    }
}

#[tokio::test]
async fn a_group_is_read_only_if_it_can_have_a_new_match() {
    let detection = Detection::that_counts().await;
    // Both rules need more, and nobody logs in.
    detect_one_by_one(&detection, &failures(0..8, "alice")).await;
    assert_eq!(detection.reads_of_windows(), 0);
    detect_one_by_one(&detection, &failures(10..18, "bob")).await;
    // Two rules look at each address, and it is the same one for both users.
    let read = detection.reads_of_windows();
    assert!(read <= 2, "{read} reads for one match");
    let signals: Vec<Signal> = sent(&detection.signals).await;
    assert_eq!(signals.len(), 1);
    assert_eq!(signals[0].rule_id.as_str(), "ssh_many_failed_logins");
    // However long it goes on.
    detect_one_by_one(&detection, &failures(20..60, "carol")).await;
    assert_eq!(detection.reads_of_windows(), read);
    assert_eq!(detection.signals.waiting(), 0);
}

#[tokio::test]
async fn a_rule_that_was_off_finds_what_nobody_counted() {
    let detection = Detection::that_counts().await;
    let editor = test_editor(&*detection.kv, &*detection.clock);
    let rule_id: Id = "ssh_many_failed_logins".parse().unwrap();
    let rules = &detection.detector.rules;
    let failures = failures(0..10, "alice");
    detect_one_by_one(&detection, &failures[..3]).await;
    rules.switch(&editor, &rule_id, false).await.unwrap();
    detect_one_by_one(&detection, &failures[3..9]).await;
    detection.clock.advance_ms(1);
    rules.switch(&editor, &rule_id, true).await.unwrap();
    detect_one_by_one(&detection, &failures[9..]).await;
    let signals: Vec<Signal> = sent(&detection.signals).await;
    assert_eq!(signals.len(), 1);
    assert_eq!(signals[0].event_ids.len(), 10);
}

#[tokio::test]
async fn a_count_that_fails_hides_no_match() {
    for (operation, timing) in [
        ("counts.add", FaultTiming::Before),
        ("counts.add", FaultTiming::After),
    ] {
        for failing in 0..10 {
            let detection = Detection::that_counts().await;
            for (place, event) in failures(0..10, "alice").into_iter().enumerate() {
                detection.commit(vec![event.clone()]);
                if place == failing {
                    let faults = &detection.kv.faults;
                    faults.fail_next(operation, ErrorKind::Retryable, timing);
                    assert_eq!(detection.detect(&event.raw_object_id).await.retry, ["m"]);
                }
                let disposition = detection.detect(&event.raw_object_id).await;
                assert_eq!(disposition.succeeded, ["m"]);
            }
            let signals: Vec<Signal> = sent(&detection.signals).await;
            assert_eq!(ids(&signals).len(), 1, "{timing:?} at {failing}");
        }
    }
}

/// Fails when the detector notes that everybody knows of a match.
struct FailsToNote {
    counts: Arc<MemoryKv>,
    failures_left: Mutex<u32>,
}

#[async_trait]
impl RunningCounts for FailsToNote {
    async fn add(
        &self,
        group: &KvKey,
        more: GroupCounts,
        keep_until: &Timestamp,
    ) -> Result<GroupCounts> {
        if more.reports > 0 {
            let mut left = self.failures_left.lock().unwrap();
            if *left > 0 {
                *left -= 1;
                return Err(InterfaceError::new(ErrorKind::Retryable, "not noted"));
            }
        }
        self.counts.add(group, more, keep_until).await
    }
}

#[tokio::test]
async fn a_match_is_told_again_until_that_is_noted() {
    let mut detection = Detection::that_counts().await;
    detection.detector.counts = Arc::new(FailsToNote {
        counts: detection.kv.clone(),
        failures_left: Mutex::new(2),
    });
    let mut failures = failures(0..10, "alice");
    let last = failures.pop().unwrap();
    detect_one_by_one(&detection, &failures).await;
    assert_eq!(detection.signals.waiting(), 0);
    detection.commit(vec![last.clone()]);
    for times_told in 1..=2 {
        assert_eq!(detection.detect(&last.raw_object_id).await.retry, ["m"]);
        assert_eq!(detection.signals.waiting(), times_told);
    }
    let disposition = detection.detect(&last.raw_object_id).await;
    assert_eq!(disposition.succeeded, ["m"]);
    let told: Vec<Signal> = sent(&detection.signals).await;
    assert_eq!((told.len(), ids(&told).len()), (3, 1));
    // By now it is noted.
    let disposition = detection.detect(&last.raw_object_id).await;
    assert_eq!(disposition.succeeded, ["m"]);
    assert_eq!(detection.signals.waiting(), 0);
}

struct Stopped;

#[async_trait]
impl DecisionProgram<LookCheck> for Stopped {
    async fn ask(&self, _: &LookFacts) -> std::result::Result<LookDecision, ProgramFailure> {
        Err(ProgramFailure::Stopped)
    }
}

#[tokio::test]
async fn if_nobody_says_what_to_read_everything_is_read() {
    let mut detection = Detection::that_counts().await;
    detection.detector.look_check = Arc::new(Stopped);
    detect_one_by_one(&detection, &failures(0..10, "alice")).await;
    assert!(detection.reads_of_windows() >= 10);
    let signals: Vec<Signal> = sent(&detection.signals).await;
    assert_eq!(signals.len(), 1);
}

#[tokio::test]
async fn an_event_that_two_raw_objects_have_counts_once_in_a_batch() {
    let detection = Detection::that_counts().await;
    let again = |event: &Event| Event {
        raw_object_id: format!("again-{}", event.raw_object_id.as_str())
            .parse()
            .unwrap(),
        ..event.clone()
    };
    let failures = failures(0..8, "alice");
    let copies = failures.iter().map(again);
    let events: Vec<Event> = failures.iter().cloned().chain(copies).collect();
    detection.commit(events.clone());
    let messages = events.iter().map(|event| Message {
        message_id: event.raw_object_id.to_string(),
        body: Detection::committed(&event.raw_object_id).to_string(),
        attempt: 1,
    });
    let messages: Vec<_> = messages.collect();
    let disposition = detection.detector.handle(&messages).await;
    assert_eq!(disposition.succeeded.len(), 16);
    assert_eq!(detection.reads_of_windows(), 0);
}

/// The database has deleted the counts by then, and the new ones start at 0.
#[tokio::test]
async fn a_very_late_log_completes_a_match_whose_counts_are_gone() {
    let detection = Detection::that_counts().await;
    let failures = failures(0..10, "alice");
    detect_one_by_one(&detection, &failures[..9]).await;
    detection.clock.advance_ms(11 * 24 * 60 * 60 * 1000);
    detect_one_by_one(&detection, &failures[9..]).await;
    let signals: Vec<Signal> = sent(&detection.signals).await;
    assert_eq!(signals.len(), 1);
}

#[tokio::test]
async fn a_match_of_one_rule_hides_no_match_of_another() {
    let rule = |rule_id: &str, at_least: u32| {
        let failed = json!({ "fields": { "class_uid": 3002, "status_id": 2 } });
        let rule = json!({
            "rule_id": rule_id, "rule_version": 1, "title": "Failed logins", "source_id": "syslog",
            "severity": "low", "mandatory_alert": false, "window_seconds": 3600, "match": failed,
            "after": { "at_least": at_least, "match": failed, "same": [["user.name"]] },
        });
        Rule::from_json(&rule.to_string()).unwrap()
    };
    let detection = Detection::starting_at(THAT_MORNING, vec![rule("few", 2), rule("many", 5)]);
    let mut events = failures(0..10, "alice");
    // The next hour is another window.
    events.extend(failures(3600..3610, "alice"));
    detect_one_by_one(&detection, &events).await;
    let signals: Vec<Signal> = sent(&detection.signals).await;
    let mut found: Vec<_> = signals
        .iter()
        .map(|it| (&*it.rule_id, &it.window))
        .collect();
    found.sort_unstable();
    found.dedup();
    assert_eq!(found.len(), 4);
}

/// Each message is named by its raw object.
async fn detect_together(detection: &Detection, events: &[Event]) -> Disposition {
    let messages = events.iter().map(|event| Message {
        message_id: event.raw_object_id.to_string(),
        body: Detection::committed(&event.raw_object_id).to_string(),
        attempt: 1,
    });
    let messages: Vec<Message> = messages.collect();
    detection.detector.handle(&messages).await
}

/// The proof needs the order, and the number of reads must not grow with the number of raw objects.
#[tokio::test]
async fn a_batch_reads_all_raw_objects_at_once_and_then_each_window() {
    let detection = Detection::new();
    let failures = failures(0..10, "alice");
    detection.commit(failures.clone());
    let disposition = detect_together(&detection, &failures).await;
    assert_eq!(disposition.succeeded.len(), 10);
    let signals: Vec<Signal> = sent(&detection.signals).await;
    assert_eq!(ids(&signals).len(), 1);

    let named: Vec<Id> = failures
        .iter()
        .map(|event| event.raw_object_id.clone())
        .collect();
    // One rule looks at ten minutes and another one at an hour.
    let start = "2026-01-15T12:00:00.000Z".to_owned();
    let expected = [in_one_line(&named), start.clone(), start];
    assert_eq!(*detection.events.inner().reads.lock().unwrap(), expected);
}

#[tokio::test]
async fn a_read_that_fails_holds_back_only_its_own_message() {
    for operation in ["events.of_raw_objects", "events.in_window"] {
        let detection = Detection::new();
        let failures = failures(0..10, "alice");
        detection.commit(failures.clone());
        let faults = &detection.events.faults;
        faults.fail_next(operation, ErrorKind::Retryable, FaultTiming::Before);
        let disposition = detect_together(&detection, &failures).await;
        assert_eq!(disposition.retry, [failures[0].raw_object_id.to_string()]);
        assert_eq!(disposition.succeeded.len(), 9);
    }
}

#[tokio::test]
async fn a_repeated_message_gives_the_same_signals() {
    let detection = Detection::new();
    let events: Vec<Event> = golden_cloudtrail();
    let raw_object_id = events[0].raw_object_id.clone();
    detection.commit(events);
    detection.detect(&raw_object_id).await;
    let first: Vec<Signal> = sent(&detection.signals).await;
    detection.detect(&raw_object_id).await;
    let second: Vec<Signal> = sent(&detection.signals).await;
    assert_eq!(ids(&first), ids(&second));
    let stats: Vec<StageStat> = sent(&detection.stats).await;
    assert_eq!(stats[0].stat_id, stats[1].stat_id);
    assert_eq!(stats[0].records_out, 2);
}

#[tokio::test]
async fn an_alert_goes_out_although_everything_after_it_fails() {
    let detection = Detection::new();
    let events: Vec<Event> = golden_cloudtrail();
    let raw_object_id = events[0].raw_object_id.clone();
    detection.commit(events);
    for queue in [
        &detection.signals,
        &detection.entity_rows,
        &detection.signal_rows,
        &detection.stats,
    ] {
        for _ in 0..10 {
            queue
                .faults
                .fail_next("queue.send", ErrorKind::Retryable, FaultTiming::Before);
        }
    }
    assert_eq!(detection.detect(&raw_object_id).await.retry, ["m"]);
    assert_eq!(sent::<Alert>(&detection.alerts).await.len(), 1);
}

/// The retry can find another match, and then nobody would alert people about this one.
#[tokio::test]
async fn scoring_hears_of_a_mandatory_alert_only_after_people() {
    let detection = Detection::new();
    let events: Vec<Event> = golden_cloudtrail();
    let raw_object_id = events[0].raw_object_id.clone();
    detection.commit(events);
    let faults = &detection.alerts.faults;
    faults.fail_next("queue.send", ErrorKind::Retryable, FaultTiming::Before);
    assert_eq!(detection.detect(&raw_object_id).await.retry, ["m"]);
    for queue in [&detection.signals, &detection.signal_rows] {
        let [signal]: [Signal; 1] = sent(queue).await.try_into().unwrap();
        assert!(!signal.mandatory_alert);
    }
}

#[tokio::test]
async fn a_failed_step_is_repeated_until_everybody_knows() {
    let faults = [
        ("events.of_raw_objects", 0),
        ("queue.send", 1),
        ("queue.send", 2),
        ("queue.send", 3),
        ("queue.send", 4),
        ("queue.send", 5),
    ];
    for (operation, place) in faults {
        for timing in [FaultTiming::Before, FaultTiming::After] {
            let detection = Detection::new();
            let events: Vec<Event> = golden_cloudtrail();
            let raw_object_id = events[0].raw_object_id.clone();
            detection.commit(events);
            let faults = match place {
                0 => &detection.events.faults,
                1 => &detection.alerts.faults,
                2 => &detection.signals.faults,
                3 => &detection.signal_rows.faults,
                4 => &detection.entity_rows.faults,
                _ => &detection.stats.faults,
            };
            faults.fail_next(operation, ErrorKind::Retryable, timing);
            assert_eq!(detection.detect(&raw_object_id).await.retry, ["m"]);
            assert_eq!(detection.detect(&raw_object_id).await.succeeded, ["m"]);
            assert_eq!(ids(&sent(&detection.signals).await).len(), 2);
            assert_eq!(ids(&sent(&detection.signal_rows).await).len(), 2);
            assert!(!sent::<Alert>(&detection.alerts).await.is_empty());
        }
    }
}

#[tokio::test]
async fn a_window_that_cannot_be_read_is_read_again() {
    let detection = Detection::new();
    let mut events = failures(0..5, "alice");
    let success = login(9, "alice", true);
    let raw_object_id = success.raw_object_id.clone();
    events.push(success);
    detection.commit(events);
    let faults = &detection.events.faults;
    faults.fail_next(
        "events.in_window",
        ErrorKind::Retryable,
        FaultTiming::Before,
    );
    assert_eq!(detection.detect(&raw_object_id).await.retry, ["m"]);
    assert_eq!(detection.detect(&raw_object_id).await.succeeded, ["m"]);
    assert_eq!(sent::<Signal>(&detection.signals).await.len(), 1);
}

#[tokio::test]
async fn a_message_that_nobody_can_read_goes_to_a_person() {
    let detection = Detection::new();
    assert_eq!(detection.handle(json!({})).await.dead_letter, ["m"]);
}

#[tokio::test]
async fn a_raw_object_without_events_is_finished() {
    let detection = Detection::new();
    assert_eq!(detection.detect("empty").await.succeeded, ["m"]);
    assert_eq!(detection.stats.waiting(), 0);
}

/// Ten thousand failures before a login would make a message that no queue takes.
#[tokio::test]
async fn a_signal_with_very_many_events_still_fits_into_a_queue() {
    let detection = Detection::new();
    let mut events: Vec<Event> = (0..10_000)
        .map(|number| {
            let mut event = login(number % 500, "alice", false);
            event.event_id = siem_contracts::identity::sha256(&number.to_le_bytes());
            event
        })
        .collect();
    let success = login(550, "alice", true);
    let raw_object_id = success.raw_object_id.clone();
    let success_id = success.event_id.clone();
    events.push(success);
    detection.commit(events);
    assert_eq!(detection.detect(&raw_object_id).await.succeeded, ["m"]);
    let signals: Vec<Signal> = sent(&detection.signals).await;
    assert_eq!(signals[0].event_ids.len(), 1_000);
    assert!(signals[0].event_ids.contains(&success_id));
}

#[tokio::test]
async fn a_rule_that_matches_everything_does_not_block_the_stage() {
    let rule = json!({
        "rule_id": "everything", "rule_version": 1, "title": "Any login", "source_id": "syslog",
        "severity": "low", "mandatory_alert": false, "window_seconds": 60,
        "match": { "fields": { "class_uid": 3002 } },
    });
    let detection = Detection::with_rules(vec![Rule::from_json(&rule.to_string()).unwrap()]);
    let events: Vec<Event> = (0..5_000)
        .map(|number: u32| {
            let mut event = login(0, "alice", false);
            event.event_id = siem_contracts::identity::sha256(&number.to_le_bytes());
            event
        })
        .collect();
    let raw_object_id = events[0].raw_object_id.clone();
    detection.commit(events);
    assert_eq!(detection.detect(&raw_object_id).await.succeeded, ["m"]);
    assert_eq!(detection.signals.waiting(), 5_000);
}

#[test]
fn a_rule_that_cannot_work_is_refused() {
    let rule = |conditions: Value| {
        json!({
            "rule_id": "r", "rule_version": 1, "title": "t", "source_id": "syslog", "severity": "low",
            "mandatory_alert": false, "window_seconds": 60, "match": conditions,
        })
    };
    for conditions in [
        json!({ "fields": { "class_uid": 1 } }),
        json!({ "fields": { "a": { "like": "x*" }, "b": { "exists": false }, "c": true } }),
        json!({ "all": [{ "not": { "fields": { "a": "x" } } }, { "any": [{ "fields": { "b": 2 } }] }] }),
    ] {
        let read = Rule::from_json(&rule(conditions.clone()).to_string()).unwrap();
        assert_eq!(json!(read)["match"], conditions);
    }
    for conditions in [
        json!({}),
        json!({ "a": 1 }),
        json!({ "all": [] }),
        json!({ "any": [] }),
        json!({ "fields": {} }),
        json!({ "fields": { "a": {} } }),
        json!({ "fields": { "a": null } }),
        json!({ "fields": { "a": [1] } }),
        json!({ "fields": { "a": { "like": "x", "exists": true } } }),
        json!({ "fields": { "a": 1 }, "any": [{ "fields": { "b": 1 } }] }),
    ] {
        assert!(
            Rule::from_json(&rule(conditions.clone()).to_string()).is_err(),
            "{conditions}"
        );
    }
    let mut unknown = rule(json!({ "fields": { "a": 1 } }));
    unknown["windows_seconds"] = json!(5);
    assert!(Rule::from_json(&unknown.to_string()).is_err());
}
