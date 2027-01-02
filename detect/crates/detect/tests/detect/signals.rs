use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use decision_programs::{ProgramClient, built_programs};
use detect::{
    Detector, KnownGroups, NotedGaps, Rule, RuleBook, StoredEvents, WatchedArrivals, starter_rules,
};
use iceberg_tables::TableFiles;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use siem_contracts::decisions::{
    DecisionProgram, Detecting, LookCheck, LookDecision, LookFacts, ProgramFailure,
};
use siem_contracts::detected_files::DetectedFiles;
use siem_contracts::interfaces::{
    BlobStore, Disposition, GroupCounts, Handler, Kv, KvKey, Message, RunningCounts,
};
use siem_contracts::last_arrivals::last_arrivals;
use siem_contracts::progress::{Progress, progress_of};
use siem_contracts::settings::save_record;
use siem_contracts::table_parts::TablePart;
use siem_contracts::testing::{
    FaultTiming, ManualClock, MemoryBlobStore, MemoryKv, MemoryQueue, test_editor,
};
use siem_contracts::{
    Alert, BlobPath, Entity, ErrorKind, Event, ExpectedSender, FinishedFile, Id, InterfaceError,
    Result, Signal, SignalEntity, SourceId, StageStat, SystemClock, TableName, TimeWindow,
    Timestamp, TraceId, kv_keys,
};
use storage::RowWriter;
use table_rows::event_rows;

use crate::sent;

const NOW: &str = "2026-02-01T00:00:00.000Z";

macro_rules! golden {
    ($file:literal) => {
        include_str!(concat!("../../../../../contracts/fixtures/golden/", $file))
    };
}

fn read<T: DeserializeOwned>(text: &str) -> Vec<T> {
    serde_json::from_str(text).unwrap()
}

pub fn golden_cloudtrail() -> Vec<Event> {
    golden_events("cloudtrail")
}

pub fn golden_events(source: &str) -> Vec<Event> {
    read(match source {
        "cloudtrail" => golden!("cloudtrail/events.json"),
        "google_workspace" => golden!("google_workspace/events.json"),
        "syslog" => golden!("syslog/events.json"),
        _ => panic!("there are no golden events of {source}"),
    })
}

pub fn detecting_program() -> Arc<ProgramClient<Detecting>> {
    Arc::new(ProgramClient::of_stage(
        &built_programs(),
        Duration::from_secs(20),
    ))
}

/// What is in the table.
#[derive(Default)]
pub struct Events(Mutex<Vec<Event>>);

/// As [`RuleTrials`](detect::RuleTrials) sees it.
#[async_trait]
impl StoredEvents for Events {
    async fn in_window(
        &self,
        source_id: &SourceId,
        window: &TimeWindow,
        _: &TraceId,
    ) -> Result<Vec<Event>> {
        let events = self.0.lock().unwrap();
        let inside = events.iter().filter(|event| {
            event.source_id == *source_id
                && (&window.start..&window.end).contains(&&event.event_time)
        });
        Ok(inside.cloned().collect())
    }
}

/// Counts how often the answer was to read a group.
struct CountsLooks {
    program: ProgramClient<LookCheck>,
    looks: Arc<AtomicUsize>,
}

#[async_trait]
impl DecisionProgram<LookCheck> for CountsLooks {
    async fn ask(&self, facts: &LookFacts) -> std::result::Result<LookDecision, ProgramFailure> {
        let decision = self.program.ask(facts).await?;
        if decision == LookDecision::Look {
            self.looks.fetch_add(1, Relaxed);
        }
        Ok(decision)
    }
}

pub struct Detection {
    pub events: Arc<Events>,
    files: Arc<MemoryBlobStore>,
    /// By raw object.
    files_of: Mutex<BTreeMap<String, Vec<FinishedFile>>>,
    /// Apart from the counts, so that a test can disturb only one of them.
    notes: Arc<MemoryKv>,
    looks: Arc<AtomicUsize>,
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

    fn groups_read(&self) -> usize {
        self.looks.load(Relaxed)
    }

    fn starting_at(now: &str, starter: Vec<Rule>) -> Self {
        let looks = Arc::new(AtomicUsize::new(0));
        let files = Arc::new(MemoryBlobStore::default());
        let queue = Arc::<MemoryQueue>::default;
        let (alerts, signals, signal_rows, entity_rows, stats) =
            (queue(), queue(), queue(), queue(), queue());
        let clock = Arc::new(ManualClock::starting_at(&now.parse().unwrap()));
        let kv = Arc::new(MemoryKv::new(clock.clone()));
        let notes = Arc::new(MemoryKv::new(clock.clone()));
        let detector = Detector {
            table_files: files.clone(),
            notes: notes.clone(),
            detected: DetectedFiles {
                kv: kv.clone(),
                clock: clock.clone(),
            },
            rules: RuleBook {
                kv: kv.clone(),
                starter,
            },
            alerts: alerts.clone(),
            counts: kv.clone(),
            known_groups: KnownGroups::default(),
            signals: signals.clone(),
            signal_rows: signal_rows.clone(),
            entity_rows: entity_rows.clone(),
            stats: stats.clone(),
            arrivals: WatchedArrivals::new(kv.clone(), clock.clone()),
            progress: Progress::new(kv.clone(), clock.clone()),
            gaps: NotedGaps::new(kv.clone(), clock.clone()),
            clock: clock.clone(),
            program: detecting_program(),
            look_check: Arc::new(CountsLooks {
                program: ProgramClient::of_decision(&built_programs(), Duration::from_secs(20)),
                looks: looks.clone(),
            }),
        };
        Self {
            events: Arc::default(),
            files,
            files_of: Mutex::default(),
            notes,
            looks,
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

    /// Writes the files of each raw object as a parser does.
    pub async fn commit(&self, events: Vec<Event>) {
        let mut by_raw_object = BTreeMap::<_, Vec<Event>>::new();
        for event in &events {
            let own = by_raw_object.entry(event.raw_object_id.to_string());
            own.or_default().push(event.clone());
        }
        let writer = RowWriter {
            files: TableFiles {
                blobs: self.files.clone(),
                root: "memory://".to_owned(),
            },
            clock: Arc::new(SystemClock),
        };
        for (raw_object_id, own) in by_raw_object {
            let rows = event_rows(&own).unwrap();
            let files = writer
                .write(
                    TablePart::first_of(TableName::Events),
                    &raw_object_id,
                    vec![rows],
                )
                .await;
            let mut known = self.files_of.lock().unwrap();
            known.insert(raw_object_id, files.unwrap());
        }
        self.events.0.lock().unwrap().extend(events);
    }

    fn paths_of(&self, raw_object_id: &str) -> Vec<BlobPath> {
        let files = self.files_of.lock().unwrap();
        files[raw_object_id]
            .iter()
            .map(|it| it.path.clone())
            .collect()
    }

    pub async fn detect(&self, raw_object_id: &str) -> Disposition {
        self.handle(self.committed(raw_object_id)).await
    }

    fn committed(&self, raw_object_id: &str) -> Value {
        let files = self.files_of.lock().unwrap();
        json!({
            "schema_version": 1,
            "trace_id": "0123456789abcdef0123456789abcdef",
            "table": "events", "table_part": 0,
            "source_id": "syslog", "newest_received_at": NOW,
            "raw_object_id": raw_object_id,
            "snapshot_id": "7",
            "event_files": files.get(raw_object_id).cloned().unwrap_or_default(),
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
        detection.commit(events).await;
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

/// The time in a log can be wrong. The list is short, and the logs can name any number of machines.
#[tokio::test]
async fn only_the_machines_on_the_list_are_noted_with_their_arrival() {
    let detection = Detection::new();
    let mut event = login(0, "alice", true);
    let entity = |name: &str| -> Entity {
        serde_json::from_value(json!({ "type": "hostname", "value": name })).unwrap()
    };
    event.entities = ["web-1", "web-2"].map(entity).to_vec();
    event.received_at = "2026-01-16T08:30:10.000Z".parse().unwrap();
    let senders = ["web-1", "web-3"].map(|name| ExpectedSender {
        schema_version: event.schema_version,
        source_id: event.source_id.clone(),
        entity: Some(entity(name)),
        silent_after_minutes: 60.try_into().unwrap(),
        expected_since: NOW.parse().unwrap(),
        is_retired: false,
    });
    for sender in &senders {
        let key = kv_keys::expected_sender(&sender.source_id, sender.entity.as_ref());
        save_record(&*detection.kv, &key, sender).await.unwrap();
    }
    let raw_object_id = event.raw_object_id.clone();
    let not_watched = ExpectedSender {
        entity: Some(entity("web-2")),
        ..senders[0].clone()
    };
    detection.commit(vec![event]).await;
    assert_eq!(detection.detect(&raw_object_id).await.succeeded, ["m"]);

    let all = [&senders[..], &[not_watched]].concat();
    let arrivals = last_arrivals(&*detection.kv, &all).await.unwrap();
    let expected = "2026-01-16T08:31:00.000Z".parse().unwrap();
    assert_eq!(arrivals, [Some(expected), None, None]);
}

/// Otherwise somebody would rely on an arrival that is not there, and call the machine silent.
#[tokio::test]
async fn an_arrival_is_noted_before_the_progress_whatever_fails() {
    let detection = Detection::new();
    let mut event = login(0, "alice", true);
    let entity: Entity =
        serde_json::from_value(json!({ "type": "hostname", "value": "web-1" })).unwrap();
    event.entities = vec![entity.clone()];
    let sender = ExpectedSender {
        schema_version: event.schema_version,
        source_id: event.source_id.clone(),
        entity: Some(entity),
        silent_after_minutes: 60.try_into().unwrap(),
        expected_since: NOW.parse().unwrap(),
        is_retired: false,
    };
    let key = kv_keys::expected_sender(&sender.source_id, sender.entity.as_ref());
    save_record(&*detection.kv, &key, &sender).await.unwrap();
    let raw_object_id = event.raw_object_id.clone();
    detection.commit(vec![event]).await;

    let sources = [sender.source_id.clone()];
    let senders = [sender];
    for _ in 0..50 {
        let faults = &detection.kv.faults;
        faults.fail_next("kv.put_if_absent", ErrorKind::Retryable, FaultTiming::After);
        let is_done = detection.detect(&raw_object_id).await.succeeded == ["m"];
        let progress = progress_of(&*detection.kv, &sources).await.unwrap();
        let arrivals = last_arrivals(&*detection.kv, &senders).await.unwrap();
        assert!(progress[0].newest_detected().is_none() || arrivals[0].is_some());
        if is_done {
            return;
        }
    }
    panic!("it was never finished");
}

/// A raw file whose logs no parser understood must not look as if it was still on its way.
#[tokio::test]
async fn the_detector_notes_how_far_it_is_also_without_events() {
    let detection = Detection::new();
    let source_id: SourceId = "syslog".parse().unwrap();
    let newest_detected = async || {
        let sources = [source_id.clone()];
        let progress = progress_of(&*detection.kv, &sources).await.unwrap();
        progress[0].newest_detected().map(|(log, _)| log.clone())
    };
    assert_eq!(newest_detected().await, None);
    assert_eq!(detection.detect("nothing-parsed").await.succeeded, ["m"]);
    let detected = newest_detected().await.unwrap();
    assert_eq!(detected.received_at.as_str(), NOW);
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
    for last in 0..events.len() {
        let detection = Detection::new();
        let mut order = events.clone();
        let late = order.remove(last);
        for event in order.into_iter().chain([late]) {
            let raw_object_id = event.raw_object_id.clone();
            detection.commit(vec![event]).await;
            detection.detect(&raw_object_id).await;
        }
        let signals: Vec<Signal> = sent(&detection.signals).await;
        assert_eq!(ids(&signals).len(), 1, "with {last} as the last one");
        assert_eq!(signals[0].event_ids.len(), 6);
    }
}

fn login_after_failures() -> Rule {
    let mut rules = starter_rules().into_iter();
    let rule = rules.find(|rule| rule.rule_id.as_str() == "ssh_login_after_failures");
    rule.unwrap()
}

/// Other rules can need the same events, and would hide that one gets too few.
#[tokio::test]
async fn a_rule_finds_the_same_when_it_is_the_only_one() {
    let detection = Detection::with_rules(vec![login_after_failures()]);
    let mut events = failures(0..5, "alice");
    events.push(login(9, "alice", true));
    detection.commit(events.clone()).await;
    detect_together(&detection, &events).await;
    let signals: Vec<Signal> = sent(&detection.signals).await;
    assert_eq!(ids(&signals).len(), 1);
    assert_eq!(signals[0].event_ids.len(), 6);
}

#[tokio::test]
async fn too_few_failures_or_those_of_others_are_no_match() {
    let detection = Detection::with_rules(vec![login_after_failures()]);
    let mut events = failures(0..4, "alice");
    events.extend(failures(0..5, "bob"));
    // In the next window, and after the login.
    events.push(login(600, "alice", false));
    events.push(login(8, "alice", false));
    events.push(login(7, "alice", true));
    let count = events.len();
    detection.commit(events.clone()).await;
    let disposition = detect_together(&detection, &events).await;
    assert_eq!(disposition.succeeded.len(), count);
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
        detection.commit(failures[..count].to_vec()).await;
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
        detection.commit(vec![event.clone()]).await;
        let disposition = detection.detect(&event.raw_object_id).await;
        assert_eq!(disposition.succeeded, ["m"]);
    }
}

#[tokio::test]
async fn a_group_is_read_only_if_it_can_have_a_new_match() {
    let detection = Detection::new();
    // Both rules need more, and nobody logs in.
    detect_one_by_one(&detection, &failures(0..8, "alice")).await;
    assert_eq!(detection.groups_read(), 0);
    detect_one_by_one(&detection, &failures(10..18, "bob")).await;
    // With nine there could be a match, if only one of them were the last one.
    let read = detection.groups_read();
    assert!(read <= 2, "{read} reads for one match");
    let signals: Vec<Signal> = sent(&detection.signals).await;
    assert_eq!(signals.len(), 1);
    assert_eq!(signals[0].rule_id.as_str(), "ssh_many_failed_logins");
    // However long it goes on.
    detect_one_by_one(&detection, &failures(20..60, "carol")).await;
    assert_eq!(detection.groups_read(), read);
    assert_eq!(detection.signals.waiting(), 0);
}

/// It starts anew with what comes after that. What came in between was for nobody to see.
#[tokio::test]
async fn a_rule_that_was_off_finds_what_comes_later() {
    let detection = Detection::new();
    let editor = test_editor(&*detection.kv, &*detection.clock);
    let rule_id: Id = "ssh_many_failed_logins".parse().unwrap();
    let rules = &detection.detector.rules;
    let failures = failures(0..19, "alice");
    rules.switch(&editor, &rule_id, false).await.unwrap();
    detect_one_by_one(&detection, &failures[..9]).await;
    detection.clock.advance_ms(1);
    rules.switch(&editor, &rule_id, true).await.unwrap();
    detect_one_by_one(&detection, &failures[9..18]).await;
    assert_eq!(detection.signals.waiting(), 0);
    detect_one_by_one(&detection, &failures[18..]).await;
    let signals: Vec<Signal> = sent(&detection.signals).await;
    assert_eq!(signals.len(), 1);
    assert_eq!(signals[0].event_ids.len(), 10);
}

/// The proof in `core/detection_seam` needs it. Otherwise whoever counts last could miss the events of another detector.
#[tokio::test]
async fn a_note_comes_before_its_count() {
    let mut detection = Detection::new();
    detection.detector.counts = Arc::new(NeedsNotes {
        counts: detection.kv.clone(),
        notes: detection.notes.clone(),
    });
    detect_one_by_one(&detection, &failures(0..10, "alice")).await;
    assert_eq!(sent::<Signal>(&detection.signals).await.len(), 1);
}

struct NeedsNotes {
    counts: Arc<MemoryKv>,
    notes: Arc<MemoryKv>,
}

#[async_trait]
impl RunningCounts for NeedsNotes {
    async fn add(
        &self,
        group: &KvKey,
        more: GroupCounts,
        keep_until: &Timestamp,
    ) -> Result<GroupCounts> {
        let counts = self.counts.add(group, more, keep_until).await?;
        let notes = self
            .notes
            .query(&group.partition, "events/", None, 100)
            .await?;
        assert!(notes.records.len() as u64 >= counts.counting.max(counts.completing));
        Ok(counts)
    }
}

/// Two parsers read the same log, and the second one is the better one.
#[tokio::test]
async fn a_match_has_the_newest_version_of_each_event() {
    let detection = Detection::new();
    let mut failures = failures(0..10, "alice");
    let mut better = failures[0].clone();
    better.raw_object_id = "better".parse().unwrap();
    better.promotion_seq += 1;
    better.entities.truncate(1);
    better.entities[0].value = "better".parse().unwrap();
    failures.insert(1, better);
    detect_one_by_one(&detection, &failures).await;
    let signals: Vec<Signal> = sent(&detection.signals).await;
    let of_all = signals.iter().find(|it| it.event_ids.len() == 10).unwrap();
    assert!(of_all.entities.iter().any(|it| &*it.value == "better"));
}

/// One record of the database could not hold them.
#[tokio::test]
async fn very_long_events_are_noted_in_several_parts() {
    let detection = Detection::new();
    let mut failures = failures(0..10, "alice");
    for event in &mut failures {
        event.entities[0].value = "x".repeat(100_000).parse().unwrap();
    }
    failures[3].entities[0].value = "x".repeat(1_000_000).parse().unwrap();
    detection.commit(failures.clone()).await;
    assert_eq!(
        detect_together(&detection, &failures).await.succeeded.len(),
        10
    );
    let signals: Vec<Signal> = sent(&detection.signals).await;
    assert_eq!(ids(&signals).len(), 1);
    assert_eq!(signals[0].event_ids.len(), 10);
}

#[tokio::test]
async fn a_count_or_note_that_fails_hides_no_match() {
    let operations = ["counts.add", "kv.put_if_absent", "kv.query"];
    let timings = [FaultTiming::Before, FaultTiming::After];
    for (operation, timing) in operations
        .iter()
        .flat_map(|it| timings.map(|when| (*it, when)))
    {
        // A group is only read at the end.
        let places = if operation == "kv.query" {
            9..10
        } else {
            0..10
        };
        for failing in places {
            let detection = Detection::new();
            for (place, event) in failures(0..10, "alice").into_iter().enumerate() {
                detection.commit(vec![event.clone()]).await;
                if place == failing {
                    let store = match operation {
                        "counts.add" => &detection.kv,
                        _ => &detection.notes,
                    };
                    store
                        .faults
                        .fail_next(operation, ErrorKind::Retryable, timing);
                    assert_eq!(detection.detect(&event.raw_object_id).await.retry, ["m"]);
                }
                let disposition = detection.detect(&event.raw_object_id).await;
                assert_eq!(disposition.succeeded, ["m"]);
            }
            let signals: Vec<Signal> = sent(&detection.signals).await;
            assert_eq!(
                ids(&signals).len(),
                1,
                "{operation} {timing:?} at {failing}"
            );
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
    let mut detection = Detection::new();
    detection.detector.counts = Arc::new(FailsToNote {
        counts: detection.kv.clone(),
        failures_left: Mutex::new(2),
    });
    let mut failures = failures(0..10, "alice");
    let last = failures.pop().unwrap();
    detect_one_by_one(&detection, &failures).await;
    assert_eq!(detection.signals.waiting(), 0);
    detection.commit(vec![last.clone()]).await;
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

/// Otherwise an attack that goes on writes to one place of the database with each batch.
#[tokio::test]
async fn an_attack_that_goes_on_writes_nothing_more_once_it_is_known() {
    let mut rules = starter_rules();
    rules.retain(|rule| rule.rule_id.as_str() == "ssh_many_failed_logins");
    let mut detection = Detection::with_rules(rules);
    detect_one_by_one(&detection, &failures(0..10, "alice")).await;
    assert_eq!(detection.signals.waiting(), 1);
    let fail_next_note = || {
        let faults = &detection.notes.faults;
        faults.fail_next(
            "kv.put_if_absent",
            ErrorKind::Retryable,
            FaultTiming::Before,
        );
    };
    fail_next_note();
    detect_one_by_one(&detection, &failures(10..15, "alice")).await;

    // A detector that started later tries to write, and then learns it from the counts.
    detection.detector.known_groups = KnownGroups::default();
    let later = failures(15..17, "alice");
    detection.commit(later.clone()).await;
    assert_eq!(detection.detect(&later[0].raw_object_id).await.retry, ["m"]);
    detect_one_by_one(&detection, &later[..1]).await;
    fail_next_note();
    detect_one_by_one(&detection, &later[1..]).await;
    assert_eq!(detection.signals.waiting(), 1);
}

struct Stopped;

#[async_trait]
impl DecisionProgram<LookCheck> for Stopped {
    async fn ask(&self, _: &LookFacts) -> std::result::Result<LookDecision, ProgramFailure> {
        Err(ProgramFailure::Stopped)
    }
}

#[tokio::test]
async fn if_nobody_says_what_to_read_the_match_is_found() {
    let mut detection = Detection::new();
    detection.detector.look_check = Arc::new(Stopped);
    detect_one_by_one(&detection, &failures(0..10, "alice")).await;
    let signals: Vec<Signal> = sent(&detection.signals).await;
    assert_eq!(signals.len(), 1);
}

#[tokio::test]
async fn an_event_that_two_raw_objects_have_counts_once_in_a_batch() {
    let detection = Detection::new();
    let again = |event: &Event| Event {
        raw_object_id: format!("again-{}", event.raw_object_id.as_str())
            .parse()
            .unwrap(),
        ..event.clone()
    };
    let failures = failures(0..8, "alice");
    let copies = failures.iter().map(again);
    let events: Vec<Event> = failures.iter().cloned().chain(copies).collect();
    detection.commit(events.clone()).await;
    let messages = events.iter().map(|event| Message {
        message_id: event.raw_object_id.to_string(),
        body: detection.committed(&event.raw_object_id).to_string(),
        attempt: 1,
    });
    let messages: Vec<_> = messages.collect();
    let disposition = detection.detector.handle(&messages).await;
    assert_eq!(disposition.succeeded.len(), 16);
    assert_eq!(detection.groups_read(), 0);
}

/// The database has deleted the group by then.
#[tokio::test]
async fn logs_that_arrive_ten_days_apart_are_no_match() {
    const DAY_MS: i64 = 24 * 60 * 60 * 1000;
    for (days, expected) in [(9, 1), (11, 0)] {
        let detection = Detection::new();
        let failures = failures(0..10, "alice");
        detect_one_by_one(&detection, &failures[..9]).await;
        // The window ended on January 15th, and it is February by now.
        detection.clock.advance_ms(days * DAY_MS);
        detect_one_by_one(&detection, &failures[9..]).await;
        assert_eq!(detection.signals.waiting(), expected, "after {days} days");
    }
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
    let detection = Detection::with_rules(vec![rule("few", 2), rule("many", 5)]);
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
        body: detection.committed(&event.raw_object_id).to_string(),
        attempt: 1,
    });
    let messages: Vec<Message> = messages.collect();
    detection.detector.handle(&messages).await
}

#[tokio::test]
async fn a_batch_counts_together_and_tells_of_one_match() {
    let detection = Detection::new();
    let failures = failures(0..10, "alice");
    detection.commit(failures.clone()).await;
    let disposition = detect_together(&detection, &failures).await;
    assert_eq!(disposition.succeeded.len(), 10);
    assert_eq!(detection.groups_read(), 1);
    let signals: Vec<Signal> = sent(&detection.signals).await;
    assert_eq!(ids(&signals).len(), 1);
}

/// The files of all ten messages would not fit into memory together.
#[tokio::test]
async fn a_batch_with_large_files_is_read_in_parts() {
    let detection = Detection::new();
    let failures = failures(0..10, "alice");
    detection.commit(failures.clone()).await;
    for file in detection.files_of.lock().unwrap().values_mut().flatten() {
        file.bytes = 3 * 1024 * 1024;
    }
    let disposition = detect_together(&detection, &failures).await;
    assert_eq!(disposition.succeeded.len(), 10);
    let signals: Vec<Signal> = sent(&detection.signals).await;
    assert_eq!(signals[0].event_ids.len(), 10);
    // The last part has the last two, and both tell of it.
    assert_eq!((signals.len(), ids(&signals).len()), (2, 1));
}

#[tokio::test]
async fn a_read_that_fails_holds_back_only_its_own_message() {
    for operation in ["blob.get", "kv.query"] {
        let detection = Detection::new();
        let failures = failures(0..10, "alice");
        detection.commit(failures.clone()).await;
        let faults = match operation {
            "blob.get" => &detection.files.faults,
            _ => &detection.notes.faults,
        };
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
    detection.commit(events).await;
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
    detection.commit(events).await;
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
    detection.commit(events).await;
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
        ("blob.get", 0),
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
            detection.commit(events).await;
            let faults = match place {
                0 => &detection.files.faults,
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
async fn a_message_that_nobody_can_read_goes_to_a_person() {
    let detection = Detection::new();
    assert_eq!(detection.handle(json!({})).await.dead_letter, ["m"]);
}

/// Somebody deletes a file once the detector is finished with it, and a message can still come again.
#[tokio::test]
async fn a_message_that_comes_after_its_file_is_gone_is_done() {
    let detection = Detection::new();
    let events = [login(0, "alice", true)];
    detect_one_by_one(&detection, &events).await;
    let raw_object_id = &events[0].raw_object_id;
    for file in detection.paths_of(raw_object_id) {
        detection.files.delete(&file).await.unwrap();
    }
    let _: Vec<Signal> = sent(&detection.signals).await;
    let disposition = detection.detect(raw_object_id).await;
    assert_eq!(disposition.succeeded, ["m"]);
    assert!(sent::<Signal>(&detection.signals).await.is_empty());
}

#[tokio::test]
async fn a_file_is_released_only_when_everybody_knows_what_is_in_it() {
    let detection = Detection::new();
    let event = login(0, "alice", true);
    let raw_object_id = event.raw_object_id.to_string();
    detection.commit(vec![event]).await;
    let files = detection.paths_of(&raw_object_id);
    let are_released = || detection.detector.detected.are_noted(&files);

    let faults = &detection.stats.faults;
    faults.fail_next("queue.send", ErrorKind::Retryable, FaultTiming::Before);
    assert_eq!(detection.detect(&raw_object_id).await.retry, ["m"]);
    assert_eq!(are_released().await.unwrap(), [false]);

    assert_eq!(detection.detect(&raw_object_id).await.succeeded, ["m"]);
    assert_eq!(are_released().await.unwrap(), [true]);
}

/// Then something is wrong, and nobody may take it for done.
#[tokio::test]
async fn a_message_whose_file_was_never_read_and_is_gone_is_not_done() {
    let detection = Detection::new();
    let event = login(0, "alice", true);
    let raw_object_id = event.raw_object_id.to_string();
    detection.commit(vec![event]).await;
    for file in detection.paths_of(&raw_object_id) {
        detection.files.delete(&file).await.unwrap();
    }
    assert_eq!(detection.detect(&raw_object_id).await.retry, ["m"]);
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
    for event in &mut events {
        event.raw_object_id = "many".parse().unwrap();
    }
    let success = login(550, "alice", true);
    let success_id = success.event_id.clone();
    detection.commit(events).await;
    detection.detect("many").await;
    sent::<Signal>(&detection.signals).await;
    detect_one_by_one(&detection, &[success]).await;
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
    detection.commit(events).await;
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
