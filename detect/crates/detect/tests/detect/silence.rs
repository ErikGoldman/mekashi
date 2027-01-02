//! Runs the finished program V13, with everything outside in memory.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use decision_programs::{ProgramClient, built_programs};
use detect::{CheckReport, SignalOutlet, SilenceChecker, watched_senders};
use serde_json::json;
use siem_contracts::interfaces::{Clock, Kv, KvKey, KvPage, KvRecord};
use siem_contracts::last_arrivals::LastArrivals;
use siem_contracts::progress::{Progress, Step};
use siem_contracts::settings::save_record;
use siem_contracts::table_parts::{FIRST_PART, PartNumber};
use siem_contracts::test_log::{Entrance, TestState};
use siem_contracts::testing::{
    FakeDecisionProgram, FaultTiming, ManualClock, MemoryKv, MemoryQueue,
};
use siem_contracts::{ErrorKind, ExpectedSender, Result, Severity, Signal, Timestamp, kv_keys};
use tokio::sync::Notify;

use crate::sent;

const START: &str = "2026-01-15T12:00:00.000Z";
const HOUR_MS: i64 = 60 * 60 * 1000;

struct World {
    clock: Arc<ManualClock>,
    kv: Arc<MemoryKv>,
    signals: Arc<MemoryQueue>,
    signal_rows: Arc<MemoryQueue>,
    entity_rows: Arc<MemoryQueue>,
}

impl World {
    /// Two hours without a log are a silence.
    async fn expecting(machines: &[Option<&str>]) -> Self {
        let clock = Arc::new(ManualClock::starting_at(&START.parse().unwrap()));
        let world = Self {
            kv: Arc::new(MemoryKv::new(clock.clone())),
            signals: Arc::default(),
            signal_rows: Arc::default(),
            entity_rows: Arc::default(),
            clock,
        };
        for machine in machines {
            world.write(&sender(*machine, false)).await;
        }
        world
    }

    async fn write(&self, sender: &ExpectedSender) {
        let key = kv_keys::expected_sender(&sender.source_id, sender.entity.as_ref());
        let value = serde_json::to_string(sender).unwrap();
        match self.kv.get(&key).await {
            Ok(old) => self
                .kv
                .compare_and_set(&key, &old.version, &value, None)
                .await
                .unwrap(),
            Err(_) => self.kv.put_if_absent(&key, &value, None).await.unwrap(),
        };
    }

    fn checker(&self) -> SilenceChecker {
        SilenceChecker {
            kv: self.kv.clone(),
            outlet: SignalOutlet {
                signals: self.signals.clone(),
                signal_rows: self.signal_rows.clone(),
                entity_rows: self.entity_rows.clone(),
            },
            clock: self.clock.clone(),
            program: Arc::new(ProgramClient::of_decision(
                &built_programs(),
                Duration::from_secs(20),
            )),
        }
    }

    async fn check_every_hour(&self, hours: usize) {
        for _ in 0..hours {
            self.clock.advance_ms(HOUR_MS);
            assert_eq!(self.checker().check().await.unwrap().failed, 0);
        }
    }

    async fn something_arrives(&self) {
        let arrivals = LastArrivals::new(self.kv.clone());
        for sender in watched_senders(&*self.kv).await.unwrap() {
            let ExpectedSender {
                source_id, entity, ..
            } = sender.sender;
            let now = self.clock.now();
            let noted = arrivals.note(&source_id, entity.as_ref(), &now).await;
            noted.unwrap();
        }
    }

    /// As a step notes it that is finished with a log of this moment.
    async fn note(&self, step: Step) {
        let progress = Progress::new(self.kv.clone(), self.clock.clone());
        let source_id = "syslog".parse().unwrap();
        let noted = progress.note(&source_id, step, &self.clock.now()).await;
        noted.unwrap();
    }

    async fn note_entrance(&self, open_again_since: Option<Timestamp>, seen_open_at: Timestamp) {
        let state = TestState {
            entrance: Some(Entrance {
                open_again_since,
                seen_open_at,
            }),
            ..TestState::default()
        };
        let key = kv_keys::test_state();
        save_record(&*self.kv, &key, &state).await.unwrap();
    }

    async fn sent(&self) -> Vec<Signal> {
        sent(&self.signals).await
    }
}

fn sender(machine: Option<&str>, is_retired: bool) -> ExpectedSender {
    let mut sender = json!({
        "schema_version": 1, "source_id": "syslog", "silent_after_minutes": 120,
        "expected_since": START, "is_retired": is_retired,
    });
    if let Some(machine) = machine {
        sender["entity"] = json!({ "type": "hostname", "value": machine });
    }
    serde_json::from_value(sender).unwrap()
}

#[tokio::test]
async fn a_silent_machine_raises_one_signal_and_not_a_stream() {
    let world = World::expecting(&[Some("web-1")]).await;
    world.check_every_hour(1).await;
    assert_eq!(world.sent().await, []);
    world.check_every_hour(30).await;
    let signals = world.sent().await;
    assert_eq!(signals.len(), 1);
    let signal = &signals[0];
    assert_eq!(signal.window.start.as_str(), START);
    assert_eq!(signal.window.end.as_str(), "2026-01-15T14:00:00.000Z");
    assert_eq!(signal.event_time, signal.window.end);
    assert_eq!(signal.severity, Severity::Medium);
    assert_eq!(signal.entities[0].value.as_str(), "web-1");
    assert_eq!(world.signal_rows.waiting(), 1);
    assert_eq!(world.entity_rows.waiting(), 1);
}

#[tokio::test]
async fn a_machine_that_was_back_raises_another_signal() {
    let world = World::expecting(&[Some("web-1")]).await;
    world.check_every_hour(5).await;
    world.something_arrives().await;
    world.check_every_hour(1).await;
    let watched = watched_senders(&*world.kv).await.unwrap();
    assert_eq!(watched[0].silence, None);
    world.check_every_hour(5).await;
    let signals = world.sent().await;
    assert_eq!(signals.len(), 2);
    assert!(signals[0].window.end < signals[1].window.start);
    assert_ne!(signals[0].signal_id, signals[1].signal_id);
}

#[tokio::test]
async fn a_machine_that_sends_raises_none() {
    let world = World::expecting(&[Some("web-1"), None]).await;
    for _ in 0..10 {
        world.something_arrives().await;
        world.check_every_hour(1).await;
    }
    assert_eq!(world.sent().await, []);
}

#[tokio::test]
async fn a_retired_machine_raises_none() {
    let world = World::expecting(&[]).await;
    world.write(&sender(Some("web-1"), true)).await;
    world.check_every_hour(5).await;
    assert_eq!(world.sent().await, []);
}

#[tokio::test]
async fn two_machines_and_a_whole_source_raise_a_signal_each() {
    let world = World::expecting(&[Some("web-1"), Some("web-2"), None]).await;
    world.check_every_hour(5).await;
    let signals = world.sent().await;
    let mut ids: Vec<_> = signals.iter().map(|signal| &signal.signal_id).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 3);
    let whole = signals.iter().find(|s| *s.entities[0].type_ == *"source");
    assert_eq!(whole.unwrap().entities[0].value.as_str(), "syslog");
}

/// The time of the check is part of the signal, so the first try must decide it.
#[tokio::test]
async fn a_signal_that_was_not_confirmed_is_sent_again_unchanged() {
    for timing in [FaultTiming::Before, FaultTiming::After] {
        for queue in ["signals", "signal_rows", "entity_rows"] {
            let world = World::expecting(&[Some("web-1")]).await;
            let failing = match queue {
                "signals" => &world.signals,
                "signal_rows" => &world.signal_rows,
                _ => &world.entity_rows,
            };
            failing
                .faults
                .fail_next("queue.send", ErrorKind::Retryable, timing);
            world.clock.advance_ms(3 * HOUR_MS);
            assert_eq!(world.checker().check().await.unwrap().failed, 1);
            world.clock.advance_ms(HOUR_MS);
            world.something_arrives().await;
            world.check_every_hour(4).await;
            let mut signals = world.sent().await;
            assert!(signals.len() >= 2, "{queue} {timing:?}");
            signals.dedup();
            let ends: Vec<_> = signals.iter().map(|s| s.window.end.as_str()).collect();
            assert_eq!(
                ends,
                ["2026-01-15T15:00:00.000Z", "2026-01-15T18:00:00.000Z"]
            );
        }
    }
}

#[tokio::test]
async fn nobody_is_forgotten_when_the_program_fails() {
    let world = World::expecting(&[Some("web-1")]).await;
    world.clock.advance_ms(3 * HOUR_MS);
    let stopped = SilenceChecker {
        program: Arc::new(FakeDecisionProgram::default()),
        ..world.checker()
    };
    let nothing = CheckReport { told: 0, failed: 1 };
    assert_eq!(stopped.check().await.unwrap(), nothing);
    world.check_every_hour(1).await;
    assert_eq!(world.sent().await.len(), 1);
}

/// Waits after it has read something of this partition.
struct SlowKv {
    kv: Arc<MemoryKv>,
    waits_at: String,
    has_read: Notify,
    may_go_on: Notify,
}

#[async_trait]
impl Kv for SlowKv {
    async fn get(&self, key: &KvKey) -> Result<KvRecord> {
        self.kv.get(key).await
    }

    async fn put_if_absent(
        &self,
        key: &KvKey,
        value: &str,
        expires_at: Option<&Timestamp>,
    ) -> Result<String> {
        self.kv.put_if_absent(key, value, expires_at).await
    }

    async fn compare_and_set(
        &self,
        key: &KvKey,
        expected_version: &str,
        value: &str,
        expires_at: Option<&Timestamp>,
    ) -> Result<String> {
        let kv = &self.kv;
        kv.compare_and_set(key, expected_version, value, expires_at)
            .await
    }

    async fn query(
        &self,
        partition: &str,
        sort_prefix: &str,
        page: Option<&str>,
        limit: usize,
    ) -> Result<KvPage> {
        self.kv.query(partition, sort_prefix, page, limit).await
    }

    async fn batch_get(&self, keys: &[KvKey]) -> Result<Vec<Option<KvRecord>>> {
        let found = self.kv.batch_get(keys).await;
        if keys.iter().any(|key| key.partition == self.waits_at) {
            self.has_read.notify_one();
            self.may_go_on.notified().await;
        }
        found
    }
}

fn last_arrivals() -> String {
    kv_keys::last_arrival(&"syslog".parse().unwrap(), None).partition
}

#[tokio::test]
async fn two_checks_at_once_tell_of_a_silence_once() {
    let world = World::expecting(&[Some("web-1")]).await;
    world.check_every_hour(5).await;
    assert_eq!(world.sent().await.len(), 1);
    let kv = Arc::new(SlowKv {
        kv: world.kv.clone(),
        waits_at: last_arrivals(),
        has_read: Notify::new(),
        may_go_on: Notify::new(),
    });
    let slow = SilenceChecker {
        kv: kv.clone(),
        ..world.checker()
    };
    let end_of_the_silence = async {
        kv.has_read.notified().await;
        world.something_arrives().await;
        world.checker().check().await.unwrap();
        kv.may_go_on.notify_one();
    };
    let (report, ()) = tokio::join!(slow.check(), end_of_the_silence);
    assert_eq!(report.unwrap(), CheckReport::default());
    assert_eq!(world.sent().await, []);
}

const ALL_STEPS: [Step; 3] = [
    Step::Received,
    Step::Bundled(FIRST_PART),
    Step::Detected(FIRST_PART),
];

/// Each time, everything stops after one step more. Logs still come, and nobody can know from whom.
#[tokio::test]
async fn nobody_is_silent_while_their_logs_are_on_their_way() {
    for finished in 1..ALL_STEPS.len() {
        let world = World::expecting(&[Some("web-1")]).await;
        for step in ALL_STEPS {
            world.note(step).await;
        }
        for _ in 0..10 {
            world.check_every_hour(1).await;
            for step in &ALL_STEPS[..finished] {
                world.note(*step).await;
            }
        }
        world.check_every_hour(1).await;
        assert_eq!(world.sent().await, [], "{finished}");

        // The machine really is silent, and other machines are not. That shows once everything has caught up.
        for step in ALL_STEPS {
            world.note(step).await;
        }
        world.check_every_hour(1).await;
        assert_eq!(world.sent().await.len(), 1, "{finished}");
    }
}

#[tokio::test]
async fn one_part_that_is_behind_keeps_its_source_from_being_silent() {
    let world = World::expecting(&[Some("web-1")]).await;
    let later_part = PartNumber::all().last().unwrap();
    world.note(Step::Detected(later_part)).await;
    world.clock.advance_ms(HOUR_MS);
    world.note(Step::Bundled(later_part)).await;
    for step in ALL_STEPS {
        world.note(step).await;
    }
    world.check_every_hour(5).await;
    assert_eq!(world.sent().await, []);
}

#[tokio::test]
async fn a_source_is_not_silent_while_the_batcher_is_behind() {
    let world = World::expecting(&[None]).await;
    world.note(Step::Received).await;
    world.note(Step::Bundled(FIRST_PART)).await;
    world.clock.advance_ms(HOUR_MS / 2);
    world.note(Step::Received).await;
    world.check_every_hour(5).await;
    assert_eq!(world.sent().await, []);
}

/// The batcher hears of each log of a source, so nobody has to wait for the detector.
#[tokio::test]
async fn a_whole_source_is_silent_even_if_the_detector_never_finishes() {
    let world = World::expecting(&[Some("web-1"), None]).await;
    world.note(Step::Received).await;
    world.note(Step::Bundled(FIRST_PART)).await;
    world.check_every_hour(5).await;
    let signals = world.sent().await;
    let silent: Vec<&str> = signals
        .iter()
        .map(|it| it.entities[0].value.as_str())
        .collect();
    assert_eq!(silent, ["syslog"]);
}

#[tokio::test]
async fn nobody_is_silent_while_the_entrance_is_closed() {
    let world = World::expecting(&[Some("web-1"), None]).await;
    let start = world.clock.now();
    world.note_entrance(None, start).await;
    world.check_every_hour(5).await;
    assert_eq!(world.sent().await, []);

    // They get as much time as always to send something.
    let open_again = world.clock.now();
    world.clock.advance_ms(HOUR_MS);
    let now = world.clock.now();
    world.note_entrance(Some(open_again.clone()), now).await;
    world.checker().check().await.unwrap();
    assert_eq!(world.sent().await, []);
    world.clock.advance_ms(HOUR_MS);
    let now = world.clock.now();
    world.note_entrance(Some(open_again.clone()), now).await;
    world.checker().check().await.unwrap();
    let signals = world.sent().await;
    assert_eq!(signals.len(), 2);
    assert_eq!(signals[0].window.start, open_again);
}

#[tokio::test]
async fn a_silence_that_began_before_the_entrance_closed_is_told_once() {
    let world = World::expecting(&[Some("web-1")]).await;
    world.check_every_hour(5).await;
    assert_eq!(world.sent().await.len(), 1);
    let open_again = world.clock.now();
    world.clock.advance_ms(5 * HOUR_MS);
    let now = world.clock.now();
    world.note_entrance(Some(open_again), now).await;
    world.checker().check().await.unwrap();
    assert_eq!(world.sent().await, []);
}

/// The check has read how far the detector is, and only then the detector finishes its log.
#[tokio::test]
async fn a_log_that_arrives_during_the_check_makes_nobody_silent() {
    let world = World::expecting(&[Some("web-1")]).await;
    for step in ALL_STEPS {
        world.note(step).await;
    }
    world.clock.advance_ms(5 * HOUR_MS);
    world.note(Step::Received).await;
    world.note(Step::Bundled(FIRST_PART)).await;
    let kv = Arc::new(SlowKv {
        kv: world.kv.clone(),
        waits_at: last_arrivals(),
        has_read: Notify::new(),
        may_go_on: Notify::new(),
    });
    let slow = SilenceChecker {
        kv: kv.clone(),
        ..world.checker()
    };
    let detection = async {
        kv.has_read.notified().await;
        world.something_arrives().await;
        world.note(Step::Detected(FIRST_PART)).await;
        kv.may_go_on.notify_one();
    };
    let (report, ()) = tokio::join!(slow.check(), detection);
    assert_eq!(report.unwrap(), CheckReport::default());
    assert_eq!(world.sent().await, []);
}
