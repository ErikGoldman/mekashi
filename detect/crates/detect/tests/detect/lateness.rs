//! Runs the finished program V43, with everything outside in memory.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use decision_programs::{ProgramClient, built_programs};
use detect::{
    ArrivalGaps, HourGap, LateKind, LateSender, LateSenders, LatenessChecker, SenderGaps,
    late_senders,
};
use siem_contracts::interfaces::Clock;
use siem_contracts::settings::{default_event_times, save_record};
use siem_contracts::testing::{FaultTiming, ManualClock, MemoryKv, MemoryQueue};
use siem_contracts::{
    Alert, AlertKind, ErrorKind, EventTimesSetting, InterfaceError, Severity, SourceScope,
    Timestamp, TraceId, kv_keys,
};

use crate::sent;

const MINUTE_MS: u64 = 60 * 1000;
const HOUR_MS: u64 = 60 * MINUTE_MS;

#[derive(Default)]
struct Gaps {
    all: Mutex<Vec<SenderGaps>>,
    asked: Mutex<Vec<(Timestamp, Timestamp)>>,
}

#[async_trait]
impl ArrivalGaps for Gaps {
    async fn gaps(
        &self,
        since: &Timestamp,
        oldest_event: &Timestamp,
        _: &TraceId,
    ) -> Result<Vec<SenderGaps>, InterfaceError> {
        let asked = (since.clone(), oldest_event.clone());
        self.asked.lock().unwrap().push(asked);
        Ok(self.all.lock().unwrap().clone())
    }
}

struct World {
    clock: Arc<ManualClock>,
    kv: Arc<MemoryKv>,
    gaps: Arc<Gaps>,
    alerts: Arc<MemoryQueue>,
}

/// The gaps of the last hours in minutes, the newest last.
type Sender<'a> = (&'a str, &'a str, &'a [u64]);

impl World {
    fn new() -> Self {
        let start = "2026-01-15T12:10:00.000Z".parse().unwrap();
        let clock = Arc::new(ManualClock::starting_at(&start));
        Self {
            kv: Arc::new(MemoryKv::new(clock.clone())),
            gaps: Arc::default(),
            alerts: Arc::default(),
            clock,
        }
    }

    fn checker(&self) -> LatenessChecker {
        LatenessChecker {
            kv: self.kv.clone(),
            gaps: self.gaps.clone(),
            alerts: self.alerts.clone(),
            clock: self.clock.clone(),
            program: Arc::new(ProgramClient::of_decision(
                &built_programs(),
                Duration::from_secs(20),
            )),
        }
    }

    /// An hour later.
    async fn check(&self, senders: &[Sender<'_>]) -> Vec<LateSenders> {
        self.clock.advance_ms(HOUR_MS as i64);
        let this_hour = self.clock.now().unix_ms().unwrap() as u64 / HOUR_MS;
        let to_gaps = |(source_id, machine, minutes): &Sender| SenderGaps {
            source_id: source_id.parse().unwrap(),
            machine: machine.parse().ok(),
            hours: (this_hour + 1 - minutes.len() as u64..)
                .zip(*minutes)
                .map(|(hour, minutes)| HourGap {
                    hour_unix_ms: hour * HOUR_MS,
                    gap_ms: minutes * MINUTE_MS,
                })
                .collect(),
        };
        *self.gaps.all.lock().unwrap() = senders.iter().map(to_gaps).collect();
        assert_eq!(self.checker().check().await.unwrap().failed, 0);
        late_senders(&*self.kv).await.unwrap()
    }

    async fn save(&self, scope: SourceScope, change: impl FnOnce(&mut EventTimesSetting)) {
        let mut setting = default_event_times();
        setting.scope = scope;
        change(&mut setting);
        let key = kv_keys::event_times(&setting.scope);
        save_record(&*self.kv, &key, &setting).await.unwrap();
    }
}

/// Source, machine and kind. The machine is empty for a whole source.
fn found(late: &[LateSenders]) -> Vec<(&str, &str, LateKind)> {
    fn machine(it: &LateSender) -> &str {
        it.machine.as_ref().map_or("", |name| name.as_str())
    }
    let mut found = Vec::new();
    for LateSenders {
        source_id, late, ..
    } in late
    {
        found.extend(
            late.iter()
                .map(|it| (source_id.as_str(), machine(it), it.kind)),
        );
    }
    found.sort_by_key(|it| (it.0, it.1));
    found
}

#[tokio::test]
async fn machines_that_are_never_up_to_date_are_found_with_the_likely_cause() {
    let world = World::new();
    let late = world
        .check(&[
            ("a", "", &[0, 0, 0]),
            ("a", "current", &[0, 1, 0]),
            ("a", "was-current-once", &[300, 300, 59, 300]),
            ("a", "was-offline", &[900, 600, 300]),
            ("a", "new", &[300, 300]),
            ("a", "time-zone", &[120, 121, 122]),
            ("a", "clock", &[97, 98, 97]),
            ("a", "slow", &[100, 160, 220]),
            ("a", "batches", &[100, 700, 105]),
        ])
        .await;
    assert_eq!(
        found(&late),
        [
            ("a", "batches", LateKind::Varies),
            ("a", "clock", LateKind::SameGap),
            ("a", "slow", LateKind::FallsBehind),
            ("a", "time-zone", LateKind::SameGap),
        ]
    );
    let of = |name: &str| {
        let is_it = |it: &&LateSender| it.machine.as_ref().unwrap().as_str() == name;
        late[0].late.iter().find(is_it).unwrap()
    };
    assert!(of("time-zone").likely_cause().contains("wrong time zone"));
    assert!(of("clock").likely_cause().contains("clock"));
    let slow = of("slow");
    let gaps = (slow.least_gap_ms, slow.most_gap_ms);
    assert_eq!(gaps, (100 * MINUTE_MS, 220 * MINUTE_MS));
}

#[tokio::test]
async fn people_hear_of_a_source_once_and_the_alert_names_no_machine() {
    let world = World::new();
    let one: Sender = ("a", "secret-host-1", &[300, 300, 300]);
    let other: Sender = ("a", "secret-host-2", &[300, 300, 300]);
    world.check(&[one]).await;
    for _ in 0..23 {
        world.check(&[one, other]).await;
    }
    let alerts: Vec<Alert> = sent(&world.alerts).await;
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].kind, AlertKind::LateSenders);
    assert_eq!(alerts[0].severity, Severity::Low);
    assert!(!serde_json::to_string(&alerts).unwrap().contains("secret"));
    // Only the second machine is news.
    for _ in 0..30 {
        world.check(&[one, other]).await;
    }
    let alerts: Vec<Alert> = sent(&world.alerts).await;
    assert_eq!(alerts.len(), 1);
    assert!(alerts[0].body.as_str().contains("up to date: 1."));
}

#[tokio::test]
async fn a_source_that_is_late_as_a_whole_is_one_finding() {
    let world = World::new();
    let gaps: &[u64] = &[120, 120, 120];
    let late = world
        .check(&[("a", "", gaps), ("a", "x", gaps), ("a", "y", gaps)])
        .await;
    assert_eq!(found(&late), [("a", "", LateKind::SameGap)]);
    let alerts: Vec<Alert> = sent(&world.alerts).await;
    assert!(alerts[0].body.as_str().starts_with("No machine of a"));
}

#[tokio::test]
async fn a_finding_ends_when_the_machine_is_current_or_gone() {
    let world = World::new();
    let late: &[u64] = &[300, 300, 300];
    world.check(&[("a", "x", late), ("a", "y", late)]).await;
    // It sends in batches, and this looks as if it caught up.
    let known = world.check(&[("a", "x", &[900, 600, 300])]).await;
    assert_eq!(found(&known), [("a", "x", LateKind::SameGap)]);
    let current = world.check(&[("a", "x", &[900, 600, 2])]).await;
    assert_eq!(found(&current), []);
    world.check(&[("a", "x", late)]).await;
    assert_eq!(found(&world.check(&[]).await), []);
}

#[tokio::test]
async fn the_last_day_counts_if_it_has_enough_hours() {
    let world = World::new();
    let mut gaps = [0; 30];
    gaps[6..].fill(300);
    let one_day_late = world.check(&[("a", "x", &gaps)]).await;
    assert_eq!(found(&one_day_late), [("a", "x", LateKind::SameGap)]);
}

#[tokio::test]
async fn each_source_has_its_own_limit() {
    let world = World::new();
    let limit = |minutes: u64| {
        move |it: &mut EventTimesSetting| it.current_within_minutes = minutes.try_into().unwrap()
    };
    world.save(SourceScope::Global, limit(30)).await;
    let own = SourceScope::Source("patient".parse().unwrap());
    world.save(own, limit(600)).await;
    let gaps: &[u64] = &[45, 45, 45];
    let late = world
        .check(&[("a", "x", gaps), ("patient", "x", gaps)])
        .await;
    assert_eq!(found(&late), [("a", "x", LateKind::SameGap)]);
}

#[tokio::test]
async fn it_reads_back_as_far_as_a_log_may_be_late() {
    let world = World::new();
    let own = SourceScope::Source("a".parse().unwrap());
    let year = |it: &mut EventTimesSetting| it.max_hours_late = 8760.try_into().unwrap();
    world.save(own, year).await;
    world.check(&[]).await;
    let (since, oldest_event) = world.gaps.asked.lock().unwrap()[0].clone();
    assert_eq!(since.as_str(), "2026-01-12T13:10:00.000Z");
    assert_eq!(oldest_event.as_str(), "2025-01-12T13:10:00.000Z");
}

#[tokio::test]
async fn an_alert_that_was_not_sent_is_sent_later_and_keeps_its_id() {
    let world = World::new();
    let one: Sender = ("a", "x", &[300, 300, 300]);
    world.check(&[one]).await;
    let first: Vec<Alert> = sent(&world.alerts).await;

    let world = World::new();
    world
        .alerts
        .faults
        .fail_next("queue.send", ErrorKind::Retryable, FaultTiming::Before);
    world.clock.advance_ms(HOUR_MS as i64);
    let now = world.clock.now().unix_ms().unwrap() as u64;
    *world.gaps.all.lock().unwrap() = vec![SenderGaps {
        source_id: "a".parse().unwrap(),
        machine: "x".parse().ok(),
        hours: vec![
            HourGap {
                hour_unix_ms: now,
                gap_ms: 300 * MINUTE_MS
            };
            3
        ],
    }];
    assert_eq!(world.checker().check().await.unwrap().failed, 1);
    world.check(&[one]).await;
    let later: Vec<Alert> = sent(&world.alerts).await;
    assert_eq!(later.len(), 1);
    assert_eq!(later[0].alert_id, first[0].alert_id);
}

#[tokio::test]
async fn a_source_with_very_many_late_machines_lists_some_and_counts_the_rest() {
    let world = World::new();
    let names: Vec<_> = (0..510).map(|number| format!("m{number}")).collect();
    let senders: Vec<Sender> = names.iter().map(|it| ("a", &**it, &[300; 3][..])).collect();
    let late = world.check(&senders).await;
    assert_eq!((late[0].late.len(), late[0].more), (500, 10));
    let alerts: Vec<Alert> = sent(&world.alerts).await;
    assert!(alerts[0].body.as_str().contains("up to date: 510."));
}
