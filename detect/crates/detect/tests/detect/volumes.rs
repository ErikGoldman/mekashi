//! Runs the finished program V37, with everything outside in memory.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use decision_programs::{ProgramClient, built_programs};
use detect::{
    CheckReport, LogSpending, SignalOutlet, SourceVolume, VolumeChangeKind, VolumeChecker, Volumes,
    volume_changes,
};
use siem_contracts::decisions::{
    DecisionProgram, ProgramFailure, VolumeCheck, VolumeDecision, VolumeFacts,
};
use siem_contracts::testing::{
    FakeDecisionProgram, FaultTiming, ManualClock, MemoryKv, MemoryQueue,
};
use siem_contracts::{
    Alert, AlertKind, ErrorKind, InterfaceError, Severity, Signal, TimeWindow, TraceId,
};

use crate::sent;

const HOUR_MS: i64 = 60 * 60 * 1000;
const USUAL: [u64; 7] = [300, 400, 500, 600, 700, 800, 900];

#[derive(Default)]
struct Counts {
    all: Mutex<Vec<SourceVolume>>,
    asked: Mutex<Vec<(TimeWindow, u32)>>,
    /// None if the query fails.
    spending: Mutex<Option<LogSpending>>,
}

#[async_trait]
impl Volumes for Counts {
    async fn volumes(
        &self,
        window: &TimeWindow,
        earlier_days: u32,
        _: &TraceId,
    ) -> Result<Vec<SourceVolume>, InterfaceError> {
        let asked = (window.clone(), earlier_days);
        self.asked.lock().unwrap().push(asked);
        Ok(self.all.lock().unwrap().clone())
    }

    async fn spending(&self, _: &TimeWindow, _: &TraceId) -> Result<LogSpending, InterfaceError> {
        let spending = *self.spending.lock().unwrap();
        spending.ok_or_else(|| InterfaceError::new(ErrorKind::Retryable, "no answer"))
    }
}

struct World {
    clock: Arc<ManualClock>,
    kv: Arc<MemoryKv>,
    counts: Arc<Counts>,
    signals: Arc<MemoryQueue>,
    signal_rows: Arc<MemoryQueue>,
    entity_rows: Arc<MemoryQueue>,
    alerts: Arc<MemoryQueue>,
}

impl World {
    fn with(volumes: &[SourceVolume]) -> Self {
        let start = "2026-01-15T12:10:00.000Z".parse().unwrap();
        let clock = Arc::new(ManualClock::starting_at(&start));
        let world = Self {
            kv: Arc::new(MemoryKv::new(clock.clone())),
            counts: Arc::default(),
            signals: Arc::default(),
            signal_rows: Arc::default(),
            entity_rows: Arc::default(),
            alerts: Arc::default(),
            clock,
        };
        world.now_there_are(volumes);
        world
    }

    fn now_there_are(&self, volumes: &[SourceVolume]) {
        *self.counts.all.lock().unwrap() = volumes.to_vec();
    }

    fn checker(&self) -> VolumeChecker {
        VolumeChecker {
            kv: self.kv.clone(),
            volumes: self.counts.clone(),
            outlet: SignalOutlet {
                signals: self.signals.clone(),
                signal_rows: self.signal_rows.clone(),
                entity_rows: self.entity_rows.clone(),
            },
            alerts: self.alerts.clone(),
            clock: self.clock.clone(),
            program: Arc::new(ProgramClient::of_decision(
                &built_programs(),
                Duration::from_secs(20),
            )),
        }
    }

    async fn check_every_hour(&self, hours: usize) {
        for _ in 0..hours {
            assert_eq!(self.checker().check().await.unwrap().failed, 0);
            self.clock.advance_ms(HOUR_MS);
        }
    }
}

fn volume(source_id: &str, logs: u64, usual: &[u64]) -> SourceVolume {
    SourceVolume {
        source_id: source_id.parse().unwrap(),
        logs,
        usual: usual.to_vec(),
    }
}

#[tokio::test]
async fn a_drop_and_a_surge_raise_a_signal_that_everybody_gets() {
    let world = World::with(&[
        volume("as_usual", 500, &USUAL),
        volume("dropped", 99, &USUAL),
        volume("new", 0, &USUAL[1..]),
        volume("surged", 2701, &USUAL),
    ]);
    world.check_every_hour(1).await;
    let signals: Vec<Signal> = sent(&world.signals).await;
    let found: Vec<_> = signals
        .iter()
        .map(|it| (it.rule_id.as_str(), it.source_id.as_str()))
        .collect();
    assert_eq!(
        found,
        [("volume_drop", "dropped"), ("volume_surge", "surged")]
    );
    let signal = &signals[0];
    assert_eq!(signal.severity, Severity::Medium);
    assert_eq!(signal.entities[0].type_.as_str(), "source");
    assert_eq!(signal.entities[0].value.as_str(), "dropped");
    assert_eq!(signal.window.start.as_str(), "2026-01-15T11:00:00.000Z");
    assert_eq!(signal.window.end.as_str(), "2026-01-15T12:00:00.000Z");
    let asked = world.counts.asked.lock().unwrap()[0].clone();
    assert_eq!(asked, (signal.window.clone(), 7));
    assert_eq!(sent::<Signal>(&world.signal_rows).await, signals);
    assert_eq!(world.entity_rows.waiting(), 2);
}

#[tokio::test]
async fn people_hear_at_once_what_a_surge_costs() {
    // Two dollars for a million logs, so 2,400,000 more a day cost 4.80.
    let known = LogSpending {
        cost_microusd: 14_000_000,
        logs: 7_000_000,
    };
    let costs = "If it goes on, it costs about $4.80 more a day.";
    let unknown = "What that costs is not known yet.";
    let nothing = Some(LogSpending::default());
    for (spending, ending) in [(Some(known), costs), (nothing, unknown), (None, unknown)] {
        let world = World::with(&[
            volume("dropped", 0, &USUAL),
            volume("surged", 100_900, &USUAL),
        ]);
        *world.counts.spending.lock().unwrap() = spending;
        world.check_every_hour(2).await;
        let [alert]: [Alert; 1] = sent(&world.alerts).await.try_into().unwrap();
        let begin = "surged sent 100900 logs in the hour before 2026-01-15T12:00:00.000Z. \
                     In the same hour of the last 7 days it sent at most 900.";
        assert_eq!(alert.body.as_str(), format!("{begin} {ending}"));
        assert_eq!(alert.kind, AlertKind::MandatoryAlert);
        let signals: Vec<Signal> = sent(&world.signals).await;
        let surge = signals.iter().find(|it| it.mandatory_alert).unwrap();
        assert_eq!(surge.rule_id.as_str(), "volume_surge");
        assert_eq!(alert.alert_id.as_str(), surge.signal_id.as_str());
    }
}

/// Otherwise people would never hear of it.
#[tokio::test]
async fn a_surge_waits_until_its_alert_is_sent() {
    let world = World::with(&[volume("a", 5000, &USUAL)]);
    let faults = &world.alerts.faults;
    faults.fail_next("queue.send", ErrorKind::Retryable, FaultTiming::Before);
    assert_eq!(world.checker().check().await.unwrap().failed, 1);
    assert!(!volume_changes(&*world.kv).await.unwrap()[0].is_told);
    assert_eq!(world.signals.waiting(), 0);
    world.check_every_hour(1).await;
    assert_eq!(sent::<Alert>(&world.alerts).await.len(), 1);
    assert_eq!(world.signals.waiting(), 1);
}

#[tokio::test]
async fn a_source_raises_at_most_one_signal_a_day() {
    let world = World::with(&[volume("a", 0, &USUAL)]);
    world.check_every_hour(12).await;
    // The way back to normal can look like a surge.
    world.now_there_are(&[volume("a", 5000, &USUAL)]);
    world.check_every_hour(37).await;
    let signals: Vec<Signal> = sent(&world.signals).await;
    let found: Vec<_> = signals
        .iter()
        .map(|it| (it.rule_id.as_str(), &it.window.end.as_str()[..13]))
        .collect();
    let expected = [
        ("volume_drop", "2026-01-15T12"),
        ("volume_surge", "2026-01-16T12"),
        ("volume_surge", "2026-01-17T12"),
    ];
    assert_eq!(found, expected);
}

/// The hour is part of the signal, so the first try must decide it. By the second one, all can be as usual, or the
/// source can be gone.
#[tokio::test]
async fn a_signal_that_was_not_confirmed_is_sent_again_unchanged() {
    for timing in [FaultTiming::Before, FaultTiming::After] {
        for queue in ["signals", "signal_rows", "entity_rows"] {
            let world = World::with(&[volume("a", 0, &USUAL)]);
            let failing = match queue {
                "signals" => &world.signals,
                "signal_rows" => &world.signal_rows,
                _ => &world.entity_rows,
            };
            failing
                .faults
                .fail_next("queue.send", ErrorKind::Retryable, timing);
            assert_eq!(world.checker().check().await.unwrap().failed, 1);
            assert!(!volume_changes(&*world.kv).await.unwrap()[0].is_told);
            world.clock.advance_ms(HOUR_MS);
            world.now_there_are(&[]);
            world.check_every_hour(3).await;
            let mut signals: Vec<Signal> = sent(&world.signals).await;
            signals.dedup();
            assert_eq!(signals.len(), 1, "{queue} {timing:?}");
            assert_eq!(signals[0].rule_id.as_str(), "volume_drop");
            assert_eq!(signals[0].window.end.as_str(), "2026-01-15T12:00:00.000Z");
            let changes = volume_changes(&*world.kv).await.unwrap();
            assert!(changes[0].is_told);
            assert_eq!(changes[0].kind, VolumeChangeKind::Drop);
        }
    }
}

/// Another process checks while this one waits for its decision.
struct ChecksMeanwhile {
    other: VolumeChecker,
    clock: Arc<ManualClock>,
}

#[async_trait]
impl DecisionProgram<VolumeCheck> for ChecksMeanwhile {
    async fn ask(&self, facts: &VolumeFacts) -> Result<VolumeDecision, ProgramFailure> {
        self.clock.advance_ms(1);
        self.other.check().await.unwrap();
        self.other.program.ask(facts).await
    }
}

#[tokio::test]
async fn two_checks_at_once_raise_one_signal() {
    let world = World::with(&[volume("a", 0, &USUAL)]);
    let slower = VolumeChecker {
        program: Arc::new(ChecksMeanwhile {
            other: world.checker(),
            clock: world.clock.clone(),
        }),
        ..world.checker()
    };
    let nothing = CheckReport { told: 0, failed: 1 };
    // The first finding makes the note, and the second one changes it.
    for _ in 0..2 {
        assert_eq!(slower.check().await.unwrap(), nothing);
        assert_eq!(sent::<Signal>(&world.signals).await.len(), 1);
        world.clock.advance_ms(25 * HOUR_MS);
    }
}

#[tokio::test]
async fn nothing_is_forgotten_when_the_program_fails() {
    let world = World::with(&[volume("a", 0, &USUAL)]);
    let stopped = VolumeChecker {
        program: Arc::new(FakeDecisionProgram::default()),
        ..world.checker()
    };
    let nothing = CheckReport { told: 0, failed: 1 };
    assert_eq!(stopped.check().await.unwrap(), nothing);
    world.check_every_hour(1).await;
    assert_eq!(sent::<Signal>(&world.signals).await.len(), 1);
}
