//! Runs the finished program V36, with everything outside in memory.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use decision_programs::{ProgramClient, built_programs};
use detect::{
    CheckReport, EnoughSignals, SignalOutlet, SlowAttackFinder, Suspect, WeakSignals, slow_attacks,
};
use siem_contracts::decisions::{
    DecisionProgram, ProgramFailure, SlowAttackDecision, SlowAttackFacts, SlowAttackRule,
};
use siem_contracts::interfaces::Kv;
use siem_contracts::testing::{
    FakeDecisionProgram, FaultTiming, ManualClock, MemoryKv, MemoryQueue,
};
use siem_contracts::{
    Entity, ErrorKind, InterfaceError, Severity, Signal, SignalEntity, TimeWindow, TraceId, kv_keys,
};

use crate::sent;

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

/// Also gives those that do not have enough, which the program must refuse.
#[derive(Default)]
struct Suspects {
    all: Mutex<Vec<Suspect>>,
    asked: Mutex<Vec<TimeWindow>>,
}

#[async_trait]
impl WeakSignals for Suspects {
    async fn suspects(
        &self,
        window: &TimeWindow,
        _: EnoughSignals,
        _: &TraceId,
    ) -> Result<Vec<Suspect>, InterfaceError> {
        self.asked.lock().unwrap().push(window.clone());
        Ok(self.all.lock().unwrap().clone())
    }
}

struct World {
    clock: Arc<ManualClock>,
    kv: Arc<MemoryKv>,
    suspects: Arc<Suspects>,
    signals: Arc<MemoryQueue>,
    signal_rows: Arc<MemoryQueue>,
    entity_rows: Arc<MemoryQueue>,
}

impl World {
    fn with(suspects: &[Suspect]) -> Self {
        let start = "2026-01-15T12:00:00.000Z".parse().unwrap();
        let clock = Arc::new(ManualClock::starting_at(&start));
        let world = Self {
            kv: Arc::new(MemoryKv::new(clock.clone())),
            suspects: Arc::default(),
            signals: Arc::default(),
            signal_rows: Arc::default(),
            entity_rows: Arc::default(),
            clock,
        };
        world.now_there_are(suspects);
        world
    }

    fn now_there_are(&self, suspects: &[Suspect]) {
        *self.suspects.all.lock().unwrap() = suspects.to_vec();
    }

    fn finder(&self) -> SlowAttackFinder {
        SlowAttackFinder {
            kv: self.kv.clone(),
            weak_signals: self.suspects.clone(),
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

    async fn look_every_day(&self, days: usize) {
        for _ in 0..days {
            assert_eq!(self.finder().look().await.unwrap().failed, 0);
            self.clock.advance_ms(DAY_MS);
        }
    }
}

fn suspect(value: &str, signals: u64, rules: u64) -> Suspect {
    Suspect {
        entity: Entity {
            type_: "ip".parse().unwrap(),
            value: value.parse().unwrap(),
        },
        signals,
        rules,
        source_id: "syslog".parse().unwrap(),
    }
}

fn about(signals: &[Signal]) -> Vec<&str> {
    let about = signals.iter().map(|signal| &signal.entities[0].value);
    about.map(|value| value.as_str()).collect()
}

#[tokio::test]
async fn enough_weak_signals_raise_one_signal_that_everybody_gets() {
    let world = World::with(&[
        suspect("enough", 5, 3),
        suspect("few-signals", 4, 4),
        suspect("few-rules", 100, 2),
    ]);
    world.look_every_day(1).await;
    let signals: Vec<Signal> = sent(&world.signals).await;
    assert_eq!(about(&signals), ["enough"]);
    let signal = &signals[0];
    assert_eq!(signal.rule_id.as_str(), "slow_attack");
    assert_eq!(signal.severity, Severity::Medium);
    assert_eq!(signal.window.start.as_str(), "2025-12-16T12:00:00.000Z");
    assert_eq!(signal.window.end.as_str(), "2026-01-15T12:00:00.000Z");
    assert_eq!(world.suspects.asked.lock().unwrap()[0], signal.window);
    assert_eq!(sent::<Signal>(&world.signal_rows).await, signals);
    let rows: Vec<SignalEntity> = sent(&world.entity_rows).await;
    assert_eq!(rows[0].entity_value.as_str(), "enough");
}

/// Whoever attacks can choose the name in the log.
#[tokio::test]
async fn a_very_long_name_hides_nobody() {
    let long = "x".repeat(5_000);
    let world = World::with(&[suspect(&long, 5, 3), suspect("other", 5, 3)]);
    world.look_every_day(2).await;
    let signals: Vec<Signal> = sent(&world.signals).await;
    assert_eq!(about(&signals), ["other", &long]);
}

#[tokio::test]
async fn an_entity_raises_at_most_one_signal_a_week() {
    let world = World::with(&[suspect("a", 5, 3), suspect("b", 9, 9)]);
    world.look_every_day(15).await;
    let mut signals: Vec<Signal> = sent(&world.signals).await;
    assert_eq!(signals.len(), 6);
    signals.retain(|signal| signal.entities[0].value.as_str() == "a");
    let ends: Vec<&str> = signals
        .iter()
        .map(|it| &it.window.end.as_str()[..10])
        .collect();
    assert_eq!(ends, ["2026-01-15", "2026-01-22", "2026-01-29"]);
    assert_ne!(signals[0].signal_id, signals[1].signal_id);
}

#[tokio::test]
async fn a_common_entity_raises_none() {
    let gateway = suspect("gateway", 500, 30);
    let world = World::with(&[gateway.clone(), suspect("web", 5, 3)]);
    let key = kv_keys::common_entity(&gateway.entity.type_, &gateway.entity.value);
    world.kv.put_if_absent(&key, "{}", None).await.unwrap();
    world.look_every_day(3).await;
    assert_eq!(about(&sent(&world.signals).await), ["web"]);
}

/// The time of the look is part of the signal, so the first try must decide it. By the second one, the weak signals
/// can be too old.
#[tokio::test]
async fn a_signal_that_was_not_confirmed_is_sent_again_unchanged() {
    for timing in [FaultTiming::Before, FaultTiming::After] {
        for queue in ["signals", "signal_rows", "entity_rows"] {
            let world = World::with(&[suspect("a", 5, 3)]);
            let failing = match queue {
                "signals" => &world.signals,
                "signal_rows" => &world.signal_rows,
                _ => &world.entity_rows,
            };
            failing
                .faults
                .fail_next("queue.send", ErrorKind::Retryable, timing);
            assert_eq!(world.finder().look().await.unwrap().failed, 1);
            assert!(!slow_attacks(&*world.kv).await.unwrap()[0].is_told);
            world.clock.advance_ms(DAY_MS);
            world.now_there_are(&[]);
            world.look_every_day(3).await;
            let mut signals: Vec<Signal> = sent(&world.signals).await;
            signals.dedup();
            assert_eq!(signals.len(), 1, "{queue} {timing:?}");
            assert_eq!(signals[0].window.end.as_str(), "2026-01-15T12:00:00.000Z");
            assert!(slow_attacks(&*world.kv).await.unwrap()[0].is_told);
        }
    }
}

/// Another process looks while this one waits for its decision.
struct LooksMeanwhile {
    other: SlowAttackFinder,
    clock: Arc<ManualClock>,
}

#[async_trait]
impl DecisionProgram<SlowAttackRule> for LooksMeanwhile {
    async fn ask(&self, facts: &SlowAttackFacts) -> Result<SlowAttackDecision, ProgramFailure> {
        self.clock.advance_ms(1);
        self.other.look().await.unwrap();
        self.other.program.ask(facts).await
    }
}

#[tokio::test]
async fn two_looks_at_once_raise_one_signal() {
    let world = World::with(&[suspect("a", 5, 3)]);
    let slower = SlowAttackFinder {
        program: Arc::new(LooksMeanwhile {
            other: world.finder(),
            clock: world.clock.clone(),
        }),
        ..world.finder()
    };
    let nothing = CheckReport { told: 0, failed: 1 };
    // The first finding makes the note, and the second one changes it.
    for _ in 0..2 {
        assert_eq!(slower.look().await.unwrap(), nothing);
        assert_eq!(sent::<Signal>(&world.signals).await.len(), 1);
        world.clock.advance_ms(8 * DAY_MS);
    }
}

#[tokio::test]
async fn nothing_is_forgotten_when_the_program_fails() {
    let world = World::with(&[suspect("a", 5, 3)]);
    let stopped = SlowAttackFinder {
        program: Arc::new(FakeDecisionProgram::default()),
        ..world.finder()
    };
    let nothing = CheckReport { told: 0, failed: 1 };
    assert_eq!(stopped.look().await.unwrap(), nothing);
    world.look_every_day(1).await;
    assert_eq!(sent::<Signal>(&world.signals).await.len(), 1);
}
