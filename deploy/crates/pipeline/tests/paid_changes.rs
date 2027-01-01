use std::sync::Arc;

use budget::CostRecorder;
use pipeline::{PaidChanges, install_starter_settings};
use siem_contracts::interfaces::{GroupCounts, Kv, KvKey, RunningCounts};
use siem_contracts::testing::{FaultTiming, ManualClock, MemoryKv, MemoryQueue};
use siem_contracts::{BudgetScope, CostLogEntry, ErrorKind, Stage, Timestamp};

/// Five changes cost ten cents, and nobody hears of less.
const MICROUSD_PER_MILLION: u64 = 20_000 * 1_000_000;

struct World {
    kv: Arc<MemoryKv>,
    costs: Arc<MemoryQueue>,
    changes: PaidChanges<MemoryKv>,
}

impl World {
    fn new() -> Self {
        let start = "2026-01-15T10:00:00.000Z".parse().unwrap();
        let clock = Arc::new(ManualClock::starting_at(&start));
        let kv = Arc::new(MemoryKv::new(clock.clone()));
        let costs = Arc::new(MemoryQueue::default());
        let recorder = CostRecorder {
            costs: costs.clone(),
            clock,
        };
        Self {
            changes: PaidChanges::new(kv.clone(), Arc::new(recorder), MICROUSD_PER_MILLION),
            kv,
            costs,
        }
    }

    /// Returns the new sum.
    async fn count_one(&self) -> siem_contracts::Result<u64> {
        let group = KvKey {
            partition: "p".into(),
            sort: "s".into(),
        };
        let one = GroupCounts {
            counting: 1,
            ..GroupCounts::default()
        };
        let keep_until: Timestamp = "2026-02-01T00:00:00.000Z".parse().unwrap();
        let counts = self.changes.add(&group, one, &keep_until).await?;
        Ok(counts.counting)
    }

    fn recorded(&self) -> Vec<(u64, Stage)> {
        let costs = self.costs.waiting_bodies();
        let costs = costs.iter().map(|it| serde_json::from_str(it).unwrap());
        costs
            .map(|it: CostLogEntry| (*it.cost_microusd, it.stage))
            .collect()
    }
}

#[tokio::test]
async fn changes_cost_something_together() {
    let world = World::new();
    for count in 1..=4 {
        assert_eq!(world.count_one().await.unwrap(), count);
    }
    assert_eq!(world.recorded(), []);
    for _ in 5..=14 {
        world.count_one().await.unwrap();
    }
    // The last four are not enough for another cost.
    assert_eq!(world.recorded(), [(100_000, Stage::RunningCounts); 2]);
}

#[tokio::test]
async fn a_long_note_costs_as_much_as_several_changes() {
    let world = World::new();
    let key = KvKey {
        partition: "p".into(),
        sort: "events/1".into(),
    };
    let note = "x".repeat(4 * 1_024 + 1);
    world
        .changes
        .put_if_absent(&key, &note, None)
        .await
        .unwrap();
    assert_eq!(world.recorded(), [(100_000, Stage::RunningCounts)]);
}

#[tokio::test]
async fn a_change_that_fails_costs_the_same() {
    let world = World::new();
    for _ in 0..5 {
        let faults = &world.kv.faults;
        faults.fail_next("counts.add", ErrorKind::Retryable, FaultTiming::After);
        world.count_one().await.unwrap_err();
    }
    assert_eq!(world.recorded(), [(100_000, Stage::RunningCounts)]);
}

#[tokio::test]
async fn a_cost_that_cannot_be_recorded_waits_and_stops_nothing() {
    let world = World::new();
    for count in 1..=6 {
        if count == 5 {
            let faults = &world.costs.faults;
            faults.fail_next("queue.send", ErrorKind::Retryable, FaultTiming::Before);
        }
        assert_eq!(world.count_one().await.unwrap(), count);
    }
    assert_eq!(world.recorded(), [(120_000, Stage::RunningCounts)]);
}

#[tokio::test]
async fn a_new_installation_has_a_budget_for_them() {
    let world = World::new();
    install_starter_settings(&*world.kv).await.unwrap();
    let budgets = budget::budgets(&*world.kv).await.unwrap();
    let [budget] = &budgets[..] else {
        panic!("{budgets:?}");
    };
    let stage = Stage::RunningCounts;
    assert_eq!(budget.scope, BudgetScope::Stage { stage });
    let setting = budget.setting.as_ref().unwrap();
    assert_eq!(setting.scope, budget.scope);
}
