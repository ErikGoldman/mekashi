//! Runs the finished program V1, with everything outside in memory.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use budget::{
    BudgetStatus, CostCounter, CostRecorder, SpendingLimit, budgets, save_budget,
    save_spending_limit,
};
use decision_programs::{ProgramClient, built_programs};
use serde_json::{Value, json};
use siem_contracts::interfaces::{Budget, Queue};
use siem_contracts::testing::{
    Chaos, Coverage, FakeDecisionProgram, FaultTiming, Faults, Faulty, ManualClock, MemoryKv,
    MemoryQueue, test_editor,
};
use siem_contracts::{Alert, BudgetScope, CostLogEntry, ErrorKind, Microusd, Severity, Stage};

const DAY_MS: i64 = 24 * 60 * 60 * 1000;

struct World {
    clock: Arc<ManualClock>,
    kv: Arc<MemoryKv>,
    costs: Arc<MemoryQueue>,
    cost_rows: Arc<MemoryQueue>,
    alerts: Arc<MemoryQueue>,
}

impl World {
    /// Alerts at 50, 80 and 100 percent of 100 a day and 1,000 a month, and then at every further 50.
    async fn with_a_budget(scope: Value) -> Self {
        let start = "2026-01-30T12:00:00.000Z".parse().unwrap();
        let clock = Arc::new(ManualClock::starting_at(&start));
        let world = Self {
            kv: Arc::new(MemoryKv::new(clock.clone())),
            costs: Arc::default(),
            cost_rows: Arc::default(),
            alerts: Arc::default(),
            clock,
        };
        let setting = json!({
            "schema_version": 1, "scope": scope, "daily_limit_microusd": 100,
            "monthly_limit_microusd": 1000, "alert_percents": [50, 80, 100],
            "alert_every_percent_after": 50,
        });
        let setting = serde_json::from_value(setting).unwrap();
        save_budget(&test_editor(&*world.kv, &*world.clock), &setting)
            .await
            .unwrap();
        world
    }

    async fn pay(&self, cost: u64) {
        let recorder = CostRecorder {
            costs: self.costs.clone(),
            clock: self.clock.clone(),
        };
        let context = json!({
            "request_id": "same", "trace_id": "0".repeat(32), "stage": "investigate",
            "source_id": "syslog",
        });
        let context = serde_json::from_value(context).unwrap();
        let cost = Microusd::from(cost);
        recorder.record(&context, &cost.into()).await.unwrap();
    }

    fn counter(&self) -> CostCounter {
        let limit = Duration::from_secs(20);
        CostCounter {
            kv: self.kv.clone(),
            alerts: self.alerts.clone(),
            cost_rows: self.cost_rows.clone(),
            clock: self.clock.clone(),
            program: Arc::new(ProgramClient::of_decision(&built_programs(), limit)),
            limit: self.limit(),
        }
    }

    fn limit(&self) -> SpendingLimit {
        let program = ProgramClient::of_decision(&built_programs(), Duration::from_secs(20));
        SpendingLimit {
            kv: self.kv.clone(),
            clock: self.clock.clone(),
            program: Arc::new(program),
        }
    }

    async fn set_limit(&self, enabled: bool, amount: u64) {
        let setting = json!({
            "schema_version": 1, "enabled": enabled, "daily_limit_microusd": amount,
        });
        let setting = serde_json::from_value(setting).unwrap();
        let editor = test_editor(&*self.kv, &*self.clock);
        save_spending_limit(&editor, &setting).await.unwrap();
    }

    async fn is_paused(&self) -> bool {
        self.limit().status().await.unwrap().is_reached
    }

    async fn count(&self) {
        let counter = self.counter();
        while self.costs.waiting() > 0 {
            self.costs.deliver(&counter, 10).await.unwrap();
        }
    }

    async fn total(&self) -> BudgetStatus {
        let mut budgets = budgets(&*self.kv).await.unwrap();
        budgets.retain(|budget| budget.scope == BudgetScope::Total);
        budgets.pop().unwrap()
    }

    fn alerts(&self) -> Vec<Alert> {
        read_all(&self.alerts)
    }

    fn alert_ids(&self) -> Vec<String> {
        let alerts = self.alerts().into_iter();
        alerts.map(|alert| alert.alert_id.to_string()).collect()
    }
}

fn read_all<T: serde::de::DeserializeOwned>(queue: &MemoryQueue) -> Vec<T> {
    let bodies = queue.waiting_bodies().into_iter();
    bodies
        .map(|it| serde_json::from_str(&it).unwrap())
        .collect()
}

#[tokio::test]
async fn a_cost_counts_for_everything_its_stage_and_its_source() {
    let world = World::with_a_budget(json!({ "kind": "source", "source_id": "syslog" })).await;
    world.pay(20).await;
    world.pay(25).await;
    world.count().await;
    let budgets = budgets(&*world.kv).await.unwrap();
    let scopes: Vec<_> = budgets.iter().map(|budget| budget.scope.clone()).collect();
    let source_id = "syslog".parse().unwrap();
    let stage = Stage::Investigate;
    let expected = [
        BudgetScope::Total,
        BudgetScope::Stage { stage },
        BudgetScope::Source { source_id },
    ];
    assert_eq!(scopes, expected);
    for budget in &budgets {
        let spent = budget.spent.as_ref().unwrap();
        assert_eq!((spent.today_microusd, spent.this_month_microusd), (45, 45));
        assert_eq!(spent.day, 20_260_130);
    }
    let rows: Vec<CostLogEntry> = read_all(&world.cost_rows);
    assert_eq!(rows.len(), 2);
    assert_ne!(rows[0].cost_id, rows[1].cost_id);
}

#[tokio::test]
async fn each_threshold_alerts_once_a_day_and_once_a_month() {
    let world = World::with_a_budget(json!({ "kind": "total" })).await;
    for cost in [49, 1, 1, 35, 14, 49, 1, 60] {
        world.pay(cost).await;
        world.count().await;
    }
    let days = |percents: &[u32]| -> Vec<String> {
        let id = |percent| format!("budget-total-2026-01-30-{percent}");
        percents.iter().map(id).collect()
    };
    assert_eq!(world.alert_ids(), days(&[50, 80, 100, 150, 200]));

    world.clock.advance_ms(DAY_MS);
    world.pay(290).await;
    world.count().await;
    let next_day = &world.alert_ids()[5..];
    assert_eq!(
        next_day,
        ["budget-total-2026-01-31-250", "budget-total-2026-01-50"]
    );
    world.pay(1).await;
    world.count().await;
    assert_eq!(world.alert_ids().len(), 7, "the month alerts again");

    world.clock.advance_ms(DAY_MS);
    world.pay(5).await;
    world.count().await;
    let spent = world.total().await.spent.unwrap();
    assert_eq!((spent.today_microusd, spent.this_month_microusd), (5, 5));
    assert_eq!((spent.alerted_today, spent.alerted_this_month), (0, 0));
}

#[tokio::test]
async fn an_alert_says_what_was_spent() {
    let world = World::with_a_budget(json!({ "kind": "stage", "stage": "investigate" })).await;
    let setting = json!({
        "schema_version": 1, "scope": { "kind": "stage", "stage": "investigate" },
        "daily_limit_microusd": 5_000_000, "alert_percents": [80], "alert_every_percent_after": 50,
    });
    let setting = serde_json::from_value(setting).unwrap();
    save_budget(&test_editor(&*world.kv, &*world.clock), &setting)
        .await
        .unwrap();
    world.pay(4_101_000).await;
    world.count().await;
    let alerts = world.alerts();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].severity, Severity::Medium);
    assert_eq!(
        *alerts[0].title,
        *"Spending of investigate is at 80% of its daily amount"
    );
    assert_eq!(
        *alerts[0].body,
        *"Spending of investigate on 2026-01-30 is $4.10. The daily amount is $5.00. A budget stops no work."
    );
}

/// Storing fails after the alert was sent, as if the process had stopped in between.
#[tokio::test]
async fn an_alert_is_repeated_under_the_same_name_until_it_is_noted() {
    let world = World::with_a_budget(json!({ "kind": "total" })).await;
    let (kind, timing) = (ErrorKind::Retryable, FaultTiming::Before);
    world.kv.faults.fail_next("kv.put_if_absent", kind, timing);
    world.pay(60).await;
    world.count().await;
    let name = "budget-total-2026-01-30-50";
    assert_eq!(world.alert_ids(), [name, name]);
    assert_eq!(world.total().await.spent.unwrap().today_microusd, 60);
}

#[tokio::test]
async fn an_alert_that_was_not_sent_is_not_noted() {
    let world = World::with_a_budget(json!({ "kind": "total" })).await;
    let (kind, timing) = (ErrorKind::Retryable, FaultTiming::Before);
    world.alerts.faults.fail_next("queue.send", kind, timing);
    world.pay(60).await;
    let counter = world.counter();
    world.costs.deliver(&counter, 10).await.unwrap();
    assert_eq!(world.costs.waiting(), 1);
    assert_eq!(world.total().await.spent, None);
    world.count().await;
    assert_eq!(world.alert_ids(), ["budget-total-2026-01-30-50"]);
}

#[tokio::test]
async fn a_cost_that_was_not_logged_counts_only_once() {
    let world = World::with_a_budget(json!({ "kind": "total" })).await;
    let (kind, timing) = (ErrorKind::Retryable, FaultTiming::Before);
    world.cost_rows.faults.fail_next("queue.send", kind, timing);
    world.pay(20).await;
    world.count().await;
    assert_eq!(world.total().await.spent.unwrap().today_microusd, 20);
    assert_eq!(world.cost_rows.waiting(), 1);
}

#[tokio::test]
async fn a_cost_waits_while_the_program_fails() {
    let world = World::with_a_budget(json!({ "kind": "total" })).await;
    let broken = CostCounter {
        program: Arc::new(FakeDecisionProgram::default()),
        ..world.counter()
    };
    world.pay(60).await;
    world.costs.deliver(&broken, 10).await.unwrap();
    assert_eq!(world.costs.waiting(), 1);
    world.count().await;
    assert_eq!(world.total().await.spent.unwrap().today_microusd, 60);
}

#[tokio::test]
async fn a_cost_that_nobody_can_read_goes_to_a_person() {
    let world = World::with_a_budget(json!({ "kind": "total" })).await;
    world.costs.send("no cost").await.unwrap();
    world.pay(60).await;
    world.count().await;
    assert_eq!(world.costs.dead_letters().len(), 1);
    assert_eq!(world.total().await.spent.unwrap().today_microusd, 60);
}

#[tokio::test]
async fn a_thousand_costs_are_all_counted_by_counters_that_race() {
    let world = World::with_a_budget(json!({ "kind": "total" })).await;
    for _ in 0..1000 {
        world.pay(1).await;
    }
    let counters: Vec<_> = (0..8).map(|_| world.counter()).collect();
    while world.costs.waiting() > 0 {
        let work = counters.iter().map(|it| world.costs.deliver(it, 7));
        futures::future::try_join_all(work).await.unwrap();
    }
    let spent = world.total().await.spent.unwrap();
    assert_eq!(
        (spent.today_microusd, spent.this_month_microusd),
        (1000, 1000)
    );
    assert_eq!((spent.alerted_today, spent.alerted_this_month), (1000, 100));
    let alerts: BTreeSet<_> = world.alert_ids().into_iter().collect();
    assert!(alerts.contains("budget-total-2026-01-30-1000"));
    assert!(alerts.contains("budget-total-2026-01-100"));
}

/// A counter that is stopped can count a cost twice, but never forgets one or its alert.
#[tokio::test]
async fn nothing_is_forgotten_whatever_goes_wrong() {
    for seed in 0..100 {
        let world = World::with_a_budget(json!({ "kind": "total" })).await;
        let chaos = |seed| Arc::new(Chaos::new(seed, 8, Coverage::default()));
        let disturbed = |chaos: &Arc<Chaos>| {
            let faults = |name| Faults::random(chaos.clone(), name);
            CostCounter {
                kv: Arc::new(Faulty::with_faults(world.kv.clone(), faults("kv"))),
                alerts: Arc::new(Faulty::with_faults(world.alerts.clone(), faults("alerts"))),
                cost_rows: Arc::new(Faulty::with_faults(world.cost_rows.clone(), faults("rows"))),
                ..world.counter()
            }
        };
        for round in 0..15 {
            world.pay(seed % 7 + round).await;
            world.pay(3).await;
            let chaos = [
                chaos(1000 * seed + round),
                chaos(1_000_000 * (seed + 1) + round),
            ];
            let counters = chaos.each_ref().map(disturbed);
            let work = chaos.iter().zip(&counters).map(|(chaos, counter)| async {
                tokio::select! {
                    biased;
                    () = chaos.crashed() => {}
                    _ = world.costs.deliver(counter, 2) => {}
                }
            });
            futures::future::join_all(work).await;
        }
        world.count().await;
        let rows: Vec<CostLogEntry> = read_all(&world.cost_rows);
        let costs: BTreeMap<_, u64> = rows
            .iter()
            .map(|row| (row.cost_id.to_string(), *row.cost_microusd))
            .collect();
        assert_eq!(costs.len(), 30, "seed {seed}");
        let spent = world.total().await.spent.unwrap();
        assert!(spent.today_microusd >= costs.values().sum(), "seed {seed}");
        let alerts = world.alert_ids();
        let highest = format!("budget-total-2026-01-30-{}", spent.alerted_today);
        assert!(alerts.contains(&highest), "seed {seed}: {highest}");
        assert!(u64::from(spent.alerted_today) + 50 > spent.today_microusd);
    }
}

#[tokio::test]
async fn work_pauses_at_the_limit_until_the_day_is_over() {
    let world = World::with_a_budget(json!({ "kind": "source", "source_id": "other" })).await;
    world.pay(500).await;
    world.count().await;
    assert!(!world.is_paused().await);
    world.set_limit(false, 500).await;
    assert!(!world.is_paused().await);
    world.set_limit(true, 501).await;
    assert!(!world.is_paused().await);
    assert_eq!(world.alert_ids(), [""; 0]);

    world.pay(1).await;
    world.count().await;
    assert!(world.is_paused().await);
    // What was paid before the pause can be counted during it, and nobody needs to hear of the limit again.
    world.pay(1).await;
    world.count().await;
    assert_eq!(world.alert_ids(), ["spending-limit-2026-01-30-501"]);
    assert_eq!(world.alerts()[0].severity, Severity::Critical);

    world.set_limit(true, 600).await;
    assert!(!world.is_paused().await);
    world.pay(98).await;
    world.count().await;
    assert!(world.is_paused().await);
    let expected = [
        "spending-limit-2026-01-30-501",
        "spending-limit-2026-01-30-600",
    ];
    assert_eq!(world.alert_ids(), expected);
    world.clock.advance_ms(DAY_MS / 2);
    assert!(!world.is_paused().await);
}

/// Work pauses only after people were told, or the alert comes with the next try.
#[tokio::test]
async fn an_alert_about_the_limit_that_fails_is_sent_again() {
    let world = World::with_a_budget(json!({ "kind": "source", "source_id": "other" })).await;
    world.set_limit(true, 10).await;
    let faults = &world.alerts.faults;
    faults.fail_next("queue.send", ErrorKind::Retryable, FaultTiming::Before);
    world.pay(10).await;
    world.count().await;
    assert_eq!(world.alert_ids(), ["spending-limit-2026-01-30-10"]);
    assert!(world.is_paused().await);
}
