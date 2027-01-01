//! What must be counted of all that was paid.

use std::collections::BTreeSet;

use budget::{CostRecorder, budgets, save_budget};
use serde_json::{Value, json};
use siem_contracts::interfaces::Budget;
use siem_contracts::table_parts::TablePart;
use siem_contracts::{AlertKind, BudgetScope, Microusd, TableName};

use crate::World;
use crate::journal::PaymentJournal;

const COST: u64 = 10;
/// Each run pays a few times this much on most days.
const DAILY_LIMIT: u64 = 100;
const MONTHLY_LIMIT: u64 = 300;

pub async fn set_budgets(world: &World) {
    for scope in [
        json!({ "kind": "total" }),
        json!({ "kind": "stage", "stage": "investigate" }),
        json!({ "kind": "source", "source_id": "syslog" }),
    ] {
        let setting = json!({
            "schema_version": 1, "scope": scope, "daily_limit_microusd": DAILY_LIMIT,
            "monthly_limit_microusd": MONTHLY_LIMIT, "alert_percents": [50, 80, 100],
            "alert_every_percent_after": 50,
        });
        let setting = serde_json::from_value(setting).unwrap();
        save_budget(&world.editor(), &setting).await.unwrap();
    }
}

/// Whoever paid does not try again if the cost was not recorded. It raises an alarm.
pub async fn pay(recorder: &CostRecorder, journal: &PaymentJournal) {
    let context = json!({
        "request_id": "request", "trace_id": "0".repeat(32), "stage": "investigate",
        "source_id": "syslog",
    });
    let context = serde_json::from_value(context).unwrap();
    let cost = Microusd::from(COST);
    if recorder.record(&context, &cost.into()).await.is_ok() {
        journal.recorded(COST);
    }
}

/// A cost can count twice if a counter was stopped, which only makes an alert early.
pub async fn check_spending(world: &World) {
    let rows = world.tables.rows(TablePart::first_of(TableName::CostLog));
    let ids: BTreeSet<&str> = rows
        .iter()
        .map(|row| row["cost_id"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), rows.len(), "a cost is in the log twice");
    assert!(rows.len() >= world.journal.payments.costs().len());
    let paid = |field: &str, value: Value| -> u64 {
        let own = rows.iter().filter(|row| row[field] == value);
        own.map(|row| row["cost_microusd"].as_u64().unwrap()).sum()
    };

    let told = world.journal.alerts.of(AlertKind::BudgetThreshold);
    let budgets = budgets(&*world.kv).await.unwrap().into_iter();
    // Each new installation has a budget for the running counts, which cost nothing here.
    let budgets: Vec<_> = budgets.filter(|budget| budget.spent.is_some()).collect();
    let with_limit = budgets.iter().filter(|budget| budget.setting.is_some());
    assert_eq!(with_limit.count(), 3);
    for budget in budgets {
        let (name, paid) = match &budget.scope {
            BudgetScope::Total => ("total".to_owned(), paid("schema_version", 1.into())),
            BudgetScope::Stage { stage } => (
                format!("stage-{stage}"),
                paid("stage", stage.to_string().into()),
            ),
            BudgetScope::Source { source_id } => {
                let source_id = source_id.as_str();
                (
                    format!("source-{source_id}"),
                    paid("source_id", source_id.into()),
                )
            }
        };
        let spent = budget.spent.unwrap();
        assert!(spent.this_month_microusd >= paid, "{name} forgot a cost");
        if budget.setting.is_none() {
            continue;
        }
        let percent = 100 * spent.this_month_microusd / MONTHLY_LIMIT;
        assert!(u64::from(spent.alerted_this_month) + 50 > percent);
        if spent.alerted_this_month > 0 {
            let alert_id = format!("budget-{name}-2026-01-{}", spent.alerted_this_month);
            assert!(told.contains_key(&alert_id), "nobody got {alert_id}");
        }
    }
}
