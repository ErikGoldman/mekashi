use siem_contracts::decisions::{SpendResult, SpendTotals};
use siem_contracts::{
    Alert, AlertKind, BudgetScope, BudgetSetting, Id, SchemaVersion, Severity,
    SpendingLimitSetting, Timestamp, TraceId,
};

/// The alerts that go with new totals. A retry gives the same alert ID, so each channel sends it once.
pub fn alerts(
    setting: &BudgetSetting,
    result: &SpendResult,
    trace_id: &TraceId,
    now: &Timestamp,
) -> Vec<Alert> {
    let (year, month, day) = split_day(result.totals.day);
    let today = result.daily_alert.map(|percent| Reached {
        percent,
        period: format!("{year}-{month}-{day}"),
        when: "on",
        name: "daily",
        spent: result.totals.spent_today,
        limit: setting.daily_limit_microusd.map(u64::from),
    });
    let this_month = result.monthly_alert.map(|percent| Reached {
        percent,
        period: format!("{year}-{month}"),
        when: "in",
        name: "monthly",
        spent: result.totals.spent_this_month,
        limit: setting.monthly_limit_microusd.map(u64::from),
    });
    let reached = today.into_iter().chain(this_month);
    reached
        .map(|reached| reached.alert(&setting.scope, trace_id, now))
        .collect()
}

/// A retry gives the same alert ID. A higher limit on the same day gives another one.
pub fn limit_alert(
    setting: &SpendingLimitSetting,
    totals: &SpendTotals,
    trace_id: &TraceId,
    now: &Timestamp,
) -> Alert {
    let limit = setting.daily_limit_microusd.get();
    let (year, month, day) = split_day(totals.day);
    let alert_id = format!("spending-limit-{year}-{month}-{day}-{limit}");
    let body = format!(
        "{} was spent on {year}-{month}-{day}, and the limit is {}. Logs are still accepted and stored. Nothing is parsed, \
         searched for attacks or investigated until midnight UTC, or until somebody raises the limit or switches it off.",
        dollars(totals.spent_today),
        dollars(limit)
    );
    Alert {
        schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
        trace_id: trace_id.clone(),
        alert_id: Id::try_from(alert_id).expect("short, and without other characters"),
        kind: AlertKind::SpendingLimit,
        severity: Severity::Critical,
        title: "Detection is paused: the spending limit is reached"
            .parse()
            .expect("it is not empty"),
        body: body.parse().expect("it is not empty"),
        link: None,
        created_at: now.clone(),
    }
}

struct Reached {
    percent: u32,
    /// The day or the month.
    period: String,
    /// The word before the period.
    when: &'static str,
    name: &'static str,
    spent: u64,
    limit: Option<u64>,
}

impl Reached {
    fn alert(self, scope: &BudgetScope, trace_id: &TraceId, now: &Timestamp) -> Alert {
        let Self {
            percent,
            period,
            when,
            name,
            spent,
            limit,
        } = self;
        let (id, subject) = match scope {
            BudgetScope::Total => ("total".to_owned(), "Total spending".to_owned()),
            BudgetScope::Stage { stage } => {
                (format!("stage-{stage}"), format!("Spending of {stage}"))
            }
            BudgetScope::Source { source_id } => {
                let source_id = source_id.as_str();
                (
                    format!("source-{source_id}"),
                    format!("Spending for the source {source_id}"),
                )
            }
        };
        let amount = dollars(limit.unwrap_or(0));
        let title = format!("{subject} is at {percent}% of its {name} amount");
        let body = format!(
            "{subject} {when} {period} is {}. The {name} amount is {amount}. A budget stops no work.",
            dollars(spent)
        );
        let alert_id = format!("budget-{id}-{period}-{percent}");
        Alert {
            schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
            trace_id: trace_id.clone(),
            alert_id: Id::try_from(alert_id).expect("short, and without other characters"),
            kind: AlertKind::BudgetThreshold,
            severity: if percent < 100 {
                Severity::Medium
            } else {
                Severity::High
            },
            title: title.parse().expect("it is not empty"),
            body: body.parse().expect("it is not empty"),
            link: None,
            created_at: now.clone(),
        }
    }
}

/// Rounded down to a cent.
fn dollars(microusd: u64) -> String {
    let cents = microusd / 10_000;
    format!("${}.{:02}", cents / 100, cents % 100)
}

fn split_day(day: u32) -> (String, String, String) {
    let part = |number: u32| format!("{number:02}");
    (part(day / 10_000), part(day / 100 % 100), part(day % 100))
}
