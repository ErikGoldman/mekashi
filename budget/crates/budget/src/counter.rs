use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use siem_contracts::decisions::{
    AlertRules, DecisionProgram, ProgramFailure, SpendCounter, SpendFacts, SpendTotals,
};
use siem_contracts::interfaces::{Clock, Disposition, Handler, Kv, Message, Queue};
use siem_contracts::{
    Alert, BudgetScope, BudgetSetting, CostLogEntry, ErrorKind, InterfaceError, TraceId, unquoted,
};

use crate::SpendingLimit;
use crate::alerts::{alerts, limit_alert};
use crate::totals::{StoredTotals, read_setting, utc_day};

/// More than the number of counters that can run at once.
const MAX_ATTEMPTS: u32 = 20;

/// Adds each cost to the total, to its stage and to its source. The proved program V1 decides.
///
/// An alert is sent before the totals say that it was. So a counter that stops in between repeats the
/// alert, and nobody misses it. A cost whose counting was cut short is counted again, which only makes an
/// alert early.
pub struct CostCounter {
    pub kv: Arc<dyn Kv>,
    /// Read by the Console.
    pub alerts: Arc<dyn Queue>,
    /// Read by Storage.
    pub cost_rows: Arc<dyn Queue>,
    pub clock: Arc<dyn Clock>,
    pub program: Arc<dyn DecisionProgram<SpendCounter>>,
    pub limit: SpendingLimit,
}

#[derive(Debug, thiserror::Error)]
enum CountError {
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error(transparent)]
    Program(#[from] ProgramFailure),
}

/// The part of a batch that counts for one budget on one day.
struct Share<'a> {
    cost: u64,
    trace_id: &'a TraceId,
    message_ids: Vec<&'a str>,
}

#[async_trait]
impl Handler for CostCounter {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let mut disposition = Disposition::default();
        let mut entries: Vec<(&str, CostLogEntry)> = Vec::new();
        for message in messages {
            match serde_json::from_str(&message.body) {
                Ok(entry) => entries.push((&message.message_id, entry)),
                Err(error) => {
                    let (message_id, error) = (&message.message_id, unquoted(&error));
                    tracing::error!(message_id, error, "alarm: a cost cannot be read");
                    disposition.dead_letter.push(message.message_id.clone());
                }
            }
        }
        let mut failed = HashSet::new();
        for (message_id, entry) in &entries {
            if let Err(error) = self.log(entry).await {
                tracing::warn!(%error, "a cost was not logged");
                failed.insert(*message_id);
            }
        }
        // Those come again, and would then count twice.
        entries.retain(|(message_id, _)| !failed.contains(message_id));
        for ((scope, day), share) in shares(&entries) {
            if let Err(error) = self.count(&scope, day, &share).await {
                tracing::error!(%error, ?scope, "alarm: costs were not counted");
                failed.extend(share.message_ids);
            }
        }
        for message in messages {
            let message_id = &message.message_id;
            if failed.contains(message_id.as_str()) {
                disposition.retry.push(message_id.clone());
            } else if !disposition.dead_letter.contains(message_id) {
                disposition.succeeded.push(message_id.clone());
            }
        }
        disposition
    }
}

impl CostCounter {
    async fn log(&self, entry: &CostLogEntry) -> Result<(), InterfaceError> {
        let row = serde_json::to_string(entry).expect("a cost is valid JSON");
        self.cost_rows.send(&row).await
    }

    async fn count(
        &self,
        scope: &BudgetScope,
        day: u32,
        share: &Share<'_>,
    ) -> Result<(), CountError> {
        for _ in 0..MAX_ATTEMPTS {
            match self.try_to_count(scope, day, share).await {
                Err(CountError::Interface(error)) if error.kind == ErrorKind::Conflict => {}
                result => return result,
            }
        }
        let message = "others counted at the same time, again and again";
        Err(InterfaceError::new(ErrorKind::Retryable, message).into())
    }

    /// Fails with a conflict if somebody else counted for the same budget at the same time.
    async fn try_to_count(
        &self,
        scope: &BudgetScope,
        day: u32,
        share: &Share<'_>,
    ) -> Result<(), CountError> {
        let kv = &*self.kv;
        let setting = read_setting(kv, scope).await?;
        let stored = StoredTotals::read(kv, scope).await?;
        let facts = SpendFacts {
            totals: stored.totals.clone(),
            rules: rules(setting.as_ref()),
            day,
            cost: share.cost,
        };
        let result = self.program.ask(&facts).await?;
        if let Some(setting) = &setting {
            for alert in alerts(setting, &result, share.trace_id, &self.clock.now()) {
                self.send(&alert).await?;
            }
        }
        if *scope == BudgetScope::Total {
            self.tell_if_work_pauses(&stored.totals, &result.totals, share.trace_id)
                .await?;
        }
        Ok(stored.replace(kv, scope, &result.totals).await?)
    }
}

impl CostCounter {
    /// Only for the cost with which the limit is reached.
    async fn tell_if_work_pauses(
        &self,
        before: &SpendTotals,
        after: &SpendTotals,
        trace_id: &TraceId,
    ) -> Result<(), CountError> {
        let Some(setting) = self.limit.setting().await? else {
            return Ok(());
        };
        let limit = &self.limit;
        if limit.is_reached_by(Some(&setting), after).await?
            && !limit.is_reached_by(Some(&setting), before).await?
        {
            let alert = limit_alert(&setting, after, trace_id, &self.clock.now());
            self.send(&alert).await?;
        }
        Ok(())
    }

    async fn send(&self, alert: &Alert) -> Result<(), InterfaceError> {
        let alert = serde_json::to_string(alert).expect("an alert is valid JSON");
        self.alerts.send(&alert).await
    }
}

/// Each cost counts for up to three budgets. Those of one budget are counted together, so that a full
/// batch does not replace the same record many times.
fn shares<'a>(entries: &'a [(&'a str, CostLogEntry)]) -> BTreeMap<(BudgetScope, u32), Share<'a>> {
    let mut shares = BTreeMap::new();
    for (message_id, entry) in entries {
        for scope in scopes(entry) {
            let share = shares
                .entry((scope, utc_day(&entry.spent_at)))
                .or_insert_with(|| Share {
                    cost: 0,
                    trace_id: &entry.trace_id,
                    message_ids: Vec::new(),
                });
            share.cost = share.cost.saturating_add(*entry.cost_microusd);
            share.message_ids.push(*message_id);
        }
    }
    shares
}

fn scopes(entry: &CostLogEntry) -> Vec<BudgetScope> {
    let mut scopes = vec![
        BudgetScope::Total,
        BudgetScope::Stage { stage: entry.stage },
    ];
    scopes.extend(
        entry
            .source_id
            .clone()
            .map(|source_id| BudgetScope::Source { source_id }),
    );
    scopes
}

/// Without a setting nobody gets an alert, and the costs are counted all the same.
fn rules(setting: Option<&BudgetSetting>) -> AlertRules {
    let Some(setting) = setting else {
        return AlertRules {
            daily_limit: None,
            monthly_limit: None,
            percents: Vec::new(),
            every_percent_after: 0,
        };
    };
    let percent = |percent: u64| u32::try_from(percent).unwrap_or(u32::MAX);
    AlertRules {
        daily_limit: setting.daily_limit_microusd.map(u64::from),
        monthly_limit: setting.monthly_limit_microusd.map(u64::from),
        percents: setting
            .alert_percents
            .iter()
            .map(|it| percent(it.get()))
            .collect(),
        every_percent_after: percent(setting.alert_every_percent_after.get()),
    }
}
