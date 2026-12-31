use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use siem_contracts::decisions::SpendTotals;
use siem_contracts::interfaces::{Kv, KvKey};
use siem_contracts::settings::{all_records, find_record, find_with_version};
use siem_contracts::{
    BudgetScope, BudgetSetting, Result, SettingEditor, SettingName, Timestamp, kv_keys,
};

const TOTALS: &str = "spent";

/// What was spent for one budget. The record of a budget stays as it is until the next cost, so `day` can
/// be over.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpentSoFar {
    pub scope: BudgetScope,
    /// UTC day as a number, such as 20260115.
    pub day: u32,
    pub today_microusd: u64,
    pub this_month_microusd: u64,
    /// Highest percent that people were told of, or 0.
    pub alerted_today: u32,
    pub alerted_this_month: u32,
}

/// `setting` is missing if nobody wants alerts, and `spent` if nothing was spent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BudgetStatus {
    pub scope: BudgetScope,
    pub setting: Option<BudgetSetting>,
    pub spent: Option<SpentSoFar>,
}

/// Every budget for which there is a setting or a cost.
pub async fn budgets(kv: &dyn Kv) -> Result<Vec<BudgetStatus>> {
    let settings: Vec<BudgetSetting> = all_records(kv, kv_keys::BUDGETS).await?;
    let settings = settings.into_iter().map(|it| (it.scope.clone(), it));
    let mut settings: BTreeMap<_, _> = settings.collect();
    let spent: Vec<SpentSoFar> = all_records(kv, TOTALS).await?;
    let mut budgets: Vec<_> = spent
        .into_iter()
        .map(|spent| BudgetStatus {
            scope: spent.scope.clone(),
            setting: settings.remove(&spent.scope),
            spent: Some(spent),
        })
        .collect();
    budgets.extend(settings.into_iter().map(|(scope, setting)| BudgetStatus {
        scope,
        setting: Some(setting),
        spent: None,
    }));
    budgets.sort_by(|a, b| a.scope.cmp(&b.scope));
    Ok(budgets)
}

/// The last one to save wins. It counts from the next cost on.
pub async fn save_budget(editor: &SettingEditor<'_>, setting: &BudgetSetting) -> Result<()> {
    let key = kv_keys::budget(&setting.scope);
    editor.save(SettingName::Budget, &key, setting).await
}

pub(crate) async fn read_setting(
    kv: &dyn Kv,
    scope: &BudgetScope,
) -> Result<Option<BudgetSetting>> {
    find_record(kv, &kv_keys::budget(scope)).await
}

/// Totals with the version of their record, which is missing before the first cost.
pub(crate) struct StoredTotals {
    pub totals: SpendTotals,
    version: Option<String>,
}

impl StoredTotals {
    pub async fn read(kv: &dyn Kv, scope: &BudgetScope) -> Result<Self> {
        let found: Option<(SpentSoFar, String)> = find_with_version(kv, &totals_key(scope)).await?;
        let nothing = SpendTotals {
            day: 0,
            spent_today: 0,
            spent_this_month: 0,
            alerted_today: 0,
            alerted_this_month: 0,
        };
        Ok(match found {
            None => Self {
                totals: nothing,
                version: None,
            },
            Some((spent, version)) => Self {
                totals: SpendTotals {
                    day: spent.day,
                    spent_today: spent.today_microusd,
                    spent_this_month: spent.this_month_microusd,
                    alerted_today: spent.alerted_today,
                    alerted_this_month: spent.alerted_this_month,
                },
                version: Some(version),
            },
        })
    }

    /// Fails with a conflict if somebody else counted since these were read.
    pub async fn replace(self, kv: &dyn Kv, scope: &BudgetScope, new: &SpendTotals) -> Result<()> {
        let spent = SpentSoFar {
            scope: scope.clone(),
            day: new.day,
            today_microusd: new.spent_today,
            this_month_microusd: new.spent_this_month,
            alerted_today: new.alerted_today,
            alerted_this_month: new.alerted_this_month,
        };
        let key = totals_key(scope);
        let value = serde_json::to_string(&spent).expect("totals are valid JSON");
        match self.version {
            None => kv.put_if_absent(&key, &value, None).await?,
            Some(version) => kv.compare_and_set(&key, &version, &value, None).await?,
        };
        Ok(())
    }
}

fn totals_key(scope: &BudgetScope) -> KvKey {
    KvKey {
        partition: TOTALS.into(),
        ..kv_keys::budget(scope)
    }
}

/// Such as 20260115.
pub(crate) fn utc_day(time: &Timestamp) -> u32 {
    let digits: String = time[..10].chars().filter(char::is_ascii_digit).collect();
    digits.parse().expect("a timestamp starts with its date")
}
