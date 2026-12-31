use std::sync::Arc;

use serde::Serialize;
use siem_contracts::decisions::{
    DecisionProgram, LimitDecision, LimitFacts, ProgramFailure, SpendTotals, SpendingLimitRule,
};
use siem_contracts::interfaces::{Clock, Kv};
use siem_contracts::settings::find_record;
use siem_contracts::{
    BudgetScope, InterfaceError, Result, SettingEditor, SettingName, SpendingLimitSetting, kv_keys,
};

use crate::totals::{StoredTotals, utc_day};

/// Tells whether the work must pause, because as much was spent today as a person allowed. Nothing pauses by itself: whoever
/// runs the stages asks this. The proved program V45 decides.
#[derive(Clone)]
pub struct SpendingLimit {
    pub kv: Arc<dyn Kv>,
    pub clock: Arc<dyn Clock>,
    pub program: Arc<dyn DecisionProgram<SpendingLimitRule>>,
}

#[derive(Debug, thiserror::Error)]
pub enum LimitError {
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error(transparent)]
    Program(#[from] ProgramFailure),
}

/// `setting` is missing if nobody ever set a limit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LimitStatus {
    pub setting: Option<SpendingLimitSetting>,
    pub is_reached: bool,
}

impl SpendingLimit {
    pub async fn status(&self) -> std::result::Result<LimitStatus, LimitError> {
        let setting = self.setting().await?;
        let stored = StoredTotals::read(&*self.kv, &BudgetScope::Total).await?;
        let is_reached = self.is_reached_by(setting.as_ref(), &stored.totals).await?;
        Ok(LimitStatus {
            setting,
            is_reached,
        })
    }

    pub(crate) async fn setting(&self) -> Result<Option<SpendingLimitSetting>> {
        find_record(&*self.kv, &kv_keys::spending_limit()).await
    }

    pub(crate) async fn is_reached_by(
        &self,
        setting: Option<&SpendingLimitSetting>,
        totals: &SpendTotals,
    ) -> std::result::Result<bool, ProgramFailure> {
        let facts = LimitFacts {
            daily_limit: setting
                .filter(|setting| setting.enabled)
                .map(|setting| setting.daily_limit_microusd.get()),
            today: utc_day(&self.clock.now()),
            last_day: totals.day,
            spent: totals.spent_today,
        };
        Ok(self.program.ask(&facts).await? == LimitDecision::Pause)
    }
}

/// The last one to save wins. It counts at once.
pub async fn save_spending_limit(
    editor: &SettingEditor<'_>,
    setting: &SpendingLimitSetting,
) -> Result<()> {
    let key = kv_keys::spending_limit();
    editor.save(SettingName::SpendingLimit, &key, setting).await
}
